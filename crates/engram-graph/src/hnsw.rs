//! A deterministic HNSW — the ANN arm behind `db.index.vector.queryNodes`.
//!
//! Pure Rust, zero dependencies, and DETERMINISTIC: level assignment draws
//! from a SplitMix64 seeded by the element's external id, so two builds over
//! one content produce byte-identical graphs and the DST's guarantee extends
//! through approximate search. No ambient randomness anywhere (D1).
//!
//! Cosine metric via normalize-at-insert: vectors are unit-scaled once, the
//! query once, and every comparison is a dot product. A zero vector cannot
//! be normalized and is the CALLER's refusal (the schema layer already
//! skips-and-counts unindexable rows).

use engram_observe::counted;

/// Construction/search parameters — fixed, documented, and deliberately
/// conservative: recall over speed at this corpus's scale.
// Chosen by a swept measurement at the ADVERSARIAL regime (n=50k of
// UNIFORM random 128-d vectors — worse-conditioned than any real embedding
// corpus; production Voyage vectors measured crest factor 3.33):
//
//   m=16 m0=32 ef=200 -> 0.750    m=16 ef=400 -> 0.915
//   m=24 m0=48 ef=200 -> 0.885    m=24 ef=400 -> 0.990
//   m=32 m0=64 ef=400 -> 1.000 (double the build for the last 1%)
//
// The first cut (m=16, ef=64, naive nearest-M selection) measured 0.727 at
// n=10k — the high-dimensional regime the unit tests (n<=2.5k, dim<=16)
// cannot reach, exactly as the recorded canary limit predicted.
const M: usize = 24;
const M0: usize = 48;
const EF_CONSTRUCTION: usize = 200;
/// Search beam floor; the effective beam is `max(EF_SEARCH_MIN, 4 * k)`.
const EF_SEARCH_MIN: usize = 400;
/// Level factor `mL`: `1 / ln(16)`, whatever [`M`] or an index's declared
/// `vector.hnsw.m` (ledger L-1905). Whether it should follow them is a recall
/// question, not a doc's: it would change every graph an index builds, and
/// the recall measured on them.
const LEVEL_NORM: f64 = 0.360_673_760_222_240_9;

/// The default `(m, m0, ef_construction)`, for reporting what an index built
/// without declared parameters uses.
#[must_use]
pub fn default_params() -> (usize, usize, usize) {
    (M, M0, EF_CONSTRUCTION)
}

/// A scored element under the search's one total order: score descending,
/// then element index ascending. `Ord` is defined so that the GREATER value
/// is the better one, which is what `BinaryHeap` pops first.
#[derive(Clone, Copy, Debug)]
struct Ranked(f32, usize);

impl PartialEq for Ranked {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}

impl Eq for Ranked {}

impl PartialOrd for Ranked {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Ranked {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.total_cmp(&other.0).then(other.1.cmp(&self.1))
    }
}

/// A set of element indices, open-addressed. Only `insert` is needed, and
/// nothing iterates it, so its order cannot reach a result.
struct Visited {
    slots: Vec<u32>,
    len: usize,
}

impl Visited {
    const EMPTY: u32 = u32::MAX;

    fn with_capacity(n: usize) -> Visited {
        Visited {
            slots: vec![Self::EMPTY; n.next_power_of_two().max(16)],
            len: 0,
        }
    }

    /// Insert `i`; `true` if it was not there before.
    fn insert(&mut self, i: usize) -> bool {
        if (self.len + 1) * 2 > self.slots.len() {
            let grown = vec![Self::EMPTY; self.slots.len() * 2];
            let old = std::mem::replace(&mut self.slots, grown);
            self.len = 0;
            for v in old.into_iter().filter(|v| *v != Self::EMPTY) {
                self.insert(v as usize);
            }
        }
        let key = u32::try_from(i).expect("an HNSW holds fewer than 2^32 elements");
        let mask = self.slots.len() - 1;
        let mut at = (key as usize).wrapping_mul(0x9E37_79B9) & mask;
        loop {
            match self.slots[at] {
                Self::EMPTY => {
                    self.slots[at] = key;
                    self.len += 1;
                    return true;
                }
                v if v == key => return false,
                _ => at = (at + 1) & mask,
            }
        }
    }
}

pub(crate) fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The beam a search for `k` candidates runs at: `max(EF_SEARCH_MIN, 4k)`.
/// A search's cost grows with its beam, which is what a planner prices an
/// HNSW search by against an exact scan.
#[must_use]
pub fn beam(k: usize) -> usize {
    EF_SEARCH_MIN.max(k.saturating_mul(4))
}

/// Rows a batched build ([`Hnsw::insert_all`]) searches for at once. A
/// constant, never derived from the executor's width: it is what makes the
/// batched graph the same on any number of workers.
pub const BUILD_BATCH: usize = 256;

/// One batched row's candidates, per level, best first.
type Found = Vec<Vec<(usize, f32)>>;

/// `v` scaled to unit length.
fn unit(v: &[f32]) -> Vec<f32> {
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    debug_assert!(norm > 0.0);
    v.iter().map(|x| x / norm).collect()
}

/// A query made ready for one [`Vectors`] store's comparisons
/// ([`Vectors::prepare`]). For a binary store it carries a table: for each
/// byte of sign bits, the query's signed sum over those eight components
/// under every one of the 256 sign patterns. A comparison is then one lookup
/// per eight components, where scoring bit by bit was a data-dependent
/// branch per component, mispredicted half the time on sign bits (measured
/// on the bench, 2026-09-29: a binary search was five times slower than an
/// `f32` one). Other stores compare against the vector itself.
pub struct Query {
    v: Vec<f32>,
    /// `256` entries per byte of sign bits; empty unless binary.
    lut: Vec<f32>,
}

impl Query {
    /// The query's components.
    #[must_use]
    pub fn vector(&self) -> &[f32] {
        &self.v
    }
}

/// Vectors `dim` apart in one allocation: as `f32`, or — when an index
/// declares `vector.quantization.enabled` — as `int8` codes with one `f32`
/// scale per vector (the X2 scheme, `engram_store::vector::quantize`), a
/// quarter of the bytes. The HNSW and the exact arm hold the same store, so
/// both compare what it holds; every candidate is rescored exactly from the
/// stored property afterwards, so the codes decide which rows are
/// considered, never their final scores.
#[derive(Clone)]
pub struct Vectors {
    dim: usize,
    repr: Repr,
}

#[derive(Clone)]
enum Repr {
    F32(Vec<f32>),
    I8 { codes: Vec<i8>, scales: Vec<f32> },
    /// One SIGN bit per component, `words` `u64`s per vector (the last one's
    /// spare bits zero): a thirty-second of the `f32` bytes. A vector reads
    /// as its unit-normalised sign vector, `±1/√dim` per component.
    Bin { words: usize, bits: Vec<u64> },
}

impl Vectors {
    /// An empty store of `dim`-dimensional vectors, quantized or not.
    #[must_use]
    pub fn new(dim: usize, quantized: bool) -> Vectors {
        Vectors {
            dim,
            repr: if quantized {
                Repr::I8 {
                    codes: Vec::new(),
                    scales: Vec::new(),
                }
            } else {
                Repr::F32(Vec::new())
            },
        }
    }

    /// Rows `from..to`, as a sidecar holds them: `f32` little-endian, or each
    /// row's `int8` codes then its scale, or its sign words — the store's own
    /// representation, so a load needs no re-quantising.
    pub(crate) fn encode_rows(&self, from: usize, to: usize, out: &mut Vec<u8>) {
        let dim = self.dim;
        match &self.repr {
            Repr::F32(v) => {
                for x in &v[from * dim..to * dim] {
                    out.extend_from_slice(&x.to_le_bytes());
                }
            }
            Repr::I8 { codes, scales } => {
                for r in from..to {
                    out.extend(codes[r * dim..(r + 1) * dim].iter().map(|c| c.to_le_bytes()[0]));
                    out.extend_from_slice(&scales[r].to_le_bytes());
                }
            }
            Repr::Bin { words, bits } => {
                for w in &bits[from * words..to * words] {
                    out.extend_from_slice(&w.to_le_bytes());
                }
            }
        }
    }

    /// Append `rows` rows [`Vectors::encode_rows`] wrote; `None` when `bytes`
    /// is not exactly that many rows of this store's representation, or a
    /// value in it is not finite.
    pub(crate) fn push_encoded(&mut self, bytes: &[u8], rows: usize) -> Option<()> {
        let dim = self.dim;
        match &mut self.repr {
            Repr::F32(v) => {
                if bytes.len() != rows * dim * 4 {
                    return None;
                }
                for c in bytes.chunks_exact(4) {
                    let x = f32::from_le_bytes(c.try_into().ok()?);
                    if !x.is_finite() {
                        return None;
                    }
                    v.push(x);
                }
            }
            Repr::I8 { codes, scales } => {
                if bytes.len() != rows * (dim + 4) {
                    return None;
                }
                for row in bytes.chunks_exact(dim + 4) {
                    codes.extend(row[..dim].iter().map(|b| i8::from_le_bytes([*b])));
                    let s = f32::from_le_bytes(row[dim..].try_into().ok()?);
                    if !s.is_finite() {
                        return None;
                    }
                    scales.push(s);
                }
            }
            Repr::Bin { words, bits } => {
                if bytes.len() != rows * *words * 8 {
                    return None;
                }
                bits.extend(bytes.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().expect("8 bytes"))));
            }
        }
        Some(())
    }

    /// The store's dimension.
    #[must_use]
    pub fn dim(&self) -> usize {
        self.dim
    }

    /// An empty store of `dim`-dimensional vectors held as sign bits
    /// (`vector.quantization.type: 'binary'`).
    #[must_use]
    pub fn binary(dim: usize) -> Vectors {
        Vectors {
            dim,
            repr: Repr::Bin {
                words: dim.div_ceil(64),
                bits: Vec::new(),
            },
        }
    }

    /// Whether the store holds codes — `int8` or sign bits — rather than `f32`.
    #[must_use]
    pub fn is_quantized(&self) -> bool {
        !matches!(self.repr, Repr::F32(_))
    }

    /// Whether the store holds sign bits.
    #[must_use]
    pub fn is_binary(&self) -> bool {
        matches!(self.repr, Repr::Bin { .. })
    }

    fn signs(&self, i: usize) -> &[u64] {
        match &self.repr {
            Repr::Bin { words, bits } => &bits[i * words..(i + 1) * words],
            _ => unreachable!("only called on a binary store"),
        }
    }

    /// The sign bits of `v`: bit `j` set when component `j` is positive.
    fn sign_bits(dim: usize, v: &[f32]) -> Vec<u64> {
        let mut out = vec![0u64; dim.div_ceil(64)];
        for (j, x) in v.iter().enumerate().take(dim) {
            if *x > 0.0 {
                out[j / 64] |= 1 << (j % 64);
            }
        }
        out
    }

    /// Vectors held.
    #[must_use]
    pub fn len(&self) -> usize {
        match &self.repr {
            Repr::F32(v) => v.len() / self.dim.max(1),
            Repr::I8 { scales, .. } => scales.len(),
            Repr::Bin { words, bits } => bits.len() / (*words).max(1),
        }
    }

    /// Whether the store is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Append a vector (`dim` components).
    pub fn push(&mut self, v: &[f32]) {
        debug_assert_eq!(v.len(), self.dim);
        match &mut self.repr {
            Repr::F32(data) => data.extend_from_slice(v),
            Repr::I8 { codes, scales } => {
                let (c, s) = engram_store::vector::quantize(v);
                codes.extend_from_slice(&c);
                scales.push(s);
            }
            Repr::Bin { bits, .. } => bits.extend(Self::sign_bits(self.dim, v)),
        }
    }

    fn codes(&self, i: usize) -> (&[i8], f32) {
        match &self.repr {
            Repr::I8 { codes, scales } => (&codes[i * self.dim..(i + 1) * self.dim], scales[i]),
            _ => unreachable!("only called on an int8 store"),
        }
    }

    /// `v[i] · q`. A search compares one query against many rows, and
    /// should [`Vectors::prepare`] it once and use [`Vectors::dot_query`].
    #[must_use]
    pub fn dot(&self, i: usize, q: &[f32]) -> f32 {
        match &self.repr {
            Repr::F32(data) => engram_store::vector::dot_f32(&data[i * self.dim..(i + 1) * self.dim], q),
            Repr::I8 { .. } => {
                let (c, s) = self.codes(i);
                s * engram_store::vector::dot_i8_f32(c, q)
            }
            // ASYMMETRIC: the query keeps its magnitudes, and only the stored
            // vector is reduced to signs — the cosine of `q` with the unit
            // sign vector, far closer to the true order than comparing two
            // sets of signs. `Σ ±q = 2·Σ(q where the sign is set) - Σ q`, the
            // set bits walked directly.
            Repr::Bin { .. } => {
                let q = &q[..q.len().min(self.dim)];
                let mut set = 0.0f32;
                for (w, word) in self.signs(i).iter().enumerate() {
                    let mut bits = *word;
                    while bits != 0 {
                        set += q[w * 64 + bits.trailing_zeros() as usize];
                        bits &= bits - 1;
                    }
                }
                (2.0 * set - q.iter().sum::<f32>()) / (self.dim as f32).sqrt()
            }
        }
    }

    /// `q` made ready for this store's comparisons.
    #[must_use]
    pub fn prepare(&self, q: &[f32]) -> Query {
        let lut = match &self.repr {
            Repr::Bin { words, .. } => {
                let unit = 1.0 / (self.dim as f32).sqrt();
                let mut lut = vec![0.0f32; words * 8 * 256];
                for g in 0..words * 8 {
                    let at = |b: usize| q.get(g * 8 + b).copied().unwrap_or(0.0) * unit;
                    let table = &mut lut[g * 256..(g + 1) * 256];
                    // No bit set: every component negative.
                    table[0] = -(0..8).map(at).sum::<f32>();
                    for pattern in 1..256usize {
                        // One more bit than `pattern` with its lowest cleared.
                        let low = pattern.trailing_zeros() as usize;
                        table[pattern] = table[pattern & (pattern - 1)] + 2.0 * at(low);
                    }
                }
                lut
            }
            _ => Vec::new(),
        };
        Query { v: q.to_vec(), lut }
    }

    /// `v[i] · q` for a prepared `q` — [`Vectors::dot`], at one table lookup
    /// per byte for a binary store.
    #[must_use]
    pub fn dot_query(&self, i: usize, q: &Query) -> f32 {
        match &self.repr {
            Repr::Bin { .. } => {
                let mut acc = [0.0f32; 4];
                let mut g = 0usize;
                for word in self.signs(i) {
                    for byte in word.to_le_bytes() {
                        acc[g % 4] += q.lut[g * 256 + byte as usize];
                        g += 1;
                    }
                }
                (acc[0] + acc[1]) + (acc[2] + acc[3])
            }
            _ => self.dot(i, &q.v),
        }
    }

    /// `v[i] · v[j]`.
    #[must_use]
    pub fn dot_pair(&self, i: usize, j: usize) -> f32 {
        match &self.repr {
            Repr::F32(data) => engram_store::vector::dot_f32(
                &data[i * self.dim..(i + 1) * self.dim],
                &data[j * self.dim..(j + 1) * self.dim],
            ),
            Repr::I8 { .. } => {
                let ((a, sa), (b, sb)) = (self.codes(i), self.codes(j));
                sa * sb * engram_store::vector::dot_i8(a, b) as f32
            }
            // Two sign vectors' cosine is `1 - 2·hamming/dim`: a popcount.
            Repr::Bin { .. } => {
                let differ: u32 = self
                    .signs(i)
                    .iter()
                    .zip(self.signs(j))
                    .map(|(a, b)| (a ^ b).count_ones())
                    .sum();
                1.0 - 2.0 * differ as f32 / self.dim as f32
            }
        }
    }

    /// `-|v[i] - q|²`: larger is nearer, as a dot product is.
    #[must_use]
    pub fn neg_sq_dist(&self, i: usize, q: &[f32]) -> f32 {
        match &self.repr {
            Repr::F32(data) => -engram_store::vector::sq_dist_f32(&data[i * self.dim..(i + 1) * self.dim], q),
            Repr::I8 { .. } => {
                let (c, s) = self.codes(i);
                -engram_store::vector::sq_dist_i8_f32(c, s, q)
            }
            // Signs carry no magnitude, so a binary index is cosine only
            // (refused for euclidean at creation); this answers for the
            // unit sign vector, for completeness.
            Repr::Bin { .. } => -engram_store::vector::sq_dist_f32(&self.get(i), q),
        }
    }

    /// Vector `i` as `f32` (decoded, for a quantized store).
    #[must_use]
    pub fn get(&self, i: usize) -> Vec<f32> {
        match &self.repr {
            Repr::F32(data) => data[i * self.dim..(i + 1) * self.dim].to_vec(),
            Repr::I8 { .. } => {
                let (c, s) = self.codes(i);
                c.iter().map(|x| s * f32::from(*x)).collect()
            }
            Repr::Bin { .. } => {
                let signs = self.signs(i);
                let unit = 1.0 / (self.dim as f32).sqrt();
                (0..self.dim)
                    .map(|j| {
                        if signs[j / 64] >> (j % 64) & 1 == 1 {
                            unit
                        } else {
                            -unit
                        }
                    })
                    .collect()
            }
        }
    }

    /// Whether vector `i` is what storing `v` would hold — compared in the
    /// store's own representation, so a quantized store does not mistake its
    /// rounding for a change.
    #[must_use]
    pub fn holds(&self, i: usize, v: &[f32], eps: f32) -> bool {
        if v.len() != self.dim {
            return false;
        }
        match &self.repr {
            Repr::F32(data) => data[i * self.dim..(i + 1) * self.dim]
                .iter()
                .zip(v)
                .all(|(x, y)| (x - y).abs() <= eps),
            Repr::I8 { .. } => {
                let (c, s) = self.codes(i);
                let (vc, vs) = engram_store::vector::quantize(v);
                c == vc.as_slice() && (s - vs).abs() <= eps
            }
            // The same signs are the same codes: a re-embedding that moves no
            // component across zero changes nothing the index holds (the
            // score is read from the stored property, so it still moves).
            Repr::Bin { .. } => self.signs(i) == Self::sign_bits(self.dim, v).as_slice(),
        }
    }

    /// Bytes held for the vectors.
    #[must_use]
    pub fn bytes(&self) -> usize {
        match &self.repr {
            Repr::F32(data) => data.len() * std::mem::size_of::<f32>(),
            Repr::I8 { codes, scales } => codes.len() + scales.len() * std::mem::size_of::<f32>(),
            Repr::Bin { bits, .. } => bits.len() * std::mem::size_of::<u64>(),
        }
    }
}

/// An HNSW's parts, borrowed — see [`Hnsw::parts`].
pub(crate) struct HnswParts<'a> {
    pub(crate) seed: u64,
    pub(crate) m: usize,
    pub(crate) m0: usize,
    pub(crate) ef_construction: usize,
    pub(crate) entry: Option<usize>,
    pub(crate) max_level: usize,
    pub(crate) levels: &'a [usize],
    pub(crate) links: &'a [Vec<Vec<usize>>],
}

/// The index.
#[derive(Clone)]
pub struct Hnsw {
    dim: usize,
    seed: u64,
    m: usize,
    m0: usize,
    ef_construction: usize,
    entry: Option<usize>,
    max_level: usize,
    /// Per element: its top level.
    levels: Vec<usize>,
    /// Per element, per level (0..=level): neighbour element indices.
    links: Vec<Vec<Vec<usize>>>,
    /// Unit-normalized vectors, element `i` at `i`. One allocation rather
    /// than one per vector: at 1024 dimensions the per-vector `Vec` header and
    /// allocator slack were most of what the structure spent beyond the
    /// floats themselves. `int8` codes when the index is quantized.
    vecs: Vectors,
    /// External ids, parallel to `vecs`.
    ids: Vec<u64>,
}

impl Hnsw {
    /// An empty index over `dim`-dimensional vectors, seeded (the seed folds
    /// into every level draw, so distinct indexes over one id set still get
    /// distinct — but reproducible — level structures).
    pub fn new(dim: usize, seed: u64) -> Hnsw {
        Self::with_params(dim, seed, M, M0, EF_CONSTRUCTION)
    }

    /// An index built with a declared `m` and `ef_construction` — a vector
    /// index's `vector.hnsw.*` OPTIONS — each falling back to the measured
    /// default when not declared. Level 0 keeps twice `m`, as the defaults do.
    pub fn configured(
        dim: usize,
        seed: u64,
        m: Option<usize>,
        ef_construction: Option<usize>,
    ) -> Hnsw {
        let m = m.unwrap_or(M);
        Self::with_params(dim, seed, m, 2 * m, ef_construction.unwrap_or(EF_CONSTRUCTION))
    }

    /// Explicit parameters — the bench harness's sweep instrument.
    pub fn with_params(dim: usize, seed: u64, m: usize, m0: usize, ef_construction: usize) -> Hnsw {
        Hnsw {
            dim,
            seed,
            m,
            m0,
            ef_construction,
            entry: None,
            max_level: 0,
            levels: Vec::new(),
            links: Vec::new(),
            vecs: Vectors::new(dim, false),
            ids: Vec::new(),
        }
    }

    /// The same graph over `int8` codes (see [`Vectors`]). Only on an empty
    /// index: a store is one representation throughout.
    #[must_use]
    pub fn quantized(mut self, on: bool) -> Hnsw {
        assert!(self.is_empty(), "choose the representation before inserting");
        self.vecs = Vectors::new(self.dim, on);
        self
    }

    /// The same graph over `vecs`, an empty store of this index's dimension
    /// in any representation — how a binary index is built.
    #[must_use]
    pub fn with_vectors(mut self, vecs: Vectors) -> Hnsw {
        assert!(self.is_empty(), "choose the representation before inserting");
        assert!(vecs.is_empty() && vecs.dim == self.dim, "an empty store of this dimension");
        self.vecs = vecs;
        self
    }

    /// The vectors, in insertion order.
    #[must_use]
    pub fn vectors(&self) -> &Vectors {
        &self.vecs
    }

    /// Elements held.
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Whether the index is empty.
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// The vector dimension.
    pub fn dim(&self) -> usize {
        self.dim
    }

    /// Element `i`'s unit vector (decoded, when quantized).
    #[must_use]
    pub fn vector(&self, i: usize) -> Vec<f32> {
        self.vecs.get(i)
    }

    /// A digest of the graph's STRUCTURE — every element's id, level and
    /// neighbour lists, and the entry point — so two builds can be shown to
    /// have made the same graph, not merely to answer the same queries.
    #[must_use]
    pub fn graph_digest(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut eat = |x: u64| {
            for b in x.to_le_bytes() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0000_0100_0000_01B3);
            }
        };
        eat(self.entry.map_or(u64::MAX, |e| e as u64));
        for (i, levels) in self.links.iter().enumerate() {
            eat(self.ids[i]);
            eat(self.levels[i] as u64);
            for l in levels {
                eat(l.len() as u64);
                for &n in l {
                    eat(n as u64);
                }
            }
        }
        h
    }

    /// The graph's structural rules, checked: every neighbour is an element
    /// that exists at that level, no element lists itself or a neighbour
    /// twice, and no list is longer than its level's cap (`m0` at level 0,
    /// `m` above). A duplicate is a wasted slot that the diversity rule can
    /// never recover; an over-long list is a cap the build forgot.
    ///
    /// # Errors
    /// The first element and level that break a rule, and which rule.
    pub fn validate(&self) -> Result<(), String> {
        for (i, levels) in self.links.iter().enumerate() {
            if levels.len() != self.levels[i] + 1 {
                return Err(format!("element {i} has {} lists for level {}", levels.len(), self.levels[i]));
            }
            for (l, list) in levels.iter().enumerate() {
                let cap = if l == 0 { self.m0 } else { self.m };
                if list.len() > cap {
                    return Err(format!("element {i} level {l}: {} neighbours, cap {cap}", list.len()));
                }
                let mut seen = std::collections::BTreeSet::new();
                for &n in list {
                    if n == i {
                        return Err(format!("element {i} level {l} lists itself"));
                    }
                    if n >= self.ids.len() || self.levels[n] < l {
                        return Err(format!("element {i} level {l} lists {n}, absent at that level"));
                    }
                    if !seen.insert(n) {
                        return Err(format!("element {i} level {l} lists {n} twice"));
                    }
                }
            }
        }
        Ok(())
    }

    /// The graph's parts, as a sidecar holds them (remediation plan D3): its
    /// parameters, entry point, levels and neighbour lists. The vectors and
    /// the ids are the base's, held once.
    pub(crate) fn parts(&self) -> HnswParts<'_> {
        HnswParts {
            seed: self.seed,
            m: self.m,
            m0: self.m0,
            ef_construction: self.ef_construction,
            entry: self.entry,
            max_level: self.max_level,
            levels: &self.levels,
            links: &self.links,
        }
    }

    /// A graph from the parts [`Hnsw::parts`] gave, over `vecs` and `ids` —
    /// or why they do not make one: every structural rule [`Hnsw::validate`]
    /// holds, and an entry point that is an element at the top level. A
    /// sidecar that decodes to anything else is refused, never searched.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        dim: usize,
        seed: u64,
        (m, m0, ef_construction): (usize, usize, usize),
        entry: Option<usize>,
        max_level: usize,
        levels: Vec<usize>,
        links: Vec<Vec<Vec<usize>>>,
        vecs: Vectors,
        ids: Vec<u64>,
    ) -> Result<Hnsw, String> {
        let n = ids.len();
        if levels.len() != n || links.len() != n || vecs.len() != n || vecs.dim() != dim {
            return Err(format!(
                "{n} ids, {} levels, {} link tables, {} vectors of {} dimensions for {dim}",
                levels.len(),
                links.len(),
                vecs.len(),
                vecs.dim()
            ));
        }
        if m == 0 || m0 < m || ef_construction == 0 {
            return Err(format!("parameters m {m}, m0 {m0}, ef_construction {ef_construction}"));
        }
        match entry {
            None if n > 0 => return Err("no entry point over a non-empty graph".into()),
            Some(e) if e >= n || levels[e] != max_level => {
                return Err(format!("entry point {e} is not an element at the top level {max_level}"));
            }
            _ => {}
        }
        if levels.iter().any(|l| *l > max_level) {
            return Err(format!("an element above the top level {max_level}"));
        }
        let h = Hnsw { dim, seed, m, m0, ef_construction, entry, max_level, levels, links, vecs, ids };
        h.validate()?;
        Ok(h)
    }

    /// Bytes held by the neighbour lists and level table: the graph's cost
    /// beyond the vectors themselves.
    #[must_use]
    pub fn link_bytes(&self) -> usize {
        let per_level = std::mem::size_of::<Vec<usize>>();
        self.links
            .iter()
            .map(|levels| {
                std::mem::size_of::<Vec<Vec<usize>>>()
                    + levels
                        .iter()
                        .map(|l| per_level + l.capacity() * std::mem::size_of::<usize>())
                        .sum::<usize>()
            })
            .sum::<usize>()
            + self.levels.len() * std::mem::size_of::<usize>()
    }

    /// The external id of element `i`, in insertion order.
    #[must_use]
    pub fn id(&self, i: usize) -> u64 {
        self.ids[i]
    }

    fn dot(&self, a: usize, q: &Query) -> f32 {
        self.vecs.dot_query(a, q)
    }

    /// Insert one element. The caller guarantees `v.len() == dim` and a
    /// nonzero norm (the schema layer's skip rules).
    pub fn insert(&mut self, id: u64, v: &[f32]) {
        debug_assert_eq!(v.len(), self.dim);
        let vec = unit(v);
        let level = self.level_of(id);

        let idx = self.ids.len();
        self.ids.push(id);
        self.vecs.push(&vec);
        self.levels.push(level);
        self.links.push(vec![Vec::new(); level + 1]);

        let Some(mut cur) = self.entry else {
            self.entry = Some(idx);
            self.max_level = level;
            return;
        };

        let q = self.vecs.prepare(&self.vector(idx));
        // Greedy descent through the levels above the new element's.
        let mut lc = self.max_level;
        while lc > level {
            cur = self.greedy_step(cur, &q, lc);
            lc -= 1;
        }
        // Beam insert on each level from min(level, max_level) down to 0.
        let mut ep = vec![cur];
        let top = level.min(self.max_level);
        for l in (0..=top).rev() {
            let found = self.search_level(&q, &ep, self.ef_construction, l);
            let m = if l == 0 { self.m0 } else { self.m };
            let neighbours = self.select_diverse(&found, m);
            for &n in &neighbours {
                self.links[idx][l].push(n);
                self.links[n][l].push(idx);
                // Prune an overflowing neighbour with the SAME diversity
                // rule — naive keep-nearest clusters the links and starves
                // the beam (the measured 0.727).
                let cap = if l == 0 { self.m0 } else { self.m };
                if self.links[n][l].len() > cap {
                    let mut scored: Vec<(usize, f32)> = self.links[n][l]
                        .iter()
                        .map(|&x| (x, self.vecs.dot_pair(x, n)))
                        .collect();
                    scored.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
                    self.links[n][l] = self.select_diverse(&scored, cap);
                }
            }
            ep = found.into_iter().map(|(i, _)| i).collect();
            if ep.is_empty() {
                ep = vec![cur];
            }
        }
        if level > self.max_level {
            self.max_level = level;
            self.entry = Some(idx);
        }
    }

    /// The deterministic level draw: u in (0,1] from the id-seeded stream.
    fn level_of(&self, id: u64) -> usize {
        let r = splitmix(self.seed ^ id.wrapping_mul(0xA24B_AED4_963E_E407));
        let u = ((r >> 11) as f64 + 1.0) / ((1u64 << 53) as f64);
        (-u.ln() * LEVEL_NORM).floor() as usize
    }

    /// Insert every row of `rows` (id, vector), searching for their
    /// neighbours across `exec` — the parallel build of the remediation
    /// plan's D3.
    ///
    /// The first [`BUILD_BATCH`] rows are inserted one at a time, as
    /// [`Hnsw::insert`] does: there is no graph to search yet. After that the
    /// rows go in batches of [`BUILD_BATCH`], each in two phases:
    ///
    /// 1. **Search, in parallel.** Every row of the batch finds its
    ///    candidates at each of its levels: the beam search `insert` runs,
    ///    over the graph AS IT STOOD BEFORE THE BATCH, plus the batch's other
    ///    rows scored directly. Nothing is written, so the searches share the
    ///    graph read-only, and each writes only its own slot.
    /// 2. **Select, in parallel.** Each row's neighbours at each level, by
    ///    the diversity rule `insert` uses — a function of its candidates
    ///    alone.
    /// 3. **Link, in order.** Each row's forward lists are its selections,
    ///    and every selection is a back-link request on the neighbour's list,
    ///    gathered per (neighbour, level) in row order. Cheap: no distance.
    /// 4. **Prune, in parallel.** Each requested list, with its requests
    ///    appended (a row already on it is not added twice), is cut back to
    ///    its cap by the same diversity rule. The lists are disjoint, so the
    ///    prunes share nothing but the vectors.
    ///
    /// Before phases 2 and 4 the link phase ran row by row, pruning a list
    /// each time a back-link overflowed it: measured on the bench
    /// (2026-09-29, 20k × 1024), that serial phase was about five sixths of
    /// the build, and eight workers built only 1.18× faster than one. A list
    /// is now pruned once per batch, seeing every request at once.
    ///
    /// The graph is therefore a function of the rows alone: the batch is a
    /// constant, never the executor's width, the selections and prunes are
    /// each a function of their inputs, and the requests are gathered in row
    /// order, so one worker and forty-eight build the same graph, byte for
    /// byte. It is NOT the graph one-at-a-time insertion builds — a row does
    /// not see its batch-mates' neighbourhoods, only them — which is why an
    /// index uses this only when an executor is installed, and the default
    /// build stays exactly what it was.
    pub fn insert_all(&mut self, rows: &[(u64, &[f32])], exec: &dyn crate::ScopedExec) {
        let mut at = 0;
        while at < rows.len() && self.ids.len() < BUILD_BATCH {
            self.insert(rows[at].0, rows[at].1);
            at += 1;
        }
        while at < rows.len() {
            let end = (at + BUILD_BATCH).min(rows.len());
            self.insert_batch(&rows[at..end], exec);
            at = end;
        }
    }

    /// One batch of [`Hnsw::insert_all`], into a non-empty graph.
    fn insert_batch(&mut self, rows: &[(u64, &[f32])], exec: &dyn crate::ScopedExec) {
        let first = self.ids.len();
        let (entry, max_level) = (
            self.entry.expect("a batch follows the one-at-a-time seed"),
            self.max_level,
        );
        for (id, v) in rows {
            debug_assert_eq!(v.len(), self.dim);
            let level = self.level_of(*id);
            self.ids.push(*id);
            self.vecs.push(&unit(v));
            self.levels.push(level);
            self.links.push(vec![Vec::new(); level + 1]);
        }
        let end = self.ids.len();

        // 1. SEARCH: read-only, one slot per row.
        let slots: Vec<std::sync::Mutex<Found>> =
            (first..end).map(|_| std::sync::Mutex::new(Vec::new())).collect();
        let this: &Hnsw = self;
        exec.for_each(end - first, &|b| {
            let idx = first + b;
            let level = this.levels[idx];
            let q = this.vecs.prepare(&this.vector(idx));
            let mut found: Vec<Vec<(usize, f32)>> = vec![Vec::new(); level + 1];
            // The old graph: no old row links to the batch until phase 2,
            // so this is exactly the graph before the batch.
            let mut cur = entry;
            let mut lc = max_level;
            while lc > level {
                cur = this.greedy_step(cur, &q, lc);
                lc -= 1;
            }
            let mut ep = vec![cur];
            for l in (0..=level.min(max_level)).rev() {
                let f = this.search_level(&q, &ep, this.ef_construction, l);
                ep = f.iter().map(|(i, _)| *i).collect();
                if ep.is_empty() {
                    ep = vec![cur];
                }
                found[l] = f;
            }
            // The batch-mates, scored directly, at every level both reach.
            for j in first..end {
                if j == idx {
                    continue;
                }
                let d = this.vecs.dot_pair(idx, j);
                for f in found.iter_mut().take(level.min(this.levels[j]) + 1) {
                    f.push((j, d));
                }
            }
            for f in &mut found {
                f.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
                f.truncate(this.ef_construction);
            }
            *slots[b].lock().unwrap_or_else(std::sync::PoisonError::into_inner) = found;
        });

        let found: Vec<Found> = slots
            .into_iter()
            .map(|s| s.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner))
            .collect();

        // 2. SELECT: read-only, one slot per row.
        let chosen: Vec<std::sync::Mutex<Vec<Vec<usize>>>> =
            (first..end).map(|_| std::sync::Mutex::new(Vec::new())).collect();
        let this: &Hnsw = self;
        exec.for_each(end - first, &|b| {
            let picks: Vec<Vec<usize>> = found[b]
                .iter()
                .enumerate()
                .map(|(l, f)| this.select_diverse(f, if l == 0 { this.m0 } else { this.m }))
                .collect();
            *chosen[b].lock().unwrap_or_else(std::sync::PoisonError::into_inner) = picks;
        });

        // 3. LINK: forward lists, and the back-link requests in row order.
        let mut requests: std::collections::BTreeMap<(usize, usize), Vec<usize>> =
            std::collections::BTreeMap::new();
        for (b, picks) in chosen.into_iter().enumerate() {
            let idx = first + b;
            let picks = picks.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
            for (l, neighbours) in picks.into_iter().enumerate() {
                for &n in &neighbours {
                    requests.entry((n, l)).or_default().push(idx);
                }
                self.links[idx][l] = neighbours;
            }
        }

        // 4. PRUNE: read-only over the linked graph, one slot per list.
        let requests: Vec<((usize, usize), Vec<usize>)> = requests.into_iter().collect();
        let pruned: Vec<std::sync::Mutex<Vec<usize>>> =
            requests.iter().map(|_| std::sync::Mutex::new(Vec::new())).collect();
        let this: &Hnsw = self;
        exec.for_each(requests.len(), &|t| {
            let ((n, l), asked) = &requests[t];
            let (n, l) = (*n, *l);
            let mut list = this.links[n][l].clone();
            for &r in asked {
                if !list.contains(&r) {
                    list.push(r);
                }
            }
            let cap = if l == 0 { this.m0 } else { this.m };
            if list.len() > cap {
                let mut scored: Vec<(usize, f32)> =
                    list.iter().map(|&x| (x, this.vecs.dot_pair(x, n))).collect();
                scored.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
                list = this.select_diverse(&scored, cap);
            }
            *pruned[t].lock().unwrap_or_else(std::sync::PoisonError::into_inner) = list;
        });
        for (((n, l), _), list) in requests.into_iter().zip(pruned) {
            self.links[n][l] = list.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
        }

        for idx in first..end {
            if self.levels[idx] > self.max_level {
                self.max_level = self.levels[idx];
                self.entry = Some(idx);
            }
        }
        counted!("hnsw.batches built across the executor");
    }

    /// Malkov's neighbour-selection heuristic (Alg. 4, simplified): walk the
    /// candidates best-first and keep one only if it is closer to the query
    /// point than to every neighbour already kept — diversity over pure
    /// proximity, which is what keeps the graph navigable in high dimension.
    /// Remaining slots fill with the nearest unchosen so degree stays full.
    fn select_diverse(&self, candidates: &[(usize, f32)], m: usize) -> Vec<usize> {
        let mut out: Vec<usize> = Vec::with_capacity(m);
        let mut rejected: Vec<usize> = Vec::new();
        for &(c, c_to_q) in candidates {
            if out.len() >= m {
                break;
            }
            let diverse = out.iter().all(|&s| self.vecs.dot_pair(c, s) < c_to_q);
            if diverse {
                out.push(c);
            } else {
                rejected.push(c);
            }
        }
        for c in rejected {
            if out.len() >= m {
                break;
            }
            out.push(c);
        }
        out
    }

    fn greedy_step(&self, mut cur: usize, q: &Query, level: usize) -> usize {
        let mut best = self.dot(cur, q);
        loop {
            let mut improved = false;
            for &n in &self.links[cur][level.min(self.levels[cur])] {
                let d = self.dot(n, q);
                if d > best {
                    best = d;
                    cur = n;
                    improved = true;
                }
            }
            if !improved {
                return cur;
            }
        }
    }

    /// Beam search on one level: returns up to `ef` candidates, best first.
    /// Ties break by element index so the result is order-deterministic.
    ///
    /// Two heaps under ONE total order, `(score DESC, index ASC)`: the
    /// candidates as a max-heap (the best is explored next) and the kept set as
    /// a min-heap bounded at `ef` (its top is the worst kept). They replace a
    /// sorted `Vec` popped from the front and a kept `Vec` re-sorted on every
    /// push, and because the order is the same the exploration and the answer
    /// are identical; only the cost changes. The visited set is sparse, sized
    /// by what the search touches rather than by the index: a dense one was an
    /// allocation of the whole index per level per insert, quadratic over a
    /// build.
    fn search_level(
        &self,
        q: &Query,
        entry: &[usize],
        ef: usize,
        level: usize,
    ) -> Vec<(usize, f32)> {
        use std::collections::BinaryHeap;
        let mut visited = Visited::with_capacity(ef.max(16) * 4);
        let mut candidates: BinaryHeap<Ranked> = BinaryHeap::new();
        let mut best: BinaryHeap<std::cmp::Reverse<Ranked>> = BinaryHeap::new();
        for &e in entry {
            if !visited.insert(e) {
                continue;
            }
            let r = Ranked(self.dot(e, q), e);
            candidates.push(r);
            best.push(std::cmp::Reverse(r));
        }
        while best.len() > ef {
            best.pop();
        }
        while let Some(Ranked(cd, c)) = candidates.pop() {
            let worst = best.peek().map_or(f32::MIN, |w| w.0.0);
            if best.len() >= ef && cd < worst {
                break;
            }
            for &n in &self.links[c][level.min(self.levels[c])] {
                if !visited.insert(n) {
                    continue;
                }
                let d = self.dot(n, q);
                let worst = best.peek().map_or(f32::MIN, |w| w.0.0);
                if best.len() < ef || d > worst {
                    let r = Ranked(d, n);
                    best.push(std::cmp::Reverse(r));
                    if best.len() > ef {
                        best.pop();
                    }
                    candidates.push(r);
                }
            }
        }
        let mut out: Vec<(usize, f32)> = best.into_iter().map(|r| (r.0.1, r.0.0)).collect();
        out.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        out
    }

    /// k-nearest by cosine: `(external id, cosine)`, best first, over a
    /// beam of [`beam`]`(k)`.
    pub fn search(&self, query: &[f32], k: usize) -> Vec<(u64, f64)> {
        self.search_with_ef(query, k, beam(k))
    }

    /// k-nearest with an explicit beam width.
    pub fn search_with_ef(&self, query: &[f32], k: usize, ef: usize) -> Vec<(u64, f64)> {
        let Some(entry) = self.entry else {
            return Vec::new();
        };
        debug_assert_eq!(query.len(), self.dim);
        let norm = query.iter().map(|x| x * x).sum::<f32>().sqrt();
        if norm == 0.0 {
            return Vec::new();
        }
        let q = self.vecs.prepare(&query.iter().map(|x| x / norm).collect::<Vec<f32>>());
        let mut cur = entry;
        for l in (1..=self.max_level).rev() {
            cur = self.greedy_step(cur, &q, l);
        }
        let found = self.search_level(&q, &[cur], ef.max(k), 0);
        found
            .into_iter()
            .take(k)
            .map(|(i, d)| (self.ids[i], f64::from(d)))
            .collect()
    }
}
