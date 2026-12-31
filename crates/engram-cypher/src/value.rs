//! The Cypher value model, and the three-valued logic the corpus RELIES on.
//!
//! `null = 'x'` failing closed is load-bearing in the incumbent (the plan
//! names it), so null is not a bolted-on option type: [`Truth`] is the
//! three-valued domain, comparisons on incomparable types answer
//! [`Truth::Unknown`], and only the operators specified to see through null
//! (`IS NULL`, `coalesce`) do.

use std::collections::BTreeMap;
use std::sync::Arc;

/// A Cypher value. Graph values (nodes, relationships, paths) arrive with the
/// clause layer; this is the scalar/composite core every expression needs.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// null.
    Null,
    /// A boolean.
    Bool(bool),
    /// An integer.
    Int(i64),
    /// A float.
    Float(f64),
    /// A string.
    Str(String),
    /// A list.
    ///
    /// `Arc` BECAUSE A ROW IS CLONED PER OUTPUT ROW. When a MATCH fans one row
    /// into many, every value the row carries is cloned — and a `Vec<Value>`
    /// deep-copies every element, each Node carrying a labels `Vec` and a props
    /// `BTreeMap`. Measured on SNB BI at SF3 with the output row count held at
    /// 24,328 and only the CARRIED list's size varied: ~100 elements 3 s,
    /// ~1000 19 s, ~5000 over 100 s, and the same query carrying no list at all
    /// 1 s. The cost was O(output rows x list size) and the traversal itself
    /// was free. Neo4j is flat on this shape because a list there is one heap
    /// object and a row copy copies a reference — which is exactly what `Arc`
    /// buys, and why bi4, bi8 and bi10 are one defect rather than three.
    ///
    /// Sharing is invisible to the language: `Arc<Vec<Value>>` derives `Clone`
    /// and `PartialEq` through to the contents, so equality stays structural
    /// and a list is still a value. Mutation goes through `Arc::make_mut`,
    /// which copies only when the list is genuinely shared.
    List(Arc<Vec<Value>>),
    /// A PATH: the alternating `[node, rel, node, …]` trail a path variable
    /// (`MATCH p = …`) binds. Structurally a list of nodes and relationships, but
    /// a DISTINCT type — openCypher compares a path to a non-path as incomparable
    /// (`null`), never element-wise like two lists, and `nodes(p)`/`length(p)`
    /// read it as a path. Kept separate from `List` for exactly that reason.
    Path(Arc<Vec<Value>>),
    /// A VECTOR (Neo4j 2025.10): a fixed number of coordinates, every one of
    /// one coordinate type — see [`VectorValue`]. Not a LIST: it is not
    /// indexed or sliced, it equals only a vector of the same type, dimension
    /// and coordinates, it sorts after the paths, and `<` does not compare it.
    /// `toFloatList` / `toIntegerList` turn it into a list.
    Vector(Arc<VectorValue>),
    /// A MATRIX — Engram's, not Neo4j's: a passage's token vectors for late
    /// interaction (ColBERT), held compactly — see [`MatrixValue`]. Built by
    /// `engram.matrix(rows, dimension, codes)` and scored by `engram.maxsim`.
    Matrix(Arc<MatrixValue>),
    /// A SPARSE vector — Engram's, not Neo4j's: a learned sparse embedding
    /// (BGE-M3's lexical weights, SPLADE), term ids with weights — see
    /// [`SparseValue`]. Built by `engram.sparse`, scored by
    /// `engram.sparse.dot` and searched through a SPARSE index.
    Sparse(Arc<SparseValue>),
    /// A POINT, held here itself and behind nothing ([`crate::PointValue`]). It
    /// equals only a point of the same system at the same coordinates, sorts
    /// between the vectors and the temporals, and `<` does not compare it.
    Point(crate::PointValue),
    /// A map. BTreeMap so equality and rendering are order-independent —
    /// two maps with one content are one value.
    Map(BTreeMap<String, Value>),
    /// A node, materialised at bind time (labels and properties as of the
    /// read — the snapshot the driver would decode).
    Node {
        /// The node's id.
        id: u64,
        /// Its labels.
        labels: Vec<String>,
        /// Its properties.
        props: BTreeMap<String, Value>,
    },
    /// A calendar date: days since the epoch (proleptic Gregorian).
    Date(i64),
    /// Time of day with a fixed UTC offset.
    Time {
        /// Nanoseconds since midnight.
        nanos: i64,
        /// UTC offset in seconds.
        offset_seconds: i32,
    },
    /// Time of day, zoneless: nanoseconds since midnight.
    LocalTime(i64),
    /// An instant with a UTC offset (and possibly a CARRIED zone id — the
    /// zero-dep core has no tzdata, so a named zone is preserved, printed,
    /// and never silently resolved to a guessed offset).
    DateTime {
        /// Seconds since the epoch (UTC).
        epoch_seconds: i64,
        /// Sub-second nanoseconds.
        nanos: u32,
        /// UTC offset in seconds.
        offset_seconds: i32,
        /// The zone id, if the value carries one.
        zone: Option<String>,
    },
    /// A wall-clock datetime, zoneless.
    LocalDateTime {
        /// Seconds since the epoch, read as wall-clock.
        epoch_seconds: i64,
        /// Sub-second nanoseconds.
        nanos: u32,
    },
    /// A four-component duration — Bolt's shape exactly. A month is NOT a
    /// fixed number of days; collapsing components loses calendar arithmetic.
    Duration {
        /// Months.
        months: i64,
        /// Days.
        days: i64,
        /// Seconds.
        seconds: i64,
        /// Nanoseconds.
        nanos: i32,
    },
    /// A node or relationship read from ANOTHER namespace, by
    /// `CALL { USE NAMESPACE n … }` (federation, security milestone §7).
    ///
    /// Ids are per namespace, so the same id names different entities in two
    /// namespaces: a peer carries its source, compares equal only to a peer of
    /// the same source and id, and never to a local node. `value` is the
    /// `Node` or `Rel` as its own namespace materialised it, whole — nothing
    /// about it is ever read again from the graph a statement runs on.
    ///
    /// Or one in no graph at all, which `db.schema.visualization()` made up:
    /// its source is where no graph is ([`crate::made_up`]).
    Peer {
        /// The source's realm.
        realm: u32,
        /// The source's namespace.
        ns: u32,
        /// The node or relationship.
        value: Box<Value>,
    },
    /// A relationship, materialised at bind time.
    Rel {
        /// The relationship's id.
        id: u64,
        /// Source node id.
        src: u64,
        /// Destination node id.
        dst: u64,
        /// The type.
        rel_type: String,
        /// Its properties.
        props: BTreeMap<String, Value>,
    },
}

/// A VECTOR value's coordinates, held at their own width — the six
/// coordinate types Neo4j defines, in their `ORDER BY` order. Built by
/// `vector(value, dimension, coordinateType)`, read back from a vector
/// property, or decoded from a Bolt 6 `Vector`; never empty, and every float
/// finite.
#[derive(Debug, Clone, PartialEq)]
pub enum VectorValue {
    /// `INTEGER8`.
    I8(Vec<i8>),
    /// `INTEGER16`.
    I16(Vec<i16>),
    /// `INTEGER32`.
    I32(Vec<i32>),
    /// `INTEGER` (`INTEGER64`).
    I64(Vec<i64>),
    /// `FLOAT32`.
    F32(Vec<f32>),
    /// `FLOAT` (`FLOAT64`).
    F64(Vec<f64>),
}

impl VectorValue {
    /// The dimension.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            VectorValue::I8(v) => v.len(),
            VectorValue::I16(v) => v.len(),
            VectorValue::I32(v) => v.len(),
            VectorValue::I64(v) => v.len(),
            VectorValue::F32(v) => v.len(),
            VectorValue::F64(v) => v.len(),
        }
    }

    /// Whether it has no coordinates (never, once built).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The coordinate type as Neo4j names it: `INTEGER8`, `INTEGER16`,
    /// `INTEGER32`, `INTEGER`, `FLOAT32`, `FLOAT`.
    #[must_use]
    pub fn coordinate(&self) -> &'static str {
        match self {
            VectorValue::I8(_) => "INTEGER8",
            VectorValue::I16(_) => "INTEGER16",
            VectorValue::I32(_) => "INTEGER32",
            VectorValue::I64(_) => "INTEGER",
            VectorValue::F32(_) => "FLOAT32",
            VectorValue::F64(_) => "FLOAT",
        }
    }

    /// The coordinate type's place in `ORDER BY`: `INTEGER8` first,
    /// `FLOAT64` last.
    #[must_use]
    pub fn coordinate_rank(&self) -> u8 {
        match self {
            VectorValue::I8(_) => 0,
            VectorValue::I16(_) => 1,
            VectorValue::I32(_) => 2,
            VectorValue::I64(_) => 3,
            VectorValue::F32(_) => 4,
            VectorValue::F64(_) => 5,
        }
    }

    /// Whether the coordinates are integers.
    #[must_use]
    pub fn is_integer(&self) -> bool {
        self.coordinate_rank() < 4
    }

    /// The coordinates widened to `f64` (an `INTEGER` beyond 2^53 rounds, as
    /// `toFloat` rounds it).
    #[must_use]
    pub fn to_f64(&self) -> Vec<f64> {
        match self {
            VectorValue::I8(v) => v.iter().map(|x| f64::from(*x)).collect(),
            VectorValue::I16(v) => v.iter().map(|x| f64::from(*x)).collect(),
            VectorValue::I32(v) => v.iter().map(|x| f64::from(*x)).collect(),
            VectorValue::I64(v) => v.iter().map(|x| *x as f64).collect(),
            VectorValue::F32(v) => v.iter().map(|x| f64::from(*x)).collect(),
            VectorValue::F64(v) => v.clone(),
        }
    }

    /// The coordinates as values: INTEGERs for an integer vector, FLOATs
    /// for a float one — `toIntegerList` / `toFloatList` without conversion.
    #[must_use]
    pub fn to_values(&self) -> Vec<Value> {
        match self {
            VectorValue::I8(v) => v.iter().map(|x| Value::Int(i64::from(*x))).collect(),
            VectorValue::I16(v) => v.iter().map(|x| Value::Int(i64::from(*x))).collect(),
            VectorValue::I32(v) => v.iter().map(|x| Value::Int(i64::from(*x))).collect(),
            VectorValue::I64(v) => v.iter().map(|x| Value::Int(*x)).collect(),
            VectorValue::F32(v) => v.iter().map(|x| Value::Float(f64::from(*x))).collect(),
            VectorValue::F64(v) => v.iter().map(|x| Value::Float(*x)).collect(),
        }
    }

    /// Neo4j's string form: `vector([1, 2, 3], 3, INTEGER NOT NULL)`. A
    /// FLOAT32 coordinate prints as the shortest decimal that reads back as
    /// that `f32`, so `vector([1.05], 1, FLOAT32)` shows `1.05`.
    #[must_use]
    pub fn render(&self) -> String {
        let coords: Vec<String> = match self {
            VectorValue::I8(v) => v.iter().map(ToString::to_string).collect(),
            VectorValue::I16(v) => v.iter().map(ToString::to_string).collect(),
            VectorValue::I32(v) => v.iter().map(ToString::to_string).collect(),
            VectorValue::I64(v) => v.iter().map(ToString::to_string).collect(),
            VectorValue::F32(v) => v.iter().map(|x| format!("{x:?}")).collect(),
            VectorValue::F64(v) => v.iter().map(|x| format!("{x:?}")).collect(),
        };
        format!(
            "vector([{}], {}, {} NOT NULL)",
            coords.join(", "),
            self.len(),
            self.coordinate()
        )
    }

    /// Neo4j's order between two vectors: by coordinate type, then by
    /// dimension, then coordinate by coordinate.
    #[must_use]
    pub fn order(&self, other: &VectorValue) -> std::cmp::Ordering {
        self.coordinate_rank()
            .cmp(&other.coordinate_rank())
            .then(self.len().cmp(&other.len()))
            .then_with(|| match (self, other) {
                (VectorValue::I64(a), VectorValue::I64(b)) => a.cmp(b),
                _ => {
                    let (a, b) = (self.to_f64(), other.to_f64());
                    a.iter()
                        .zip(&b)
                        .map(|(x, y)| x.total_cmp(y))
                        .find(|o| o.is_ne())
                        .unwrap_or(std::cmp::Ordering::Equal)
                }
            })
    }
}

/// How a [`MatrixValue`] holds its rows.
#[derive(Debug, Clone, PartialEq)]
pub enum MatrixCodes {
    /// IEEE half floats, `rows × dim` of them: half the bytes of FLOAT32.
    F16(Vec<u16>),
    /// `int8` codes, one scale per ROW (a row is `scale × code`): a quarter.
    I8 {
        /// `rows × dim` codes.
        codes: Vec<i8>,
        /// One per row.
        scales: Vec<f32>,
    },
    /// One sign bit per coordinate, `dim.div_ceil(64)` words per row (spare
    /// bits zero): a thirty-second. A row reads as its unit sign vector.
    Bin(Vec<u64>),
}

/// A MATRIX value: `rows` vectors of one dimension — a passage's token
/// embeddings, which late interaction scores with MaxSim. Engram's own type
/// (Neo4j has none), so its functions are `engram.*`. Never empty, and
/// bounded: see [`MatrixValue::MAX_ROWS`], [`MatrixValue::MAX_DIM`] and
/// [`MatrixValue::MAX_BYTES`].
#[derive(Debug, Clone, PartialEq)]
pub struct MatrixValue {
    /// Vectors held.
    pub rows: usize,
    /// Their dimension.
    pub dim: usize,
    /// How they are held.
    pub codes: MatrixCodes,
}

/// IEEE 754 binary16 bits for `x`, rounded to nearest, ties to even; beyond
/// the half range an infinity.
#[must_use]
pub fn f32_to_f16(x: f32) -> u16 {
    let bits = x.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xFF) as i32;
    let mant = bits & 0x7F_FFFF;
    if exp == 0xFF {
        return sign | 0x7C00 | if mant != 0 { 0x200 } else { 0 };
    }
    let e = exp - 127 + 15;
    if e >= 0x1F {
        return sign | 0x7C00;
    }
    if e <= 0 {
        if e < -10 {
            return sign;
        }
        let m = mant | 0x80_0000;
        let shift = (14 - e) as u32;
        let half = 1u32 << (shift - 1);
        let rounded = m + half - 1 + ((m >> shift) & 1);
        return sign | (rounded >> shift) as u16;
    }
    let rounded = mant + 0xFFF + ((mant >> 13) & 1);
    let (mut e, mut m) = (e as u32, rounded);
    if m & 0x80_0000 != 0 {
        m = 0;
        e += 1;
        if e >= 0x1F {
            return sign | 0x7C00;
        }
    }
    sign | ((e << 10) as u16) | ((m >> 13) as u16)
}

/// The `f32` an IEEE 754 binary16 holds, exactly.
#[must_use]
pub fn f16_to_f32(h: u16) -> f32 {
    let sign = u32::from(h & 0x8000) << 16;
    let exp = u32::from((h >> 10) & 0x1F);
    let mant = u32::from(h & 0x3FF);
    let bits = if exp == 0 {
        if mant == 0 {
            sign
        } else {
            // Subnormal: shift the leading one into the implicit bit.
            let mut k = 0u32;
            let mut m = mant;
            while m & 0x400 == 0 {
                m <<= 1;
                k += 1;
            }
            sign | ((113 - k) << 23) | ((m & 0x3FF) << 13)
        }
    } else if exp == 0x1F {
        sign | 0x7F80_0000 | (mant << 13)
    } else {
        sign | ((exp + 127 - 15) << 23) | (mant << 13)
    };
    f32::from_bits(bits)
}

impl MatrixValue {
    /// The most rows (tokens) a matrix holds.
    pub const MAX_ROWS: usize = 2_048;
    /// The largest dimension.
    pub const MAX_DIM: usize = 1_024;
    /// The largest payload, in bytes.
    pub const MAX_BYTES: usize = 4 << 20;

    /// A matrix of `rows`, each `dim` finite numbers, held as `kind`
    /// (`FLOAT16`, `INTEGER8` or `BINARY`). Refused, with the reason, when a
    /// row has another length, a number is not finite (or overflows a half
    /// float), or a limit is passed.
    pub fn from_rows(rows: &[Vec<f64>], dim: usize, kind: &str) -> Result<MatrixValue, String> {
        if rows.is_empty() {
            return Err("a matrix has at least one row".into());
        }
        if rows.len() > Self::MAX_ROWS {
            return Err(format!("{} rows is more than {}", rows.len(), Self::MAX_ROWS));
        }
        if dim == 0 || dim > Self::MAX_DIM {
            return Err(format!("the dimension must be from 1 to {}, got {dim}", Self::MAX_DIM));
        }
        for (i, r) in rows.iter().enumerate() {
            if r.len() != dim {
                return Err(format!("row {i} has {} coordinates, but the dimension is {dim}", r.len()));
            }
            if let Some(x) = r.iter().find(|x| !x.is_finite()) {
                return Err(format!("row {i} holds {x}, not a finite number"));
            }
        }
        let codes = match kind {
            "FLOAT16" => {
                let mut out = Vec::with_capacity(rows.len() * dim);
                for (i, r) in rows.iter().enumerate() {
                    for x in r {
                        let h = f32_to_f16(*x as f32);
                        if h & 0x7C00 == 0x7C00 {
                            return Err(format!("row {i} holds {x}, beyond the FLOAT16 range"));
                        }
                        out.push(h);
                    }
                }
                MatrixCodes::F16(out)
            }
            "INTEGER8" | "INT8" => {
                let mut codes = Vec::with_capacity(rows.len() * dim);
                let mut scales = Vec::with_capacity(rows.len());
                for r in rows {
                    let max = r.iter().fold(0f64, |m, x| m.max(x.abs()));
                    let scale = if max == 0.0 { 1.0 } else { max / 127.0 };
                    for x in r {
                        codes.push((x / scale).round().clamp(-127.0, 127.0) as i8);
                    }
                    scales.push(scale as f32);
                }
                MatrixCodes::I8 { codes, scales }
            }
            "BINARY" => {
                let words = dim.div_ceil(64);
                let mut bits = vec![0u64; rows.len() * words];
                for (i, r) in rows.iter().enumerate() {
                    for (j, x) in r.iter().enumerate() {
                        if *x > 0.0 {
                            bits[i * words + j / 64] |= 1 << (j % 64);
                        }
                    }
                }
                MatrixCodes::Bin(bits)
            }
            other => {
                return Err(format!(
                    "`{other}` is not a matrix code type (FLOAT16, INTEGER8 or BINARY)"
                ));
            }
        };
        let m = MatrixValue {
            rows: rows.len(),
            dim,
            codes,
        };
        if m.payload_bytes() > Self::MAX_BYTES {
            return Err(format!(
                "{} bytes is more than a matrix holds ({})",
                m.payload_bytes(),
                Self::MAX_BYTES
            ));
        }
        Ok(m)
    }

    /// The code type's name: `FLOAT16`, `INTEGER8` or `BINARY`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self.codes {
            MatrixCodes::F16(_) => "FLOAT16",
            MatrixCodes::I8 { .. } => "INTEGER8",
            MatrixCodes::Bin(_) => "BINARY",
        }
    }

    /// The code type's place in an ordering.
    #[must_use]
    pub fn kind_rank(&self) -> u8 {
        match self.codes {
            MatrixCodes::Bin(_) => 0,
            MatrixCodes::I8 { .. } => 1,
            MatrixCodes::F16(_) => 2,
        }
    }

    /// Bytes the codes take (without the frame).
    #[must_use]
    pub fn payload_bytes(&self) -> usize {
        match &self.codes {
            MatrixCodes::F16(v) => v.len() * 2,
            MatrixCodes::I8 { codes, scales } => codes.len() + scales.len() * 4,
            MatrixCodes::Bin(v) => v.len() * 8,
        }
    }

    /// Row `i`, decoded: the half floats, `scale × code`, or the unit sign
    /// vector.
    #[must_use]
    pub fn row(&self, i: usize) -> Vec<f32> {
        let d = self.dim;
        match &self.codes {
            MatrixCodes::F16(v) => v[i * d..(i + 1) * d].iter().map(|h| f16_to_f32(*h)).collect(),
            MatrixCodes::I8 { codes, scales } => codes[i * d..(i + 1) * d]
                .iter()
                .map(|c| scales[i] * f32::from(*c))
                .collect(),
            MatrixCodes::Bin(v) => {
                let words = d.div_ceil(64);
                let unit = 1.0 / (d as f32).sqrt();
                (0..d)
                    .map(|j| if v[i * words + j / 64] >> (j % 64) & 1 == 1 { unit } else { -unit })
                    .collect()
            }
        }
    }

    /// Every row, decoded.
    #[must_use]
    pub fn rows_f32(&self) -> Vec<Vec<f32>> {
        (0..self.rows).map(|i| self.row(i)).collect()
    }

    /// `engram.matrix(<rows> × <dim>, <codes>)` — a matrix is not printed in
    /// full: a passage's is thousands of numbers.
    #[must_use]
    pub fn render(&self) -> String {
        format!("engram.matrix({} x {}, {})", self.rows, self.dim, self.kind())
    }

    /// Its order against another: by code type, rows, dimension, then row by
    /// row, coordinate by coordinate.
    #[must_use]
    pub fn order(&self, other: &MatrixValue) -> std::cmp::Ordering {
        self.kind_rank()
            .cmp(&other.kind_rank())
            .then(self.rows.cmp(&other.rows))
            .then(self.dim.cmp(&other.dim))
            .then_with(|| {
                for i in 0..self.rows {
                    let (a, b) = (self.row(i), other.row(i));
                    for (x, y) in a.iter().zip(&b) {
                        let o = x.total_cmp(y);
                        if o.is_ne() {
                            return o;
                        }
                    }
                }
                std::cmp::Ordering::Equal
            })
    }
}

/// A SPARSE value: term ids, ascending and unique, each with a non-zero
/// finite weight — the shape a learned sparse model emits. May be empty (a
/// text with no terms).
#[derive(Debug, Clone, PartialEq)]
pub struct SparseValue {
    /// Term ids, ascending.
    pub terms: Vec<u32>,
    /// One weight per term.
    pub weights: Vec<f32>,
}

impl SparseValue {
    /// The most terms a sparse value holds.
    pub const MAX_TERMS: usize = 16_384;

    /// A sparse value from `(term, weight)` pairs in any order: zero weights
    /// dropped; a repeated term, a non-finite weight or too many terms
    /// refused, with the reason.
    pub fn from_pairs(mut pairs: Vec<(u32, f64)>) -> Result<SparseValue, String> {
        pairs.sort_by_key(|p| p.0);
        let mut terms = Vec::with_capacity(pairs.len());
        let mut weights = Vec::with_capacity(pairs.len());
        for (t, w) in pairs {
            if !w.is_finite() {
                return Err(format!("term {t} has the weight {w}, not a finite number"));
            }
            if terms.last() == Some(&t) {
                return Err(format!("term {t} is given twice"));
            }
            let w = w as f32;
            if w == 0.0 {
                continue;
            }
            if !w.is_finite() {
                return Err(format!("term {t}'s weight is beyond the FLOAT32 range"));
            }
            terms.push(t);
            weights.push(w);
        }
        if terms.len() > Self::MAX_TERMS {
            return Err(format!("{} terms is more than {}", terms.len(), Self::MAX_TERMS));
        }
        Ok(SparseValue { terms, weights })
    }

    /// Terms held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.terms.len()
    }

    /// Whether it holds no term.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    /// The dot product: Σ over shared terms of the two weights.
    #[must_use]
    pub fn dot(&self, other: &SparseValue) -> f64 {
        let (mut i, mut j, mut s) = (0, 0, 0f64);
        while i < self.terms.len() && j < other.terms.len() {
            match self.terms[i].cmp(&other.terms[j]) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    s += f64::from(self.weights[i]) * f64::from(other.weights[j]);
                    i += 1;
                    j += 1;
                }
            }
        }
        s
    }

    /// `{term: weight}`, the terms as decimal strings — BGE-M3's own form.
    #[must_use]
    pub fn to_map(&self) -> Value {
        Value::Map(
            self.terms
                .iter()
                .zip(&self.weights)
                .map(|(t, w)| (t.to_string(), Value::Float(f64::from(*w))))
                .collect(),
        )
    }

    /// `engram.sparse(<n> terms)`.
    #[must_use]
    pub fn render(&self) -> String {
        format!("engram.sparse({} terms)", self.len())
    }

    /// Its order against another: by length, then term by term, then
    /// weight by weight.
    #[must_use]
    pub fn order(&self, other: &SparseValue) -> std::cmp::Ordering {
        self.len()
            .cmp(&other.len())
            .then_with(|| self.terms.cmp(&other.terms))
            .then_with(|| {
                self.weights
                    .iter()
                    .zip(&other.weights)
                    .map(|(a, b)| a.total_cmp(b))
                    .find(|o| o.is_ne())
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    }
}

/// ColBERT's MaxSim of `query` against `doc`: for every query row, the best
/// dot product with any document row, summed. Rows are compared as given —
/// late-interaction models emit unit token vectors, so a dot product is a
/// cosine. A document held as sign bits is compared as its unit sign
/// vectors, the query keeping its magnitudes.
#[must_use]
pub fn maxsim(query: &[Vec<f32>], doc: &[Vec<f32>]) -> f64 {
    let mut total = 0f64;
    for q in query {
        let mut best = f32::NEG_INFINITY;
        for d in doc {
            let s: f32 = q.iter().zip(d).map(|(a, b)| a * b).sum();
            if s > best {
                best = s;
            }
        }
        total += f64::from(best);
    }
    total
}

/// Three-valued truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Truth {
    /// Definitely true.
    True,
    /// Definitely false.
    False,
    /// Cannot be known — null's shadow. An `Unknown` in a filter fails
    /// CLOSED (the row does not pass), which is the property the corpus
    /// leans on.
    Unknown,
}

impl Truth {
    /// Three-valued AND: false dominates, then unknown.
    pub fn and(self, other: Truth) -> Truth {
        match (self, other) {
            (Truth::False, _) | (_, Truth::False) => Truth::False,
            (Truth::Unknown, _) | (_, Truth::Unknown) => Truth::Unknown,
            _ => Truth::True,
        }
    }

    /// Three-valued OR: true dominates, then unknown.
    pub fn or(self, other: Truth) -> Truth {
        match (self, other) {
            (Truth::True, _) | (_, Truth::True) => Truth::True,
            (Truth::Unknown, _) | (_, Truth::Unknown) => Truth::Unknown,
            _ => Truth::False,
        }
    }

    /// Three-valued XOR: any unknown poisons.
    pub fn xor(self, other: Truth) -> Truth {
        match (self, other) {
            (Truth::Unknown, _) | (_, Truth::Unknown) => Truth::Unknown,
            (a, b) => {
                if (a == Truth::True) != (b == Truth::True) {
                    Truth::True
                } else {
                    Truth::False
                }
            }
        }
    }

    /// Back to a value: `Unknown` is null, not false — a filter collapses it,
    /// an expression must not.
    pub fn to_value(self) -> Value {
        match self {
            Truth::True => Value::Bool(true),
            Truth::False => Value::Bool(false),
            Truth::Unknown => Value::Null,
        }
    }
}

/// The bytes a map's entries hold: each entry's key, its node in the tree
/// (sized as a key and a value inline), and what its value holds on the
/// heap.
fn map_heap_bytes(m: &BTreeMap<String, Value>) -> usize {
    m.iter()
        .map(|(k, v)| k.capacity() + std::mem::size_of::<(String, Value)>() + v.heap_bytes())
        .sum()
}

impl Value {
    /// What this value holds on the heap, in bytes, beside its own inline
    /// size: an estimate from its layout, the engine's statement meter's
    /// measure of what a statement materialises (ledger L-2056). A list
    /// shared between rows is counted wherever it is held, which runs toward
    /// counting too much, the safe direction for a bound.
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        let inline = std::mem::size_of::<Value>();
        match self {
            Value::Str(s) => s.capacity(),
            Value::List(items) | Value::Path(items) => {
                items.len() * inline + items.iter().map(Value::heap_bytes).sum::<usize>()
            }
            Value::Vector(v) => {
                let width = match v.as_ref() {
                    VectorValue::I8(_) => 1,
                    VectorValue::I16(_) => 2,
                    VectorValue::I32(_) | VectorValue::F32(_) => 4,
                    VectorValue::I64(_) | VectorValue::F64(_) => 8,
                };
                v.len() * width
            }
            Value::Matrix(m) => m.payload_bytes(),
            Value::Sparse(s) => s.len() * 8,
            Value::Map(m) => map_heap_bytes(m),
            Value::Node { labels, props, .. } => {
                labels.iter().map(|l| l.capacity() + std::mem::size_of::<String>()).sum::<usize>() + map_heap_bytes(props)
            }
            Value::Rel { rel_type, props, .. } => rel_type.capacity() + map_heap_bytes(props),
            Value::Peer { value, .. } => inline + value.heap_bytes(),
            Value::DateTime { zone: Some(z), .. } => z.capacity(),
            _ => 0,
        }
    }

    /// Equality in the three-valued domain.
    ///
    /// null against anything is Unknown; an int and a float compare
    /// exactly ([`Value::int_against_float`]); values of incomparable TYPES
    /// are simply not equal (a
    /// definite false — openCypher's `1 = 'a'` is false, not null); lists and
    /// maps compare element-wise and any Unknown inside poisons.
    pub fn eq3(&self, other: &Value) -> Truth {
        use Value::*;
        match (self, other) {
            (Null, _) | (_, Null) => Truth::Unknown,
            (Bool(a), Bool(b)) => Truth::from_bool(a == b),
            (Int(a), Int(b)) => Truth::from_bool(a == b),
            (Float(a), Float(b)) => Truth::from_bool(a == b),
            (Int(a), Float(b)) | (Float(b), Int(a)) => {
                Truth::from_bool(Value::int_against_float(*a, *b) == Some(std::cmp::Ordering::Equal))
            }
            (Str(a), Str(b)) => Truth::from_bool(a == b),
            // Same coordinate type, same dimension, same coordinates: a
            // VECTOR<INTEGER8> never equals a VECTOR<INTEGER> of the same
            // numbers, and a vector never equals a list.
            (Vector(a), Vector(b)) => Truth::from_bool(a == b),
            (Matrix(a), Matrix(b)) => Truth::from_bool(a == b),
            (Sparse(a), Sparse(b)) => Truth::from_bool(a == b),
            (Point(a), Point(b)) => Truth::from_bool(a == b),
            (List(a), List(b)) => {
                if a.len() != b.len() {
                    return Truth::False;
                }
                let mut acc = Truth::True;
                for (x, y) in a.iter().zip(b.iter()) {
                    acc = acc.and(x.eq3(y));
                    if acc == Truth::False {
                        return Truth::False;
                    }
                }
                acc
            }
            // Graph entities compare by IDENTITY — two reads of one node
            // are equal even if properties changed between them (Neo4j's
            // semantics, and the one MERGE dedup relies on).
            (Node { id: a, .. }, Node { id: b, .. }) => Truth::from_bool(a == b),
            (Date(a), Date(b)) => Truth::from_bool(a == b),
            (LocalTime(a), LocalTime(b)) => Truth::from_bool(a == b),
            // A ZONED TIME AND A ZONED DATETIME ARE EQUAL BY EVERY FIELD
            // (ledger L-2254), as Neo4j 5.26 holds them: one instant under
            // two offsets is two values (`datetime('..T00:00:00Z') =
            // datetime('..T01:00:00+01:00')` is false there, and was true
            // here), and so is one offset with and without a zone's name.
            // IN, list equality, DISTINCT and a grouping key agree.
            (
                Time {
                    nanos: a,
                    offset_seconds: oa,
                },
                Time {
                    nanos: b,
                    offset_seconds: ob,
                },
            ) => Truth::from_bool((a, oa) == (b, ob)),
            (
                DateTime {
                    epoch_seconds: sa,
                    nanos: na,
                    offset_seconds: oa,
                    zone: za,
                },
                DateTime {
                    epoch_seconds: sb,
                    nanos: nb,
                    offset_seconds: ob,
                    zone: zb,
                },
            ) => Truth::from_bool((sa, na, oa, za) == (sb, nb, ob, zb)),
            (
                LocalDateTime {
                    epoch_seconds: sa,
                    nanos: na,
                },
                LocalDateTime {
                    epoch_seconds: sb,
                    nanos: nb,
                },
            ) => Truth::from_bool((sa, na) == (sb, nb)),
            // Durations compare COMPONENTWISE: P1M is not P30D.
            (
                Duration {
                    months: ma,
                    days: da,
                    seconds: sa,
                    nanos: na,
                },
                Duration {
                    months: mb,
                    days: db,
                    seconds: sb,
                    nanos: nb,
                },
            ) => Truth::from_bool((ma, da, sa, na) == (mb, db, sb, nb)),
            (Rel { id: a, .. }, Rel { id: b, .. }) => Truth::from_bool(a == b),
            // A peer is its source and its identity there: equal only to a
            // peer of the same source, and never to a local entity — which is
            // what makes colliding ids across namespaces distinct.
            (
                Peer {
                    realm: ra,
                    ns: na,
                    value: a,
                },
                Peer {
                    realm: rb,
                    ns: nb,
                    value: b,
                },
            ) => {
                if (ra, na) != (rb, nb) {
                    return Truth::False;
                }
                a.eq3(b)
            }
            // Two PATHS are equal iff their trails match element-wise (nodes and
            // rels by identity). A path vs a non-path falls through to `False`
            // below — a path is a distinct type, never equal to a plain list.
            (Path(a), Path(b)) => {
                if a.len() != b.len() {
                    return Truth::False;
                }
                let mut acc = Truth::True;
                for (x, y) in a.iter().zip(b.iter()) {
                    acc = acc.and(x.eq3(y));
                    if acc == Truth::False {
                        return Truth::False;
                    }
                }
                acc
            }
            (Map(a), Map(b)) => {
                if a.len() != b.len() || !a.keys().eq(b.keys()) {
                    return Truth::False;
                }
                let mut acc = Truth::True;
                for (k, x) in a {
                    acc = acc.and(x.eq3(&b[k]));
                    if acc == Truth::False {
                        return Truth::False;
                    }
                }
                acc
            }
            _ => Truth::False,
        }
    }

    /// THE ORDER OF TWO NUMBERS FOR SORTING (ledger L-2263): what ORDER BY,
    /// `min`, `max` and the percentiles order numbers by. `None` unless
    /// both are numbers.
    ///
    /// A TOTAL order, which `<` is not. By [`Value::lt3`] a NaN is neither
    /// below nor above anything, and an integer meets a float as two
    /// doubles, so past 2^53 a float ties two integers that do not tie each
    /// other. A sort handed such a comparator answers in no order at all,
    /// and the standard sort panics on it.
    ///
    /// The order is Neo4j's, measured: a NaN is the greatest number and
    /// every NaN is alike; an integer against a float is compared EXACTLY
    /// (`9007199254740992.0` ties the integer 2^53 and is below 2^53 + 1);
    /// `-0.0` is below `0.0` and below the integer `0`, and those two tie.
    #[must_use]
    pub fn number_order(&self, other: &Value) -> Option<std::cmp::Ordering> {
        use std::cmp::Ordering;
        fn floats(a: f64, b: f64) -> Ordering {
            match (a.is_nan(), b.is_nan()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => a.total_cmp(&b),
            }
        }
        // An integer against a float, with no rounding of the integer.
        fn int_float(i: i64, f: f64) -> Ordering {
            // 2^63 is above every integer, and its negation is the least.
            const TWO_63: f64 = 9_223_372_036_854_775_808.0;
            if f.is_nan() || f >= TWO_63 {
                return Ordering::Less;
            }
            if f < -TWO_63 {
                return Ordering::Greater;
            }
            // The float's whole part is an integer in range, exactly.
            let whole = f.trunc();
            i.cmp(&(whole as i64)).then_with(|| {
                if f > whole {
                    Ordering::Less
                } else if f < whole || (i == 0 && f.is_sign_negative()) {
                    // A fraction below its whole part, or the negative zero.
                    Ordering::Greater
                } else {
                    Ordering::Equal
                }
            })
        }
        Some(match (self, other) {
            (Value::Int(a), Value::Int(b)) => a.cmp(b),
            (Value::Float(a), Value::Float(b)) => floats(*a, *b),
            (Value::Int(a), Value::Float(b)) => int_float(*a, *b),
            (Value::Float(a), Value::Int(b)) => int_float(*b, *a).reverse(),
            _ => return None,
        })
    }

    /// An integer against a float, for `=`, `<` and their kin, as Neo4j
    /// 5.26.33 compares them (ledger L-2314): EXACTLY, never by rounding the
    /// integer to the float nearest it, which past 2^53 made
    /// `9007199254740993 = 9007199254740992.0` true. An integral float is
    /// taken as the integer it is, saturating at the ends of the integers as
    /// Neo4j's cast does (2^63 is 2^63 - 1 there, so
    /// `9223372036854775807 = 9223372036854775807.0` is true), and is above
    /// or below every integer past them; any other float is compared as a
    /// float, which no rounding of the integer can upset, its magnitude
    /// being under 2^52. The zeroes are one number. `None` for a NaN, which
    /// equals nothing and orders against nothing.
    #[must_use]
    pub fn int_against_float(i: i64, f: f64) -> Option<std::cmp::Ordering> {
        use std::cmp::Ordering;
        if f.is_nan() {
            return None;
        }
        // i64::MAX as a float is 2^63: past it, and below -2^63, the float
        // is beyond every integer; an infinity is too.
        if f > i64::MAX as f64 {
            return Some(Ordering::Less);
        }
        if f < i64::MIN as f64 {
            return Some(Ordering::Greater);
        }
        if f == f.trunc() {
            return Some(i.cmp(&(f as i64)));
        }
        // No NaN here, and no zero: a total order, as every comparator is.
        Some((i as f64).total_cmp(&f))
    }

    /// Ordering comparison (`<`): null → Unknown, numbers cross-compare,
    /// strings compare lexically, INCOMPARABLE TYPES → Unknown (openCypher:
    /// `1 < 'a'` is null, unlike `=`).
    pub fn lt3(&self, other: &Value) -> Truth {
        use Value::*;
        match (self, other) {
            (Null, _) | (_, Null) => Truth::Unknown,
            (Int(a), Int(b)) => Truth::from_bool(a < b),
            (Float(a), Float(b)) => Truth::from_bool(a < b),
            (Int(a), Float(b)) => Truth::from_bool(Value::int_against_float(*a, *b) == Some(std::cmp::Ordering::Less)),
            (Float(a), Int(b)) => {
                Truth::from_bool(Value::int_against_float(*b, *a) == Some(std::cmp::Ordering::Greater))
            }
            (Str(a), Str(b)) => Truth::from_bool(a < b),
            (Bool(a), Bool(b)) => Truth::from_bool(!a & b),
            (Date(a), Date(b)) => Truth::from_bool(a < b),
            (LocalTime(a), LocalTime(b)) => Truth::from_bool(a < b),
            // THE ORDER OF ZONED TIMES AND ZONED DATETIMES IS TOTAL, and
            // Neo4j's, measured (ledger L-2254): a time by its UTC time and
            // then its offset; a datetime by its instant, then the smaller
            // offset, then a bare offset before a named zone, then the zones
            // by their names (`None` orders before `Some`, and two names as
            // strings). Two that are not equal are ordered, so `<=` and `>=`
            // are no longer both true of one instant under two offsets, and
            // ORDER BY, min and max, which sort by this, are stable.
            (
                Time {
                    nanos: a,
                    offset_seconds: oa,
                },
                Time {
                    nanos: b,
                    offset_seconds: ob,
                },
            ) => {
                // Wider than either, for a time a caller made of any number.
                let utc = |nanos: i64, offset: i32| i128::from(nanos) - i128::from(offset) * 1_000_000_000;
                Truth::from_bool((utc(*a, *oa), oa) < (utc(*b, *ob), ob))
            }
            (
                DateTime {
                    epoch_seconds: sa,
                    nanos: na,
                    offset_seconds: oa,
                    zone: za,
                },
                DateTime {
                    epoch_seconds: sb,
                    nanos: nb,
                    offset_seconds: ob,
                    zone: zb,
                },
            ) => Truth::from_bool((sa, na, oa, za) < (sb, nb, ob, zb)),
            (
                LocalDateTime {
                    epoch_seconds: sa,
                    nanos: na,
                },
                LocalDateTime {
                    epoch_seconds: sb,
                    nanos: nb,
                },
            ) => Truth::from_bool((sa, na) < (sb, nb)),
            // Durations are NOT orderable (P1M vs P30D has no answer).
            (Duration { .. }, Duration { .. }) => Truth::Unknown,
            // Lists compare lexicographically under three-valued logic: walk the
            // common prefix; a definitive element `<`/`>` decides the whole, an
            // element that is `null`/incomparable makes the whole Unknown, and an
            // all-equal prefix defers to the shorter list being the lesser.
            (List(a), List(b)) => {
                for (x, y) in a.iter().zip(b.iter()) {
                    match (x.lt3(y), y.lt3(x)) {
                        (Truth::True, _) => return Truth::True,
                        (_, Truth::True) => return Truth::False,
                        (Truth::False, Truth::False) => continue,
                        _ => return Truth::Unknown,
                    }
                }
                Truth::from_bool(a.len() < b.len())
            }
            _ => Truth::Unknown,
        }
    }

    /// The value as a filter predicate: true passes, false and NULL do not,
    /// and a non-boolean is a type refusal handled by the caller.
    pub fn truth(&self) -> Option<Truth> {
        match self {
            Value::Null => Some(Truth::Unknown),
            Value::Bool(true) => Some(Truth::True),
            Value::Bool(false) => Some(Truth::False),
            _ => None,
        }
    }

    /// A short type name for error messages.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Int(_) => "integer",
            Value::Float(_) => "float",
            Value::Str(_) => "string",
            Value::List(_) => "list",
            Value::Path(_) => "path",
            Value::Vector(_) => "vector",
            Value::Matrix(_) => "matrix",
            Value::Sparse(_) => "sparse",
            Value::Point(_) => "point",
            Value::Map(_) => "map",
            Value::Node { .. } => "node",
            Value::Rel { .. } => "relationship",
            Value::Peer { value, .. } => value.type_name(),
            Value::Date(_) => "date",
            Value::Time { .. } => "time",
            Value::LocalTime(_) => "localtime",
            Value::DateTime { .. } => "datetime",
            Value::LocalDateTime { .. } => "localdatetime",
            Value::Duration { .. } => "duration",
        }
    }
}

impl Truth {
    fn from_bool(b: bool) -> Truth {
        if b { Truth::True } else { Truth::False }
    }
}

/// Three-valued NOT: unknown stays unknown. The std trait so `.not()` and
/// `!t` are one operation and clippy cannot mistake it for a shadow.
impl std::ops::Not for Truth {
    type Output = Truth;

    fn not(self) -> Truth {
        match self {
            Truth::True => Truth::False,
            Truth::False => Truth::True,
            Truth::Unknown => Truth::Unknown,
        }
    }
}
