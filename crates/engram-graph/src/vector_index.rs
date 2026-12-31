//! Vector indexes as DERIVED STRUCTURES — the remediation plan's D3.
//!
//! A vector index is a cache of two sources: the indexed label's MEMBERSHIP
//! and the embedding PROPERTY's values. It now follows the rule every other
//! derived structure follows (`derived.rs`): a published snapshot per index,
//! caught up in O(delta) from those two sources' change logs, rebuilt only
//! when a log can no longer cover it, and published monotonically through a
//! `Slot` so a slow builder can never overwrite a newer catch-up.
//!
//! # What this replaced, and why
//!
//! The index used to be a per-name cache fed by a WRITE HOOK: every write to
//! a node carrying the index's label queued the node for re-embedding,
//! whether or not the embedding had changed, so a `SET n.hits = n.hits + 1`
//! re-queued a vector. Past 4,096 queued ids the next query rebuilt the whole
//! index on the reader's thread. The hook also had to be mirrored inside
//! transactions (`TxnTouched::vectors`). The change logs already carry exactly
//! what matters (a write to THIS property, a node joining or leaving THIS
//! label), stamped with the commit clock, for committed writes only.
//!
//! # The snapshot
//!
//! An immutable BASE (ids in ascending order, their vectors, and an HNSW over
//! them when the population is past the exact crossover) and, over it, the
//! changes since the base was built: DEAD base ids (deleted, left the label,
//! or re-embedded) and a DELTA of live vectors the base does not hold. A
//! catch-up clones only the dead set and the delta, never the base, so it is
//! O(pending), not O(index) — the "catch-up by copy" defect `derived.rs`
//! names. Past a threshold the pending changes are FOLDED into a new base.
//!
//! This is the Lucene/LSM segment shape: an approximate search over the
//! base, an exact scan over the small delta, and the two merged.
//!
//! # Scores
//!
//! Vectors are held as `f32`, which is what the search compares, and every
//! candidate is RESCORED exactly from the stored value before it is ranked,
//! so the arm that found a node never shows in its score, and a score is the
//! number `vector.similarity.*` gives for the same pair. Candidates are
//! oversampled ([`VECTOR_OVERSAMPLE`]) so that `f32` rounding near the k-th
//! place cannot drop a row the exact ranking keeps.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::Value;
use engram_observe::{counted, sometimes};
use engram_store::{PropertyId, Record};

use crate::derived::{ChangeLog, Slot, Snapshot, slot_in};
use crate::hnsw::{Hnsw, Vectors};
use crate::schema::{Quantization, Similarity, VectorConfig};
use crate::{Graph, GraphError, LABEL_LOG_CAP};

/// Pending changes a snapshot carries over its base before a query folds
/// them into a new one: at least this many ...
pub(crate) const VECTOR_FOLD_MIN: usize = 4_096;
/// ... or this fraction of the base, whichever is larger. A delta is scanned
/// exactly on every query, so this bounds what that costs relative to the
/// base's own search.
pub(crate) const VECTOR_FOLD_FRACTION: f64 = 0.25;
/// Candidates rescored exactly per result asked for.
pub(crate) const VECTOR_OVERSAMPLE: usize = 2;
/// Two stored vectors closer than this in every component are the same
/// vector to the index (re-normalising a unit vector moves it by about one
/// `f32` unit). An unchanged embedding written again is not a change.
const SAME_VECTOR_EPS: f32 = 1e-6;
/// Vector index slots kept: one per index, per queried dimension.
pub(crate) const VECTOR_CACHE_MAX: usize = 64;

/// How many of a label's members the startup warm reads looking for a stored
/// vector, to learn the dimension of an index that declared none.
const VECTOR_WARM_SAMPLE: usize = 1_000;

/// A vector index's build reads its labels' members, each record once, where
/// they are at most one in this many of the partition's nodes (ledger
/// L-2224); past it, it scans its columns over the partition, as it did.
pub(crate) const VECTOR_GATHER_SHARE: u64 = 4;

/// Members a build that reads them gathers between two looks at its stops
/// and its room.
const VECTOR_GATHER_LOOK_ROWS: usize = 1_024;

/// `(index name, digest of its definition, dimension, property token, label
/// token)`. The definition is in the key so an index dropped and recreated
/// under the same name, over another label or with other options, can never
/// be answered from the old one's snapshot. The two tokens are there for the
/// log PRUNERS: a vector slot is a consumer of both logs, and a pruner that
/// cannot see a consumer strands it (see `Graph::vector_log_floor`).
pub(crate) type VectorKey = (String, u64, usize, u32, Vec<u32>);
pub(crate) type VectorCache = BTreeMap<VectorKey, Arc<Slot<VectorSnapshot>>>;

/// A vector as the index holds it: unit-scaled for cosine, so a dot product
/// is the cosine; as written for euclidean and dot. `None` when the index
/// cannot hold it: a zero vector has no direction for cosine, and a
/// non-finite component has no position for any.
pub(crate) fn prepared(v: &[f64], similarity: Similarity) -> Option<Vec<f32>> {
    if v.iter().any(|x| !x.is_finite()) {
        return None;
    }
    match similarity {
        Similarity::Cosine => {
            let norm = v.iter().map(|x| x * x).sum::<f64>().sqrt();
            (norm > 0.0).then(|| v.iter().map(|x| (x / norm) as f32).collect())
        }
        Similarity::Euclidean | Similarity::Dot => Some(v.iter().map(|x| *x as f32).collect()),
    }
}

/// The approximate score the search ranks by: the cosine of two unit
/// vectors, the inner product, or the negated squared distance. Higher is
/// better for all three.
fn approx(similarity: Similarity, v: &[f32], q: &[f32]) -> f32 {
    match similarity {
        Similarity::Cosine | Similarity::Dot => engram_store::vector::dot_f32(v, q),
        Similarity::Euclidean => -engram_store::vector::sq_dist_f32(v, q),
    }
}

fn same_vector(a: &[f32], b: &[f32]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| (x - y).abs() <= SAME_VECTOR_EPS)
}

/// The operators a filtered search applies inside the index; declared with
/// the SEARCH clause that spells them.
pub use engram_cypher::FilterOp;

/// One predicate of a filtered vector search: `n.<prop> <op> <operand>`.
#[derive(Debug, Clone, PartialEq)]
pub struct VectorFilter {
    /// A property the index declared with `WITH [...]`.
    pub prop: String,
    /// The comparison.
    pub op: FilterOp,
    /// The value compared against (a list for `IN`).
    pub operand: Value,
}

/// What a vector search may answer beyond what the index holds — the
/// public form: rows passing ANY of `any_of`'s conjunctions (none: every
/// row), and, when `ids` is given, only those nodes. A plain `filter` is one
/// conjunction; several are Engram's disjunctive (DNF) filter; `ids` ranks a
/// caller's candidate set by the index's metric (an application's exact arm
/// over nodes it has already matched).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VectorRestriction {
    /// Disjuncts, each a conjunction of predicates on `WITH` properties.
    pub any_of: Vec<Vec<VectorFilter>>,
    /// The only node ids that may be answered, when given.
    pub ids: Option<Vec<u64>>,
    /// How hard the search looks. It restricts nothing.
    pub look: crate::search_effort::Look,
}

impl VectorRestriction {
    /// One conjunction, or no restriction for none.
    #[must_use]
    pub fn of(filters: &[VectorFilter]) -> VectorRestriction {
        VectorRestriction {
            any_of: if filters.is_empty() {
                Vec::new()
            } else {
                vec![filters.to_vec()]
            },
            ids: None,
            look: crate::search_effort::Look::default(),
        }
    }
}

/// [`VectorRestriction`] resolved against an index: each predicate on its
/// filter column.
#[derive(Debug, Clone, Default)]
pub(crate) struct Restrict {
    pub(crate) any_of: Vec<Vec<(usize, FilterOp, Value)>>,
    pub(crate) ids: Option<BTreeSet<u64>>,
    pub(crate) look: crate::search_effort::Look,
}

impl Restrict {
    /// Whether nothing is restricted.
    pub(crate) fn is_open(&self) -> bool {
        self.any_of.is_empty() && self.ids.is_none()
    }

    /// Whether row `id`, whose filter column `c` holds `value(c)`, may be
    /// answered: one of the ids when they are given, and passing some
    /// conjunction when there are any.
    pub(crate) fn admits<'v>(&self, id: u64, value: impl Fn(usize) -> Option<&'v Value>) -> bool {
        if self.ids.as_ref().is_some_and(|s| !s.contains(&id)) {
            return false;
        }
        self.any_of.is_empty()
            || self.any_of.iter().any(|conj| {
                conj.iter()
                    .all(|(col, op, operand)| value(*col).is_some_and(|x| filter_passes(x, *op, operand)))
            })
    }
}

/// Whether `v` passes one predicate, with Cypher's three-valued rules: a
/// comparison that is null (a missing property, incomparable types) does
/// not pass, as it would not pass a `WHERE`.
pub(crate) fn filter_passes(v: &Value, op: FilterOp, operand: &Value) -> bool {
    use engram_cypher::Truth;
    let yes = |t: Truth| matches!(t, Truth::True);
    match op {
        FilterOp::Eq => yes(v.eq3(operand)),
        FilterOp::Lt => yes(v.lt3(operand)),
        FilterOp::Gt => yes(operand.lt3(v)),
        FilterOp::Le => yes(v.lt3(operand)) || yes(v.eq3(operand)),
        FilterOp::Ge => yes(operand.lt3(v)) || yes(v.eq3(operand)),
        FilterOp::In => match operand {
            Value::List(items) => items.iter().any(|x| yes(v.eq3(x))),
            _ => false,
        },
    }
}

/// A stored value as a filter column holds it. Neo4j's additional
/// properties are INTEGER, FLOAT, STRING, BOOLEAN and the temporal types; a
/// value of any other type (a list, a map, a point) is held as `null`, as
/// Neo4j's index holds it, so it passes no predicate.
pub(crate) fn filter_value_of(v: Option<Value>) -> Value {
    match v {
        Some(
            v @ (Value::Bool(_)
            | Value::Int(_)
            | Value::Float(_)
            | Value::Str(_)
            | Value::Date(_)
            | Value::Time { .. }
            | Value::LocalTime(_)
            | Value::DateTime { .. }
            | Value::LocalDateTime { .. }
            | Value::Duration { .. }),
        ) => v,
        _ => Value::Null,
    }
}

/// One indexed row as the index holds it: the prepared vector, and the
/// values of the index's filter properties in their declared order
/// (`Value::Null` where the node has none).
pub(crate) type VectorRow = (Vec<f32>, Vec<Value>);

/// The immutable part of a snapshot.
pub(crate) struct VectorBase {
    dim: usize,
    similarity: Similarity,
    /// Ids in ascending order; element `i` is `ids[i]`.
    ids: Vec<u64>,
    /// The vectors when there is no HNSW; empty when the HNSW holds them (it
    /// keeps its own unit vectors, in the same order). `int8` codes when the
    /// index declared `vector.quantization.enabled`.
    arena: Vectors,
    hnsw: Option<Hnsw>,
    /// The filter properties' values, one column per declared property,
    /// element by element.
    filters: Vec<Vec<Value>>,
    /// The filter properties' tokens when the base was built, `None` for a
    /// property nothing had written yet. Such a property has no change log,
    /// so a write to it before its token existed was never recorded anywhere
    /// this index reads: a token appearing sends the index to a rebuild.
    pub(crate) filter_tokens: Vec<Option<u32>>,
}

impl VectorBase {
    /// A base over `entries`, with an HNSW when `ann`.
    ///
    /// Inserted in ascending id order, which with the id-seeded level draw
    /// makes the graph a function of the content alone.
    ///
    /// With an executor (`Graph::set_exec`) a large HNSW is built across it
    /// ([`Hnsw::insert_all`]); without one it is built one row at a time, as
    /// it always was.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build(
        dim: usize,
        similarity: Similarity,
        mut entries: Vec<(u64, VectorRow)>,
        filter_tokens: Vec<Option<u32>>,
        ann: bool,
        seed: u64,
        config: &VectorConfig,
        exec: Option<&dyn crate::ScopedExec>,
    ) -> VectorBase {
        entries.sort_by_key(|e| e.0);
        entries.dedup_by_key(|e| e.0);
        let ids: Vec<u64> = entries.iter().map(|e| e.0).collect();
        let mut filters: Vec<Vec<Value>> =
            vec![Vec::with_capacity(entries.len()); filter_tokens.len()];
        for (_, (_, f)) in &entries {
            for (col, v) in filters.iter_mut().zip(f) {
                col.push(v.clone());
            }
        }
        let store = || match config.codes() {
            Quantization::None => Vectors::new(dim, false),
            Quantization::Scalar => Vectors::new(dim, true),
            Quantization::Binary => Vectors::binary(dim),
        };
        // The HNSW measures cosine only; a euclidean base is scanned exactly.
        let hnsw = (ann && similarity == Similarity::Cosine && !entries.is_empty()).then(|| {
            let mut h = Hnsw::configured(dim, seed, config.hnsw_m, config.hnsw_ef_construction)
                .with_vectors(store());
            match exec.filter(|_| entries.len() > crate::hnsw::BUILD_BATCH) {
                Some(exec) => {
                    counted!("graph.vector hnsw built across the executor");
                    let rows: Vec<(u64, &[f32])> =
                        entries.iter().map(|(id, (v, _))| (*id, v.as_slice())).collect();
                    h.insert_all(&rows, exec);
                }
                None => {
                    for (id, (v, _)) in &entries {
                        h.insert(*id, v);
                    }
                }
            }
            h
        });
        let mut arena = store();
        if hnsw.is_none() {
            for (_, (v, _)) in &entries {
                arena.push(v);
            }
        }
        VectorBase {
            dim,
            similarity,
            ids,
            arena,
            hnsw,
            filters,
            filter_tokens,
        }
    }

    fn len(&self) -> usize {
        self.ids.len()
    }

    fn vectors(&self) -> &Vectors {
        match &self.hnsw {
            Some(h) => h.vectors(),
            None => &self.arena,
        }
    }

    /// Row `i`'s approximate score against query `q`, prepared for this
    /// base's store: larger is better, in the index's own representation.
    fn approx(&self, i: usize, q: &crate::hnsw::Query) -> f32 {
        match self.similarity {
            Similarity::Cosine | Similarity::Dot => self.vectors().dot_query(i, q),
            Similarity::Euclidean => self.vectors().neg_sq_dist(i, q.vector()),
        }
    }

    /// Row `i`'s vector (decoded, for a quantized base).
    fn vector(&self, i: usize) -> Vec<f32> {
        self.vectors().get(i)
    }

    /// Whether row `i` holds what indexing `v` would.
    fn holds(&self, i: usize, v: &[f32]) -> bool {
        self.vectors().holds(i, v, SAME_VECTOR_EPS)
    }

    /// Whether the base holds codes (`int8` or sign bits) rather than `f32`.
    pub(crate) fn is_quantized(&self) -> bool {
        self.vectors().is_quantized()
    }

    /// Whether the base holds sign bits.
    pub(crate) fn is_binary(&self) -> bool {
        self.vectors().is_binary()
    }

    fn filter_row(&self, i: usize) -> Vec<Value> {
        self.filters.iter().map(|c| c[i].clone()).collect()
    }

    fn position(&self, id: u64) -> Option<usize> {
        self.ids.binary_search(&id).ok()
    }

    /// Whether this base carries an HNSW.
    pub(crate) fn has_ann(&self) -> bool {
        self.hnsw.is_some()
    }

    /// Bytes the base holds for its vectors, ids and graph links — what the
    /// plan's per-vector budget is measured against.
    pub(crate) fn bytes(&self) -> usize {
        let vectors = self.vectors().bytes();
        let ids = self.ids.len() * std::mem::size_of::<u64>();
        vectors + ids + self.hnsw.as_ref().map_or(0, Hnsw::link_bytes)
    }
}


/// Rows per record of a vector sidecar: a record is what the loader decodes
/// on its own, so memory at load is a record.
const SIDECAR_ROWS: usize = 8_192;

fn similarity_byte(s: Similarity) -> u8 {
    match s {
        Similarity::Cosine => 0,
        Similarity::Euclidean => 1,
        Similarity::Dot => 2,
    }
}

fn codes_byte(q: Quantization) -> u8 {
    match q {
        Quantization::None => 0,
        Quantization::Scalar => 1,
        Quantization::Binary => 2,
    }
}

impl VectorBase {
    /// The representation its vectors are held in.
    fn codes(&self) -> Quantization {
        if self.is_binary() {
            Quantization::Binary
        } else if self.is_quantized() {
            Quantization::Scalar
        } else {
            Quantization::None
        }
    }

    /// Write this base as `key`'s sidecar (D3, under NEW-6): a meta record,
    /// then its ids, vectors, filter columns and — with an HNSW — levels and
    /// neighbour lists, each in runs of [`SIDECAR_ROWS`] rows.
    fn write_sidecar(&self, w: &mut crate::retrieval_sidecar::Writer<'_>, key: &VectorKey) -> Result<(), GraphError> {
        use crate::retrieval_sidecar::Out;
        let n = self.len();
        let mut meta = Out::default();
        meta.bytes(key.0.as_bytes());
        meta.u64(key.1);
        meta.u32(u32::try_from(key.2).map_err(|_| GraphError::Corrupt("a dimension past u32".into()))?);
        meta.u32(key.3);
        meta.u32(key.4.len() as u32);
        for t in &key.4 {
            meta.u32(*t);
        }
        meta.u8(similarity_byte(self.similarity));
        meta.u8(codes_byte(self.codes()));
        meta.u32(self.filter_tokens.len() as u32);
        for t in &self.filter_tokens {
            meta.u8(u8::from(t.is_some()));
            meta.u32(t.unwrap_or(0));
        }
        meta.u64(n as u64);
        match &self.hnsw {
            None => meta.u8(0),
            Some(h) => {
                let p = h.parts();
                meta.u8(1);
                meta.u64(p.seed);
                meta.u32(p.m as u32);
                meta.u32(p.m0 as u32);
                meta.u32(p.ef_construction as u32);
                meta.u8(u8::from(p.entry.is_some()));
                meta.u64(p.entry.unwrap_or(0) as u64);
                meta.u32(p.max_level as u32);
            }
        }
        w.record(&meta.0)?;
        let runs = (0..n).step_by(SIDECAR_ROWS).map(|a| (a, (a + SIDECAR_ROWS).min(n)));
        for (a, b) in runs.clone() {
            let mut r = Vec::with_capacity((b - a) * 8);
            for id in &self.ids[a..b] {
                r.extend_from_slice(&id.to_le_bytes());
            }
            w.record(&r)?;
        }
        for (a, b) in runs.clone() {
            let mut r = Vec::new();
            self.vectors().encode_rows(a, b, &mut r);
            w.record(&r)?;
        }
        for col in &self.filters {
            for (a, b) in runs.clone() {
                let mut r = Out::default();
                for v in &col[a..b] {
                    match v {
                        Value::Null => r.bytes(&[]),
                        v => r.bytes(&crate::encode_prop(v)?),
                    }
                }
                w.record(&r.0)?;
            }
        }
        if let Some(h) = &self.hnsw {
            let p = h.parts();
            for (a, b) in runs.clone() {
                let mut r = Out::default();
                for i in a..b {
                    r.u32(p.levels[i] as u32);
                    for list in &p.links[i] {
                        r.u32(list.len() as u32);
                        for &nb in list {
                            r.u32(nb as u32);
                        }
                    }
                }
                w.record(&r.0)?;
            }
        }
        Ok(())
    }

    /// The base `records` hold, if they are `key`'s sidecar as the index is
    /// declared NOW — its similarity, representation, filter properties and
    /// seed — or why not. Every count, index and value is checked; an HNSW is
    /// held to [`Hnsw::from_parts`]'s rules.
    fn from_sidecar(
        records: &[Vec<u8>],
        key: &VectorKey,
        similarity: Similarity,
        codes: Quantization,
        filter_tokens: &[Option<u32>],
        seed: u64,
    ) -> Result<VectorBase, String> {
        use crate::retrieval_sidecar::In;
        let bad = |what: &str| format!("the sidecar's {what} is not this index's");
        let mut recs = records.iter();
        let mut meta = In(recs.next().ok_or("no meta record")?);
        let short = || "a record cut short".to_string();
        if meta.bytes().ok_or_else(short)? != key.0.as_bytes() {
            return Err(bad("name"));
        }
        if meta.u64().ok_or_else(short)? != key.1 {
            return Err(bad("definition"));
        }
        let dim = meta.u32().ok_or_else(short)? as usize;
        if dim != key.2 || meta.u32().ok_or_else(short)? != key.3 {
            return Err(bad("dimension or property"));
        }
        let labels = meta.u32().ok_or_else(short)? as usize;
        let mut label_tokens = Vec::with_capacity(labels.min(1024));
        for _ in 0..labels {
            label_tokens.push(meta.u32().ok_or_else(short)?);
        }
        if label_tokens != key.4 {
            return Err(bad("labels"));
        }
        if meta.u8().ok_or_else(short)? != similarity_byte(similarity) {
            return Err(bad("similarity"));
        }
        if meta.u8().ok_or_else(short)? != codes_byte(codes) {
            return Err(bad("quantization"));
        }
        let nf = meta.u32().ok_or_else(short)? as usize;
        let mut ft = Vec::with_capacity(nf.min(1024));
        for _ in 0..nf {
            let has = meta.u8().ok_or_else(short)?;
            let t = meta.u32().ok_or_else(short)?;
            ft.push((has == 1).then_some(t));
        }
        if ft != filter_tokens {
            return Err(bad("filter properties"));
        }
        let n = usize::try_from(meta.u64().ok_or_else(short)?).map_err(|_| short())?;
        let hnsw_meta = match meta.u8().ok_or_else(short)? {
            0 => None,
            1 => {
                let s = meta.u64().ok_or_else(short)?;
                let m = meta.u32().ok_or_else(short)? as usize;
                let m0 = meta.u32().ok_or_else(short)? as usize;
                let ef = meta.u32().ok_or_else(short)? as usize;
                let has_entry = meta.u8().ok_or_else(short)? == 1;
                let entry = meta.u64().ok_or_else(short)? as usize;
                let max_level = meta.u32().ok_or_else(short)? as usize;
                if s != seed {
                    return Err(bad("seed"));
                }
                Some((m, m0, ef, has_entry.then_some(entry), max_level))
            }
            _ => return Err("an unknown graph flag".into()),
        };
        if !meta.done() {
            return Err("bytes past the meta record".into());
        }
        let runs: Vec<(usize, usize)> = (0..n).step_by(SIDECAR_ROWS).map(|a| (a, (a + SIDECAR_ROWS).min(n))).collect();
        let mut ids = Vec::with_capacity(n);
        for &(a, b) in &runs {
            let r = recs.next().ok_or("fewer id records than rows")?;
            if r.len() != (b - a) * 8 {
                return Err("an id record of the wrong length".into());
            }
            ids.extend(r.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().expect("8"))));
        }
        if ids.windows(2).any(|w| w[0] >= w[1]) {
            return Err("ids out of order".into());
        }
        let mut vecs = match codes {
            Quantization::None => Vectors::new(dim, false),
            Quantization::Scalar => Vectors::new(dim, true),
            Quantization::Binary => Vectors::binary(dim),
        };
        for &(a, b) in &runs {
            let r = recs.next().ok_or("fewer vector records than rows")?;
            vecs.push_encoded(r, b - a).ok_or("a vector record that does not decode")?;
        }
        let mut filters = vec![Vec::with_capacity(n); nf];
        for col in filters.iter_mut() {
            for &(a, b) in &runs {
                let mut r = In(recs.next().ok_or("fewer filter records than rows")?);
                for _ in a..b {
                    let bytes = r.bytes().ok_or_else(short)?;
                    col.push(if bytes.is_empty() {
                        Value::Null
                    } else {
                        crate::decode_prop_opt(bytes).ok_or("a filter value that does not decode")?
                    });
                }
                if !r.done() {
                    return Err("bytes past a filter record".into());
                }
            }
        }
        let (arena, hnsw) = match hnsw_meta {
            None => (vecs, None),
            Some((m, m0, ef, entry, max_level)) => {
                let mut levels = Vec::with_capacity(n);
                let mut links: Vec<Vec<Vec<usize>>> = Vec::with_capacity(n);
                for &(a, b) in &runs {
                    let mut r = In(recs.next().ok_or("fewer graph records than rows")?);
                    for _ in a..b {
                        let level = r.u32().ok_or_else(short)? as usize;
                        if level > 64 {
                            return Err("a level past any graph's".into());
                        }
                        let mut per = Vec::with_capacity(level + 1);
                        for _ in 0..=level {
                            let len = r.u32().ok_or_else(short)? as usize;
                            if len > m0.max(m) {
                                return Err("a neighbour list past its cap".into());
                            }
                            let mut list = Vec::with_capacity(len);
                            for _ in 0..len {
                                list.push(r.u32().ok_or_else(short)? as usize);
                            }
                            per.push(list);
                        }
                        levels.push(level);
                        links.push(per);
                    }
                    if !r.done() {
                        return Err("bytes past a graph record".into());
                    }
                }
                let h = Hnsw::from_parts(dim, seed, (m, m0, ef), entry, max_level, levels, links, vecs, ids.clone())?;
                (
                    match codes {
                        Quantization::None => Vectors::new(dim, false),
                        Quantization::Scalar => Vectors::new(dim, true),
                        Quantization::Binary => Vectors::binary(dim),
                    },
                    Some(h),
                )
            }
        };
        if recs.next().is_some() {
            return Err("more records than the base holds".into());
        }
        Ok(VectorBase {
            dim,
            similarity,
            ids,
            arena,
            hnsw,
            filters,
            filter_tokens: ft,
        })
    }
}

impl VectorSnapshot {
    /// Whether property `token` is one of this snapshot's filter columns.
    pub(crate) fn filters_on(&self, token: u32) -> bool {
        self.base.filter_tokens.contains(&Some(token))
    }

    /// Bytes this snapshot holds: its base's vectors, ids and links
    /// ([`VectorBase::bytes`]), the ids its base no longer answers for, and
    /// the vectors written since the base. What the memory report attributes
    /// to a vector index (ledger L-2281); the filter values are not counted,
    /// so a floor.
    pub(crate) fn bytes(&self) -> usize {
        let written: usize = self
            .delta
            .values()
            .map(|v| std::mem::size_of::<u64>() + std::mem::size_of::<Vec<f32>>() + v.len() * std::mem::size_of::<f32>())
            .sum();
        self.base.bytes() + self.dead.len() * std::mem::size_of::<u64>() + written
    }
}

/// One published state of a vector index.
#[derive(Clone)]
pub(crate) struct VectorSnapshot {
    base: Arc<VectorBase>,
    /// Base ids that no longer hold the vector the base has for them.
    dead: Arc<BTreeSet<u64>>,
    /// Live vectors the base does not hold: new ids, and re-embedded ones.
    delta: Arc<BTreeMap<u64, Vec<f32>>>,
    /// Filter values that differ from the base's: every delta row's, and a
    /// base row's whose filter property was written while its vector was not.
    filter_over: Arc<BTreeMap<u64, Vec<Value>>>,
}

/// A change a catch-up applies: the id's row now, or `None` when the id is
/// no longer in the index (deleted, left the label, lost its vector).
pub(crate) type VectorChange = (u64, Option<VectorRow>);

/// How a filtered search found its candidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FilteredArm {
    /// Every row that passed the filter was scored.
    Exact,
    /// The HNSW proposed candidates and the filter was applied to them.
    Ann,
    /// The HNSW could not produce enough passing rows, so every passing row
    /// was scored: the guarantee that `min(k, |passing|)` rows come back.
    AnnThenExact,
}

impl VectorSnapshot {
    pub(crate) fn new(base: VectorBase) -> VectorSnapshot {
        VectorSnapshot {
            base: Arc::new(base),
            dead: Arc::default(),
            delta: Arc::default(),
            filter_over: Arc::default(),
        }
    }

    /// A snapshot over an ADOPTED base — one loaded from a sidecar, of some
    /// earlier build — held to `now`, the rows the store holds as a build would
    /// have indexed them (D3). A base row whose vector moved is tombstoned and
    /// its new vector pending; one no longer indexed is tombstoned; one whose
    /// filter values moved keeps its vector and has them overridden; a row the
    /// base does not hold is pending. So the snapshot answers exactly as a
    /// build over `now` would, whatever build the base came from.
    fn over_adopted(base: Arc<VectorBase>, now: &[(u64, VectorRow)]) -> VectorSnapshot {
        let mut dead = BTreeSet::new();
        let mut delta = BTreeMap::new();
        let mut filter_over = BTreeMap::new();
        let mut seen = vec![false; base.len()];
        for (id, (v, f)) in now {
            match base.position(*id) {
                Some(i) => {
                    seen[i] = true;
                    if !base.holds(i, v) {
                        dead.insert(*id);
                        delta.insert(*id, v.clone());
                        if !f.is_empty() {
                            filter_over.insert(*id, f.clone());
                        }
                    } else if base.filter_row(i) != *f {
                        filter_over.insert(*id, f.clone());
                    }
                }
                None => {
                    delta.insert(*id, v.clone());
                    if !f.is_empty() {
                        filter_over.insert(*id, f.clone());
                    }
                }
            }
        }
        for (i, kept) in seen.iter().enumerate() {
            if !kept {
                dead.insert(base.ids[i]);
            }
        }
        VectorSnapshot {
            base,
            dead: Arc::new(dead),
            delta: Arc::new(delta),
            filter_over: Arc::new(filter_over),
        }
    }

    /// Vectors the index answers from.
    pub(crate) fn live(&self) -> usize {
        self.base.len() - self.dead.len() + self.delta.len()
    }

    /// Changes carried over the base, each changed row once. Every delta row
    /// of an index with filter properties also has its filter values in
    /// `filter_over`; only the overrides of BASE rows are counted from there.
    pub(crate) fn pending(&self) -> usize {
        let delta_filters = if self.base.filter_tokens.is_empty() {
            0
        } else {
            self.delta.len()
        };
        self.dead.len() + self.delta.len() + self.filter_over.len().saturating_sub(delta_filters)
    }

    /// The base this snapshot layers over.
    pub(crate) fn base(&self) -> &VectorBase {
        &self.base
    }

    /// Whether the pending changes are past the fold threshold.
    pub(crate) fn needs_fold(&self) -> bool {
        self.needs_fold_after(0)
    }

    /// Whether `more` changes caught up on top of what is pending would put
    /// it past the fold's threshold ([`VectorSnapshot::needs_fold`]).
    pub(crate) fn needs_fold_after(&self, more: usize) -> bool {
        let threshold = VECTOR_FOLD_MIN.max((self.base.len() as f64 * VECTOR_FOLD_FRACTION) as usize);
        self.pending().saturating_add(more) > threshold
    }

    /// This snapshot with `changes` applied, or `None` when none of them
    /// changes what the index holds (a write elsewhere on a property it
    /// reads, or the same values written again).
    pub(crate) fn with_changes(&self, changes: &[VectorChange]) -> Option<VectorSnapshot> {
        let mut dead = (*self.dead).clone();
        let mut delta = (*self.delta).clone();
        let mut over = (*self.filter_over).clone();
        let mut changed = false;
        for (id, now) in changes {
            let in_base = self.base.position(*id);
            match now {
                Some((v, f)) => {
                    let base_same = in_base.is_some_and(|p| self.base.holds(p, v));
                    if base_same {
                        // The base holds this vector: revive, drop any delta,
                        // and keep a filter override only where it differs.
                        let p = in_base.expect("checked above");
                        changed |= dead.remove(id);
                        changed |= delta.remove(id).is_some();
                        if f.is_empty() || *f == self.base.filter_row(p) {
                            changed |= over.remove(id).is_some();
                        } else if over.get(id) != Some(f) {
                            over.insert(*id, f.clone());
                            changed = true;
                        }
                    } else {
                        if in_base.is_some() {
                            changed |= dead.insert(*id);
                        }
                        if !delta.get(id).is_some_and(|old| same_vector(old, v)) {
                            delta.insert(*id, v.clone());
                            changed = true;
                        }
                        if !f.is_empty() && over.get(id) != Some(f) {
                            over.insert(*id, f.clone());
                            changed = true;
                        }
                    }
                }
                None => {
                    if in_base.is_some() {
                        changed |= dead.insert(*id);
                    }
                    changed |= delta.remove(id).is_some();
                    changed |= over.remove(id).is_some();
                }
            }
        }
        changed.then(|| VectorSnapshot {
            base: Arc::clone(&self.base),
            dead: Arc::new(dead),
            delta: Arc::new(delta),
            filter_over: Arc::new(over),
        })
    }

    /// The filter values of a LIVE row: its override, or the base's column.
    fn filter_value(&self, id: u64, pos: Option<usize>, prop: usize) -> &Value {
        if let Some(f) = self.filter_over.get(&id) {
            return &f[prop];
        }
        match pos {
            Some(p) => &self.base.filters[prop][p],
            None => &Value::Null,
        }
    }

    /// Every live `(id, row)`, in ascending id order.
    fn live_entries(&self) -> Vec<(u64, VectorRow)> {
        let mut out: Vec<(u64, VectorRow)> = Vec::with_capacity(self.live());
        for (i, id) in self.base.ids.iter().enumerate() {
            if !self.dead.contains(id) {
                let f = self
                    .filter_over
                    .get(id)
                    .cloned()
                    .unwrap_or_else(|| self.base.filter_row(i));
                out.push((*id, (self.base.vector(i), f)));
            }
        }
        for (id, v) in self.delta.iter() {
            let f = self
                .filter_over
                .get(id)
                .cloned()
                .unwrap_or_else(|| vec![Value::Null; self.base.filter_tokens.len()]);
            out.push((*id, (v.clone(), f)));
        }
        out.sort_by_key(|e| e.0);
        out
    }

    /// The pending changes folded into a new base, with an HNSW when `ann`.
    pub(crate) fn folded(
        &self,
        ann: bool,
        seed: u64,
        config: &VectorConfig,
        exec: Option<&dyn crate::ScopedExec>,
    ) -> VectorSnapshot {
        VectorSnapshot::new(VectorBase::build(
            self.base.dim,
            self.base.similarity,
            self.live_entries(),
            self.base.filter_tokens.clone(),
            ann,
            seed,
            config,
            exec,
        ))
    }

    /// Up to `want` candidate ids, best first by the approximate score, and
    /// whether the HNSW produced them. `q` is prepared ([`prepared`]).
    ///
    /// The HNSW is used when the base has one and the live population is past
    /// `exact_max`; otherwise every live vector is scored. The delta is always
    /// scanned exactly: it is what the HNSW has not seen.
    #[cfg(test)]
    pub(crate) fn candidates(&self, q: &[f32], want: usize, exact_max: usize) -> (Vec<u64>, bool) {
        self.candidates_by(q, want, exact_max, crate::search_effort::Look::default())
    }

    /// Up to `want` candidate ids as [`VectorSnapshot::candidates_restricted`]
    /// finds them, of every live row and looking as hard as `look` says.
    pub(crate) fn candidates_by(
        &self,
        q: &[f32],
        want: usize,
        exact_max: usize,
        look: crate::search_effort::Look,
    ) -> (Vec<u64>, bool) {
        let exact_max = if look.exact { usize::MAX } else { exact_max };
        let similarity = self.base.similarity;
        let use_ann = self.base.hnsw.is_some() && self.live() > exact_max;
        let mut scored: Vec<(f32, u64)> = Vec::new();
        match (&self.base.hnsw, use_ann) {
            (Some(h), true) => {
                // Over-fetch by the dead count so `want` LIVE results survive.
                let want = want + self.dead.len();
                for (id, sim) in h.search_with_ef(q, want, look.beam(want)) {
                    if !self.dead.contains(&id) {
                        scored.push((sim as f32, id));
                    }
                }
            }
            _ => {
                scored.reserve_exact(self.live());
                let pq = self.base.vectors().prepare(q);
                for (i, id) in self.base.ids.iter().enumerate() {
                    if stopped_at(i) {
                        break;
                    }
                    if !self.dead.contains(id) {
                        scored.push((self.base.approx(i, &pq), *id));
                    }
                }
            }
        }
        for (id, v) in self.delta.iter() {
            scored.push((approx(similarity, v, q), *id));
        }
        best_first(&mut scored, want);
        (scored.into_iter().map(|(_, id)| id).collect(), use_ann)
    }

    /// [`VectorSnapshot::candidates_restricted`] under one conjunction of
    /// `preds` (`(filter column, op, operand)`) — the unit tests' form.
    #[cfg(test)]
    pub(crate) fn candidates_filtered(
        &self,
        q: &[f32],
        want: usize,
        exact_max: usize,
        preds: &[(usize, FilterOp, Value)],
    ) -> (Vec<u64>, FilteredArm, usize) {
        let restrict = Restrict {
            any_of: vec![preds.to_vec()],
            ids: None,
            look: crate::search_effort::Look::default(),
        };
        self.candidates_restricted(q, want, exact_max, &restrict)
    }

    /// [`VectorSnapshot::candidates`] restricted to the live rows a
    /// [`Restrict`] admits — passing some conjunction of its filters, and one
    /// of its ids when it has them — with the arm used and how many rows
    /// passed.
    ///
    /// The passing set is computed exactly first, from the filter columns (an
    /// id set is walked directly, a lookup per id, rather than the whole
    /// index). When it is small (at or below `exact_max`), or there is no
    /// HNSW, every passing row is scored: exact. Otherwise the HNSW is asked
    /// for enough candidates that `want` of them should pass at the measured
    /// selectivity, and asked again for four times as many while too few
    /// pass. If even a request the size of the base yields too few, every
    /// passing row is scored. So a filtered search returns
    /// `min(want, passing)` rows: a filter that post-filtered a fixed top-k
    /// could return fewer than k while more matching rows existed.
    pub(crate) fn candidates_restricted(
        &self,
        q: &[f32],
        want: usize,
        exact_max: usize,
        restrict: &Restrict,
    ) -> (Vec<u64>, FilteredArm, usize) {
        let similarity = self.base.similarity;
        let exact_max = if restrict.look.exact { usize::MAX } else { exact_max };
        let passes = |id: u64, pos: Option<usize>| {
            restrict.admits(id, |col| Some(self.filter_value(id, pos, col)))
        };
        // The passing set, exactly: (id, base position if in the base).
        let mut passing: Vec<(u64, Option<usize>)> = Vec::new();
        match &restrict.ids {
            Some(ids) if ids.len() < self.live() => {
                for id in ids {
                    if let Ok(i) = self.base.ids.binary_search(id) {
                        if !self.dead.contains(id) && passes(*id, Some(i)) {
                            passing.push((*id, Some(i)));
                        }
                    } else if self.delta.contains_key(id) && passes(*id, None) {
                        passing.push((*id, None));
                    }
                }
            }
            _ => {
                for (i, id) in self.base.ids.iter().enumerate() {
                    if stopped_at(i) {
                        break;
                    }
                    if !self.dead.contains(id) && passes(*id, Some(i)) {
                        passing.push((*id, Some(i)));
                    }
                }
                for id in self.delta.keys() {
                    if passes(*id, None) {
                        passing.push((*id, None));
                    }
                }
            }
        }
        let n_pass = passing.len();
        let pq = self.base.vectors().prepare(q);
        let exact_over_passing = |want: usize| -> Vec<u64> {
            let mut scored: Vec<(f32, u64)> = Vec::with_capacity(passing.len());
            let each = passing
                .iter()
                .enumerate()
                .take_while(|(at, _)| !stopped_at(*at))
                .map(|(_, (id, pos))| {
                    let score = match pos {
                        Some(p) => self.base.approx(*p, &pq),
                        None => approx(similarity, &self.delta[id], q),
                    };
                    (score, *id)
                });
            scored.extend(each);
            best_first(&mut scored, want);
            scored.into_iter().map(|(_, id)| id).collect()
        };
        let Some(h) = self.base.hnsw.as_ref().filter(|_| self.live() > exact_max) else {
            return (exact_over_passing(want), FilteredArm::Exact, n_pass);
        };
        if n_pass == 0 {
            return (exact_over_passing(want), FilteredArm::Exact, n_pass);
        }
        let selectivity = n_pass as f64 / self.live().max(1) as f64;
        let mut fetch = ((want as f64 / selectivity) * 2.0).ceil() as usize;
        fetch = fetch.max(want.saturating_mul(2)).min(self.base.len().max(1));
        // How many passing rows an exact scan can afford against a search for
        // `fetch` candidates. `exact_max` is the crossover for an UNFILTERED
        // search, whose beam is `beam(want)`; asking for `fetch` candidates
        // runs a beam `beam(fetch)` wide, dearer by about that ratio, so the
        // scan stays the cheaper arm over that many times more rows. Never
        // below `exact_max` itself: `fetch` is at least twice `want`.
        //
        // Measured (2026-09-29, 100k x 1024, 10% passing, the crossover a
        // flat `exact_max`): the HNSW at a 1,600 beam took 23 ms p50, and for
        // a filter whose rows lay away from the query 167 ms p99 after
        // widening, where scanning the ~10k passing rows costs a few ms.
        let dead = self.dead.len();
        let affordable = |fetch: usize| {
            exact_max.saturating_mul(crate::hnsw::beam(fetch + dead)) / crate::hnsw::beam(want + dead).max(1)
        };
        if n_pass <= affordable(fetch) {
            return (exact_over_passing(want), FilteredArm::Exact, n_pass);
        }
        let in_passing: BTreeSet<u64> = passing.iter().map(|(id, _)| *id).collect();
        loop {
            let mut scored: Vec<(f32, u64)> = Vec::new();
            let met = fetch + self.dead.len();
            for (id, sim) in h.search_with_ef(q, met, restrict.look.beam(met)) {
                if !self.dead.contains(&id) && in_passing.contains(&id) {
                    scored.push((sim as f32, id));
                }
            }
            for (id, v) in self.delta.iter() {
                if in_passing.contains(id) {
                    scored.push((approx(similarity, v, q), *id));
                }
            }
            if scored.len() >= want.min(n_pass) {
                best_first(&mut scored, want);
                return (scored.into_iter().map(|(_, id)| id).collect(), FilteredArm::Ann, n_pass);
            }
            let wider = fetch.saturating_mul(4).min(self.base.len());
            // A wider search an exact scan now undercuts is not run: the
            // passing rows are scored instead.
            if fetch >= self.base.len() || n_pass <= affordable(wider) {
                counted!("graph.vector filtered search topped up exactly");
                return (exact_over_passing(want), FilteredArm::AnnThenExact, n_pass);
            }
            counted!("graph.vector filtered search widened its fetch");
            fetch = wider;
        }
    }
}

/// Whether a pass over the vectors, at its row `at`, was told to stop: asked every
/// 4,096 rows. What it has ranked by then is no answer, and its caller asks again.
fn stopped_at(at: usize) -> bool {
    at.is_multiple_of(4096) && crate::cancel::check().is_err()
}

/// Sort best first (score, then id) and keep `want`.
fn best_first(scored: &mut Vec<(f32, u64)>, want: usize) {
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.truncate(want);
}

/// What one dimension of a vector index holds — see
/// [`Graph::vector_index_stats`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VectorIndexStats {
    /// The dimension this slot answers.
    pub dim: usize,
    /// Vectors it answers from.
    pub live: usize,
    /// Changes carried over its base, not yet folded.
    pub pending: usize,
    /// Bytes held for vectors, ids and graph links.
    pub bytes: usize,
    /// Whether its base carries an HNSW.
    pub has_ann: bool,
    /// Whether its base holds codes rather than `f32`: `int8`, or sign bits.
    pub quantized: bool,
    /// Whether those codes are sign bits (`vector.quantization.type: 'binary'`).
    pub binary: bool,
}

/// What [`Graph::vector_view`] hands a query.
pub(crate) struct VectorView {
    pub(crate) snap: Arc<VectorSnapshot>,
    /// Whether THIS call built an HNSW (a first build, or a fold into one).
    pub(crate) built_ann: bool,
    /// The label's committed member count, for the skipped-row report.
    pub(crate) members: usize,
}

/// What bringing one vector index current costs a refresh pass
/// ([`Graph::vector_work`]).
#[derive(Debug, Clone, Copy)]
enum VectorWork {
    /// Nothing: it is current.
    Current,
    /// A catch-up of this many log entries.
    CatchUp(usize),
    /// A build from the store, or a fold into a new base: O(the index).
    Rebuild,
}

/// The logs a vector index catches up from: its embedding property, each of
/// its labels that has a token, and each declared filter property that has a
/// token.
pub(crate) struct VectorSources<'a> {
    prop_token: u32,
    label_tokens: &'a [u32],
    filter_tokens: &'a [Option<u32>],
}

impl VectorSources<'_> {
    /// Every property the index holds values of: the embedding and each
    /// filter column.
    fn tokens(&self) -> impl Iterator<Item = u32> + '_ {
        std::iter::once(self.prop_token).chain(self.filter_tokens.iter().flatten().copied())
    }
}

/// The committed members of an index's labels: a node is indexed when it
/// carries ANY of them, as Neo4j's multi-label vector index reads `(n:A|B)`.
struct VectorMembers(Vec<crate::MembersView>);

impl VectorMembers {
    fn contains(&self, id: u64) -> bool {
        self.0.iter().any(|m| m.contains(id))
    }

    /// Distinct members: a node with two of the labels counts once.
    fn len(&self) -> usize {
        match self.0.as_slice() {
            [] => 0,
            [one] => one.len(),
            many => many
                .iter()
                .flat_map(|m| m.iter())
                .collect::<BTreeSet<u64>>()
                .len(),
        }
    }

    fn ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.0.iter().flat_map(|m| m.iter())
    }
}

/// Whether a relationship record's type is one of `type_tokens`.
fn rel_type_in(rec: &Record, type_tokens: &[u32]) -> bool {
    matches!(
        rec.get(crate::P_TYPE).and_then(crate::decode_prop_opt),
        Some(Value::Int(t)) if t >= 0 && type_tokens.contains(&(t as u32))
    )
}

/// FNV-1a over a definition, for the slot key.
fn def_digest(labels: &[String], prop: &str, config: &VectorConfig) -> u64 {
    let label = labels.join("|");
    let text = format!("{label}\u{0}{prop}\u{0}{config:?}");
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

/// The HNSW seed for an index: its name, hashed, so two indexes over one id
/// set still get distinct (and reproducible) level structures.
fn seed_of(index: &str) -> u64 {
    let mut seed = 0xcbf2_9ce4_8422_2325u64;
    for b in index.as_bytes() {
        seed ^= u64::from(*b);
        seed = seed.wrapping_mul(0x0000_0100_0000_01B3);
    }
    seed
}


/// What a test runs inside a persist — a retrieval index's, or a range
/// index's — between its check of an index's definition and its write: where
/// a DROP INDEX or an ENCRYPT lands in production.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type PersistRaceHook = RaceHook;

/// A test's step, run once where a race lands (none in a build that serves).
type RaceHook = Box<dyn FnOnce(&Graph)>;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static PERSIST_RACE_HOOK: std::cell::RefCell<Option<PersistRaceHook>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, on this thread, inside the next persist — of a retrieval
/// index or of a range index — between its check of an index's definition
/// and its write. Only in a build with the
/// `race-hooks-for-test` feature — this crate's tests and the simulation: a
/// build that serves has no hook to set (the review of #29).
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_persist_race_hook_for_test(hook: Option<PersistRaceHook>) {
    PERSIST_RACE_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// The hook a test set, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub(crate) fn take_persist_race_hook() -> Option<RaceHook> {
    PERSIST_RACE_HOOK.with(|h| h.borrow_mut().take())
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
pub(crate) fn take_persist_race_hook() -> Option<RaceHook> {
    None
}

/// Where in a range index's sidecar checks a test's step runs
/// ([`set_range_sidecar_race_hook_for_test`]).
#[cfg(any(test, feature = "race-hooks-for-test"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeSidecarRace {
    /// Between the read of the graph's tail and the read of its sealed set,
    /// at the persist or at the adoption, whichever reaches it first: where
    /// a seal by the maintenance thread, a checkpoint or an embedder lands.
    BetweenItsChecks,
    /// In the persist, after every check and immediately before the file is
    /// written: where a DROP INDEX, an ENCRYPT or a shred the checks did not
    /// see lands.
    BeforeItsWrite,
    /// In the settled persist of a declared index, once its file is in
    /// place and before the check made of it there: where a shred lands
    /// that the write did not meet (ledger L-1989). One that lands before
    /// the write fails the write, on a store sealed at rest, and the check
    /// after it is never reached.
    AfterItsWrite,
    /// In an adoption of a file over a sealed set its graph has left, once
    /// the walk of what followed the set has ended and before the index is
    /// caught up and published (ledger L-2225): where a writer's commit lands
    /// after the adoption's point.
    AfterTheOlderSetWalk,
    /// Once an index adopted over a sealed set its graph has left is
    /// published, before the look returns it: where a writer's commit lands
    /// between the publish and the slot's next look.
    AfterTheOlderSetPublish,
}

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static RANGE_SIDECAR_RACE_HOOKS: std::cell::RefCell<[Option<PersistRaceHook>; 5]> =
        const { std::cell::RefCell::new([None, None, None, None, None]) };
}

/// Run `hook` once, on this thread, at `at` in the next range-index sidecar
/// check that reaches it. Only in a build with the `race-hooks-for-test`
/// feature — this crate's tests and the simulation: a build that serves has
/// no hook to set (the review of #29).
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_range_sidecar_race_hook_for_test(at: RangeSidecarRace, hook: Option<PersistRaceHook>) {
    RANGE_SIDECAR_RACE_HOOKS.with(|h| h.borrow_mut()[at as usize] = hook);
}

/// The hook a test set between a range-index sidecar's two checks, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub(crate) fn take_range_sidecar_check_hook() -> Option<RaceHook> {
    RANGE_SIDECAR_RACE_HOOKS.with(|h| h.borrow_mut()[RangeSidecarRace::BetweenItsChecks as usize].take())
}

/// The hook a test set before a range-index sidecar's write, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub(crate) fn take_range_sidecar_write_hook() -> Option<RaceHook> {
    RANGE_SIDECAR_RACE_HOOKS.with(|h| h.borrow_mut()[RangeSidecarRace::BeforeItsWrite as usize].take())
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
pub(crate) fn take_range_sidecar_check_hook() -> Option<RaceHook> {
    None
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
pub(crate) fn take_range_sidecar_write_hook() -> Option<RaceHook> {
    None
}

/// The hook a test set after a declared index's sidecar is in place, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub(crate) fn take_range_sidecar_written_hook() -> Option<RaceHook> {
    RANGE_SIDECAR_RACE_HOOKS.with(|h| h.borrow_mut()[RangeSidecarRace::AfterItsWrite as usize].take())
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
pub(crate) fn take_range_sidecar_written_hook() -> Option<RaceHook> {
    None
}

/// The hook a test set after an older set's walk, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub(crate) fn take_range_sidecar_older_walk_hook() -> Option<RaceHook> {
    RANGE_SIDECAR_RACE_HOOKS.with(|h| h.borrow_mut()[RangeSidecarRace::AfterTheOlderSetWalk as usize].take())
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
pub(crate) fn take_range_sidecar_older_walk_hook() -> Option<RaceHook> {
    None
}

/// The hook a test set after an older set's index is published, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub(crate) fn take_range_sidecar_older_publish_hook() -> Option<RaceHook> {
    RANGE_SIDECAR_RACE_HOOKS.with(|h| h.borrow_mut()[RangeSidecarRace::AfterTheOlderSetPublish as usize].take())
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
pub(crate) fn take_range_sidecar_older_publish_hook() -> Option<RaceHook> {
    None
}

std::thread_local! {
    /// What this thread's vector-index sidecar looks did, for the warm's
    /// report (ledger L-2654): adopted, and refused. A look that found no
    /// file is neither; an index warmed with neither was built.
    static VECTOR_LOOK_TALLY: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

/// Note what a vector-index sidecar look on this thread did: adopted, or
/// refused ([`VECTOR_LOOK_TALLY`]).
fn tally_vector_look(adopted: bool) {
    VECTOR_LOOK_TALLY.with(|t| {
        let (a, r) = t.get();
        t.set(if adopted { (a + 1, r) } else { (a, r + 1) });
    });
}

/// This thread's vector-index sidecar looks so far: adopted, and refused.
/// Read before and after the warm's pass over its vector indexes, which
/// runs on one thread.
pub(crate) fn vector_look_tally() -> (usize, usize) {
    VECTOR_LOOK_TALLY.with(std::cell::Cell::get)
}

impl Graph {
    /// The snapshot vector index `index` answers from for `dim`-dimensional
    /// queries, current as of this call: current already, caught up from the
    /// change logs, folded, or built.
    ///
    /// Every read here is of COMMITTED state (the store, the committed
    /// membership, the logs), so the result may be published from inside a
    /// transaction: nothing buffered can leak into a structure other
    /// sessions read. A transaction's own writes reach the logs at its
    /// commit, stamped past this snapshot, and the next query catches them up.
    pub(crate) fn vector_view(
        &self,
        index: &str,
        labels: &[String],
        prop: &str,
        config: &VectorConfig,
        dim: usize,
        exact_max: usize,
    ) -> Result<VectorView, GraphError> {
        // An index over an encrypted property (or filter column) is never
        // declared, but an ENCRYPT racing the CREATE can leave one: it is
        // neither built nor served, so no snapshot shared by every session
        // holds values the column withholds (the rev 275 review).
        if let Some(p) = std::iter::once(prop).chain(config.filter_props.iter().map(String::as_str)).find(|p| self.is_encrypted_property(p)) {
            return Err(GraphError::SchemaConflict(format!(
                "index `{index}` covers the encrypted property `{p}`: it is neither built nor served (drop the index)"
            )));
        }
        let similarity = config.similarity;
        let filter_tokens: Vec<Option<u32>> = config
            .filter_props
            .iter()
            .map(|p| self.token_peek("prop:", &self.props, p))
            .collect();
        let empty = || VectorView {
            snap: Arc::new(VectorSnapshot::new(VectorBase::build(
                dim,
                similarity,
                Vec::new(),
                filter_tokens.clone(),
                false,
                0,
                config,
                None,
            ))),
            built_ann: false,
            members: 0,
        };
        // A property nothing has ever used holds no vectors, and neither do
        // labels nothing has used. A label that gains its first node later
        // gains a token, which changes the key: that index is built afresh,
        // since no log recorded its members before the token existed.
        let Some(prop_token) = self.token_peek("prop:", &self.props, prop) else {
            return Ok(empty());
        };
        let label_tokens: Vec<u32> = labels
            .iter()
            .filter_map(|l| self.token_peek("lbl:", &self.labels, l))
            .collect();
        if label_tokens.is_empty() {
            return Ok(empty());
        }
        let key: VectorKey = (
            index.to_string(),
            def_digest(labels, prop, config),
            dim,
            prop_token,
            label_tokens.clone(),
        );
        let slot = slot_in(&self.vector_cache, &key, VECTOR_CACHE_MAX);
        let seed = seed_of(index);
        let sources = VectorSources {
            prop_token,
            label_tokens: &label_tokens,
            filter_tokens: &filter_tokens,
        };

        let mut current: Option<Arc<Snapshot<VectorSnapshot>>> = None;
        if let Some(snap) = slot.load() {
            // A filter property that has gained a token since the base was
            // built had writes no log recorded for this index: rebuild.
            if snap.value.base.filter_tokens == filter_tokens {
                if snap.at >= self.vector_epoch(&sources) {
                    counted!("graph.vector index still current");
                    current = Some(snap);
                } else if let Some(next) =
                    self.vector_caught_up(&slot, &snap, &sources, labels, dim, similarity)?
                {
                    current = Some(next);
                }
            } else {
                counted!("graph.vector index rebuilt for a new filter property");
            }
        }
        let mut built_ann = false;
        let snap = match current {
            Some(s) => s,
            None => {
                let (s, ann) = self.vector_build(
                    &slot, &key, &sources, labels, dim, similarity, exact_max, seed, config,
                )?;
                built_ann = ann;
                s
            }
        };
        // A FOLD: the pending changes past their threshold, or a population
        // that has crossed into the ANN arm since its base was built without
        // a graph. Both keep the stamp: the content is the same, the layout
        // is new.
        let wants_ann = similarity == Similarity::Cosine && snap.value.live() > exact_max;
        let snap = if snap.value.needs_fold() || (wants_ann && !snap.value.base.has_ann()) {
            let folded = Arc::new(Snapshot {
                at: snap.at,
                value: Arc::new(snap.value.folded(wants_ann, seed, config, self.exec().as_deref())),
            });
            counted!("graph.vector index folded");
            if wants_ann {
                built_ann = true;
                sometimes!("graph.vector ann index built", true);
                counted!("graph.vector ann index builds");
            }
            slot.publish_refold(&snap, Arc::clone(&folded));
            folded
        } else {
            snap
        };
        let members = self.vector_members(labels)?.len();
        Ok(VectorView {
            snap: Arc::clone(&snap.value),
            built_ann,
            members,
        })
    }

    /// The newest change to any source of a vector index: the label, the
    /// embedding property, and every filter property.
    fn vector_epoch(&self, sources: &VectorSources<'_>) -> u64 {
        let mut e = self.prop_epoch(sources.prop_token);
        for t in sources.label_tokens {
            e = e.max(self.label_epoch(*t));
        }
        for t in sources.filter_tokens.iter().flatten() {
            e = e.max(self.prop_epoch(*t));
        }
        e
    }

    /// Carry a vector snapshot forward from the property and label logs, or
    /// `None` to rebuild (a log that cannot cover the snapshot).
    fn vector_caught_up(
        &self,
        slot: &Arc<Slot<VectorSnapshot>>,
        snap: &Arc<Snapshot<VectorSnapshot>>,
        sources: &VectorSources<'_>,
        labels: &[String],
        dim: usize,
        similarity: Similarity,
    ) -> Result<Option<Arc<Snapshot<VectorSnapshot>>>, GraphError> {
        // Each log is read on its own, never nested: nothing else holds two,
        // and holding two would give them an order. Each look is stamped in
        // its own section ([`crate::CatchUpStamp`]).
        let mut ids: BTreeSet<u64> = BTreeSet::new();
        let mut stamp = crate::CatchUpStamp::above(0);
        let prop_tokens = std::iter::once(sources.prop_token)
            .chain(sources.filter_tokens.iter().flatten().copied());
        // Each log's entries are taken under its lock and read after it
        // (`ChangeLog::delta_since`), so no writer waits on the reading.
        for token in prop_tokens {
            let delta = {
                let logs = self.prop_log.borrow();
                let Some(log) = logs.get(&token) else {
                    return Ok(None);
                };
                if !log.covers(snap.at) {
                    return Ok(None);
                }
                stamp.look(self, log.epoch());
                log.delta_since(snap.at)
            };
            self.fire_catch_up_section_hook();
            ids.extend(delta.iter().map(|(_ts, change)| change.id));
        }
        for t in sources.label_tokens {
            let delta = {
                let logs = self.label_log.borrow();
                let Some(log) = logs.get(t) else {
                    return Ok(None);
                };
                if !log.covers(snap.at) {
                    return Ok(None);
                }
                stamp.look(self, log.epoch());
                log.delta_since(snap.at)
            };
            self.fire_catch_up_section_hook();
            ids.extend(delta.iter().map(|(_ts, (id, _joined, _))| *id));
        }
        let members = self.vector_members(labels)?;
        let mut changes: Vec<VectorChange> = Vec::with_capacity(ids.len());
        for id in ids {
            let now = if members.contains(id) {
                self.committed_row(id, sources, dim, similarity)?
            } else {
                None
            };
            changes.push((id, now));
        }
        let value = match snap.value.with_changes(&changes) {
            Some(next) => {
                counted!("graph.vector index incrementally maintained");
                Arc::new(next)
            }
            // Writes elsewhere on a property it reads (another label's
            // nodes), or the same values written again: the index holds what
            // it held, now known current at the later stamp.
            None => {
                counted!("graph.vector index still current");
                Arc::clone(&snap.value)
            }
        };
        let next = Arc::new(Snapshot {
            at: stamp.at(),
            value,
        });
        slot.publish_snapshot(Arc::clone(&next));
        Ok(Some(next))
    }

    /// Build a vector snapshot from the store: one column scan of the
    /// embedding property (and one per filter property) over the label's
    /// committed members.
    #[allow(clippy::too_many_arguments)]
    /// `key`'s sidecar in the graph's retrieval directory, adopted and held
    /// to `entries` (D3), or `None` — none set, none there, or one this index
    /// cannot use, which is counted and left for the next persist to replace.
    #[allow(clippy::too_many_arguments)]
    fn adopted_vector_snapshot(
        &self,
        kind: crate::retrieval_sidecar::Kind,
        key: &VectorKey,
        similarity: Similarity,
        codes: Quantization,
        filter_tokens: &[Option<u32>],
        seed: u64,
        entries: &[(u64, VectorRow)],
    ) -> Option<VectorSnapshot> {
        use crate::retrieval_sidecar::{Identity, Reader, Unloaded};
        let dir = self.retrieval_dir()?;
        let id = Identity { kind, realm: self.realm(), ns: self.namespace(), index: &key.0, token: key.3 };
        let records = match Reader::open(&self.store, &dir, id).and_then(Reader::all) {
            Ok(records) => records,
            Err(Unloaded::Missing) => return None,
            Err(why) => {
                counted!("graph.retrieval sidecar not adopted");
                tally_vector_look(false);
                sometimes!("graph.a retrieval sidecar was not adopted", true);
                self.note_retrieval_refusal(&key.0, &why.to_string());
                return None;
            }
        };
        match VectorBase::from_sidecar(&records, key, similarity, codes, filter_tokens, seed) {
            Ok(base) => {
                counted!("graph.vector index adopted from its sidecar");
                tally_vector_look(true);
                let base = Arc::new(base);
                self.note_retrieval_persisted(kind, &key.0, &base);
                Some(VectorSnapshot::over_adopted(base, entries))
            }
            Err(why) => {
                counted!("graph.retrieval sidecar not adopted");
                tally_vector_look(false);
                self.note_retrieval_refusal(&key.0, &why);
                None
            }
        }
    }

    /// Write every vector index's base beside the store (D3, under NEW-6), so
    /// a start adopts it instead of building its graph. Only a base not
    /// written already; nothing with no retrieval directory set. The vintage
    /// is the graph's own commit point. Returns the sidecars written.
    ///
    /// Under the graph's maintenance view (remediation plan NEW-1): a server
    /// persists between statements, and its store refuses work with no view
    /// once the boot completes.
    pub fn persist_retrieval_indexes(&self) -> Result<usize, GraphError> {
        self.under_maintenance_view(|| self.persist_retrieval_indexes_in_view())
            .and_then(|written| written)
    }

    /// [`Graph::persist_retrieval_indexes`], for the tick that finds an idle
    /// graph settled (ledger L-2449). The quiescent tick's persist was the
    /// only one, and it needs a tail with versions in it that held still
    /// across a tick: a tail sealed before two ticks read it unchanged, by the
    /// flusher or a storage pass, left an idle server no such tick, and every
    /// vector index built since unwritten until a later write held still, so
    /// a start after a crash built them again.
    ///
    /// A tick that finds the graph's commits where its last pass through
    /// every index left them, and the base of every index built written
    /// already, reads no definition: an
    /// idle store reads nothing tick after tick. An index built since, by a
    /// read, is a base not written, and a dropped or redefined definition, or
    /// an encrypted property, moves the commits; either is looked at whole.
    /// With no retrieval directory nothing is written, and the look is the
    /// commits alone: an index built since waits for the next commit's look,
    /// or a quiescent tick, as it did before. A write that keeps failing is
    /// tried less and less often, as the range indexes' persist's is (ledger
    /// L-1986).
    ///
    /// `None` where it read nothing; else the sidecars written by a pass
    /// through every index.
    pub fn persist_retrieval_indexes_behind(&self) -> std::io::Result<Option<usize>> {
        {
            let mut failing = self.retrieval_sidecar_write_failures.lock().unwrap_or_else(|e| e.into_inner());
            if failing.1 > 0 {
                failing.1 -= 1;
                counted!("graph.retrieval sidecars not looked at: a write that keeps failing is tried again later");
                return Ok(None);
            }
        }
        // Read before the pass: a commit landing while it runs moves them,
        // and the next tick looks again.
        let at = self.commit_seq();
        let unmoved = *self.retrieval_sidecars_looked.lock().unwrap_or_else(|e| e.into_inner()) == Some(at);
        if unmoved && (self.every_built_retrieval_base_persisted() || self.retrieval_dir().is_none()) {
            return Ok(None);
        }
        let pass = self.persist_retrieval_indexes();
        *self.retrieval_sidecars_looked.lock().unwrap_or_else(|e| e.into_inner()) = pass.is_ok().then_some(at);
        let mut failing = self.retrieval_sidecar_write_failures.lock().unwrap_or_else(|e| e.into_inner());
        match &pass {
            Ok(_) => *failing = (0, 0),
            Err(_) => {
                counted!("graph.retrieval sidecar writes failed");
                failing.0 = failing.0.saturating_add(1);
                failing.1 = crate::sidecar_write_backoff(failing.0);
            }
        }
        let (failures, left_alone) = *failing;
        drop(failing);
        pass.map(Some).map_err(|e| {
            std::io::Error::other(format!(
                "{e} (failure {failures} in a row for this graph's vector-index sidecars; tried again after \
                 {left_alone} more ask(s))"
            ))
        })
    }

    /// Whether the base of every vector index this graph holds built has its
    /// sidecar written already ([`Graph::is_retrieval_persisted`]).
    fn every_built_retrieval_base_persisted(&self) -> bool {
        [
            (crate::retrieval_sidecar::Kind::Vector, &self.vector_cache),
            (crate::retrieval_sidecar::Kind::RelVector, &self.rel_vector_cache),
        ]
        .into_iter()
        .all(|(kind, cache)| {
            cache.load().iter().all(|(key, slot)| {
                slot.load().is_none_or(|snap| self.is_retrieval_persisted(kind, &key.0, &snap.value.base))
            })
        })
    }

    /// [`Graph::persist_retrieval_indexes`], under the graph's view.
    fn persist_retrieval_indexes_in_view(&self) -> Result<usize, GraphError> {
        let mut race = take_persist_race_hook();
        // The sweep below runs with no retrieval directory too: a slot of a
        // dropped definition, or over an encrypted property, is dropped from
        // memory whether or not anything would be written (the review of #28).
        let dir = self.retrieval_dir();
        let mut written = 0;
        for (kind, cache) in [
            (crate::retrieval_sidecar::Kind::Vector, &self.vector_cache),
            (crate::retrieval_sidecar::Kind::RelVector, &self.rel_vector_cache),
        ] {
            let slots: Vec<(VectorKey, Arc<Slot<VectorSnapshot>>)> =
                cache.load().iter().map(|(k, s)| (k.clone(), Arc::clone(s))).collect();
            for (key, slot) in slots {
                // Only a slot of the index's CURRENT definition is written: a
                // query that read a definition since dropped or redefined can
                // cache a slot after the DDL cleared the name's, and its file
                // would take the current index's path. It is dropped instead.
                // Nor one over a property encrypted since it was built: its
                // values are plaintext (the review of #28).
                let on_rels = matches!(kind, crate::retrieval_sidecar::Kind::RelVector);
                let current = |g: &Graph| -> Result<bool, GraphError> {
                    Ok(matches!(
                        g.index_def(&key.0)?,
                        Some(crate::schema::IndexDef::Vector { labels, prop, config })
                            if config.on_relationships == on_rels
                                && def_digest(&labels, &prop, &config) == key.1
                                && !std::iter::once(prop.as_str())
                                    .chain(config.filter_props.iter().map(String::as_str))
                                    .any(|p| g.is_encrypted_property(p))
                    ))
                };
                if !current(self)? {
                    cache.rcu(|c| {
                        let mut next = (**c).clone();
                        next.remove(&key);
                        next
                    });
                    counted!("graph.retrieval slot of a dropped or redefined index dropped unwritten");
                    continue;
                }
                if let Some(hook) = race.take() {
                    hook(self);
                }
                let Some(dir) = dir.as_deref() else {
                    continue;
                };
                let Some(snap) = slot.load() else {
                    continue;
                };
                if self.is_retrieval_persisted(kind, &key.0, &snap.value.base) {
                    continue;
                }
                let id = crate::retrieval_sidecar::Identity {
                    kind,
                    realm: self.realm(),
                    ns: self.namespace(),
                    index: &key.0,
                    token: key.3,
                };
                let mut w = crate::retrieval_sidecar::Writer::create(&self.store, dir, id, self.commit_point())?;
                snap.value.base.write_sidecar(&mut w, &key)?;
                w.finish()?;
                // Checked again once written: a DROP INDEX or an ENCRYPT that
                // landed while it was written removed the files it knew of,
                // and not this one (the review of #28).
                if !current(self)? {
                    self.remove_index_sidecars(&key.0);
                    cache.rcu(|c| {
                        let mut next = (**c).clone();
                        next.remove(&key);
                        next
                    });
                    counted!("graph.retrieval sidecar removed: its index was dropped or its property encrypted while it was written");
                    continue;
                }
                self.note_retrieval_persisted(kind, &key.0, &snap.value.base);
                written += 1;
            }
        }
        Ok(written)
    }

    #[allow(clippy::too_many_arguments)]
    fn vector_build(
        &self,
        slot: &Arc<Slot<VectorSnapshot>>,
        key: &VectorKey,
        sources: &VectorSources<'_>,
        labels: &[String],
        dim: usize,
        similarity: Similarity,
        exact_max: usize,
        seed: u64,
        config: &VectorConfig,
    ) -> Result<(Arc<Snapshot<VectorSnapshot>>, bool), GraphError> {
        let _build = slot.enter_build();
        if let Some(snap) = slot.load() {
            if snap.value.base.filter_tokens == sources.filter_tokens
                && snap.at >= self.vector_epoch(sources)
            {
                counted!("graph.vector index built by another worker");
                return Ok((snap, false));
            }
        }
        // EVERY LOG BEFORE THE SCAN, as every derived build does: a write
        // landing after this point is in a log the snapshot can catch up from,
        // and one before it is in the scan.
        {
            let mut logs = self.prop_log.borrow_mut();
            for t in std::iter::once(sources.prop_token)
                .chain(sources.filter_tokens.iter().flatten().copied())
            {
                logs.entry(t).or_insert_with(|| self.new_prop_log());
            }
        }
        {
            let mut logs = self.label_log.borrow_mut();
            for t in sources.label_tokens {
                logs.entry(*t).or_insert_with(|| ChangeLog::new(LABEL_LOG_CAP));
            }
        }
        let at = self.store.now_ts();
        let held = self.held_before_the_members(at);
        let members = self.vector_members(labels)?;
        crate::build_members_read_seam(self);
        let mut vectors: BTreeMap<u64, Vec<f32>> = BTreeMap::new();
        // The embedding column read as it streams, a window of the node
        // partition at a time, the build reserved, measured as it grows, and
        // stopped with its statement (ledger L-2099): it gathered every
        // node's embedding before it kept one, and the store held every node
        // record to serve it, with no reservation and no stop.
        let mut build = VectorBuildHold::new(dim);
        let built = std::cell::Cell::new(0usize);
        // The filter values kept, in bytes: measured with the rows.
        let kept = std::cell::Cell::new(0u64);
        // A SMALL PART OF THE PARTITION IS READ BY ITS MEMBERS (ledger
        // L-2224), below, in place of the column scans here: each scans a
        // column over every node of the partition, the embedding's and then
        // each filter property's. On a loaded server, 9.5M node records for labels
        // of a few hundred thousand, that was about a minute for each of 20
        // vector indexes at every start, with a sidecar to adopt or without,
        // since an adoption holds the base to the same rows.
        let by_members = self.vector_gather_ids(&members);
        let complete = by_members.is_some() || self.store.scan_column_each(
            &self.nodes,
            &[],
            sources.prop_token,
            at,
            &mut |read| build.look(built.get(), kept.get(), read),
            &mut |body, tagged| {
                let Ok(id_bytes) = <[u8; 8]>::try_from(body) else {
                    return;
                };
                let id = u64::from_be_bytes(id_bytes);
                if !members.contains(id) {
                    return; // a node outside the labels carrying the property
                }
                let Some(v) = numeric_list(crate::decode_prop_opt(tagged)) else {
                    return;
                };
                if v.len() != dim {
                    return; // a different embedding space, never scored
                }
                if let Some(p) = prepared(&v, similarity) {
                    vectors.insert(id, p);
                    built.set(vectors.len());
                }
            },
        );
        if !complete {
            return Err(build.stopped());
        }
        // Measured once its column is read, as at each look: a build of
        // fewer rows than a look's is named at its size all the same.
        build.measure(built.get(), 0, 0);
        // The filter columns, over exactly the rows that are indexed, each
        // value kept measured with the rows: the memory line named the build
        // at its vectors alone, and each filter column grew unmeasured.
        let mut columns: Vec<BTreeMap<u64, Value>> = Vec::with_capacity(sources.filter_tokens.len());
        for t in sources.filter_tokens {
            let mut col = BTreeMap::new();
            if let (Some(t), None) = (t, &by_members) {
                let complete = self.store.scan_column_each(
                    &self.nodes,
                    &[],
                    *t,
                    at,
                    &mut |read| build.look(built.get(), kept.get(), read),
                    &mut |body, tagged| {
                        let Ok(id_bytes) = <[u8; 8]>::try_from(body) else {
                            return;
                        };
                        let id = u64::from_be_bytes(id_bytes);
                        if vectors.contains_key(&id) {
                            let v = filter_value_of(crate::decode_prop_opt(tagged));
                            if v != Value::Null {
                                kept.set(kept.get().saturating_add(filter_value_bytes(&v)));
                                col.insert(id, v);
                            }
                        }
                    },
                );
                if !complete {
                    return Err(build.stopped());
                }
            }
            columns.push(col);
        }
        if let Some(ids) = &by_members {
            // Each member's record once, at the build's stamp, for the
            // embedding and every filter value of a row that is indexed: what
            // the scans above hand over for the same rows. A run of ids
            // shares a block cursor in each segment, and the build looks at
            // its stops and its room between runs; nothing is held across
            // one but what is built.
            for run in ids.chunks(VECTOR_GATHER_LOOK_ROWS) {
                if !build.look(built.get(), kept.get(), 0) {
                    return Err(build.stopped());
                }
                self.store.get_many_at_with(&self.nodes, run.iter().map(|id| id.to_be_bytes()), at, |i, record| {
                    let id = run[i];
                    let Some(v) = engram_store::get_property(record, PropertyId(sources.prop_token))
                        .and_then(|tagged| numeric_list(crate::decode_prop_opt(&tagged)))
                    else {
                        return;
                    };
                    if v.len() != dim {
                        return; // a different embedding space, never scored
                    }
                    let Some(p) = prepared(&v, similarity) else {
                        return;
                    };
                    vectors.insert(id, p);
                    built.set(vectors.len());
                    for (col, t) in columns.iter_mut().zip(sources.filter_tokens) {
                        let Some(tagged) = t.and_then(|t| engram_store::get_property(record, PropertyId(t))) else {
                            continue;
                        };
                        let v = filter_value_of(crate::decode_prop_opt(&tagged));
                        if v != Value::Null {
                            kept.set(kept.get().saturating_add(filter_value_bytes(&v)));
                            col.insert(id, v);
                        }
                    }
                });
            }
            counted!("graph.a vector index read its labels' members, not its partition");
        }
        build.measure(built.get(), kept.get(), 0);
        // Each row's filter values moved out of their columns, not copied:
        // the columns and the rows never hold a value twice.
        let entries: Vec<(u64, VectorRow)> = vectors
            .into_iter()
            .map(|(id, v)| {
                let f = columns
                    .iter_mut()
                    .map(|c| c.remove(&id).unwrap_or(Value::Null))
                    .collect();
                (id, (v, f))
            })
            .collect();
        let rows = members.len();
        // A base saved beside the store (D3): held to these rows, it answers
        // as a build would, without building its graph.
        if let Some(value) = self.adopted_vector_snapshot(
            crate::retrieval_sidecar::Kind::Vector,
            key,
            similarity,
            config.codes(),
            sources.filter_tokens,
            seed,
            &entries,
        ) {
            self.widen_prop_log(sources.prop_token, rows);
            for t in sources.filter_tokens.iter().flatten() {
                self.widen_prop_log(*t, rows);
            }
            let ann = value.base.has_ann();
            let snap = Arc::new(Snapshot {
                at: held,
                value: Arc::new(value),
            });
            if self.may_keep_build_over(sources.tokens()) {
                slot.publish_snapshot(Arc::clone(&snap));
            }
            return Ok((snap, ann));
        }
        let ann = similarity == Similarity::Cosine && entries.len() > exact_max;
        let base = VectorBase::build(
            dim,
            similarity,
            entries,
            sources.filter_tokens.to_vec(),
            ann,
            seed,
            config,
            self.exec().as_deref(),
        );
        if ann {
            sometimes!("graph.vector ann index built", true);
            counted!("graph.vector ann index builds");
        } else {
            counted!("graph.vector exact index cached");
        }
        // A log sized to the index it serves, as the range and trigram
        // builds earn theirs (fix 88b).
        self.widen_prop_log(sources.prop_token, rows);
        for t in sources.filter_tokens.iter().flatten() {
            self.widen_prop_log(*t, rows);
        }
        let snap = Arc::new(Snapshot {
            at: held,
            value: Arc::new(VectorSnapshot::new(base)),
        });
        // Encrypted since its look, it read the property in the clear: it
        // serves this statement, and no cache keeps it.
        if self.may_keep_build_over(sources.tokens()) {
            slot.publish_snapshot(Arc::clone(&snap));
        }
        Ok((snap, ann))
    }

    /// The committed row of `id` for an index: its prepared embedding and its
    /// filter values, read from the store itself (never through a
    /// transaction's buffered writes). `None` when it has no indexable vector.
    fn committed_row(
        &self,
        id: u64,
        sources: &VectorSources<'_>,
        dim: usize,
        similarity: Similarity,
    ) -> Result<Option<VectorRow>, GraphError> {
        let Some(bytes) = self.store.get(&self.nodes, &id.to_be_bytes()) else {
            return Ok(None);
        };
        let rec = Record::decode(&bytes).map_err(|e| GraphError::Corrupt(format!("{e:?}")))?;
        let Some(v) = rec
            .get(PropertyId(sources.prop_token))
            .and_then(|tagged| numeric_list(crate::decode_prop_opt(tagged)))
            .filter(|v| v.len() == dim)
            .and_then(|v| prepared(&v, similarity))
        else {
            return Ok(None);
        };
        let f = sources
            .filter_tokens
            .iter()
            .map(|t| filter_value_of(t.and_then(|t| rec.get(PropertyId(t))).and_then(crate::decode_prop_opt)))
            .collect();
        Ok(Some((v, f)))
    }

    /// The committed members of `labels`, one view per label.
    /// The ids a vector index's build reads its rows by, ascending and each
    /// once, where its labels' members are at most one in
    /// [`VECTOR_GATHER_SHARE`] of the partition's nodes (ledger L-2224).
    /// `None`, and the build scans its columns, where they are more, or where
    /// no figure of the partition is kept: a scan reads every node's record
    /// once, and a gather of most of them would read as much, a key at a
    /// time.
    fn vector_gather_ids(&self, members: &VectorMembers) -> Option<Vec<u64>> {
        let rows = self.partition_rows_kept()?;
        let mut ids: Vec<u64> = members.ids().collect();
        ids.sort_unstable();
        ids.dedup();
        ((ids.len() as u64).saturating_mul(VECTOR_GATHER_SHARE) <= rows).then_some(ids)
    }

    fn vector_members(&self, labels: &[String]) -> Result<VectorMembers, GraphError> {
        let mut views = Vec::with_capacity(labels.len());
        for l in labels {
            views.push(self.members_committed(Some(l))?);
        }
        Ok(VectorMembers(views))
    }

    /// The committed embedding stored for `id` under `prop_token`, and its
    /// values under `filter_tokens` (as a filter column holds them), read
    /// from one committed record rather than through a transaction's
    /// buffered writes.
    pub(crate) fn committed_values(
        &self,
        id: u64,
        prop_token: u32,
        filter_tokens: &[Option<u32>],
    ) -> Result<(Option<Vec<f64>>, Vec<Value>), GraphError> {
        let Some(bytes) = self.store.get(&self.nodes, &id.to_be_bytes()) else {
            return Ok((None, Vec::new()));
        };
        let rec = Record::decode(&bytes).map_err(|e| GraphError::Corrupt(format!("{e:?}")))?;
        let v = rec
            .get(PropertyId(prop_token))
            .and_then(|tagged| numeric_list(crate::decode_prop_opt(tagged)));
        let f = filter_tokens
            .iter()
            .map(|t| filter_value_of(t.and_then(|t| rec.get(PropertyId(t))).and_then(crate::decode_prop_opt)))
            .collect();
        Ok((v, f))
    }

    /// Build vector index `index`'s snapshot ahead of its first query — the
    /// startup warm. At the declared dimension, or else at the length of the
    /// first stored vector among the label's first `VECTOR_WARM_SAMPLE`
    /// members; `false` when there is nothing to build (no vector found) or
    /// the build failed, which a warm counts rather than fails on.
    pub(crate) fn warm_vector_index(
        &self,
        index: &str,
        labels: &[String],
        prop: &str,
        config: &VectorConfig,
    ) -> bool {
        let dim = match config.dimensions {
            Some(d) => d,
            None => {
                let Some(token) = self.token_peek("prop:", &self.props, prop) else {
                    return false;
                };
                let Ok(members) = self.vector_members(labels) else {
                    return false;
                };
                let found = members.ids().take(VECTOR_WARM_SAMPLE).find_map(|id| {
                    self.committed_values(id, token, &[])
                        .ok()
                        .and_then(|(v, _)| v)
                        .map(|v| v.len())
                        .filter(|d| *d > 0)
                });
                match found {
                    Some(d) => d,
                    None => return false,
                }
            }
        };
        let exact_max = match config.similarity {
            Similarity::Cosine => self.vector_exact_max.get(),
            Similarity::Euclidean | Similarity::Dot => usize::MAX,
        };
        self.vector_view(index, labels, prop, config, dim, exact_max)
            .is_ok_and(|v| v.snap.live() > 0)
    }

    /// What each dimension of vector index `index` holds right now, as last
    /// published — for tests, and for the plan's per-vector memory budget.
    /// Empty until the index has answered a query.
    #[must_use]
    pub fn vector_index_stats(&self, index: &str) -> Vec<VectorIndexStats> {
        let nodes = self.vector_cache.load();
        let rels = self.rel_vector_cache.load();
        let mut out: Vec<VectorIndexStats> = nodes
            .iter()
            .chain(rels.iter())
            .filter(|((name, ..), _)| name == index)
            .filter_map(|((_, _, dim, _, _), slot)| {
                let snap = slot.load()?;
                let v = &snap.value;
                let delta_bytes: usize = v
                    .delta
                    .values()
                    .map(|x| x.len() * std::mem::size_of::<f32>() + std::mem::size_of::<u64>())
                    .sum();
                Some(VectorIndexStats {
                    dim: *dim,
                    live: v.live(),
                    pending: v.pending(),
                    bytes: v.base().bytes() + delta_bytes,
                    has_ann: v.base().has_ann(),
                    quantized: v.base().is_quantized(),
                    binary: v.base().is_binary(),
                })
            })
            .collect();
        out.sort_by_key(|s| s.dim);
        out
    }

    /// Bring every cached vector index current — caught up from its logs,
    /// and folded when its pending changes are past the threshold — on the
    /// MAINTENANCE pass, so that work is done here rather than on a reader's
    /// query, within what is left of the pass's share
    /// ([`crate::RefreshShare`]): a build or a fold, O(the index), takes one
    /// of its `rebuilds`, and a catch-up its log entries from `entries`
    /// (`usize::MAX`: unmetered), as a membership's does. One the share has
    /// no room left for is put off to a later pass, counted in
    /// `vectors_deferred`, and stays correct: a reader that wants it first
    /// catches it up itself. What the pass did, and spent, goes in `report`.
    ///
    /// It is the reader's own path (`vector_view`), not a second one: the
    /// same catch-up, the same fold, the same monotone publish, so the pass
    /// and a reader racing it cannot disagree about what the index holds. A
    /// slot whose index was dropped, or redefined, is skipped: its key's
    /// definition digest no longer matches the catalogue.
    pub(crate) fn refresh_vector_indexes(&self, rebuilds: &mut usize, entries: &mut usize, report: &mut crate::RefreshReport) {
        let slots: Vec<(VectorKey, Arc<Slot<VectorSnapshot>>)> = self
            .vector_cache
            .load()
            .iter()
            .map(|(k, s)| (k.clone(), Arc::clone(s)))
            .collect();
        for ((name, digest, dim, prop_token, label_tokens), slot) in slots {
            let Ok(Some(crate::schema::IndexDef::Vector {
                labels,
                prop,
                config,
            })) = self.index_def(&name)
            else {
                continue;
            };
            if def_digest(&labels, &prop, &config) != digest {
                continue;
            }
            let exact_max = match config.similarity {
                Similarity::Cosine => self.vector_exact_max.get(),
                Similarity::Euclidean | Similarity::Dot => usize::MAX,
            };
            // What it is charged: a catch-up its entries, while the entries
            // left hold it; a build or a fold a rebuild; and so is a catch-up
            // the entries left cannot hold, which costs what one does, so one
            // past a whole allowance still moves on, a rebuild a pass.
            let charge = match self.vector_work(&slot, prop_token, &label_tokens, &config, exact_max) {
                VectorWork::Current => continue,
                VectorWork::CatchUp(n) if *entries == usize::MAX || n <= *entries => VectorWork::CatchUp(n),
                VectorWork::CatchUp(_) | VectorWork::Rebuild if *rebuilds > 0 => VectorWork::Rebuild,
                VectorWork::CatchUp(_) | VectorWork::Rebuild => {
                    counted!("graph.vector index refresh deferred by its share");
                    report.vectors_deferred += 1;
                    continue;
                }
            };
            let before = slot.load();
            if self
                .vector_view(&name, &labels, &prop, &config, dim, exact_max)
                .is_err()
            {
                continue;
            }
            // Spent once the work was done, however it published.
            match charge {
                VectorWork::Rebuild => {
                    *rebuilds -= 1;
                    report.vectors_rebuilt += 1;
                }
                VectorWork::CatchUp(n) => {
                    if *entries != usize::MAX {
                        *entries -= n;
                    }
                    report.vectors_caught_up_entries += n;
                }
                VectorWork::Current => {}
            }
            let after = slot.load();
            let moved = match (&before, &after) {
                (Some(b), Some(a)) => !Arc::ptr_eq(b, a),
                (None, Some(_)) => true,
                _ => false,
            };
            if moved {
                report.vectors_maintained += 1;
                counted!("graph.vector index maintained by the refresh pass");
            }
        }
    }

    /// What bringing the vector index in `slot` current would cost a
    /// refresh pass, read the way `vector_view` decides it without doing
    /// any of it: nothing; a catch-up of so many log entries; or a rebuild
    /// — a build from the store (no snapshot, a filter property new since,
    /// a log that no longer reaches it) or a fold of its pending changes
    /// into a new base, which a catch-up that leaves them past the threshold
    /// is followed by.
    fn vector_work(
        &self,
        slot: &Slot<VectorSnapshot>,
        prop_token: u32,
        label_tokens: &[u32],
        config: &VectorConfig,
        exact_max: usize,
    ) -> VectorWork {
        let filter_tokens: Vec<Option<u32>> = config
            .filter_props
            .iter()
            .map(|p| self.token_peek("prop:", &self.props, p))
            .collect();
        let Some(snap) = slot.load() else {
            return VectorWork::Rebuild;
        };
        if snap.value.base.filter_tokens != filter_tokens {
            return VectorWork::Rebuild;
        }
        let sources = VectorSources {
            prop_token,
            label_tokens,
            filter_tokens: &filter_tokens,
        };
        let wants_ann = |live: usize| config.similarity == Similarity::Cosine && live > exact_max && !snap.value.base.has_ann();
        if snap.at >= self.vector_epoch(&sources) {
            return if snap.value.needs_fold() || wants_ann(snap.value.live()) {
                VectorWork::Rebuild
            } else {
                VectorWork::Current
            };
        }
        let mut n = 0usize;
        for token in std::iter::once(prop_token).chain(filter_tokens.iter().flatten().copied()) {
            let logs = self.prop_log.borrow();
            match logs.get(&token).filter(|log| log.covers(snap.at)) {
                Some(log) => n = n.saturating_add(log.count_since(snap.at)),
                None => return VectorWork::Rebuild,
            }
        }
        for t in label_tokens {
            let logs = self.label_log.borrow();
            match logs.get(t).filter(|log| log.covers(snap.at)) {
                Some(log) => n = n.saturating_add(log.count_since(snap.at)),
                None => return VectorWork::Rebuild,
            }
        }
        if snap.value.needs_fold_after(n) || wants_ann(snap.value.live().saturating_add(n)) {
            return VectorWork::Rebuild;
        }
        VectorWork::CatchUp(n)
    }

    /// The oldest snapshot stamp any vector index still stands at over the
    /// property log `prop` or the label log `label` (either may be `None`),
    /// or `None` when no vector slot reads that log.
    ///
    /// A vector index catches up from BOTH logs, so both pruners must count
    /// it. Without this, a membership catch-up pruned the label log to its
    /// own stamp and the next vector query found `covers` false and rebuilt
    /// the whole index from the store — the fourth defect of `derived.rs` from
    /// the pruner's side, found by the fold test the day the consumer was
    /// added.
    pub(crate) fn vector_log_floor(&self, prop: Option<u32>, label: Option<u32>) -> Option<u64> {
        self.vector_cache
            .load()
            .iter()
            .filter_map(|((_, _, _, p, l), slot)| {
                let s = slot.load()?;
                let reads = Some(*p) == prop
                    || label.is_some_and(|t| l.contains(&t))
                    || prop.is_some_and(|t| s.value.base.filter_tokens.contains(&Some(t)));
                reads.then_some(s.at)
            })
            .min()
    }

    /// Retract every vector index snapshot: the fail-closed answer to a
    /// poisoned property or label log, as the range index and membership
    /// retracts are (`ChangeLog::record`). Rare, so all of them.
    /// And of the point indexes, which read the same property logs.
    pub(crate) fn retract_vector_indexes(&self) {
        self.retract_point_indexes();
        for slot in self.vector_cache.load().values() {
            slot.retract();
        }
    }

    // ── Relationship vector indexes (D4) ────────────────────────────────
    //
    // The same snapshot (`VectorBase` + dead ids + delta) over RELATIONSHIPS
    // of the index's types, caught up from `rel_prop_log` — the relationship
    // property writes `create_rel`, `set_prop` and `delete_rel` record — in
    // a cache of their own (`rel_vector_cache`). A relationship's type never
    // changes, so the property log alone carries every change an index over
    // it can see: a write, a removal, a creation, a deletion. A relationship
    // index takes no filter properties.

    /// The snapshot relationship vector index `index` (over `types`.`prop`)
    /// answers from — current, caught up, folded, or built.
    pub(crate) fn rel_vector_view(
        &self,
        index: &str,
        types: &[String],
        prop: &str,
        config: &VectorConfig,
        dim: usize,
        exact_max: usize,
    ) -> Result<VectorView, GraphError> {
        // An index over an encrypted property (or filter column) is never
        // declared, but an ENCRYPT racing the CREATE can leave one: it is
        // neither built nor served, so no snapshot shared by every session
        // holds values the column withholds (the rev 275 review).
        if let Some(p) = std::iter::once(prop).chain(config.filter_props.iter().map(String::as_str)).find(|p| self.is_encrypted_property(p)) {
            return Err(GraphError::SchemaConflict(format!(
                "index `{index}` covers the encrypted property `{p}`: it is neither built nor served (drop the index)"
            )));
        }
        let similarity = config.similarity;
        let empty = || VectorView {
            snap: Arc::new(VectorSnapshot::new(VectorBase::build(
                dim,
                similarity,
                Vec::new(),
                Vec::new(),
                false,
                0,
                config,
                None,
            ))),
            built_ann: false,
            members: 0,
        };
        let Some(prop_token) = self.token_peek("prop:", &self.props, prop) else {
            return Ok(empty());
        };
        let type_tokens: Vec<u32> = types
            .iter()
            .filter_map(|t| self.token_peek("typ:", &self.types, t))
            .collect();
        if type_tokens.is_empty() {
            return Ok(empty());
        }
        let key: VectorKey = (
            index.to_string(),
            def_digest(types, prop, config),
            dim,
            prop_token,
            type_tokens.clone(),
        );
        let slot = slot_in(&self.rel_vector_cache, &key, VECTOR_CACHE_MAX);
        let seed = seed_of(index);
        let mut current: Option<Arc<Snapshot<VectorSnapshot>>> = None;
        if let Some(snap) = slot.load() {
            if snap.at >= self.rel_prop_epoch(prop_token) {
                counted!("graph.relationship vector index still current");
                current = Some(snap);
            } else if let Some(next) =
                self.rel_vector_caught_up(&slot, &snap, prop_token, &type_tokens, dim, similarity)?
            {
                current = Some(next);
            }
        }
        let mut built_ann = false;
        let snap = match current {
            Some(s) => s,
            None => {
                let (s, ann) = self.rel_vector_build(
                    &slot,
                    &key,
                    prop_token,
                    &type_tokens,
                    dim,
                    similarity,
                    exact_max,
                    seed,
                    config,
                )?;
                built_ann = ann;
                s
            }
        };
        let wants_ann = similarity == Similarity::Cosine && snap.value.live() > exact_max;
        let snap = if snap.value.needs_fold() || (wants_ann && !snap.value.base.has_ann()) {
            let folded = Arc::new(Snapshot {
                at: snap.at,
                value: Arc::new(snap.value.folded(wants_ann, seed, config, self.exec().as_deref())),
            });
            counted!("graph.relationship vector index folded");
            if wants_ann {
                built_ann = true;
            }
            slot.publish_refold(&snap, Arc::clone(&folded));
            folded
        } else {
            snap
        };
        self.prune_rel_prop_log(prop_token);
        let members = self.type_edge_count(&Some(type_tokens)) as usize;
        Ok(VectorView {
            snap: Arc::clone(&snap.value),
            built_ann,
            members,
        })
    }

    /// Carry a relationship vector snapshot forward from its property log,
    /// or `None` to rebuild.
    fn rel_vector_caught_up(
        &self,
        slot: &Arc<Slot<VectorSnapshot>>,
        snap: &Arc<Snapshot<VectorSnapshot>>,
        prop_token: u32,
        type_tokens: &[u32],
        dim: usize,
        similarity: Similarity,
    ) -> Result<Option<Arc<Snapshot<VectorSnapshot>>>, GraphError> {
        let mut ids: BTreeSet<u64> = BTreeSet::new();
        // Taken under the log's lock, read after it (`ChangeLog::delta_since`),
        // and the publish stamp clamped below the writers in flight in the
        // same section (ledger L-1520).
        let (delta, at) = {
            let logs = self.rel_prop_log.borrow();
            let Some(log) = logs.get(&prop_token) else {
                return Ok(None);
            };
            if !log.covers(snap.at) {
                return Ok(None);
            }
            (log.delta_since(snap.at), self.fenced(log.epoch()))
        };
        self.fire_catch_up_section_hook();
        for (_ts, (body, _key)) in delta.iter() {
            if let Ok(b) = <[u8; 8]>::try_from(body.as_slice()) {
                ids.insert(u64::from_be_bytes(b));
            }
        }
        let mut changes: Vec<VectorChange> = Vec::with_capacity(ids.len());
        for id in ids {
            changes.push((id, self.committed_rel_row(id, prop_token, type_tokens, dim, similarity)?));
        }
        let value = match snap.value.with_changes(&changes) {
            Some(next) => {
                counted!("graph.relationship vector index incrementally maintained");
                Arc::new(next)
            }
            None => Arc::clone(&snap.value),
        };
        let next = Arc::new(Snapshot { at, value });
        slot.publish_snapshot(Arc::clone(&next));
        Ok(Some(next))
    }

    /// Build a relationship vector snapshot from the store: the property's
    /// column over relationships, those of the index's types.
    #[allow(clippy::too_many_arguments)]
    fn rel_vector_build(
        &self,
        slot: &Arc<Slot<VectorSnapshot>>,
        key: &VectorKey,
        prop_token: u32,
        type_tokens: &[u32],
        dim: usize,
        similarity: Similarity,
        exact_max: usize,
        seed: u64,
        config: &VectorConfig,
    ) -> Result<(Arc<Snapshot<VectorSnapshot>>, bool), GraphError> {
        let _build = slot.enter_build();
        if let Some(snap) = slot.load() {
            if snap.at >= self.rel_prop_epoch(prop_token) {
                counted!("graph.relationship vector index built by another worker");
                return Ok((snap, false));
            }
        }
        // The log before the scan, as every derived build does.
        self.rel_prop_log
            .borrow_mut()
            .entry(prop_token)
            .or_insert_with(|| self.new_rel_prop_log());
        let at = self.store.now_ts();
        let mut entries: Vec<(u64, VectorRow)> = Vec::new();
        let mut rows = 0usize;
        // Every relationship's embedding read as it streams, reserved,
        // measured and stopped as the node build is (ledger L-2099).
        let mut build = VectorBuildHold::new(dim);
        let built = std::cell::Cell::new(0usize);
        let mut corrupt: Option<GraphError> = None;
        let complete = self.store.scan_column_each(
            &self.rels,
            &[],
            prop_token,
            at,
            &mut |read| build.look(built.get(), 0, read),
            &mut |body, tagged| {
                if corrupt.is_some() {
                    return;
                }
                let Ok(id_bytes) = <[u8; 8]>::try_from(body) else {
                    return;
                };
                // The relationship's type, from its record as it stood at `at`.
                let Some(bytes) = self.store.get_at(&self.rels, body, at) else {
                    return;
                };
                let rec = match Record::decode(&bytes) {
                    Ok(rec) => rec,
                    Err(e) => {
                        corrupt = Some(GraphError::Corrupt(format!("{e:?}")));
                        return;
                    }
                };
                if !rel_type_in(&rec, type_tokens) {
                    return;
                }
                rows += 1;
                let Some(v) = numeric_list(crate::decode_prop_opt(tagged)) else {
                    return;
                };
                if v.len() != dim {
                    return;
                }
                if let Some(p) = prepared(&v, similarity) {
                    entries.push((u64::from_be_bytes(id_bytes), (p, Vec::new())));
                    built.set(entries.len());
                }
            },
        );
        if let Some(e) = corrupt {
            return Err(e);
        }
        if !complete {
            return Err(build.stopped());
        }
        build.measure(built.get(), 0, 0);
        if let Some(value) = self.adopted_vector_snapshot(
            crate::retrieval_sidecar::Kind::RelVector,
            key,
            similarity,
            config.codes(),
            &[],
            seed,
            &entries,
        ) {
            self.widen_rel_prop_log(prop_token, rows);
            let ann = value.base.has_ann();
            let snap = Arc::new(Snapshot {
                at: self.fenced(at),
                value: Arc::new(value),
            });
            if self.may_keep_build_over([prop_token]) {
                slot.publish_snapshot(Arc::clone(&snap));
            }
            return Ok((snap, ann));
        }
        let ann = similarity == Similarity::Cosine && entries.len() > exact_max;
        let base = VectorBase::build(
            dim,
            similarity,
            entries,
            Vec::new(),
            ann,
            seed,
            config,
            self.exec().as_deref(),
        );
        counted!("graph.relationship vector index built");
        self.widen_rel_prop_log(prop_token, rows);
        let snap = Arc::new(Snapshot {
            at: self.fenced(at),
            value: Arc::new(VectorSnapshot::new(base)),
        });
        if self.may_keep_build_over([prop_token]) {
            slot.publish_snapshot(Arc::clone(&snap));
        }
        Ok((snap, ann))
    }

    /// Relationship `id`'s committed row for a relationship index: its
    /// prepared embedding when it is of one of `type_tokens` and holds an
    /// indexable vector, else `None`.
    fn committed_rel_row(
        &self,
        id: u64,
        prop_token: u32,
        type_tokens: &[u32],
        dim: usize,
        similarity: Similarity,
    ) -> Result<Option<VectorRow>, GraphError> {
        let Some(bytes) = self.store.get(&self.rels, &id.to_be_bytes()) else {
            return Ok(None);
        };
        let rec = Record::decode(&bytes).map_err(|e| GraphError::Corrupt(format!("{e:?}")))?;
        if !rel_type_in(&rec, type_tokens) {
            return Ok(None);
        }
        Ok(rec
            .get(PropertyId(prop_token))
            .and_then(|tagged| numeric_list(crate::decode_prop_opt(tagged)))
            .filter(|v| v.len() == dim)
            .and_then(|v| prepared(&v, similarity))
            .map(|v| (v, Vec::new())))
    }

    /// The committed embedding relationship `id` holds under `prop_token`,
    /// read from its record — the relationship form of `committed_values`.
    pub(crate) fn committed_rel_vector(&self, id: u64, prop_token: u32) -> Result<Option<Vec<f64>>, GraphError> {
        let Some(bytes) = self.store.get(&self.rels, &id.to_be_bytes()) else {
            return Ok(None);
        };
        let rec = Record::decode(&bytes).map_err(|e| GraphError::Corrupt(format!("{e:?}")))?;
        Ok(rec
            .get(PropertyId(prop_token))
            .and_then(|tagged| numeric_list(crate::decode_prop_opt(tagged))))
    }

    /// Build relationship vector index `index`'s snapshot ahead of its first
    /// query — the startup warm: at the declared dimension, or at the length
    /// of the first stored vector among the property's first
    /// `VECTOR_WARM_SAMPLE` relationships of the index's types.
    pub(crate) fn warm_rel_vector_index(
        &self,
        index: &str,
        types: &[String],
        prop: &str,
        config: &VectorConfig,
    ) -> bool {
        let dim = match config.dimensions {
            Some(d) => d,
            None => {
                let Some(token) = self.token_peek("prop:", &self.props, prop) else {
                    return false;
                };
                let type_tokens: Vec<u32> = types
                    .iter()
                    .filter_map(|t| self.token_peek("typ:", &self.types, t))
                    .collect();
                let at = self.store.now_ts();
                // The first `VECTOR_WARM_SAMPLE` relationships carrying the
                // property, read as the column streams and no further: it
                // gathered the whole column of every relationship to look at
                // its first thousand (ledger L-2099).
                let looked = std::cell::Cell::new(0usize);
                let found: std::cell::Cell<Option<usize>> = std::cell::Cell::new(None);
                let mut stop = crate::build_budget::ScanStop::build();
                self.store.scan_column_each(
                    &self.rels,
                    &[],
                    token,
                    at,
                    &mut |_| found.get().is_none() && looked.get() < VECTOR_WARM_SAMPLE && stop.look(0),
                    &mut |body, tagged| {
                        if found.get().is_some() || looked.get() >= VECTOR_WARM_SAMPLE {
                            return;
                        }
                        looked.set(looked.get() + 1);
                        let Some(bytes) = self.store.get_at(&self.rels, body, at) else {
                            return;
                        };
                        let Ok(rec) = Record::decode(&bytes) else {
                            return;
                        };
                        if rel_type_in(&rec, &type_tokens) {
                            found.set(numeric_list(crate::decode_prop_opt(tagged)).map(|v| v.len()).filter(|d| *d > 0));
                        }
                    },
                );
                match found.get() {
                    Some(d) => d,
                    None => return false,
                }
            }
        };
        let exact_max = match config.similarity {
            Similarity::Cosine => self.vector_exact_max.get(),
            Similarity::Euclidean | Similarity::Dot => usize::MAX,
        };
        self.rel_vector_view(index, types, prop, config, dim, exact_max)
            .is_ok_and(|v| v.snap.live() > 0)
    }

    /// The oldest snapshot any relationship vector index over property
    /// `token` stands at — the floor its log is pruned to.
    pub(crate) fn rel_vector_log_floor(&self, token: u32) -> Option<u64> {
        self.rel_vector_cache
            .load()
            .iter()
            .filter(|((_, _, _, p, _), _)| *p == token)
            .filter_map(|(_, slot)| slot.load().map(|s| s.at))
            .min()
    }

    /// Retract every relationship vector index snapshot: the fail-closed
    /// answer to a poisoned relationship property log.
    pub(crate) fn retract_rel_vector_indexes(&self) {
        for slot in self.rel_vector_cache.load().values() {
            slot.retract();
        }
    }

}

/// What one indexed row costs a vector index's build while it reads, besides
/// its `dim` coordinates of four bytes: its id and its vector's header, and
/// its place in the build's map. An estimate from the layout, as the build
/// budget's are.
const VECTOR_ROW_BYTES: u64 = 64;

/// What one filter value a vector index's build keeps costs it besides the
/// value's own heap bytes: its id, the value, and its place in the column's
/// map. An estimate from the layout, as [`VECTOR_ROW_BYTES`] is.
const VECTOR_FILTER_ENTRY_BYTES: u64 = 8 + std::mem::size_of::<Value>() as u64 + 32;

/// What a filter value `v` a vector index's build keeps costs it.
fn filter_value_bytes(v: &Value) -> u64 {
    VECTOR_FILTER_ENTRY_BYTES.saturating_add(crate::value_heap_bytes(v) as u64)
}

/// A vector index's build while it reads its columns (ledger L-2099): its
/// reservation, measured at what it holds — its rows, the filter values it
/// keeps, and what the column read holds — as they grow, and grown a step at
/// a time past it, so the memory line names the build at its size and the
/// reclaim weighs it with the statement running it; and its stop, read every
/// window and every 1,024 rows.
struct VectorBuildHold {
    reserved: crate::build_budget::Reservation,
    stop: crate::build_budget::ScanStop,
    /// What one row holds.
    row_bytes: u64,
}

impl VectorBuildHold {
    fn new(dim: usize) -> VectorBuildHold {
        VectorBuildHold {
            reserved: crate::build_budget::reserve_vector_build(0),
            stop: crate::build_budget::ScanStop::build(),
            row_bytes: VECTOR_ROW_BYTES.saturating_add((dim as u64).saturating_mul(4)),
        }
    }

    /// Measure what the build holds: `rows` built, `kept` bytes of filter
    /// values, and `read` bytes the column read holds; its reservation grown
    /// past it. What it holds.
    fn measure(&mut self, rows: usize, kept: u64, read: u64) -> u64 {
        let holds = (rows as u64)
            .saturating_mul(self.row_bytes)
            .saturating_add(kept)
            .saturating_add(read);
        self.reserved.measured(holds);
        while holds > self.reserved.bytes() {
            self.reserved.grow_always(crate::build_budget::BUILD_STEP_BYTES);
        }
        holds
    }

    /// The column read's look, told the bytes the read holds (`read`), with
    /// `rows` built and `kept` bytes of filter values kept so far: measured,
    /// its reservation grown past it, and whether the build goes on.
    fn look(&mut self, rows: usize, kept: u64, read: u64) -> bool {
        let holds = self.measure(rows, kept, read);
        self.stop.look(holds)
    }

    /// Why the build stopped, nothing of it published.
    fn stopped(self) -> GraphError {
        counted!("graph.a vector index build was stopped and published nothing");
        self.stop.stopped()
    }
}

/// A numeric list as `f64`s, or `None` for anything else.
pub(crate) fn numeric_list(v: Option<Value>) -> Option<Vec<f64>> {
    let items = match v {
        Some(Value::List(items)) => items,
        // A VECTOR property: its coordinates, whatever their type.
        Some(Value::Vector(x)) => return Some(x.to_f64()),
        _ => return None,
    };
    let mut out = Vec::with_capacity(items.len());
    for i in items.iter() {
        match i {
            Value::Float(f) => out.push(*f),
            Value::Int(n) => out.push(*n as f64),
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(entries: Vec<(u64, Vec<f32>)>, ann: bool) -> VectorBase {
        let rows = entries.into_iter().map(|(id, v)| (id, (v, Vec::new()))).collect();
        VectorBase::build(2, Similarity::Cosine, rows, Vec::new(), ann, 7, &VectorConfig::default(), None)
    }

    /// A base with one filter column (token 1) holding an integer per row.
    fn filtered(entries: Vec<(u64, Vec<f32>, Value)>, ann: bool) -> VectorBase {
        let rows = entries.into_iter().map(|(id, v, f)| (id, (v, vec![f]))).collect();
        VectorBase::build(2, Similarity::Cosine, rows, vec![Some(1)], ann, 7, &VectorConfig::default(), None)
    }

    fn row(v: Vec<f32>) -> Option<VectorRow> {
        Some((v, Vec::new()))
    }

    fn unit(x: f32, y: f32) -> Vec<f32> {
        let n = (x * x + y * y).sqrt();
        vec![x / n, y / n]
    }

    #[test]
    fn a_catch_up_clones_the_changes_and_shares_the_base() {
        let s = VectorSnapshot::new(base(vec![(1, unit(1.0, 0.0)), (2, unit(0.0, 1.0))], false));
        let next = s.with_changes(&[(3, row(unit(1.0, 1.0)))]).expect("a change");
        assert!(Arc::ptr_eq(&s.base, &next.base), "the base is shared, not copied");
        assert_eq!(next.live(), 3);
        assert_eq!(next.pending(), 1);
    }

    #[test]
    fn a_write_that_changes_nothing_is_not_a_change() {
        let s = VectorSnapshot::new(base(vec![(1, unit(1.0, 0.0))], false));
        // The same vector again, and an id outside the index going away.
        assert!(s.with_changes(&[(1, row(unit(1.0, 0.0))), (9, None)]).is_none());
    }

    #[test]
    fn a_reembedded_base_row_is_dead_in_the_base_and_live_in_the_delta() {
        let s = VectorSnapshot::new(base(vec![(1, unit(1.0, 0.0)), (2, unit(0.0, 1.0))], false));
        let next = s.with_changes(&[(1, row(unit(0.0, 1.0)))]).expect("a change");
        assert!(next.dead.contains(&1));
        assert!(next.delta.contains_key(&1));
        assert_eq!(next.live(), 2);
        // And back again: revived in the base, gone from the delta.
        let back = next.with_changes(&[(1, row(unit(1.0, 0.0)))]).expect("a change");
        assert_eq!((back.dead.len(), back.delta.len(), back.live()), (0, 0, 2));
    }

    #[test]
    fn a_fold_holds_exactly_the_live_vectors() {
        let s = VectorSnapshot::new(base(vec![(1, unit(1.0, 0.0)), (2, unit(0.0, 1.0))], false));
        let next = s
            .with_changes(&[(2, None), (5, row(unit(1.0, 1.0)))])
            .expect("changes");
        let folded = next.folded(false, 7, &VectorConfig::default(), None);
        assert_eq!(folded.pending(), 0);
        assert_eq!(folded.base.ids, vec![1, 5]);
        assert_eq!(folded.live_entries(), next.live_entries());
    }

    #[test]
    fn candidates_merge_the_base_and_the_delta_and_skip_the_dead() {
        let s = VectorSnapshot::new(base(vec![(1, unit(1.0, 0.0)), (2, unit(0.0, 1.0))], false));
        let next = s
            .with_changes(&[(1, None), (3, row(unit(1.0, 0.1)))])
            .expect("changes");
        let (ids, ann) = next.candidates(&unit(1.0, 0.0), 10, 100);
        assert!(!ann);
        assert_eq!(ids, vec![3, 2], "3 is nearest, 1 is dead");
    }

    #[test]
    fn a_fold_is_needed_past_the_threshold_only() {
        let entries: Vec<(u64, Vec<f32>)> = (0..10).map(|i| (i, unit(1.0, i as f32))).collect();
        let s = VectorSnapshot::new(base(entries, false));
        assert!(!s.needs_fold());
        let many: Vec<VectorChange> = (100..100 + VECTOR_FOLD_MIN as u64 + 1)
            .map(|i| (i, row(unit(1.0, 2.0))))
            .collect();
        assert!(s.with_changes(&many).expect("changes").needs_fold());
    }

    #[test]
    fn a_filter_value_of_an_unsupported_type_is_held_as_null() {
        assert_eq!(filter_value_of(Some(Value::Int(3))), Value::Int(3));
        assert_eq!(filter_value_of(Some(Value::Str("a".into()))), Value::Str("a".into()));
        assert_eq!(filter_value_of(Some(Value::Date(19000))), Value::Date(19000));
        assert_eq!(filter_value_of(Some(Value::List(vec![Value::Int(1)].into()))), Value::Null);
        assert_eq!(filter_value_of(Some(Value::Map(BTreeMap::new()))), Value::Null);
        assert_eq!(filter_value_of(None), Value::Null);
    }

    #[test]
    fn every_operator_follows_cyphers_three_valued_rules() {
        let (one, two) = (Value::Int(1), Value::Int(2));
        assert!(filter_passes(&one, FilterOp::Eq, &Value::Float(1.0)));
        assert!(filter_passes(&one, FilterOp::Lt, &two));
        assert!(filter_passes(&two, FilterOp::Gt, &one));
        assert!(filter_passes(&one, FilterOp::Le, &one) && filter_passes(&one, FilterOp::Ge, &one));
        assert!(!filter_passes(&two, FilterOp::Le, &one) && !filter_passes(&one, FilterOp::Ge, &two));
        let list = Value::List(vec![Value::Int(5), Value::Int(2)].into());
        assert!(filter_passes(&two, FilterOp::In, &list));
        assert!(!filter_passes(&one, FilterOp::In, &list));
        // Null, and a comparison across types, pass nothing.
        for op in [FilterOp::Eq, FilterOp::Lt, FilterOp::Gt, FilterOp::Le, FilterOp::Ge] {
            assert!(!filter_passes(&Value::Null, op, &one), "{op:?} null");
            assert!(!filter_passes(&one, op, &Value::Null), "{op:?} against null");
            assert!(!filter_passes(&one, op, &Value::Str("1".into())), "{op:?} across types");
        }
        assert!(!filter_passes(&Value::Null, FilterOp::In, &Value::List(vec![Value::Null].into())));
        for (text, op) in [("=", FilterOp::Eq), ("<", FilterOp::Lt), (">=", FilterOp::Ge), ("in", FilterOp::In)] {
            assert_eq!(FilterOp::parse(text), Some(op));
        }
        assert_eq!(FilterOp::parse("<>"), None, "Neo4j's SEARCH has no `<>`");
    }

    /// A pass over the whole index that was told to stop goes no further.
    #[test]
    fn an_exact_pass_hears_its_statements_stop() {
        let rows: Vec<(u64, Vec<f32>, Value)> = (1..=12).map(|i| (i, unit(1.0, i as f32), Value::Int(1))).collect();
        let s = VectorSnapshot::new(filtered(rows, false));
        let (q, look) = (unit(1.0, 0.0), crate::search_effort::Look { exact: true, ef: None });
        let restrict = Restrict {
            any_of: vec![vec![(0, FilterOp::Eq, Value::Int(1))]],
            ids: None,
            look,
        };
        let found = || (s.candidates_by(&q, 12, 1, look).0.len(), s.candidates_restricted(&q, 12, 1, &restrict).0.len());
        assert_eq!(found(), (12, 12));
        let told = Some(std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)));
        assert_eq!(engram_cypher::cancel::with_cancel(told, found), (0, 0), "an exact pass goes on after a stop");
    }

    #[test]
    fn a_filtered_search_scores_only_the_passing_rows() {
        // Row i points at angle i; its filter value is i % 3.
        let rows: Vec<(u64, Vec<f32>, Value)> = (1..=12)
            .map(|i| (i, unit(1.0, i as f32 / 4.0), Value::Int((i % 3) as i64)))
            .collect();
        let s = VectorSnapshot::new(filtered(rows, false));
        let q = unit(1.0, 0.0);
        let preds = vec![(0, FilterOp::Eq, Value::Int(0))];
        let (ids, arm, passing) = s.candidates_filtered(&q, 10, 100, &preds);
        assert_eq!(arm, FilteredArm::Exact);
        assert_eq!(passing, 4);
        assert_eq!(ids, vec![3, 6, 9, 12], "the multiples of three, nearest first");
        // A conjunction narrows it.
        let preds = vec![(0, FilterOp::Eq, Value::Int(0)), (0, FilterOp::Eq, Value::Int(0))];
        assert_eq!(s.candidates_filtered(&q, 10, 100, &preds).0.len(), 4);
        let none = vec![(0, FilterOp::Gt, Value::Int(5))];
        assert_eq!(s.candidates_filtered(&q, 10, 100, &none), (Vec::new(), FilteredArm::Exact, 0));
    }

    #[test]
    fn a_changed_filter_value_is_an_override_and_is_counted_once() {
        let rows = vec![(1, unit(1.0, 0.0), Value::Int(1)), (2, unit(0.0, 1.0), Value::Int(2))];
        let s = VectorSnapshot::new(filtered(rows, false));
        // Same vector, new filter value: the base row stays live, the value
        // is overridden, and the change counts once.
        let next = s
            .with_changes(&[(1, Some((unit(1.0, 0.0), vec![Value::Int(7)])))])
            .expect("a change");
        assert_eq!((next.dead.len(), next.delta.len(), next.pending()), (0, 0, 1));
        let q = unit(1.0, 0.0);
        let seven = vec![(0, FilterOp::Eq, Value::Int(7))];
        assert_eq!(next.candidates_filtered(&q, 5, 100, &seven).0, vec![1]);
        assert!(s.candidates_filtered(&q, 5, 100, &seven).0.is_empty(), "the old snapshot is untouched");
        // Back to the base's value: no override left.
        let back = next
            .with_changes(&[(1, Some((unit(1.0, 0.0), vec![Value::Int(1)])))])
            .expect("a change");
        assert_eq!(back.pending(), 0);
        // A new row: in the delta with its values, counted once.
        let added = s
            .with_changes(&[(3, Some((unit(1.0, 1.0), vec![Value::Int(7)])))])
            .expect("a change");
        assert_eq!(added.pending(), 1);
        assert_eq!(added.candidates_filtered(&q, 5, 100, &seven).0, vec![3]);
        // And a fold keeps every value where it belongs.
        let folded = added.folded(false, 7, &VectorConfig::default(), None);
        assert_eq!(folded.live_entries(), added.live_entries());
        assert_eq!(folded.candidates_filtered(&q, 5, 100, &seven).0, vec![3]);
    }

    #[test]
    fn a_selective_filter_over_an_hnsw_still_returns_every_passing_row_up_to_k() {
        // 3,000 rows on the unit circle; only every 500th passes. The HNSW
        // cannot be relied on to find six rows scattered around the circle
        // in its first fetch, so the search must widen or top up exactly:
        // either way all six come back.
        let rows: Vec<(u64, Vec<f32>, Value)> = (0..3000u64)
            .map(|i| {
                let a = i as f32 * 0.002_094_4; // 2π / 3000
                (i, vec![a.cos(), a.sin()], Value::Bool(i % 500 == 0))
            })
            .collect();
        let s = VectorSnapshot::new(filtered(rows, true));
        assert!(s.base.has_ann());
        let preds = vec![(0, FilterOp::Eq, Value::Bool(true))];
        let (ids, arm, passing) = s.candidates_filtered(&[1.0, 0.0], 10, 100, &preds);
        assert_eq!(passing, 6);
        assert_eq!(arm, FilteredArm::Exact, "six passing rows are under the crossover");
        let mut got = ids.clone();
        got.sort_unstable();
        assert_eq!(got, vec![0, 500, 1000, 1500, 2000, 2500]);
        // A crossover of 2 is scaled by the beam the search would run: at
        // 0.2% selectivity it asks for 3,000 candidates, a beam of 12,000
        // against the unfiltered 400, so the allowance is 60 rows and the six
        // are scanned.
        let (_, arm, _) = s.candidates_filtered(&[1.0, 0.0], 10, 2, &preds);
        assert_eq!(arm, FilteredArm::Exact, "six rows under a 60-row allowance");
        // With no allowance at all the HNSW is asked, widening or topping
        // up, and still every passing row comes back.
        let (ids, arm, _) = s.candidates_filtered(&[1.0, 0.0], 10, 0, &preds);
        assert_ne!(arm, FilteredArm::Exact);
        assert_eq!(ids.len(), 6, "{arm:?}: {ids:?}");
        assert_eq!(ids[0], 0, "the nearest passing row first");
    }

    // ─── A build across an ENCRYPT (the library review's #16) ───────────────

    /// A graph sealed at rest whose vector index `tagged` over `(:Doc).v`
    /// filters on `tag`, holding `n` documents, and its key ring.
    fn tagged_docs(n: u64) -> (Graph, Arc<engram_crypto::KeyRing>) {
        let rng = Arc::new(engram_crypto::SystemKeyRng::new());
        let ring = Arc::new(engram_crypto::KeyRing::new(
            Arc::new(engram_crypto::LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(engram_crypto::MemoryKeyTable::new()),
            rng,
            engram_crypto::KeyRingConfig::default(),
        ));
        let store = engram_store::Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
        let g = Graph::new(store, engram_key::Realm(7), engram_key::Namespace(1));
        ring.provision(engram_key::Realm(7), 1).expect("the tenant key");
        for q in std::iter::once("CREATE VECTOR INDEX tagged FOR (d:Doc) ON d.v WITH [d.tag]".to_string())
            .chain((0..n).map(|i| format!("CREATE (:Doc {{v: [1.0, {}.0, 0.5], tag: {}}})", i % 7, i % 3)))
        {
            let stmt = engram_cypher::parse_any(&q).unwrap_or_else(|e| panic!("{q}: {e}"));
            crate::run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
        }
        (g, ring)
    }

    /// `tag` encrypted on `g`, as an `ENCRYPT` installs it.
    fn encrypt_tag(g: &Graph, ring: &engram_crypto::KeyRing) {
        let k = ring.create_column_key(engram_key::Realm(7), 1).expect("a column key");
        let mut cat = g.column_catalog();
        cat.columns.insert(
            "tag".into(),
            crate::ColumnDef {
                mode: engram_crypto::column::Mode::Randomized,
                keys: vec![k],
                audit_reads: false,
                state: crate::ColumnPhase::Active,
            },
        );
        g.set_columns(cat).expect("encrypted");
    }

    /// `tagged`'s labels and configuration, and the key a build of it is
    /// cached under.
    fn tagged_key(g: &Graph) -> (Vec<String>, VectorConfig, VectorKey) {
        let (labels, prop, config) = g
            .scan_index_defs()
            .into_iter()
            .find_map(|(name, def)| match def {
                crate::IndexDef::Vector { labels, prop, config } if name == "tagged" => Some((labels, prop, config)),
                _ => None,
            })
            .expect("the index is declared");
        let pt = g.token_peek("prop:", &g.props, &prop).expect("`v` has a token");
        let lt: Vec<u32> = labels.iter().filter_map(|l| g.token_peek("lbl:", &g.labels, l)).collect();
        let key = ("tagged".to_string(), def_digest(&labels, &prop, &config), 3, pt, lt);
        (labels, config, key)
    }

    /// A build already under way when the property it filters on is
    /// encrypted — its slot in the cache, still empty — publishes into a
    /// slot the `ENCRYPT` let go of: what it read in the clear is kept by no
    /// cache. Here its index was dropped while it built, so the `ENCRYPT`
    /// finds no declared index covering the property, and the slot is
    /// judged by its snapshot alone, of which it has none yet.
    #[test]
    fn a_vector_slot_still_being_built_when_its_filter_property_is_encrypted_is_let_go() {
        let (g, ring) = tagged_docs(20);
        let (_, config, key) = tagged_key(&g);
        let stmt = engram_cypher::parse_any("DROP INDEX tagged").expect("parses");
        crate::run_stmt(&g, &stmt, BTreeMap::new()).expect("dropped");
        // The build read the definition before the drop, and reaches the
        // cache after it.
        let slot = slot_in(&g.vector_cache, &key, VECTOR_CACHE_MAX);
        encrypt_tag(&g, &ring);
        // The build finishes now, with the filter column it read before.
        let tag = g.token_peek("prop:", &g.props, "tag").expect("`tag` has a token");
        let rows = (0..20u64)
            .map(|i| (i, (unit(1.0, i as f32), vec![Value::Int((i % 3) as i64)])))
            .collect();
        let held = VectorBase::build(2, Similarity::Cosine, rows, vec![Some(tag)], false, 7, &config, None);
        slot.publish(1, Arc::new(VectorSnapshot::new(held)));
        assert!(
            g.vector_index_stats("tagged").is_empty(),
            "a snapshot holding the encrypted filter column, as read in the clear, is still cached"
        );
    }

    /// A build that passed `vector_view`'s look before an `ENCRYPT` of its
    /// filter property and reached the cache after it — in a slot that
    /// `ENCRYPT` never saw — serves its own statement and keeps nothing.
    #[test]
    fn a_vector_build_that_straddles_an_encrypt_of_its_filter_property_is_not_kept() {
        let (g, ring) = tagged_docs(20);
        let (labels, config, key) = tagged_key(&g);
        encrypt_tag(&g, &ring);
        let slot = slot_in(&g.vector_cache, &key, VECTOR_CACHE_MAX);
        let filters = [g.token_peek("prop:", &g.props, "tag")];
        let sources = VectorSources {
            prop_token: key.3,
            label_tokens: &key.4,
            filter_tokens: &filters,
        };
        let (snap, _) = g
            .vector_build(&slot, &key, &sources, &labels, 3, config.similarity, 1_000, seed_of("tagged"), &config)
            .expect("the build serves its statement");
        assert_eq!(snap.value.live(), 20, "the control: the build read every document");
        assert!(g.vector_index_stats("tagged").is_empty(), "a build across the ENCRYPT was published to the cache");
    }
}
