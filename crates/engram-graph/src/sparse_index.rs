//! SPARSE indexes — the remediation plan's D8: learned sparse retrieval
//! (BGE-M3's lexical weights, SPLADE) as an inverted index over a SPARSE
//! property, `CREATE SPARSE INDEX name FOR (n:Label) ON (n.prop)
//! [WITH [n.a, …]] [OPTIONS {…}]`, searched by
//! `engram.sparse.search(index, query, k, {idf, filter})`.
//!
//! # A derived structure, under the one rule
//!
//! The index is caught up from its sources' change logs — the label's
//! membership, the property's values and each filter property's values —
//! never rebuilt because they moved. A snapshot is an immutable BASE plus
//! the changes since: DEAD base ids (deleted, re-written, left the label)
//! and a DELTA of live documents the base does not hold. A catch-up clones
//! only the dead set and the delta; past a threshold the changes are FOLDED
//! into a new base. A snapshot is published whole, so a search never sees
//! half of one.
//!
//! # The base
//!
//! Documents are numbered by DENSE ORDINAL in id order, so a posting is a
//! four-byte ordinal and a weight, held column-wise per term: eight bytes a
//! posting in `f32`, five with one-byte codes (`sparse.quantization.enabled`,
//! a per-term affine code, `lo + code × step`). Every block of [`BLOCK`]
//! postings records the largest and smallest weight in it.
//!
//! # Search: block-max WAND, exact
//!
//! Document at a time over the base in ordinal order (Ding and Suel's
//! block-max WAND). A document is scored only when the best weights of the
//! terms it could hold — per list, then per block — could lift it into the
//! top `k` found so far; a run of documents that cannot is skipped whole.
//! The bounds are CONSERVATIVE, so the answer is exactly the exhaustive one:
//!
//! * a term's bound is `max(q·hi, q·lo, 0)`, valid for any sign of weight;
//! * a document is skipped only when its bound, plus a margin covering the
//!   floating-point error of both sums, is BELOW the k-th score: a document
//!   that could tie the k-th (and win the tie by a smaller id) is scored;
//! * a scored document's terms are summed in QUERY TERM ORDER from 0.0, the
//!   order an exhaustive term-at-a-time pass adds them in, so the score
//!   carries the same bits.
//!
//! The delta is scored directly, first, so the floor it sets prunes the base.
//! With `{idf: true}` each query weight is multiplied by the term's inverse
//! document frequency over the LIVE documents,
//! `ln(1 + (N − df + 0.5) / (df + 0.5))` — Qdrant's IDF modifier.
//!
//! Over one-byte codes the ranking is by the codes, `k × expansion`
//! candidates deep, and every candidate is RESCORED from its stored value,
//! so a score is always exact; which documents are found may differ.
//!
//! # Filters
//!
//! Properties declared with `WITH [...]` are held as columns beside the
//! postings, maintained from their own logs. A filtered search computes the
//! passing set exactly and treats a document outside it as absent, so it
//! returns `min(k, passing documents sharing a term)` rows.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::sync::Arc;

use engram_cypher::{SparseValue, Value};
use engram_observe::counted;
use engram_store::{PropertyId, Record};

use crate::derived::{ChangeLog, Slot, Snapshot, slot_in};
use crate::schema::SparseConfig;
use crate::vector_index::{FilterOp, VectorFilter, filter_passes, filter_value_of};
use crate::{Graph, GraphError, LABEL_LOG_CAP};

/// `(index name, definition digest, label token, property token)`. The
/// digest keeps a dropped and re-created index (other codes, other filter
/// properties) from being answered by its predecessor's snapshot.
pub(crate) type SparseKey = (String, u64, u32, u32);
/// The cache of sparse index snapshots.
pub(crate) type SparseCache = BTreeMap<SparseKey, Arc<Slot<SparseSnapshot>>>;

/// Sparse index slots kept.
const SPARSE_CACHE_MAX: usize = 32;
/// Pending changes carried over a base before a search folds them: at least
/// this many, or a quarter of the base.
const SPARSE_FOLD_MIN: usize = 4_096;
/// Postings per block: the unit block-max pruning skips.
pub(crate) const BLOCK: usize = 64;

/// A term's weights, as the base holds them.
enum Weights {
    /// As written.
    F32(Vec<f32>),
    /// One byte a weight: `lo + code × step`. `lo` and `step` are `f64` so an
    /// extreme range cannot overflow the step.
    U8 { codes: Vec<u8>, lo: f64, step: f64 },
}

impl Weights {
    fn codes_of(raw: &[f32]) -> Weights {
        let lo = raw.iter().copied().fold(f32::INFINITY, f32::min);
        let hi = raw.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let (lo, hi) = (f64::from(lo), f64::from(hi));
        let step = if hi > lo { (hi - lo) / 255.0 } else { 0.0 };
        let codes = raw
            .iter()
            .map(|w| {
                if step > 0.0 {
                    ((f64::from(*w) - lo) / step).round().clamp(0.0, 255.0) as u8
                } else {
                    0
                }
            })
            .collect();
        Weights::U8 { codes, lo, step }
    }

    /// Posting `i`'s weight, as the search reads it.
    fn get(&self, i: usize) -> f32 {
        match self {
            Weights::F32(w) => w[i],
            Weights::U8 { codes, lo, step } => (lo + f64::from(codes[i]) * step) as f32,
        }
    }

    fn bytes(&self) -> usize {
        match self {
            Weights::F32(w) => w.len() * std::mem::size_of::<f32>(),
            Weights::U8 { codes, .. } => codes.len() + 2 * std::mem::size_of::<f64>(),
        }
    }
}

/// One term's postings: ordinals ascending, their weights, and per block of
/// [`BLOCK`] postings its `(largest, smallest)` weight and last ordinal.
struct Postings {
    ords: Vec<u32>,
    weights: Weights,
    blocks: Vec<(f32, f32, u32)>,
    /// `(largest, smallest)` over the whole list.
    range: (f32, f32),
}

impl Postings {
    fn new(pairs: &[(u32, f32)], quantized: bool) -> Postings {
        let ords: Vec<u32> = pairs.iter().map(|p| p.0).collect();
        let raw: Vec<f32> = pairs.iter().map(|p| p.1).collect();
        let weights = if quantized {
            Weights::codes_of(&raw)
        } else {
            Weights::F32(raw)
        };
        let n = ords.len();
        let mut blocks = Vec::with_capacity(n.div_ceil(BLOCK));
        let mut range = (f32::NEG_INFINITY, f32::INFINITY);
        for b in 0..n.div_ceil(BLOCK) {
            let end = ((b + 1) * BLOCK).min(n);
            let (mut hi, mut lo) = (f32::NEG_INFINITY, f32::INFINITY);
            for i in b * BLOCK..end {
                // The DECODED weight: a bound must hold for what is scored.
                let w = weights.get(i);
                hi = hi.max(w);
                lo = lo.min(w);
            }
            blocks.push((hi, lo, ords[end - 1]));
            range = (range.0.max(hi), range.1.min(lo));
        }
        Postings {
            ords,
            weights,
            blocks,
            range,
        }
    }

    fn bytes(&self) -> usize {
        self.ords.len() * std::mem::size_of::<u32>()
            + self.weights.bytes()
            + self.blocks.len() * std::mem::size_of::<(f32, f32, u32)>()
    }
}

/// The most a posting of weight in `[lo, hi]` can add to a score for query
/// weight `q`, and never less than nothing: a document without the term
/// gains 0 from it, so a bound below 0 would not bound that document.
fn bound(q: f64, hi: f32, lo: f32) -> f64 {
    (q * f64::from(hi)).max(q * f64::from(lo)).max(0.0)
}

/// A document as the delta holds it: its value, and its filter values in
/// the index's declared order (`Value::Null` where it has none).
#[derive(PartialEq)]
pub(crate) struct SparseDoc {
    value: Arc<SparseValue>,
    filters: Vec<Value>,
}

/// The immutable part of a snapshot.
pub(crate) struct SparseBase {
    /// Node ids in ascending order; a document's ordinal is its position.
    ids: Vec<u64>,
    postings: BTreeMap<u32, Postings>,
    /// Per filter property, per ordinal.
    filters: Vec<Vec<Value>>,
    /// The filter properties' tokens when the base was built, `None` for a
    /// property nothing had written yet. Such a property has no change log,
    /// so a write to it before its token existed was recorded nowhere this
    /// index reads: a token appearing sends the index to a rebuild.
    pub(crate) filter_tokens: Vec<Option<u32>>,
    quantized: bool,
}

impl SparseBase {
    fn build(
        docs: BTreeMap<u64, SparseDoc>,
        filter_tokens: Vec<Option<u32>>,
        quantized: bool,
    ) -> Result<SparseBase, GraphError> {
        // Ordinals are `u32`, and `u32::MAX` marks an exhausted list.
        if docs.len() >= u32::MAX as usize {
            return Err(GraphError::BadPropertyValue(format!(
                "a sparse index holds fewer than {} documents",
                u32::MAX
            )));
        }
        let mut lists: BTreeMap<u32, Vec<(u32, f32)>> = BTreeMap::new();
        let mut ids = Vec::with_capacity(docs.len());
        let mut filters: Vec<Vec<Value>> = vec![Vec::with_capacity(docs.len()); filter_tokens.len()];
        for (ord, (id, doc)) in docs.into_iter().enumerate() {
            ids.push(id);
            for (t, w) in doc.value.terms.iter().zip(&doc.value.weights) {
                lists.entry(*t).or_default().push((ord as u32, *w));
            }
            for (col, v) in filters.iter_mut().zip(doc.filters) {
                col.push(v);
            }
        }
        let postings = lists
            .into_iter()
            .map(|(t, pairs)| (t, Postings::new(&pairs, quantized)))
            .collect();
        Ok(SparseBase {
            ids,
            postings,
            filters,
            filter_tokens,
            quantized,
        })
    }

    fn holds(&self, id: u64) -> bool {
        self.ids.binary_search(&id).is_ok()
    }

    /// Every document, reassembled from the postings — for a fold of an
    /// `f32` base (codes cannot give the weights back; that fold reads the
    /// store).
    fn documents(&self) -> BTreeMap<u64, SparseDoc> {
        let mut pairs: Vec<(Vec<u32>, Vec<f32>)> = vec![(Vec::new(), Vec::new()); self.ids.len()];
        for (t, list) in &self.postings {
            for (i, ord) in list.ords.iter().enumerate() {
                let p = &mut pairs[*ord as usize];
                p.0.push(*t);
                p.1.push(list.weights.get(i));
            }
        }
        pairs
            .into_iter()
            .enumerate()
            .map(|(ord, (terms, weights))| {
                (
                    self.ids[ord],
                    SparseDoc {
                        value: Arc::new(SparseValue { terms, weights }),
                        filters: self.filters.iter().map(|col| col[ord].clone()).collect(),
                    },
                )
            })
            .collect()
    }

    fn posting_bytes(&self) -> usize {
        self.postings.values().map(Postings::bytes).sum::<usize>()
            + self.ids.len() * std::mem::size_of::<u64>()
    }
}

/// A published sparse index: a base and the changes carried over it.
pub(crate) struct SparseSnapshot {
    base: Arc<SparseBase>,
    dead: Arc<BTreeSet<u64>>,
    delta: Arc<BTreeMap<u64, Arc<SparseDoc>>>,
}

/// One change: a document's current value and filters, or `None` when it no
/// longer belongs (deleted, left the label, no longer SPARSE).
pub(crate) type SparseChange = (u64, Option<SparseDoc>);

/// What a sparse search did — reported, never inferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SparsePlan {
    /// Documents the index held.
    pub live: usize,
    /// Live documents passing the filter; `None` for an unfiltered search.
    pub passing: Option<usize>,
    /// Documents scored in full. Block-max WAND skips a document whose
    /// terms' best weights cannot lift it into the top `k`, so this is at
    /// most the documents sharing a term with the query, and usually far
    /// fewer.
    pub scored: usize,
    /// Whether the ranking was over one-byte codes, its candidates rescored.
    pub quantized: bool,
}

/// A candidate: its score, its id, and whether the score is exact (from
/// `f32` weights or a delta document) rather than from codes.
struct Kept {
    score: f64,
    id: u64,
    exact: bool,
}

// GREATER IS WORSE: a lower score, or the same score and a higher id — the
// heap's top is the worst kept, the one a better candidate displaces.
impl Ord for Kept {
    fn cmp(&self, other: &Self) -> Ordering {
        other.score.total_cmp(&self.score).then(self.id.cmp(&other.id))
    }
}
impl PartialOrd for Kept {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Kept {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for Kept {}

/// The best `want` candidates seen.
struct TopK {
    want: usize,
    heap: BinaryHeap<Kept>,
}

impl TopK {
    /// The worst kept score once `want` are kept: what a candidate must at
    /// least reach.
    fn floor(&self) -> Option<f64> {
        if self.heap.len() < self.want {
            return None;
        }
        self.heap.peek().map(|k| k.score)
    }

    fn offer(&mut self, k: Kept) {
        if self.heap.len() < self.want {
            self.heap.push(k);
        } else if self.heap.peek().is_some_and(|worst| k < *worst) {
            self.heap.pop();
            self.heap.push(k);
        }
    }
}

/// One query term's walk over its postings.
struct Cursor<'a> {
    /// The term's position in the query: scores are summed in this order.
    ix: usize,
    q: f64,
    list: &'a Postings,
    pos: usize,
    /// The list's bound.
    ub: f64,
}

impl Cursor<'_> {
    /// The current ordinal; `u32::MAX` once exhausted.
    fn doc(&self) -> u32 {
        self.list.ords.get(self.pos).copied().unwrap_or(u32::MAX)
    }

    /// The block holding the first posting at or after `target`, without
    /// moving: `None` when there is none.
    fn block_of(&self, target: u32) -> Option<usize> {
        let from = self.pos / BLOCK;
        let b = from + self.list.blocks[from.min(self.list.blocks.len())..]
            .partition_point(|blk| blk.2 < target);
        (b < self.list.blocks.len()).then_some(b)
    }

    /// Move to the first posting at or after `target`.
    fn seek(&mut self, target: u32) {
        if self.doc() >= target {
            return;
        }
        let Some(b) = self.block_of(target) else {
            self.pos = self.list.ords.len();
            return;
        };
        let start = (b * BLOCK).max(self.pos);
        let end = ((b + 1) * BLOCK).min(self.list.ords.len());
        self.pos = start + self.list.ords[start..end].partition_point(|o| *o < target);
    }

    /// The bound of the block holding the first posting at or after
    /// `target`, and that block's last ordinal (`u32::MAX` past the end).
    fn block_bound(&self, target: u32) -> (f64, u32) {
        match self.block_of(target) {
            Some(b) => {
                let (hi, lo, last) = self.list.blocks[b];
                (bound(self.q, hi, lo), last)
            }
            None => (0.0, u32::MAX),
        }
    }
}

impl SparseSnapshot {
    /// Bytes this snapshot holds: its base's ids and postings, and an id for
    /// each document its base no longer answers for or that was written
    /// since. What the memory report attributes to a sparse vector index
    /// (ledger L-2281); the filter values and the documents written since
    /// the base are not counted, so a floor.
    pub(crate) fn bytes(&self) -> usize {
        self.base.ids.len() * std::mem::size_of::<u64>()
            + self.base.postings.values().map(Postings::bytes).sum::<usize>()
            + (self.dead.len() + self.delta.len()) * std::mem::size_of::<u64>()
    }

    fn new(base: SparseBase) -> SparseSnapshot {
        SparseSnapshot {
            base: Arc::new(base),
            dead: Arc::new(BTreeSet::new()),
            delta: Arc::new(BTreeMap::new()),
        }
    }

    /// Documents searched.
    pub(crate) fn live(&self) -> usize {
        self.base.ids.len() - self.dead.len() + self.delta.len()
    }

    /// Changes carried over the base.
    pub(crate) fn pending(&self) -> usize {
        self.dead.len() + self.delta.len()
    }

    fn needs_fold(&self) -> bool {
        self.pending() > SPARSE_FOLD_MIN.max(self.base.ids.len() / 4)
    }

    /// This snapshot with `changes` applied, or `None` when none changes
    /// what it holds.
    fn with_changes(&self, changes: Vec<SparseChange>) -> Option<SparseSnapshot> {
        let mut dead = (*self.dead).clone();
        let mut delta = (*self.delta).clone();
        let mut changed = false;
        for (id, now) in changes {
            if self.base.holds(id) {
                changed |= dead.insert(id);
            }
            match now {
                Some(doc) => {
                    if delta.get(&id).is_none_or(|old| **old != doc) {
                        delta.insert(id, Arc::new(doc));
                        changed = true;
                    }
                }
                None => changed |= delta.remove(&id).is_some(),
            }
        }
        changed.then(|| SparseSnapshot {
            base: Arc::clone(&self.base),
            dead: Arc::new(dead),
            delta: Arc::new(delta),
        })
    }

    /// The pending changes folded into a new `f32` base.
    fn folded(&self) -> Result<SparseSnapshot, GraphError> {
        let mut docs = self.base.documents();
        docs.retain(|id, _| !self.dead.contains(id));
        for (id, d) in self.delta.iter() {
            docs.insert(
                *id,
                SparseDoc {
                    value: Arc::clone(&d.value),
                    filters: d.filters.clone(),
                },
            );
        }
        Ok(SparseSnapshot::new(SparseBase::build(
            docs,
            self.base.filter_tokens.clone(),
            false,
        )?))
    }

    /// How many live documents hold `term`.
    fn df(&self, term: u32) -> usize {
        let base = self.base.postings.get(&term).map_or(0, |l| {
            l.ords
                .iter()
                .filter(|o| !self.dead.contains(&self.base.ids[**o as usize]))
                .count()
        });
        base + self
            .delta
            .values()
            .filter(|d| d.value.terms.binary_search(&term).is_ok())
            .count()
    }

    /// The query's weights, term order, each multiplied by its IDF when
    /// `idf`.
    pub(crate) fn query_weights(&self, query: &SparseValue, idf: bool) -> Vec<(u32, f64)> {
        let n = self.live() as f64;
        query
            .terms
            .iter()
            .zip(&query.weights)
            .map(|(t, w)| {
                let w = f64::from(*w);
                if idf {
                    let df = self.df(*t) as f64;
                    (*t, w * (1.0 + (n - df + 0.5) / (df + 0.5)).ln())
                } else {
                    (*t, w)
                }
            })
            .collect()
    }

    /// The best `want` documents for `weights` among the live ones passing
    /// `preds`, best first, as `(id, score, exact)`, and what the search
    /// did. See the module comment for why the answer is the exhaustive one.
    pub(crate) fn search(
        &self,
        weights: &[(u32, f64)],
        want: usize,
        preds: &[(usize, FilterOp, Value)],
    ) -> (Vec<(u64, f64, bool)>, SparsePlan) {
        let base = &self.base;
        let passes = |filters: &dyn Fn(usize) -> Value| -> bool {
            preds.iter().all(|(col, op, operand)| filter_passes(&filters(*col), *op, operand))
        };
        // The passing set over the base, exactly, when there is a filter.
        let passing: Option<Vec<bool>> = (!preds.is_empty()).then(|| {
            (0..base.ids.len())
                .map(|ord| {
                    !self.dead.contains(&base.ids[ord])
                        && passes(&|col| base.filters[col][ord].clone())
                })
                .collect()
        });
        let mut plan = SparsePlan {
            live: self.live(),
            passing: None,
            scored: 0,
            quantized: base.quantized,
        };
        let mut top = TopK {
            want,
            heap: BinaryHeap::new(),
        };
        if want == 0 || weights.is_empty() {
            return (Vec::new(), plan);
        }

        // The delta, directly and first: the floor it sets prunes the base.
        let mut delta_passing = 0usize;
        for (id, d) in self.delta.iter() {
            if !preds.is_empty() {
                if !passes(&|col| d.filters[col].clone()) {
                    continue;
                }
                delta_passing += 1;
            }
            if let Some(s) = score_of(weights, &d.value) {
                plan.scored += 1;
                top.offer(Kept {
                    score: s,
                    id: *id,
                    exact: true,
                });
            }
        }
        if let Some(bits) = &passing {
            plan.passing = Some(bits.iter().filter(|b| **b).count() + delta_passing);
        }

        // The base: block-max WAND.
        let mut cursors: Vec<Cursor<'_>> = weights
            .iter()
            .enumerate()
            .filter_map(|(ix, (t, q))| {
                let list = base.postings.get(t)?;
                Some(Cursor {
                    ix,
                    q: *q,
                    list,
                    pos: 0,
                    ub: bound(*q, list.range.0, list.range.1),
                })
            })
            .collect();
        // A score sums at most `n` terms, each at most `m_i` in magnitude:
        // its rounding error, and a bound's, are each under n·ε/2·Σm_i. A
        // bound is compared with this margin added, so rounding can never
        // skip a document that belongs in the answer.
        let magnitude: f64 = cursors
            .iter()
            .map(|c| (c.q * f64::from(c.list.range.0)).abs().max((c.q * f64::from(c.list.range.1)).abs()))
            .sum();
        let margin = 2.0 * (weights.len() as f64) * f64::EPSILON * magnitude;
        let exact = !base.quantized;
        let mut contrib: Vec<(usize, f64)> = Vec::with_capacity(cursors.len());
        loop {
            cursors.sort_by_key(|c| c.doc());
            let floor = top.floor();
            // The pivot: the first cursor at which the bounds so far could
            // reach the floor. Every document before its ordinal is held
            // only by the cursors before it, whose bounds cannot.
            let mut acc = 0.0f64;
            let mut pivot = None;
            for (i, c) in cursors.iter().enumerate() {
                if c.doc() == u32::MAX {
                    break;
                }
                acc += c.ub;
                if floor.is_none_or(|f| acc + margin >= f) {
                    pivot = Some(i);
                    break;
                }
            }
            let Some(p) = pivot else { break };
            let pd = cursors[p].doc();
            let mut last = p;
            while last + 1 < cursors.len() && cursors[last + 1].doc() == pd {
                last += 1;
            }
            // The block-max check: the blocks holding `pd` (or the next
            // posting after it) bound every document up to the first block
            // end, and the cursors past `last` start later still.
            if let Some(f) = floor {
                let mut sum = 0.0f64;
                let mut next = cursors.get(last + 1).map_or(u32::MAX, |c| c.doc());
                for c in &cursors[..=last] {
                    let (b, block_last) = c.block_bound(pd);
                    sum += b;
                    next = next.min(block_last.saturating_add(1));
                }
                if sum + margin < f {
                    for c in &mut cursors[..=last] {
                        c.seek(next);
                    }
                    continue;
                }
            }
            if cursors[0].doc() == pd {
                let ord = pd as usize;
                let live = match &passing {
                    Some(bits) => bits[ord],
                    None => !self.dead.contains(&base.ids[ord]),
                };
                if live {
                    plan.scored += 1;
                    contrib.clear();
                    for c in &cursors[..=last] {
                        contrib.push((c.ix, c.q * f64::from(c.list.weights.get(c.pos))));
                    }
                    // Query term order, from 0.0: the exhaustive pass's sum.
                    contrib.sort_unstable_by_key(|x| x.0);
                    let score = contrib.iter().fold(0.0f64, |s, (_, c)| s + c);
                    top.offer(Kept {
                        score,
                        id: base.ids[ord],
                        exact,
                    });
                }
                for c in &mut cursors[..=last] {
                    c.pos += 1;
                }
            } else {
                for c in &mut cursors[..p] {
                    c.seek(pd);
                }
            }
        }
        let out = top
            .heap
            .into_sorted_vec()
            .into_iter()
            .map(|k| (k.id, k.score, k.exact))
            .collect();
        (out, plan)
    }
}

/// `value`'s score for `weights`, summed in query term order from 0.0, or
/// `None` when it shares no term.
fn score_of(weights: &[(u32, f64)], value: &SparseValue) -> Option<f64> {
    let mut s = 0.0f64;
    let mut hit = false;
    for (t, qw) in weights {
        if let Ok(i) = value.terms.binary_search(t) {
            s += qw * f64::from(value.weights[i]);
            hit = true;
        }
    }
    hit.then_some(s)
}

/// A stored value as a document of the index: a SPARSE property, or `None`.
fn sparse_of(v: Option<Value>) -> Option<Arc<SparseValue>> {
    match v {
        Some(Value::Sparse(s)) => Some(s),
        _ => None,
    }
}

/// A node record's document: its SPARSE property `pt` and its filter values,
/// or `None` when the property is absent or not SPARSE.
fn doc_of(bytes: &[u8], pt: u32, filter_tokens: &[Option<u32>]) -> Result<Option<SparseDoc>, GraphError> {
    let rec = Record::decode(bytes).map_err(|e| GraphError::Corrupt(format!("{e:?}")))?;
    let Some(value) = sparse_of(rec.get(PropertyId(pt)).and_then(crate::decode_prop_opt)) else {
        return Ok(None);
    };
    let filters = filter_tokens
        .iter()
        .map(|t| filter_value_of(t.and_then(|t| rec.get(PropertyId(t))).and_then(crate::decode_prop_opt)))
        .collect();
    Ok(Some(SparseDoc { value, filters }))
}

/// A definition's digest, for the cache key.
fn def_digest(label: &str, prop: &str, config: &SparseConfig) -> u64 {
    let text = format!("{label}\u{0}{prop}\u{0}{config:?}");
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

/// Where a sparse index reads from.
struct SparseSources<'a> {
    label: &'a str,
    label_token: u32,
    prop_token: u32,
    filter_tokens: &'a [Option<u32>],
    quantized: bool,
}

impl Graph {
    /// The snapshot sparse index `index` answers from, current as of this
    /// call (current already, caught up, folded, or built), with its
    /// property's token; `None` when nothing ever carried the label or the
    /// property.
    pub(crate) fn sparse_view(
        &self,
        index: &str,
        label: &str,
        prop: &str,
        config: &SparseConfig,
    ) -> Result<Option<(Arc<SparseSnapshot>, u32)>, GraphError> {
        // An index over an encrypted property (or filter column) is never
        // declared, but an ENCRYPT racing the CREATE can leave one: it is
        // neither built nor served, so no snapshot shared by every session
        // holds values the column withholds (the rev 275 review).
        if let Some(p) = std::iter::once(prop).chain(config.filter_props.iter().map(String::as_str)).find(|p| self.is_encrypted_property(p)) {
            return Err(GraphError::SchemaConflict(format!(
                "index `{index}` covers the encrypted property `{p}`: it is neither built nor served (drop the index)"
            )));
        }
        let (Some(lt), Some(pt)) = (
            self.token_peek("lbl:", &self.labels, label),
            self.token_peek("prop:", &self.props, prop),
        ) else {
            return Ok(None);
        };
        let filter_tokens: Vec<Option<u32>> = config
            .filter_props
            .iter()
            .map(|p| self.token_peek("prop:", &self.props, p))
            .collect();
        let sources = SparseSources {
            label,
            label_token: lt,
            prop_token: pt,
            filter_tokens: &filter_tokens,
            quantized: config.quantized,
        };
        let key: SparseKey = (index.to_string(), def_digest(label, prop, config), lt, pt);
        let slot = slot_in(&self.sparse_cache, &key, SPARSE_CACHE_MAX);
        let epoch = self.sparse_epoch(&sources);
        let mut current = None;
        if let Some(s) = slot.load() {
            // A filter property that has gained a token since the base was
            // built had writes no log recorded for this index: rebuild.
            if s.value.base.filter_tokens == filter_tokens {
                if s.at >= epoch {
                    counted!("graph.sparse index still current");
                    current = Some(s);
                } else {
                    current = self.sparse_caught_up(&slot, &s, &sources)?;
                }
            } else {
                counted!("graph.sparse index rebuilt for a new filter property");
            }
        }
        let snap = match current {
            Some(s) => s,
            None => self.sparse_build(&slot, &sources)?,
        };
        if snap.value.needs_fold() {
            let folded = if snap.value.base.quantized {
                // Codes cannot give the weights back: the base's live
                // documents are read from the store AT THE SNAPSHOT'S STAMP,
                // which is exactly the content it holds, and coded afresh.
                // Re-coding decoded weights instead would compound the
                // rounding at every fold.
                match self.sparse_fold_coded(&snap.value, snap.at, pt)? {
                    Some(f) => {
                        counted!("graph.sparse index folded from the store");
                        f
                    }
                    None => {
                        // A document no longer readable at the stamp: build
                        // afresh, in place of this snapshot.
                        counted!("graph.sparse index rebuilt to fold");
                        slot.retract();
                        let built = self.sparse_build(&slot, &sources)?;
                        return Ok(Some((Arc::clone(&built.value), pt)));
                    }
                }
            } else {
                counted!("graph.sparse index folded");
                snap.value.folded()?
            };
            let folded = Arc::new(Snapshot {
                at: snap.at,
                value: Arc::new(folded),
            });
            slot.publish_refold(&snap, Arc::clone(&folded));
            return Ok(Some((Arc::clone(&folded.value), pt)));
        }
        Ok(Some((Arc::clone(&snap.value), pt)))
    }

    /// The newest change to any source: the label, the property, and every
    /// filter property.
    fn sparse_epoch(&self, s: &SparseSources<'_>) -> u64 {
        let mut e = self.prop_epoch(s.prop_token).max(self.label_epoch(s.label_token));
        for t in s.filter_tokens.iter().flatten() {
            e = e.max(self.prop_epoch(*t));
        }
        e
    }

    /// Build from the store: every committed member's SPARSE property and
    /// filter values.
    fn sparse_build(
        &self,
        slot: &Arc<Slot<SparseSnapshot>>,
        s: &SparseSources<'_>,
    ) -> Result<Arc<Snapshot<SparseSnapshot>>, GraphError> {
        let _build = slot.enter_build();
        if let Some(snap) = slot.load() {
            if snap.value.base.filter_tokens == s.filter_tokens
                && snap.at >= self.sparse_epoch(s)
                && !snap.value.needs_fold()
            {
                counted!("graph.sparse index built by another worker");
                return Ok(snap);
            }
        }
        // Every log before the scan, as every derived build does.
        {
            let mut logs = self.prop_log.borrow_mut();
            for t in std::iter::once(s.prop_token).chain(s.filter_tokens.iter().flatten().copied()) {
                logs.entry(t).or_insert_with(|| self.new_prop_log());
            }
        }
        self.label_log
            .borrow_mut()
            .entry(s.label_token)
            .or_insert_with(|| ChangeLog::new(LABEL_LOG_CAP));
        let at = self.store.now_ts();
        let held = self.held_before_the_members(at);
        let members = self.members_committed(Some(s.label))?;
        crate::build_members_read_seam(self);
        let mut docs = BTreeMap::new();
        let mut rows = 0usize;
        for id in members.iter() {
            rows += 1;
            if let Some(d) = self.committed_doc(id, s.prop_token, s.filter_tokens)? {
                docs.insert(id, d);
            }
        }
        self.widen_prop_log(s.prop_token, rows);
        for t in s.filter_tokens.iter().flatten() {
            self.widen_prop_log(*t, rows);
        }
        counted!("graph.sparse index built");
        let snap = Arc::new(Snapshot {
            at: held,
            value: Arc::new(SparseSnapshot::new(SparseBase::build(
                docs,
                s.filter_tokens.to_vec(),
                s.quantized,
            )?)),
        });
        // Encrypted since its look, it read the property in the clear: it
        // serves this statement, and no cache keeps it (the library review's
        // #16).
        if self.may_keep_build_over(std::iter::once(s.prop_token).chain(s.filter_tokens.iter().flatten().copied())) {
            slot.publish_snapshot(Arc::clone(&snap));
        }
        Ok(snap)
    }

    /// Carry a snapshot forward from the logs, or `None` to rebuild.
    fn sparse_caught_up(
        &self,
        slot: &Arc<Slot<SparseSnapshot>>,
        snap: &Arc<Snapshot<SparseSnapshot>>,
        s: &SparseSources<'_>,
    ) -> Result<Option<Arc<Snapshot<SparseSnapshot>>>, GraphError> {
        let mut ids: BTreeSet<u64> = BTreeSet::new();
        // Each log on its own, never two held at once, its entries taken
        // under its lock and read after it (`ChangeLog::delta_since`), and
        // each look stamped in its own section ([`crate::CatchUpStamp`]).
        let mut stamp = crate::CatchUpStamp::above(0);
        for token in std::iter::once(s.prop_token).chain(s.filter_tokens.iter().flatten().copied()) {
            let delta = {
                let logs = self.prop_log.borrow();
                let Some(log) = logs.get(&token) else { return Ok(None) };
                if !log.covers(snap.at) {
                    return Ok(None);
                }
                stamp.look(self, log.epoch());
                log.delta_since(snap.at)
            };
            self.fire_catch_up_section_hook();
            ids.extend(delta.iter().map(|(_ts, change)| change.id));
        }
        {
            let delta = {
                let logs = self.label_log.borrow();
                let Some(log) = logs.get(&s.label_token) else { return Ok(None) };
                if !log.covers(snap.at) {
                    return Ok(None);
                }
                stamp.look(self, log.epoch());
                log.delta_since(snap.at)
            };
            self.fire_catch_up_section_hook();
            ids.extend(delta.iter().map(|(_ts, (id, _joined, _))| *id));
        }
        let members = self.members_committed(Some(s.label))?;
        let mut changes = Vec::with_capacity(ids.len());
        for id in ids {
            let now = if members.contains(id) {
                self.committed_doc(id, s.prop_token, s.filter_tokens)?
            } else {
                None
            };
            changes.push((id, now));
        }
        let value = match snap.value.with_changes(changes) {
            Some(next) => {
                counted!("graph.sparse index incrementally maintained");
                Arc::new(next)
            }
            None => Arc::clone(&snap.value),
        };
        let next = Arc::new(Snapshot {
            at: stamp.at(),
            value,
        });
        slot.publish_snapshot(Arc::clone(&next));
        Ok(Some(next))
    }

    /// Node `id`'s committed document: its SPARSE property `pt` and the
    /// filter values under `filter_tokens`, read from one record; `None`
    /// when the property is absent or not SPARSE.
    fn committed_doc(
        &self,
        id: u64,
        pt: u32,
        filter_tokens: &[Option<u32>],
    ) -> Result<Option<SparseDoc>, GraphError> {
        match self.store.get(&self.nodes, &id.to_be_bytes()) {
            Some(bytes) => doc_of(&bytes, pt, filter_tokens),
            None => Ok(None),
        }
    }

    /// `snap` (a coded base) folded: its live base documents read from the
    /// store at `at`, the snapshot's own stamp, plus its delta, coded into a
    /// new base. `None` when a document the base holds cannot be read there.
    fn sparse_fold_coded(
        &self,
        snap: &SparseSnapshot,
        at: u64,
        pt: u32,
    ) -> Result<Option<SparseSnapshot>, GraphError> {
        let base = &snap.base;
        let mut docs = BTreeMap::new();
        for id in &base.ids {
            if snap.dead.contains(id) {
                continue;
            }
            let Some(bytes) = self.store.get_at(&self.nodes, &id.to_be_bytes(), at) else {
                return Ok(None);
            };
            let Some(d) = doc_of(&bytes, pt, &base.filter_tokens)? else {
                return Ok(None);
            };
            docs.insert(*id, d);
        }
        for (id, d) in snap.delta.iter() {
            docs.insert(
                *id,
                SparseDoc {
                    value: Arc::clone(&d.value),
                    filters: d.filters.clone(),
                },
            );
        }
        Ok(Some(SparseSnapshot::new(SparseBase::build(
            docs,
            base.filter_tokens.clone(),
            true,
        )?)))
    }

    /// The oldest snapshot any sparse index over `prop` (as its property or
    /// a filter property) or `label` stands at — a consumer the log pruners
    /// must count.
    pub(crate) fn sparse_log_floor(&self, prop: Option<u32>, label: Option<u32>) -> Option<u64> {
        self.sparse_cache
            .load()
            .iter()
            .filter_map(|((_, _, lt, pt), slot)| {
                let s = slot.load()?;
                let reads = prop == Some(*pt)
                    || label == Some(*lt)
                    || prop.is_some_and(|t| s.value.base.filter_tokens.contains(&Some(t)));
                reads.then_some(s.at)
            })
            .min()
    }

    /// `engram.sparse.search` — the best `k` nodes of sparse index `index`
    /// for `query`, with their scores.
    pub fn sparse_search(
        &self,
        index: &str,
        query: &SparseValue,
        k: usize,
        idf: bool,
    ) -> Result<Vec<(Value, f64)>, GraphError> {
        Ok(self.sparse_search_filtered(index, query, k, idf, &[])?.0)
    }

    /// [`Graph::sparse_search`] among the documents passing every predicate
    /// in `filters` (a conjunction over the index's `WITH` properties, with
    /// a vector search's rules), and what the search did.
    pub fn sparse_search_filtered(
        &self,
        index: &str,
        query: &SparseValue,
        k: usize,
        idf: bool,
        filters: &[VectorFilter],
    ) -> Result<(Vec<(Value, f64)>, SparsePlan), GraphError> {
        self.sparse_search_filtered_over(index, self.index_def(index)?, query, k, idf, filters)
    }

    /// [`Graph::sparse_search_filtered`] over `def`, the definition of
    /// `index` its caller held (remediation plan M10): a second read could
    /// find the name dropped and created again over a property nothing held.
    pub(crate) fn sparse_search_filtered_over(
        &self,
        index: &str,
        def: Option<crate::schema::IndexDef>,
        query: &SparseValue,
        k: usize,
        idf: bool,
        filters: &[VectorFilter],
    ) -> Result<(Vec<(Value, f64)>, SparsePlan), GraphError> {
        let Some(crate::schema::IndexDef::Sparse { label, prop, config }) = def else {
            return Err(GraphError::SchemaConflict(format!(
                "`{index}` is not a sparse index"
            )));
        };
        let preds = crate::schema::filter_columns("sparse", index, &config.filter_props, filters)?;
        let Some((view, pt)) = self.sparse_view(index, &label, &prop, &config)? else {
            return Ok((Vec::new(), SparsePlan::default()));
        };
        let weights = view.query_weights(query, idf);
        let want = if view.base.quantized {
            ((k as f64) * config.expansion()).ceil().min(usize::MAX as f64) as usize
        } else {
            k
        };
        // What the search holds as it runs, on its statement's meter (ledger
        // L-2068): the passing set over every document of the index when it
        // filters, a byte each, and its candidates — as many as it asks for,
        // and never more than the index's live documents, which is as far as
        // its heap grows — each kept and rescored; then the nodes it answers,
        // each at what it holds, as they are read. Refused past the
        // statement's share, as any charge. A charge of `want` candidates
        // whatever the index held refused a large `k` over a small index for
        // memory it never held (the post-RC 3o review).
        let mut held = crate::stmt_memory::Charge::new();
        let mut base = 0u64;
        if held.counting() {
            let passing = if preds.is_empty() { 0 } else { view.base.ids.len() as u64 };
            let candidate = std::mem::size_of::<(u64, f64, bool)>() as u64;
            let candidates = want.min(view.live()) as u64;
            base = passing.saturating_add(candidates.saturating_mul(candidate));
            held.set(base).map_err(crate::stmt_memory::graph_err)?;
        }
        let (found, plan) = view.search(&weights, want, &preds);
        // Over codes, every candidate is rescored from its stored value, so
        // a score is the exact one; then the best `k` of those.
        let mut ranked: Vec<(u64, f64)> = Vec::with_capacity(found.len());
        for (id, score, exact) in found {
            if exact {
                ranked.push((id, score));
            } else if let Some(d) = self.committed_doc(id, pt, &[])? {
                if let Some(s) = score_of(&weights, &d.value) {
                    ranked.push((id, s));
                }
            }
        }
        if view.base.quantized {
            ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
            ranked.truncate(k);
        }
        let mut out = Vec::with_capacity(ranked.len());
        let (mut nodes, mut charged) = (0u64, 0u64);
        for (id, score) in ranked {
            if let Some(node) = self.node(id)? {
                if held.counting() {
                    nodes = nodes
                        .saturating_add(std::mem::size_of::<f64>() as u64)
                        .saturating_add(crate::stmt_memory::value_bytes(&node));
                    if nodes >= charged.saturating_add(crate::stmt_memory::CHARGE_STEP_BYTES) {
                        charged = nodes;
                        held.set(base.saturating_add(nodes)).map_err(crate::stmt_memory::graph_err)?;
                    }
                }
                out.push((node, score));
            }
        }
        if held.counting() {
            held.set(base.saturating_add(nodes)).map_err(crate::stmt_memory::graph_err)?;
        }
        counted!("graph.sparse searches");
        Ok((out, plan))
    }

    /// Build sparse index `index`'s snapshot ahead of its first query — the
    /// startup warm; `false` when it holds nothing or the build failed,
    /// which a warm counts rather than fails on.
    pub(crate) fn warm_sparse_index(&self, index: &str, label: &str, prop: &str, config: &SparseConfig) -> bool {
        self.sparse_view(index, label, prop, config)
            .is_ok_and(|v| v.is_some_and(|(s, _)| s.live() > 0))
    }

    /// `(live documents, pending changes)` of a sparse index, as last
    /// published — for tests. `None` before its first search.
    pub fn sparse_index_stats(&self, index: &str) -> Option<(usize, usize)> {
        self.sparse_published(index).map(|s| (s.live(), s.pending()))
    }

    /// Bytes the published base of a sparse index holds for its postings
    /// and ids — for tests and the memory budget. `None` before its first
    /// search.
    pub fn sparse_index_bytes(&self, index: &str) -> Option<usize> {
        self.sparse_published(index).map(|s| s.base.posting_bytes())
    }

    fn sparse_published(&self, index: &str) -> Option<Arc<SparseSnapshot>> {
        self.sparse_cache
            .load()
            .iter()
            .find(|((name, ..), _)| name == index)
            .and_then(|(_, slot)| slot.load())
            .map(|s| Arc::clone(&s.value))
    }
}
