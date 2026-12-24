//! Hybrid search — the remediation plan's D9: several ranked retrievals of
//! one query, fused by reciprocal rank (RRF), in one procedure.
//!
//! # The fusion is the application's, reproduced exactly
//!
//! The application this was built for fuses dense and lexical retrieval in
//! its own code, and this module is held to reproduce it, not to improve on it —
//! the plan's condition for replacing the application's fusion is that the
//! answers are the same:
//!
//! * `RRF(d) = Σ weight_s / (k + rank_s(d))` over the sources that returned
//!   `d`, with `rank` 1-based and `k` 60 by default ([`rrf_fuse`]);
//! * a weight that is absent or not positive counts as 1: a configured source
//!   never silently contributes nothing;
//! * contributions are added in source order, so the floating-point sum is the
//!   same sum;
//! * the ranking is a STABLE sort by score, so tied candidates keep the order
//!   in which they were first seen — not their ids;
//! * several indexes of ONE embedding space are merged by score first
//!   ([`merge_by_score`], the application's `mergeByScore`), so RRF sees one
//!   dense source beside the lexical one, which is the shape it is valid for;
//! * the reported score is the RRF score MAX-NORMALISED over the result
//!   (`toCandidates`), and the overlap — the fraction of results more than one
//!   source returned — is reported beside it (`seedOverlap`).

use std::collections::BTreeMap;

/// The RRF damping constant, Cormack et al.'s and the application's.
pub const RRF_K: f64 = 60.0;

/// One source's ranked ids, best first.
#[derive(Debug, Clone, PartialEq)]
pub struct RankedList {
    /// The source's name, reported per result.
    pub source: String,
    /// Its weight; absent or not positive counts as 1.
    pub weight: Option<f64>,
    /// Ids, best first. Position is the signal.
    pub ids: Vec<u64>,
}

/// One fused result.
#[derive(Debug, Clone, PartialEq)]
pub struct Fused {
    /// The node.
    pub id: u64,
    /// Its RRF score.
    pub rrf: f64,
    /// The sources that returned it, in source order.
    pub sources: Vec<String>,
    /// Its rank in each source that returned it, 1-based.
    pub ranks: BTreeMap<String, u64>,
}

/// Fuse ranked lists by reciprocal rank — `rrfFuse`, exactly.
#[must_use]
pub fn rrf_fuse(lists: &[RankedList], k: f64) -> Vec<Fused> {
    let mut order: Vec<u64> = Vec::new();
    let mut acc: BTreeMap<u64, Fused> = BTreeMap::new();
    for list in lists {
        let weight = match list.weight {
            Some(w) if w > 0.0 => w,
            _ => 1.0,
        };
        for (index, id) in list.ids.iter().enumerate() {
            let rank = index as u64 + 1;
            let contribution = weight / (k + rank as f64);
            match acc.get_mut(id) {
                Some(f) => {
                    f.rrf += contribution;
                    f.sources.push(list.source.clone());
                    f.ranks.entry(list.source.clone()).or_insert(rank);
                }
                None => {
                    order.push(*id);
                    acc.insert(
                        *id,
                        Fused {
                            id: *id,
                            rrf: contribution,
                            sources: vec![list.source.clone()],
                            ranks: BTreeMap::from([(list.source.clone(), rank)]),
                        },
                    );
                }
            }
        }
    }
    let mut out: Vec<Fused> = order
        .into_iter()
        .map(|id| acc.remove(&id).expect("every seen id was accumulated"))
        .collect();
    // STABLE, as JavaScript's sort is: ties keep first-seen order.
    out.sort_by(|a, b| b.rrf.total_cmp(&a.rrf));
    out
}

/// Several ranked lists of ONE embedding space merged into one, best score
/// first — `mergeByScore`: a node returned twice keeps its better score, and
/// ties keep first-seen order.
#[must_use]
pub fn merge_by_score(lists: &[Vec<(u64, f64)>]) -> Vec<u64> {
    let mut order: Vec<u64> = Vec::new();
    let mut best: BTreeMap<u64, f64> = BTreeMap::new();
    for list in lists {
        for (id, score) in list {
            match best.get_mut(id) {
                Some(s) => {
                    if *score > *s {
                        *s = *score;
                    }
                }
                None => {
                    order.push(*id);
                    best.insert(*id, *score);
                }
            }
        }
    }
    let mut merged: Vec<(u64, f64)> = order.into_iter().map(|id| (id, best[&id])).collect();
    merged.sort_by(|a, b| b.1.total_cmp(&a.1));
    merged.into_iter().map(|(id, _)| id).collect()
}

/// The fraction of fused results more than one source returned — RRF's
/// premise as a number (`seedOverlap`).
#[must_use]
pub fn overlap(fused: &[Fused]) -> f64 {
    if fused.is_empty() {
        return 0.0;
    }
    fused.iter().filter(|f| f.sources.len() > 1).count() as f64 / fused.len() as f64
}

/// Each result's RRF score over the best one's — `toCandidates`' `seedScore`.
#[must_use]
pub fn normalised(fused: &[Fused]) -> Vec<f64> {
    let top = fused.iter().map(|f| f.rrf).fold(0.0f64, f64::max);
    fused
        .iter()
        .map(|f| if top <= 0.0 { 0.0 } else { f.rrf / top })
        .collect()
}
