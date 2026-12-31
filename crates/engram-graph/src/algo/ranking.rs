//! The best of what each node is compared with, worked out a node at a time
//! and the same at any width.
//!
//! One worker works out a node's whole row, so a row is a function of the graph
//! alone; the rows are put together in the order of the nodes. Equal scores go
//! by the lower node, so no two candidates tie and what is kept does not depend
//! on the order they came in. A pair is worked out from both its nodes: twice
//! the steps of one half of the table, and no lock.

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

use super::kernels::vertex_morsels;
use crate::cancel::cancel_requested;
use crate::scoped_exec::ScopedExec;

/// How many steps a worker takes between two reads of its statement's flag.
/// Steps and not nodes: one node that shares its neighbours with a million
/// others would otherwise hear nothing for as long as it takes.
pub(super) const STEPS_PER_CHECK: usize = 65_536;

/// The bytes a pair of the answer holds: its other node and its score.
pub(super) const PAIR_BYTES: u64 = (std::mem::size_of::<u32>() + std::mem::size_of::<f64>()) as u64;

/// The bytes a pair holds while it is one of the best so far.
pub(super) const HELD_BYTES: u64 = std::mem::size_of::<Held>() as u64;

/// What a worker has done since it last read the flag.
#[derive(Debug, Default)]
pub(super) struct Steps(usize);

impl Steps {
    /// Count `n` more; whether the worker is to stop.
    pub(super) fn stop_after(&mut self, n: usize) -> bool {
        self.0 = self.0.saturating_add(n);
        if self.0 < STEPS_PER_CHECK {
            return false;
        }
        self.0 = 0;
        cancel_requested()
    }
}

/// `part` of `whole`, 0 of nothing: two nodes with nothing to compare are not
/// alike.
pub(super) fn over(part: f64, whole: f64) -> f64 {
    if whole > 0.0 { part / whole } else { 0.0 }
}

/// The length two vectors have together, of the squares of theirs. Taken of the
/// product, so that a vector against itself comes to 1 exactly, but where the
/// product is out of a float's range.
pub(super) fn both_lengths(a: f64, b: f64) -> f64 {
    let product = a * b;
    if product.is_finite() && product > 0.0 { product.sqrt() } else { a.sqrt() * b.sqrt() }
}

/// Which of what a node is compared with it keeps.
#[derive(Debug, Clone, Copy)]
pub(super) struct Keep {
    /// How many.
    pub(super) most: usize,
    /// The least alike and not the most.
    pub(super) lowest: bool,
    /// The least score that counts.
    pub(super) cutoff: f64,
}

/// One candidate. The greatest is the first to be let go of: the lowest rank,
/// and of equal ranks the higher place.
#[derive(Debug, Clone, Copy)]
struct Held {
    /// The score, turned about where the least alike are kept.
    rank: f64,
    place: u64,
}

impl Ord for Held {
    fn cmp(&self, other: &Self) -> Ordering {
        other.rank.total_cmp(&self.rank).then(self.place.cmp(&other.place))
    }
}

impl PartialOrd for Held {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Held {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Held {}

/// The best candidates so far, never more than are kept.
pub(super) struct Best {
    keep: Keep,
    held: BinaryHeap<Held>,
}

impl Best {
    fn new(keep: Keep) -> Best {
        Best { keep, held: BinaryHeap::new() }
    }

    /// Take `node` with its `score`, if it is one of the best so far. A score
    /// that is no number is none.
    pub(super) fn offer(&mut self, node: u32, score: f64) {
        if score.is_nan() || score < self.keep.cutoff {
            return;
        }
        self.take(score, u64::from(node));
    }

    fn take(&mut self, score: f64, place: u64) {
        // One zero, not two: their bits differ, and the order is of bits.
        let score = if score == 0.0 { 0.0 } else { score };
        let new = Held { rank: if self.keep.lowest { -score } else { score }, place };
        if self.held.len() < self.keep.most {
            self.held.push(new);
        } else if let Some(mut last) = self.held.peek_mut() {
            if new < *last {
                *last = new;
            }
        }
    }

    /// Append what is held, the best first, and hold nothing.
    fn drain_into(&mut self, others: &mut Vec<u32>, scores: &mut Vec<f64>) {
        let mut held = std::mem::take(&mut self.held).into_vec();
        held.sort_unstable();
        for h in &held {
            others.push(h.place as u32);
            scores.push(if self.keep.lowest { -h.rank } else { h.rank });
        }
        held.clear();
        self.held = BinaryHeap::from(held);
    }
}

/// Rows of pairs: row `v` stands from `starts[v]` to `starts[v + 1]`.
#[derive(Debug, Default)]
pub(super) struct Rows {
    pub(super) starts: Vec<u64>,
    pub(super) others: Vec<u32>,
    pub(super) scores: Vec<f64>,
}

/// One morsel's rows: how long each is, and what stands in them.
type Part = (Vec<u32>, Vec<u32>, Vec<f64>);

/// The rows `0..n`, each filled by `row` with what its node is compared with,
/// over no more than `workers` of `exec`, each with a `scratch` of its own;
/// `None` once the statement is told to stop. `row` says whether it is.
pub(super) fn ranked<S>(
    n: usize,
    exec: &dyn ScopedExec,
    workers: usize,
    keep: Keep,
    scratch: &(dyn Fn() -> S + Sync),
    row: &(dyn Fn(u32, &mut S, &mut Best, &mut Steps) -> bool + Sync),
) -> Option<Rows> {
    let morsels = vertex_morsels(n, exec);
    let slots: Vec<Mutex<Option<Part>>> = morsels.iter().map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    let stopped = AtomicBool::new(false);
    // One item a worker, and each takes the next morsel until none is left: so
    // there are never more scratches than workers.
    exec.for_each(workers.max(1), &|_| {
        let mut own = scratch();
        let mut best = Best::new(keep);
        let mut steps = Steps::default();
        loop {
            let m = next.fetch_add(1, Relaxed);
            let Some(morsel) = morsels.get(m) else {
                return;
            };
            let mut part: Part = (Vec::with_capacity(morsel.len()), Vec::new(), Vec::new());
            for v in morsel.clone() {
                if stopped.load(Relaxed) || row(v as u32, &mut own, &mut best, &mut steps) {
                    stopped.store(true, Relaxed);
                    return;
                }
                let before = part.1.len();
                best.drain_into(&mut part.1, &mut part.2);
                part.0.push((part.1.len() - before) as u32);
            }
            // It stands until the last is done, so with no room to spare.
            part.1.shrink_to_fit();
            part.2.shrink_to_fit();
            *slots[m].lock().unwrap_or_else(|e| e.into_inner()) = Some(part);
        }
    });
    if stopped.load(Relaxed) || cancel_requested() {
        return None;
    }
    let parts: Vec<Part> =
        slots.into_iter().map(|s| s.into_inner().unwrap_or_else(|e| e.into_inner())).collect::<Option<_>>()?;
    let pairs = parts.iter().map(|(_, others, _)| others.len()).sum();
    let mut rows = Rows {
        starts: Vec::with_capacity(n + 1),
        others: Vec::with_capacity(pairs),
        scores: Vec::with_capacity(pairs),
    };
    let mut at = 0u64;
    rows.starts.push(at);
    for (lens, others, scores) in parts {
        for len in lens {
            at += u64::from(len);
            rows.starts.push(at);
        }
        rows.others.extend_from_slice(&others);
        rows.scores.extend_from_slice(&scores);
    }
    Some(rows)
}

/// Leave of `rows` the `most` best of all, equal scores by the row and then by
/// the place in it; `None` once the statement is told to stop.
pub(super) fn only_the_best(mut rows: Rows, most: usize, lowest: bool) -> Option<Rows> {
    if rows.others.len() <= most {
        return Some(rows);
    }
    let mut best = Best::new(Keep { most, lowest, cutoff: f64::NEG_INFINITY });
    let mut steps = Steps::default();
    for (place, score) in rows.scores.iter().enumerate() {
        best.take(*score, place as u64);
        if steps.stop_after(1) {
            return None;
        }
    }
    let last = best.held.peek().copied()?;
    let (mut from, mut to) = (0usize, 0usize);
    for v in 1..rows.starts.len() {
        let end = rows.starts[v] as usize;
        for place in from..end {
            let score = if rows.scores[place] == 0.0 { 0.0 } else { rows.scores[place] };
            let here = Held { rank: if lowest { -score } else { score }, place: place as u64 };
            if here <= last {
                rows.others[to] = rows.others[place];
                rows.scores[to] = rows.scores[place];
                to += 1;
            }
        }
        from = end;
        rows.starts[v] = to as u64;
    }
    rows.others.truncate(to);
    rows.scores.truncate(to);
    Some(rows)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

    use super::{Best, Keep, STEPS_PER_CHECK, Steps, both_lengths, over, ranked};
    use crate::cancel::with_cancel;
    use crate::scoped_exec::SerialExec;

    /// One node of ten million steps: told to stop, it stops within
    /// `STEPS_PER_CHECK` of them, and nothing is answered.
    #[test]
    fn a_stop_is_heard_inside_one_nodes_row() {
        let taken = AtomicUsize::new(0);
        let keep = Keep { most: 1, lowest: false, cutoff: 0.0 };
        let row = |_: u32, _: &mut (), _: &mut Best, steps: &mut Steps| {
            for _ in 0..10_000_000 {
                taken.fetch_add(1, Relaxed);
                if steps.stop_after(1) {
                    return true;
                }
            }
            false
        };
        let flag = Arc::new(AtomicBool::new(true));
        let rows = with_cancel(Some(flag), || ranked(1, &SerialExec, 1, keep, &|| (), &row));
        assert!(rows.is_none(), "a stopped run answers nothing");
        assert!(taken.load(Relaxed) <= STEPS_PER_CHECK, "it went on for {} steps", taken.load(Relaxed));
    }

    #[test]
    fn the_best_are_kept_and_equal_ones_by_the_lower_node() {
        let offered = [(4u32, 0.5), (2, 0.5), (9, 0.75), (1, 0.25), (3, 0.5), (7, f64::NAN), (8, -1.0), (5, 0.0)];
        let kept = |lowest: bool| {
            let row = |_: u32, _: &mut (), best: &mut Best, _: &mut Steps| {
                for (node, score) in offered {
                    best.offer(node, score);
                }
                false
            };
            let keep = Keep { most: 3, lowest, cutoff: 0.0 };
            ranked(1, &SerialExec, 1, keep, &|| (), &row).expect("not stopped").others
        };
        assert_eq!(kept(false), [9, 2, 3]);
        assert_eq!(kept(true), [5, 1, 2]);
    }

    #[test]
    fn a_vector_against_itself_is_one_and_against_nothing_none() {
        for square in [9.0, 0.1, 3.0, 1e-300, 1e300] {
            assert!((over(square, both_lengths(square, square)) - 1.0).abs() < 1e-12, "{square}");
        }
        assert_eq!(over(3.0, both_lengths(3.0, 3.0)), 1.0);
        assert_eq!(over(0.0, both_lengths(0.0, 5.0)), 0.0);
    }
}
