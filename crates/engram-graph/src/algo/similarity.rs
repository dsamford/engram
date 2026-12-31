//! `engram.algo.nodeSimilarity.*`: how alike two nodes are by the neighbours
//! they share.
//!
//! # What it costs, and when that is known
//!
//! The kernel walks from a node to each of its neighbours and from there back to
//! every node that has the same one, so only pairs that share something cost
//! anything. A neighbour of `c` compared nodes is walked `c` times over `c`
//! nodes: the steps of the whole run are the sum of the squares, which one pass
//! over the relationships counts before the kernel starts. One neighbour a
//! million nodes share is a million million steps, and the call is refused with
//! the number.
//!
//! # What is compared
//!
//! SETS. Parallel relationships to one neighbour make it a neighbour once, and
//! in a weighted run they count together. The cutoffs of a degree are of the set
//! too. Two nodes that share nothing are never paired, so a cutoff of 0 would
//! promise pairs that are not there: it is refused.

use engram_observe::counted;

use super::centrality::refuse_unusable_weights;
use super::graph::{AlgoGraph, AlgoProjection};
use super::modes::{AlgoConfig, AlgoResult, AlgoValues};
use super::pairs::{Pairs, SetMetric, unread};
use super::ranking::{
    Best, HELD_BYTES, Keep, PAIR_BYTES, STEPS_PER_CHECK, Steps, both_lengths, only_the_best, over, ranked,
};
use super::run::AlgoError;
use crate::Graph;
use crate::cancel::{cancel_requested, every};
use crate::scoped_exec::{ScopedExec, SerialExec};
use crate::stmt_memory::Charge;

const NAME: &str = "engram.algo.nodesimilarity";

/// How many of the most alike a node keeps where the call does not say.
const TOP_K: i64 = 10;

/// The least score answered where the call does not say: any at all.
const CUTOFF: f64 = 1e-42;

/// What a worker holds for each node: what it shares with the node at hand, and
/// a place in the list of those it shares anything with.
const PER_NODE: u64 = (std::mem::size_of::<f64>() + std::mem::size_of::<u32>()) as u64;

/// Rows of neighbours, each ascending and without a repeat.
struct Sets {
    starts: Vec<u64>,
    targets: Vec<u32>,
    weights: Option<Vec<f64>>,
}

impl Sets {
    fn span(&self, v: u32) -> std::ops::Range<usize> {
        self.starts[v as usize] as usize..self.starts[v as usize + 1] as usize
    }

    /// The bytes of `rows` rows holding `entries`.
    fn bytes(rows: u64, entries: u64, weighted: bool) -> u64 {
        let entry = 4 + if weighted { 8 } else { 0 };
        rows.saturating_add(1).saturating_mul(8).saturating_add(entries.saturating_mul(entry))
    }
}

/// The neighbours of every node that has from `fewest` to `most` of them, none
/// for the others, and how many nodes that is. `None` once told to stop.
fn compared(g: &AlgoGraph, fewest: u64, most: u64) -> Option<(Sets, u64)> {
    let mut sets = Sets {
        starts: Vec::with_capacity(g.len() + 1),
        targets: Vec::with_capacity(g.edge_count()),
        weights: g.weights.as_ref().map(|_| Vec::with_capacity(g.edge_count())),
    };
    sets.starts.push(0);
    let mut nodes = 0u64;
    for v in 0..g.len() as u32 {
        if every(v) && cancel_requested() {
            return None;
        }
        let from = sets.targets.len();
        let weights = g.weights_of(v);
        for (k, &t) in g.neighbours(v).iter().enumerate() {
            let again = sets.targets.len() > from && sets.targets.last() == Some(&t);
            if !again {
                sets.targets.push(t);
            }
            if let (Some(all), Some(of_row)) = (sets.weights.as_mut(), weights) {
                if !again {
                    all.push(of_row[k]);
                } else if let Some(sum) = all.last_mut() {
                    *sum += of_row[k];
                }
            }
        }
        let has = (sets.targets.len() - from) as u64;
        if has < fewest || has > most {
            sets.targets.truncate(from);
            if let Some(all) = sets.weights.as_mut() {
                all.truncate(from);
            }
        } else {
            nodes += 1;
        }
        sets.starts.push(sets.targets.len() as u64);
    }
    Some((sets, nodes))
}

/// How many compared nodes have each node for a neighbour.
fn reached(sets: &Sets, n: usize) -> Vec<u32> {
    let mut by = vec![0u32; n];
    for t in &sets.targets {
        by[*t as usize] += 1;
    }
    by
}

/// The steps the kernel takes over them.
fn steps_of(reached: &[u32]) -> u64 {
    reached.iter().fold(0u64, |sum, c| sum.saturating_add(u64::from(*c).saturating_mul(u64::from(*c))))
}

/// `sets` turned about: for each node, the compared nodes that have it,
/// ascending. `None` once told to stop.
fn turned(sets: &Sets, reached: &[u32]) -> Option<Sets> {
    let mut starts = Vec::with_capacity(reached.len() + 1);
    let mut at = 0u64;
    starts.push(at);
    for c in reached {
        at += u64::from(*c);
        starts.push(at);
    }
    let mut next: Vec<u64> = starts[..reached.len()].to_vec();
    let mut targets = vec![0u32; sets.targets.len()];
    let mut weights = sets.weights.as_ref().map(|w| vec![0.0; w.len()]);
    for v in 0..reached.len() as u32 {
        if every(v) && cancel_requested() {
            return None;
        }
        for k in sets.span(v) {
            let place = &mut next[sets.targets[k] as usize];
            targets[*place as usize] = v;
            if let (Some(to), Some(from)) = (weights.as_mut(), sets.weights.as_ref()) {
                to[*place as usize] = from[k];
            }
            *place += 1;
        }
    }
    Some(Sets { starts, targets, weights })
}

/// What a node's set comes to by itself: how many it has, what they weigh
/// together, or, for COSINE, the square of its length.
fn sizes(sets: &Sets, metric: SetMetric) -> Vec<f64> {
    (0..sets.starts.len() as u32 - 1)
        .map(|v| match &sets.weights {
            None => sets.span(v).len() as f64,
            Some(w) if metric == SetMetric::Cosine => w[sets.span(v)].iter().map(|x| x * x).sum(),
            Some(w) => w[sets.span(v)].iter().sum(),
        })
        .collect()
}

/// The first node whose weights a float cannot hold together: what it scored
/// with any other would be no number, or 0, and the pair silently not there.
fn unsized_by(sets: &Sets, size: &[f64]) -> Option<u32> {
    let weights = sets.weights.as_ref()?;
    size.iter()
        .zip(0u32..)
        .find(|(size, v)| {
            !size.is_finite() || (**size < f64::MIN_POSITIVE && weights[sets.span(*v)].iter().any(|w| *w > 0.0))
        })
        .map(|(_, v)| v)
}

/// How alike two sets are that share `shared` and come to `a` and `b`.
fn alike(metric: SetMetric, shared: f64, a: f64, b: f64) -> f64 {
    let score = match metric {
        SetMetric::Jaccard => {
            let either = a + b - shared;
            // Two sums a float holds may be more than one together.
            if either.is_finite() { over(shared, either) } else { over(shared / 2.0, a / 2.0 + b / 2.0 - shared / 2.0) }
        }
        SetMetric::Overlap => over(shared, a.min(b)),
        SetMetric::Cosine => over(shared, both_lengths(a, b)),
    };
    // A sum's rounding; what is no number stays none, and is no score.
    if score > 1.0 { 1.0 } else { score }
}

/// What one worker holds: how much the node at hand shares with each node, and
/// which nodes that is anything with.
struct Shared {
    much: Vec<f64>,
    with: Vec<u32>,
}

impl Shared {
    fn add(&mut self, u: u32, more: f64) {
        // Nothing shared is nothing, and would list the node twice.
        if more > 0.0 {
            let much = &mut self.much[u as usize];
            if *much == 0.0 {
                self.with.push(u);
            }
            *much += more;
        }
    }
}

/// Add to `shared` what the compared nodes in `back[span]` share by the one
/// neighbour they and the node at hand have, whose weight there is `mine`.
fn share(shared: &mut Shared, back: &Sets, span: std::ops::Range<usize>, mine: Option<f64>, metric: SetMetric) {
    let nodes = &back.targets[span.clone()];
    match (mine, &back.weights) {
        (Some(mine), Some(weights)) if metric == SetMetric::Cosine => {
            for (&u, w) in nodes.iter().zip(&weights[span]) {
                shared.add(u, mine * w);
            }
        }
        (Some(mine), Some(weights)) => {
            for (&u, w) in nodes.iter().zip(&weights[span]) {
                shared.add(u, mine.min(*w));
            }
        }
        _ => {
            for &u in nodes {
                shared.add(u, 1.0);
            }
        }
    }
}

impl Graph {
    /// Compare every node that has outgoing relationships in the projection
    /// with every other it shares a neighbour with.
    pub(super) fn algo_node_similarity(
        &self,
        cfg: &AlgoConfig,
        exec: &dyn ScopedExec,
    ) -> Result<AlgoResult, AlgoError> {
        let asked = &cfg.pairs;
        let cutoff = asked.cutoff.unwrap_or(CUTOFF);
        if !(cutoff > 0.0 && cutoff <= 1.0) {
            return Err(AlgoError::Semantic(format!(
                "{NAME}: `similarityCutoff` must be above 0 and at most 1: two nodes that share no neighbour are never \
                 paired"
            )));
        }
        let (fewest, most) = (asked.degree_cutoff.unwrap_or(1), asked.upper_degree_cutoff.unwrap_or(i64::MAX));
        if fewest > most {
            return Err(AlgoError::Semantic(format!("{NAME}: `degreeCutoff` is above `upperDegreeCutoff`")));
        }
        let g = match &cfg.named {
            // Priced when it was built.
            Some(handle) => AlgoProjection::new(self.named_projection(handle).map_err(AlgoError::Semantic)?),
            None => {
                self.algo_price(NAME, &cfg.projection, PER_NODE, false).map_err(AlgoError::Refused)?;
                self.algo_graph(&cfg.projection).map_err(unread)?
            }
        };
        refuse_unusable_weights(&g, NAME).map_err(AlgoError::Semantic)?;

        // The sets both ways about, how often each node is reached and what each
        // set comes to: held before a pair is looked at.
        let (n, edges, weighted) = (g.len(), g.edge_count() as u64, g.weights.is_some());
        let nodes = n as u64;
        let sets_hold = g
            .bytes()
            .saturating_add(Sets::bytes(nodes, edges, weighted).saturating_mul(2))
            .saturating_add(nodes.saturating_mul(4 + 8 + 8));
        self.algo_hold_bytes(NAME, "bytes of working set", sets_hold)?;
        // The ceiling is asked for the projection with the rest; the meter has it
        // where it is held (`AlgoProjection`).
        let apart = g.bytes();
        let mut held = Charge::new();
        held.set(sets_hold.saturating_sub(apart)).map_err(AlgoError::from_run)?;
        let (sets, count) = compared(&g, fewest as u64, most as u64).ok_or(AlgoError::Cancelled)?;
        let by = reached(&sets, n);
        let steps = steps_of(&by);
        self.algo_hold_work(NAME, "steps over shared neighbours", steps)?;

        // What the answer may come to, twice over while its parts are put
        // together, and what one worker holds beside it.
        let others = count.saturating_sub(1);
        let per_node = asked.bottom_k.or(asked.top_k).unwrap_or(TOP_K) as u64;
        let per_node = per_node.min(others).max(1);
        let pairs = count.saturating_mul(per_node);
        // 0 is all, so one that is 0 leaves the other standing.
        let least_of_all = asked.bottom_n.filter(|n| *n > 0);
        let of_all = least_of_all.or(asked.top_n.filter(|n| *n > 0)).map(|n| (n as u64).min(pairs));
        let answer = pairs
            .saturating_mul(2 * PAIR_BYTES)
            .saturating_add(nodes.saturating_mul(8))
            .saturating_add(of_all.unwrap_or(0).saturating_mul(HELD_BYTES));
        let fixed = sets_hold.saturating_add(answer);
        let worker = nodes.saturating_mul(PER_NODE).saturating_add(per_node.saturating_mul(HELD_BYTES));
        self.algo_hold_bytes(NAME, "bytes of working set", fixed.saturating_add(worker))?;
        // As many workers as fit under the ceiling, and none of the executor's
        // for a run a thread is done with before they are awake.
        let alone = SerialExec;
        let long = steps >= (self.algo_min_vertices() as u64).saturating_mul(16);
        let exec: &dyn ScopedExec = if long { exec } else { &alone };
        let fit = self.algo_byte_ceiling().saturating_sub(fixed) / worker.max(1);
        let workers = (exec.width().max(1) as u64).min(fit.max(1));
        held.set((fixed - apart).saturating_add(worker.saturating_mul(workers))).map_err(AlgoError::from_run)?;

        let back = turned(&sets, &by).ok_or(AlgoError::Cancelled)?;
        let metric = asked.metric;
        let size = sizes(&sets, metric);
        if let Some(v) = unsized_by(&sets, &size) {
            return Err(AlgoError::Semantic(format!(
                "{NAME}: the weights of node {}'s relationships are too large, or too near 0, to be summed or squared",
                g.id_of(v)
            )));
        }
        let keep = Keep { most: per_node as usize, lowest: asked.bottom_k.is_some(), cutoff };
        let scratch = || Shared { much: vec![0.0; n], with: Vec::with_capacity(n) };
        let row = |v: u32, shared: &mut Shared, best: &mut Best, taken: &mut Steps| {
            for k in sets.span(v) {
                let mine = sets.weights.as_ref().map(|w| w[k]);
                let mut reach = back.span(sets.targets[k]);
                while !reach.is_empty() {
                    let part = reach.start..reach.end.min(reach.start + STEPS_PER_CHECK);
                    reach.start = part.end;
                    let walked = part.len();
                    share(shared, &back, part, mine, metric);
                    if taken.stop_after(walked) {
                        return true;
                    }
                }
            }
            for u in shared.with.drain(..) {
                let much = std::mem::replace(&mut shared.much[u as usize], 0.0);
                if u != v {
                    best.offer(u, alike(metric, much, size[v as usize], size[u as usize]));
                }
            }
            false
        };
        let rows = ranked(n, exec, workers as usize, keep, &scratch, &row).ok_or(AlgoError::Cancelled)?;
        let rows = match of_all {
            Some(most) => only_the_best(rows, most as usize, least_of_all.is_some()),
            None => Some(rows),
        }
        .ok_or(AlgoError::Cancelled)?;
        counted!("algo.runs");
        Ok(AlgoResult {
            algorithm: NAME.to_string(),
            ids: g.ids.clone(),
            values: AlgoValues::Pairs(Pairs {
                starts: rows.starts,
                others: rows.others,
                scores: rows.scores,
                compared: count,
                left_out: nodes - count,
                exact: true,
            }),
            as_of: g.as_of,
            iterations: 1,
            graphalytics: false,
            converged: true,
            outside: g.outside,
            relationships: edges,
            extra: Vec::new(),
            computed_from: self.algo_read(cfg, cfg.projection.weight.iter().cloned().collect()),
        })
    }
}
