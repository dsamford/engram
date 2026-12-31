//! ArticleRank, eigenvector centrality, and the sources a sampled betweenness
//! runs from: as the Graph Data Science library defines each, and with its
//! defaults.
//!
//! Every sum here is a vertex's own, over its in-neighbours in their row's
//! order, and every scalar taken of all the vertices is folded in ascending
//! order on the calling thread. So an answer is the same bits at every width
//! (`fixpoint`'s module text says why).

use std::sync::Mutex;

use engram_observe::counted;

use super::MAX_ITERATIONS;
use super::fixpoint::{FixpointReport, VertexProgram, run};
use super::graph::AlgoGraph;
use super::kernels::{concat_slots, vertex_morsels};
use crate::cancel::{cancel_requested, every};
use crate::scoped_exec::ScopedExec;

/// Refuse a projection holding a weight nothing can be shared out by, or no
/// path be measured by: one that is negative, or no finite number. The first
/// is named, by its ends.
///
/// Told to stop it returns at once, and its caller reads the flag again.
pub(super) fn refuse_unusable_weights(g: &AlgoGraph, algorithm: &str) -> Result<(), String> {
    for v in 0..g.len() as u32 {
        if every(v) && cancel_requested() {
            return Ok(());
        }
        let Some(weights) = g.weights_of(v) else {
            return Ok(());
        };
        if let Some(k) = weights.iter().position(|w| !w.is_finite() || *w < 0.0) {
            return Err(format!(
                "{algorithm}: the edge from node {} to node {} has weight {}; its weights must be finite numbers, \
                 and none negative",
                g.id_of(v),
                g.id_of(g.neighbours(v)[k]),
                weights[k]
            ));
        }
    }
    Ok(())
}

/// What each vertex gives away in all: its edges' weights together, or how
/// many it has where the projection has no weights.
fn out_strengths(g: &AlgoGraph) -> Vec<f64> {
    (0..g.len() as u32).map(|v| g.weights_of(v).map_or(g.degree(v) as f64, |w| w.iter().sum())).collect()
}

/// `1/x`, or nothing of a vertex that gives nothing away.
fn share_of(x: f64) -> f64 {
    if x > 0.0 { 1.0 / x } else { 0.0 }
}

/// What the in-neighbours of `v` give it: of each, its value times its share,
/// times the weight of its edge where the projection has weights.
fn given_to(v: u32, values: &[f64], share: Option<&[f64]>, rev: &AlgoGraph) -> f64 {
    let of = |u: u32| values[u as usize] * share.map_or(1.0, |s| s[u as usize]);
    let row = rev.neighbours(v);
    let mut sum = 0.0;
    match rev.weights_of(v) {
        Some(weights) => {
            for (&u, w) in row.iter().zip(weights) {
                sum += of(u) * w;
            }
        }
        None => {
            for &u in row {
                sum += of(u);
            }
        }
    }
    sum
}

// ─── ArticleRank ───────────────────────────────────────────────────────────

/// ArticleRank, in its pull form.
///
/// ```text
///   AR(v) = (1 - d) + d * Σ_{u ∈ in(v)} AR(u) * w(u, v) / (out(u) + mean(edges))
/// ```
///
/// PageRank with the mean out-degree added under each share, so a vertex with
/// few edges gives less of itself to each. `out(u)` is the weights of its edges
/// together where the projection has weights; `mean(edges)` is how many edges a
/// vertex has on average, over a weighted projection too, as GDS takes it.
///
/// The scores are not divided by the number of vertices and what a vertex
/// without edges holds goes nowhere: GDS's form, which is not the one
/// `engram.algo.pageRank` answers in.
struct ArticleRank {
    damping: f64,
    tolerance: f64,
    /// `1 / (out(u) + mean(edges))`.
    share: Vec<f64>,
}

impl VertexProgram for ArticleRank {
    type State = f64;

    fn init(&self, _v: u32, _g: &AlgoGraph) -> f64 {
        1.0 - self.damping
    }

    fn pull(&self, v: u32, prev: &[f64], _g: &AlgoGraph, rev: &AlgoGraph) -> f64 {
        (1.0 - self.damping) + self.damping * given_to(v, prev, Some(&self.share), rev)
    }

    /// One for a vertex still moving. GDS ends when EVERY score changed by less
    /// than the tolerance, and the driver sums: so the sum it is given is how
    /// many did not, and the driver's tolerance is none of them.
    fn delta(&self, old: f64, new: f64) -> f64 {
        if (old - new).abs() < self.tolerance { 0.0 } else { 1.0 }
    }

    fn tolerance(&self) -> f64 {
        0.0
    }
}

/// Run ArticleRank over `g`, whose weights [`refuse_unusable_weights`] passed.
pub(super) fn article_rank(
    g: &AlgoGraph,
    rev: &AlgoGraph,
    exec: &dyn ScopedExec,
    damping: f64,
    tolerance: f64,
    max_iterations: u32,
) -> (Vec<f64>, FixpointReport) {
    let out = out_strengths(g);
    let mean = g.edge_count() as f64 / g.len().max(1) as f64;
    let mut p = ArticleRank {
        damping,
        tolerance,
        share: out.into_iter().map(|x| share_of(x + mean)).collect(),
    };
    counted!("algo.articlerank runs");
    run(&mut p, g, rev, exec, max_iterations)
}

// ─── Eigenvector centrality ────────────────────────────────────────────────

/// Eigenvector centrality, by power iteration: a vertex's score is its
/// in-neighbours' scores together, the scores as one vector held to length 1.
///
/// Over a weighted projection an in-neighbour's score is shared out among its
/// edges by their weights, each over the sum of them; over an unweighted one
/// each neighbour is given the whole score. Both are GDS's.
///
/// A ROUND ADDS A VERTEX'S OWN SCORE to what it is given. That leaves the
/// answer what it is — the vectors `A` only stretches are those `A + I` does,
/// and the one it stretches most is the same — and makes a graph of two sides
/// settle: between a hub and its leaves the scores would change places for
/// ever. It also keeps the vector from ever being all zero, as it would become
/// on a graph without a cycle, so its length is never less than 1 before it is
/// divided by.
pub(super) fn eigenvector(
    g: &AlgoGraph,
    rev: &AlgoGraph,
    exec: &dyn ScopedExec,
    tolerance: f64,
    max_iterations: u32,
) -> (Vec<f64>, FixpointReport) {
    counted!("algo.eigenvector runs");
    let n = g.len();
    let share: Option<Vec<f64>> =
        g.weights.is_some().then(|| out_strengths(g).into_iter().map(share_of).collect());
    let mut scores = vec![1.0 / (n.max(1) as f64).sqrt(); n];
    let mut report = FixpointReport { iterations: 0, converged: n == 0, delta: 0.0 };
    let morsels = vertex_morsels(n, exec);
    while !report.converged && report.iterations < max_iterations.clamp(1, MAX_ITERATIONS) {
        if cancel_requested() {
            return (scores, report);
        }
        report.iterations += 1;
        let slots: Vec<Mutex<Option<Vec<f64>>>> = morsels.iter().map(|_| Mutex::new(None)).collect();
        let before = &scores;
        exec.for_each(morsels.len(), &|m| {
            let part: Vec<f64> = morsels[m]
                .clone()
                .map(|v| before[v] + given_to(v as u32, before, share.as_deref(), rev))
                .collect();
            *slots[m].lock().unwrap_or_else(|e| e.into_inner()) = Some(part);
        });
        let mut next = concat_slots(slots, n);
        let length = next.iter().map(|x| x * x).sum::<f64>().sqrt();
        for x in &mut next {
            *x /= length;
        }
        report.converged = scores.iter().zip(&next).all(|(old, new)| (old - new).abs() < tolerance);
        scores = next;
    }
    if !report.converged {
        counted!("algo.fixpoint hit the iteration cap");
    }
    (scores, report)
}

// ─── The sources of a sampled betweenness ──────────────────────────────────

/// The `size` vertices a sampled betweenness runs its searches from, ascending;
/// `None` where that is every vertex, and the answer the exact one.
///
/// Drawn one after another, each with a chance in proportion to its edges and
/// none twice, as GDS's sampling favours a vertex by its degree. The draws are
/// `seed`'s alone, so the same call over the same graph has the same sources
/// on every machine; they are not the ones GDS draws for that seed. A vertex
/// without edges is never drawn: a search from it finds nothing, so fewer than
/// `size` come back only where the rest would have added nothing.
///
/// The degrees stand in a Fenwick tree, so a draw costs the logarithm of the
/// vertices, in whole numbers throughout.
pub(super) fn sampled_sources(g: &AlgoGraph, size: usize, seed: i64) -> Option<Vec<u32>> {
    let n = g.len();
    if size >= n {
        return None;
    }
    counted!("algo.betweenness sampled its sources");
    // tree[i] holds the degrees of the last `i & -i` vertices before the i-th.
    let mut tree = vec![0u64; n + 1];
    for v in 0..n {
        tree[v + 1] = g.degree(v as u32) as u64;
    }
    for i in 1..=n {
        let up = i + (i & i.wrapping_neg());
        if up <= n {
            let below = tree[i];
            tree[up] += below;
        }
    }
    let mut left = g.edge_count() as u64;
    let mut chosen: Vec<u32> = Vec::with_capacity(size);
    while chosen.len() < size && left > 0 {
        let k = chosen.len() as u64;
        if every(k as u32) && cancel_requested() {
            break;
        }
        // The k-th number of `seed`'s SplitMix64, brought into `0..left`.
        let drawn = crate::hnsw::splitmix((seed as u64).wrapping_add(k.wrapping_mul(0x9E37_79B9_7F4A_7C15)));
        let mut past = ((u128::from(drawn) * u128::from(left)) >> 64) as u64;
        // The vertex among whose edges the `past`-th of those left is.
        let mut at = 0usize;
        let mut step = 1usize << n.ilog2();
        while step > 0 {
            let to = at + step;
            if to <= n && tree[to] <= past {
                past -= tree[to];
                at = to;
            }
            step >>= 1;
        }
        chosen.push(at as u32);
        // Its edges are taken out, so it is not drawn again.
        let gone = g.degree(at as u32) as u64;
        left -= gone;
        let mut i = at + 1;
        while i <= n {
            tree[i] -= gone;
            i += i & i.wrapping_neg();
        }
    }
    chosen.sort_unstable();
    Some(chosen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoped_exec::SerialExec;

    /// The projection with these rows of unweighted edges.
    fn graph(rows: &[&[u32]]) -> AlgoGraph {
        let mut offsets = vec![0u64];
        let mut targets = Vec::new();
        for row in rows {
            targets.extend_from_slice(row);
            offsets.push(targets.len() as u64);
        }
        AlgoGraph {
            as_of: 0,
            ids: (0..rows.len() as u64).collect(),
            offsets,
            targets,
            weights: None,
            outside: 0,
            undirected: false,
        }
    }

    /// Vertices 0, 2 and 3 have edges and 1 and 4 none, so three of five are
    /// all there is to draw however the seed falls, each once; and all five are
    /// no sample.
    #[test]
    fn a_sample_draws_each_vertex_once_and_none_without_edges() {
        let g = graph(&[&[1, 2, 3], &[], &[0], &[1, 4], &[]]);
        for seed in [-7, 0, 1, 42, i64::MAX] {
            assert_eq!(sampled_sources(&g, 3, seed), Some(vec![0, 2, 3]), "seed {seed}");
            assert_eq!(sampled_sources(&g, 4, seed), Some(vec![0, 2, 3]), "seed {seed}: no fourth has an edge");
            let two = sampled_sources(&g, 2, seed).expect("a sample");
            assert_eq!(two.len(), 2, "seed {seed}: {two:?}");
            assert!(two[0] < two[1] && two.iter().all(|v| [0, 2, 3].contains(v)), "seed {seed}: {two:?}");
        }
        assert_eq!(sampled_sources(&g, 5, 0), None, "every vertex is no sample");
    }

    /// Of a vertex with nine edges and three with one each, the first is drawn
    /// first nine times in twelve: 7,500 of 10,000 seeds. The spread of such a
    /// count is 43, so 7,200 to 7,800 is seven of them either way. An even
    /// choice among the four would be 2,500.
    #[test]
    fn a_vertex_is_drawn_in_proportion_to_its_edges() {
        let g = graph(&[&[1, 1, 1, 2, 2, 2, 3, 3, 3], &[0], &[0], &[0]]);
        let first = (0..10_000).filter(|seed| sampled_sources(&g, 1, *seed) == Some(vec![0])).count();
        assert!((7_200..=7_800).contains(&first), "drawn {first} times of 10,000");
    }

    /// 0 -> 1 -> 2 has no cycle: without its own score in each round, a third
    /// round would leave every score zero and divide by it.
    #[test]
    fn an_eigenvector_of_a_graph_without_a_cycle_is_numbers() {
        let g = graph(&[&[1], &[2], &[]]);
        let (scores, report) = eigenvector(&g, &g.reversed(), &SerialExec, 1e-7, 20);
        assert_eq!(report.iterations, 20);
        let length: f64 = scores.iter().map(|x| x * x).sum();
        assert!((length - 1.0).abs() < 1e-12, "{scores:?}");
        assert!(scores[0] < scores[1] && scores[1] < scores[2], "{scores:?}");
    }
}
