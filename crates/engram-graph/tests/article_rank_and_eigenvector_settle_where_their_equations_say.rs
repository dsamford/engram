//! ArticleRank and eigenvector centrality against their own equations, solved
//! by hand in the comment beside each graph.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, ScopedExec, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let s = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &s, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("run `{q}`: {e}"))
}

/// Knots `0..n`, and a `:CORD` of weight `w` for each `(from, to, w)`.
fn graph(n: i64, cords: &[(i64, i64, f64)]) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, &format!("UNWIND range(0, {}) AS k CREATE (:Knot {{k: k}})", n - 1));
    for (a, b, w) in cords {
        rows(&g, &format!("MATCH (a:Knot {{k: {a}}}), (b:Knot {{k: {b}}}) CREATE (a)-[:CORD {{w: {w:?}}}]->(b)"));
    }
    g
}

fn scores(g: &Graph, algorithm: &str, extra: &str) -> Vec<f64> {
    rows(
        g,
        &format!(
            "CALL engram.algo.{algorithm}.stream({{nodeLabels: ['Knot'], relationshipTypes: ['CORD']{extra}}}) \
             YIELD node, score RETURN score ORDER BY node.k"
        ),
    )
    .iter()
    .map(|r| match r[0] {
        Value::Float(f) => f,
        ref other => panic!("a score: {other:?}"),
    })
    .collect()
}

/// `(iterations, converged)`.
fn rounds(g: &Graph, algorithm: &str, extra: &str) -> (Value, Value) {
    let r = rows(
        g,
        &format!(
            "CALL engram.algo.{algorithm}.stats({{nodeLabels: ['Knot'], relationshipTypes: ['CORD']{extra}}}) \
             YIELD iterations, converged RETURN iterations, converged"
        ),
    );
    (r[0][0].clone(), r[0][1].clone())
}

#[track_caller]
fn near(got: &[f64], want: &[f64], within: f64, what: &str) {
    assert_eq!(got.len(), want.len(), "{what}: {got:?}");
    assert!(got.iter().zip(want).all(|(a, b)| (a - b).abs() <= within), "{what}: {got:?}, and by hand {want:?}");
}

/// 0 -> 1, 0 -> 2, 1 -> 2, damping a half. The out-degrees are 2, 1 and 0,
/// their mean 1, so node 0 gives each neighbour a third of its score and node 1
/// gives a half:
///   AR(0) = 1/2
///   AR(1) = 1/2 + 1/2 * (1/2)/3                    = 7/12
///   AR(2) = 1/2 + 1/2 * ((1/2)/3 + (7/12)/2)       = 35/48
/// There is no cycle: two rounds bring every score there and a third finds
/// nothing moving. (Shared as PageRank shares, node 1 would have 5/8.)
#[test]
fn article_rank_adds_the_mean_degree_under_each_share() {
    let g = graph(3, &[(0, 1, 1.0), (0, 2, 1.0), (1, 2, 1.0)]);
    let half = ", dampingFactor: 0.5";
    near(&scores(&g, "articleRank", half), &[0.5, 7.0 / 12.0, 35.0 / 48.0], 1e-12, "shares over degree and mean");
    assert_eq!(rounds(&g, "articleRank", half), (Value::Int(3), Value::Bool(true)));
}

/// The same graph with weights 3, 1 and 2: what the nodes give away is 4, 2 and
/// 0. The mean added to it is of how many relationships a node has, not of their
/// weights, so 1 as before.
///   AR(1) = 1/2 + 1/2 * (1/2) * 3/5                   = 13/20
///   AR(2) = 1/2 + 1/2 * ((1/2) * 1/5 + (13/20) * 2/3) = 23/30
/// (With the mean of the weights, 2, node 1 would have 5/8.)
#[test]
fn a_weighted_article_rank_shares_by_weight() {
    let g = graph(3, &[(0, 1, 3.0), (0, 2, 1.0), (1, 2, 2.0)]);
    let how = ", dampingFactor: 0.5, relationshipWeightProperty: 'w'";
    near(&scores(&g, "articleRank", how), &[0.5, 0.65, 23.0 / 30.0], 1e-12, "the mean counts, it does not weigh");
}

/// The example of the Graph Data Science library's documentation of ArticleRank:
/// a home page (0), its three pages (1 to 3), and four sites (4 to 7) that the
/// page of links (3) points to and that all point home. The weights are the
/// documentation's, and what each page passes on sums to 1. The scores are the solution of the equations, to seven places: with a mean of
/// weights and not of counts the home page would have 0.7151156.
#[test]
fn a_weighted_article_rank_of_the_librarys_example() {
    let mut cords = vec![(0, 1, 0.2), (0, 3, 0.2), (0, 2, 0.6), (1, 0, 1.0), (2, 0, 1.0), (3, 0, 0.8)];
    for site in 4..8 {
        cords.push((site, 0, 1.0));
        cords.push((3, site, 0.05));
    }
    let got = scores(&graph(8, &cords), "articleRank", ", relationshipWeightProperty: 'w'");
    near(&got[..4], &[0.5160812, 0.1819032, 0.2457096, 0.1819032], 1e-6, "home, about, product, links");
}

/// With the defaults, 0 <-> 1: both out-degrees are 1 and the mean 1, so
///   x = 0.15 + 0.85 * x / 2,  x = 0.15 / 0.575.
/// Each round leaves 0.425 of the change before it, so the twenty rounds of the
/// default are more than a change under 1e-7 takes.
#[test]
fn article_ranks_defaults_are_the_librarys() {
    let g = graph(2, &[(0, 1, 1.0), (1, 0, 1.0)]);
    let x = 0.15 / 0.575;
    near(&scores(&g, "articleRank", ""), &[x, x], 1e-7, "the defaults");
    assert_eq!(rounds(&g, "articleRank", "").1, Value::Bool(true));
    assert_eq!(rounds(&g, "articleRank", ", maxIterations: 2"), (Value::Int(2), Value::Bool(false)), "the cap is said");
}

/// A hub (0) and four leaves, UNDIRECTED. The scores the graph only stretches,
/// by 2: hub 1/√2, each leaf 1/(2√2) —
///   the hub is given 4 * 1/(2√2) = 2 * 1/√2,
///   a leaf is given 1/√2         = 2 * 1/(2√2),
/// and their squares sum to 1/2 + 4 * 1/8 = 1. The graph has two sides, so a
/// round that kept nothing of a node's own score would swap them for ever.
#[test]
fn a_hubs_eigenvector_score_is_twice_its_leaves() {
    let g = graph(5, &[(0, 1, 1.0), (0, 2, 1.0), (0, 3, 1.0), (0, 4, 1.0)]);
    let (hub, leaf) = (0.5f64.sqrt(), 0.125f64.sqrt());
    let both = ", orientation: 'UNDIRECTED'";
    near(&scores(&g, "eigenvector", both), &[hub, leaf, leaf, leaf, leaf], 1e-7, "a graph of two sides settles");
    assert_eq!(rounds(&g, "eigenvector", both).1, Value::Bool(true));
}

/// 0 -(1)-> 1, 0 -(3)-> 2, 1 -(5)-> 0, 2 -(2)-> 0. Node 0 shares its score 1
/// to 3, and nodes 1 and 2 give all of theirs to node 0:
///   x0 = x1 + x2,  x1 = x0/4,  x2 = 3 x0/4,
/// so 4 : 1 : 3, and over their length √26. (Not shared out, x0 = 5 x1 + 2 x2
/// with x1 : x2 = 1 : 3, stretched by √11: √11 : 1 : 3.)
#[test]
fn a_weighted_eigenvector_shares_a_score_by_weight() {
    let g = graph(3, &[(0, 1, 1.0), (0, 2, 3.0), (1, 0, 5.0), (2, 0, 2.0)]);
    let how = ", relationshipWeightProperty: 'w', maxIterations: 100, tolerance: 1e-12";
    let l = 26.0f64.sqrt();
    near(&scores(&g, "eigenvector", how), &[4.0 / l, 1.0 / l, 3.0 / l], 1e-9, "shared out by weight");
}

/// A weight that is negative is refused by its relationship's ends, to both.
#[test]
fn a_negative_weight_is_refused_by_name() {
    let g = graph(2, &[(0, 1, 1.0), (1, 0, -2.0)]);
    for algorithm in ["articleRank", "eigenvector"] {
        let q = format!(
            "CALL engram.algo.{algorithm}.stream({{nodeLabels: ['Knot'], relationshipWeightProperty: 'w'}}) \
             YIELD score RETURN score"
        );
        let e = run(&g, &q).err().unwrap_or_else(|| panic!("`{q}` was answered"));
        assert!(e.contains("has weight -2") && e.contains("none negative"), "{e}");
    }
}

/// Four workers, their morsels run last to first.
struct Backwards;

impl ScopedExec for Backwards {
    fn width(&self) -> usize {
        4
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        for i in (0..n).rev() {
            f(i);
        }
    }
}

/// Split into morsels, whatever order those run in, the answer is the same
/// bits as in one piece. 300 nodes are several morsels of at least 64, and from 2
/// to 6 cords come to each: with as many to every one, all their eigenvector
/// scores would be alike.
#[test]
fn a_split_run_answers_the_same_bits() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, "UNWIND range(0, 299) AS k CREATE (:Knot {k: k})");
    rows(
        &g,
        "UNWIND range(0, 299) AS k UNWIND range(0, k % 7) AS j \
         MATCH (a:Knot {k: k}), (b:Knot {k: (k * 7 + j * 31 + 1) % 300}) CREATE (a)-[:CORD {w: 1.0 + (k + j) % 4}]->(b)",
    );
    let bits = |algorithm: &str, extra: &str| -> Vec<u64> {
        scores(&g, algorithm, extra).into_iter().map(f64::to_bits).collect()
    };
    let calls = [
        ("articleRank", ""),
        ("articleRank", ", relationshipWeightProperty: 'w'"),
        ("eigenvector", ""),
        ("eigenvector", ", relationshipWeightProperty: 'w'"),
    ];
    let whole: Vec<Vec<u64>> = calls.iter().map(|(a, e)| bits(a, e)).collect();
    assert!(whole.iter().all(|s| s.iter().any(|b| *b != s[0])), "scores all alike would tell nothing");
    g.set_exec(Some(Arc::new(Backwards)));
    g.set_algo_parallel(true);
    g.set_algo_min_vertices(1);
    for ((algorithm, extra), whole) in calls.iter().zip(&whole) {
        assert_eq!(&bits(algorithm, extra), whole, "{algorithm}{extra}");
    }
}
