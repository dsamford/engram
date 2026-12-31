//! Betweenness over an UNDIRECTED projection is halved, whether the projection
//! was read from the store or built from rows by `engram.algo.project`.
//!
//! An undirected pair is reached from both its ends, so the sum over sources
//! counts it twice. The call that names a projection built from rows says no
//! orientation of its own, so the projection has to know.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let s = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}")).rows
}

/// A star: a hub (k = 0) and three leaves, each edge from the hub to a leaf.
fn star() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, "UNWIND range(0, 3) AS k CREATE (:Knot {k: k})");
    rows(&g, "MATCH (h:Knot {k: 0}), (l:Knot) WHERE l.k > 0 CREATE (h)-[:CORD]->(l)");
    g
}

/// The scores in the order of `k`, over a projection built from rows.
fn from_rows(g: &Graph, orientation: &str) -> Vec<Value> {
    rows(
        g,
        &format!(
            "MATCH (a:Knot)-[:CORD]->(b:Knot) \
             WITH collect({{source: id(a), target: id(b), weight: 1.0}}) AS edges \
             CALL engram.algo.project({{name: 'cords', nodeLabels: ['Knot'], edges: edges, \
               orientation: '{orientation}'}}) YIELD projection \
             CALL engram.algo.betweenness.stream({{projection: projection}}) YIELD node, score \
             RETURN score ORDER BY node.k"
        ),
    )
    .into_iter()
    .map(|mut r| r.remove(0))
    .collect()
}

/// UNDIRECTED: each of the three pairs of leaves has one shortest path, through
/// the hub. So the hub scores 3 and a leaf 0. Not halved, the hub scores 6.
#[test]
fn a_hub_scores_one_for_each_pair_of_its_leaves() {
    let g = star();
    let want: Vec<Value> = [3.0, 0.0, 0.0, 0.0].into_iter().map(Value::Float).collect();
    let stored: Vec<Value> = rows(
        &g,
        "CALL engram.algo.betweenness.stream({nodeLabels: ['Knot'], relationshipTypes: ['CORD'], \
           orientation: 'UNDIRECTED'}) YIELD node, score RETURN score ORDER BY node.k",
    )
    .into_iter()
    .map(|mut r| r.remove(0))
    .collect();
    assert_eq!(stored, want, "the control: read from the store");
    assert_eq!(from_rows(&g, "UNDIRECTED"), want, "built from rows, each pair is counted once");
}

/// DIRECTED, nothing is halved: 0 -> 1 -> 2 has one ordered pair with a node
/// between, (0, 2), and node 1 is it: 1, not a half.
#[test]
fn a_directed_projection_from_rows_is_not_halved() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, "CREATE (:Knot {k: 0})-[:CORD]->(:Knot {k: 1})-[:CORD]->(:Knot {k: 2})");
    let want: Vec<Value> = [0.0, 1.0, 0.0].into_iter().map(Value::Float).collect();
    assert_eq!(from_rows(&g, "NATURAL"), want, "along the arrows");
    assert_eq!(from_rows(&g, "REVERSE"), want, "against them");
}
