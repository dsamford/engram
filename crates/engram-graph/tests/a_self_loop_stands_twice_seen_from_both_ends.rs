//! A self-loop in an UNDIRECTED projection stands twice at its node, with its weight each time, as
//! the Graph Data Science library holds it: whether the projection is read from the graph or made
//! of a statement's rows. Along the arrows and against them it stands once.
//!
//! The graph is a node with a loop and one neighbour. The figures are reckoned by hand.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let s = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}")).rows
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, "CREATE (a:Quay {k: 0})-[:ROPE {w: 5.0, one: 1.0}]->(a), (a)-[:ROPE {w: 2.0, one: 1.0}]->(:Quay {k: 1})");
    g
}

/// The two nodes' `field`, of a projection read from the graph.
fn stored(g: &Graph, algorithm: &str, field: &str, orientation: &str, more: &str) -> Vec<f64> {
    figures(rows(
        g,
        &format!(
            "CALL engram.algo.{algorithm}.stream({{nodeLabels: ['Quay'], relationshipTypes: ['ROPE'], \
             orientation: '{orientation}'{more}}}) YIELD node, {field} RETURN {field} ORDER BY node.k"
        ),
    ))
}

/// The same of one made of rows, each with `weight`.
fn of_rows(g: &Graph, algorithm: &str, field: &str, orientation: &str, weight: &str, more: &str) -> Vec<f64> {
    figures(rows(
        g,
        &format!(
            "MATCH (a:Quay)-[r:ROPE]->(b:Quay) \
             WITH collect({{source: id(a), target: id(b), weight: {weight}}}) AS edges \
             CALL engram.algo.project({{name: 'ropes', nodeLabels: ['Quay'], edges: edges, \
             orientation: '{orientation}'}}) YIELD projection \
             CALL engram.algo.{algorithm}.stream({{projection: projection{more}}}) YIELD node, {field} \
             RETURN {field} ORDER BY node.k"
        ),
    ))
}

fn figures(rows: Vec<Vec<Value>>) -> Vec<f64> {
    rows.iter()
        .map(|r| match r[0] {
            Value::Float(f) => f,
            Value::Int(i) => i as f64,
            ref other => panic!("a figure: {other:?}"),
        })
        .collect()
}

fn near(is: &[f64], want: &[f64], what: &str) {
    assert!(
        is.len() == want.len() && is.iter().zip(want).all(|(a, b)| (a - b).abs() < 1e-9),
        "{what}: {is:?}, and by hand {want:?}"
    );
}

#[test]
fn its_node_has_a_degree_of_three_and_its_weight_twice() {
    let g = graph();
    for (orientation, plain, weighted) in
        [("UNDIRECTED", [3.0, 1.0], [12.0, 2.0]), ("NATURAL", [2.0, 0.0], [7.0, 0.0]), ("REVERSE", [1.0, 1.0], [5.0, 2.0])]
    {
        near(&stored(&g, "degree", "degree", orientation, ""), &plain, "the degree, from the graph");
        near(&of_rows(&g, "degree", "degree", orientation, "1.0", ""), &plain, "the degree, from rows");
        let by = ", relationshipWeightProperty: 'w'";
        near(&stored(&g, "degree", "degree", orientation, by), &weighted, "the weights together, from the graph");
        near(&of_rows(&g, "degree", "degree", orientation, "r.w", ""), &weighted, "the weights together, from rows");
    }
}

/// With `a` for the node with the loop and `b` for its neighbour, two of `a`'s three parts come
/// back to it: `a = 0.15/2 + 0.85 (2a/3 + b)` and `b = 0.15/2 + 0.85 a/3`, which add up to 1. So
/// `a = 0.925 / (1 + 0.85/3) = 111/154` and `b = 43/154`. Held once it would be `0.925/1.425`.
#[test]
fn two_of_three_parts_of_its_rank_come_back_to_it() {
    let g = graph();
    let until = ", tolerance: 1.0e-13, maxIterations: 100";
    let by_hand = [111.0 / 154.0, 43.0 / 154.0];
    near(&stored(&g, "pageRank", "score", "UNDIRECTED", until), &by_hand, "the rank, from the graph");
    near(&of_rows(&g, "pageRank", "score", "UNDIRECTED", "1.0", until), &by_hand, "the rank, from rows");
}

/// A projection of rows has weights, whatever they are, so it is held against one read with a
/// weight of 1 on each: an eigenvector's score goes whole to each neighbour without weights, and
/// is shared out among them with.
#[test]
fn both_roads_answer_alike_where_a_self_loop_counts() {
    let g = graph();
    for algorithm in ["articleRank", "eigenvector"] {
        for orientation in ["UNDIRECTED", "NATURAL", "REVERSE"] {
            let from_the_graph = stored(&g, algorithm, "score", orientation, ", relationshipWeightProperty: 'one'");
            assert_eq!(from_the_graph.len(), 2);
            near(&of_rows(&g, algorithm, "score", orientation, "1.0", ""), &from_the_graph, algorithm);
        }
    }
}

/// Without weights the matrix is `[[2, 1], [1, 0]]`, which stretches `(1 + sqrt 2, 1)` the most.
/// Shared out by weights of 1 it is `[[2/3, 1], [1/3, 0]]`, which leaves `(3, 1)` as it is. With
/// the loop held once they would be `[[1, 1], [1, 0]]` and `[[1/2, 1], [1/2, 0]]`.
#[test]
fn its_eigenvector_has_the_loop_twice_with_weights_and_without() {
    let g = graph();
    let until = ", tolerance: 1.0e-13, maxIterations: 100";
    let of_length_one = |a: f64, b: f64| [a / (a * a + b * b).sqrt(), b / (a * a + b * b).sqrt()];
    let whole = of_length_one(1.0 + 2.0f64.sqrt(), 1.0);
    let shared = of_length_one(3.0, 1.0);
    near(&stored(&g, "eigenvector", "score", "UNDIRECTED", until), &whole, "without weights, from the graph");
    let by_one = format!("{until}, relationshipWeightProperty: 'one'");
    near(&stored(&g, "eigenvector", "score", "UNDIRECTED", &by_one), &shared, "with weights, from the graph");
    near(&of_rows(&g, "eigenvector", "score", "UNDIRECTED", "1.0", until), &shared, "with weights, from rows");
}
