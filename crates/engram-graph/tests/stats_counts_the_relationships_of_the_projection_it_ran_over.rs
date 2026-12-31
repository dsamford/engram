//! `relationshipCount` in an algorithm's `stats` row is the projection's the
//! algorithm ran over, one built from rows as much as one read from the store,
//! and agrees with what `engram.algo.project` said of it.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let s = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}")).rows
}

/// Four knots in a line, three `:CORD`s between them, and five `:NOTE`s
/// elsewhere: eight relationships in the graph.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, "UNWIND range(0, 3) AS k CREATE (:Knot {k: k})");
    rows(&g, "MATCH (a:Knot), (b:Knot) WHERE b.k = a.k + 1 CREATE (a)-[:CORD]->(b)");
    rows(&g, "UNWIND range(1, 5) AS i CREATE (:Page)-[:NOTE]->(:Page)");
    g
}

/// Two of the three cords are projected. Along them that is 2; UNDIRECTED each
/// stands in the rows of both its ends, 4, as `engram.algo.project` counts it.
/// The graph's own eight are neither.
#[test]
fn a_projection_from_rows_is_counted_as_it_was_built() {
    let g = graph();
    for (orientation, want) in [("NATURAL", 2), ("REVERSE", 2), ("UNDIRECTED", 4)] {
        let got = rows(
            &g,
            &format!(
                "MATCH (a:Knot)-[:CORD]->(b:Knot) WHERE a.k < 2 \
                 WITH collect({{source: id(a), target: id(b), weight: 1.0}}) AS edges \
                 CALL engram.algo.project({{name: 'cords', nodeLabels: ['Knot'], edges: edges, \
                   orientation: '{orientation}'}}) YIELD projection, relationshipCount AS built \
                 CALL engram.algo.degree.stats({{projection: projection}}) YIELD nodeCount, relationshipCount \
                 RETURN nodeCount, relationshipCount, built"
            ),
        );
        assert_eq!(
            got,
            vec![vec![Value::Int(4), Value::Int(want), Value::Int(want)]],
            "{orientation}: the summary counts the projection's relationships"
        );
    }
}

/// The control: a projection read from the store is counted as before.
#[test]
fn a_projection_from_the_store_is_counted_by_its_types() {
    let g = graph();
    for (orientation, want) in [("NATURAL", 3), ("UNDIRECTED", 6)] {
        let got = rows(
            &g,
            &format!(
                "CALL engram.algo.degree.stats({{nodeLabels: ['Knot'], relationshipTypes: ['CORD'], \
                   orientation: '{orientation}'}}) YIELD relationshipCount RETURN relationshipCount"
            ),
        );
        assert_eq!(got, vec![vec![Value::Int(want)]], "{orientation}");
    }
}
