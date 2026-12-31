//! `apoc.node.degree`, `apoc.any.properties` and `apoc.label.exists` over a graph. What a session may see and an
//! encrypted property's mode are asked of the Cypher each is read as.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e}")).rows
}

#[test]
fn each_answers_over_a_graph() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (a:Person:Admin {name: 'a', age: 3})-[:KNOWS {since: 1}]->(b:Person {name: 'b'}), (b)-[:KNOWS]->(a), (a)-[:KEPT]->(:Thing {name: 't'})");
    run(&g, "CREATE (l:Loop)-[:SELF]->(l)");
    for (q, want) in [
        ("MATCH (n:Admin) RETURN apoc.node.degree(n) AS v", "RETURN 3 AS v"),
        ("MATCH (n:Admin) RETURN apoc.node.degree(n, 'KNOWS') AS v", "RETURN 2 AS v"),
        ("MATCH (n:Admin) RETURN apoc.node.degree(n, 'KNOWS>') AS v", "RETURN 1 AS v"),
        ("MATCH (n:Admin) RETURN apoc.node.degree(n, '<KNOWS|KEPT>') AS v", "RETURN 2 AS v"),
        ("MATCH (n:Admin) RETURN apoc.node.degree(n, 'NOTHING') AS v", "RETURN 0 AS v"),
        // A relationship to itself is one, either way it is asked for.
        ("MATCH (n:Loop) RETURN [apoc.node.degree(n), apoc.node.degree(n, 'SELF>'), apoc.node.degree(n, '<SELF')] AS v", "RETURN [1, 1, 1] AS v"),
        // Of no node: none, and unknown.
        ("OPTIONAL MATCH (n:Nobody) RETURN [apoc.node.degree(n), apoc.label.exists(n, 'Loop')] AS v", "RETURN [0, null] AS v"),
        ("MATCH (n) WHERE apoc.node.degree(n) > 1 RETURN n.name AS v ORDER BY v", "UNWIND ['a', 'b'] AS v RETURN v"),
        ("MATCH (n:Admin) RETURN apoc.any.properties(n) AS v", "RETURN {name: 'a', age: 3} AS v"),
        ("MATCH (n:Admin) RETURN apoc.any.properties(n, ['age', 'none', 'age']) AS v", "RETURN {age: 3} AS v"),
        ("MATCH (:Admin)-[r:KNOWS]->() RETURN apoc.any.properties(r, ['since']) AS v", "RETURN {since: 1} AS v"),
        ("RETURN apoc.any.properties({a: 1, b: 2}, ['b']) AS v", "RETURN {b: 2} AS v"),
        ("RETURN apoc.any.properties(null, ['b']) AS v", "RETURN null AS v"),
        ("MATCH (n) WHERE apoc.label.exists(n, 'Admin') RETURN n.name AS v", "RETURN 'a' AS v"),
        ("UNWIND ['Admin', 'Thing'] AS l MATCH (n) WHERE apoc.label.exists(n, l) RETURN l + n.name AS v ORDER BY v", "UNWIND ['Admina', 'Thingt'] AS v RETURN v"),
        ("MATCH ()-[r]->() WHERE apoc.label.exists(r, 'KEPT') RETURN count(r) AS v", "RETURN 1 AS v"),
    ] {
        assert_eq!(run(&g, q), run(&g, want), "`{q}`");
    }
}
