//! A procedure's `YIELD` and a `CALL { … }` body's `RETURN` bring new names. Over one the statement holds already they
//! are refused before anything runs, as Neo4j 5 and openCypher refuse them.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &stmt, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:Person {name: 'a'})-[:KNOWS]->(:Person {name: 'b'})").expect("seed");
    g
}

#[test]
fn a_name_that_is_held_is_refused_and_names_no_value() {
    let g = graph();
    for (what, q) in [
        ("a procedure's column", "UNWIND ['secret'] AS label CALL db.labels() YIELD label RETURN label"),
        ("a procedure's alias", "UNWIND ['secret'] AS l CALL db.labels() YIELD label AS l RETURN l"),
        ("a procedure's column over a node", "MATCH (label:Person) CALL db.labels() YIELD label RETURN label"),
        // Even where no row comes to it.
        ("a procedure's column with no row", "MATCH (label:Nobody) CALL db.labels() YIELD label RETURN label"),
        ("a body's column", "UNWIND ['secret'] AS x CALL { RETURN 1 AS x } RETURN x"),
        ("a body's column by its import", "MATCH (p:Person) CALL (p) { MATCH (p)-->(q) RETURN p, q } RETURN q"),
        ("a body's column in one arm", "UNWIND [1] AS x CALL { RETURN 1 AS x UNION RETURN 2 AS x } RETURN x"),
        ("a body's column by its WITH", "MATCH (p:Person) CALL { WITH p MATCH (p)-->(q) RETURN p } RETURN p"),
        ("a procedure inside a body, over what it imported", "UNWIND ['secret'] AS label CALL (label) { CALL db.labels() YIELD label RETURN 1 AS one } RETURN one"),
        ("a procedure inside a body that imports all", "UNWIND ['secret'] AS label CALL (*) { CALL db.labels() YIELD label RETURN 1 AS one } RETURN one"),
        ("a body inside a body", "UNWIND [1] AS x CALL (x) { CALL { RETURN 2 AS x } RETURN 1 AS one } RETURN one"),
    ] {
        match run(&g, q) {
            Err(e) => assert!(e.contains("already declared") && !e.contains("secret"), "{what}: `{q}`: {e}"),
            Ok(rows) => panic!("{what}: `{q}` answered {rows:?}"),
        }
    }
}

#[test]
fn a_name_that_is_new_there_is_taken() {
    let g = graph();
    for q in [
        "CALL db.labels() YIELD label RETURN label",
        "UNWIND ['x'] AS l CALL db.labels() YIELD label RETURN l, label",
        // A WITH lets go of what it doesn't carry.
        "UNWIND ['x'] AS label WITH label AS l CALL db.labels() YIELD label RETURN l, label",
        "CALL db.labels() YIELD label WITH collect(label) AS ls CALL db.labels() YIELD label RETURN ls, label",
        // Each arm of a UNION begins with none.
        "CALL db.labels() YIELD label RETURN label UNION CALL db.labels() YIELD label RETURN label",
        // A body that doesn't import a name may use it for its own.
        "UNWIND [1] AS x CALL { UNWIND [2] AS x RETURN x AS y } RETURN x, y",
        "MATCH (p:Person) CALL (p) { MATCH (p)-->(q) RETURN q } RETURN p.name AS p, q.name AS q",
        // A star returns what was imported beside what is new.
        "MATCH (p:Person) CALL (*) { MATCH (p)-->(q) RETURN * } RETURN p.name AS p, q.name AS q",
        "MATCH (p:Person) CALL { WITH p MATCH (p)-->(q) RETURN * } RETURN p.name AS p, q.name AS q",
        "MATCH (p:Person) CALL (p) { SET p.seen = true } RETURN p.name AS p",
    ] {
        if let Err(e) = run(&g, q) {
            panic!("`{q}`: {e}");
        }
    }
}
