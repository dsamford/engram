//! A node or relationship a `COLLECT { … }` gathered is read, later in the same
//! statement, with what the statement has written to it since: as the variable
//! of a MATCH is.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e:?}")).rows
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:Bin {k: 1, n: 1, old: true})-[:HOLDS {n: 1}]->(:Pane {k: 2, n: 1})");
    g
}

/// Each reads after its write, in the statement that wrote.
#[test]
fn a_list_gathered_before_a_write_is_read_after_it() {
    for (q, want) in [
        ("WITH COLLECT { MATCH (b:Bin) RETURN b } AS l MATCH (b:Bin) SET b.n = 2 RETURN l[0].n AS v", "RETURN 2 AS v"),
        ("WITH COLLECT { MATCH (b:Bin) RETURN b } AS l MATCH (b:Bin) SET b.n = 2 RETURN [x IN l | x.n] AS v", "RETURN [2] AS v"),
        ("WITH COLLECT { MATCH (b:Bin) RETURN b } AS l MATCH (b:Bin) SET b.n = 2 WITH l UNWIND l AS x RETURN x.n AS v", "RETURN 2 AS v"),
        ("WITH COLLECT { MATCH (b:Bin) RETURN b } AS l MATCH (b:Bin) SET b.n = 2 RETURN properties(l[0]).n AS v", "RETURN 2 AS v"),
        ("WITH COLLECT { MATCH (b:Bin) RETURN b } AS l MATCH (b:Bin) SET b.new = 7 RETURN l[0].new AS v", "RETURN 7 AS v"),
        ("WITH COLLECT { MATCH (b:Bin) RETURN b } AS l MATCH (b:Bin) REMOVE b.old RETURN l[0].old AS v", "RETURN null AS v"),
        ("WITH COLLECT { MATCH (b:Bin) RETURN b } AS l MATCH (b:Bin) SET b:Full RETURN l[0]:Full AS v", "RETURN true AS v"),
        // In a map, in a list of its own, and by an arm of a UNION.
        ("WITH COLLECT { MATCH (b:Bin) RETURN {of: b} } AS l MATCH (b:Bin) SET b.n = 2 RETURN l[0].of.n AS v", "RETURN 2 AS v"),
        ("WITH COLLECT { MATCH (b:Bin) RETURN [b] } AS l MATCH (b:Bin) SET b.n = 2 RETURN l[0][0].n AS v", "RETURN 2 AS v"),
        ("WITH COLLECT { MATCH (b:Bin) RETURN b AS x UNION MATCH (b:Bin) RETURN b AS x } AS l MATCH (b:Bin) SET b.n = 2 RETURN [x IN l | x.n] AS v", "RETURN [2] AS v"),
        // A relationship, and the ends of a path.
        ("WITH COLLECT { MATCH ()-[r:HOLDS]->() RETURN r } AS l MATCH ()-[r:HOLDS]->() SET r.n = 2 RETURN l[0].n AS v", "RETURN 2 AS v"),
        ("WITH COLLECT { MATCH p = (:Bin)-->() RETURN p } AS l MATCH (b:Bin) SET b.n = 2 RETURN [x IN nodes(l[0]) | x.n] AS v", "RETURN [2, 1] AS v"),
        // Written through the list itself.
        ("WITH COLLECT { MATCH (b:Bin) RETURN b } AS l FOREACH (x IN l | SET x.n = 2) RETURN l[0].n AS v", "RETURN 2 AS v"),
    ] {
        let g = graph();
        assert_eq!(run(&g, q), run(&g, want), "`{q}`");
    }
}

/// What was read OUT of a node before the write is a value, and stays.
#[test]
fn a_value_gathered_before_a_write_stays() {
    let g = graph();
    let q = "WITH COLLECT { MATCH (b:Bin) RETURN b.n } AS l MATCH (b:Bin) SET b.n = 2 RETURN l AS v";
    assert_eq!(run(&g, q), run(&g, "RETURN [1] AS v"));
}

/// One gathered after the write sees it.
#[test]
fn a_list_gathered_after_a_write_sees_it() {
    let g = graph();
    let q = "MATCH (b:Bin) SET b.n = 2 RETURN COLLECT { MATCH (x:Bin) RETURN x.n } AS v";
    assert_eq!(run(&g, q), run(&g, "RETURN [2] AS v"));
}
