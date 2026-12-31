#![allow(clippy::disallowed_methods)]
//! `__mid` is a property like any other: stored, read, filtered by, listed and
//! merged by, though the engine once gave a variable that name (ledger
//! L-2764).

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let params = BTreeMap::from([("mid".to_string(), text("m2"))]);
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn text(s: &str) -> Value {
    Value::Str(s.to_string())
}

/// Five nodes `m1` to `m5`, each with a relationship to the next, whose
/// `__mid` is the same.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(1, 5) AS i CREATE (:N {__mid: 'm' + toString(i), i: i})");
    run(&g, "MATCH (a:N), (b:N) WHERE b.i = a.i + 1 CREATE (a)-[:R {__mid: a.__mid}]->(b)");
    g
}

#[test]
fn it_is_read_on_every_road() {
    let g = graph();
    for (src, want) in [
        ("MATCH (n:N) WHERE n.i = 2 RETURN n.__mid", vec!["m2"]),
        ("MATCH (n:N {i: 2}) RETURN n['__mid'] AS m", vec!["m2"]),
        ("MATCH (n:N) RETURN n.__mid AS m ORDER BY m DESC LIMIT 2", vec!["m5", "m4"]),
        ("MATCH (n:N) WITH n ORDER BY n.__mid LIMIT 2 RETURN n.__mid", vec!["m1", "m2"]),
        ("MATCH (n:N) WITH n, n.i AS i WHERE i > 3 RETURN n.__mid ORDER BY i", vec!["m4", "m5"]),
        ("MATCH (a:N {i: 1})-[r:R]->(b) RETURN r.__mid + b.__mid", vec!["m1m2"]),
        // Between two hops, where the node has no name of its own.
        ("MATCH (a:N {i: 1})-[:R]->()-[:R]->(b) RETURN b.__mid", vec!["m3"]),
        ("MATCH (a:N {i: 1})-[:R]->(__mid)-[:R]->(b) RETURN __mid.__mid + b.__mid", vec!["m2m3"]),
    ] {
        let want: Vec<Vec<Value>> = want.into_iter().map(|w| vec![text(w)]).collect();
        assert_eq!(run(&g, src), want, "`{src}`");
    }
}

#[test]
fn it_is_filtered_by() {
    let g = graph();
    for src in [
        "MATCH (n:N) WHERE n.__mid = $mid RETURN n.i",
        "MATCH (n:N {__mid: $mid}) RETURN n.i",
        "MATCH (n:N) WHERE n.__mid IN [$mid] RETURN n.i LIMIT 5",
        "MATCH (n:N) WHERE n.__mid STARTS WITH $mid RETURN n.i",
        "MATCH ()-[r:R {__mid: $mid}]->(b) RETURN b.i - 1 AS i",
        "MATCH (n:N) WHERE EXISTS { MATCH (n)-[:R {__mid: $mid}]->() } RETURN n.i",
    ] {
        assert_eq!(run(&g, src), [[Value::Int(2)]], "`{src}`");
    }
    run(&g, "CREATE INDEX n_mid FOR (n:N) ON (n.__mid)");
    assert_eq!(run(&g, "MATCH (n:N {__mid: $mid}) RETURN n.i"), [[Value::Int(2)]], "by an index");
}

#[test]
fn it_is_listed() {
    let g = graph();
    assert_eq!(
        run(&g, "MATCH (n:N {i: 2}) RETURN properties(n) AS p"),
        [[Value::Map(BTreeMap::from([("__mid".to_string(), text("m2")), ("i".to_string(), Value::Int(2))]))]]
    );
    assert_eq!(run(&g, "MATCH (n:N {i: 2}) RETURN n {.__mid} AS p"), run(&g, "RETURN {__mid: $mid} AS p"));
    assert_eq!(run(&g, "MATCH (n:N {i: 2}) RETURN '__mid' IN keys(n) AS k"), [[Value::Bool(true)]]);
}

#[test]
fn it_is_merged_by() {
    let g = graph();
    run(&g, "MERGE (n:N {__mid: $mid}) ON MATCH SET n.met = true ON CREATE SET n.made = true");
    assert_eq!(run(&g, "MATCH (n:N) RETURN count(n), count(n.met), count(n.made)"), [[Value::Int(5), Value::Int(1), Value::Int(0)]]);
    run(&g, "UNWIND [$mid, 'm9'] AS m MERGE (n:N {__mid: m}) ON CREATE SET n.made = true");
    assert_eq!(run(&g, "MATCH (n:N) WHERE n.made RETURN n.__mid"), [[text("m9")]]);
}
