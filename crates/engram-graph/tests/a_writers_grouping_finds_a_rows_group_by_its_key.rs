//! A statement that writes groups its rows as a statement that reads does,
//! and finds a row's group by its key (ledger L-2240).
//!
//! `WITH a, c, collect(…) AS … MERGE …` runs its grouping in the projection
//! every writing statement takes. That projection looked each row's group up
//! by comparing the row's key with every group's before it, whole values and
//! all: an application's exposure projection groups 80,000 rows by two nodes
//! into as many groups, 17 s of its 37 s, where the reading lane groups the
//! same rows in under one. And it compared keys as values are compared in
//! Rust, so `1` and `1.0` were two groups in a statement that writes and one
//! in a statement that reads.
//!
//! Held here: the two lanes group alike, by the key a DISTINCT takes; groups
//! come out in the order their first rows came in; the cases an index of keys
//! could get wrong (no key at all, a null key, no rows) answer as they did;
//! and twenty thousand groups are grouped right.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e:?}"))
        .rows
}

fn ints(rows: &[Vec<Value>]) -> Vec<i64> {
    rows.iter()
        .map(|r| match &r[0] {
            Value::Int(i) => *i,
            other => panic!("not an integer: {other:?}"),
        })
        .collect()
}

/// `1` and `1.0` are one grouping key, a list is its elements' keys, and a
/// statement that writes after its grouping answers what the one that only
/// reads answers.
#[test]
fn a_statement_that_writes_groups_as_one_that_reads() {
    let g = graph();
    run(&g, "UNWIND [1, 1.0, 2, 2.0, 'a'] AS x CREATE (:V {x: x})");

    let read = ints(&run(&g, "MATCH (v:V) WITH v.x AS x, count(*) AS c RETURN c ORDER BY c"));
    assert_eq!(read, [1, 2, 2], "the reading lane");
    run(&g, "MATCH (v:V) WITH v.x AS x, count(*) AS c CREATE (:G {c: c})");
    let written = ints(&run(&g, "MATCH (g:G) RETURN g.c ORDER BY g.c"));
    assert_eq!(written, read, "a grouping before a write");

    // With no MATCH before it either.
    let rows = run(&g, "UNWIND [1, 1.0, 1, 2] AS x WITH x, count(*) AS c CREATE (:I {c: c}) RETURN c");
    assert_eq!(ints(&rows), [3, 1]);

    // A list is its elements' keys.
    let lists = "UNWIND [[1, 2], [1, 2.0], [2, 1]] AS xs WITH xs, count(*) AS c";
    let read = ints(&run(&g, &format!("{lists} RETURN c ORDER BY c DESC")));
    assert_eq!(read, [2, 1], "a list key in a statement that reads");
    let written = ints(&run(&g, &format!("{lists} CREATE (:H {{c: c}}) RETURN c")));
    assert_eq!(written, read, "a list key before a write");
}

/// A node is one key however many rows bind it, and each group gets its own
/// rows: the shape the unit exists for, two nodes as the key and a write
/// after.
#[test]
fn rows_are_grouped_by_the_nodes_that_key_them() {
    let g = graph();
    run(&g, "UNWIND range(1, 4) AS k CREATE (:A {k: k})");
    run(&g, "UNWIND range(1, 3) AS k CREATE (:C {k: k})");
    // a_k reaches c_j by (k * j) packages: several rows a pair.
    run(
        &g,
        "MATCH (a:A), (c:C) UNWIND range(1, a.k * c.k) AS i CREATE (a)-[:HAS]->(:P {i: i})-[:HITS]->(c)",
    );
    let rows = run(
        &g,
        "MATCH (a:A)-[:HAS]->(p:P)-[:HITS]->(c:C) WITH a, c, count(p) AS paths, collect(p.i) AS via \
         MERGE (a)-[v:BLOOMS_IN]->(c) SET v.paths = paths, v.most = size(via) RETURN count(v)",
    );
    assert_eq!(ints(&rows), [12], "one group, and one edge, a pair");
    let rows = run(
        &g,
        "MATCH (a:A)-[v:BLOOMS_IN]->(c:C) WHERE v.paths = a.k * c.k AND v.most = v.paths RETURN count(v)",
    );
    assert_eq!(ints(&rows), [12], "each pair's own rows, and no other's");
}

/// Groups come out in the order their first rows came in.
#[test]
fn groups_keep_the_order_of_their_first_rows() {
    let g = graph();
    let rows = run(
        &g,
        "UNWIND [3, 1, 2, 1, 3, 3] AS x WITH x, count(*) AS c CREATE (:O {x: x, c: c}) RETURN x, c",
    );
    assert_eq!(rows, [
        vec![Value::Int(3), Value::Int(3)],
        vec![Value::Int(1), Value::Int(2)],
        vec![Value::Int(2), Value::Int(1)]
    ]);
}

/// No key, a null key, and no rows at all.
#[test]
fn no_key_a_null_key_and_no_rows_answer_as_they_did() {
    let g = graph();
    // No key: one group of every row.
    let rows = run(&g, "UNWIND [1, 2, 3] AS x WITH count(*) AS c, sum(x) AS s CREATE (:N1 {c: c}) RETURN c, s");
    assert_eq!(rows, [vec![Value::Int(3), Value::Int(6)]]);
    // Nulls are one key.
    let rows = run(&g, "UNWIND [null, 1, null] AS x WITH x, count(*) AS c CREATE (:N2 {c: c}) RETURN c");
    assert_eq!(ints(&rows), [2, 1]);
    // No rows and no key: one row, of an aggregate over nothing.
    let rows = run(&g, "MATCH (z:NoSuch) WITH count(z) AS c CREATE (:N3 {c: c}) RETURN c");
    assert_eq!(ints(&rows), [0]);
    // No rows under a key: no group, and nothing written.
    let rows = run(&g, "MATCH (z:NoSuch) WITH z.k AS k, count(z) AS c CREATE (:N4 {c: c}) RETURN c");
    assert!(rows.is_empty(), "{rows:?}");
    assert_eq!(ints(&run(&g, "MATCH (n:N4) RETURN count(n)")), [0]);
}

/// Twenty thousand groups of two keys, each of one or two rows, before a
/// write: every group is found, none twice.
#[test]
fn twenty_thousand_groups_are_grouped_right() {
    let g = graph();
    run(&g, "UNWIND range(0, 29999) AS i CREATE (:S {k: i % 200, j: i % 20000})");
    let rows = run(
        &g,
        "MATCH (s:S) WITH s.k AS k, s.j AS j, count(*) AS c CREATE (:T {k: k, j: j, c: c}) RETURN count(*)",
    );
    assert_eq!(ints(&rows), [20_000]);
    assert_eq!(ints(&run(&g, "MATCH (t:T) RETURN sum(t.c)")), [30_000]);
    assert_eq!(ints(&run(&g, "MATCH (t:T) WHERE t.c = 2 RETURN count(t)")), [10_000]);
    assert_eq!(ints(&run(&g, "MATCH (t:T) WHERE t.k <> t.j % 200 RETURN count(t)")), [0]);
}
