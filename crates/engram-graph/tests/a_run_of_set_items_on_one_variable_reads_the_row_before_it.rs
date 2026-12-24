#![allow(clippy::disallowed_methods)]
//! Within one row, a run of consecutive `x.p = …` items on one variable is
//! evaluated against the row before any of it is written; every other item
//! is applied in order (ledger L-2315).
//!
//! Neo4j plans such a run as one SetProperties operator, which evaluates
//! every value first, and every other item as an operator of its own after
//! the one before it. Each statement here was answered by a throwaway Neo4j
//! 5.26.33 community server on 2026-11-13, on the fixture below, and its
//! answer is the one written beside it; production's 5.26.27 plans the same
//! operators for the first and the label-split statements.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The fixture each statement ran on: `(:S {c: 1, e: 0})-[:R {c: 1}]->(:T
/// {c: 100})`.
fn fixture() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let q = parse_statement("CREATE (s:S {c: 1, e: 0})-[:R {c: 1}]->(:T {c: 100})").expect("parses");
    run_query(&g, &q, BTreeMap::new()).expect("the fixture");
    g
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

fn i(n: i64) -> Value {
    Value::Int(n)
}

const NULL: Value = Value::Null;

/// Each statement and the one row Neo4j 5.26.33 answered.
fn answered() -> Vec<(&'static str, Vec<Value>)> {
    vec![
        // One SetProperties: both values from the row.
        ("MATCH (n:S) SET n.c = n.c + 1, n.d = n.c * 10 RETURN n.c AS c, n.d AS d", vec![i(2), i(10)]),
        ("MATCH (n:S) SET n.d = n.c * 10, n.c = n.c + 1 RETURN n.c AS c, n.d AS d", vec![i(2), i(10)]),
        ("MATCH (n:S) SET n.c = n.c + 1, n.e = n.e + 1, n.d = n.c + n.e RETURN n.c AS c, n.e AS e, n.d AS d", vec![
            i(2),
            i(1),
            i(1),
        ]),
        ("MATCH (n:S) SET n.c = null, n.d = n.c RETURN n.c AS c, n.d AS d", vec![NULL, i(1)]),
        ("MATCH (n:S) WITH n, n AS m SET n.c = n.c + 1, n.d = m.c * 10 RETURN n.c AS c, n.d AS d", vec![i(2), i(10)]),
        ("MATCH ()-[r:R]->() SET r.c = r.c + 1, r.d = r.c * 10 RETURN r.c AS c, r.d AS d", vec![i(2), i(10)]),
        ("MATCH (n:S) SET n.c = n.c + 1, n.d = properties(n).c RETURN n.c AS c, n.d AS d", vec![i(2), i(1)]),
        ("MATCH (n:S) SET n.c = n.c + 1, n.d = [(n)-[:R]->(t) | n.c][0] RETURN n.c AS c, n.d AS d", vec![i(2), i(1)]),
        ("MATCH (n:S) SET n.c = n.c + 1, n.d = EXISTS { MATCH (z:S) WHERE z.c = 2 } RETURN n.c AS c, n.d AS d", vec![
            i(2),
            Value::Bool(false),
        ]),
        ("MATCH (x:S) SET x.flag = true, x.n = COUNT { MATCH (y:S) WHERE y.flag = true } RETURN x.n AS n", vec![i(0)]),
        ("MATCH (n:S)-[r:R]->() SET n.a = 1, n.b = startNode(r).a RETURN n.b AS b", vec![NULL]),
        ("MATCH (n:S) SET n.c = 2, n.d = size(keys(n)) RETURN n.d AS d", vec![i(2)]),
        ("MERGE (n:S {c: 1}) ON MATCH SET n.c = n.c + 1, n.d = n.c * 10 RETURN n.c AS c, n.d AS d", vec![i(2), i(10)]),
        ("MERGE (n:S {k: 2}) ON CREATE SET n.c = 1, n.d = n.c RETURN n.c AS c, n.d AS d", vec![i(1), NULL]),
        ("MATCH (n:S) FOREACH (i IN [1] | SET n.c = n.c + 1, n.d = n.c * 10) RETURN n.c AS c, n.d AS d", vec![
            i(2),
            i(10),
        ]),
        // Split: another variable, a label, `+=` or `= {...}` between, or two clauses.
        ("MATCH (n:S), (m:T) SET n.c = n.c + 1, m.d = n.c * 10 RETURN n.c AS c, m.d AS d", vec![i(2), i(20)]),
        ("MATCH (n:S), (m:T) SET m.c = m.c + 1, n.d = m.c RETURN m.c AS mc, n.d AS d", vec![i(101), i(101)]),
        ("MATCH (n:S) WITH n, n AS m SET n.c = n.c + 1, m.d = n.c * 10 RETURN n.c AS c, n.d AS d", vec![i(2), i(20)]),
        ("MATCH (n:S), (m:T) SET n.c = n.c + 1, m.x = 5, n.d = n.c * 10 RETURN n.c AS c, n.d AS d", vec![i(2), i(20)]),
        ("MATCH (n:S) SET n.c = n.c + 1, n:Flag, n.d = n.c * 10 RETURN n.c AS c, n.d AS d", vec![i(2), i(20)]),
        ("MATCH (n:S) SET n.c = n.c + 1, n.d = n.c * 10, n:L, n.e = n.c RETURN n.c AS c, n.d AS d, n.e AS e", vec![
            i(2),
            i(10),
            i(2),
        ]),
        ("MATCH (n:S) SET n += {c: 5}, n.d = n.c RETURN n.c AS c, n.d AS d", vec![i(5), i(5)]),
        ("MATCH (n:S) SET n.c = 5, n += {d: n.c} RETURN n.c AS c, n.d AS d", vec![i(5), i(5)]),
        ("MATCH (n:S) SET n = {c: 9}, n.d = n.c RETURN n.c AS c, n.d AS d, n.e AS e", vec![i(9), i(9), NULL]),
        ("MATCH (n:S) SET n.c = n.c + 1 WITH n SET n.d = n.c * 10 RETURN n.c AS c, n.d AS d", vec![i(2), i(20)]),
        ("MATCH (n:S) SET n.c = n.c + 1, n.d = n.c * 10 SET n.e = n.c RETURN n.c AS c, n.d AS d, n.e AS e", vec![
            i(2),
            i(10),
            i(2),
        ]),
        ("MATCH (n:S) REMOVE n.c SET n.d = n.c RETURN n.c AS c, n.d AS d", vec![NULL, NULL]),
    ]
}

#[test]
fn each_statement_answers_as_neo4j_did() {
    let mut wrong = Vec::new();
    for (src, want) in answered() {
        let got = rows(&fixture(), src);
        if got != [want.clone()] {
            wrong.push(format!("{src}\n    here {got:?}\n    Neo4j {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{} of {} differ:\n{}", wrong.len(), answered().len(), wrong.join("\n"));
}

/// A label set before a property item is read by it, as Neo4j reads it
/// (`["S", "Flag"]` there): the label item is applied first.
#[test]
fn a_label_set_before_a_property_item_is_read_by_it() {
    let g = fixture();
    let got = rows(&g, "MATCH (n:S) SET n:Flag, n.d = labels(n) RETURN n.d AS d");
    let [row] = got.as_slice() else { panic!("one row: {got:?}") };
    let Value::List(labels) = &row[0] else { panic!("a list: {row:?}") };
    let mut names: Vec<String> = labels
        .iter()
        .map(|v| match v {
            Value::Str(s) => s.clone(),
            other => panic!("a name: {other:?}"),
        })
        .collect();
    names.sort();
    assert_eq!(names, ["Flag", "S"]);
}

/// What the row wrote stands once the statement ends: the store holds the
/// run's values, not the row's alone.
#[test]
fn the_run_writes_what_it_evaluated() {
    let g = fixture();
    rows(&g, "MATCH (n:S) SET n.c = n.c + 1, n.d = n.c * 10");
    assert_eq!(rows(&g, "MATCH (n:S) RETURN n.c AS c, n.d AS d"), [vec![i(2), i(10)]]);
}
