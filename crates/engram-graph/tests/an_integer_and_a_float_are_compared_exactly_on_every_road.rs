#![allow(clippy::disallowed_methods)]
//! An integer and a float are compared exactly on every road a statement
//! takes: a scan's filter, an index's seek, a map's seek, MERGE, `IN` over a
//! held list long enough to be looked up sorted, DISTINCT and grouping
//! (ledger L-2314).
//!
//! Three nodes `(:R {k, n})`: n 1 is 2^53 + 1, n 2 is 2^53 as a float, n 3
//! is 2^53. Neo4j 5.26.33 (a throwaway server, 2026-11-13) answers each
//! statement below with the nodes written beside it, with a range index on
//! `k` and without; it read 2^53 + 1 as equal to nothing but itself.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn estate(indexed: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if indexed {
        let ddl = parse_any("CREATE INDEX r_k FOR (x:R) ON (x.k)").expect("parses");
        run_stmt(&g, &ddl, BTreeMap::new()).expect("the index");
    }
    rows(
        &g,
        "CREATE (:R {k: 9007199254740993, n: 1}), (:R {k: 9007199254740992.0, n: 2}), (:R {k: 9007199254740992, n: 3})",
        BTreeMap::new(),
    );
    g
}

fn rows(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, params).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

fn ns(rows: Vec<Vec<Value>>) -> Vec<i64> {
    let mut out: Vec<i64> = rows
        .into_iter()
        .map(|r| match r[0] {
            Value::Int(n) => n,
            ref other => panic!("an n: {other:?}"),
        })
        .collect();
    out.sort_unstable();
    out
}

#[test]
fn a_scan_a_seek_and_merge_find_what_neo4j_finds() {
    for indexed in [false, true] {
        let g = estate(indexed);
        for (src, want) in [
            ("MATCH (x:R) WHERE x.k = 9007199254740992.0 RETURN x.n", vec![2, 3]),
            ("MATCH (x:R {k: 9007199254740992.0}) RETURN x.n", vec![2, 3]),
            ("MATCH (x:R {k: 9007199254740993}) RETURN x.n", vec![1]),
            ("MATCH (x:R) WHERE x.k = 9007199254740993 RETURN x.n", vec![1]),
            ("MATCH (x:R) WHERE x.k IN [9007199254740992.0] RETURN x.n", vec![2, 3]),
            ("MATCH (x:R) WHERE x.k > 9007199254740992.0 RETURN x.n", vec![1]),
            ("MATCH (x:R) WHERE x.k >= 9007199254740992 RETURN x.n", vec![1, 2, 3]),
            ("MATCH (x:R) WHERE x.k < 9007199254740993 RETURN x.n", vec![2, 3]),
            ("MATCH (x:R) WHERE x.k <= 9007199254740992.0 RETURN x.n", vec![2, 3]),
        ] {
            assert_eq!(ns(rows(&g, src, BTreeMap::new())), want, "{src} (indexed: {indexed})");
        }
        // With the value a parameter: a seek by a variable's value.
        for (k, want) in [(Value::Float(9007199254740992.0), vec![2, 3]), (Value::Int(9007199254740993), vec![1])] {
            let p = BTreeMap::from([("k".to_string(), k.clone())]);
            assert_eq!(ns(rows(&g, "MATCH (x:R {k: $k}) RETURN x.n", p.clone())), want, "{k:?} (indexed: {indexed})");
            assert_eq!(ns(rows(&g, "MATCH (x:R) WHERE x.k = $k RETURN x.n", p)), want, "{k:?} (indexed: {indexed})");
        }
        let merged = rows(&g, "MERGE (x:R {k: 9007199254740992.0}) RETURN count(x) AS n", BTreeMap::new());
        assert_eq!(merged, [vec![Value::Int(2)]], "MERGE matched (indexed: {indexed})");
        assert_eq!(rows(&g, "MATCH (x:R) RETURN count(x) AS n", BTreeMap::new()), [vec![Value::Int(3)]]);
    }
}

/// `IN` over a held list of sixteen or more items is a lookup in its sorted
/// values (ledger L-2308), which must answer as the scan does.
#[test]
fn in_over_a_long_held_list_answers_as_the_scan_does() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let filler = |base: i64| -> Vec<Value> { (0..20).map(|i| Value::Int(base + i)).collect() };
    let cases: Vec<(Value, Vec<Value>, bool)> = vec![
        (Value::Int(9007199254740993), vec![Value::Float(9007199254740992.0)], false),
        (Value::Float(9007199254740992.0), vec![Value::Int(9007199254740993)], false),
        (Value::Int(9007199254740992), vec![Value::Float(9007199254740992.0)], true),
        (Value::Float(9007199254740992.0), vec![Value::Int(9007199254740992)], true),
        (Value::Int(i64::MAX), vec![Value::Float(9223372036854775807.0)], true),
        (Value::Float(9223372036854775807.0), vec![Value::Int(i64::MAX)], true),
        (Value::Int(i64::MAX - 1), vec![Value::Float(9223372036854775807.0)], false),
        (Value::Int(0), vec![Value::Float(-0.0)], true),
        (Value::Float(-0.0), vec![Value::Int(0)], true),
        (Value::Float(1.5), vec![Value::Int(1), Value::Int(2)], false),
        (Value::Float(1e300), vec![Value::Int(i64::MAX)], false),
    ];
    for (needle, mut items, want) in cases {
        items.extend(filler(1_000));
        assert!(items.len() >= 16);
        let p = BTreeMap::from([("x".to_string(), needle.clone()), ("l".to_string(), Value::List(items.clone().into()))]);
        let got = rows(&g, "RETURN $x IN $l AS hit", p);
        assert_eq!(got, [vec![Value::Bool(want)]], "{needle:?} IN {:?}", &items[..items.len() - 20]);
    }
}

#[test]
fn distinct_grouping_and_order_keep_their_answers() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let n = rows(
        &g,
        "UNWIND [9007199254740993, 9007199254740992.0, 9007199254740992] AS x RETURN count(DISTINCT x) AS n",
        BTreeMap::new(),
    );
    assert_eq!(n, [vec![Value::Int(2)]]);
    let grouped = rows(
        &g,
        "UNWIND [9007199254740993, 9007199254740992.0, 9007199254740992] AS x RETURN x, count(*) AS n ORDER BY n DESC, x",
        BTreeMap::new(),
    );
    assert_eq!(grouped, [
        vec![Value::Float(9007199254740992.0), Value::Int(2)],
        vec![Value::Int(9007199254740993), Value::Int(1)],
    ]);
}
