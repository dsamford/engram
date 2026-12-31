//! What reads no name is one value for every row, and stands beside an aggregate whatever its shape: `coalesce(max(x), -1)`,
//! `max(x) * -1.5`, `$n + 1 + max(x)`. It is no grouping key, and nothing about it is ambiguous. What reads a name and is a
//! compound stays refused.
//!
//! Each shape is asked on the road that streams its rows, on the columnar pipeline, and on the road that holds a clause's
//! rows, over rows and over none.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const STREAMED: &str = "interp.streamed a read-only chain";
const PIPELINE: &str = "interp.recogniser claimed: the columnar pipeline";

type Rows = Vec<Vec<Value>>;

fn run(g: &Graph, q: &str, params: &BTreeMap<String, Value>) -> Result<Rows, String> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &stmt, params.clone()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn answer(g: &Graph, q: &str, params: &BTreeMap<String, Value>) -> Rows {
    run(g, q, params).unwrap_or_else(|e| panic!("run `{q}`: {e}"))
}

/// The one value of `RETURN {literal}`.
fn value(g: &Graph, literal: &str) -> Value {
    let mut rows = answer(g, &format!("RETURN {literal} AS v"), &BTreeMap::new());
    rows.pop().and_then(|mut r| r.pop()).expect("one value")
}

/// Three topics, each with 100 articles about it that weigh 0 to 99.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    answer(&g, "CREATE (p:Person {id: 1}) WITH p UNWIND range(0, 2) AS t CREATE (p)-[:LIKES]->(:Tonic {id: t})", &none);
    answer(
        &g,
        "MATCH (i:Tonic) UNWIND range(0, 99) AS e CREATE (:Article {id: i.id * 100 + e})-[:ABOUT {weight: e, \
         firstSeen: datetime({epochSeconds: 1704067200 + e * 60}), \
         lastSeen: datetime({epochSeconds: 1704067200 + e * 120})}]->(i)",
        &none,
    );
    g
}

const CHAIN: &str = "MATCH (p:Person {id: $x})-[:LIKES]->(i:Tonic)<-[m:ABOUT]-(a:Article) \
                     WHERE m.lastSeen > datetime($t) OR m.firstSeen > datetime($t)";

/// Its articles weigh 61 to 99 with a `$t` two hours in, and there is none with one far ahead.
fn params(g: &Graph, rows: bool) -> BTreeMap<String, Value> {
    let t = if rows { "'2024-01-01T02:00:00Z'" } else { "'2999-01-01T00:00:00Z'" };
    [("x", "1"), ("t", t), ("n", "1"), ("m", "{x: 2}"), ("l", "[3, 4]")]
        .into_iter()
        .map(|(k, v)| (k.to_string(), value(g, v)))
        .collect()
}

/// A column, what it is where the heaviest weighs 99, and where there is none.
const SHAPES: &[(&str, &str, &str)] = &[
    ("coalesce(max(m.weight), -1)", "99", "-1"),
    ("coalesce(max(m.weight), 1 - 2)", "99", "-1"),
    ("max(m.weight) + -1", "98", "null"),
    ("-1 + max(m.weight)", "98", "null"),
    ("max(m.weight) * -1.5", "-148.5", "null"),
    ("[max(m.weight), -1]", "[99, -1]", "[null, -1]"),
    ("[max(m.weight), -1][1]", "-1", "-1"),
    ("1 + 2 + max(m.weight)", "102", "null"),
    ("$n + 1 + max(m.weight)", "101", "null"),
    ("$m.x + max(m.weight)", "101", "null"),
    ("$m.x * 2 + max(m.weight)", "103", "null"),
    ("$l[0] + max(m.weight)", "102", "null"),
    ("max(m.weight) > 1 + 1", "true", "null"),
    ("1 < 2 AND max(m.weight) > 5", "true", "null"),
    ("coalesce(max(m.weight) > 5, NOT true)", "true", "false"),
    ("(CASE WHEN 1 < 2 THEN 5 END) + max(m.weight)", "104", "null"),
    // Names of its own are none of the statement's.
    ("size([y IN [1, 2] | y + 1]) + max(m.weight)", "101", "null"),
    ("any(y IN [1, 2] WHERE y > 1) AND max(m.weight) > 5", "true", "null"),
    ("reduce(s = 0, y IN [1, 2] | s + y) + max(m.weight)", "102", "null"),
];

/// A chain the parser builds flat is its operands in one list, `||` at any length.
const CHAINS: &[(&str, &str, &str)] = &[
    ("'a' || 'b' || toString(max(m.weight))", "'ab99'", "null"),
    ("1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + max(m.weight)", "111", "null"),
    ("max(m.weight) + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + -1", "109", "null"),
];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Road {
    Streamed,
    Pipeline,
    Held,
}

/// The rows of `CHAIN` and then `tail`, on `road`. The pipeline is asked whether it took a statement only over rows.
fn on(g: &Graph, road: Road, tail: &str, rows: bool) -> Rows {
    // A statement that writes holds each clause's rows.
    let before = if road == Road::Held { "CREATE (:Mark) WITH 1 AS one " } else { "" };
    let q = format!("{before}{CHAIN} {tail}");
    g.set_columnar_scans(road != Road::Streamed);
    let given = params(g, rows);
    let (got, trace) = engram_observe::with_trace(|| run(g, &q, &given));
    g.set_columnar_scans(true);
    let got = got.unwrap_or_else(|e| panic!("beside an aggregate, {road:?}: `{tail}`: {e}"));
    let streamed = trace.sometimes_hit().contains(STREAMED);
    let claimed = trace.counters().contains_key(PIPELINE);
    match road {
        Road::Streamed => assert!(streamed && !claimed, "`{tail}` was not streamed"),
        Road::Pipeline => assert!(claimed || !rows, "`{tail}` was refused by the pipeline"),
        Road::Held => assert!(!streamed && !claimed, "`{tail}` did not hold its rows"),
    }
    got
}

fn each_is_answered(shapes: &[(&str, &str, &str)]) {
    let g = corpus();
    for road in [Road::Streamed, Road::Pipeline, Road::Held] {
        for (e, over_rows, over_none) in shapes {
            for (rows, want) in [(true, over_rows), (false, over_none)] {
                let want = value(&g, want);
                for tail in [format!("RETURN {e} AS v"), format!("WITH {e} AS v RETURN v")] {
                    let got = on(&g, road, &tail, rows);
                    assert_eq!(got, vec![vec![want.clone()]], "beside an aggregate, {road:?}: `{tail}`, rows: {rows}");
                }
            }
            // By topic: each has the same weights, and none has a row where there is none.
            let tail = format!("RETURN i.id AS id, {e} AS v ORDER BY id");
            let v = value(&g, over_rows);
            let want: Rows = (0..3).map(|id| vec![Value::Int(id), v.clone()]).collect();
            assert_eq!(on(&g, road, &tail, true), want, "beside an aggregate and a key, {road:?}: `{tail}`");
            assert_eq!(on(&g, road, &tail, false), Rows::new(), "beside an aggregate and a key, {road:?}: `{tail}`");
        }
    }
}

#[test]
fn what_reads_no_name_stands_beside_an_aggregate() {
    each_is_answered(SHAPES);
}

#[test]
fn a_chain_of_what_reads_no_name_stands_beside_an_aggregate() {
    each_is_answered(CHAINS);
}

/// Of `k` 1 the largest `o` is 7, of 3 it is 3, and 2 has none.
fn keyed() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    answer(&g, "CREATE (:G {k: 1, o: 5}), (:G {k: 1, o: 7}), (:G {k: 2}), (:G {k: 3, o: 3})", &BTreeMap::new());
    g
}

#[test]
fn a_sort_key_may_hold_one() {
    let g = keyed();
    for (tail, want) in [
        ("RETURN g.k AS k, max(g.o) AS v ORDER BY coalesce(max(g.o), -1)", "[[2, null], [3, 3], [1, 7]]"),
        ("RETURN g.k AS k, max(g.o) AS v ORDER BY max(g.o) * -1 LIMIT 2", "[[1, 7], [3, 3]]"),
        ("WITH g.k AS k, max(g.o) AS v ORDER BY coalesce(max(g.o), 1 - 2) LIMIT 2 RETURN k, v", "[[2, null], [3, 3]]"),
    ] {
        let want: Rows = answer(&g, &format!("UNWIND {want} AS r RETURN r[0] AS k, r[1] AS v"), &BTreeMap::new());
        for (columnar, before) in [(false, ""), (true, ""), (true, "CREATE (:Mark) WITH 1 AS one ")] {
            g.set_columnar_scans(columnar);
            let q = format!("{before}MATCH (g:G) {tail}");
            assert_eq!(answer(&g, &q, &BTreeMap::new()), want, "a sort key, columnar {columnar}: `{q}`");
        }
    }
}

#[test]
fn a_body_may_hold_one() {
    let g = keyed();
    for q in [
        "CALL { MATCH (g:G) RETURN count(g) + -1 AS x } RETURN x",
        "CALL { MATCH (g:G) WITH coalesce(count(g), 0) + (1 - 2) AS c RETURN c AS x } RETURN x",
        "UNWIND COLLECT { MATCH (g:G) RETURN count(g) + -1 } AS x RETURN x",
    ] {
        assert_eq!(answer(&g, q, &BTreeMap::new()), vec![vec![Value::Int(3)]], "in a body: `{q}`");
    }
    let q = "UNWIND [1, 2] AS i CALL (i) { MATCH (g:G) RETURN count(g) + -1 AS x } RETURN i, x";
    let want = vec![vec![Value::Int(1), Value::Int(3)], vec![Value::Int(2), Value::Int(3)]];
    assert_eq!(answer(&g, q, &BTreeMap::new()), want, "in a body: `{q}`");
}

#[test]
fn a_compound_that_reads_a_name_is_refused() {
    let g = corpus();
    for e in [
        "m.weight + a.id + count(*)",
        "m.weight + 1 + count(*)",
        "1 + m.weight + count(*)",
        "-m.weight + count(*)",
        "1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + m.weight + count(*)",
        "'a' || a.id || toString(count(*))",
        "size([y IN [1, 2] | y + m.weight]) + count(*)",
        // It draws, and is another value each time.
        "rand() + 1 + count(*)",
        // What the walk of the names doesn't see into.
        "COUNT { (:Tonic) } + 1 + count(*)",
        "size([(i)<--(z) | 1]) + count(*)",
        "size([y IN [{b: 1}] | y {m}]) + count(*)",
        "any(y IN [{b: 1}] WHERE y {m} IS NULL) AND count(*) > 0",
    ] {
        for (clause, q) in
            [("RETURN", format!("{CHAIN} RETURN {e} AS v")), ("WITH", format!("{CHAIN} WITH {e} AS v RETURN v"))]
        {
            let got = run(&g, &q, &params(&g, true));
            let refused = got.as_ref().is_err_and(|e| e.contains("AmbiguousAggregationExpression"));
            assert!(refused, "a compound that reads was not refused, {clause}: `{e}`: {got:?}");
        }
    }
    let q = format!("{CHAIN} RETURN m.weight AS w, count(*) AS c ORDER BY m.weight + 1 + count(*)");
    let e = run(&g, &q, &params(&g, true)).expect_err("a sort key");
    assert!(e.contains("AmbiguousAggregationExpression"), "a sort key: {e}");
}
