//! An existence test on a path's start is asked of every row, whichever of the
//! path's nodes it is walked from (ledger L-2732). `MATCH (a:C)-[:R]->(c:C {k:
//! 0}) WHERE (a)-[:S]->(:D {k: 1})` planned `a` from the test's own end and
//! struck the test from the WHERE as answered; the path was then turned to `c`,
//! and every `a` of `c` was answered. The rows here are worked out by hand.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// `:C` 0 to 9 and `:D` 1 and 2, both by an indexed `k`. `R`: 1, 2 and 3 to 0,
/// 4 to 5, 0 to 6. `S`: 1 and 4 to the `D` 1, 3 to the `D` 2. So of the three
/// into 0, 1 has the `S` to `D` 1, 3 has another, and 2 has none. Answers the
/// graph, the id of the `C` 0 and that of the relationship from 2 to it.
fn graph() -> (Graph, u64, u64) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let node = |label: &str, k: i64| {
        g.create_node(&[label.to_string()], &BTreeMap::from([("k".to_string(), Value::Int(k))])).expect("node")
    };
    let c: Vec<u64> = (0..10).map(|k| node("C", k)).collect();
    let d = [node("D", 1), node("D", 2)];
    let rel = |a: u64, t: &str, b: u64| g.create_rel(a, t, b, &BTreeMap::new()).expect("relationship");
    rel(c[1], "R", c[0]);
    let from_2 = rel(c[2], "R", c[0]);
    for (a, b) in [(3, 0), (4, 5), (0, 6)] {
        rel(c[a], "R", c[b]);
    }
    for (a, b) in [(1, 0), (4, 0), (3, 1)] {
        rel(c[a], "S", d[b]);
    }
    for q in ["CREATE INDEX c_k FOR (n:C) ON (n.k)", "CREATE INDEX d_k FOR (n:D) ON (n.k)"] {
        run_stmt(&g, &parse_any(q).expect("parse"), BTreeMap::new()).expect("the index");
    }
    (g, c[0], from_2)
}

/// The statement's rows of integers and nulls, in one order.
fn rows(g: &Graph, q: &str, params: &[(&str, i64)]) -> Result<Vec<Vec<Option<i64>>>, String> {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let params = params.iter().map(|(k, v)| ((*k).to_string(), Value::Int(*v))).collect();
    let r = run_query(g, &parsed, params).map_err(|e| format!("{e:?}"))?;
    let int = |v: &Value| match v {
        Value::Int(i) => Some(*i),
        Value::Null => None,
        other => panic!("`{q}` answered {other:?}"),
    };
    let mut out: Vec<Vec<Option<i64>>> = r.rows.iter().map(|r| r.iter().map(int).collect()).collect();
    out.sort();
    Ok(out)
}

type Case = (&'static str, &'static str, Vec<Vec<Option<i64>>>);

/// Each form, and its rows worked out by hand.
fn cases() -> Vec<Case> {
    let one = |k: i64| vec![vec![Some(k)]];
    vec![
        ("the end by its key", "MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE (a)-[:S]->(:D {k: 1}) RETURN a.k AS k", one(1)),
        ("by a parameter", "MATCH (a:C)-[:R]->(c:C {k: $k}) WHERE (a)-[:S]->(:D {k: $d}) RETURN a.k AS k", one(1)),
        ("EXISTS { }", "MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE EXISTS { (a)-[:S]->(:D {k: 1}) } RETURN a.k AS k", one(1)),
        ("EXISTS { MATCH }", "MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE EXISTS { MATCH (a)-[:S]->(:D {k: 1}) } RETURN a.k AS k", one(1)),
        ("exists( )", "MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE exists((a)-[:S]->(:D {k: 1})) RETURN a.k AS k", one(1)),
        ("exists( ) of any end", "MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE exists((a)-[:S]->()) RETURN a.k AS k", vec![vec![Some(1)], vec![Some(3)]]),
        ("an AND beside it", "MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE a.k < 9 AND (a)-[:S]->(:D {k: 1}) AND c.k = 0 RETURN a.k AS k", one(1)),
        ("an AND that refuses it", "MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE a.k > 1 AND (a)-[:S]->(:D {k: 1}) RETURN a.k AS k", vec![]),
        ("two tests", "MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE (a)-[:S]->(:D {k: 2}) AND (a)-[:R]->(:C {k: 0}) RETURN a.k AS k", one(3)),
        ("under NOT", "MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE NOT (a)-[:S]->(:D {k: 1}) RETURN a.k AS k", vec![vec![Some(2)], vec![Some(3)]]),
        ("NOT EXISTS { }", "MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE NOT EXISTS { (a)-[:S]->(:D {k: 1}) } RETURN a.k AS k", vec![vec![Some(2)], vec![Some(3)]]),
        ("under OR", "MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE (a)-[:S]->(:D {k: 1}) OR a.k = 2 RETURN a.k AS k", vec![vec![Some(1)], vec![Some(2)]]),
        ("counted", "MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE (a)-[:S]->(:D {k: 1}) RETURN count(a) AS n", one(1)),
        ("a page", "MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE (a)-[:S]->(:D {k: 1}) RETURN a.k AS k ORDER BY k DESC LIMIT 2", one(1)),
        ("past a WITH", "MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE (a)-[:S]->(:D {k: 1}) WITH a, c RETURN a.k AS k, c.k AS j", vec![vec![Some(1), Some(0)]]),
        ("OPTIONAL MATCH", "OPTIONAL MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE (a)-[:S]->(:D {k: 1}) RETURN a.k AS k", one(1)),
        ("OPTIONAL MATCH of none", "OPTIONAL MATCH (a:C)-[:R]->(c:C {k: 6}) WHERE (a)-[:S]->(:D {k: 1}) RETURN a.k AS k", vec![vec![None]]),
        ("the end from a MATCH before", "MATCH (c:C {k: 0}) MATCH (a:C)-[:R]->(c) WHERE (a)-[:S]->(:D {k: 1}) RETURN a.k AS k", one(1)),
        ("the end from a WITH before", "MATCH (c:C {k: 0}) WITH c MATCH (a:C)-[:R]->(c) WHERE EXISTS { (a)-[:S]->(:D {k: 1}) } RETURN a.k AS k", one(1)),
        ("the end from a MATCH before, OPTIONAL", "MATCH (c:C {k: 0}) OPTIONAL MATCH (a:C)-[:R]->(c) WHERE (a)-[:S]->(:D {k: 1}) RETURN a.k AS k", one(1)),
        ("the end from a MATCH before, OPTIONAL, of none", "MATCH (c:C {k: 6}) OPTIONAL MATCH (a:C)-[:R]->(c) WHERE (a)-[:S]->(:D {k: 1}) RETURN a.k AS k", vec![vec![None]]),
        ("the middle from a MATCH before", "MATCH (m:C {k: 0}) MATCH (a:C)-[:R]->(m)-[:R]->(z:C) WHERE (a)-[:S]->(:D {k: 1}) RETURN a.k AS k, z.k AS z", vec![vec![Some(1), Some(6)]]),
        ("two hops to a key", "MATCH (a:C)-[:R]->(m:C)-[:R]->(z:C {k: 6}) WHERE (a)-[:S]->(:D {k: 1}) RETURN a.k AS k, m.k AS m", vec![vec![Some(1), Some(0)]]),
        ("the start from its key", "MATCH (a:C {k: 2})-[:R]->(c:C {k: 0}) WHERE (a)-[:S]->(:D {k: 1}) RETURN a.k AS k", vec![]),
        ("a named path", "MATCH p = (a:C)-[:R*1..2]->(c:C {k: 0}) WHERE (a)-[:S]->(:D {k: 1}) RETURN length(p) AS n, a.k AS k LIMIT 50", vec![vec![Some(1), Some(1)]]),
        ("a named path to an end from before", "MATCH (c:C {k: 0}) MATCH p = (a:C)-[:R*1..2]->(c) WHERE (a)-[:S]->(:D {k: 1}) RETURN length(p) AS n, a.k AS k", vec![vec![Some(1), Some(1)]]),
        ("the end by its id", "MATCH (a:C)-[:R]->(c:C) WHERE id(c) = $c AND (a)-[:S]->(:D {k: 1}) RETURN a.k AS k", one(1)),
        ("the relationship by its id", "MATCH (a:C)-[r:R]->(c:C) WHERE id(r) = $r AND (a)-[:S]->(:D {k: 1}) RETURN a.k AS k", vec![]),
        ("one node alone", "MATCH (a:C) WHERE (a)-[:S]->(:D {k: 1}) RETURN a.k AS k", vec![vec![Some(1)], vec![Some(4)]]),
    ]
}

#[test]
fn a_test_on_a_paths_start_is_asked_of_every_start() {
    let (g, c, r) = graph();
    let params = [("k", 0), ("d", 1), ("c", c as i64), ("r", r as i64)];
    for columnar in [false, true] {
        g.set_columnar_scans(columnar);
        for (what, q, want) in cases() {
            assert_eq!(rows(&g, q, &params), Ok(want), "{what}, columnar {columnar}: `{q}`");
        }
    }
}

/// A write takes the nodes the test keeps and no other.
#[test]
fn a_write_past_the_test_writes_what_it_keeps() {
    for columnar in [false, true] {
        let (g, _, _) = graph();
        g.set_columnar_scans(columnar);
        for q in [
            "MATCH (a:C)-[:R]->(c:C {k: 0}) WHERE (a)-[:S]->(:D {k: 1}) SET a.seen = 1",
            "MATCH (c:C {k: 0}) MATCH (a:C)-[:R]->(c) WHERE EXISTS { (a)-[:S]->(:D {k: 2}) } SET a.seen = 2",
        ] {
            assert_eq!(rows(&g, q, &[]), Ok(vec![]), "`{q}`");
        }
        let seen = rows(&g, "MATCH (n:C) WHERE n.seen > 0 RETURN n.k AS k, n.seen AS s", &[]);
        assert_eq!(seen, Ok(vec![vec![Some(1), Some(1)], vec![Some(3), Some(2)]]), "columnar {columnar}");
    }
}

/// With the test kept, the path is still walked from the end its key finds.
#[test]
fn the_path_is_still_turned_and_one_node_alone_still_drops_its_test() {
    const PRUNED: &str = "interp.seed probe's conjunct pruned from the WHERE";
    const TURNED: &str = "interp.hop driven from its bound end";
    let (g, _, _) = graph();
    g.set_columnar_scans(false);
    let count = |q: &str, name: &str| {
        let (_, t) = engram_observe::with_trace(|| rows(&g, q, &[]).expect("answers"));
        t.counters().get(name).copied().unwrap_or(0)
    };
    let hop = "MATCH (c:C {k: 0}) MATCH (a:C)-[:R]->(c) WHERE (a)-[:S]->(:D {k: 1}) RETURN a.k AS k";
    assert_eq!(count(hop, PRUNED), 0, "the test of a path with a hop was struck");
    assert_eq!(count(hop, TURNED), 1, "the path was not turned");
    assert_eq!(count("MATCH (a:C) WHERE (a)-[:S]->(:D {k: 1}) RETURN a.k AS k", PRUNED), 1, "asked twice");
}
