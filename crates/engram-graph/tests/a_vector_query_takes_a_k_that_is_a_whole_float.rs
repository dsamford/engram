//! A VECTOR QUERY TAKES A `k` THAT IS A WHOLE FLOAT (ledger L-2454).
//!
//! `db.index.vector.queryNodes` and `queryRelationships` refused a `k` that was a FLOAT, `10.0` included: the
//! reference answers that query, and a driver whose numbers are all floats, as JavaScript's are, sends `10` as one. A
//! FLOAT whose value is whole is taken as its integer, as a parameter and as a literal, and answers what the integer
//! does. A fraction, an infinity and NaN are refused as before, and so is anything not a number.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn list(v: &[f64]) -> Value {
    Value::List(v.iter().map(|x| Value::Float(*x)).collect::<Vec<_>>().into())
}

fn run(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params)
}

/// Forty docs with a vector each, and twenty relationships with one, each under its own vector index.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut ids = Vec::new();
    for i in 0..40i64 {
        let x = i as f64;
        let props = BTreeMap::from([
            ("i".to_string(), Value::Int(i)),
            ("e".to_string(), list(&[1.0 + x, 2.0 + (x * 7.0) % 5.0, 3.0 + (x * 3.0) % 7.0])),
        ]);
        ids.push(g.create_node(&["Doc".to_string()], &props).expect("a node"));
    }
    for k in 0..20i64 {
        let x = k as f64;
        let props = BTreeMap::from([
            ("k".to_string(), Value::Int(k)),
            ("e".to_string(), list(&[2.0 + x, 1.0 + (x * 5.0) % 7.0, 4.0 + (x * 3.0) % 5.0])),
        ]);
        g.create_rel(ids[k as usize], "SIM", ids[(k as usize + 3) % 40], &props).expect("a relationship");
    }
    for ddl in ["CREATE VECTOR INDEX v FOR (d:Doc) ON d.e", "CREATE VECTOR INDEX rv FOR ()-[r:SIM]-() ON r.e"] {
        run(&g, ddl, BTreeMap::new()).unwrap_or_else(|e| panic!("{ddl}: {e}"));
    }
    g
}

const NODES: &str = "CALL db.index.vector.queryNodes('v', $k, $q) YIELD node, score RETURN node.i, score";
const RELS: &str =
    "CALL db.index.vector.queryRelationships('rv', $k, $q) YIELD relationship, score RETURN relationship.k, score";

fn query(g: &Graph, src: &str, k: Value) -> Result<Vec<Vec<Value>>, RunError> {
    let params = BTreeMap::from([("k".to_string(), k), ("q".to_string(), list(&[3.0, 2.5, 4.0]))]);
    run(g, src, params).map(|r| r.rows)
}

#[test]
fn a_whole_float_k_answers_what_its_integer_does_for_nodes_and_relationships() {
    let g = corpus();
    for src in [NODES, RELS] {
        let want = query(&g, src, Value::Int(5)).expect("an integer k");
        assert_eq!(want.len(), 5, "the premise: five hits");
        assert_eq!(query(&g, src, Value::Float(5.0)).expect("a whole float k"), want, "{src}");
    }
    let literal = run(
        &g,
        "CALL db.index.vector.queryNodes('v', 5.0, [3.0, 2.5, 4.0]) YIELD node, score RETURN node.i, score",
        BTreeMap::new(),
    )
    .expect("a literal whole float k")
    .rows;
    assert_eq!(literal, query(&g, NODES, Value::Int(5)).expect("an integer k"));
}

#[test]
fn a_fraction_an_infinity_nan_or_a_string_is_still_refused_as_k() {
    let g = corpus();
    for src in [NODES, RELS] {
        for k in [Value::Float(5.5), Value::Float(f64::INFINITY), Value::Float(f64::NAN), Value::Str("5".into())] {
            match query(&g, src, k.clone()) {
                Err(RunError::Semantic(why)) => assert!(why.contains("k must be an integer"), "{k:?}: {why}"),
                other => panic!("k {k:?} must be refused, got {other:?}"),
            }
        }
    }
}
