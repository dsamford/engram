//! A condition on a hop's end that is asked of the end's whole label at once, the hop reaching a fair share of it
//! and the column not held: a node of the label that no row reaches, whose value the condition cannot be asked
//! of, refuses nothing. One that a row reaches does.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Result<Vec<Vec<Value>>, String>;

const WHOLE: &str = "interp.pipeline bound-var predicate walked its whole label";

/// Sixteen ponds, the first eight of them held by a reed that is near itself, `v` a text of two or three signs;
/// the pond `number`, if one is said, has a number for it.
fn estate(number: Option<i64>) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let node = |label: &str, props: &[(&str, Value)]| {
        g.create_node(&[label.to_string()], &props.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()).expect("a node")
    };
    let rel = |a: u64, t: &str, b: u64| {
        g.create_rel(a, t, b, &BTreeMap::new()).expect("a relationship");
    };
    let reed = node("Reed", &[("id", Value::Int(0))]);
    rel(reed, "NEAR", reed);
    for i in 0..16 {
        let v = if number == Some(i) { Value::Int(5) } else { Value::Str(format!("v{}", i * 2)) };
        let pond = node("Pond", &[("id", Value::Int(i)), ("v", v)]);
        if i < 8 {
            rel(reed, "HOLDS", pond);
        }
    }
    g
}

fn run(g: &Graph, q: &str) -> (Rows, u64) {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &parsed, BTreeMap::new()));
    let mut rows = r.map(|r| r.rows).map_err(|e| format!("{e:?}"));
    if let Ok(rows) = &mut rows {
        rows.sort_by_cached_key(|row| format!("{row:?}"));
    }
    (rows, c.get(WHOLE).copied().unwrap_or(0))
}

const ASKED: [&str; 4] = [
    "MATCH (a:Reed)-[:HOLDS]->(p:Pond) WHERE size(p.v) > 2 RETURN p.id AS i",
    "MATCH (a:Reed)-[:HOLDS]->(p:Pond) WHERE size(p.v) > 2 RETURN count(p) AS n",
    "MATCH (a:Reed)-[:HOLDS]->(p:Pond) WHERE size(p.v) > 2 RETURN p.id AS i ORDER BY i LIMIT 9",
    "MATCH (b:Reed)-[:NEAR]->(a:Reed) WITH DISTINCT a MATCH (a)-[:HOLDS]->(p:Pond) WHERE size(p.v) > 2 RETURN count(p) AS n",
];

#[test]
fn a_node_of_the_label_that_no_row_reaches_refuses_nothing() {
    let mut whole = 0;
    for q in ASKED {
        // Ponds 5, 6 and 7 have three signs. A graph for each statement: no column is held.
        let is: Vec<Vec<Value>> =
            if q.contains("count") { vec![vec![Value::Int(3)]] } else { (5..8).map(|i| vec![Value::Int(i)]).collect() };
        let (rows, asked) = run(&estate(None), q);
        assert_eq!(rows, Ok(is.clone()), "`{q}`");
        whole += asked;
        let (rows, _) = run(&estate(Some(12)), q);
        assert_eq!(rows, Ok(is), "refused for a node no row reaches: `{q}`");
        let (rows, _) = run(&estate(Some(3)), q);
        assert!(rows.is_err(), "a row reaches it, and its error is the statement's: `{q}`: {rows:?}");
    }
    assert!(whole > 0, "the premise: the condition was asked of the whole label");
}
