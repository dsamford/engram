//! `FINISH` and a `UNION` inside `EXISTS` and `COUNT`, answered over a graph.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, QueryResult, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> QueryResult {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    run_query(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e}"))
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (a:A {name: 'a'})-[:R]->(b:B {name: 'b'}), (b)-[:S]->(:C {name: 'c'}), (:D {name: 'd'})");
    g
}

#[test]
fn a_statement_that_finishes_answers_nothing_and_does_everything() {
    let g = graph();
    for q in [
        "MATCH (n) FINISH",
        "MATCH (n) WITH n.name AS x FINISH",
        "UNWIND [1, 2] AS x FINISH",
        "OPTIONAL MATCH (n:Nothing) FINISH",
        "CALL db.labels() YIELD label FINISH",
    ] {
        let r = run(&g, q);
        assert!(r.columns.is_empty() && r.rows.is_empty(), "`{q}`: {:?} {:?}", r.columns, r.rows);
    }
    let r = run(&g, "UNWIND range(1, 3) AS i CREATE (e:E {i: i}) WITH e MATCH (e) FINISH");
    assert!(r.columns.is_empty() && r.rows.is_empty());
    assert_eq!(run(&g, "MATCH (e:E) RETURN count(e) AS c").rows, vec![vec![Value::Int(3)]], "what it did is done");
}

/// WHAT A READ BEFORE IT RAISES is raised: the statement ran.
#[test]
fn an_error_before_finish_is_raised() {
    let g = graph();
    let stmt = parse_statement("UNWIND [1, 0] AS x WITH 1 / x AS y FINISH").expect("parses");
    assert!(run_query(&g, &stmt, BTreeMap::new()).is_err());
}

#[test]
fn a_union_in_a_subquery_answers_for_its_arms() {
    let g = graph();
    let names = |q: &str| -> Vec<Value> { run(&g, q).rows.into_iter().map(|mut r| r.remove(0)).collect() };
    let s = |x: &str| Value::Str(x.to_string());
    let arms = "MATCH (n)-[:R]->(m) RETURN m.name AS x UNION MATCH (n)-[:S]->(m) RETURN m.name AS x";
    assert_eq!(names(&format!("MATCH (n) WHERE EXISTS {{ {arms} }} RETURN n.name AS v ORDER BY v")), [s("a"), s("b")]);
    assert_eq!(names(&format!("MATCH (n) WHERE NOT EXISTS {{ {arms} }} RETURN n.name AS v ORDER BY v")), [s("c"), s("d")]);
    let both = "MATCH (n)--(m) RETURN m.name AS x UNION ALL MATCH (n)-->(m) RETURN m.name AS x";
    let r = run(&g, &format!("MATCH (n) RETURN n.name AS v, COUNT {{ {both} }} AS c ORDER BY v"));
    let counts: Vec<Value> = r.rows.into_iter().map(|mut r| r.remove(1)).collect();
    assert_eq!(counts, [Value::Int(2), Value::Int(3), Value::Int(1), Value::Int(0)]);
}
