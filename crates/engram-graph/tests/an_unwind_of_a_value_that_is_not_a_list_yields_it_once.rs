//! UNWIND and FOREACH of a value that is not a list take it as a list of that
//! value: one row, one iteration. Null and the empty list yield nothing
//! (ledger L-2176).
//!
//! These are Neo4j 5's semantics, checked against Neo4j 5.26.27
//! on 2026-11-09: `WITH 'a' AS s UNWIND s AS x RETURN x` is one row "a",
//! `UNWIND 5` is 5, `UNWIND {k: 1}` is the map, `UNWIND $p` with `p: "a"` is
//! "a", `UNWIND null` and `UNWIND []` are no rows, a null inside a list is a
//! row of its own, and `FOREACH (x IN $p | …)` with `p: "a"` runs without
//! error. engram refused every one of the non-list cases with "UNWIND takes a
//! list, got string", so a statement unwinding a property that some nodes
//! hold as a string, not a list (`UNWIND coalesce(a.tags, a.labels, …)`),
//! errored on engram where Neo4j answered it.
//!
//! A list comprehension over a non-list stays a type error, as it is in
//! Neo4j. `IN` takes a right side that is no list as a list of that value
//! when the statement runs, as Neo4j does (ledger L-2644, asked of 5.26 on
//! 2026-12-22); where the type is known before it runs, the type check
//! reports it, as Neo4j's compiler refuses it.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn g() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run_with(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    run_query(g, &parse_statement(src).expect("parses"), params)
        .unwrap_or_else(|e| panic!("{src}: {e:?}"))
        .rows
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run_with(g, src, BTreeMap::new())
}

/// Both the column walk and the general path, which must agree.
fn both_modes(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    g.set_columnar_scans(true);
    let fast = run(g, src);
    g.set_columnar_scans(false);
    let general = run(g, src);
    g.set_columnar_scans(true);
    assert_eq!(fast, general, "the column walk and the general path agree: {src}");
    fast
}

#[test]
fn a_literal_that_is_not_a_list_unwinds_as_one_row() {
    let g = g();
    assert_eq!(run(&g, "WITH 'a' AS s UNWIND s AS x RETURN x"), vec![vec![Value::Str("a".into())]]);
    assert_eq!(run(&g, "UNWIND 5 AS x RETURN x"), vec![vec![Value::Int(5)]]);
    let one = run(&g, "UNWIND {k: 1} AS x RETURN x.k AS k");
    assert_eq!(one, vec![vec![Value::Int(1)]], "a map unwinds as itself");
    assert_eq!(run(&g, "UNWIND true AS x RETURN x"), vec![vec![Value::Bool(true)]]);
}

#[test]
fn null_and_the_empty_list_unwind_as_no_rows_and_a_null_element_is_a_row() {
    let g = g();
    assert_eq!(run(&g, "UNWIND null AS x RETURN count(*) AS c"), vec![vec![Value::Int(0)]]);
    assert_eq!(run(&g, "WITH [] AS s UNWIND s AS x RETURN count(*) AS c"), vec![vec![Value::Int(0)]]);
    assert_eq!(
        run(&g, "WITH [1, null, 2] AS s UNWIND s AS x RETURN count(*) AS c"),
        vec![vec![Value::Int(3)]],
        "a null inside a list is a row of its own, as in Neo4j"
    );
}

#[test]
fn a_parameter_that_is_not_a_list_unwinds_as_one_row() {
    let g = g();
    let mut p = BTreeMap::new();
    p.insert("p".to_string(), Value::Str("a".into()));
    assert_eq!(run_with(&g, "UNWIND $p AS x RETURN x", p), vec![vec![Value::Str("a".into())]]);
}

#[test]
fn a_property_held_as_a_string_or_a_list_unwinds_in_both_modes() {
    // The production shape: some articles hold their labels as a string, the
    // rest as a list, and one with neither unwinds nothing.
    let g = g();
    run(
        &g,
        "CREATE (:NA {id: 1, labels: 'markets'}), (:NA {id: 2, labels: ['ai', 'chips']}), (:NA {id: 3}), (:NA {id: 4, tags: 'energy'})",
    );
    let rows = both_modes(
        &g,
        "MATCH (a:NA) UNWIND coalesce(a.labels, a.tags) AS l WITH a.id AS id, l RETURN id, l ORDER BY id, l",
    );
    assert_eq!(
        rows,
        vec![
            vec![Value::Int(1), Value::Str("markets".into())],
            vec![Value::Int(2), Value::Str("ai".into())],
            vec![Value::Int(2), Value::Str("chips".into())],
            vec![Value::Int(4), Value::Str("energy".into())],
        ]
    );
    let counted = both_modes(
        &g,
        "MATCH (a:NA) UNWIND coalesce(a.labels, a.tags) AS l RETURN l, count(*) AS c ORDER BY l",
    );
    assert_eq!(counted.len(), 4, "four labels in all: {counted:?}");
}

#[test]
fn foreach_over_a_value_that_is_not_a_list_iterates_it_once() {
    let g = g();
    run(&g, "WITH 'a' AS s FOREACH (x IN s | CREATE (:F {v: x}))");
    assert_eq!(run(&g, "MATCH (f:F) RETURN f.v AS v"), vec![vec![Value::Str("a".into())]]);
    let mut p = BTreeMap::new();
    p.insert("p".to_string(), Value::Int(7));
    run_with(&g, "FOREACH (x IN $p | CREATE (:F {v: x}))", p);
    assert_eq!(
        run(&g, "MATCH (f:F) RETURN f.v AS v ORDER BY toString(v)"),
        vec![vec![Value::Int(7)], vec![Value::Str("a".into())]]
    );
    run(&g, "FOREACH (x IN null | CREATE (:F {v: 'never'}))");
    assert_eq!(run(&g, "MATCH (f:F) RETURN count(f) AS c"), vec![vec![Value::Int(2)]], "null iterates nothing");
}

#[test]
fn a_comprehension_over_a_non_list_stays_an_error() {
    let q = "WITH 'a' AS s RETURN [x IN s | x] AS l";
    assert!(run_query(&g(), &parse_statement(q).expect("parses"), BTreeMap::new()).is_err(), "{q} stays an error");
}

/// `IN` over one value that is no list: a list of that value where it runs,
/// and reported by the type check where the type is known before it runs.
#[test]
fn in_over_a_non_list_takes_the_one_value_and_the_type_check_reports_it() {
    for (q, want) in [("WITH 'a' AS s RETURN 'a' IN s AS b", true), ("WITH 'a' AS s RETURN 'b' IN s AS b", false)] {
        assert_eq!(run(&g(), q), vec![vec![Value::Bool(want)]], "{q}");
        let stmt = engram_cypher::parse_any(q).expect("parses");
        assert!(engram_cypher::typecheck::check(&stmt, &BTreeMap::new()).is_err(), "{q}: not reported before it runs");
    }
}
