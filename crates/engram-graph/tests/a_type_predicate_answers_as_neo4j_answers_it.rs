//! Type predicates answer as Neo4j 5 answers them (ledger L-2359): `x IS :: T`, `x IS NOT :: T` and `x :: T`.
//!
//! engram refused `IS :: LIST<ANY>` with a syntax error (a reading of a loaded server, 2026-11-17, while comparing a label's
//! properties by type). The expected answers are Neo4j 5's (its manual's type-predicate section and valueType's).

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn one(g: &Graph, src: &str) -> Vec<Value> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let mut rows = run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows;
    assert_eq!(rows.len(), 1, "`{src}`");
    rows.remove(0)
}

fn b(x: bool) -> Value {
    Value::Bool(x)
}

#[test]
fn scalars_nulls_and_unions() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    assert_eq!(
        one(&g, "RETURN 1 IS :: INTEGER AS a, 1 IS :: FLOAT AS b, 1.5 :: FLOAT AS c, 'x' IS :: STRING NOT NULL AS d, \
                 true IS :: BOOL AS e, 1 IS :: INTEGER | STRING AS f, 'x' IS :: ANY<INTEGER | FLOAT> AS g"),
        vec![b(true), b(false), b(true), b(true), b(true), b(true), b(false)]
    );
    assert_eq!(
        one(&g, "RETURN null IS :: INTEGER AS a, null IS :: INTEGER NOT NULL AS b, null IS :: NULL AS c, \
                 null IS :: NOTHING AS d, null IS :: ANY AS e, 1 IS :: NULL AS f, null IS NOT :: INTEGER AS g"),
        vec![b(true), b(false), b(true), b(false), b(true), b(false), b(false)]
    );
    assert_eq!(
        one(&g, "RETURN date('2026-11-17') IS :: DATE AS a, datetime('2026-11-17T10:00:00Z') IS :: ZONED DATETIME AS b, \
                 datetime('2026-11-17T10:00:00Z') IS :: TIMESTAMP WITH TIME ZONE AS c, localdatetime('2026-11-17T10:00:00') IS :: LOCAL DATETIME AS d, \
                 duration('P1D') IS :: DURATION AS e, {a: 1} IS :: MAP AS f"),
        vec![b(true), b(true), b(true), b(true), b(true), b(true)]
    );
}

#[test]
fn lists_and_property_values() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    assert_eq!(
        one(&g, "RETURN [1, 2] IS :: LIST<INTEGER> AS a, [1, 'x'] IS :: LIST<INTEGER> AS b, \
                 [1, 'x'] IS :: LIST<INTEGER | STRING> AS c, [] IS :: LIST<NOTHING> AS d, [1, null] IS :: LIST<INTEGER NOT NULL> AS e, \
                 1 IS :: LIST<ANY> AS f, [[1]] IS :: LIST<LIST<INTEGER>> AS g, [1] IS :: ARRAY<INT> AS h"),
        vec![b(true), b(false), b(true), b(true), b(false), b(false), b(true), b(true)]
    );
    assert_eq!(
        one(&g, "RETURN [1, 2] IS :: PROPERTY VALUE AS a, [1, 'x'] IS :: PROPERTY VALUE AS b, {a: 1} IS :: PROPERTY VALUE AS c, \
                 'x' IS :: ANY PROPERTY VALUE AS d"),
        vec![b(true), b(false), b(false), b(true)]
    );
}

#[test]
fn over_a_labels_properties_as_the_reading_used_it() {
    // The statement engram refused: each property named by whether it is a list, as the reading compared them.
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run_stmt(&g, &parse_any("CREATE (:Cinder {repoId: 'r1', tags: ['a', 'b'], name: 'one', size: 3})").unwrap(), BTreeMap::new())
        .unwrap();
    let q = parse_statement(
        "MATCH (r:Cinder) UNWIND keys(r) AS k \
         RETURN k, CASE WHEN r[k] IS :: LIST<ANY> THEN 'list:' + toString(size(r[k])) ELSE toString(r[k]) END AS v ORDER BY k",
    )
    .unwrap();
    let rows = run_query(&g, &q, BTreeMap::new()).unwrap().rows;
    let got: Vec<(String, Value)> = rows
        .into_iter()
        .map(|r| (if let Value::Str(k) = &r[0] { k.clone() } else { panic!("{r:?}") }, r[1].clone()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("name".to_string(), Value::Str("one".into())),
            ("repoId".to_string(), Value::Str("r1".into())),
            ("size".to_string(), Value::Str("3".into())),
            ("tags".to_string(), Value::Str("list:2".into())),
        ]
    );
    // In a WHERE, negated, and with the short form.
    assert_eq!(
        one(&g, "MATCH (r:Cinder) WHERE r.tags IS :: LIST<STRING NOT NULL> AND r.size :: INTEGER AND r.name IS NOT :: INTEGER \
                 RETURN count(r) AS n"),
        vec![Value::Int(1)]
    );
}

#[test]
fn a_type_that_is_not_one_is_refused_by_the_parser() {
    for bad in ["RETURN 1 IS :: WIDGET", "RETURN 1 IS :: LIST<INTEGER", "RETURN 1 :: TIME ZONE", "RETURN 1 IS :: ANY<>"] {
        assert!(parse_statement(bad).is_err(), "`{bad}` parsed");
    }
}
