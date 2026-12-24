//! `valueType()` names a value's type as Neo4j 5 does (ledger L-2220).
//!
//! engram refused the function (`unknown function valuetype()`). Neo4j 5.26.27's
//! own answers, read 2026-11-13 from one `RETURN` of constants and three reads of
//! one node, one relationship and one path (the library session's reading,
//! as recorded), are the table below; engram has no
//! point type, so Neo4j's `POINT NOT NULL` for `point({x: 1, y: 2})` is not
//! asked here.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn one(g: &Graph, src: &str) -> Value {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let rows = run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows;
    rows.into_iter().next().and_then(|r| r.into_iter().next()).unwrap_or_else(|| panic!("no row: {src}"))
}

/// (the argument, what Neo4j 5.26.27 answered)
const NEO4J: &[(&str, &str)] = &[
    ("1", "INTEGER NOT NULL"),
    ("1.5", "FLOAT NOT NULL"),
    ("'a'", "STRING NOT NULL"),
    ("true", "BOOLEAN NOT NULL"),
    ("null", "NULL"),
    ("[]", "LIST<NOTHING> NOT NULL"),
    ("[1, 2]", "LIST<INTEGER NOT NULL> NOT NULL"),
    ("[1, null]", "LIST<INTEGER> NOT NULL"),
    ("[null]", "LIST<NULL> NOT NULL"),
    ("[1, 'a']", "LIST<STRING NOT NULL | INTEGER NOT NULL> NOT NULL"),
    ("['a', 1, 2.5]", "LIST<STRING NOT NULL | INTEGER NOT NULL | FLOAT NOT NULL> NOT NULL"),
    ("[1, 'a', null]", "LIST<STRING | INTEGER> NOT NULL"),
    ("[[1], ['a']]", "LIST<LIST<STRING NOT NULL> NOT NULL | LIST<INTEGER NOT NULL> NOT NULL> NOT NULL"),
    ("[[1], 2]", "LIST<INTEGER NOT NULL | LIST<INTEGER NOT NULL> NOT NULL> NOT NULL"),
    ("{a: 1}", "MAP NOT NULL"),
    ("[{a: 1}, 1]", "LIST<INTEGER NOT NULL | MAP NOT NULL> NOT NULL"),
    ("date('2026-01-01')", "DATE NOT NULL"),
    ("localtime('12:00')", "LOCAL TIME NOT NULL"),
    ("time('12:00+01:00')", "ZONED TIME NOT NULL"),
    ("localdatetime('2026-01-01T12:00')", "LOCAL DATETIME NOT NULL"),
    ("datetime('2026-01-01T12:00Z')", "ZONED DATETIME NOT NULL"),
    ("duration('P1D')", "DURATION NOT NULL"),
    (
        "[1, 2.5, true, 'a', date('2026-01-01'), {a: 1}, [1], null]",
        "LIST<BOOLEAN | STRING | INTEGER | FLOAT | DATE | MAP | LIST<INTEGER NOT NULL>> NOT NULL",
    ),
];

#[test]
fn every_constant_is_named_as_neo4j_names_it() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for (arg, want) in NEO4J {
        let got = one(&g, &format!("RETURN valueType({arg}) AS t"));
        assert_eq!(got, Value::Str((*want).into()), "valueType({arg})");
        // Spelled in any case, as every function name is.
        let got = one(&g, &format!("RETURN VALUETYPE({arg}) AS t"));
        assert_eq!(got, Value::Str((*want).into()), "VALUETYPE({arg})");
    }
}

#[test]
fn a_node_a_relationship_and_a_path_are_named_as_neo4j_names_them() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    one(&g, "CREATE (:A {k: 1})-[:R]->(:B) RETURN 1");
    assert_eq!(one(&g, "MATCH (n:A) RETURN valueType(n)"), Value::Str("NODE NOT NULL".into()));
    assert_eq!(one(&g, "MATCH ()-[r:R]->() RETURN valueType(r)"), Value::Str("RELATIONSHIP NOT NULL".into()));
    assert_eq!(one(&g, "MATCH p = (:A)-->(:B) RETURN valueType(p)"), Value::Str("PATH NOT NULL".into()));
    // A property read from a stored node, and a value of a list built per row.
    assert_eq!(one(&g, "MATCH (n:A) RETURN valueType(n.k)"), Value::Str("INTEGER NOT NULL".into()));
    assert_eq!(one(&g, "MATCH (n:A) RETURN valueType(n.missing)"), Value::Str("NULL".into()));
    assert_eq!(
        one(&g, "MATCH (n:A) RETURN valueType([n.k, n.missing, toString(n.k)])"),
        Value::Str("LIST<STRING | INTEGER> NOT NULL".into())
    );
}

#[test]
fn a_list_type_the_other_encompasses_is_absorbed() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // `LIST<INTEGER NOT NULL>` is within `LIST<INTEGER>`, and `LIST<BOOLEAN
    // NOT NULL>` within `LIST<BOOLEAN NOT NULL | INTEGER NOT NULL>`: Neo4j's
    // normalisation keeps the encompassing type alone. Neo4j 5.26.27's own
    // answers, read 2026-11-13 (answers-2.txt beside the first).
    assert_eq!(
        one(&g, "RETURN valueType([[1], [1, null]])"),
        Value::Str("LIST<LIST<INTEGER> NOT NULL> NOT NULL".into())
    );
    assert_eq!(
        one(&g, "RETURN valueType([[true], [true, 1]])"),
        Value::Str("LIST<LIST<BOOLEAN NOT NULL | INTEGER NOT NULL> NOT NULL> NOT NULL".into())
    );
    // An empty list is within every list type.
    assert_eq!(one(&g, "RETURN valueType([[], [1]])"), Value::Str("LIST<LIST<INTEGER NOT NULL> NOT NULL> NOT NULL".into()));
    // Arity, as every function's.
    let refused = run_stmt(&g, &parse_any("RETURN valueType(1, 2)").expect("parse"), BTreeMap::new());
    assert!(refused.is_err(), "{refused:?}");
}
