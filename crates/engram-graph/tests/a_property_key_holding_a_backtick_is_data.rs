#![allow(clippy::disallowed_methods)]
//! A property key holding a backtick is data (ledger L-2388).
//!
//! engram's lexer ends a quoted identifier at the first backtick, so no
//! statement can name such a key. A parameter map writes one all the same:
//! `SET n += $map` and `CREATE (n $props)` take any key a client sends. It must
//! then read back as the key it is, through every road that hands a key out
//! as data: `keys()`, `properties()`, a map projection, a dynamic lookup by a
//! parameter, and `db.propertyKeys()`; and writing it again through a map
//! keeps it one key. What it must never be is text engram writes into a
//! statement it parses again: on Lore main 474 no serving code does that
//! (ledger L-2388's audit, held by xtask hygiene's statement-parse list).

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const KEY: &str = "a`b";

fn run(g: &Graph, q: &str, params: &[(&str, Value)]) -> Vec<Vec<Value>> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let params: BTreeMap<String, Value> = params.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{q}`: {e}")).rows
}

fn map(entries: &[(&str, i64)]) -> Value {
    Value::Map(entries.iter().map(|(k, v)| (k.to_string(), Value::Int(*v))).collect())
}

#[test]
fn a_property_key_holding_a_backtick_is_stored_and_read_back_as_data() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let written = map(&[(KEY, 1), ("plain", 2)]);
    run(&g, "CREATE (n:K) SET n += $m", &[("m", written.clone())]);

    let rows = run(&g, "MATCH (n:K) RETURN keys(n) AS k", &[]);
    let Value::List(keys) = &rows[0][0] else { panic!("keys(n): {rows:?}") };
    assert!(keys.contains(&Value::Str(KEY.into())), "keys(n) names the key whole: {keys:?}");

    let rows = run(&g, "MATCH (n:K) RETURN properties(n) AS p", &[]);
    assert_eq!(rows[0][0], written, "properties(n)");
    let rows = run(&g, "MATCH (n:K) RETURN n {.*} AS p", &[]);
    assert_eq!(rows[0][0], written, "a map projection");
    let rows = run(&g, "MATCH (n:K) RETURN n[$k] AS v", &[("k", Value::Str(KEY.into()))]);
    assert_eq!(rows[0][0], Value::Int(1), "a lookup by a parameter");

    let rows = run(&g, "CALL db.propertyKeys() YIELD propertyKey RETURN propertyKey", &[]);
    assert!(rows.iter().any(|r| r[0] == Value::Str(KEY.into())), "db.propertyKeys() lists it: {rows:?}");

    // Written again through a map: the same one key, its value replaced.
    run(&g, "MATCH (n:K) SET n += $m", &[("m", map(&[(KEY, 3)]))]);
    let rows = run(&g, "MATCH (n:K) RETURN n[$k] AS v, size(keys(n)) AS c", &[("k", Value::Str(KEY.into()))]);
    assert_eq!(rows[0], vec![Value::Int(3), Value::Int(2)], "one key, its value replaced");

    // CREATE with a parameter map: the same.
    run(&g, "CREATE (n:K2 $p)", &[("p", map(&[(KEY, 7)]))]);
    let rows = run(&g, "MATCH (n:K2) RETURN properties(n) AS p", &[]);
    assert_eq!(rows[0][0], map(&[(KEY, 7)]), "CREATE (n $p)");
}
