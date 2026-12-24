#![allow(clippy::disallowed_methods)]
//! A NULL IN A MAP SET COUNTS AS NEO4J COUNTS IT (ledger L-2374).
//!
//! Neo4j 5.26.27, measured on a throwaway (2026-11-30), counts an entry of a
//! map `SET` (`SET e += map`, `SET e = map`) whose value is null as one
//! property set wherever its property NAME exists in the database: on a node
//! or relationship created in the statement or long before, held or not. A
//! null whose name was never made counts nothing, and makes no name. A
//! single-property `SET e.p = null`, and a null in a CREATE's map, count only
//! a property the entity held. An application's embedding writes (`SET w +=
//! $cinderSap`, which carries nulls for the spaces they remove or owe)
//! were counted one short on engram, which the write follower's comparison
//! of summary counters showed.
//!
//! Held here as the measurement ran: the same statements in the same order on
//! one graph, so the names each one finds made are the ones Neo4j found, each
//! answering Neo4j's `properties-set`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{
    AccessScope, Graph, GraphTxn, StatementCounts, Visibility, run_stmt, run_stmt_counted, with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn ddl(g: &Graph, q: &str) {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e}"));
}

/// `q` as an autocommit statement with `params`: its counts.
fn autocommit(g: &Graph, q: &str, params: BTreeMap<String, Value>) -> StatementCounts {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_autocommit_txn(txn, || run_stmt_counted(g, &stmt, params));
    let (_, counts) = r.unwrap_or_else(|e| panic!("`{q}`: {e}"));
    g.commit_owned(txn).unwrap_or_else(|e| panic!("`{q}` commits: {e}"));
    counts
}

/// `q` inside `txn`, an explicit transaction: its counts.
fn inside(g: &Graph, txn: GraphTxn, q: &str) -> (GraphTxn, StatementCounts) {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let (txn, r) = g.with_txn(txn, || run_stmt_counted(g, &stmt, BTreeMap::new()));
    (txn, r.unwrap_or_else(|e| panic!("`{q}` in a transaction: {e}")).1)
}

fn vec4() -> Value {
    Value::List(Arc::new(vec![Value::Float(0.1), Value::Float(0.2), Value::Float(0.3), Value::Float(0.4)]))
}

fn map(entries: &[(&str, Value)]) -> Value {
    Value::Map(entries.iter().map(|(k, v)| (k.to_string(), v.clone())).collect())
}

fn p(entries: &[(&str, Value)]) -> BTreeMap<String, Value> {
    entries.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

#[test]
fn each_statement_counts_the_properties_neo4j_counted() {
    let g = graph();
    ddl(&g, "CREATE VECTOR INDEX t3_e FOR (n:T3) ON n.e");
    ddl(&g, "CREATE VECTOR INDEX t8_e FOR (n:T8) ON n.e");
    let big = Value::Str("w".repeat(60_000));
    // (case, statement, params, Neo4j 5.26.27's properties-set), in the order they ran there.
    let cases: Vec<(&str, &str, BTreeMap<String, Value>, u64)> = vec![
        ("T1", "CREATE (w:T1 {a: 1, b: [], c: '', d: null})", p(&[]), 3),
        ("T2", "CREATE (w:T2 {a: 1}) SET w += {e: [0.1, 0.2, 0.3, 0.4]}", p(&[]), 2),
        ("T3", "CREATE (w:T3 {a: 1}) SET w += {e: [0.1, 0.2, 0.3, 0.4]}", p(&[]), 2),
        ("T4", "CREATE (w:T3 {a: 2}) SET w += $m", p(&[("m", map(&[("e", vec4())]))]), 2),
        ("T5", "CREATE (w:T5 {a: 1}) SET w += {}", p(&[]), 1),
        ("T6", "CREATE (w:T6 {a: $a, l: $l, s: $s})",
         p(&[("a", Value::Int(1)), ("l", Value::List(Arc::new(vec![]))), ("s", Value::Str("x".into()))]), 3),
        ("T7", "CREATE (w:T7 {a: $a, n: $n})", p(&[("a", Value::Int(1)), ("n", Value::Null)]), 1),
        ("T8", "CREATE (w:T8 {a: 1, e: $v})", p(&[("v", vec4())]), 2),
        ("T9", "MATCH (w:T3 {a: 1}) SET w.e = $v", p(&[("v", vec4())]), 1),
        ("T10", "CREATE (w:T3 {a: 3}) SET w += $m",
         p(&[("m", map(&[("e", vec4()), ("k", Value::Str("x".into()))]))]), 3),
        ("T11", "CREATE (w:T11 {a: 1, body: $big})", p(&[("big", big.clone())]), 2),
        ("T12", "CREATE (w:T3 {a: 4, body: $big, plain: $big}) SET w += $m",
         p(&[("big", big.clone()), ("m", map(&[("e", vec4())]))]), 4),
        ("T13", "CREATE (w:T13 {a: 1}) SET w += {body: $big}", p(&[("big", big.clone())]), 2),
        ("T14", "CREATE (w:T14 {a: 1, f: $f})", p(&[("f", Value::Float(f64::NAN))]), 2),
        // Neo4j ran `datetime()`; a graph here has no wall clock, and the count is of a temporal value either way.
        ("T15", "CREATE (w:T15 {a: 1, d: datetime('2026-11-30T00:00:00Z')})", p(&[]), 2),
        ("T16", "CREATE (w:T16 {a: 1, t: 'x'}) SET w += {t: 'x'}", p(&[]), 3),
        ("T17", "CREATE (w:T3 {a: 5}) SET w += $m",
         p(&[("m", map(&[("e", vec4()), ("e_spaceId", Value::Str("bge-m3".into()))]))]), 3),
        // The rule: a map's null counts where its name exists (`k`, T10), held or not ...
        ("T18", "CREATE (w:T18 {a: 1}) SET w += {k: null}", p(&[]), 2),
        // ... and nothing where it names nothing (`zz`).
        ("T19", "MATCH (w:T18 {a: 1}) SET w += {zz: null}", p(&[]), 0),
        // `f` exists (T14), `f_spaceId` does not.
        ("T20", "CREATE (w:T3 {a: 6}) SET w += $m",
         p(&[("m", map(&[("e", vec4()), ("e_spaceId", Value::Str("bge-m3".into())), ("f", Value::Null),
                         ("f_spaceId", Value::Null)]))]), 4),
        ("T21", "MATCH (w:T18 {a: 1}) SET w += {a: null}", p(&[]), 1),
        // A single-property SET counts a null only where it was held.
        ("T22", "CREATE (w:T22 {a: 1}) SET w.k = null", p(&[]), 1),
        // Names never made: nothing, and no name made for them (V4 below).
        ("T23", "CREATE (w:T23 {a: 1}) SET w += $m", p(&[("m", map(&[("x", Value::Null), ("y", Value::Null)]))]), 1),
        // T18's `a` is gone (T21): these match nothing.
        ("U1", "MATCH (w:T18 {a: 1}) SET w += {f: null}", p(&[]), 0),
        ("U2", "MATCH (w:T18 {a: 1}) SET w += {x: null}", p(&[]), 0),
        ("U3", "CREATE (w:U3 {a: 1}) SET w = {a: 2, f: null}", p(&[]), 3),
        ("U4", "MERGE (w:U4 {a: 1}) ON CREATE SET w += {f: null}", p(&[]), 2),
        ("U5", "CREATE (:U5)-[r:R5 {a: 1}]->(:U5) SET r += {f: null}", p(&[]), 2),
        ("U6", "CREATE (w:U6 {a: 1}) SET w += {nw: 1} SET w += {nw2: null}", p(&[]), 2),
        ("U7", "CREATE (w:U7 {fresh1: 1}) SET w += {fresh1: null}", p(&[]), 2),
        ("U8", "CREATE (d:U8 {gone: 1}) DELETE d", p(&[]), 1),
        // A name only a deleted node carried still exists.
        ("U9", "CREATE (w:U9 {a: 1}) SET w += {gone: null}", p(&[]), 2),
    ];
    let mut differ = Vec::new();
    for (case, q, params, neo4j) in cases {
        let got = autocommit(&g, q, params).properties_set;
        if got != neo4j {
            differ.push(format!("{case}: `{q}` counted {got}, Neo4j {neo4j}"));
        }
    }
    // A node an earlier statement made, in its own transaction and in one with it.
    autocommit(&g, "CREATE (w:V2 {a: 1})", p(&[]));
    let v2 = autocommit(&g, "MATCH (w:V2) SET w += {f: null}", p(&[])).properties_set;
    if v2 != 1 {
        differ.push(format!("V2: counted {v2}, Neo4j 1"));
    }
    let (txn, c1) = inside(&g, g.open_txn(), "CREATE (w:V1 {a: 1})");
    let (txn, c2) = inside(&g, txn, "MATCH (w:V1) SET w += {f: null}");
    g.commit_owned(txn).expect("V1 commits");
    if (c1.properties_set, c2.properties_set) != (1, 1) {
        differ.push(format!("V1: counted {} then {}, Neo4j 1 then 1", c1.properties_set, c2.properties_set));
    }
    for (case, q, neo4j) in [
        // A name another node made earlier in the same statement.
        ("V3", "CREATE (:V3 {newtok: 1}) CREATE (w:V3b {a: 1}) SET w += {newtok: null}", 3),
        // T23's nulls made no name `x`.
        ("V4", "CREATE (w:V4 {a: 1}) SET w += {x: null}", 1),
        ("V5", "CREATE (w:V5 {a: 1}) SET w = {a: 1, f: null}", 3),
        // A CREATE's map, a relationship's included, counts no null.
        ("W1", "CREATE (w:W1 {a: 1, f: null})", 1),
        ("W2", "CREATE (:W2)-[r:RW {a: 1, f: null}]->(:W2)", 1),
        ("W3", "CREATE (:W3)-[r:RW3 {a: 1}]->(:W3) SET r.f = null", 1),
        ("V6", "MERGE (w:V2 {a: 1}) ON MATCH SET w += {f: null}", 1),
    ] {
        let got = autocommit(&g, q, p(&[])).properties_set;
        if got != neo4j {
            differ.push(format!("{case}: `{q}` counted {got}, Neo4j {neo4j}"));
        }
    }
    assert!(differ.is_empty(), "counted otherwise than Neo4j:\n{}", differ.join("\n"));
}

/// A map's null for a name never made changes nothing: no name is made, so a
/// later map's null for it still counts nothing, as on Neo4j (V4); and the
/// write is the scope's to refuse all the same (the choke point comes first).
#[test]
fn a_maps_null_for_a_name_never_made_makes_no_name() {
    let g = graph();
    autocommit(&g, "CREATE (w:N {a: 1}) SET w += {never: null}", p(&[]));
    assert!(g.prop_token_peek("never").is_none(), "a null made the name `never`");
    let c = autocommit(&g, "CREATE (w:N {a: 2}) SET w += {never: null}", p(&[]));
    assert_eq!(c.properties_set, 1, "the second null still names nothing");
}

/// A map's null now counts where its NAME exists, so a session whose scope
/// denies the property must not learn from the count that the name does:
/// `SET w += {secret: null}` is refused for it, or counts nothing, as for a
/// name never made, while a session that may read it counts the one (ledger
/// L-2374; remediation plan M8; the security session's review).
#[test]
fn a_maps_null_for_a_name_the_scope_denies_says_nothing() {
    let g = graph();
    autocommit(&g, "CREATE (:S {id: 1, secret: 's'}), (:S {id: 2})", p(&[]));
    let denied = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: BTreeSet::new() },
        types: Visibility { only: None, hidden: BTreeSet::new() },
        denied_props: ["secret".to_string()].into_iter().collect(),
    });
    let q = "MATCH (w:S {id: 2}) SET w += {secret: null}";
    let stmt = parse_any(q).expect("parses");
    let scoped = with_access(Some(denied), || run_stmt_counted(&g, &stmt, BTreeMap::new()));
    assert!(
        scoped.as_ref().map_or(true, |(_, c)| c.properties_set == 0),
        "a session denied `secret` was told the name exists: {:?}",
        scoped.map(|(_, c)| c)
    );
    let open = autocommit(&g, q, p(&[]));
    assert_eq!(open.properties_set, 1, "a session that may read `secret` counts the map's null");
}
