//! Owner lookups with a further filter or a count seek the indexes their
//! label declares, and keep seeking them while other labels' nodes are
//! written (ledger L-2171).
//!
//! On a loaded server at build 1034, `MATCH (n:Alder {nodeType: 'leaf',
//! userId: $userId})` with a further filter or a sum of CASEs took 2.7 s
//! against Neo4j's 0.9 ms, and a count of `Chervil {userId, read: false}` read
//! p95 0.8 s against 21 ms. The map keys `{nodeType, userId}` are the declared
//! composite `(userId, nodeType)`, and userId is on most labels of that
//! application: before L-2166 every write of it re-derived the composite, and
//! past the memory ceiling the derivation was declined and the read scanned.
//! Here the composite is derived once and caught up over other labels' writes.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn rows(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, p.clone()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn traced(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (got, trace) = engram_observe::with_trace(|| rows(g, src, p));
    (got, trace.counters().clone())
}

fn n(counters: &BTreeMap<String, u64>, name: &str) -> u64 {
    counters.get(name).copied().unwrap_or(0)
}

const LEAF_COUNTS: &str = "MATCH (n:Alder {nodeType: 'leaf', userId: $userId}) RETURN count(n) AS total, \
    sum(CASE WHEN n.flagged = true THEN 1 ELSE 0 END) AS flaggedCount, \
    sum(CASE WHEN n.priority = 'high' THEN 1 ELSE 0 END) AS highCount";
const SORTED: &str = "MATCH (n:Alder {nodeType: 'leaf', userId: $userId}) WHERE n.sorted = true \
    AND (n.cedarFrond IS NULL OR n.cedarFrond IN ['clear', 'passed']) RETURN n.nodeId AS id";
const UNREAD: &str = "MATCH (n:Chervil {userId: $userId, read: false}) RETURN count(n) AS c";

#[test]
fn the_owner_lookups_seek_their_indexes_while_other_labels_are_written() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for ddl in [
        "CREATE INDEX alder_user IF NOT EXISTS FOR (n:Alder) ON (n.userId, n.tenantId)",
        "CREATE INDEX alder_nodeid IF NOT EXISTS FOR (n:Alder) ON (n.nodeId)",
        "CREATE INDEX alder_type IF NOT EXISTS FOR (n:Alder) ON (n.userId, n.nodeType)",
        "CREATE INDEX alder_sorted IF NOT EXISTS FOR (n:Alder) ON (n.nodeType, n.sorted)",
        "CREATE RANGE INDEX thyme_sent_idx IF NOT EXISTS FOR (n:Alder) ON (n.userId, n.nodeType, n.sentAt)",
        "CREATE INDEX thyme_priority_idx IF NOT EXISTS FOR (n:Alder) ON (n.userId, n.nodeType, n.priority)",
        "CREATE INDEX thyme_thread_idx IF NOT EXISTS FOR (n:Alder) ON (n.userId, n.threadId)",
        "CREATE INDEX chervil_user IF NOT EXISTS FOR (n:Chervil) ON (n.userId)",
    ] {
        rows(&g, ddl, &BTreeMap::new());
    }
    // u8's nodes are i = 8 + 40k: leaves where i % 3 = 0 (i = 48 + 120m, 167
    // of them), every one sorted (i is even), and held where i % 7 = 0
    // (m = 1 + 7t: 24 of them).
    rows(
        &g,
        "UNWIND range(1, 20000) AS i CREATE (:Alder {nodeId: 'n' + toString(i), userId: 'u' + toString(i % 40), \
         tenantId: 't1', nodeType: ['leaf', 'stem', 'root'][i % 3], sorted: i % 2 = 0, priority: 'high', \
         cedarFrond: CASE WHEN i % 7 = 0 THEN 'held' ELSE 'clear' END, flagged: i % 4 = 0, sentAt: i, \
         threadId: 'th' + toString(i % 900)})",
        &BTreeMap::new(),
    );
    rows(
        &g,
        "UNWIND range(1, 20000) AS i CREATE (:Chervil {userId: 'u' + toString(i % 40), read: i % 3 = 0})",
        &BTreeMap::new(),
    );
    let mut p = BTreeMap::new();
    p.insert("userId".to_string(), Value::Str("u8".into()));

    for round in 0..3 {
        let (got, c) = traced(&g, LEAF_COUNTS, &p);
        assert_eq!(got, vec![vec![Value::Int(167), Value::Int(167), Value::Int(167)]], "round {round}: u8's leaves");
        assert!(n(&c, "interp.columnar seek probed a declared composite") >= 1, "round {round}: the counts read no composite: {c:?}");
        assert_eq!(n(&c, "graph.composite index derived"), u64::from(round == 0), "round {round}: derived again: {c:?}");

        let (got, c) = traced(&g, SORTED, &p);
        assert_eq!(got.len(), 143, "round {round}: u8's sorted leaves not held");
        assert!(n(&c, "interp.columnar seek probed a declared composite") >= 1, "round {round}: the filter read no composite: {c:?}");
        assert_eq!(n(&c, "graph.composite index derived"), 0, "round {round}: derived again: {c:?}");

        // u8's 500 chervils (i = 8 + 40k), unread where i % 3 != 0.
        let (got, c) = traced(&g, UNREAD, &p);
        assert_eq!(got, vec![vec![Value::Int(333)]], "round {round}: u8's unread chervils");
        assert!(
            n(&c, "interp.columnar seek probed a declared scoped index") >= 1,
            "round {round}: the unread count read no index: {c:?}"
        );

        // Writes of userId on another label, and of another Alder,
        // between the reads.
        rows(&g, "UNWIND range(1, 50) AS i CREATE (:Other {userId: 'u' + toString(i), nodeType: 'leaf'})", &BTreeMap::new());
        rows(&g, "MATCH (n:Alder {nodeId: 'n9'}) SET n.threadId = 'th-moved'", &BTreeMap::new());
    }
}
