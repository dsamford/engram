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
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::explain::describe;
use engram_graph::{AccessScope, Graph, Visibility, run_stmt, with_access};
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

/// OF THE DECLARED COMPOSITES A SEEK FITS the one that names the fewest nodes is sought, whichever the catalogue
/// has first, and no other is made for it: by the keys' own indexes where they are held, and where none is yet,
/// before one of a flag.
#[test]
fn an_owners_nodes_are_sought_by_the_composite_that_names_the_fewest() {
    const WIDER: &str = "the owner was sought by a wider composite";
    let none = BTreeMap::new();
    for (state, is_measured) in [("'s' + toString(i % 11)", true), ("i % 11 = 1", false)] {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        rows(&g, "CREATE INDEX thing_kind_state FOR (n:Thing) ON (n.kind, n.state)", &none);
        rows(&g, "CREATE INDEX thing_owner_kind FOR (n:Thing) ON (n.owner, n.kind)", &none);
        rows(
            &g,
            &format!(
                "UNWIND range(0, 3999) AS i CREATE (:Thing {{k: i, owner: 'o' + toString(i % 100), kind: 'k' + toString(i % 2), \
                 state: {state}}})"
            ),
            &none,
        );
        if is_measured {
            // Each key's own index is made by a question for it alone.
            for alone in ["{owner: 'o7'}", "{kind: 'k9'}", "{state: 's99'}"] {
                rows(&g, &format!("MATCH (n:Thing {alone}) RETURN n.k"), &none);
            }
        }
        // i = 7 + 100m, and i % 11 = 1 where m is 5, 16, 27 or 38.
        let sought = if is_measured { "'s1'" } else { "true" };
        let (got, c) = traced(&g, &format!("MATCH (n:Thing {{kind: 'k1', state: {sought}, owner: 'o7'}}) RETURN n.k"), &none);
        assert_eq!((got.len(), n(&c, "graph.composite index derived")), (4, 1), "{WIDER}, measured {is_measured}: {c:?}");
        let (got, c) = traced(&g, "MATCH (n:Thing {owner: 'o7', kind: 'k1'}) RETURN n.k", &none);
        assert_eq!((got.len(), n(&c, "graph.composite index derived")), (40, 0), "{WIDER}, measured {is_measured}: {c:?}");
    }
}

/// A SESSION THAT ROWS ARE HIDDEN FROM is told one order of the indexes, whichever of two values it asks of:
/// one that five hundred nodes have which it may not see, and one that none has. A session that sees them all
/// is told two.
#[test]
fn the_order_of_the_indexes_says_nothing_of_hidden_nodes() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    for src in [
        "CREATE INDEX thing_kind_state FOR (n:Thing) ON (n.kind, n.state)",
        "CREATE INDEX thing_owner_kind FOR (n:Thing) ON (n.owner, n.kind)",
        "UNWIND range(0, 3999) AS i CREATE (:Thing {k: i, owner: 'o' + toString(i % 100), kind: 'k' + toString(i % 2), \
         state: 's' + toString(i % 2000)})",
        "UNWIND range(0, 499) AS i CREATE (:Thing:Secret {k: 9000 + i, owner: 'none', kind: 'k1', state: 's3'})",
        // Each key's own index is made by a question for it alone.
        "MATCH (n:Thing {owner: 'o7'}) RETURN n.k",
        "MATCH (n:Thing {kind: 'k9'}) RETURN n.k",
        "MATCH (n:Thing {state: 's1'}) RETURN n.k",
    ] {
        rows(&g, src, &none);
    }
    // Whether the index over the owner is named before the other.
    let is_owner_first = |state: &str| {
        let src = format!("MATCH (n:Thing {{kind: 'k1', state: '{state}', owner: 'o7'}}) RETURN n.k");
        let told = format!("{:?}", describe(&g, &parse_any(&src).expect("parse"), &none).expect("described"));
        let at = |name: &str| told.find(name).unwrap_or_else(|| panic!("`{name}` is not named: {told}"));
        at("thing_owner_kind") < at("thing_kind_state")
    };
    assert_eq!([is_owner_first("s1"), is_owner_first("s3")], [false, true], "the premise: to one who sees all, the fewest first");
    let hides = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: ["Secret".to_string()].into_iter().collect() },
        ..AccessScope::default()
    });
    with_access(Some(hides), || {
        assert_eq!(is_owner_first("s1"), is_owner_first("s3"), "the order of the indexes tells of nodes the session may not see");
        for state in ["s1", "s3"] {
            let src = format!("MATCH (n:Thing {{kind: 'k1', state: '{state}'}}) RETURN n.k");
            assert_eq!(rows(&g, &src, &none).len(), 2, "what it may see of `{state}`");
        }
    });
}
