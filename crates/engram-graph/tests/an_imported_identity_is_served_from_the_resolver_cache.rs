//! Ledger L-2362: a node's imported identity is held in a resolver cache once a read has found it, so a graph with
//! imported identities reads a node's reverse identity row once, not at every row that returns the node.
//!
//! A loaded server's adopt pass (ledger L-2350) gives about ten million nodes their Neo4j elementIds; from then on every node
//! an application's statement returns pays a point get in the identity rows. The cache must answer exactly what the store
//! would: never a transaction's own buffered adopt, never across a point-in-time view standing before the adopt, never
//! a deleted node's identity to a read of it, and the same read set for a transaction's commit to validate.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, GraphError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const NEO_A: &str = "4:92c0b34c-0000-4a5b-8c6d-000000000001:1";
const NEO_B: &str = "4:92c0b34c-0000-4a5b-8c6d-000000000002:2";
const SERVED: &str = "graph.identity resolver cache served a node's identity";

/// A graph of a coordinate of its own: a shred lets go of its coordinate's cached identities, process-wide, and these
/// tests run side by side in one process.
fn graph() -> Graph {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(100);
    Graph::new(Store::new(), Realm(1), Namespace(NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)))
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, u64) {
    let (r, t) = engram_observe::with_trace(|| run(g, src));
    (r, t.counters().get(SERVED).copied().unwrap_or(0))
}

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

fn persona(g: &Graph, name: &str) -> u64 {
    let mut m = BTreeMap::new();
    m.insert("chestnut_gust".to_string(), s(name));
    g.create_node(&["Cedar".into()], &m).expect("node")
}

#[test]
fn a_second_statement_is_answered_from_the_cache_and_answers_the_same() {
    let g = graph();
    let mut ids = Vec::new();
    for i in 0..50 {
        ids.push(persona(&g, &format!("p{i:02}")));
    }
    g.adopt_identity(ids[3], NEO_A).expect("adopt a");
    g.adopt_identity(ids[40], NEO_B).expect("adopt b");
    let src = "MATCH (p:Cedar) RETURN p.chestnut_gust AS id, elementId(p) AS e, p AS n ORDER BY id";
    let (first, _) = traced(&g, src);
    assert_eq!(first[3][1], s(NEO_A));
    assert_eq!(first[40][1], s(NEO_B));
    assert_eq!(first[4][1], s(&format!("n:{}", ids[4])));
    // The two identities found are held; no node without one is.
    assert_eq!(g.identities_cached_for_test(), 2);
    let (second, served) = traced(&g, src);
    assert_eq!(second, first, "the cache answers what the store answered");
    assert!(served >= 2, "served {served}");
    assert_eq!(g.imported_identity(ids[3]).expect("read"), Some(NEO_A.to_string()));
    assert_eq!(g.node_element_id(ids[4]).expect("read"), format!("n:{}", ids[4]));
}

/// No negative entry: a node read without an identity and adopted afterwards answers the identity at once.
#[test]
fn an_adopt_after_a_read_is_seen_at_once() {
    let g = graph();
    let a = persona(&g, "pa");
    let b = persona(&g, "pb");
    g.adopt_identity(b, NEO_B).expect("adopt b");
    assert_eq!(g.imported_identity(a).expect("read"), None);
    g.adopt_identity(a, NEO_A).expect("adopt a");
    assert_eq!(g.imported_identity(a).expect("read"), Some(NEO_A.to_string()));
    assert_eq!(run(&g, "MATCH (p:Cedar {chestnut_gust: 'pa'}) RETURN elementId(p)"), vec![vec![s(NEO_A)]]);
}

/// A transaction's own adopt is read from its buffer, never held: rolled back, it leaves nothing in the cache.
#[test]
fn a_rolled_back_adopt_is_never_held() {
    let g = graph();
    let a = persona(&g, "pa");
    let b = persona(&g, "pb");
    g.adopt_identity(b, NEO_B).expect("adopt b");
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || -> Result<Option<String>, GraphError> {
        g.adopt_identity(a, NEO_A)?;
        g.imported_identity(a)
    });
    assert_eq!(r.expect("in the transaction"), Some(NEO_A.to_string()));
    assert_eq!(g.identities_cached_for_test(), 0, "a buffered adopt is not held");
    g.rollback_owned(txn);
    assert_eq!(g.imported_identity(a).expect("read"), None);
    assert_eq!(g.identities_cached_for_test(), 0);
}

/// A read in a transaction is recorded in its read set as the uncached read records it, so its commit validates the
/// same reads whether the cache served the identity or the store did.
#[test]
fn a_read_in_a_transaction_records_the_same_read_set_from_the_cache() {
    let g = graph();
    let a = persona(&g, "pa");
    g.adopt_identity(a, NEO_A).expect("adopt");
    let grown = |g: &Graph| {
        let txn = g.open_txn();
        let (txn, grew) = g.with_txn(txn, || {
            let before = g.read_set_len_for_test();
            let got = g.imported_identity(a).expect("read");
            assert_eq!(got.as_deref(), Some(NEO_A));
            g.read_set_len_for_test() - before
        });
        g.rollback_owned(txn);
        grew
    };
    // The first read is the committed store's, which it then holds; the second is served.
    let from_store = grown(&g);
    assert_eq!(g.identities_cached_for_test(), 1);
    let (from_cache, t) = engram_observe::with_trace(|| grown(&g));
    assert!(t.counters().get(SERVED).copied().unwrap_or(0) >= 1, "served from the cache: {:?}", t.counters());
    assert_eq!(from_cache, from_store);
    assert_eq!(from_store, 1);
}

/// A delete forgets the node's entry with its identity; the identity, freed, answers for the node that adopts it next.
#[test]
fn a_delete_lets_go_of_its_nodes_entry() {
    let g = graph();
    let a = persona(&g, "pa");
    g.adopt_identity(a, NEO_A).expect("adopt");
    assert_eq!(g.imported_identity(a).expect("read"), Some(NEO_A.to_string()));
    assert_eq!(g.identities_cached_for_test(), 1);
    run(&g, "MATCH (p:Cedar {chestnut_gust: 'pa'}) DETACH DELETE p");
    assert_eq!(g.identities_cached_for_test(), 0);
    assert_eq!(g.imported_identity(a).expect("read"), None, "the deleted node has no identity");
    let b = persona(&g, "pb");
    g.adopt_identity(b, NEO_A).expect("the freed identity");
    assert_eq!(run(&g, "MATCH (p:Cedar) RETURN elementId(p)"), vec![vec![s(NEO_A)]]);
    assert_eq!(g.node_by_identity(NEO_A).expect("seek"), Some(b));
}

/// The entry goes at the delete's commit, not at its statement: a delete rolled back keeps it, and the node's identity
/// is served as before.
#[test]
fn a_rolled_back_delete_keeps_its_nodes_entry() {
    let g = graph();
    let a = persona(&g, "pa");
    g.adopt_identity(a, NEO_A).expect("adopt");
    assert_eq!(g.imported_identity(a).expect("read"), Some(NEO_A.to_string()));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || -> Result<Option<String>, GraphError> {
        g.delete_node(a, true)?;
        g.imported_identity(a)
    });
    assert_eq!(r.expect("in the transaction"), None, "the transaction reads its own delete");
    assert_eq!(g.identities_cached_for_test(), 1, "a delete not yet committed lets go of nothing");
    g.rollback_owned(txn);
    assert_eq!(g.identities_cached_for_test(), 1);
    let (rows, served) = traced(&g, "MATCH (p:Cedar) RETURN elementId(p)");
    assert_eq!(rows, vec![vec![s(NEO_A)]]);
    assert!(served >= 1, "served {served}");
}

/// A shred, a namespace's drop or a key's destruction (`forget_all_cached`) lets go of every identity the graph holds
/// in the cache: they were sealed under the key that is gone.
#[test]
fn a_shred_lets_go_of_the_graphs_identities() {
    let g = graph();
    let a = persona(&g, "pa");
    let b = persona(&g, "pb");
    g.adopt_identity(a, NEO_A).expect("adopt a");
    g.adopt_identity(b, NEO_B).expect("adopt b");
    run(&g, "MATCH (p:Cedar) RETURN elementId(p)");
    assert_eq!(g.identities_cached_for_test(), 2);
    g.forget_all_cached();
    assert_eq!(g.identities_cached_for_test(), 0);
}

/// A graph let go of (dropped, as the server lets go of a graph past its cap) keeps nothing reachable, and its
/// namespace's drop or its realm's shred, run with no graph of it resident, still lets go of the identities it cached:
/// none stays in memory after the key that sealed it is gone (the security review of L-2362).
#[test]
fn a_shred_with_no_graph_resident_lets_go_of_a_dropped_graphs_identities() {
    for realm_wide in [false, true] {
        let store = Store::new();
        let (realm, ns) = (Realm(if realm_wide { 41 } else { 40 }), Namespace(2));
        let g = Graph::new(store.clone(), realm, ns);
        let a = persona(&g, "pa");
        g.adopt_identity(a, NEO_A).expect("adopt");
        assert_eq!(g.imported_identity(a).expect("read"), Some(NEO_A.to_string()));
        let old = g.graph_id_for_test();
        drop(g);
        assert_eq!(engram_graph::identity::identities_cached_of_graph_for_test(old), 1, "a drop scans nothing");
        if realm_wide {
            engram_graph::complete_realm_shred(&store, None, realm, &[]);
        } else {
            engram_graph::complete_namespace_drop(&store, None, realm, ns, &[]);
        }
        assert_eq!(engram_graph::identity::identities_cached_of_graph_for_test(old), 0);
    }
}

/// A point-in-time view never reads the cache or fills it: one before the adopt answers no identity, however warm the
/// graph's cache is.
#[test]
fn a_point_in_time_view_reads_the_store_at_its_point() {
    let g = graph();
    let a = persona(&g, "pa");
    let b = persona(&g, "pb");
    g.adopt_identity(b, NEO_B).expect("adopt b");
    let before = g.commit_point();
    g.adopt_identity(a, NEO_A).expect("adopt a");
    assert_eq!(g.imported_identity(a).expect("read"), Some(NEO_A.to_string()));
    let view = g.as_of(before).expect("view");
    assert_eq!(view.imported_identity(a).expect("read"), None, "the view stands before the adopt");
    assert_eq!(view.imported_identity(b).expect("read"), Some(NEO_B.to_string()));
    assert_eq!(view.identities_cached_for_test(), 0, "a view holds nothing");
    let later = g.as_of(g.commit_point()).expect("view");
    assert_eq!(later.imported_identity(a).expect("read"), Some(NEO_A.to_string()));
    assert_eq!(later.identities_cached_for_test(), 0);
}
