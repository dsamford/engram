#![allow(clippy::disallowed_methods)]
//! A direct write's change to one entity, with a transaction's commit landing
//! between its read of the record and its write: neither write is lost
//! (ledger L-2182).
//!
//! A direct write read the record, wrote its rows one autocommit at a time
//! and wrote the record back last. Its entity latch held off other direct
//! writes but not a transaction's commit, so a delete committed in that
//! window was written over: the node came back in the store, out of every
//! membership its delete had left. Beside a transactional writer deleting
//! and relabelling documents (every_view_taken_beside_writers_answers_as_the_
//! stored_versions_at_its_snapshot) a node so came back about one run in
//! seventy, found by its id and missed by `MATCH (n)`. Each change is now a
//! transaction of its own, run again when a commit moved its entity.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphTxn, run_stmt, set_write_back_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const RAN_AGAIN: &str = "graph.a direct write of an entity ran again after a commit moved it";

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn int(g: &Graph, src: &str) -> i64 {
    match rows(g, src).first().and_then(|r| r.first()) {
        Some(Value::Int(n)) => *n,
        other => panic!("`{src}`: {other:?}"),
    }
}

/// The keys of the nodes a read walks, in order: a list, not a count, which
/// a label's maintained count would answer without its membership.
fn keys(g: &Graph, src: &str) -> Vec<i64> {
    rows(g, src)
        .into_iter()
        .map(|r| match r.first() {
            Some(Value::Int(k)) => *k,
            other => panic!("a key: {other:?}"),
        })
        .collect()
}

/// Two documents of label A, their memberships held, so later reads catch
/// them up from the logs rather than build them; and the id of `k: 1`.
fn two_docs() -> (Arc<Graph>, u64) {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    rows(&g, "CREATE (:A {k: 1}), (:A {k: 2})");
    assert_eq!(keys(&g, "MATCH (n:A) RETURN n.k AS k ORDER BY k"), vec![1, 2]);
    assert_eq!(keys(&g, "MATCH (n) RETURN n.k AS k ORDER BY k"), vec![1, 2]);
    let id = int(&g, "MATCH (n {k: 1}) RETURN id(n) AS id");
    (g, u64::try_from(id).expect("an id"))
}

/// `src` run in a transaction, left open for its commit.
fn buffered(g: &Graph, src: &str) -> GraphTxn {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let open = g.open_txn();
    let (open, ran) = g.with_txn(open, || run_stmt(g, &stmt, BTreeMap::new()));
    ran.unwrap_or_else(|e| panic!("run `{src}`: {e}"));
    open
}

/// `direct` run outside a transaction, with `txn` committed (on another
/// thread, as another session's) once `direct`'s change has read the record
/// and before it writes anything. What `direct` answered.
fn direct_with_a_commit_after_its_read(g: &Graph, txn: GraphTxn, direct: &str) -> Result<(), String> {
    set_write_back_hook_for_test(Some(Box::new(move |g: &Graph| {
        std::thread::scope(|s| {
            s.spawn(move || g.commit_owned(txn).expect("the other session's commit"));
        });
    })));
    let stmt = parse_any(direct).unwrap_or_else(|e| panic!("parse `{direct}`: {e}"));
    let answered = run_stmt(g, &stmt, BTreeMap::new()).map(|_| ()).map_err(|e| e.to_string());
    set_write_back_hook_for_test(None);
    answered
}

#[test]
fn a_property_set_over_a_delete_committed_after_its_read_does_not_bring_the_node_back() {
    let (g, id) = two_docs();
    let delete = buffered(&g, "MATCH (n {k: 1}) DETACH DELETE n");
    let set = direct_with_a_commit_after_its_read(&g, delete, "MATCH (n {k: 1}) SET n.x = 2");
    assert!(set.is_err(), "a set of a node deleted before it wrote: {set:?}");
    assert_eq!(g.node(id).expect("a read by id"), None, "the deleted node came back in the store");
    assert_eq!(keys(&g, "MATCH (n) RETURN n.k AS k ORDER BY k"), vec![2]);
    assert_eq!(keys(&g, "MATCH (n:A) RETURN n.k AS k ORDER BY k"), vec![2]);
    assert_eq!(int(&g, "MATCH (n:A) RETURN count(n) AS n"), 1);
}

#[test]
fn a_label_set_over_a_delete_committed_after_its_read_does_not_bring_the_node_back() {
    let (g, id) = two_docs();
    let delete = buffered(&g, "MATCH (n {k: 1}) DETACH DELETE n");
    let set = direct_with_a_commit_after_its_read(&g, delete, "MATCH (n {k: 1}) SET n:B");
    assert!(set.is_err(), "a label given to a node deleted before it wrote: {set:?}");
    assert_eq!(g.node(id).expect("a read by id"), None, "the deleted node came back in the store");
    assert_eq!(keys(&g, "MATCH (n) RETURN n.k AS k ORDER BY k"), vec![2]);
    assert_eq!(int(&g, "MATCH (n:B) RETURN count(n) AS n"), 0, "the label's count holds a deleted node");
}

#[test]
fn a_delete_over_a_relabel_committed_after_its_read_leaves_no_label_behind() {
    let (g, id) = two_docs();
    let relabel = buffered(&g, "MATCH (n {k: 1}) SET n:B");
    direct_with_a_commit_after_its_read(&g, relabel, "MATCH (n {k: 1}) DETACH DELETE n").expect("the delete");
    assert_eq!(g.node(id).expect("a read by id"), None);
    assert_eq!(keys(&g, "MATCH (n) RETURN n.k AS k ORDER BY k"), vec![2]);
    assert_eq!(keys(&g, "MATCH (n:B) RETURN n.k AS k ORDER BY k"), Vec::<i64>::new());
    assert_eq!(int(&g, "MATCH (n:B) RETURN count(n) AS n"), 0, "the label's count holds a deleted node");
}

#[test]
fn a_property_set_over_another_propertys_set_committed_after_its_read_keeps_both() {
    let (g, _) = two_docs();
    let other = buffered(&g, "MATCH (n {k: 1}) SET n.b = 7");
    let ((), trace) = engram_observe::with_trace(|| {
        direct_with_a_commit_after_its_read(&g, other, "MATCH (n {k: 1}) SET n.a = 5").expect("the set");
    });
    assert_eq!(
        rows(&g, "MATCH (n {k: 1}) RETURN n.a AS a, n.b AS b"),
        vec![vec![Value::Int(5), Value::Int(7)]],
        "the direct set wrote back the record it read, over the other session's property"
    );
    assert_eq!(trace.counters().get(RAN_AGAIN).copied(), Some(1), "the direct set ran once again");
}
