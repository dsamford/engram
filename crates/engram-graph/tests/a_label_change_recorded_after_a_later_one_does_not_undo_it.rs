#![allow(clippy::disallowed_methods)]
//! A label's membership caught up from its change log takes each node's
//! latest change by the write's own stamp, not the last one recorded
//! (ledger L-2182).
//!
//! A commit publishes its rows and then records its change-log entries. One
//! that records after a later commit has recorded its own is folded up to the
//! log's epoch (`ChangeLog::record`), so its entry lands after the later
//! commit's. Applied in the log's order, the earlier change won: a node that
//! lost a label and was given it back by the next commit dropped out of the
//! label's membership, and out of `MATCH (n)` where it was its only label,
//! though the store held it with the label. Beside two writers relabelling
//! documents (every_view_taken_beside_writers_answers_as_the_stored_versions_
//! at_its_snapshot) about one run in seventy lost a node so. Range indexes
//! had the same defect and lost it at library 317; memberships kept it.

use std::collections::BTreeMap;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const PAUSE: Duration = Duration::from_secs(30);

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn txn(g: &Graph, src: &str) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let open = g.open_txn();
    let (open, answered) = g.with_txn(open, || run_stmt(g, &stmt, BTreeMap::new()));
    answered.unwrap_or_else(|e| panic!("run `{src}`: {e}"));
    g.commit_owned(open).expect("commit");
}

/// The keys of the nodes a read walks, in order: a list, not a count, which
/// the label's maintained count would answer without its membership.
fn keys(g: &Graph, src: &str) -> Vec<i64> {
    rows(g, src)
        .into_iter()
        .map(|r| match r.first() {
            Some(Value::Int(k)) => *k,
            other => panic!("a key: {other:?}"),
        })
        .collect()
}

/// `first` commits and stands between its publish and its record while
/// `second` commits and records above it; then `first` records, after it.
fn record_out_of_order(g: &Arc<Graph>, first: &str, second: &str) {
    let (paused, wait_paused) = mpsc::channel::<()>();
    let (go, wait_go) = mpsc::channel::<()>();
    let wait_go = Mutex::new(wait_go);
    g.set_commit_record_hook_for_test(Some(Arc::new(move |_: &Graph| {
        let _ = paused.send(());
        let _ = wait_go.lock().expect("the receiver").recv_timeout(PAUSE);
    })));
    let writer = {
        let (g, first) = (Arc::clone(g), first.to_string());
        std::thread::spawn(move || txn(&g, &first))
    };
    wait_paused.recv_timeout(PAUSE).expect("the first commit reached its record");
    txn(g, second);
    let _ = go.send(());
    writer.join().expect("the first commit");
    g.set_commit_record_hook_for_test(None);
}

#[test]
fn a_label_given_back_by_a_later_commit_is_held_whatever_order_their_entries_are_recorded_in() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    rows(&g, "CREATE (:A {k: 1}), (:A {k: 2})");
    // The memberships are held, so the reads below catch them up from the
    // logs rather than build them.
    assert_eq!(keys(&g, "MATCH (n:A) RETURN n.k AS k ORDER BY k"), vec![1, 2]);
    assert_eq!(keys(&g, "MATCH (n) RETURN n.k AS k ORDER BY k"), vec![1, 2]);

    // The first takes the label away; the second, committed after it, gives
    // it back; the first's entry is recorded last.
    record_out_of_order(&g, "MATCH (n:A {k: 1}) REMOVE n:A", "MATCH (n {k: 1}) SET n:A");

    assert_eq!(
        rows(&g, "MATCH (n {k: 1}) RETURN labels(n) AS l"),
        vec![vec![Value::List(vec![Value::Str("A".into())].into())]],
        "the store holds the node with its label, as the later commit left it"
    );
    assert_eq!(
        keys(&g, "MATCH (n:A) RETURN n.k AS k ORDER BY k"),
        vec![1, 2],
        "the label's membership lost the node its later commit gave the label back to"
    );
    assert_eq!(
        keys(&g, "MATCH (n) RETURN n.k AS k ORDER BY k"),
        vec![1, 2],
        "every node's membership lost a node that only lost its label for a moment"
    );
    // And a view of the graph's present carries the same answer.
    let (txn_open, at) = g.open_txn_at();
    let (view, hold) = g.view_at_snapshot(&at).expect("a view");
    assert_eq!(keys(&view, "MATCH (n:A) RETURN n.k AS k ORDER BY k"), vec![1, 2], "the view carried the lost node");
    drop((view, hold));
    g.rollback_owned(txn_open);
}

#[test]
fn a_label_taken_away_by_a_later_commit_stays_away_whatever_order_their_entries_are_recorded_in() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    // B holds a node of its own, so a read of it walks its membership: a label
    // with no node is answered from its count, which no order can mislead.
    rows(&g, "CREATE (:A {k: 1}), (:A {k: 2}), (:B {k: 3})");
    assert_eq!(keys(&g, "MATCH (n:A) RETURN n.k AS k ORDER BY k"), vec![1, 2]);
    assert_eq!(keys(&g, "MATCH (n:B) RETURN n.k AS k ORDER BY k"), vec![3]);

    // The mirror: the first gives a second label, the later one takes it away.
    record_out_of_order(&g, "MATCH (n:A {k: 1}) SET n:B", "MATCH (n:B {k: 1}) REMOVE n:B");

    assert_eq!(
        keys(&g, "MATCH (n:B) RETURN n.k AS k ORDER BY k"),
        vec![3],
        "the label the later commit took away is held"
    );
    assert_eq!(keys(&g, "MATCH (n:A) RETURN n.k AS k ORDER BY k"), vec![1, 2]);
}
