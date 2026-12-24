// Real threads: a commit on another thread, landing inside a statement's
// catch-up, is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A read-only transaction's statement answers a composite seek at the
//! transaction's snapshot, though a commit lands between the look the server
//! makes before the statement and the statement's read (ledger L-2554).
//!
//! A composite's catch-up reads the nodes it carries at the store's present,
//! which may be past a transaction's snapshot. A statement of an explicit
//! transaction that has written nothing reads its snapshot: the server lets
//! it read the graph itself only while the graph stands at the snapshot
//! (`Graph::stands_at`), asked before the statement and again after it, and
//! otherwise reads it on a view of the graph at the snapshot
//! (`Graph::view_at_snapshot`). These are the server's steps, in its order:
//! the look, a commit landing, the read on the graph, the second look, and
//! the read on the view. The answer the server keeps must be the snapshot's.
//!
//! `:Pair` with 640 nodes and a declared composite over `(p1, p2)`, warmed.
//! The transaction opens; the graph stands at its snapshot. Another session
//! commits node 5's tuple moved to a new one, and its own new node of node
//! 5's old tuple. The statement seeks node 5's old tuple: at the snapshot,
//! node 5 alone holds it.
//!
//! The other session's commit lands either before the statement, or inside
//! the statement's own catch-up of the composite: between its look at the
//! first property's change log and its read of the nodes it carries, at the
//! catch-up's section hook (`Graph::set_catch_up_section_hook_for_test`).
//! That is the one point a read at the present, after the looks, newly lets
//! a commit into what a catch-up reads.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

const MEMBERS: i64 = 640;
const SEEK: &str = "MATCH (n:Pair {p1: 'p1-5', p2: 'p2-5'}) RETURN n.k AS k ORDER BY k";
/// The roads that probe a declared composite: a seed's, a columnar seek's
/// and a columnar covered count's. A statement takes the one its shape and
/// lane choose; each reads the composite as caught up to it.
const PROBED_COMPOSITE: [&str; 3] = [
    "interp.seed probed a declared composite",
    "interp.columnar seek probed a declared composite",
    "interp.columnar covered count sought a composite",
];

/// The roads among [`PROBED_COMPOSITE`] that `c` counts, by name.
fn probed_by(c: &BTreeMap<String, u64>) -> Vec<&'static str> {
    PROBED_COMPOSITE.iter().copied().filter(|k| c.get(*k).copied().unwrap_or(0) > 0).collect()
}

fn run(g: &Graph, src: &str) -> Rows {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e:?}"))
        .rows
}

/// `:Pair` with `MEMBERS` nodes and a declared composite over `(p1, p2)`,
/// warmed by two seeks that take it.
fn corpus() -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    run(&g, "CREATE INDEX pair_p1_p2 FOR (n:Pair) ON (n.p1, n.p2)");
    g.begin_txn().expect("begin the corpus");
    run(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:Pair {{k: i, p1: 'p1-' + toString(i), p2: 'p2-' + toString(i)}})",
            MEMBERS - 1
        ),
    );
    g.commit_txn().expect("commit the corpus");
    for pass in ["cold", "warm"] {
        let (rows, c) = engram_observe::with_counters(|| run(&g, SEEK));
        assert_eq!(rows, vec![vec![Value::Int(5)]], "the {pass} seek before the transaction");
        assert!(
            !probed_by(&c).is_empty(),
            "the {pass} seek probed the composite by none of {PROBED_COMPOSITE:?}: {c:?}"
        );
    }
    g
}

/// The other session's commit: node 5's tuple moved, and a new node of node
/// 5's old tuple.
fn the_other_commit(g: &Graph) {
    g.begin_txn().expect("begin the other session's commit");
    run(g, "MATCH (n:Pair {k: 5}) SET n.p1 = 'p1-moved', n.p2 = 'p2-moved'");
    run(g, "CREATE (:Pair {k: 9000, p1: 'p1-5', p2: 'p2-5'})");
    g.commit_txn().expect("the other session's commit");
}

#[test]
fn a_composite_seek_in_a_read_only_transaction_answers_at_its_snapshot_past_a_commit() {
    let g = corpus();
    let snapshot_answer = vec![vec![Value::Int(5)]];

    // The transaction, read-only, and the server's first look.
    let (txn, at) = g.open_txn_at();
    assert!(g.stands_at(&at), "setup: the graph does not stand at the transaction's snapshot before the statement");

    // A commit lands between the look and the read: node 5's tuple moves, and
    // a new node takes node 5's old tuple.
    the_other_commit(&g);

    // The read on the graph, in the transaction: its composite caught up past
    // the snapshot, so its answer is the present's.
    let (txn, (on_graph, c)) = g.with_txn(txn, || engram_observe::with_counters(|| run(&g, SEEK)));
    assert!(
        !probed_by(&c).is_empty(),
        "setup: the read on the graph probed the composite by none of {PROBED_COMPOSITE:?}: {c:?}"
    );
    // The server's second look: the graph no longer stands at the snapshot,
    // so it drops that answer and reads again on a view.
    assert!(!g.stands_at(&at), "the graph stands at the snapshot past a commit it holds: {on_graph:?}");
    let (view, _hold) = g.view_at_snapshot(&at).expect("a view at the snapshot");
    let (_txn, on_view) = g.with_txn(txn, || run(&view, SEEK));
    assert_eq!(on_view, snapshot_answer, "the read on the view, the answer the server keeps");
}

/// THE COMMIT LANDS INSIDE THE STATEMENT'S CATCH-UP, between its look at the
/// first property's log and its read of the nodes it carries. A commit to
/// `:Pair` before the transaction leaves the composite stale, so the
/// statement's seek catches it up; the section hook, armed once, commits the
/// other session's write on another thread there. The catch-up reads its
/// nodes after it, at the present; the graph no longer stands at the
/// snapshot, and the view answers at it.
#[test]
fn a_commit_inside_the_catch_up_of_a_read_only_transactions_seek_is_answered_at_its_snapshot() {
    let g = corpus();
    let snapshot_answer = vec![vec![Value::Int(5)]];
    // Before the transaction: a write of the label, so the seek in it
    // catches the composite up.
    g.begin_txn().expect("begin the stale-making commit");
    run(&g, "MATCH (n:Pair {k: 7}) SET n.p1 = 'p1-7-again'");
    g.commit_txn().expect("the stale-making commit");

    let (txn, at) = g.open_txn_at();
    assert!(g.stands_at(&at), "setup: the graph does not stand at the transaction's snapshot before the statement");
    let fired = Arc::new(AtomicBool::new(false));
    let fired_in = Arc::clone(&fired);
    g.set_catch_up_section_hook_for_test(Some(Arc::new(move |g: &Graph| {
        // On another thread: this one is inside the transaction's statement.
        std::thread::scope(|s| s.spawn(|| the_other_commit(g)).join()).expect("the other session's thread");
        fired_in.store(true, Ordering::SeqCst);
    })));
    let (txn, (on_graph, c)) = g.with_txn(txn, || engram_observe::with_counters(|| run(&g, SEEK)));
    g.set_catch_up_section_hook_for_test(None);
    assert!(fired.load(Ordering::SeqCst), "setup: the statement's seek made no catch-up the hook fired in: {c:?}");
    assert!(
        !probed_by(&c).is_empty(),
        "setup: the read on the graph probed the composite by none of {PROBED_COMPOSITE:?}: {c:?}"
    );
    assert!(!g.stands_at(&at), "the graph stands at the snapshot past a commit it holds: {on_graph:?}");
    let (view, _hold) = g.view_at_snapshot(&at).expect("a view at the snapshot");
    let (_txn, on_view) = g.with_txn(txn, || run(&view, SEEK));
    assert_eq!(on_view, snapshot_answer, "the read on the view, the answer the server keeps");
}
