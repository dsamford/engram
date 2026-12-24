//! THE SEQS AN ADVANCE PASSED WITH NO ROW ARE COUNTED WHEN IT COMMITS (ledger L-2453).
//!
//! `engram_follower_seqs_advanced_past_unapplied_total` is the engine's view of a gap in a follower's log, and the
//! bound on the rows a replay committed after an advance passed its seq can leave under a stream's mark (the
//! `follower` module doc). Nothing moved it: the advance counted its seqs on a trace counter alone, and the
//! exported figure read 0 whatever an advance passed. The advance's transaction now carries the count to its
//! commit: an advance a rollback drops, or a commit refuses, counts nothing, and one that commits counts once.
//!
//! One test in a binary of its own: the counter is the process's, and nothing else here moves it.

use std::sync::atomic::Ordering;

use engram_graph::counters::FOLLOWER_SEQS_ADVANCED_PAST_UNAPPLIED as PASSED;
use engram_graph::follower::FollowerStream;
use engram_graph::{Graph, GraphError};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn passed() -> u64 {
    PASSED.load(Ordering::Relaxed)
}

/// `seq` applied, in a replay's transaction of its own.
fn apply(g: &Graph, s: &FollowerStream, seq: u64) {
    let txn = g.open_txn();
    let (txn, done) = g.with_txn(txn, || g.follower_note_applied(s, seq));
    done.expect("record");
    g.commit_owned(txn).expect("the replay commits");
}

#[test]
fn an_advance_counts_the_seqs_it_passed_with_no_row_once_and_only_when_it_commits() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let s = g.follower_stream("idp", "svc", "t").expect("a stream");
    apply(&g, &s, 1);
    assert_eq!(passed(), 0, "the premise: nothing counted");

    let a = g.follower_advance(&s, 4).expect("an advance of its own transaction");
    assert_eq!((a.cleared, a.unapplied), (1, 3), "1 applied, 2 to 4 passed");
    assert_eq!(passed(), 3, "an advance that committed counted what it passed");

    let txn = g.open_txn();
    let (txn, a) = g.with_txn(txn, || g.follower_advance(&s, 8));
    assert_eq!(a.expect("advance").unapplied, 4);
    g.rollback_owned(txn);
    assert_eq!(passed(), 3, "a rolled-back advance counted the seqs it never passed");

    let txn = g.open_txn();
    let (txn, a) = g.with_txn(txn, || g.follower_advance(&s, 8));
    assert_eq!(a.expect("advance").unapplied, 4);
    apply(&g, &s, 6);
    assert!(
        matches!(g.commit_owned(txn), Err(GraphError::TxnConflict)),
        "a replay committed a row in the window the advance read"
    );
    assert_eq!(passed(), 3, "an advance its commit refused counted");

    let txn = g.open_txn();
    let (txn, a) = g.with_txn(txn, || g.follower_advance(&s, 8));
    assert_eq!(a.expect("advance").unapplied, 3, "5 to 8, 6 applied");
    g.commit_owned(txn).expect("the advance commits");
    assert_eq!(passed(), 6, "an advance in an explicit transaction counted at its commit");

    let a = g.follower_advance(&s, 8).expect("an advance at its mark");
    assert!(!a.moved);
    assert_eq!(passed(), 6, "an advance at its mark passed nothing");
}
