//! THE EXPORTED FOLLOWER GAP MOVES WITH THE ADVANCE THAT PASSES SEQS (ledger L-2453).
//!
//! `engram_follower_seqs_advanced_past_unapplied_total` is what an operator reads of a gap in a follower's log.
//! The engine counts the seqs an advance passed with no row when the advance commits
//! (`engram_graph::counters::FOLLOWER_SEQS_ADVANCED_PAST_UNAPPLIED`), and the exposition must read that count. It
//! once read a static of the same name in another crate that nothing moved, and every_counter_is_exported.rs, which
//! matches a declared counter to the exposition by its name alone, passed that. This test reads the exposition's
//! sample itself, around an advance that commits and one a rollback drops.
//!
//! One test in a binary of its own: the counter is the process's, and nothing else here moves it.

use engram_graph::Graph;
use engram_graph::follower::FollowerStream;
use engram_key::{Namespace, Realm};
use engram_server::metrics::render;
use engram_store::Store;

/// The metric the operator reads.
const GAP: &str = "engram_follower_seqs_advanced_past_unapplied_total";

/// The value of [`GAP`]'s one sample in the exposition `render` gives now.
fn exported(store: &Store) -> u64 {
    let text = render(Some(store));
    let samples: Vec<u64> = text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.strip_prefix(GAP)?.strip_prefix(' '))
        .map(|v| v.parse().unwrap_or_else(|e| panic!("{GAP}'s sample `{v}` is not a count: {e}")))
        .collect();
    match samples.as_slice() {
        [v] => *v,
        other => panic!("{GAP} has {} samples in the exposition, not one: {other:?}", other.len()),
    }
}

/// `seq` applied, in a replay's transaction of its own.
fn apply(g: &Graph, s: &FollowerStream, seq: u64) {
    let txn = g.open_txn();
    let (txn, done) = g.with_txn(txn, || g.follower_note_applied(s, seq));
    done.expect("the seq is recorded as applied");
    g.commit_owned(txn).expect("the replay commits");
}

#[test]
fn the_exported_follower_gap_moves_with_an_advance_that_passes_seqs() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let s = g.follower_stream("a", "b", "c").expect("a stream");
    apply(&g, &s, 1);
    let before = exported(&store);

    // 1 applied; 2 to 4 passed with no row.
    let a = g.follower_advance(&s, 4).expect("an advance of its own transaction");
    assert_eq!((a.cleared, a.unapplied), (1, 3), "the fixture: 1 applied, 2 to 4 passed");
    assert_eq!(
        exported(&store),
        before + 3,
        "{GAP} did not rise by the 3 seqs a committed advance passed: the exposition reads another count"
    );

    // An advance a rollback drops passed nothing, and the exposition says so.
    let txn = g.open_txn();
    let (txn, a) = g.with_txn(txn, || g.follower_advance(&s, 8));
    assert_eq!(a.expect("an advance in an explicit transaction").unapplied, 4, "the fixture: 5 to 8 passed");
    g.rollback_owned(txn);
    assert_eq!(exported(&store), before + 3, "{GAP} moved for an advance its rollback dropped");
}
