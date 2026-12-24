#![allow(non_snake_case)]
//! Log truncation — a RETENTION statement, not a history edit.

use engram_key::{Kind, Namespace, Partition, Realm};
use engram_log::{ChainVerify, CommitLog, Op, RoutingHeader};

fn header(ts: u64) -> RoutingHeader {
    RoutingHeader {
        continues: false,
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
        op: Op::Put,
        commit_ts: ts,
    }
}

#[test]
fn truncation_preserves_seq_allocation_head_and_suffix_verify() {
    let mut log = CommitLog::new();
    for i in 0..10u64 {
        log.append(header(i), vec![i as u8]);
    }
    let head_before = log.head();
    let dropped = log.truncate_below(6);
    assert_eq!(dropped, 6);
    assert_eq!(log.len(), 10, "len still counts truncated entries");
    assert_eq!(
        log.head(),
        head_before,
        "head unchanged — nothing newer dropped"
    );
    assert_eq!(log.tail(0).len(), 4, "only the suffix is retained");
    assert_eq!(log.tail(0)[0].seq, 6);
    // The suffix verifies against the RETAINED predecessor hash.
    match log.verify() {
        ChainVerify::Intact { head, .. } => assert_eq!(head, head_before),
        other => panic!("truncated log must verify: {other:?}"),
    }
    // New appends continue the sequence — no duplicate seq, chain intact.
    log.append(header(10), vec![99]);
    assert_eq!(log.tail(10)[0].seq, 10);
    assert!(matches!(log.verify(), ChainVerify::Intact { .. }));
}

#[test]
fn a_truncated_logs_own_entries_REFUSE_full_recovery() {
    // Fail-closed: the suffix has no genesis, so a from-scratch recovery
    // must refuse rather than silently rebuild a partial history.
    let mut log = CommitLog::new();
    for i in 0..5u64 {
        log.append(header(i), vec![i as u8]);
    }
    log.truncate_below(3);
    match CommitLog::verify_entries(log.tail(0)) {
        ChainVerify::SequenceGap {
            expected: 0,
            found: 3,
        } => {}
        other => panic!("expected a sequence gap from genesis, got {other:?}"),
    }
}

#[test]
fn truncating_everything_keeps_the_head_for_the_next_append() {
    let mut log = CommitLog::new();
    for i in 0..3u64 {
        log.append(header(i), vec![i as u8]);
    }
    let head = log.head();
    assert_eq!(log.truncate_below(100), 3, "all dropped");
    assert_eq!(log.head(), head, "head survives a full truncation");
    assert_eq!(log.len(), 3);
    log.append(header(3), vec![7]);
    assert_eq!(log.tail(0)[0].seq, 3);
    assert!(matches!(log.verify(), ChainVerify::Intact { .. }));
}

/// A release never cuts a commit in two (A5): a boundary that would land
/// inside one is taken back to the commit's first record, so the retained log
/// begins with a whole commit, and a change feed resuming by commit can say
/// exactly which changes are held.
#[test]
fn a_boundary_inside_a_commit_is_taken_back_to_its_start() {
    let mut log = CommitLog::new();
    // seq 0,1: single-record commits; seq 2,3,4: one commit of three; seq 5: one.
    log.append(header(1), vec![0]);
    log.append(header(2), vec![1]);
    for (i, more) in [(0u8, true), (1, true), (2, false)] {
        log.append(RoutingHeader { continues: more, ..header(3) }, vec![10 + i]);
    }
    log.append(header(4), vec![5]);
    assert_eq!(log.commit_start_at_or_below(4), 2);
    assert_eq!(log.commit_start_at_or_below(3), 2);
    assert_eq!(log.commit_start_at_or_below(2), 2, "already a commit's start");
    assert_eq!(log.commit_start_at_or_below(5), 5);
    assert_eq!(log.seq_at_ts(3), 2);
    assert_eq!(log.seq_at_ts(4), 5);
    assert_eq!(log.seq_at_ts(9), log.len());
    assert_eq!(log.truncate_below(4), 2, "only the two whole commits before it");
    assert_eq!(log.first_seq(), 2);
    assert_eq!(log.first_ts(), Some(3));
    assert_eq!(log.tail(0).len(), 4, "the cut commit is kept whole");
}

fn of(realm: u32, ns: u32, ts: u64) -> RoutingHeader {
    RoutingHeader {
        realm: Realm(realm),
        namespace: Namespace(ns),
        ..header(ts)
    }
}

/// A release is every tenant's, and the log says whose records it took
/// (ledger L-1575): a change feed's position is one the log can no longer
/// answer from only when a record of its own tenant's committed after it
/// was released. A tenant with none released, or none after its position,
/// is answered; a position inside a released commit is not, one past all of
/// it is.
#[test]
fn a_release_is_told_by_tenant() {
    let mut log = CommitLog::new();
    for ts in 1..=3 {
        log.append(of(1, 1, ts), vec![1]);
    }
    for ts in 4..=6 {
        log.append(of(2, 1, ts), vec![2]);
    }
    log.append(of(3, 1, 7), vec![3]);
    log.truncate_below(5);
    // Tenant 1's newest released record is at 3, tenant 2's at 5 (its one at
    // 6 is held); tenant 3's only one, at 7, is held; tenant 4 never wrote.
    assert!(log.released_after(Realm(1), Namespace(1), 0, u64::MAX));
    assert!(log.released_after(Realm(1), Namespace(1), 3, 0), "a position inside a released commit");
    assert!(!log.released_after(Realm(1), Namespace(1), 3, u64::MAX), "a position past all of it");
    assert!(log.released_after(Realm(2), Namespace(1), 4, u64::MAX));
    assert!(!log.released_after(Realm(2), Namespace(1), 5, u64::MAX));
    assert!(!log.released_after(Realm(3), Namespace(1), 0, u64::MAX), "a tenant with none released");
    assert!(!log.released_after(Realm(4), Namespace(1), 0, u64::MAX), "a tenant that never wrote");
    assert!(!log.released_after(Realm(1), Namespace(2), 0, u64::MAX), "another namespace of a released realm");
    // A later release moves a tenant's newest released record, never back.
    log.append(of(3, 1, 8), vec![3]);
    log.truncate_below(log.len());
    assert!(log.released_after(Realm(3), Namespace(1), 7, 0));
    assert!(!log.released_after(Realm(3), Namespace(1), 8, u64::MAX));
    assert!(log.released_after(Realm(1), Namespace(1), 2, u64::MAX), "an earlier release is kept");
}

/// Records below a rotated file's anchor were released before the log held
/// them, and whose they were it cannot say: they are every tenant's,
/// committed before the first record past the anchor, so a position before
/// that is refused for every tenant and one at or after it is not.
#[test]
fn a_release_below_an_anchor_is_every_tenants() {
    let mut log = CommitLog::new();
    log.seed_anchor(engram_log::WalAnchor {
        first_seq: 10,
        prev_hash: [7; 32],
    });
    assert!(log.released_after(Realm(5), Namespace(1), 1_000, u64::MAX), "nothing held yet: any position");
    log.append(of(1, 1, 20), vec![1]);
    log.append(of(2, 1, 21), vec![2]);
    assert!(log.released_after(Realm(2), Namespace(1), 19, u64::MAX), "before the first record past the anchor");
    assert!(!log.released_after(Realm(2), Namespace(1), 20, u64::MAX), "at it");
    assert!(!log.released_after(Realm(9), Namespace(1), 21, u64::MAX));
}
