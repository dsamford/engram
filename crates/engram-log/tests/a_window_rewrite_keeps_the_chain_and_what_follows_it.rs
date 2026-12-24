#![allow(clippy::disallowed_methods)]
//! A history purge's rewrite of the records a log holds in memory alone
//! (ledger L-1712): what it keeps is numbered and chained again up to the
//! window's end, the records from there on keep their numbers and hashes,
//! the chain verifies across where the rewrite ended, a commit some of whose
//! records were dropped still ends, and each dropped record's tenant has the
//! release noted when a change feed reads it.

use engram_key::{Kind, Namespace, Partition, Realm};
use engram_log::{ChainVerify, CommitLog, Entry, Op, RoutingHeader, Wal};

fn of(realm: u32, kind: Kind, ts: u64, continues: bool) -> RoutingHeader {
    RoutingHeader {
        continues,
        realm: Realm(realm),
        namespace: Namespace(1),
        kind,
        partition: Partition(0),
        op: Op::Put,
        commit_ts: ts,
    }
}

fn intact(log: &CommitLog) -> bool {
    matches!(log.verify(), ChainVerify::Intact { .. })
}

/// Offer every record of the window, keeping those `keep` says, each noted
/// when dropped if it is a node's; then finish and install it.
fn rewrite(log: &mut CommitLog, keep: impl Fn(&Entry) -> bool) -> engram_log::WindowInstalled {
    let mut rw = log.begin_window_rewrite().expect("a window");
    let window: Vec<Entry> = log.range(rw.next_due(), rw.upto()).to_vec();
    for e in &window {
        rw.offer(e, keep(e), (e.header.kind == Kind::NODE).then_some(e.header.commit_ts)).expect("offered in order");
    }
    rw.finish().expect("finished");
    log.install_window_rewrite(rw).expect("installed")
}

/// Tenant 1 writes a node at 1..=5, each one a commit of two records — the
/// node and a counter — and tenant 2 a node at 6..=10; a rewrite keeps every
/// record but tenant 1's counters and its nodes at 1 and 2.
fn written() -> CommitLog {
    let mut log = CommitLog::new();
    for ts in 1..=5u64 {
        log.append(of(1, Kind::NODE, ts, true), vec![1, ts as u8]);
        log.append(of(1, Kind::KV, ts, false), vec![9, ts as u8]);
    }
    for ts in 6..=10u64 {
        log.append(of(2, Kind::NODE, ts, false), vec![2, ts as u8]);
    }
    log
}

fn kept(e: &Entry) -> bool {
    !(e.header.realm == Realm(1) && (e.header.kind == Kind::KV || e.header.commit_ts <= 2))
}

#[test]
fn a_window_rewritten_in_memory_keeps_its_length_its_chain_and_each_commits_end() {
    let mut log = written();
    let len = log.len();
    let installed = rewrite(&mut log, kept);
    assert_eq!((installed.kept, installed.dropped, installed.gone.len()), (8, 7, 7));
    assert_eq!(log.len(), len, "the rewrite moved the log's length");
    assert_eq!(log.first_seq(), len - 8, "the kept records are packed up against the window's end");
    assert!(intact(&log), "{:?}", log.verify());
    // A commit whose counter was dropped ends at its node.
    assert!(log.tail(0).iter().all(|e| !e.header.continues), "a kept record says more of its commit follow");
    // Each tenant's records are found by its index, in their new places.
    let two: Vec<u64> = log.range_of(Realm(2), Namespace(1), 0, u64::MAX, usize::MAX, false).iter().map(|e| e.header.commit_ts).collect();
    assert_eq!(two, vec![6, 7, 8, 9, 10], "the neighbour's records moved or went");
    let one: Vec<u64> = log.range_of(Realm(1), Namespace(1), 0, u64::MAX, usize::MAX, false).iter().map(|e| e.header.commit_ts).collect();
    assert_eq!(one, vec![3, 4, 5]);
    // Tenant 1 lost its nodes at 1 and 2, noted; its counters went unnoted.
    assert!(log.released_after(Realm(1), Namespace(1), 1, u64::MAX));
    assert!(!log.released_after(Realm(1), Namespace(1), 2, u64::MAX), "a dropped counter refused a position");
    assert!(!log.released_after(Realm(2), Namespace(1), 0, u64::MAX), "the neighbour lost nothing and is refused");

    // The log goes on: appended to, released up to where its rewrite ended
    // and past it, it verifies every time.
    log.append(of(2, Kind::NODE, 11, false), vec![2, 11]);
    assert!(intact(&log), "{:?}", log.verify());
    log.truncate_below(len);
    assert!(intact(&log), "released to where the rewrite ended: {:?}", log.verify());
    log.append(of(2, Kind::NODE, 12, false), vec![2, 12]);
    log.truncate_below(len + 1);
    assert!(intact(&log), "released past it: {:?}", log.verify());
}

/// A release of the window's oldest records while its records are offered
/// takes them as it would have: the rewrite passes over them, and the chain
/// still verifies once it is installed.
#[test]
fn a_release_while_the_window_is_offered_takes_what_it_would_have() {
    let mut log = written();
    let mut rw = log.begin_window_rewrite().expect("a window");
    let window: Vec<Entry> = log.range(rw.next_due(), rw.upto()).to_vec();
    for e in &window[..3] {
        rw.offer(e, kept(e), (e.header.kind == Kind::NODE).then_some(e.header.commit_ts)).expect("offered");
    }
    // A release between two parts, to the start of the third commit.
    log.truncate_below(4);
    rw.released_to(log.first_seq());
    for e in &window[4..] {
        rw.offer(e, kept(e), (e.header.kind == Kind::NODE).then_some(e.header.commit_ts)).expect("offered");
    }
    rw.finish().expect("finished");
    let len = log.len();
    log.install_window_rewrite(rw).expect("installed");
    assert_eq!(log.len(), len);
    assert!(intact(&log), "{:?}", log.verify());
    assert_eq!(log.range_of(Realm(2), Namespace(1), 0, u64::MAX, usize::MAX, false).len(), 5);
}

/// A log with a file: the window below the file's first record is rewritten,
/// the file's records keep their numbers and hashes, the next record appended
/// goes to the file chained as the file's are, and a checkpoint at or past
/// where the rewrite ended leaves a file that verifies from its anchor. One
/// below it is refused.
#[test]
fn a_window_below_a_logs_file_is_rewritten_and_the_file_still_verifies() {
    let dir = std::env::temp_dir().join(format!("engram-window-rewrite-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("engram.wal");
    let mut log = CommitLog::new();
    let (_, wal) = Wal::open(&path).expect("open");
    log.attach_sink(wal);
    for e in written().tail(0) {
        log.append(e.header, e.payload.clone());
    }
    log.sync().expect("sync");
    // A checkpoint at the fourth commit, the window below it kept in memory.
    log.rotate_sink_below_keeping(6, 0).expect("checkpoint");
    assert_eq!(log.memory_only_below(), 6);
    let installed = rewrite(&mut log, kept);
    assert!(installed.dropped > 0, "the premise: the rewrite dropped records below the file");
    assert!(intact(&log), "{:?}", log.verify());
    // The next record goes to the file, chained as the file's records are.
    log.append(of(2, Kind::NODE, 11, false), vec![2, 11]);
    log.sync().expect("sync");
    let (anchor, entries, _) = Wal::open_anchored(&path).expect("the file opens");
    assert!(
        matches!(CommitLog::verify_entries_from(anchor, &entries), ChainVerify::Intact { .. }),
        "the file no longer verifies from its anchor"
    );
    // A checkpoint below where the rewrite ended is refused; at it and past
    // it, the rotated file verifies.
    assert!(log.rotate_sink_below_keeping(5, 0).is_err(), "a checkpoint below the rewrite's end was taken");
    log.rotate_sink_below_keeping(6, 6).expect("a checkpoint where the rewrite ended");
    assert!(intact(&log), "{:?}", log.verify());
    log.append(of(2, Kind::NODE, 12, false), vec![2, 12]);
    log.sync().expect("sync");
    log.rotate_sink_below_keeping(log.len() - 1, 0).expect("a checkpoint past it");
    let (anchor, entries, _) = Wal::open_anchored(&path).expect("the file opens");
    assert!(matches!(CommitLog::verify_entries_from(anchor, &entries), ChainVerify::Intact { .. }));
    assert!(intact(&log), "{:?}", log.verify());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A dropped record's release is noted where the caller says, at or after
/// its own commit: a version a newer one superseded takes with it the
/// positions up to that newer one, whose change a feed could no longer tell
/// from a creation. Never before its own commit, whatever the caller says.
#[test]
fn a_dropped_records_release_is_noted_where_the_caller_says() {
    let mut log = written();
    let mut rw = log.begin_window_rewrite().expect("a window");
    let window: Vec<Entry> = log.range(rw.next_due(), rw.upto()).to_vec();
    for e in &window {
        // Tenant 1's node at 1 superseded at 4; its node at 2 named below
        // its own commit.
        let noted_at = match (e.header.realm, e.header.kind, e.header.commit_ts) {
            (Realm(1), Kind::NODE, 1) => Some(4),
            (Realm(1), Kind::NODE, 2) => Some(0),
            _ => None,
        };
        rw.offer(e, kept(e), noted_at).expect("offered");
    }
    rw.finish().expect("finished");
    log.install_window_rewrite(rw).expect("installed");
    for ts in 1..4 {
        assert!(log.released_after(Realm(1), Namespace(1), ts, u64::MAX), "a position at {ts}, before the point noted, is answered");
    }
    assert!(log.released_after(Realm(1), Namespace(1), 4, 0), "a position inside the commit noted is answered");
    assert!(!log.released_after(Realm(1), Namespace(1), 4, u64::MAX), "a position past the point noted is refused");
    // Told apart from a release: a purge's note, inside the commit noted.
    assert!(log.purged_after(Realm(1), Namespace(1), 4, 0), "a purge's note is not told apart from a release's");
    assert!(!log.purged_after(Realm(1), Namespace(1), 4, u64::MAX));
    let mut released = written();
    released.truncate_below(4);
    assert!(
        released.released_after(Realm(1), Namespace(1), 1, u64::MAX) && !released.purged_after(Realm(1), Namespace(1), 1, u64::MAX),
        "a release is taken for a purge"
    );
    assert!(!log.released_after(Realm(2), Namespace(1), 0, u64::MAX), "the neighbour lost nothing and is refused");
}

/// A tenant none of whose records lay in the window — all of them in the
/// file, after it — keeps its index whole: the install touches only the
/// tenants the window held, and the records after the window keep their
/// numbers.
#[test]
fn a_tenant_the_window_never_held_keeps_its_records_and_their_numbers() {
    let dir = std::env::temp_dir().join(format!("engram-window-untouched-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let mut log = CommitLog::new();
    let (_, wal) = Wal::open(&dir.join("engram.wal")).expect("open");
    log.attach_sink(wal);
    for e in written().tail(0) {
        log.append(e.header, e.payload.clone());
    }
    log.sync().expect("sync");
    let boundary = log.len();
    log.rotate_sink_below_keeping(boundary, 0).expect("checkpoint");
    for ts in 11..=14u64 {
        log.append(of(3, Kind::NODE, ts, false), vec![3, ts as u8]);
    }
    log.sync().expect("sync");
    let three = |log: &CommitLog| -> Vec<(u64, u64)> {
        log.range_of(Realm(3), Namespace(1), 0, u64::MAX, usize::MAX, false)
            .iter()
            .map(|e| (e.seq, e.header.commit_ts))
            .collect()
    };
    let before = three(&log);
    assert_eq!(before.len(), 4, "the premise: tenant 3 wrote after the window");
    let installed = rewrite(&mut log, kept);
    assert!(installed.dropped > 0, "the premise: the rewrite dropped records");
    assert_eq!(three(&log), before, "a tenant the window never held lost records or their numbers");
    assert!(intact(&log), "{:?}", log.verify());
    let _ = std::fs::remove_dir_all(&dir);
}
