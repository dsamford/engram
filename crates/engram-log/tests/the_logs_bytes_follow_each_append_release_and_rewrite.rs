//! What the commit log holds in memory, counted where a reader outside its
//! lock can read it ([`engram_log::LogBytes`], unit B): each append adds its
//! entry, each release below a boundary moves exactly the dropped entries'
//! bytes from held to released, and each rewrite — of the window held in
//! memory alone, or of the whole log through its file — leaves held at what
//! the log then holds and adds what it let go of to released.
//!
//! The expected figures are derived here by hand, one allocation at a time,
//! from the types: an entry is its own `size_of` (asserted below, so a change
//! to the entry's layout fails here first), its payload's buffer (each payload
//! below is built at exactly its length, and a rewrite moves or reads back a
//! payload at exactly its length), and its sequence number in its tenant's
//! index, one `u64`. Nothing here calls the measure's own helper. What the
//! allocator rounds each allocation up to is outside these figures; the pod's
//! growth probe measures that.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use engram_key::{Kind, Namespace, Partition, Realm};
use engram_log::{CommitLog, Entry, Op, RoutingHeader, Wal};

// The layout the hand figures rest on.
const _: () = assert!(std::mem::size_of::<RoutingHeader>() == 24);
const _: () = assert!(std::mem::size_of::<Entry>() == 88);

/// An entry's own size: its sequence number (8), its routing header (24), its
/// payload's `Vec` (24) and its hash (32).
const ENTRY: u64 = 8 + 24 + 24 + 32;
/// Its sequence number in its tenant's index.
const INDEXED: u64 = 8;

/// What an entry with a payload of `len` bytes holds, by hand.
fn by_hand(len: u64) -> u64 {
    ENTRY + len + INDEXED
}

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

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-log-bytes-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }
    fn wal(&self) -> PathBuf {
        self.0.join("engram.wal")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The five readings, in one tuple for an assert.
fn read(log: &CommitLog) -> (u64, u64, u64, u64, u64) {
    let b = log.bytes();
    (b.appended(), b.released(), b.held(), b.held_entries(), b.len())
}

/// EACH APPEND ADDS ITS ENTRY, AND A RELEASE MOVES EXACTLY WHAT IT DROPS.
/// A handle taken before the first append reads every later change: it is
/// the reader the memory line and the reclaim hold outside the log's lock.
#[test]
fn each_append_adds_its_entry_and_a_release_moves_exactly_what_it_drops() {
    let mut log = CommitLog::new();
    let early = log.bytes();
    assert_eq!(read(&log), (0, 0, 0, 0, 0), "an empty log holds nothing");
    assert!(early.is_empty());

    let lens = [0u64, 1, 100, 4096];
    for (i, &len) in lens.iter().enumerate() {
        let payload = vec![7u8; len as usize];
        assert_eq!(payload.capacity() as u64, len, "the premise: a payload built at exactly its length");
        log.append(header(i as u64 + 1), payload);
    }
    let each: Vec<u64> = lens.iter().map(|&l| by_hand(l)).collect();
    let all: u64 = each.iter().sum();
    assert_eq!(all, 4 * 96 + 4197, "the hand figure itself");
    assert_eq!(read(&log), (all, 0, all, 4, 4), "four appends, nothing released");
    assert_eq!(
        (early.appended(), early.held(), early.len()),
        (all, all, 4),
        "a handle taken before the appends reads them"
    );

    // A release below the third entry drops the first two, and only their
    // bytes move.
    let dropped = log.truncate_below(2);
    assert_eq!(dropped, 2, "the premise: two entries released");
    let gone = each[0] + each[1];
    assert_eq!(read(&log), (all, gone, all - gone, 2, 4), "released by exactly the dropped entries");

    // An append moves appended and held, never released.
    log.append(header(5), vec![1u8; 10]);
    let fifth = by_hand(10);
    assert_eq!(read(&log), (all + fifth, gone, all - gone + fifth, 3, 5));

    // A release at or below what is already gone moves nothing.
    assert_eq!(log.truncate_below(2), 0);
    assert_eq!(read(&log), (all + fifth, gone, all - gone + fifth, 3, 5), "a repeated release moved a figure");

    // Released to the end: held is nothing, and released is all appended.
    log.truncate_below(log.len());
    assert_eq!(read(&log), (all + fifth, all + fifth, 0, 0, 5), "everything appended was released");
}

/// A REWRITE OF THE WINDOW HELD IN MEMORY LEAVES HELD AT WHAT IT KEPT. The
/// rewrite moves each kept payload into its new entry, so each kept entry
/// still holds what it did; what it dropped is released, and the log's
/// length and what was appended do not move.
#[test]
fn a_window_rewrite_leaves_held_at_what_it_kept_and_releases_what_it_dropped() {
    let mut log = CommitLog::new();
    // Fifteen two-byte payloads; the rewrite keeps the odd timestamps.
    for ts in 1..=15u64 {
        log.append(header(ts), vec![1, ts as u8]);
    }
    let one = by_hand(2);
    assert_eq!(read(&log), (15 * one, 0, 15 * one, 15, 15));

    let mut rw = log.begin_window_rewrite().expect("a window");
    let window: Vec<Entry> = log.range(rw.next_due(), rw.upto()).to_vec();
    assert_eq!(window.len(), 15, "the premise: the whole log is the window");
    for e in &window {
        rw.offer(e, e.header.commit_ts % 2 == 1, Some(e.header.commit_ts)).expect("offered in order");
    }
    rw.finish().expect("finished");
    let installed = log.install_window_rewrite(rw).expect("installed");
    assert_eq!((installed.kept, installed.dropped), (8, 7), "the premise: eight kept, seven dropped");
    assert_eq!(read(&log), (15 * one, 7 * one, 8 * one, 8, 15), "held what it kept; released what it dropped");

    // The log goes on from there: an append and a release count as before.
    log.append(header(16), vec![1, 16]);
    assert_eq!(read(&log), (16 * one, 7 * one, 9 * one, 9, 16));
    log.truncate_below(log.first_seq() + 3);
    assert_eq!(read(&log), (16 * one, 10 * one, 6 * one, 6, 16), "a release after a rewrite");
}

/// A REWRITE OF THE WHOLE LOG THROUGH ITS FILE LEAVES HELD AT WHAT IT READ
/// BACK. Each kept record is read back from the file at exactly its length,
/// numbered again from the file's first; the log's length is then what it
/// kept, and what it dropped is released.
#[test]
fn a_whole_rewrite_leaves_held_at_what_it_read_back_and_releases_what_it_dropped() {
    let dir = Dir::new("whole");
    let path = dir.wal();
    let mut log = log_on(&path, 10);
    let all: u64 = (1..=10u64).map(by_hand).sum();
    assert_eq!(read(&log), (all, 0, all, 10, 10));

    // Keep the records whose payload is at least six bytes long.
    log.flush_sink().expect("flush");
    let mut rw = log.begin_rewrite(0).expect("begin");
    Wal::read_records(&path, log.len(), &mut |e| {
        let keep = e.payload.len() >= 6;
        rw.offer(&e, keep)
    })
    .expect("read the log back");
    let len = log.install_rewrite(rw).expect("install");
    assert_eq!(len, 5, "the premise: five records kept, numbered again");
    let kept: u64 = (6..=10u64).map(by_hand).sum();
    assert_eq!(read(&log), (all, all - kept, kept, 5, 5), "held what it read back; released the rest");

    // An append after it counts on.
    log.append(header(11), vec![3u8; 11]);
    assert_eq!(read(&log), (all + by_hand(11), all - kept, kept + by_hand(11), 6, 6));
}

/// A log on a file at `path` holding `n` records, the `i`th (from 1) a
/// payload of `i` bytes, made durable.
fn log_on(path: &Path, n: u64) -> CommitLog {
    let (_, wal) = Wal::open(path).expect("open");
    let mut log = CommitLog::new();
    log.attach_sink(wal);
    for i in 1..=n {
        log.append(header(i), vec![i as u8; i as usize]);
    }
    log.sync().expect("sync");
    log
}
