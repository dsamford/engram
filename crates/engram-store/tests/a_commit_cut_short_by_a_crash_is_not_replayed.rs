#![allow(non_snake_case)]
//! A multi-write commit reaches the WAL one record at a time, and only its
//! fsync makes the records durable TOGETHER. A crash between two of its
//! appends can leave a chain-valid PREFIX of the commit on disk — the write
//! buffer flushed when it filled and the process was killed, or the disk kept
//! some pages and not others — and that prefix was never acknowledged.
//!
//! A prefix of a chain is itself a valid chain, so the hash cannot catch it.
//! Each record therefore says whether more of its commit follow it (the op
//! byte's `continues` bit), and recovery drops a trailing commit whose last
//! surviving record says so — whole, exactly as it drops a torn record. A
//! transaction is all or nothing across a crash, not only in memory.

use std::path::{Path, PathBuf};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_log::{HEADER_LEN, WAL_FORMAT_VERSION, WAL_HEADER_LEN, Wal};
use engram_store::{Store, StoredValue};

fn prefix() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

struct TmpWal(PathBuf);

impl TmpWal {
    fn new(tag: &str) -> Self {
        let mut p = std::env::temp_dir();
        p.push(format!("engram-cut-commit-{tag}-{}.wal", std::process::id()));
        let _ = std::fs::remove_file(&p);
        TmpWal(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpWal {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Where each record starts, read from the file: `[seq:8][header:22]
/// [payload_len:4][payload][hash:32]`, ending at the zero-filled space.
fn record_starts(buf: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut off = WAL_HEADER_LEN;
    while off + 8 + HEADER_LEN + 4 <= buf.len() && buf[off + 8 + 13] != 0 {
        out.push(off);
        let at = off + 8 + HEADER_LEN;
        let plen = u32::from_be_bytes(buf[at..at + 4].try_into().expect("4")) as usize;
        off = at + 4 + plen + 32;
    }
    out
}

/// One autocommit write, then one three-write transaction, on a durable WAL.
fn write_pre_and_a_three_write_commit(path: &Path) {
    let s = Store::open_wal(path).expect("open");
    s.put(&prefix(), b"pre", StoredValue::Plain(vec![1])).expect("pre");
    let mut t = s.begin();
    for k in [b"a", b"b", b"c"] {
        t.put(&prefix(), k, StoredValue::Plain(vec![2])).expect("put");
    }
    t.commit().expect("commit");
}

fn get(s: &Store, k: &[u8]) -> Option<Vec<u8>> {
    s.get(&prefix(), k)
}

#[test]
fn every_record_of_a_commit_but_its_last_says_more_follow() {
    let wal = TmpWal::new("flags");
    write_pre_and_a_three_write_commit(wal.path());
    let (_, entries) = Wal::read(wal.path()).expect("read");
    let flags: Vec<bool> = entries.iter().map(|e| e.header.continues).collect();
    assert_eq!(flags, [false, true, true, false]);
    // The three share one timestamp: they are one commit.
    assert_eq!(entries[1].header.commit_ts, entries[3].header.commit_ts);
    // And a complete commit is replayed whole.
    let s = Store::open_wal(wal.path()).expect("reopen");
    for k in [&b"pre"[..], b"a", b"b", b"c"] {
        assert!(get(&s, k).is_some(), "{:?}", String::from_utf8_lossy(k));
    }
}

#[test]
fn a_commit_cut_after_its_first_record_is_dropped_whole() {
    for keep in 1..=2 {
        let wal = TmpWal::new(&format!("cut{keep}"));
        write_pre_and_a_three_write_commit(wal.path());
        // The crash: the disk kept `pre` and `keep` of the commit's three
        // records, and not the rest — zeroes, as unsynced space reads.
        let mut buf = std::fs::read(wal.path()).expect("read");
        let starts = record_starts(&buf);
        assert_eq!(starts.len(), 4);
        let cut = starts[1 + keep];
        buf[cut..].fill(0);
        std::fs::write(wal.path(), &buf).expect("write");
        // The surviving prefix IS a valid chain: nothing but the flag says
        // it is half a commit.
        let (_, entries) = Wal::read(wal.path()).expect("read");
        assert_eq!(entries.len(), 1, "keep {keep}: read drops the cut commit");

        let s = Store::open_wal(wal.path()).expect("reopen");
        assert_eq!(get(&s, b"pre"), Some(vec![1]));
        for k in [b"a", b"b", b"c"] {
            assert_eq!(get(&s, k), None, "keep {keep}: none of the cut commit survives");
        }
        // The cut records are TRUNCATED, not left behind the next append to
        // come back after another crash.
        s.put(&prefix(), b"post", StoredValue::Plain(vec![3])).expect("post");
        drop(s);
        let s = Store::open_wal(wal.path()).expect("reopen again");
        assert_eq!(get(&s, b"post"), Some(vec![3]));
        assert_eq!(get(&s, b"a"), None);
        let (_, entries) = Wal::read(wal.path()).expect("read");
        assert_eq!(entries.len(), 2);
    }
}

#[test]
fn recovery_from_entries_drops_a_trailing_cut_commit_too() {
    let wal = TmpWal::new("entries");
    write_pre_and_a_three_write_commit(wal.path());
    let (_, entries) = Wal::read(wal.path()).expect("read");
    // A log tail that ends inside a commit — what a crash between two of its
    // appends leaves in a shipped or copied log.
    let r = Store::recover(&entries[..3]).expect("recovers");
    assert_eq!(r.get(&prefix(), b"pre"), Some(vec![1]));
    assert_eq!(r.get(&prefix(), b"a"), None);
    assert_eq!(r.get(&prefix(), b"b"), None);
    let r = Store::recover(&entries).expect("recovers");
    assert_eq!(r.get(&prefix(), b"c"), Some(vec![2]));
}

#[test]
fn a_replica_shows_a_commit_only_once_its_last_record_is_applied() {
    let wal = TmpWal::new("replica");
    write_pre_and_a_three_write_commit(wal.path());
    let (_, entries) = Wal::read(wal.path()).expect("read");
    let r = Store::new();
    for e in &entries[..3] {
        r.apply_replicated(e).expect("apply");
    }
    assert_eq!(r.get(&prefix(), b"pre"), Some(vec![1]));
    assert_eq!(r.get(&prefix(), b"a"), None, "half a commit is not visible");
    r.apply_replicated(&entries[3]).expect("apply");
    for k in [b"a", b"b", b"c"] {
        assert_eq!(r.get(&prefix(), k), Some(vec![2]));
    }
}

#[test]
fn a_version_1_wal_is_read_as_before_and_upgraded_when_opened_for_writing() {
    let wal = TmpWal::new("v1");
    {
        let s = Store::open_wal(wal.path()).expect("open");
        s.put(&prefix(), b"old", StoredValue::Plain(vec![7])).expect("put");
    }
    // Written by a build that predates the bit.
    let mut buf = std::fs::read(wal.path()).expect("read");
    buf[8..12].copy_from_slice(&1u32.to_be_bytes());
    std::fs::write(wal.path(), &buf).expect("write");
    let (_, entries) = Wal::read(wal.path()).expect("a version-1 file reads");
    assert_eq!(entries.len(), 1);
    // Read-only access leaves it as it was.
    assert_eq!(std::fs::read(wal.path()).expect("read")[8..12], 1u32.to_be_bytes());

    let s = Store::open_wal(wal.path()).expect("opens");
    assert_eq!(get(&s, b"old"), Some(vec![7]));
    drop(s);
    // Opened for writing, it may now carry continued records, so it says
    // so: a build that predates the bit refuses it by version rather than
    // reading a continued record as a torn tail and truncating there.
    assert_eq!(WAL_FORMAT_VERSION, 2);
    assert_eq!(
        std::fs::read(wal.path()).expect("read")[8..12],
        WAL_FORMAT_VERSION.to_be_bytes()
    );
}
