//! A log walked rather than read ([`Wal::walk_heads`]): each record's place,
//! header and first payload bytes, in order, with none of them held — for a
//! question a record's form answers, asked of a log its open reads and
//! verifies next anyway.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::path::{Path, PathBuf};

use engram_key::{Kind, Namespace, Partition, Realm};
use engram_log::{CommitLog, Op, RoutingHeader, Wal, WalError};

fn header(ts: u64, kind: Kind) -> RoutingHeader {
    RoutingHeader {
        realm: Realm(1),
        namespace: Namespace(1),
        kind,
        partition: Partition(0),
        op: Op::Put,
        commit_ts: ts,
        continues: false,
    }
}

fn tmp(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-walk-{tag}-{}.wal", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// Payloads of every length a walk must step over: empty, shorter than the
/// head it asks for, ordinary, and larger than the buffer it reads through.
fn payloads() -> Vec<Vec<u8>> {
    vec![
        Vec::new(),
        vec![1, 2],
        (0..100u8).collect(),
        vec![7; 300 << 10],
        (0..40u8).rev().collect(),
        vec![9; 4],
    ]
}

/// The payloads written as records, synced, the third one of another kind.
fn written(path: &Path) -> Vec<Vec<u8>> {
    let (_, wal) = Wal::open(path).expect("open");
    let mut log = CommitLog::new();
    log.attach_sink(wal);
    let ps = payloads();
    for (i, p) in ps.iter().enumerate() {
        let kind = if i == 2 { Kind::LOG_BEACON } else { Kind::NODE };
        log.append(header(i as u64, kind), p.clone());
    }
    log.sync().expect("sync");
    ps
}

/// Every record the walk visits, as `(seq, header, payload length, head)`.
fn walked(path: &Path, head: usize) -> Vec<(u64, RoutingHeader, usize, Vec<u8>)> {
    let mut seen = Vec::new();
    let none: Option<()> = Wal::walk_heads(path, head, |r| {
        seen.push((r.seq, r.header, r.payload_len, r.payload_head.to_vec()));
        None
    })
    .expect("walk");
    assert!(none.is_none());
    seen
}

#[test]
fn a_walk_visits_every_record_a_read_returns_and_stops_at_the_space_past_the_end() {
    let path = tmp("every");
    let ps = written(&path);
    let (_, entries) = Wal::read(&path).expect("read");
    assert_eq!(entries.len(), ps.len(), "the control: a read returns every record");
    let len = std::fs::metadata(&path).expect("meta").len();
    let logical = Wal::logical_len(&path).expect("a log");
    assert!(len > logical, "the file runs on in zero-filled space the walk must stop at");

    let seen = walked(&path, 4);
    assert_eq!(seen.len(), entries.len(), "one visit per record, and none past the last");
    for (e, (seq, h, plen, first)) in entries.iter().zip(&seen) {
        assert_eq!((*seq, *h, *plen), (e.seq, e.header, e.payload.len()), "record {}", e.seq);
        assert_eq!(first.as_slice(), &e.payload[..e.payload.len().min(4)], "record {}'s first bytes", e.seq);
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn the_first_answer_ends_the_walk() {
    let path = tmp("answer");
    written(&path);
    let mut visits = 0;
    let found = Wal::walk_heads(&path, 0, |r| {
        visits += 1;
        (r.header.kind == Kind::LOG_BEACON).then_some(r.seq)
    })
    .expect("walk");
    assert_eq!(found, Some(2));
    assert_eq!(visits, 3, "nothing after the answer is read");
    let _ = std::fs::remove_file(&path);
}

/// The walk checks no hash — a read is the read that verifies the chain —
/// so a payload byte flipped mid-log does not end it. It ends where the file
/// stops holding records: a record cut short, as a crash mid-append leaves
/// one, and an empty file is no log.
#[test]
fn a_walk_ends_at_a_record_cut_short_and_checks_no_hash() {
    let path = tmp("torn");
    written(&path);
    let rec = |plen: usize| 8 + engram_log::HEADER_LEN + 4 + plen + 32;
    let ps = payloads();
    let at: Vec<usize> = ps
        .iter()
        .scan(engram_log::WAL_HEADER_LEN, |off, p| {
            let here = *off;
            *off += rec(p.len());
            Some(here)
        })
        .collect();
    let mut bytes = std::fs::read(&path).expect("read");
    bytes[at[2] + 8 + engram_log::HEADER_LEN + 4 + 10] ^= 1;
    std::fs::write(&path, &bytes).expect("flip");
    assert_eq!(Wal::read(&path).expect("read").1.len(), 2, "the control: a read stops at the flip");
    assert_eq!(walked(&path, 4).len(), ps.len(), "the walk reads past it");

    // Cut inside the fifth record's payload.
    bytes.truncate(at[4] + 8 + engram_log::HEADER_LEN + 4 + 3);
    std::fs::write(&path, &bytes).expect("cut");
    assert_eq!(walked(&path, 4).iter().map(|r| r.0).collect::<Vec<_>>(), vec![0, 1, 2, 3]);

    std::fs::write(&path, b"").expect("emptied");
    assert!(matches!(Wal::walk_heads(&path, 4, |_| Some(())), Err(WalError::ShortHeader { len: 0 })));
    let _ = std::fs::remove_file(&path);
}
