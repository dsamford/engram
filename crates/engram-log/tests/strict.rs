//! The strict open — the audit chain's — beside the data log's lenient one.
//!
//! The data log reads everything after its last valid record as a torn tail
//! and truncates it: every record lost that way was never acknowledged. The
//! strict open may discard only the two shapes a crash mid-append leaves —
//! zero-fill, or one incomplete record at the end — and refuses anything
//! else, before it writes a byte.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::path::{Path, PathBuf};

use engram_key::{Kind, Namespace, Partition, Realm};
use engram_log::{CommitLog, Op, RoutingHeader, Wal, WalError, WalTail};

fn header(ts: u64) -> RoutingHeader {
    RoutingHeader {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(0),
        op: Op::Put,
        commit_ts: ts,
        continues: false,
    }
}

fn tmp(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-strict-{tag}-{}.wal", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// Six 20-byte records, synced; returns the offset of each.
fn six_records(path: &Path) -> Vec<usize> {
    let (_, wal) = Wal::open(path).expect("open");
    let mut log = CommitLog::new();
    log.attach_sink(wal);
    for i in 0..6u64 {
        log.append(header(i), vec![i as u8; 20]);
    }
    log.sync().expect("sync");
    let rec = 8 + engram_log::HEADER_LEN + 4 + 20 + 32;
    (0..6).map(|i| engram_log::WAL_HEADER_LEN + i * rec).collect()
}

#[test]
fn a_mid_log_mismatch_refuses_a_strict_open_and_the_data_log_still_truncates_it() {
    let path = tmp("flip");
    let at = six_records(&path);
    let mut bytes = std::fs::read(&path).expect("read");
    bytes[at[2] + 8 + engram_log::HEADER_LEN + 4 + 3] ^= 1;
    std::fs::write(&path, &bytes).expect("flip");

    let scan = Wal::scan_file(&path).expect("scan");
    assert_eq!(scan.entries.len(), 2);
    assert_eq!(
        scan.tail,
        WalTail::Broken {
            seq: 2,
            offset: at[2] as u64
        }
    );
    match Wal::open_strict(&path) {
        Err(WalError::Broken { seq: 2, offset }) => assert_eq!(offset, at[2] as u64),
        other => panic!("a strict open took a mid-log flip: {:?}", other.map(|(_, e, _)| e.len())),
    }
    assert!(std::fs::read(&path).expect("read") == bytes, "the refused open changed the file");

    // The data log's recovery is unchanged: it keeps the valid prefix.
    let (entries, _) = Wal::open(&path).expect("the data log opens");
    assert_eq!(entries.len(), 2);
    let _ = std::fs::remove_file(&path);
}

/// A strict open refuses a file before writing a byte of it — its format
/// version included (the rev 275 review). An older file's version used to be
/// re-stamped before the classification, so a refused evidence file came
/// back modified.
#[test]
fn a_refused_strict_open_leaves_an_older_file_exactly_as_it_was() {
    let path = tmp("v1");
    let at = six_records(&path);
    let mut bytes = std::fs::read(&path).expect("read");
    bytes[8..12].copy_from_slice(&1u32.to_be_bytes());
    bytes[at[2] + 8 + engram_log::HEADER_LEN + 4 + 3] ^= 1;
    std::fs::write(&path, &bytes).expect("an older, broken file");
    assert!(matches!(Wal::open_strict(&path), Err(WalError::Broken { seq: 2, .. })));
    assert!(std::fs::read(&path).expect("read") == bytes, "the refused open changed the file");
    // An open that succeeds stamps the version it may now hold.
    let (entries, _) = Wal::open(&path).expect("the data log opens");
    assert_eq!(entries.len(), 2);
    let after = std::fs::read(&path).expect("read");
    assert_eq!(after[8..12], engram_log::WAL_FORMAT_VERSION.to_be_bytes());
    let _ = std::fs::remove_file(&path);
}

/// A positive guard, not a failing-first test: the one shape a crash
/// mid-append leaves — the start of a record, its unwritten end still
/// zero-fill — is discarded, as the lenient open always discarded it. It
/// guards the recovery the strict open must keep while it refuses more, so it
/// holds before any change to what the strict open refuses and after.
#[test]
fn a_torn_final_record_in_the_zero_filled_space_is_discarded_by_a_strict_open() {
    let path = tmp("torn");
    let at = six_records(&path);
    // Record 5 reached the disk only as far as its first 40 bytes.
    let mut bytes = std::fs::read(&path).expect("read");
    for b in &mut bytes[at[5] + 40..at[5] + 8 + engram_log::HEADER_LEN + 4 + 20 + 32] {
        *b = 0;
    }
    std::fs::write(&path, &bytes).expect("tear");
    assert!(matches!(Wal::scan_file(&path).expect("scan").tail, WalTail::Torn { bytes: 86 }));
    let (_, entries, _) = Wal::open_strict(&path).expect("a torn final record opens");
    assert_eq!(entries.len(), 5);
    let _ = std::fs::remove_file(&path);
}

/// The LAST record is complete — written to its last byte — and fails its
/// check: one bit of its payload flipped after it was acknowledged. A crash
/// leaves the unwritten end of a torn record as zero-fill, or cuts it at the
/// end of the file; a record written to its last byte is damage, not a tear,
/// and discarding it would delete an acknowledged record.
#[test]
fn a_complete_final_record_that_fails_its_check_refuses_a_strict_open() {
    let path = tmp("last-flip");
    let at = six_records(&path);
    let mut bytes = std::fs::read(&path).expect("read");
    bytes[at[5] + 8 + engram_log::HEADER_LEN + 4 + 3] ^= 1;
    std::fs::write(&path, &bytes).expect("flip");
    assert_eq!(
        Wal::scan_file(&path).expect("scan").tail,
        WalTail::Broken {
            seq: 5,
            offset: at[5] as u64
        },
        "a complete final record that fails was read as a torn one"
    );
    match Wal::open_strict(&path) {
        Err(WalError::Broken { seq: 5, offset }) => assert_eq!(offset, at[5] as u64),
        other => panic!("a strict open discarded a complete final record: {:?}", other.map(|(_, e, _)| e.len())),
    }
    assert!(std::fs::read(&path).expect("read") == bytes, "the refused open changed the file");
    let _ = std::fs::remove_file(&path);
}

/// The last record's length field is as damageable as its payload. Flipped so
/// the record seems to run on into the zero-fill after it, or past the end of
/// the file, a complete record would read as a torn one. What it holds before
/// the zero-fill is a whole record that chains — so it was written in full,
/// and its length is what was damaged.
#[test]
fn a_final_record_whose_length_was_flipped_refuses_a_strict_open() {
    let len_at = |at: &[usize]| at[5] + 8 + engram_log::HEADER_LEN;
    // The low byte (20 → 84: into the zero-fill) and the high byte (past the
    // end of the file).
    for (tag, byte, bit) in [("into-zero-fill", 3usize, 0x40u8), ("past-the-end", 0, 0x40)] {
        let path = tmp(&format!("last-len-{tag}"));
        let at = six_records(&path);
        let mut bytes = std::fs::read(&path).expect("read");
        bytes[len_at(&at) + byte] ^= bit;
        std::fs::write(&path, &bytes).expect("flip");
        assert!(
            matches!(Wal::scan_file(&path).expect("scan").tail, WalTail::Broken { seq: 5, .. }),
            "{tag}: a final record with a flipped length was read as a torn one"
        );
        assert!(
            matches!(Wal::open_strict(&path), Err(WalError::Broken { seq: 5, .. })),
            "{tag}: a strict open discarded a complete final record"
        );
        assert!(std::fs::read(&path).expect("read") == bytes, "{tag}: the refused open changed the file");
        let _ = std::fs::remove_file(&path);
    }
}
