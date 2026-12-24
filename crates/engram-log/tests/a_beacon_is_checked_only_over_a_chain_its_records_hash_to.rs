//! A log's beacons are checked only over the chain its records hash to
//! (ledger L-2045).
//!
//! A beacon's MAC covers the hash of the record before it. `walk_beacons` took
//! that hash from the field the record carries and trusted every caller to
//! have recomputed the chain first, its one guard a doc comment: a record
//! changed under its stored hash had every beacon after it authenticate.
//! It walks only a [`VerifiedRun`] now, which [`VerifiedRun::verify`] builds
//! by recomputing every record's hash from the anchor; a run with a record
//! changed, or one removed, is refused there before any beacon is checked.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_key::{Kind, Namespace, Partition, Realm};
use engram_log::{BeaconKind, BeaconMac, ChainFault, CommitLog, Op, RoutingHeader, VerifiedRun, Wal};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-log-verified-run-{tag}-{}-{}",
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

fn mac() -> BeaconMac {
    Arc::new(|b: &[u8]| *blake3::keyed_hash(&[7; 32], b).as_bytes())
}

fn header(ts: u64, continues: bool) -> RoutingHeader {
    RoutingHeader {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
        op: Op::Put,
        commit_ts: ts,
        continues,
    }
}

/// A log on a file at `path`, writing beacons, holding `commits`, each made
/// durable as it lands, so a beacon follows each.
fn log_of(path: &Path, commits: &[&[&str]]) -> CommitLog {
    let (_, wal) = Wal::open(path).expect("open");
    let mut log = CommitLog::new();
    log.attach_sink(wal);
    log.set_beacons(mac());
    log.append_beacon(BeaconKind::Batch);
    for (i, commit) in commits.iter().enumerate() {
        for (j, p) in commit.iter().enumerate() {
            log.append(header(i as u64 + 1, j + 1 < commit.len()), p.as_bytes().to_vec());
        }
        log.sync().expect("sync");
    }
    log
}

#[test]
fn a_run_with_a_record_changed_under_its_stored_hash_is_refused_before_a_beacon_is_checked() {
    let d = Dir::new("changed");
    let path = d.wal();
    let _log = log_of(&path, &[&["a1", "a2"], &["b1"], &["c1"]]);
    let (anchor, entries) = Wal::read(&path).expect("read the log back");
    let beacons = entries.iter().filter(|e| engram_log::is_beacon(&e.header)).count();
    assert!(beacons >= 3, "a beacon at the start and after each sync: {beacons}");

    // The log as written: its chain recomputes, and every beacon authenticates.
    let run = VerifiedRun::verify(anchor, &entries).expect("an authentic log hashes to its own chain");
    let walk = engram_log::walk_beacons(&run, &*mac()).expect("its beacons authenticate");
    assert_eq!(walk.covered, entries.len(), "the last beacon covers every record");

    // A record's content changed and its stored hash left as written: every
    // beacon after it still authenticates the hash the record before it
    // carries, which is what a walk over carried hashes checked.
    let at = entries.iter().position(|e| e.payload == b"a2").expect("a2");
    let mut changed = entries.clone();
    changed[at].payload = b"x2".to_vec();
    assert_eq!(
        VerifiedRun::verify(anchor, &changed).err(),
        Some(ChainFault::Broken { seq: changed[at].seq }),
        "the changed record is the chain's break"
    );

    // A record removed: the sequence runs on no more.
    let mut removed = entries.clone();
    removed.remove(at);
    assert!(
        matches!(VerifiedRun::verify(anchor, &removed), Err(ChainFault::SequenceGap { .. })),
        "a removed record is a gap"
    );

    // A prefix of a verified run is one, and its beacons reach as far as it
    // goes: up to the beacon before the record changed above.
    let before = run.prefix(at);
    let walk = engram_log::walk_beacons(&before, &*mac()).expect("a prefix's beacons authenticate");
    assert!(walk.covered <= at, "{} of the {at} records before a2", walk.covered);
    assert!(walk.covered >= 1, "the first beacon covers itself");
}
