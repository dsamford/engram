//! A history purge's rewrite of a whole-history log (remediation plan L10):
//! the records it is told to keep, and only those, numbered and chained
//! again, each commit still whole, its beacons made again over the new chain,
//! and the log it replaces untouched until the swap.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_key::{Kind, Namespace, Partition, Realm};
use engram_log::{BeaconKind, BeaconMac, ChainVerify, CommitLog, Entry, Op, RoutingHeader, Wal, WalAnchor};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-log-rewrite-{tag}-{}-{}",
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

/// A log on a file at `path`, writing beacons, holding `commits` — each a
/// commit's payloads, at timestamps 1, 2, … — each made durable as it lands.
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

/// Rewrite `log` keeping the records `keep` says, every record read back
/// from its file — as a purge reads the bulk — and installed: the new length.
fn rewrite(log: &mut CommitLog, path: &Path, floor: u64, keep: &dyn Fn(&Entry) -> bool) -> u64 {
    log.flush_sink().expect("flush");
    let mut rw = log.begin_rewrite(floor).expect("begin");
    let head = Wal::read_records(path, log.len(), &mut |e| {
        let k = keep(&e);
        rw.offer(&e, k)
    })
    .expect("read the log back");
    assert_eq!(head, log.head(), "the file's chain ends where the log's does");
    log.install_rewrite(rw).expect("install")
}

fn payloads(entries: &[Entry]) -> Vec<String> {
    entries
        .iter()
        .filter(|e| !engram_log::is_beacon(&e.header))
        .map(|e| String::from_utf8(e.payload.clone()).expect("utf8"))
        .collect()
}

fn named(e: &Entry, names: &[&str]) -> bool {
    names.iter().any(|n| e.payload == n.as_bytes())
}

#[test]
fn a_rewrite_keeps_what_it_is_told_numbers_it_again_and_closes_each_commit() {
    let d = Dir::new("keeps");
    let path = d.wal();
    let mut log = log_of(&path, &[&["a1", "a2", "a3"], &["b1"], &["c1", "c2"]]);
    let before = log.len();
    // The last record of A goes, so a2 must close it; B goes whole; C loses
    // its first record.
    let len = rewrite(&mut log, &path, 2, &|e| !named(e, &["a3", "b1", "c1"]));

    let (anchor, entries) = Wal::read(&path).expect("read the rewritten log");
    assert_eq!(anchor, WalAnchor::genesis(), "a whole history still, from genesis");
    assert_eq!(payloads(&entries), vec!["a1", "a2", "c2"]);
    let by = |p: &str| entries.iter().find(|e| e.payload == p.as_bytes()).expect("kept");
    assert!(by("a1").header.continues, "a1 is still followed by its commit's a2");
    assert!(!by("a2").header.continues, "a2 closes commit A now that a3 is gone");
    assert!(!by("c2").header.continues);
    assert_eq!(engram_log::complete_prefix(&entries), entries.len(), "no commit reads as one a crash cut short");
    assert!(matches!(CommitLog::verify_entries(&entries), ChainVerify::Intact { .. }), "it chains from genesis");
    let walk = engram_log::walk_beacons(&engram_log::VerifiedRun::verify(WalAnchor::genesis(), &entries).expect("it chains"), &*mac()).expect("its beacons authenticate");
    assert_eq!(walk.covered, entries.len(), "a beacon covers every record of it");
    assert_eq!(walk.adopted, 0);
    assert!(
        !entries.iter().any(|e| named(e, &["a3", "b1", "c1"])),
        "a dropped record is still in the file"
    );
    assert!(len < before, "the log is shorter: {len} of {before}");
    assert_eq!(len, entries.len() as u64, "the log is the file it wrote");
    assert_eq!(log.head(), entries.last().expect("records").hash);

    // Its header says the floor, at the format that carries one.
    assert_eq!(Wal::read_history_floor(&path), Some(2));
    assert_eq!(log.history_floor(), 2);
    let bytes = std::fs::read(&path).expect("bytes");
    assert_eq!(bytes[8..12], engram_log::WAL_FORMAT_VERSION_FLOORED.to_be_bytes());

    // The log appends to the rewritten file, in its numbering.
    log.append(header(9, false), b"after".to_vec());
    log.sync().expect("sync after the rewrite");
    drop(log);
    let (entries, wal) = Wal::open(&path).expect("reopen");
    assert_eq!(payloads(&entries), vec!["a1", "a2", "c2", "after"]);
    assert!(matches!(CommitLog::verify_entries(&entries), ChainVerify::Intact { .. }));
    assert_eq!(wal.history_floor(), 2, "an open for writing keeps the floor");
    drop(wal);
    let bytes = std::fs::read(&path).expect("bytes");
    assert_eq!(bytes[8..12], engram_log::WAL_FORMAT_VERSION_FLOORED.to_be_bytes(), "never stamped lower");
}

/// An opt-in's adoption beacon covers the records that may hold a value in
/// the clear: the rewrite writes it again over the records kept before it,
/// and none after.
#[test]
fn a_rewrite_writes_the_adoption_beacon_again_over_the_records_kept_before_it() {
    let d = Dir::new("adoption");
    let path = d.wal();
    let (_, wal) = Wal::open(&path).expect("open");
    let mut log = CommitLog::new();
    log.attach_sink(wal);
    log.append(header(1, false), b"r0".to_vec());
    log.append(header(2, false), b"r1".to_vec());
    log.set_beacons(mac());
    log.append_beacon(BeaconKind::Adoption);
    log.sync_now().expect("sync");
    log.append(header(3, false), b"r2".to_vec());
    log.append(header(4, false), b"r3".to_vec());
    log.sync().expect("sync");
    rewrite(&mut log, &path, 0, &|e| !named(e, &["r0", "r3"]));

    let (_, entries) = Wal::read(&path).expect("read");
    assert_eq!(payloads(&entries), vec!["r1", "r2"]);
    let walk = engram_log::walk_beacons(&engram_log::VerifiedRun::verify(WalAnchor::genesis(), &entries).expect("it chains"), &*mac()).expect("authentic");
    let r1 = entries.iter().position(|e| e.payload == b"r1").expect("r1");
    let r2 = entries.iter().position(|e| e.payload == b"r2").expect("r2");
    assert!(walk.adopted > r1, "the record adopted before the rewrite is adopted after it");
    assert!(walk.adopted <= r2, "a record written after the adoption is adopted by the rewrite");
    assert_eq!(walk.covered, entries.len());
    assert_eq!(Wal::read_history_floor(&path), Some(0), "no floor asked, none said");
    assert_eq!(std::fs::read(&path).expect("bytes")[8..12], engram_log::WAL_FORMAT_VERSION.to_be_bytes());
}

/// Until the swap the log is untouched: a rewrite given up removes its
/// successor and leaves every byte of the log, and a successor a crash left
/// beside the log is read by nothing and written over by the next rewrite.
#[test]
fn a_rewrite_given_up_or_cut_short_leaves_the_log_as_it_was() {
    let d = Dir::new("given-up");
    let path = d.wal();
    let mut log = log_of(&path, &[&["a1"], &["b1"]]);
    log.flush_sink().expect("flush");
    let before = std::fs::read(&path).expect("bytes");
    let mut rw = log.begin_rewrite(5).expect("begin");
    Wal::read_records(&path, log.len(), &mut |e| rw.offer(&e, false)).expect("read");
    rw.abandon();
    assert_eq!(std::fs::read(&path).expect("bytes"), before, "a rewrite given up changed the log");
    assert!(!path.with_extension("wal.rewriting").exists(), "its successor is still beside the log");

    // Offered fewer records than the log holds: refused, the log untouched.
    let mut rw = log.begin_rewrite(5).expect("begin");
    Wal::read_records(&path, 1, &mut |e| rw.offer(&e, true)).expect("read one");
    assert!(log.install_rewrite(rw).is_err(), "a rewrite missing records was installed");
    assert_eq!(std::fs::read(&path).expect("bytes"), before);
    assert_eq!(Wal::read_history_floor(&path), Some(0));

    // A successor a crash left: nothing reads it, and the next rewrite
    // writes over it.
    std::fs::write(path.with_extension("wal.rewriting"), b"what a crash left").expect("plant");
    let len = rewrite(&mut log, &path, 0, &|e| !named(e, &["a1"]));
    let (_, entries) = Wal::read(&path).expect("read");
    assert_eq!(payloads(&entries), vec!["b1"]);
    assert_eq!(len, entries.len() as u64);
}

/// A file that is not the log it is read for — a record changed after it was
/// written — is refused by the read a purge's rewrite starts from, so the
/// rewrite never puts a forged record under a beacon of its own.
#[test]
fn a_changed_record_refuses_the_read_a_rewrite_starts_from() {
    let d = Dir::new("changed");
    let path = d.wal();
    let mut log = log_of(&path, &[&["original"], &["next"]]);
    log.flush_sink().expect("flush");
    let mut bytes = std::fs::read(&path).expect("bytes");
    let at = bytes.windows(8).position(|w| w == b"original").expect("the payload");
    bytes[at] = b'X';
    std::fs::write(&path, &bytes).expect("change it");
    let mut offered = 0;
    let read = Wal::read_records(&path, log.len(), &mut |_| {
        offered += 1;
        Ok(())
    });
    assert!(matches!(read, Err(engram_log::WalError::Broken { .. })), "{read:?}");
    assert!(offered <= 1, "records after the changed one were handed on: {offered}");
    // And one that ends before the records asked for.
    let read = Wal::read_records(&path, log.len() + 5, &mut |_| Ok(()));
    assert!(read.is_err());
}

/// A format newer than the floored one is refused by name.
#[test]
fn a_log_of_a_newer_format_than_the_floored_one_is_refused() {
    let d = Dir::new("future");
    let path = d.wal();
    drop(log_of(&path, &[&["a1"]]));
    let mut bytes = std::fs::read(&path).expect("bytes");
    bytes[8..12].copy_from_slice(&(engram_log::WAL_FORMAT_VERSION_FLOORED + 1).to_be_bytes());
    std::fs::write(&path, &bytes).expect("write");
    match Wal::open(&path) {
        Err(engram_log::WalError::FutureFormat { supported, .. }) => {
            assert_eq!(supported, engram_log::WAL_FORMAT_VERSION_FLOORED)
        }
        other => panic!("a newer format opened: {:?}", other.map(|(e, _)| e.len())),
    }
}
