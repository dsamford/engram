#![allow(clippy::disallowed_methods)]
//! A paged store is backed up while it serves, and restored whole (ledger
//! L-2180).
//!
//! `engram-server backup` refused a paged directory ("stop the server and copy
//! the whole --paged-dir"), so a loaded server and any paged store in production could
//! be backed up only with downtime. A backup is now cut from the running store
//! ([`engram_store::Store::backup_cut`]): its sealed segments, copied verified
//! through their own handles, and its log from the segments' checkpoint
//! boundary to the durable head of the cut. A restore opens the pair as the
//! server opens a paged directory, and answers every read the store answered at
//! the head, history included.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::backup::BackupError;
use engram_server::paged_backup::{
    INCOMPLETE, MANIFEST, PagedBackupOptions, PagedManifest, SEGMENTS, WAL, backup_paged, restore_paged,
    restore_paged_to, restored_wal, verify_paged_backup,
};
use engram_store::paged::BlockCache;
use engram_store::{Store, StoredValue};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// One test at a time: the room test installs a process-wide free-space
/// reader, which every other backup in this binary would read meanwhile.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner())
}

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-pbak-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn px() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn value(i: u64, round: u64) -> Vec<u8> {
    format!("row {i} in round {round}").into_bytes()
}

/// A paged store under `root/store`, its log at `root/wal/engram.wal`.
struct Paged {
    store: Store,
    cache: Arc<BlockCache>,
    dir: PathBuf,
    wal: PathBuf,
}

fn paged(root: &Path) -> Paged {
    let dir = root.join("store");
    let waldir = root.join("wal");
    std::fs::create_dir_all(&dir).expect("store dir");
    std::fs::create_dir_all(&waldir).expect("wal dir");
    let wal = waldir.join("engram.wal");
    let (store, cache) = Store::open_paged_dir_with_wal(&dir, 8 << 20, &wal).expect("open");
    Paged { store, cache, dir, wal }
}

impl Paged {
    /// One round of writes over `keys` ids, then a seal, a spill and the log
    /// checkpointed behind it, as the server's maintenance does. Returns the
    /// clock after the round.
    fn round(&self, round: u64, keys: u64) -> u64 {
        for i in 0..keys {
            if !(i + round).is_multiple_of(3) {
                self.store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(value(i, round))).expect("put");
            }
        }
        self.spill();
        self.store.now_ts()
    }

    fn spill(&self) {
        self.store.seal();
        let (_, below) = self.store.spill_sealed_into_reporting(&self.dir, &self.cache).expect("spill");
        if let Some(below) = below {
            self.store.checkpoint_wal(below).expect("checkpoint");
        }
    }

    fn opts(&self) -> PagedBackupOptions<'_> {
        PagedBackupOptions {
            paged_dir: &self.dir,
            wal_path: &self.wal,
            at_rest: None,
            read_bytes_per_sec: 0,
            after_cut: None,
            stop: None,
        }
    }
}

/// Every key's value at `ts`, from `store`.
fn answers(store: &Store, keys: u64, ts: u64) -> Vec<Option<Vec<u8>>> {
    (0..keys).map(|i| store.get_at(&px(), &i.to_be_bytes(), ts)).collect()
}

fn restored(target: &Path) -> Store {
    let wal = restored_wal(target).expect("wal path");
    Store::open_paged_dir_with_wal(target, 8 << 20, &wal).expect("the restored directory opens").0
}

const KEYS: u64 = 300;

#[test]
fn a_backup_taken_while_the_store_writes_restores_every_answer_at_every_timestamp() {
    let _one = serial();
    let root = Dir::new("history");
    let p = paged(&root.0);
    // Four rounds in segments, history and all, then a round in the log only.
    let stamps: Vec<u64> = (1..=4).map(|r| p.round(r, KEYS)).collect();
    for i in 0..KEYS / 2 {
        p.store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(value(i, 5))).expect("put");
    }
    let head_ts = p.store.now_ts();
    let dest = root.0.join("backup");
    let manifest = backup_paged(&p.store, &dest, &p.opts()).expect("backup");
    assert!(!manifest.segments.is_empty(), "the segments are in the backup");
    assert!(manifest.wal_entries > 0, "the round only in the log is in the backup");
    // Writes after the cut are not.
    for i in 0..KEYS {
        p.store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(value(i, 6))).expect("put after the cut");
    }
    let target = root.0.join("restored");
    let report = restore_paged(&dest, &target, None, None).expect("restore");
    assert_eq!(report.segments, manifest.segments.len());
    let r = restored(&target);
    for &ts in stamps.iter().chain([head_ts].iter()) {
        assert_eq!(answers(&r, KEYS, ts), answers(&p.store, KEYS, ts), "the restore answers as the store did at {ts}");
    }
    assert_eq!(
        answers(&r, KEYS, u64::MAX),
        answers(&p.store, KEYS, head_ts),
        "the restore holds nothing written after the cut"
    );
}

#[test]
fn a_compaction_and_a_checkpoint_during_the_copy_change_nothing_it_copies() {
    let _one = serial();
    let root = Dir::new("compact");
    let p = paged(&root.0);
    for r in 1..=4 {
        p.round(r, KEYS);
    }
    let head_ts = p.store.now_ts();
    let dest = root.0.join("backup");
    let compacted = std::cell::Cell::new(false);
    let mid = || {
        // Under the hold: a full compaction merges and unlinks every input the
        // copy is about to read, and a spill asks for a checkpoint, which is
        // owed rather than taken.
        p.store.compact_paged_to_dir(&p.dir, &p.cache).expect("compact");
        compacted.set(true);
        for i in 0..KEYS {
            p.store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(value(i, 9))).expect("put");
        }
        p.spill();
        assert!(p.store.owed_checkpoint().is_some(), "a checkpoint asked for under the hold is owed");
    };
    let opts = PagedBackupOptions { after_cut: Some(&mid), ..p.opts() };
    let manifest = backup_paged(&p.store, &dest, &opts).expect("backup across a compaction");
    assert!(compacted.get());
    assert_eq!(p.store.backup_holds(), 0, "the hold ends with the backup");
    // The checkpoint owed meanwhile is taken by the next spill.
    p.spill();
    let target = root.0.join("restored");
    restore_paged(&dest, &target, None, None).expect("restore");
    let r = restored(&target);
    assert_eq!(answers(&r, KEYS, u64::MAX), answers(&p.store, KEYS, head_ts));
    assert!(manifest.segments.len() >= 4, "the inputs the compaction unlinked were copied: {:?}", manifest.segments);
}

#[test]
fn a_segment_keeps_its_name_young_or_not_through_the_backup_and_the_restore() {
    let _one = serial();
    let root = Dir::new("young");
    let names = {
        let p = paged(&root.0);
        for r in 1..=3 {
            p.round(r, KEYS);
        }
        drop(p);
        // A size-tiered merge's name, by hand: the last segment named as the
        // output of a merge of itself and the one before it. The open applies
        // its rule (ledger L-2143), removes that input, and serves the rest;
        // the restore must come back to the very same set.
        let dir = root.0.join("store");
        let mut segs: Vec<PathBuf> = std::fs::read_dir(&dir)
            .expect("read")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "seg"))
            .collect();
        segs.sort();
        let last = segs.last().expect("a segment").clone();
        let stem = last.file_stem().and_then(|s| s.to_str()).expect("a name").to_string();
        let seq: u64 = stem.trim_start_matches("seg-").parse().expect("a sequence");
        std::fs::rename(&last, dir.join(format!("seg-{seq:020}-young-{:020}.seg", seq - 1))).expect("rename");
        segs
    };
    let p = paged(&root.0);
    let head_ts = p.store.now_ts();
    let dest = root.0.join("backup");
    let manifest = backup_paged(&p.store, &dest, &p.opts()).expect("backup");
    assert!(
        manifest.segments.iter().any(|s| s.name.contains("-young-")),
        "the young-named segment is copied under its name: {:?} (from {names:?})",
        manifest.segments
    );
    let target = root.0.join("restored");
    restore_paged(&dest, &target, None, None).expect("restore");
    assert!(
        std::fs::read_dir(&target)
            .expect("read")
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().contains("-young-")),
        "the restore writes it back under its name"
    );
    assert_eq!(answers(&restored(&target), KEYS, u64::MAX), answers(&p.store, KEYS, head_ts));
}

/// `r` is refused, in words that hold `says`.
fn refused<T>(r: Result<T, BackupError>, says: &str, what: &str) {
    let said = r.err().unwrap_or_else(|| panic!("{what}: not refused")).to_string();
    assert!(said.contains(says), "{what}: refused for something else: {said}");
}

#[test]
fn a_backup_stopped_part_way_or_changed_after_is_refused() {
    let _one = serial();
    let root = Dir::new("tamper");
    let p = paged(&root.0);
    for r in 1..=2 {
        p.round(r, KEYS);
    }
    for i in 0..10u64 {
        p.store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(value(i, 7))).expect("put");
    }
    let dest = root.0.join("backup");
    let manifest = backup_paged(&p.store, &dest, &p.opts()).expect("backup");
    verify_paged_backup(&dest, None).expect("a backup as written verifies");
    let untouched = std::fs::read(dest.join(MANIFEST)).expect("the manifest");

    // Stopped part way: the marker stays.
    std::fs::write(dest.join(INCOMPLETE), b"x").expect("marker");
    refused(verify_paged_backup(&dest, None), "stopped before it finished", "a backup marked incomplete");
    std::fs::remove_file(dest.join(INCOMPLETE)).expect("unmark");

    // A flipped byte in a segment's first block.
    let seg = dest.join(SEGMENTS).join(&manifest.segments[0].name);
    let mut bytes = std::fs::read(&seg).expect("read");
    bytes[10] ^= 0x01;
    std::fs::write(&seg, &bytes).expect("write");
    let changed = verify_paged_backup(&dest, None).expect_err("a changed segment is refused");
    assert!(
        matches!(&changed, BackupError::Io(e) if e.kind() == std::io::ErrorKind::InvalidData),
        "refused, and not for its block's hash: {changed:?}"
    );
    bytes[10] ^= 0x01;
    std::fs::write(&seg, &bytes).expect("write back");
    verify_paged_backup(&dest, None).expect("restored as it was, it verifies");

    // The log cut short.
    let wal = dest.join(WAL);
    let whole = std::fs::read(&wal).expect("read log");
    // Cut inside its last record: the file is zero-filled ahead of its end,
    // so the cut is taken from its last written byte.
    let written = whole.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    std::fs::write(&wal, &whole[..written - 40]).expect("cut");
    refused(verify_paged_backup(&dest, None), "the log is not the one its manifest names", "a log cut short");
    std::fs::write(&wal, &whole).expect("write back");

    // The manifest rewritten to match a log cut short.
    let mut m: PagedManifest = serde_json::from_slice(&std::fs::read(dest.join(MANIFEST)).expect("read")).expect("parse");
    // One record fewer than up to the head it names: cut short by its own figures.
    m.wal_entries -= 1;
    std::fs::write(dest.join(MANIFEST), serde_json::to_vec(&m).expect("json")).expect("write");
    refused(verify_paged_backup(&dest, None), "its log can be taken only up to record", "a manifest that says it lacks a record");
    // And its head with it, so that its figures agree: held against the log.
    m.head_seq -= 1;
    std::fs::write(dest.join(MANIFEST), serde_json::to_vec(&m).expect("json")).expect("write");
    refused(verify_paged_backup(&dest, None), "the log is not the one its manifest names", "a manifest that is not the log's");
    m.head_seq += 1;
    m.wal_entries += 1;

    // A manifest naming a segment outside the backup's `segments/`, as a path:
    // refused before anything is read or written.
    let outside = root.0.join("outside.seg");
    std::fs::copy(dest.join(SEGMENTS).join(&m.segments[0].name), &outside).expect("copy");
    m.segments[0].name = "../../outside.seg".to_string();
    std::fs::write(dest.join(MANIFEST), serde_json::to_vec(&m).expect("json")).expect("write");
    refused(verify_paged_backup(&dest, None), "which is not a segment file's name", "a segment named by a path");
    let target = root.0.join("restored");
    refused(restore_paged(&dest, &target, None, None), "which is not a segment file's name", "and not restored");
    assert!(!target.exists());
    // THE CONTROL: each thing put back, it verifies and is restored.
    std::fs::write(dest.join(MANIFEST), &untouched).expect("the manifest as it was written");
    verify_paged_backup(&dest, None).expect("as it was, it verifies");
    restore_paged(&dest, &target, None, None).expect("as it was, it is restored");
}

#[test]
fn a_backup_into_the_store_or_without_room_is_refused_before_anything_is_written() {
    let _one = serial();
    let root = Dir::new("refused");
    let p = paged(&root.0);
    p.round(1, KEYS);
    let inside = p.dir.join("backup");
    assert!(
        matches!(backup_paged(&p.store, &inside, &p.opts()), Err(BackupError::TargetHolds { .. })),
        "a destination inside the store's directory"
    );
    assert!(!inside.exists(), "nothing was written there");
    let beside = p.wal.parent().expect("wal dir").join("backup");
    refused(backup_paged(&p.store, &beside, &p.opts()), "the store itself", "a destination beside the store's log");
    engram_store::set_volume_free_space_for_test(Some(|_| Ok(1)));
    let dest = root.0.join("backup");
    let short = backup_paged(&p.store, &dest, &p.opts());
    engram_store::set_volume_free_space_for_test(None);
    refused(short, "MB free, under the", "a volume without room for the hold");
    assert!(!dest.exists(), "nothing was written");
    assert_eq!(p.store.backup_holds(), 0);
    backup_paged(&p.store, &dest, &p.opts()).expect("THE CONTROL: the same place, with room for it");
}

#[test]
fn a_restore_cut_inside_the_log_answers_as_the_store_did_and_one_below_a_segment_is_refused() {
    let _one = serial();
    let root = Dir::new("asof");
    let p = paged(&root.0);
    for r in 1..=2 {
        p.round(r, KEYS);
    }
    let after_segments = p.store.now_ts();
    for i in 0..KEYS / 3 {
        p.store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(value(i, 3))).expect("put");
    }
    let mid = p.store.now_ts();
    for i in KEYS / 3..KEYS {
        p.store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(value(i, 4))).expect("put");
    }
    let dest = root.0.join("backup");
    let manifest = backup_paged(&p.store, &dest, &p.opts()).expect("backup");
    let target = root.0.join("restored");
    restore_paged(&dest, &target, None, Some(mid)).expect("a cut inside the log");
    assert_eq!(answers(&restored(&target), KEYS, u64::MAX), answers(&p.store, KEYS, mid));
    let newest = manifest.segments.iter().map(|s| s.newest_commit).max().expect("segments");
    assert!(newest <= after_segments);
    let below = root.0.join("below");
    refused(restore_paged(&dest, &below, None, Some(newest - 1)), "a segment cannot be cut", "a cut below a segment's newest commit");
    assert!(!below.exists(), "and leaves nothing");
}

fn keys() -> Arc<engram_store::AtRest> {
    use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
    let rng = Arc::new(SystemKeyRng::new());
    engram_store::AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [7; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1_000),
    )
}

/// A store sealed at rest is backed up with its keys: the manifest carries a
/// MAC under the store's integrity key, the backup holds nothing in the clear,
/// and it is refused without the keys, without its MAC, or under other keys.
/// Restored with them, the directory is marked encrypted at rest and answers
/// as the store did.
#[test]
fn a_sealed_store_is_backed_up_and_restored_only_with_its_keys() {
    let _one = serial();
    let root = Dir::new("sealed");
    let dir = root.0.join("store");
    let waldir = root.0.join("wal");
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::create_dir_all(&waldir).expect("wal dir");
    let wal = waldir.join("engram.wal");
    let ar = keys();
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(&dir, 8 << 20, &wal, Some(Arc::clone(&ar))).expect("open sealed");
    let p = Paged { store, cache, dir, wal };
    for r in 1..=2 {
        p.round(r, KEYS);
    }
    for i in 0..20u64 {
        p.store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(value(i, 3))).expect("put");
    }
    let head_ts = p.store.now_ts();
    let dest = root.0.join("backup");
    let opts = PagedBackupOptions { at_rest: Some(Arc::clone(&ar)), ..p.opts() };
    let manifest = backup_paged(&p.store, &dest, &opts).expect("backup");
    assert!(manifest.sealed && manifest.mac.is_some(), "a sealed store's manifest carries its MAC");
    // Nothing in the clear: no value's text appears in any file of the backup.
    for e in walk(&dest) {
        let bytes = std::fs::read(&e).expect("read");
        assert!(!bytes.windows(9).any(|w| w == b"in round "), "{} holds a value in the clear", e.display());
    }
    assert!(
        matches!(verify_paged_backup(&dest, None), Err(BackupError::SealedNeedsKeys)),
        "a sealed backup is refused without its keys"
    );
    verify_paged_backup(&dest, Some(&ar)).expect("it verifies under its keys");
    refused(verify_paged_backup(&dest, Some(&keys())), "does not verify under the keys given", "under other keys");
    let mut m: PagedManifest = serde_json::from_slice(&std::fs::read(dest.join(MANIFEST)).expect("read")).expect("parse");
    let mac = m.mac.take();
    std::fs::write(dest.join(MANIFEST), serde_json::to_vec(&m).expect("json")).expect("write");
    refused(verify_paged_backup(&dest, Some(&ar)), "without its MAC", "a sealed backup's manifest without its MAC");
    m.mac = mac;
    std::fs::write(dest.join(MANIFEST), serde_json::to_vec(&m).expect("json")).expect("write back");
    let target = root.0.join("restored");
    assert!(matches!(restore_paged(&dest, &target, None, None), Err(BackupError::SealedNeedsKeys)), "no restore without the keys");
    assert!(!target.exists());
    restore_paged(&dest, &target, Some(Arc::clone(&ar)), None).expect("restore under its keys");
    assert!(target.join(engram_server::at_rest::MARKER).exists(), "the restored directory is marked encrypted at rest");
    let rwal = restored_wal(&target).expect("wal");
    let (r, _) = Store::open_paged_dir_with_wal_with(&target, 8 << 20, &rwal, Some(Arc::clone(&ar))).expect("reopen");
    assert_eq!(answers(&r, KEYS, u64::MAX), answers(&p.store, KEYS, head_ts));
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).expect("read").filter_map(Result::ok) {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out
}

/// A paged store under `root/store`, its log in `root/wal`, placed as the
/// server places it given `--paged-dir` and `--wal-dir`: both markers written.
fn paged_apart(root: &Path) -> Paged {
    let dir = root.join("store");
    std::fs::create_dir_all(&dir).expect("store dir");
    let wal = engram_log::place_wal(&dir, Some(&root.join("wal"))).expect("place the log");
    let (store, cache) = Store::open_paged_dir_with_wal(&dir, 8 << 20, &wal).expect("open");
    Paged { store, cache, dir, wal }
}

#[test]
fn a_store_whose_log_is_apart_restores_with_its_log_where_the_server_reads_it() {
    let _one = serial();
    let root = Dir::new("waldir");
    let p = paged_apart(&root.0);
    let stamps: Vec<u64> = (1..=3).map(|r| p.round(r, KEYS)).collect();
    for i in 0..KEYS / 2 {
        p.store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(value(i, 4))).expect("put");
    }
    let head_ts = p.store.now_ts();
    let dest = root.0.join("backup");
    let manifest = backup_paged(&p.store, &dest, &p.opts()).expect("backup");
    assert!(manifest.wal_entries > 0, "the round only in the log is in the backup");

    // `restore --wal-dir`: the log where a server given both flags reads it.
    let target = root.0.join("restored");
    let logs = root.0.join("restored-wal");
    let report = restore_paged_to(&dest, &target, Some(&logs), None, None).expect("restore into a log directory");
    assert_eq!(report.wal, logs.join(engram_log::WAL_FILE));
    assert!(logs.join(engram_log::WAL_FILE).is_file(), "the log is in the log directory");
    assert!(!target.join(engram_log::WAL_FILE).exists(), "and not beside the data");
    assert!(!logs.join("engram.wal.restoring").exists(), "nothing staged is left in the log directory");
    assert!(!target.with_extension("restoring").exists(), "or beside the target");
    let wal = engram_log::place_wal(&target, Some(&logs)).expect("the server's placement, given both flags, takes it");
    assert_eq!(wal, logs.join(engram_log::WAL_FILE));
    let placed = |logs: Option<&Path>| engram_log::place_wal(&target, logs).expect_err("the log is elsewhere").to_string();
    assert!(placed(None).contains("open it with that log directory"), "a server given only --paged-dir is refused");
    let elsewhere = placed(Some(&root.0.join("elsewhere")));
    assert!(elsewhere.contains("open it with the log directory its"), "and one given another log directory: {elsewhere}");
    let (r, _) = Store::open_paged_dir_with_wal(&target, 8 << 20, &wal).expect("the restored pair opens");
    for &ts in stamps.iter().chain([head_ts].iter()) {
        assert_eq!(answers(&r, KEYS, ts), answers(&p.store, KEYS, ts), "the restore answers as the store did at {ts}");
    }
    assert_eq!(answers(&r, KEYS, u64::MAX), answers(&p.store, KEYS, head_ts), "and holds nothing after the cut");
    drop(r);

    // Without `--wal-dir`: the log beside the data, where `--paged-dir` alone reads it.
    let beside = root.0.join("restored-beside");
    let report = restore_paged(&dest, &beside, None, None).expect("restore beside");
    assert_eq!(report.wal, beside.join(engram_log::WAL_FILE));
    assert_eq!(engram_log::place_wal(&beside, None).expect("--paged-dir alone"), beside.join(engram_log::WAL_FILE));
    assert_eq!(answers(&restored(&beside), KEYS, u64::MAX), answers(&p.store, KEYS, head_ts));
}

#[test]
fn a_restore_into_a_log_directory_that_holds_a_log_is_refused_by_name() {
    let _one = serial();
    let root = Dir::new("waldir-held");
    let p = paged_apart(&root.0);
    p.round(1, KEYS);
    for i in 0..10u64 {
        p.store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(value(i, 2))).expect("put");
    }
    let head_ts = p.store.now_ts();
    let dest = root.0.join("backup");
    backup_paged(&p.store, &dest, &p.opts()).expect("backup");
    let target = root.0.join("restored");

    // The store's own log directory: its log is there.
    let logs = p.wal.parent().expect("the log directory").to_path_buf();
    let before = std::fs::read(&p.wal).expect("read the store's log");
    match restore_paged_to(&dest, &target, Some(&logs), None, None) {
        Err(BackupError::TargetNotEmpty(named)) => assert_eq!(named, logs.join(engram_log::WAL_FILE)),
        other => panic!("a log directory that holds a log is refused by the log's name, got {other:?}"),
    }
    assert!(!target.exists(), "nothing is restored");
    assert_eq!(std::fs::read(&p.wal).expect("read"), before, "the log there is untouched");
    assert!(!logs.join("engram.wal.restoring").exists(), "and nothing is staged beside it");

    // A log directory another data directory's marker claims, its log gone.
    let claimed = root.0.join("claimed");
    std::fs::create_dir_all(&claimed).expect("mkdir");
    let other = std::fs::canonicalize(&p.dir).expect("canonical");
    std::fs::write(claimed.join(engram_log::WAL_OWNER_MARKER), format!("{}\n", other.display())).expect("marker");
    assert!(
        matches!(restore_paged_to(&dest, &target, Some(&claimed), None, None), Err(BackupError::TargetHolds { .. })),
        "a log directory another data directory claims is refused"
    );
    assert!(!target.exists());
    assert_eq!(std::fs::read_dir(&claimed).expect("read").count(), 1, "nothing is written beside its marker");

    // A log directory inside the target.
    refused(restore_paged_to(&dest, &target, Some(&target.join("wal")), None, None), "inside the restored directory", "inside the target");
    assert!(!target.exists());

    // One whose marker names the target itself, its log gone: a store's data
    // lost and restored in its place, its log directory kept. Taken.
    let own = root.0.join("own");
    std::fs::create_dir_all(&own).expect("mkdir");
    let named = std::fs::canonicalize(&root.0).expect("canonical").join("restored");
    std::fs::write(own.join(engram_log::WAL_OWNER_MARKER), format!("{}\n", named.display())).expect("marker");
    restore_paged_to(&dest, &target, Some(&own), None, None).expect("a log directory the target's own marker claims");
    let wal = engram_log::place_wal(&target, Some(&own)).expect("placed");
    let (r, _) = Store::open_paged_dir_with_wal(&target, 8 << 20, &wal).expect("opens");
    assert_eq!(answers(&r, KEYS, u64::MAX), answers(&p.store, KEYS, head_ts));
}

#[test]
fn a_backup_the_server_stops_is_left_incomplete_and_lets_go_of_its_cut() {
    let _one = serial();
    let root = Dir::new("stopped");
    let p = paged(&root.0);
    p.round(1, KEYS);
    let stop = std::sync::atomic::AtomicBool::new(true);
    let dest = root.0.join("backup");
    let opts = PagedBackupOptions { stop: Some(&stop), ..p.opts() };
    refused(backup_paged(&p.store, &dest, &opts), "the server is stopping", "a stop ends the copy");
    assert_eq!(p.store.backup_holds(), 0, "and lets go of the cut");
    assert!(dest.join(INCOMPLETE).exists(), "the backup stays marked incomplete");
    refused(verify_paged_backup(&dest, None), "stopped before it finished", "and is never taken for one");
    backup_paged(&p.store, &root.0.join("whole"), &p.opts()).expect("THE CONTROL: nobody stops it");
}
