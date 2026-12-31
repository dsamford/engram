#![allow(clippy::disallowed_methods)]
//! A PAGED BACKUP HOLDS EVERY RECORD BELOW THE HEAD IT WAS CUT AT, OR IT IS NO
//! BACKUP. A log with a damaged record below the head is refused as it is backed
//! up; what the store writes from the head on, half a record of it, is not judged.
//! A backup whose log ends before its head is refused as it is verified and as it is
//! restored, and the refusal names the moment it is whole as of, which it restores;
//! so is a sealed one whose log goes on behind the last of its store's beacons.
//! And a sound one is never refused, however many write as it is cut.
//!
//! A restore as of a moment holds every commit up to it, wherever a sealed store's
//! beacons stand, and its report counts what the restored store holds. The
//! directories a backup and a restore write in are synced, each of them itself.

use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_log::{Wal, WalTail, dirs_synced_by};
use engram_server::backup::BackupError;
use engram_server::paged_backup::{
    MANIFEST, PagedBackupOptions, PagedManifest, SEGMENTS, WAL, backup_paged, restore_paged, restored_wal,
    verify_paged_backup,
};
use engram_store::paged::BlockCache;
use engram_store::{AtRest, Store, StoredValue};

const KEYS: u64 = 40;

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("engram-whole-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("a directory");
        Dir(d)
    }

    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn px() -> KeyPrefix {
    KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) }
}

struct Paged {
    store: Store,
    cache: Arc<BlockCache>,
    dir: PathBuf,
    wal: PathBuf,
    keys: Option<Arc<AtRest>>,
}

fn keys() -> Arc<AtRest> {
    let rng = Arc::new(SystemKeyRng::new());
    let custodian = Arc::new(LocalCustodian::new(vec![(1, [7; 32])], rng.clone()));
    let ring = KeyRing::new(custodian, Arc::new(MemoryKeyTable::new()), rng, KeyRingConfig::default());
    AtRest::new(Arc::new(ring), Arc::new(|| 1_000))
}

fn paged(root: &Dir, keys: Option<Arc<AtRest>>) -> Paged {
    let (dir, logs) = (root.at("store"), root.at("wal"));
    std::fs::create_dir_all(&dir).expect("the store's directory");
    std::fs::create_dir_all(&logs).expect("the log's directory");
    let wal = logs.join("engram.wal");
    let (store, cache) = Store::open_paged_dir_with_wal_with(&dir, 8 << 20, &wal, keys.clone()).expect("open");
    Paged { store, cache, dir, wal, keys }
}

impl Paged {
    fn put(&self, i: u64, round: u64) {
        let value = format!("crate {i} of round {round}.");
        self.store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(value.into_bytes())).expect("put");
    }

    /// Everything so far in a segment, and the log checkpointed behind it, or the
    /// checkpoint owed where a backup holds its cut.
    fn spill(&self) {
        self.store.seal();
        let (_, below) = self.store.spill_sealed_into_reporting(&self.dir, &self.cache).expect("spill");
        if let Some(below) = below {
            self.store.checkpoint_wal(below).expect("checkpoint");
        }
    }

    /// One round in a segment, and ten writes of the next in the log alone.
    fn written(&self) {
        (0..KEYS).for_each(|i| self.put(i, 1));
        self.spill();
        (0..10).for_each(|i| self.put(i, 2));
    }

    fn back_up(&self, to: &Path, meanwhile: Option<&dyn Fn()>) -> Result<PagedManifest, BackupError> {
        let opts = PagedBackupOptions {
            paged_dir: &self.dir,
            wal_path: &self.wal,
            at_rest: self.keys.clone(),
            read_bytes_per_sec: 0,
            after_cut: meanwhile,
            stop: None,
        };
        backup_paged(&self.store, to, &opts)
    }
}

fn answers(store: &Store, ts: u64) -> Vec<Option<Vec<u8>>> {
    (0..KEYS).map(|i| store.get_at(&px(), &i.to_be_bytes(), ts)).collect()
}

fn opened(target: &Path, keys: Option<Arc<AtRest>>) -> Store {
    let wal = restored_wal(target).expect("the log's place");
    Store::open_paged_dir_with_wal_with(target, 8 << 20, &wal, keys).expect("the restored directory opens").0
}

/// `bytes` over what `file` holds at `offset`, while its writer has it open.
fn over(file: &Path, offset: u64, bytes: &[u8]) {
    let mut f = std::fs::OpenOptions::new().write(true).open(file).expect("open the log");
    f.seek(SeekFrom::Start(offset)).expect("seek");
    f.write_all(bytes).expect("write");
    f.sync_all().expect("sync");
}

/// A record in the middle; the last one, which nothing follows; and the last one
/// again, its end zeroed, which by itself looks as a crash leaves a record.
#[test]
fn a_log_with_a_damaged_record_below_the_head_is_not_backed_up() {
    let root = Dir::new("damaged");
    let p = paged(&root, None);
    p.written();
    let bytes = std::fs::read(&p.wal).expect("read");
    let scan = Wal::scan_file(&p.wal).expect("scan");
    let end = scan.end as usize;
    let holding = |text: &str| -> (usize, u64) {
        let at = bytes.windows(text.len()).position(|w| w == text.as_bytes()).expect("the write is in the log");
        let holds = |e: &&engram_log::Entry| e.payload.windows(text.len()).any(|w| w == text.as_bytes());
        (at, scan.entries.iter().find(holds).expect("its record").seq)
    };
    let (middle, last) = (holding("crate 4 of round 2."), holding("crate 9 of round 2."));
    assert_eq!(scan.entries.last().map(|e| e.seq), Some(last.1), "the premise: nothing follows the last write");
    for (name, at, due, damage) in [
        ("middle", middle.0, middle.1, vec![bytes[middle.0] ^ 0xFF]),
        ("last", last.0, last.1, vec![bytes[last.0] ^ 0xFF]),
        ("torn", end - 16, last.1, vec![0; 16]),
    ] {
        over(&p.wal, at as u64, &damage);
        if name == "torn" {
            let tail = Wal::scan_file(&p.wal).expect("scan").tail;
            assert!(matches!(tail, WalTail::Torn { .. }), "the premise: by itself it looks torn: {tail:?}");
        }
        let to = root.at(name);
        match p.back_up(&to, None) {
            Err(e @ BackupError::Damaged { seq, .. }) => {
                assert_eq!(seq, due, "{name}: another record is named");
                assert!(e.to_string().contains(&format!("known to go on to record {}.", last.1)), "{name}: {e}");
            }
            other => panic!("{name}: a log with a damaged record was backed up: {other:?}"),
        }
        assert!(!to.join(MANIFEST).exists(), "{name}: a refused backup has a manifest");
        let said = verify_paged_backup(&to, None).err().unwrap_or_else(|| panic!("{name}: a refused backup verifies")).to_string();
        assert!(said.contains("stopped before it finished"), "{name}: {said}");
        assert_eq!(p.store.backup_holds(), 0, "{name}: the cut is held after the refusal");
        over(&p.wal, at as u64, &bytes[at..at + damage.len()]);
    }
    p.back_up(&root.at("whole"), None).expect("the control: undamaged, it is backed up");
}

#[test]
fn what_the_store_writes_beside_a_backup_is_no_damage() {
    let root = Dir::new("beside");
    let p = paged(&root, None);
    p.written();
    let head = p.store.now_ts();
    // Past the head as the file is read: part of a record, and bytes further on that
    // reached the disk before the rest of it.
    let meanwhile = || {
        let end = Wal::scan_file(&p.wal).expect("scan").end;
        over(&p.wal, end, &[0xAA; 20]);
        over(&p.wal, end + 200, &[0xBB; 40]);
        let tail = Wal::scan_file(&p.wal).expect("scan").tail;
        assert!(matches!(tail, WalTail::Broken { .. }), "the premise: by itself it looks damaged: {tail:?}");
    };
    let to = root.at("backup");
    let made = p.back_up(&to, Some(&meanwhile)).unwrap_or_else(|e| panic!("a backup beside a writer was refused: {e}"));
    assert_eq!(made.wal_first_seq + made.wal_entries, made.head_seq);
    verify_paged_backup(&to, None).expect("it verifies");
    restore_paged(&to, &root.at("restored"), None, None).expect("it restores");
    assert_eq!(answers(&opened(&root.at("restored"), None), u64::MAX), answers(&p.store, head));
}

/// A log never checkpointed, and one a checkpoint left with no write in it.
#[test]
fn a_log_with_nothing_behind_its_anchor_is_whole() {
    for sealed in [false, true] {
        let root = Dir::new(&format!("empty-{sealed}"));
        let p = paged(&root, sealed.then(keys));
        for name in ["never", "after"] {
            (0..KEYS).for_each(|i| p.put(i, 1));
            if name == "after" {
                p.spill();
            }
            let to = root.at(name);
            let made = p.back_up(&to, None).unwrap_or_else(|e| panic!("{name}, sealed: {sealed}: refused: {e}"));
            assert_eq!(made.wal_first_seq > 0, name == "after", "the premise: {made:?}");
            if name == "after" {
                assert!(made.wal_entries <= 1, "the premise: no write is left in the log: {made:?}");
                assert!(sealed || (made.wal_entries, made.wal_first_seq) == (0, made.head_seq), "the premise: {made:?}");
            }
            verify_paged_backup(&to, p.keys.as_ref()).unwrap_or_else(|e| panic!("{name}, sealed: {sealed}: {e}"));
            let target = root.at(&format!("{name}-restored"));
            let report = restore_paged(&to, &target, p.keys.clone(), None).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(report.entries, made.wal_entries, "{name}, sealed: {sealed}");
            assert_eq!(answers(&opened(&target, p.keys.clone()), u64::MAX), answers(&p.store, u64::MAX));
        }
    }
}

/// A store whose log was let go of can make nothing durable, and one held in memory
/// has no log: neither is backed up.
#[test]
fn a_store_without_a_log_of_its_own_is_not_backed_up() {
    let root = Dir::new("without");
    let p = paged(&root, None);
    p.written();
    p.back_up(&root.at("before"), None).expect("THE CONTROL: with its log");
    // What that backup made durable needs the log no more; this write does.
    p.put(0, 3);
    assert!(p.store.abandon_log("the test let go of it"), "the premise: it had one");
    let said = p.back_up(&root.at("abandoned"), None).expect_err("a store that can make nothing durable was backed up").to_string();
    assert!(said.contains("the log refuses every sync after it failed"), "refused for something else: {said}");
    assert!(!root.at("abandoned").join(MANIFEST).exists());
    assert_eq!(p.store.backup_holds(), 0);

    let memory = Store::new();
    memory.put(&px(), b"k", StoredValue::Plain(b"v".to_vec())).expect("put");
    std::fs::create_dir_all(root.at("nothing")).expect("a directory");
    let opts = PagedBackupOptions {
        paged_dir: &root.at("nothing"),
        wal_path: &root.at("nowhere").join("engram.wal"),
        at_rest: None,
        read_bytes_per_sec: 0,
        after_cut: None,
        stop: None,
    };
    let r = backup_paged(&memory, &root.at("memory"), &opts);
    assert!(matches!(r, Err(BackupError::Wal(_))), "a store without a log was backed up, or refused for something else: {r:?}");
    assert!(!root.at("memory").join(MANIFEST).exists());
}

/// Six writers of commits of several records each, every one syncing for all as a
/// server's do, and a seventh that spills, checkpoints and compacts: a hundred
/// backups are cut among them. Each is taken, holds every record below its head and
/// verifies; and one restored holds each commit whole or not at all.
#[test]
fn a_sound_backup_is_never_refused_however_many_write() {
    const WRITERS: u64 = 6;
    const RECORDS: u64 = 5;
    for (sealed, cuts) in [(false, 60), (true, 40)] {
        let root = Dir::new(&format!("many-{sealed}"));
        let p = paged(&root, sealed.then(keys));
        p.store.set_group_commit(true);
        let (done, commits) = (AtomicBool::new(false), AtomicU64::new(0));
        let key = |writer: u64, i: u64| (1_000 * (writer + 1) + i).to_be_bytes();
        std::thread::scope(|s| {
            // Whatever ends the backups ends the others too.
            struct Done<'a>(&'a AtomicBool);
            impl Drop for Done<'_> {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Release);
                }
            }
            let _done = Done(&done);
            for writer in 0..WRITERS {
                let (p, done, commits) = (&p, &done, &commits);
                s.spawn(move || {
                    let mut n = 0u64;
                    while !done.load(Ordering::Acquire) {
                        n += 1;
                        let mut txn = p.store.begin();
                        for i in 0..RECORDS {
                            txn.put(&px(), &key(writer, i), StoredValue::Plain(n.to_be_bytes().to_vec())).expect("put");
                        }
                        txn.commit().expect("commit");
                        p.store.sync_pending().expect("sync");
                        commits.fetch_add(1, Ordering::Relaxed);
                        std::thread::sleep(Duration::from_micros(200));
                    }
                });
            }
            {
                let (p, done) = (&p, &done);
                s.spawn(move || {
                    let mut n = 0u32;
                    while !done.load(Ordering::Acquire) {
                        p.spill();
                        n += 1;
                        if n.is_multiple_of(4) {
                            p.store.compact_paged_to_dir(&p.dir, &p.cache).expect("compact");
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                });
            }
            for _ in 0..30_000 {
                if commits.load(Ordering::Relaxed) >= WRITERS {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            let first = commits.load(Ordering::Relaxed);
            for cut in 0..cuts {
                let to = root.at("backup");
                let made = p
                    .back_up(&to, None)
                    .unwrap_or_else(|e| panic!("cut {cut}, sealed: {sealed}: a sound backup was refused: {e}"));
                assert_eq!(made.wal_first_seq + made.wal_entries, made.head_seq, "cut {cut}, sealed: {sealed}: {made:?}");
                verify_paged_backup(&to, p.keys.as_ref())
                    .unwrap_or_else(|e| panic!("cut {cut}, sealed: {sealed}: a sound backup does not verify: {e}"));
                if cut % 20 == 0 {
                    let target = root.at("restored");
                    let report = restore_paged(&to, &target, p.keys.clone(), None)
                        .unwrap_or_else(|e| panic!("cut {cut}, sealed: {sealed}: a sound backup is not restored: {e}"));
                    assert_eq!(report.entries, made.wal_entries, "cut {cut}, sealed: {sealed}");
                    let r = opened(&target, p.keys.clone());
                    for writer in 0..WRITERS {
                        let all: Vec<_> = (0..RECORDS).map(|i| r.get(&px(), &key(writer, i))).collect();
                        assert!(all.iter().all(|v| *v == all[0]), "cut {cut}, sealed: {sealed}: half a commit: {all:?}");
                    }
                    drop(r);
                    std::fs::remove_dir_all(&target).expect("away");
                }
                std::fs::remove_dir_all(&to).expect("away");
            }
            let meanwhile = commits.load(Ordering::Relaxed) - first;
            assert!(meanwhile > cuts, "the premise: more commits than cuts came meanwhile, and only {meanwhile} did");
        });
    }
}

/// The backup at `backup` with the last `n` records of its log gone, and a manifest
/// that says so of the log and not of the head.
fn without_its_last(backup: &Path, n: usize) -> PagedManifest {
    let wal = backup.join(WAL);
    let (anchor, mut entries) = Wal::read(&wal).expect("read");
    entries.truncate(entries.len() - n);
    std::fs::remove_file(&wal).expect("remove");
    {
        let (_, mut w) = Wal::open(&wal).expect("a new log");
        w.rotate(anchor, &entries).expect("written");
    }
    let mut m: PagedManifest = serde_json::from_slice(&std::fs::read(backup.join(MANIFEST)).expect("read")).expect("parse");
    let last = entries.last().expect("some are left");
    m.wal_entries = entries.len() as u64;
    m.wal_last_seq = Some(last.seq);
    m.wal_last_commit_ts = Some(last.header.commit_ts);
    m.wal_head = last.hash.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(backup.join(MANIFEST), serde_json::to_vec(&m).expect("json")).expect("write");
    m
}

#[test]
fn a_backup_whose_log_ends_before_its_head_is_whole_as_of_an_earlier_moment_alone() {
    let root = Dir::new("short");
    let p = paged(&root, None);
    p.written();
    let to = root.at("backup");
    p.back_up(&to, None).expect("backed up");
    verify_paged_backup(&to, None).expect("the control: whole, it verifies");
    let m = without_its_last(&to, 4);
    let whole = m.wal_last_commit_ts.expect("a commit");

    let short = |r: Result<(), BackupError>, what: &str| match r {
        Err(BackupError::CutShort { ends, head, whole_to }) => {
            assert_eq!((ends, head, whole_to), (m.wal_first_seq + m.wal_entries, m.head_seq, whole), "{what}");
            let says = BackupError::CutShort { ends, head, whole_to }.to_string();
            assert!(says.contains(&format!("whole as of commit {whole}")), "{what}: {says}");
        }
        other => panic!("{what}: a backup that lacks commits was taken for whole: {other:?}"),
    };
    short(verify_paged_backup(&to, None).map(drop), "verified");
    let target = root.at("restored");
    short(restore_paged(&to, &target, None, None).map(drop), "restored");
    short(restore_paged(&to, &target, None, Some(whole + 1)).map(drop), "restored as of a commit it lacks");
    assert!(!target.exists(), "a refused restore left a directory");

    let report = restore_paged(&to, &target, None, Some(whole))
        .unwrap_or_else(|e| panic!("a moment the backup holds whole was refused: {e}"));
    assert_eq!((report.entries, report.last_ts), (m.wal_entries, Some(whole)));
    assert_eq!(answers(&opened(&target, None), u64::MAX), answers(&p.store, whole));
}

/// The MAC of `m` under the store's own key, as a backup writes it.
fn authentic(m: &PagedManifest, keys: &AtRest) -> String {
    let mut body = Vec::new();
    let mut field = |bytes: &[u8]| {
        body.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        body.extend_from_slice(bytes);
    };
    field(m.format.as_bytes());
    field(&(m.segments.len() as u64).to_be_bytes());
    for s in &m.segments {
        field(s.name.as_bytes());
        field(&s.seq.to_be_bytes());
        field(&s.newest_commit.to_be_bytes());
        field(&s.bytes.to_be_bytes());
        field(s.blake3.as_bytes());
    }
    field(&m.wal_first_seq.to_be_bytes());
    field(m.wal_prev_hash.as_bytes());
    field(&m.wal_entries.to_be_bytes());
    field(&m.wal_last_seq.map_or([0xff; 8], u64::to_be_bytes));
    field(&m.wal_last_commit_ts.map_or([0xff; 8], u64::to_be_bytes));
    field(m.wal_head.as_bytes());
    field(&m.head_seq.to_be_bytes());
    field(&[u8::from(m.sealed)]);
    field(&m.history_floor.to_be_bytes());
    field(m.base_backup.as_deref().unwrap_or("").as_bytes());
    keys.manifest_mac(&body).expect("a MAC").iter().map(|b| format!("{b:02x}")).collect()
}

/// Its numbers agree and its manifest is authentic, and its last commits stand
/// behind the last beacon.
#[test]
fn a_sealed_backup_is_whole_as_far_as_a_beacon_covers_it() {
    let root = Dir::new("covered");
    let p = paged(&root, Some(keys()));
    let ar = p.keys.clone().expect("keys");
    (0..KEYS).for_each(|i| p.put(i, 1));
    p.spill();
    p.store.set_group_commit(true);
    (0..5).for_each(|i| p.put(i, 2));
    p.store.sync_pending().expect("synced");
    let covered = p.store.now_ts();
    (5..10).for_each(|i| p.put(i, 2));
    let to = root.at("backup");
    let made = p.back_up(&to, None).expect("backed up");
    assert_eq!(made.mac.as_deref(), Some(authentic(&made, &ar).as_str()), "the premise: this is how a manifest is authenticated");
    let mut m = without_its_last(&to, 1);
    m.head_seq = m.wal_first_seq + m.wal_entries;
    m.mac = Some(authentic(&m, &ar));
    std::fs::write(to.join(MANIFEST), serde_json::to_vec(&m).expect("json")).expect("write");
    let (anchor, entries) = Wal::read(&to.join(WAL)).expect("read");
    let last = entries.iter().rposition(|e| engram_log::is_beacon(&e.header)).expect("a beacon");
    assert_eq!(entries.len() - last, 6, "the premise: five commits stand behind the last beacon");

    let target = root.at("restored");
    for (what, answer) in [
        ("verified", verify_paged_backup(&to, Some(&ar)).map(drop)),
        ("restored", restore_paged(&to, &target, Some(Arc::clone(&ar)), None).map(drop)),
        ("as of a commit behind it", restore_paged(&to, &target, Some(Arc::clone(&ar)), Some(covered + 1)).map(drop)),
    ] {
        match answer {
            Err(BackupError::CutShort { ends, whole_to, .. }) => {
                assert_eq!((ends, whole_to), (anchor.first_seq + last as u64 + 1, covered), "{what}");
            }
            other => panic!("{what}: what no beacon covers was taken for the store's, or cut without a word: {other:?}"),
        }
    }
    assert!(!target.exists(), "a refused restore left a directory");
    let report = restore_paged(&to, &target, Some(Arc::clone(&ar)), Some(covered)).expect("a moment a beacon covers");
    assert_eq!((report.entries, report.last_ts), (last as u64 + 1, Some(covered)));
    assert_eq!(answers(&opened(&target, Some(ar)), u64::MAX), answers(&p.store, covered));
}

#[test]
fn a_sealed_restore_as_of_a_moment_between_two_beacons_holds_every_commit_up_to_it() {
    let root = Dir::new("between");
    let p = paged(&root, Some(keys()));
    (0..KEYS).for_each(|i| p.put(i, 1));
    p.spill();
    // Ten commits under one sync, and so under one beacon, which comes after them.
    p.store.set_group_commit(true);
    (0..5).for_each(|i| p.put(i, 2));
    let mid = p.store.now_ts();
    (5..10).for_each(|i| p.put(i, 2));
    p.store.sync_pending().expect("synced");
    p.store.set_group_commit(false);
    let to = root.at("backup");
    let made = p.back_up(&to, None).expect("backed up");
    let (_, entries) = Wal::read(&to.join(WAL)).expect("read");
    let upto = entries.iter().take_while(|e| e.header.commit_ts <= mid).count();
    let beacon = |e: &engram_log::Entry| engram_log::is_beacon(&e.header);
    assert!(upto >= 5 && !entries[upto - 5..upto].iter().any(beacon), "the premise: no beacon stands behind these commits");

    let target = root.at("restored");
    let report = restore_paged(&to, &target, p.keys.clone(), Some(mid))
        .unwrap_or_else(|e| panic!("a moment between two beacons cannot be restored: {e}"));
    assert_eq!(report.last_ts, Some(mid));
    let held = Wal::read(&restored_wal(&target).expect("the log's place")).expect("read").1.len() as u64;
    assert_eq!(report.entries, held, "the report counts other records than the log holds");
    let restored = opened(&target, p.keys.clone());
    assert_eq!(restored.unbeaconed_records_dropped(), 0, "the open dropped a commit the restore counted");
    assert_eq!(answers(&restored, u64::MAX), answers(&p.store, mid), "a commit up to the moment is not there");
    // It goes on from there, over another open.
    restored.put(&px(), &0u64.to_be_bytes(), StoredValue::Plain(b"after".to_vec())).expect("put");
    let now = answers(&restored, u64::MAX);
    drop(restored);
    assert_eq!(answers(&opened(&target, p.keys.clone()), u64::MAX), now);

    // The whole of it, as it was counted.
    let whole = restore_paged(&to, &root.at("whole"), p.keys.clone(), None).expect("restored whole");
    assert_eq!(whole.entries, made.wal_entries);
    assert_eq!(answers(&opened(&root.at("whole"), p.keys.clone()), u64::MAX), answers(&p.store, u64::MAX));
}

#[test]
fn every_directory_written_in_is_synced_itself() {
    let root = Dir::new("synced");
    let p = paged(&root, None);
    p.written();
    let to = root.at("kept").join("backup");
    let (made, synced) = dirs_synced_by(|| p.back_up(&to, None));
    made.expect("backed up");
    for dir in [to.join(SEGMENTS), to.clone(), root.at("kept"), root.0.clone()] {
        assert!(synced.contains(&dir), "a backup does not sync {}: {synced:?}", dir.display());
    }
    let target = root.at("restored");
    let (done, synced) = dirs_synced_by(|| restore_paged(&to, &target, None, None));
    done.expect("restored");
    for dir in [root.at("restored.restoring"), root.0.clone()] {
        assert!(synced.contains(&dir), "a restore does not sync {}: {synced:?}", dir.display());
    }
}
