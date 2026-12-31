#![allow(clippy::disallowed_methods)] // Files and directories of the test's own.
//! A RESTORE OF A PAGED BACKUP TAKES NOTHING THAT IS ANOTHER'S AND SAYS WHAT IT
//! LACKS. Where it writes first, `TARGET.restoring`, may be the name of a
//! directory of somebody's, a database's too, or be written by a restore that
//! runs: refused, and left as it is. And keys that open part of a backup, a
//! sealed backup that says it is in the clear, and a moment a history purge left
//! only part of are refused, for what came of them would lack something.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::{KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::backup::BackupError;
use engram_server::paged_backup::{
    MANIFEST, PagedBackupOptions, PagedManifest, backup_paged, restore_paged, restore_paged_to, verify_paged_backup,
};
use engram_store::{AtRest, Store, StoredValue};

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("engram-prest-{tag}-{}-{n}", std::process::id()));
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

fn over(table: &Arc<MemoryKeyTable>) -> Arc<AtRest> {
    let rng = Arc::new(SystemKeyRng::new());
    AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [7; 32])], rng.clone())),
            Arc::clone(table) as Arc<dyn KeyTable>,
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1_000),
    )
}

/// `table` as it stands now, in a table of its own.
fn copied(table: &MemoryKeyTable) -> Arc<MemoryKeyTable> {
    let copy = MemoryKeyTable::new();
    for realm in table.realms().expect("the realms") {
        for id in table.keys(realm).expect("the keys") {
            copy.put(id, table.get(id).expect("a row").expect("a key")).expect("put");
        }
    }
    Arc::new(copy)
}

/// A backup, at `root/backup`, of a store of two segments; `between` runs before
/// the second is written.
fn backed_up(root: &Path, at_rest: Option<Arc<AtRest>>, between: impl FnOnce()) -> PathBuf {
    backed_up_with(root, at_rest, between, true)
}

/// [`backed_up`], the second round left in the log where it isn't `sealed` into
/// a segment.
fn backed_up_with(root: &Path, at_rest: Option<Arc<AtRest>>, between: impl FnOnce(), sealed: bool) -> PathBuf {
    let (dir, wal) = (root.join("store"), root.join("store.wal"));
    std::fs::create_dir_all(&dir).expect("dir");
    let (store, cache) = Store::open_paged_dir_with_wal_with(&dir, 8 << 20, &wal, at_rest.clone()).expect("open");
    let graph = KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) };
    let round = |n: u64, sealed: bool| {
        for i in 0..50u64 {
            let value = format!("row {i} of round {n}").into_bytes();
            store.put(&graph, &(n * 1_000 + i).to_be_bytes(), StoredValue::Plain(value)).expect("put");
        }
        if !sealed {
            return;
        }
        store.seal();
        let (_, below) = store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
        if let Some(below) = below {
            store.checkpoint_wal(below).expect("checkpoint");
        }
    };
    round(1, true);
    between();
    round(2, sealed);
    let backup = root.join("backup");
    backup_paged(
        &store,
        &backup,
        &PagedBackupOptions {
            paged_dir: &dir,
            wal_path: &wal,
            at_rest,
            read_bytes_per_sec: 0,
            after_cut: None,
            stop: None,
        },
    )
    .expect("backed up");
    backup
}

/// The backup's manifest, as `change` leaves it.
fn rewritten(backup: &Path, change: impl FnOnce(&mut PagedManifest)) {
    let at = backup.join(MANIFEST);
    let mut m: PagedManifest = serde_json::from_slice(&std::fs::read(&at).expect("the manifest")).expect("it parses");
    change(&mut m);
    std::fs::write(&at, serde_json::to_vec(&m).expect("json")).expect("written");
}

#[test]
fn a_stage_that_is_somebody_elses_is_left_as_it_is() {
    let root = Dir::new("stage");
    let backup = backed_up(&root.0, None, || ());
    let (target, stage) = (root.0.join("data"), root.0.join("data.restoring"));

    // A database: every file of it has a name a restore writes.
    std::fs::create_dir_all(&stage).expect("dir");
    for name in ["seg-0000000000000001.seg", "engram.wal"] {
        std::fs::write(stage.join(name), "a database's").expect("a file");
    }
    let said = restore_paged(&backup, &target, None, None).expect_err("a database was cleared as a stage").to_string();
    assert!(said.contains("without a restore's mark") && stage.join("engram.wal").exists(), "a database was cleared as a stage: {said}");
    // Another target's stage has another name, whatever stands after a dot.
    restore_paged(&backup, &root.0.join("data.v1"), None, None).expect("a stage of its own name");
    assert!(stage.join("engram.wal").exists(), "the stage of another target was taken");

    // With a restore's mark, and letters in it.
    std::fs::write(stage.join("engram.restoring"), "").expect("the mark");
    std::fs::write(stage.join("letters.txt"), "dear").expect("a file");
    let _ = restore_paged(&backup, &target, None, None);
    assert!(stage.join("letters.txt").exists(), "a stage with somebody's letters was cleared");

    // What a restore that was stopped left is cleared.
    std::fs::remove_file(stage.join("letters.txt")).expect("the letters");
    restore_paged(&backup, &target, None, None).expect("a stopped restore's stage is in nobody's way");
    assert!(!stage.exists() && !target.join("engram.restoring").exists(), "the stage or its mark is left");
}

#[test]
fn a_place_a_running_restore_writes_is_taken_by_no_other() {
    let root = Dir::new("running");
    let backup = backed_up(&root.0, None, || ());
    let (target, stage, logs) = (root.0.join("data"), root.0.join("data.restoring"), root.0.join("logs"));
    let hold = |at: PathBuf| {
        let f = std::fs::File::create(at).expect("the mark");
        f.try_lock().expect("held");
        f
    };

    std::fs::create_dir_all(&stage).expect("dir");
    std::fs::write(stage.join("engram.wal"), "half a log").expect("a file");
    let running = hold(stage.join("engram.restoring"));
    let refused = restore_paged(&backup, &target, None, None);
    let said = refused.expect_err("a running restore's stage was taken").to_string();
    assert!(said.contains("what another restore is writing now") && stage.join("engram.wal").exists(), "a running restore's stage was taken: {said}");
    assert!(!target.exists());
    drop(running);

    std::fs::create_dir_all(&logs).expect("dir");
    std::fs::write(logs.join("engram.wal.restoring"), "half a log").expect("a file");
    let running = hold(logs.join("engram.wal.restoring.held"));
    let refused = restore_paged_to(&backup, &target, Some(&logs), None, None);
    let half = std::fs::read(logs.join("engram.wal.restoring")).ok();
    let said = refused.expect_err("a running restore's log was taken").to_string();
    assert!(said.contains("what another restore is writing now") && half.as_deref() == Some(b"half a log"), "a running restore's log was taken: {said}");
    assert!(!target.exists() && !stage.exists(), "a refused restore left its stage");
    drop(running);

    restore_paged_to(&backup, &target, Some(&logs), None, None).expect("nobody runs any more");
    let left: Vec<_> = std::fs::read_dir(&logs).expect("the logs").map(|e| e.expect("an entry").file_name()).collect();
    assert!(!left.iter().any(|n| n.to_string_lossy().contains("restoring")), "left in the log directory: {left:?}");
}

#[test]
fn a_log_directory_a_failed_restore_made_goes_with_it() {
    let root = Dir::new("made");
    let table = Arc::new(MemoryKeyTable::new());
    let mut older = None;
    let backup = {
        let keys = over(&table);
        let again = Arc::clone(&keys);
        backed_up(&root.0, Some(keys), || {
            older = Some(copied(&table));
            again.rotate(Realm(1)).expect("a new key");
        })
    };
    let (target, logs) = (root.0.join("data"), root.0.join("logs"));
    let keys = over(&older.expect("copied"));
    let r = restore_paged_to(&backup, &target, Some(&logs), Some(keys), None);
    assert!(matches!(r, Err(BackupError::KeysLack(_))), "the premise: its keys are too old: {:?}", r.err());
    assert!(!logs.exists() && !target.exists(), "a restore that failed left a directory it made");
}

#[test]
fn keys_older_than_the_backup_are_refused() {
    let root = Dir::new("older");
    let table = Arc::new(MemoryKeyTable::new());
    let keys = over(&table);
    let mut older = None;
    let backup = backed_up(&root.0, Some(Arc::clone(&keys)), || {
        older = Some(copied(&table));
        keys.rotate(Realm(1)).expect("a new key");
    });
    let older = over(&older.expect("copied"));
    let target = root.0.join("data");
    match restore_paged(&backup, &target, Some(Arc::clone(&older)), None) {
        Err(e @ BackupError::KeysLack(_)) => {
            let said = e.to_string();
            assert!(said.contains("older than the backup") && said.contains("realm 1 namespace 1 epoch 2"), "{said}");
        }
        other => panic!("restored under keys that do not open it all: {other:?}"),
    }
    assert!(!target.exists());
    assert!(matches!(verify_paged_backup(&backup, Some(&older)), Err(BackupError::KeysLack(_))), "verified under them");
    // THE CONTROL: the keys it was taken under.
    verify_paged_backup(&backup, Some(&keys)).expect("verified under its keys");
    restore_paged(&backup, &target, Some(keys), None).expect("restored under its keys");
}

/// A key made since the last segment was written stands in the log alone.
#[test]
fn a_key_only_the_backups_log_needs_is_missed_too() {
    let root = Dir::new("older-log");
    let table = Arc::new(MemoryKeyTable::new());
    let keys = over(&table);
    let mut older = None;
    let backup = backed_up_with(
        &root.0,
        Some(Arc::clone(&keys)),
        || {
            older = Some(copied(&table));
            keys.rotate(Realm(1)).expect("a new key");
        },
        false,
    );
    let older = over(&older.expect("copied"));
    match verify_paged_backup(&backup, Some(&older)) {
        Err(BackupError::KeysLack(_)) => {}
        other => panic!("a log under a key that isn't there was verified: {:?}", other.map(|v| v.authenticated)),
    }
    let target = root.0.join("data");
    assert!(matches!(restore_paged(&backup, &target, Some(older), None), Err(BackupError::KeysLack(_))) && !target.exists());
    // THE CONTROL: the keys it was taken under.
    assert!(restore_paged(&backup, &target, Some(keys), None).expect("restored under its keys").authenticated);
}

#[test]
fn a_sealed_backup_that_says_it_is_in_the_clear_is_refused() {
    let root = Dir::new("clear");
    let keys = over(&Arc::new(MemoryKeyTable::new()));
    let backup = backed_up(&root.0, Some(Arc::clone(&keys)), || ());
    verify_paged_backup(&backup, Some(&keys)).expect("THE CONTROL: as it was written");
    rewritten(&backup, |m| {
        m.sealed = false;
        m.mac = None;
    });
    let target = root.0.join("data");
    match restore_paged(&backup, &target, Some(keys), None) {
        Err(BackupError::Manifest(why)) => assert!(why.contains("in the clear"), "{why}"),
        other => panic!("restored with nothing to authenticate it: {other:?}"),
    }
    assert!(!target.exists());
}

/// A backup at `root/backup` of a store with rows in a segment, or none, and rows in
/// its log alone, or none.
fn of_a_shape(root: &Path, at_rest: Option<Arc<AtRest>>, in_a_segment: bool, in_the_log: bool) -> PathBuf {
    let (dir, wal) = (root.join("store"), root.join("store.wal"));
    std::fs::create_dir_all(&dir).expect("dir");
    let (store, cache) = Store::open_paged_dir_with_wal_with(&dir, 8 << 20, &wal, at_rest.clone()).expect("open");
    let graph = KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) };
    let write = |from: u64| {
        for i in from..from + 20 {
            store.put(&graph, &i.to_be_bytes(), StoredValue::Plain(format!("row {i}").into_bytes())).expect("put");
        }
    };
    if in_a_segment {
        write(0);
        store.seal();
        let (_, below) = store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
        store.checkpoint_wal(below.expect("a boundary")).expect("checkpoint");
    }
    if in_the_log {
        write(100);
    }
    let backup = root.join("backup");
    let options =
        PagedBackupOptions { paged_dir: &dir, wal_path: &wal, at_rest, read_bytes_per_sec: 0, after_cut: None, stop: None };
    let made = backup_paged(&store, &backup, &options).expect("backed up");
    assert_eq!(made.segments.is_empty(), !in_a_segment, "the premise: {made:?}");
    backup
}

/// An encrypted store's backup whose manifest was made to say that it is in the clear,
/// or to say nothing that vouches for it, is refused with its keys given and with none,
/// by a restore and by a verification, and nothing is left where it would have gone.
fn no_lie_gets_through(tag: &str, in_a_segment: bool, in_the_log: bool) {
    type Lie = fn(&mut PagedManifest);
    let root = Dir::new(tag);
    let keys = over(&Arc::new(MemoryKeyTable::new()));
    let backup = of_a_shape(&root.0, Some(Arc::clone(&keys)), in_a_segment, in_the_log);
    verify_paged_backup(&backup, Some(&keys)).expect("THE CONTROL: as it was written");
    let whole = std::fs::read(backup.join(MANIFEST)).expect("the manifest");
    let target = root.0.join("data");
    let lies: [(&str, Lie, &str); 3] = [
        ("in the clear, its MAC out", |m| (m.sealed, m.mac) = (false, None), "says that the backup is in the clear"),
        ("in the clear, its MAC left", |m| m.sealed = false, "it carries the MAC only an encrypted one has"),
        ("its MAC out", |m| m.mac = None, "without its MAC"),
    ];
    for (lie, tell, says) in lies {
        std::fs::write(backup.join(MANIFEST), &whole).expect("the manifest as it was");
        rewritten(&backup, tell);
        for given in [Some(&keys), None] {
            let with = if given.is_some() { "its keys" } else { "no keys" };
            match restore_paged(&backup, &target, given.cloned(), None) {
                Err(BackupError::Manifest(why)) => assert!(why.contains(says), "{lie}, {with}: {why}"),
                other => panic!("{lie}, {with}: restored with nothing to authenticate it: {other:?}"),
            }
            assert!(!target.exists() && !root.0.join("data.restoring").exists(), "{lie}, {with}: something was left");
            match verify_paged_backup(&backup, given) {
                Err(BackupError::Manifest(why)) => assert!(why.contains(says), "{lie}, {with}: {why}"),
                other => panic!("{lie}, {with}: verified with nothing to authenticate it: {:?}", other.map(|v| v.manifest)),
            }
        }
    }
    std::fs::write(backup.join(MANIFEST), &whole).expect("the manifest as it was");
    assert!(restore_paged(&backup, &target, Some(keys), None).expect("THE CONTROL: put back").authenticated);
}

#[test]
fn a_sealed_backup_with_rows_in_segments_and_log_is_not_taken_for_one_in_the_clear() {
    no_lie_gets_through("lie-both", true, true);
}

#[test]
fn a_sealed_backup_all_of_it_in_segments_is_not_taken_for_one_in_the_clear() {
    no_lie_gets_through("lie-segments", true, false);
}

#[test]
fn a_sealed_backup_all_of_it_in_the_log_is_not_taken_for_one_in_the_clear() {
    no_lie_gets_through("lie-log", false, true);
}

/// Nothing was ever written to it: the beacon its log begins with tells.
#[test]
fn a_sealed_backup_of_an_empty_store_is_not_taken_for_one_in_the_clear() {
    no_lie_gets_through("lie-empty", false, false);
}

/// The other way round nothing is refused: a backup in the clear says so, and that
/// nothing proves it, whatever keys are given.
#[test]
fn a_backup_in_the_clear_is_taken_and_said_to_be_unproved() {
    for (tag, in_a_segment, in_the_log) in [("both", true, true), ("segments", true, false), ("log", false, true)] {
        let root = Dir::new(&format!("honest-{tag}"));
        let backup = of_a_shape(&root.0, None, in_a_segment, in_the_log);
        for (name, given) in [("none", None), ("keys", Some(over(&Arc::new(MemoryKeyTable::new()))))] {
            let report = restore_paged(&backup, &root.0.join(name), given, None).unwrap_or_else(|e| panic!("{tag}, {name}: {e}"));
            assert!(!report.authenticated, "{tag}, {name}: said to be proved");
        }
    }
}

#[test]
fn a_moment_beneath_a_purge_is_refused() {
    let root = Dir::new("purge");
    let backup = backed_up(&root.0, None, || ());
    let floor = 1 << 40;
    rewritten(&backup, |m| m.history_floor = floor);
    let target = root.0.join("data");
    match restore_paged(&backup, &target, None, Some(floor - 1)) {
        Err(BackupError::BelowHistoryFloor { .. }) => {}
        other => panic!("restored a moment a purge left part of: {other:?}"),
    }
    assert!(!target.exists());
    // THE CONTROL: the same moment of a backup nothing was purged from.
    rewritten(&backup, |m| m.history_floor = 0);
    restore_paged(&backup, &target, None, Some(floor - 1)).expect("nothing was purged");
}
