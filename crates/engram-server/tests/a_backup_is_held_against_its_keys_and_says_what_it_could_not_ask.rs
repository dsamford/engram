#![allow(clippy::disallowed_methods)] // Files and directories of the test's own.
//! A PAGED BACKUP IS HELD AGAINST THE KEYS GIVEN FOR IT, AND WHAT COULD NOT BE
//! ASKED IS SAID. One in the clear has nothing that keys open: with keys given it
//! is verified and restored as without, and nothing says that they proved it. A key
//! whose manager is away opens nothing now: the backup may be whole, and the
//! generations nobody could ask about are counted.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_crypto::{
    Custodian, KeyError, KeyId, KeyMaterial, KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable, SystemKeyRng,
    WrappedKey,
};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::paged_backup::{PagedBackupOptions, backup_paged, restore_paged, restored_wal, verify_paged_backup};
use engram_store::{AtRest, Store, StoredValue};

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("engram-asked-{tag}-{}", std::process::id()));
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

/// A custodian that does not answer for the tenant `away`.
struct Partly {
    all: LocalCustodian,
    away: Option<Realm>,
}

impl Custodian for Partly {
    fn name(&self) -> &str {
        self.all.name()
    }
    fn root_epoch(&self) -> u32 {
        self.all.root_epoch()
    }
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        self.all.wrap(id, material)
    }
    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        if self.away == Some(id.realm) {
            return Err(KeyError::Unavailable { detail: "it does not answer".into() });
        }
        self.all.unwrap(id, wrapped)
    }
}

fn over(table: &Arc<MemoryKeyTable>, away: Option<Realm>) -> Arc<AtRest> {
    let rng = Arc::new(SystemKeyRng::new());
    let all = LocalCustodian::new(vec![(1, [7; 32])], rng.clone());
    let table = Arc::clone(table) as Arc<dyn KeyTable>;
    let ring = KeyRing::new(Arc::new(Partly { all, away }), table, rng, KeyRingConfig::default());
    AtRest::new(Arc::new(ring), Arc::new(|| 1_000))
}

const GRAPH: KeyPrefix =
    KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) };

fn holds(store: &Store) -> Vec<Option<Vec<u8>>> {
    (0..40u64).map(|i| store.get(&GRAPH, &i.to_be_bytes())).collect()
}

/// A backup at `root/backup`: twenty rows in a segment, then what `between` does,
/// then twenty in the log alone. What the store held.
fn backed_up(root: &Path, keys: Option<&Arc<AtRest>>, between: impl FnOnce()) -> (PathBuf, Vec<Option<Vec<u8>>>) {
    let (dir, wal) = (root.join("store"), root.join("store.wal"));
    std::fs::create_dir_all(&dir).expect("dir");
    let (store, cache) = Store::open_paged_dir_with_wal_with(&dir, 8 << 20, &wal, keys.cloned()).expect("open");
    let write = |from: u64| {
        for i in from..from + 20 {
            store.put(&GRAPH, &i.to_be_bytes(), StoredValue::Plain(format!("row {i}").into_bytes())).expect("put");
        }
    };
    write(0);
    store.seal();
    let (_, below) = store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
    store.checkpoint_wal(below.expect("a boundary")).expect("checkpoint");
    between();
    write(20);
    let backup = root.join("backup");
    let options = PagedBackupOptions {
        paged_dir: &dir,
        wal_path: &wal,
        at_rest: keys.cloned(),
        read_bytes_per_sec: 0,
        after_cut: None,
        stop: None,
    };
    backup_paged(&store, &backup, &options).expect("backed up");
    let held = holds(&store);
    (backup, held)
}

#[test]
fn a_backup_in_the_clear_is_restored_in_the_clear_with_keys_given_or_none() {
    let root = Dir::new("clear");
    let (backup, held) = backed_up(&root.0, None, || ());
    let keys = over(&Arc::new(MemoryKeyTable::new()), None);
    keys.ring().provision(Realm(1), 1).expect("a key");
    for (name, keys) in [("none", None), ("given", Some(keys))] {
        let verified = verify_paged_backup(&backup, keys.as_ref())
            .unwrap_or_else(|e| panic!("keys {name}: a backup in the clear does not verify: {e}"));
        assert!(!verified.authenticated, "keys {name}: they are said to have proved it");
        let target = root.0.join(name);
        let report = restore_paged(&backup, &target, keys, None)
            .unwrap_or_else(|e| panic!("keys {name}: a backup in the clear is not restored: {e}"));
        assert_eq!((report.authenticated, report.entries), (false, 20), "keys {name}");
        assert!(!target.join(engram_server::at_rest::MARKER).exists(), "keys {name}: it is marked encrypted");
        let wal = restored_wal(&target).expect("the log's place");
        let (store, _) = Store::open_paged_dir_with_wal(&target, 8 << 20, &wal).expect("it opens");
        assert_eq!(holds(&store), held, "keys {name}");
    }
}

#[test]
fn a_key_that_cannot_be_had_is_counted_and_not_taken_for_asked() {
    let root = Dir::new("away");
    let table = Arc::new(MemoryKeyTable::new());
    let keys = over(&table, None);
    // One generation in the segment, the next in the log.
    let (backup, held) = backed_up(&root.0, Some(&keys), || {
        keys.rotate(Realm(1)).expect("the next generation");
    });
    assert_eq!(verify_paged_backup(&backup, Some(&keys)).expect("it verifies").keys_unasked, 0, "the control: all were asked");
    let partly = over(&table, Some(Realm(1)));
    let away = verify_paged_backup(&backup, Some(&partly)).expect("nothing says that it is not whole");
    assert!(away.authenticated, "the store's own key was there");
    assert_eq!(away.keys_unasked, 2, "a key that could not be had goes unsaid");

    // Restored all the same, and its report says as much: once the keys are there,
    // all of it is.
    let all = restore_paged(&backup, &root.0.join("all"), Some(Arc::clone(&keys)), None).expect("restored");
    assert_eq!(all.keys_unasked, 0, "the control: all were asked");
    let target = root.0.join("partly");
    let report = restore_paged(&backup, &target, Some(partly), None).expect("restored with a key away");
    assert!(report.authenticated, "the store's own key was there");
    assert_eq!(report.keys_unasked, 2, "a restore says nothing of a key that could not be had");
    let wal = restored_wal(&target).expect("the log's place");
    let (store, _) = Store::open_paged_dir_with_wal_with(&target, 8 << 20, &wal, Some(keys)).expect("it opens");
    assert_eq!(holds(&store), held);
}
