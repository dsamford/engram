#![allow(clippy::disallowed_methods)] // Files and directories of the test's own.
//! A BACKUP IS TAKEN BESIDE ITS STORE AND ITS LOG, AND NEVER INTO EITHER. One folder
//! may hold the store's directory, the log and the backups side by side, the log a
//! file of that folder or in a directory of its own. A place inside the store's
//! directory or the log's own is refused, by whatever way it is named, and so is one
//! that holds them; nothing is written there.

use std::path::{Path, PathBuf};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::backup::BackupError;
use engram_server::paged_backup::{
    PagedBackupOptions, PagedManifest, backup_paged, restore_paged, restored_wal, verify_paged_backup,
};
use engram_store::{Store, StoredValue};

/// A folder with a store's directory in it, and its log where the test puts it.
struct Folder {
    root: PathBuf,
    wal: PathBuf,
    store: Option<Store>,
}

fn px() -> KeyPrefix {
    KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) }
}

fn holds(store: &Store) -> Vec<Option<Vec<u8>>> {
    (0..30u64).map(|i| store.get(&px(), &i.to_be_bytes())).collect()
}

/// The log at `wal` of the folder: twenty rows in a segment and ten in the log alone.
fn folder(tag: &str, wal: &str) -> Folder {
    let root = std::env::temp_dir().join(format!("engram-beside-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (dir, wal) = (root.join("store"), root.join(wal));
    std::fs::create_dir_all(&dir).expect("the store's directory");
    std::fs::create_dir_all(wal.parent().expect("the log's directory")).expect("the log's directory");
    let (store, cache) = Store::open_paged_dir_with_wal(&dir, 8 << 20, &wal).expect("open");
    let write = |from: u64, to: u64| {
        for i in from..to {
            store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(format!("crate {i}").into_bytes())).expect("put");
        }
    };
    write(0, 20);
    store.seal();
    store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
    write(20, 30);
    Folder { root, wal, store: Some(store) }
}

impl Folder {
    fn at(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn store(&self) -> &Store {
        self.store.as_ref().expect("open")
    }

    fn back_up(&self, to: &Path) -> Result<PagedManifest, BackupError> {
        let opts = PagedBackupOptions {
            paged_dir: &self.at("store"),
            wal_path: &self.wal,
            at_rest: None,
            read_bytes_per_sec: 0,
            after_cut: None,
            stop: None,
        };
        backup_paged(self.store(), to, &opts)
    }

    /// Backed up to `to`, whole: it verifies, and what is restored of it holds what the store does.
    fn taken(&self, to: &Path) {
        self.back_up(to).unwrap_or_else(|e| panic!("{}: a backup beside its store is refused: {e}", to.display()));
        verify_paged_backup(to, None).unwrap_or_else(|e| panic!("{}: {e}", to.display()));
        let again = self.at("restored");
        let _ = std::fs::remove_dir_all(&again);
        restore_paged(to, &again, None, None).unwrap_or_else(|e| panic!("{}: {e}", to.display()));
        let wal = restored_wal(&again).expect("the log's place");
        let (store, _) = Store::open_paged_dir_with_wal(&again, 8 << 20, &wal).expect("it opens");
        assert_eq!(holds(&store), holds(self.store()), "{}", to.display());
    }

    /// Refused as inside the store or its log, and nothing made there.
    fn inside(&self, to: &Path) {
        let there = to.exists();
        let said = match self.back_up(to) {
            Ok(_) => panic!("{}: a backup was taken inside its own store or log", to.display()),
            Err(e) => e.to_string(),
        };
        assert!(said.contains("the store itself: a backup goes to another place"), "{}: {said}", to.display());
        assert_eq!(to.exists(), there, "{}: a refused backup made it", to.display());
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        self.store = None;
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn store_log_and_backup_lie_side_by_side_in_one_folder() {
    // The log a file of the folder itself, then in a directory of its own, then in the store's.
    for (tag, wal) in [("file", "store.wal"), ("own", "log/engram.wal"), ("within", "store/engram.wal")] {
        let f = folder(&format!("side-{tag}"), wal);
        f.taken(&f.at("backup"));
        f.taken(&f.at("backups/first"));
        // A name that begins as the store's or the log's does is another name.
        f.taken(&f.at("store-backup"));
        f.taken(&f.at("log-backup"));
        assert_eq!(f.store().backup_holds(), 0);
    }
}

#[test]
fn a_backup_inside_the_stores_directory_is_refused() {
    for (tag, wal) in [("file", "store.wal"), ("own", "log/engram.wal"), ("within", "store/engram.wal")] {
        let f = folder(&format!("store-{tag}"), wal);
        f.inside(&f.at("store"));
        f.inside(&f.at("store/backup"));
        f.inside(&f.at("store/backups/first"));
        // By a way in and out again, through a directory that isn't there too.
        f.inside(&f.at("store/../store/backup"));
        let around = f.at("not-made/../store/backup");
        assert!(f.back_up(&around).is_err(), "a way around, out of a directory that isn't there, led into the store");
        assert!(!f.at("not-made").exists() && !f.at("store/backup").exists(), "a refused backup made its way");
        f.taken(&f.at("store/../backup"));
    }
}

#[test]
fn a_backup_inside_the_logs_own_directory_is_refused() {
    let f = folder("log", "log/engram.wal");
    f.inside(&f.at("log"));
    f.inside(&f.at("log/backup"));
    f.inside(&f.at("log/backups/first"));
    f.taken(&f.at("backup"));
}

#[cfg(unix)]
#[test]
fn a_link_that_leads_into_the_store_or_the_log_is_followed() {
    use std::os::unix::fs::symlink;
    let f = folder("link", "log/engram.wal");
    std::fs::create_dir_all(f.at("apart")).expect("dir");
    for (link, to) in [("to-store", "store"), ("to-log", "log"), ("to-apart", "apart")] {
        symlink(f.at(to), f.at(link)).expect("a link");
    }
    f.inside(&f.at("to-store"));
    f.inside(&f.at("to-store/backup"));
    f.inside(&f.at("to-log/backup"));
    // `..` after a link leads out of what the link leads to.
    f.inside(&f.at("to-apart/../store/backup"));
    f.taken(&f.at("to-apart/backup"));

    // The store and its log named by links, and the backup by what they lead to.
    let named = PagedBackupOptions {
        paged_dir: &f.at("to-store"),
        wal_path: &f.at("to-log/engram.wal"),
        at_rest: None,
        read_bytes_per_sec: 0,
        after_cut: None,
        stop: None,
    };
    for to in ["store/backup", "log/backup"] {
        let said = backup_paged(f.store(), &f.at(to), &named).expect_err("inside what the link leads to").to_string();
        assert!(said.contains("the store itself: a backup goes to another place"), "{to}: {said}");
    }
    backup_paged(f.store(), &f.at("backup"), &named).expect("beside them");
}

#[test]
fn a_target_that_holds_the_store_or_its_log_is_refused() {
    for (tag, wal) in [("file", "store.wal"), ("own", "log/engram.wal"), ("deeper", "logs/of/engram.wal")] {
        let f = folder(&format!("holds-{tag}"), wal);
        let mut targets = vec![f.root.clone(), f.at("store/..")];
        if tag == "deeper" {
            targets.push(f.at("logs"));
        }
        for to in targets {
            let said = f.back_up(&to).expect_err("a backup over the store").to_string();
            assert!(said.contains("the store's directory or its log: a backup goes into a directory of its own"), "{}: {said}", to.display());
        }
        assert!(!f.at("INCOMPLETE").exists() && !f.at("segments").exists(), "a refused backup wrote beside the store");
        f.taken(&f.at("backup"));
    }
}
