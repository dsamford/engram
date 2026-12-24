#![allow(clippy::disallowed_methods)]
//! A rename is durable only once the directory that holds it is synced:
//! until then a power loss can undo it, and the directory names the old file
//! again. The keystore, and the key table where it writes a change whole —
//! its tombstones, a shred, a directory recorded, and every change once its
//! appended ones are as long as it — publish by rename, so each syncs its
//! directory after the rename and before the call that made the change
//! returns (remediation plan M18). A crash in the window between the two
//! hands nothing out, so losing that one rename loses nothing anyone was
//! told. A nonce-stream reservation and a key's making are appended to the
//! table's file instead (L-1777), and the file is synced before the call
//! returns: no rename, so nothing a power loss undoes.

use std::path::PathBuf;
use std::sync::Arc;

use engram_crypto::{DeterministicKeyRng, KeyEpoch, KeyId, KeyRow, KeyTable, WrappedKey};
use engram_key::Realm;
use engram_keystore::{CreateOptions, FileKeyTable, Keystore, UnlockSource};
use engram_observe::{EventTag, Trace, with_crash_at, with_trace};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let p = std::env::temp_dir().join(format!("engram-power-loss-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What engram-log counts each time it makes a rename in a directory durable.
const SYNCED: &str = "log.parent directory synced";

/// That `trace` passed the crash point `renamed` — the rename is done — and
/// synced the directory after it, before the call it traced returned.
fn synced_after(trace: &Trace, renamed: &str, what: &str) {
    assert!(
        trace.counters().contains_key(SYNCED),
        "{what} returned and its directory was never synced: a power loss could undo the rename"
    );
    let events = trace.events();
    let at = events
        .iter()
        .position(|e| e.tag == EventTag::CrashPointPassed && e.name == renamed)
        .unwrap_or_else(|| panic!("{what}: nothing marks the window between its rename and its directory sync ({renamed})"));
    assert!(
        events[at..].iter().any(|e| e.tag == EventTag::Count && e.name == SYNCED),
        "{what}: the directory was synced before the rename, not after it"
    );
}

/// What this crate counts each time a change appended to the key table's
/// file, or its ledger's, is synced.
const APPENDED: &str = "keytable.appended changes synced";

/// That `trace` appended a change and synced the file after its whole frame
/// was written — past the crash point between its head and its check — before
/// the call it traced returned.
fn appended_and_synced(trace: &Trace, what: &str) {
    let events = trace.events();
    let at = events
        .iter()
        .position(|e| e.tag == EventTag::CrashPointPassed && e.name == "keytable.between_write_and_publish")
        .unwrap_or_else(|| panic!("{what}: no change was written"));
    assert!(
        events[at..].iter().any(|e| e.tag == EventTag::Count && e.name == APPENDED),
        "{what} returned and the change it appended was never synced"
    );
    assert!(!trace.counters().contains_key(SYNCED), "{what} renamed a file, which an appended change needs none of");
}

fn row(b: u8) -> KeyRow {
    KeyRow::Live {
        wrapped: WrappedKey {
            custodian: "keystore".into(),
            root_epoch: 1,
            bytes: vec![b; 60],
        },
        created_at_ms: 5,
    }
}

/// What this crate counts each time it publishes a file by a rename written
/// through (Windows).
#[cfg(windows)]
const WRITTEN_THROUGH: &str = "keystore.renamed written through";

/// On Windows the standard library cannot open a directory to sync it, and
/// engram-log's directory sync does nothing there, so a power loss in the
/// moments after a plain rename can undo it — a fence handed out, then
/// rewound with its ledger, and its streams handed out again. The keystore,
/// the key table and its ledger are renamed written through instead: each
/// rename is on disk before the call that made it returns. A reservation is
/// appended to the table's file and its ledger's, and renames neither.
#[cfg(windows)]
#[test]
fn on_windows_the_files_of_keys_are_renamed_written_through() {
    let d = TmpDir::new("write-through");
    let path = d.0.join("keystore.table");
    let t = FileKeyTable::open(&path).expect("open");
    let (recorded, trace) = with_trace(|| t.record_sealed_directory("/srv/engram/data"));
    recorded.expect("a change written whole");
    assert_eq!(
        trace.counters().get(WRITTEN_THROUGH).copied(),
        Some(2),
        "the key table and its ledger were published by renames a power loss can undo"
    );
    let (reserved, trace) = with_trace(|| t.reserve_streams(KeyId::new(Realm(4), KeyEpoch(1)), 4));
    reserved.expect("reserve");
    assert_eq!(trace.counters().get(WRITTEN_THROUGH).copied(), None, "a reservation renamed a file");
    assert_eq!(trace.counters().get(APPENDED).copied(), Some(2), "a reservation's change is not on disk in the table and its ledger");
    drop(t);

    let keys = TmpDir::new("write-through-keystore");
    let src = UnlockSource::File(keys.0.join("unlock"));
    let ks_path = keys.0.join("keystore");
    let rng = Arc::new(DeterministicKeyRng::from_seed(9));
    let (created, trace) =
        with_trace(|| Keystore::create(&ks_path, &src, None, rng.as_ref(), CreateOptions::default()));
    let (mut ks, _) = created.expect("create");
    assert_eq!(trace.counters().get(WRITTEN_THROUGH).copied(), Some(1), "a new keystore");
    let (rotated, trace) = with_trace(|| ks.rotate_root(rng.as_ref()));
    rotated.expect("rotate");
    assert_eq!(trace.counters().get(WRITTEN_THROUGH).copied(), Some(1), "a rewritten keystore");
}

#[test]
fn a_keystore_or_fence_rename_survives_power_loss() {
    let d = TmpDir::new("fence");
    let path = d.0.join("keystore.table");
    let id = KeyId::new(Realm(4), KeyEpoch(1));

    // A fence reservation, a key row: each is appended (L-1777), and durable
    // before it returns.
    let t = FileKeyTable::open(&path).expect("open");
    let (first, trace) = with_trace(|| t.reserve_streams(id, 4));
    let first = first.expect("reserve");
    appended_and_synced(&trace, "reserve_streams");
    let (put, trace) = with_trace(|| t.put(id, row(1)));
    put.expect("put");
    appended_and_synced(&trace, "put");
    // A change written whole — every fence and row with it — is renamed, and
    // its directory synced before it returns.
    let (recorded, trace) = with_trace(|| t.record_sealed_directory("/srv/engram/data"));
    recorded.expect("a change written whole");
    synced_after(&trace, "keytable.between_publish_and_directory_sync", "record_sealed_directory");

    // A crash between the renames of a change written whole and the
    // directory sync, then the power loss they were exposed to: the
    // directory names the previous table (and its ledger) again. The change
    // never returned, so nothing of it was told, and nothing handed out
    // before it is handed out again.
    let ledger = d.0.join("keystore.table.ledger");
    let before = (std::fs::read(&path).expect("the table"), std::fs::read(&ledger).expect("its ledger"));
    let crashed = with_crash_at("keytable.between_publish_and_directory_sync", || {
        t.record_sealed_directory("/srv/engram/more")
    });
    assert!(crashed.is_err(), "the crash between the rename and the directory sync fired");
    drop(t);
    let after_ledger = std::fs::read(&ledger).expect("the ledger the crash left");
    std::fs::write(&path, &before.0).expect("the table's rename the power loss undid");
    std::fs::write(&ledger, &before.1).expect("the ledger's rename the power loss undid");
    let t = FileKeyTable::open(&path).expect("the previous table is whole");
    assert_eq!(t.get(id).expect("get"), Some(row(1)), "an acknowledged row survived");
    let next = t.reserve_streams(id, 4).expect("reserve after the power loss");
    assert!(
        next.start >= first.end,
        "streams {first:?} were handed out before the power loss and {next:?} after it"
    );
    drop(t);

    // A power loss that undid the table's rename and kept its ledger's: the
    // table is older than its ledger, so it is taken for restored, and
    // nothing more is sealed under a key whose fence it holds.
    std::fs::write(&path, &before.0).expect("the table's rename undone");
    std::fs::write(&ledger, &after_ledger).expect("the ledger's rename kept");
    let t = FileKeyTable::open(&path).expect("the table opens");
    assert!(t.restored(), "a table older than its ledger is taken for restored");
    let e = t.reserve_streams(id, 4).expect_err("a fence a restore may have rewound hands out streams");
    assert!(e.to_string().contains("restored"), "the refusal says why: {e}");
    drop(t);

    // The keystore: its creation publishes by link and a root rotation by
    // rename, and each syncs the directory before it returns.
    let keys = TmpDir::new("keystore");
    let src = UnlockSource::File(keys.0.join("unlock"));
    let ks_path = keys.0.join("keystore");
    let rng = Arc::new(DeterministicKeyRng::from_seed(9));
    let (created, trace) =
        with_trace(|| Keystore::create(&ks_path, &src, None, rng.as_ref(), CreateOptions::default()));
    let (mut ks, _) = created.expect("create");
    synced_after(&trace, "keystore.between_publish_and_directory_sync", "Keystore::create");
    let (rotated, trace) = with_trace(|| ks.rotate_root(rng.as_ref()));
    assert_eq!(rotated.expect("rotate"), 2);
    synced_after(&trace, "keystore.between_publish_and_directory_sync", "rotate_root");

    let before = std::fs::read(&ks_path).expect("the keystore as published");
    let crashed = with_crash_at("keystore.between_publish_and_directory_sync", || {
        ks.rotate_root(rng.as_ref())
    });
    assert!(crashed.is_err(), "the crash between the rename and the directory sync fired");
    std::fs::write(&ks_path, &before).expect("the rename the power loss undid");
    let back = Keystore::open(&ks_path, &src, None).expect("the previous keystore is whole");
    assert_eq!(
        back.root_epochs(),
        vec![1, 2],
        "the root generation rotate_root returned is kept; the one it never returned is not"
    );
}

/// A table opened after a crash between a change's renames and its directory
/// sync is appended to only once its directory is synced (L-1956). The open
/// reads the files the renames put in place, which the process that crashed
/// never made durable: a reservation appended to them and acknowledged goes
/// with them when a power loss undoes the renames, and its streams are
/// handed out again — or, the table held to a witness, its realms are fenced
/// as restored.
#[test]
fn a_table_opened_after_a_crash_before_its_directory_sync_appends_nothing_until_it_is_synced() {
    let d = TmpDir::new("open-after-crash");
    let path = d.0.join("keystore.table");
    let id = KeyId::new(Realm(4), KeyEpoch(1));
    let t = FileKeyTable::open(&path).expect("open");
    assert_eq!(t.reserve_streams(id, 4).expect("reserve"), 0..4);
    let crashed = with_crash_at("keytable.between_publish_and_directory_sync", || {
        t.record_sealed_directory("/srv/engram/data")
    });
    assert!(crashed.is_err(), "the crash between the renames and the directory sync fired");
    drop(t);
    let (reserved, trace) = with_trace(|| {
        let t = FileKeyTable::open(&path).expect("the table the crash left opens");
        t.reserve_streams(id, 4)
    });
    assert_eq!(reserved.expect("a reservation after the open"), 4..8);
    let events = trace.events();
    let appended = events
        .iter()
        .position(|e| e.tag == EventTag::Count && e.name == APPENDED)
        .expect("the fixture: the reservation was appended");
    assert!(
        events[..appended].iter().any(|e| e.tag == EventTag::Count && e.name == SYNCED),
        "a reservation was appended to the table a crash left renamed, and acknowledged, before any directory \
         sync made the rename durable"
    );
}
