#![allow(clippy::disallowed_methods)]
//! The file-backed key table: durable before it returns, never half-written,
//! refusing a file it did not write.

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use engram_crypto::{
    Custodian, DeterministicKeyRng, KeyEpoch, KeyError, KeyId, KeyMaterial, KeyRing, KeyRingConfig,
    KeyRow, KeyTable, LocalCustodian, OpenOutcome, Secret, WrappedKey,
};
use engram_key::Realm;
use engram_keystore::FileKeyTable;
use engram_keystore::table::{AnchorRecord, Anchored, GenerationAnchor, WitnessMac, Witnessed};

fn dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("engram-kt-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn ring(table: Arc<FileKeyTable>) -> KeyRing {
    KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [4; 32])], Arc::new(DeterministicKeyRng::from_seed(1)))),
        table as Arc<dyn KeyTable>,
        Arc::new(DeterministicKeyRng::from_seed(2)),
        KeyRingConfig::default(),
    )
}

#[test]
fn a_key_survives_a_restart_and_its_streams_are_never_reissued() {
    let d = dir("restart");
    let path = d.join("keys.tbl");
    let (env, first_stream) = {
        let r = ring(Arc::new(FileKeyTable::open(&path).expect("open")));
        r.provision(Realm(3), 10).expect("provision");
        let mut s = r.sealer(Realm(3)).expect("sealer");
        (s.seal(&Secret::new(b"kept".to_vec())), s.stream())
    };
    let r = ring(Arc::new(FileKeyTable::open(&path).expect("reopen")));
    match r.open(Realm(3), &env, &[]).expect("open") {
        OpenOutcome::Opened(p) => assert_eq!(p.expose(), b"kept"),
        other => panic!("{other:?}"),
    }
    assert!(
        r.sealer(Realm(3)).expect("sealer").stream().0 > first_stream.0,
        "the fence was durable: a restarted process never reissues a stream"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// The built-in custodian, holding back the FIRST wrap it is asked for until
/// the test releases it: the first writer to a new realm is then still
/// between its look at the table and its write when a second writer looks.
struct HoldsTheFirstWrap {
    inner: LocalCustodian,
    gate: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
}

impl Custodian for HoldsTheFirstWrap {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        let held = self.gate.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some((entered, release)) = held {
            entered.send(()).expect("the test waits for the first wrap");
            release.recv().expect("the test releases the first wrap");
        }
        self.inner.wrap(id, material)
    }
    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        self.inner.unwrap(id, wrapped)
    }
}

/// Two first writes to a realm race: both look, find no key, and make one.
/// The second must not replace the first — a value sealed under the first
/// key would open under nothing — so the table is re-read under its lock and
/// the second writer takes the key the first one made.
#[test]
fn concurrent_first_writes_to_a_new_realm_provision_one_key() {
    let d = dir("race");
    let path = d.join("keys.tbl");
    let (entered_tx, entered) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let custodian = Arc::new(HoldsTheFirstWrap {
        inner: LocalCustodian::new(vec![(1, [4; 32])], Arc::new(DeterministicKeyRng::from_seed(1))),
        gate: Mutex::new(Some((entered_tx, release_rx))),
    });
    let table = Arc::new(FileKeyTable::open(&path).expect("open"));
    let r = Arc::new(KeyRing::new(
        custodian,
        table as Arc<dyn KeyTable>,
        Arc::new(DeterministicKeyRng::from_seed(2)),
        KeyRingConfig::default(),
    ));
    let realm = Realm(9);

    // The second writer: it looks first, and is held inside its wrap.
    let second = {
        let r = Arc::clone(&r);
        std::thread::spawn(move || {
            let id = r.provision(realm, 10).expect("the second first write");
            let env = r
                .sealer(realm)
                .expect("sealer")
                .seal(&Secret::new(b"second".to_vec()));
            (id, env)
        })
    };
    entered.recv().expect("the second writer is inside its wrap");
    // The first writer looks while the second has not written: no key yet.
    let first = r.provision(realm, 10).expect("the first write");
    let first_env = r
        .sealer(realm)
        .expect("sealer")
        .seal(&Secret::new(b"first".to_vec()));
    release.send(()).expect("release the second writer");
    let (second_id, second_env) = second.join().expect("the second writer");
    assert_eq!(first, second_id, "both first writes name one key");
    drop(r);

    let r = ring(Arc::new(FileKeyTable::open(&path).expect("reopen")));
    assert_eq!(
        r.current_epoch(realm).expect("current"),
        KeyEpoch(1),
        "one generation was provisioned"
    );
    for (what, env) in [("first", &first_env), ("second", &second_env)] {
        match r.open(realm, env, &[]).expect("open") {
            OpenOutcome::Opened(p) => assert_eq!(p.expose(), what.as_bytes()),
            other => panic!(
                "the value the {what} writer sealed does not open after a restart ({other:?}): \
                 a second first write replaced the key it was sealed under"
            ),
        }
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_file_that_is_not_a_key_table_refuses_rather_than_reading_as_empty() {
    let d = dir("corrupt");
    let path = d.join("keys.tbl");
    std::fs::write(&path, b"ENGRAMKTnot really").expect("write");
    assert!(FileKeyTable::open(&path).is_err());
    std::fs::remove_file(&path).expect("remove");
    assert!(FileKeyTable::open(&path).is_ok(), "the control: the same place with no file there");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_crash_while_rewriting_leaves_the_previous_table_intact() {
    let d = dir("crash");
    let path = d.join("keys.tbl");
    let t = FileKeyTable::open(&path).expect("open");
    let id = |e| KeyId::new(Realm(1), KeyEpoch(e));
    let row = |b: u8| KeyRow::Live {
        wrapped: WrappedKey { custodian: "keystore".into(), root_epoch: 1, bytes: vec![b; 60] },
        created_at_ms: 5,
    };
    t.put(id(1), row(1)).expect("put");
    let crashed = engram_observe::with_crash_at("keytable.between_write_and_publish", || {
        let _ = t.put(id(2), row(2));
    });
    assert!(crashed.is_err());
    // The crashed process is gone, and its hold on the table with it.
    drop(t);
    let reopened = FileKeyTable::open(&path).expect("the previous file is whole");
    assert_eq!(reopened.get(id(1)).expect("get"), Some(row(1)));
    assert_eq!(reopened.get(id(2)).expect("get"), None, "the crashed write never published");
    // Row encoding round-trips, tombstones included, and refuses garbage.
    for r in [row(9), KeyRow::Destroyed { destroyed_at_ms: 77 }] {
        assert_eq!(KeyRow::decode(&r.encode()), Some(r));
    }
    assert_eq!(KeyRow::decode(&[1, 2, 3]), None);
    let _ = std::fs::remove_dir_all(&d);
}

/// A key destroyed on its own — a tombstone, with no shred and no recorded
/// destruction behind it — stays destroyed when a copy of the table from
/// before the tombstone is put back: the ledger's tombstones are re-applied
/// at open, whatever else the table and its ledger record (remediation plan
/// M19). A shred is also re-applied from its own record (NEW-8), so this is
/// the one test of the tombstones alone.
#[test]
fn a_restored_table_never_brings_a_destroyed_key_back() {
    let d = dir("tombstone");
    let path = d.join("keys.tbl");
    let id = KeyId::new(Realm(2), KeyEpoch(1));
    let live = KeyRow::Live {
        wrapped: WrappedKey { custodian: "keystore".into(), root_epoch: 1, bytes: vec![7; 60] },
        created_at_ms: 5,
    };
    let tombstone = KeyRow::Destroyed { destroyed_at_ms: 9 };
    let before = {
        let t = FileKeyTable::open(&path).expect("open");
        t.put(id, live).expect("a live row");
        let before = std::fs::read(&path).expect("a copy of the table before the tombstone");
        t.put(id, tombstone.clone()).expect("the tombstone");
        before
    };
    std::fs::write(&path, before).expect("put the older table back");
    let t = FileKeyTable::open(&path).expect("reopen the restored table");
    assert_eq!(
        t.get(id).expect("get"),
        Some(tombstone),
        "a table restored from before the tombstone brought the destroyed key back"
    );
    drop(t);
    let _ = std::fs::remove_dir_all(&d);
}

/// What reads a table without its lock — `audit verify`, an export opened
/// offline, a data backup's keys — reads its ledger too, and writes nothing:
/// a table put back from before a shred, which no server has opened since,
/// opens nothing of the shredded realm there either, and is reported
/// restored. A copy kept apart from the ledger — a backup being verified — is
/// read as it is.
#[test]
fn a_reader_of_a_restored_table_never_opens_a_shredded_realm() {
    let d = dir("read-only-restore");
    let path = d.join("keys.tbl");
    let seal = |r: &KeyRing, realm: u32, body: &[u8]| {
        r.sealer(Realm(realm)).expect("sealer").seal(&Secret::new(body.to_vec())).into_vec()
    };
    let (shredded, neighbour, before) = {
        let r = ring(Arc::new(FileKeyTable::open(&path).expect("open")));
        r.provision(Realm(5), 10).expect("provision");
        r.provision(Realm(6), 10).expect("a neighbour");
        let envs = (seal(&r, 5, b"the shredded tenant's row"), seal(&r, 6, b"the neighbour's row"));
        let before = std::fs::read(&path).expect("a copy of the table before the shred");
        r.destroy_realm(Realm(5), 20).expect("the shred");
        (envs.0, envs.1, before)
    };
    std::fs::write(&path, &before).expect("put the older table back");
    let backup = d.join("backup.tbl");
    std::fs::write(&backup, &before).expect("the same copy, kept apart from the ledger");

    let table = Arc::new(FileKeyTable::open_read_only(&path).expect("read without the lock"));
    let r = ring(Arc::clone(&table));
    assert!(
        !matches!(r.open(Realm(5), &shredded, &[]), Ok(OpenOutcome::Opened(_))),
        "a reader of a table restored from before the shred opened the shredded tenant's value"
    );
    assert!(table.restored(), "a table older than its ledger is reported restored to its reader");
    match r.open(Realm(6), &neighbour, &[]).expect("open") {
        OpenOutcome::Opened(p) => assert_eq!(p.expose(), b"the neighbour's row"),
        other => panic!("the neighbour's value does not open to the reader: {other:?}"),
    }
    drop(r);
    drop(table);
    assert_eq!(std::fs::read(&path).expect("the table"), before, "a reader wrote the table");

    let copy = ring(Arc::new(FileKeyTable::open_read_only(&backup).expect("the backup")));
    assert!(
        matches!(copy.open(Realm(5), &shredded, &[]), Ok(OpenOutcome::Opened(_))),
        "a copy with no ledger beside it is read as it is"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// The built-in custodian, refusing every wrap for one realm while `down` is
/// set: a tenant's own key, held in an OpenBao that does not answer. What it
/// wrapped before still unwraps.
struct DownFor {
    inner: LocalCustodian,
    realm: Realm,
    down: AtomicBool,
}

impl Custodian for DownFor {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        if self.down.load(Ordering::SeqCst) && id.realm == self.realm {
            return Err(KeyError::Unavailable { detail: "the custodian does not answer".into() });
        }
        self.inner.wrap(id, material)
    }
    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        self.inner.unwrap(id, wrapped)
    }
}

/// A table restored from an older copy has every live realm moved to a fresh
/// generation before anything is sealed (remediation plan M19) — and a realm
/// whose custodian does not answer then is left where it is, its writes
/// refused by its closed fence, while every other realm is moved and served.
/// A custodian that is down keeps no other tenant from being served. The
/// restore stays pending, so the next start moves the realm it left.
#[test]
fn a_restore_moves_every_realm_its_custodian_can_reach_and_leaves_the_rest_for_the_next_start() {
    let d = dir("settle-partial");
    let path = d.join("keys.tbl");
    let custodian = Arc::new(DownFor {
        inner: LocalCustodian::new(vec![(1, [4; 32])], Arc::new(DeterministicKeyRng::from_seed(1))),
        realm: Realm(7),
        down: AtomicBool::new(false),
    });
    let over = |table: &Arc<FileKeyTable>| {
        KeyRing::new(
            Arc::clone(&custodian) as Arc<dyn Custodian>,
            Arc::clone(table) as Arc<dyn KeyTable>,
            Arc::new(DeterministicKeyRng::from_seed(2)),
            KeyRingConfig::default(),
        )
    };
    let before = {
        let r = over(&Arc::new(FileKeyTable::open(&path).expect("open")));
        r.provision(Realm(3), 10).expect("provision");
        r.provision(Realm(7), 10).expect("provision the realm whose custodian goes down");
        let before = std::fs::read(&path).expect("a copy of the table");
        r.sealer(Realm(3)).expect("a fence moved on after the copy");
        before
    };
    std::fs::write(&path, before).expect("put the older table back");

    custodian.down.store(true, Ordering::SeqCst);
    let table = Arc::new(FileKeyTable::open(&path).expect("the restored table opens"));
    let r = over(&table);
    let settled = r
        .settle_restore(20)
        .expect("a realm whose custodian does not answer stopped every other realm");
    assert!(
        matches!(settled[..], [(Realm(3), Ok(KeyEpoch(2))), (Realm(7), Err(_))]),
        "realm 3 moved, realm 7 left: {settled:?}"
    );
    assert!(table.restored(), "the restore was settled with a realm left on its rewound fence");
    r.sealer(Realm(3)).expect("the realm moved to a fresh generation seals");
    let refused = r.sealer(Realm(7)).err().expect("the realm left behind sealed under its rewound fence");
    assert!(refused.to_string().contains("restored"), "and says why: {refused}");
    drop(r);
    drop(table);

    custodian.down.store(false, Ordering::SeqCst);
    let table = Arc::new(FileKeyTable::open(&path).expect("the next start"));
    let r = over(&table);
    assert!(table.restored(), "the next start finds the restore still pending");
    let settled = r.settle_restore(30).expect("settle");
    assert!(
        settled.iter().all(|(_, moved)| moved.is_ok()) && settled.iter().any(|(realm, _)| *realm == Realm(7)),
        "{settled:?}"
    );
    assert!(!table.restored(), "every realm moved: the restore is settled");
    r.sealer(Realm(7)).expect("moved at last, the realm seals");
    drop(r);
    drop(table);
    let _ = std::fs::remove_dir_all(&d);
}

/// `env` opened under namespace `ns` of realm 3's key at the generation it
/// names.
fn open_in(r: &KeyRing, ns: u32, env: &[u8]) -> Result<Vec<u8>, String> {
    let epoch = engram_crypto::envelope_key_epoch(env).expect("an envelope");
    let dek = r
        .key(KeyId::in_namespace(Realm(3), engram_key::Namespace(ns), epoch))
        .map_err(|e| e.to_string())?;
    engram_crypto::open(&dek, env).map(|s| s.expose().to_vec()).map_err(|e| e.to_string())
}

/// Keys per namespace (remediation plan NEW-3) in the file: a namespace's own
/// key and its tombstone are written and read back (table format 4, ledger
/// format 3), and a dropped namespace's tombstone is re-applied from the
/// ledger when a copy of the table from before the drop is put back — a
/// restore never brings a dropped namespace back.
#[test]
fn a_dropped_namespace_stays_dropped_across_a_restart_and_a_restored_table() {
    let d = dir("namespace");
    let path = d.join("keys.tbl");
    let seal = |r: &KeyRing, ns: u32, body: &[u8]| {
        r.sealer_in(Realm(3), engram_key::Namespace(ns), 10)
            .expect("the namespace's sealer")
            .seal(&Secret::new(body.to_vec()))
            .into_vec()
    };
    let (one, two) = {
        let r = ring(Arc::new(FileKeyTable::open(&path).expect("open")));
        r.provision(Realm(3), 10).expect("provision");
        (seal(&r, 1, b"one"), seal(&r, 2, b"two"))
    };
    let before_the_drop = std::fs::read(&path).expect("a copy of the table before the drop");
    {
        let r = ring(Arc::new(FileKeyTable::open(&path).expect("reopen")));
        assert_eq!(open_in(&r, 2, &two), Ok(b"two".to_vec()), "read back from the file");
        r.drop_namespace(Realm(3), engram_key::Namespace(2), &[], 20).expect("drop");
    }
    {
        let r = ring(Arc::new(FileKeyTable::open(&path).expect("reopen")));
        assert_eq!(r.dropped_namespaces().expect("asks"), vec![(Realm(3), engram_key::Namespace(2))]);
        assert!(open_in(&r, 2, &two).is_err(), "the dropped namespace opened after a restart");
        assert_eq!(open_in(&r, 1, &one), Ok(b"one".to_vec()), "the sibling after a restart");
    }
    std::fs::write(&path, before_the_drop).expect("put the older table back");
    let r = ring(Arc::new(FileKeyTable::open(&path).expect("reopen the restored table")));
    assert!(
        r.is_namespace_dropped(Realm(3), engram_key::Namespace(2)).expect("asks"),
        "a table restored from before the drop brought the namespace back"
    );
    assert!(open_in(&r, 2, &two).is_err(), "the dropped namespace opened under a restored table");
    assert_eq!(open_in(&r, 1, &one), Ok(b"one".to_vec()), "the sibling under a restored table");
    let _ = std::fs::remove_dir_all(&d);
}

/// A data directory encrypted at rest is recorded in the table (remediation
/// plan L6; table format 5, ledger format 4): read back after a restart,
/// read without the lock while another holder serves the table — what a boot
/// with encryption off reads — and kept by the ledger when a copy of the
/// table from before the record is put back, so a restore does not turn a
/// directory whose marker was deleted into one never encrypted.
#[test]
fn an_encrypted_data_directory_stays_recorded_across_a_restart_and_a_restored_table() {
    let d = dir("sealed-dirs");
    let path = d.join("keys.tbl");
    let before = {
        let r = ring(Arc::new(FileKeyTable::open(&path).expect("open")));
        r.provision(Realm(3), 10).expect("provision");
        std::fs::read(&path).expect("a copy of the table before the record")
    };
    {
        let r = ring(Arc::new(FileKeyTable::open(&path).expect("reopen")));
        assert!(!r.sealed_directory("/srv/data").expect("asks"));
        r.record_sealed_directory("/srv/data").expect("record");
        r.record_sealed_directory("/srv/data").expect("recorded already: nothing to write");
        assert!(r.sealed_directory("/srv/data").expect("asks"));
        let unlocked = engram_keystore::recorded_sealed_directories(&path).expect("read without the lock");
        assert_eq!(unlocked.into_iter().collect::<Vec<_>>(), vec!["/srv/data".to_string()]);
    }
    {
        let r = ring(Arc::new(FileKeyTable::open(&path).expect("reopen")));
        assert!(r.sealed_directory("/srv/data").expect("asks"), "the record did not survive a restart");
        assert!(!r.sealed_directory("/srv/other").expect("asks"));
    }
    std::fs::write(&path, before).expect("put the older table back");
    assert!(
        engram_keystore::recorded_sealed_directories(&path)
            .expect("read")
            .contains("/srv/data"),
        "the ledger's record is read beside a restored table"
    );
    let r = ring(Arc::new(FileKeyTable::open(&path).expect("reopen the restored table")));
    assert!(
        r.sealed_directory("/srv/data").expect("asks"),
        "a table restored from before the record lost it"
    );
    assert!(
        engram_keystore::recorded_sealed_directories(&d.join("absent.tbl")).expect("no table").is_empty(),
        "no table records nothing"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A key table of format 4 and its ledger of format 3 — what a build from
/// before the record of encrypted directories wrote — still open (remediation
/// plan L6): their keys open what they sealed, and no directory is recorded.
/// The first record rewrites both at this build's formats, and is read back.
/// The older files are made the way that build wrote them: this build's
/// encoding of the same rows, at the older version, without what the newer
/// formats add, all of it trailing: the counts of recorded directories,
/// opt-ins, witnesses and anchors, the table's count of lost column
/// generations and its flag of losses a restore could not count, and the
/// ledger's count of column generations made.
#[test]
fn a_key_table_and_ledger_of_the_previous_formats_open_with_no_directory_recorded() {
    let d = dir("previous-formats");
    let path = d.join("keys.tbl");
    let ledger = d.join("keys.tbl.ledger");
    let env = {
        let r = ring(Arc::new(FileKeyTable::open(&path).expect("open")));
        r.provision(Realm(3), 10).expect("provision");
        r.sealer(Realm(3)).expect("sealer").seal(&Secret::new(b"kept".to_vec()))
    };
    // The key's making and its streams' reservation are appended after the
    // table (L-1777); the next open writes it whole, and the older formats
    // are made from that.
    drop(FileKeyTable::open(&path).expect("reopen"));
    // Byte 8 is the format, after the eight-byte magic; nothing is recorded,
    // so the files end in `tail` bytes of zeros: the table's counts of
    // directories, of opt-ins, of witnesses, of anchors and of lost column
    // generations, four bytes each, its one-byte flag, and its four-byte
    // count of column generations made for a directory; the ledger's counts
    // of directories, of witnesses, of anchors and of column generations
    // made.
    let older = |at: &std::path::Path, now: u8, then: u8, tail: usize| {
        let mut b = std::fs::read(at).expect("read");
        assert_eq!(b[8], now, "{} is not at this build's format", at.display());
        assert!(b[b.len() - tail..].iter().all(|x| *x == 0), "{} records a directory", at.display());
        b[8] = then;
        b.truncate(b.len() - tail);
        std::fs::write(at, b).expect("write the older format");
    };
    older(&path, 10, 4, 4 * 6 + 1);
    older(&ledger, 7, 3, 4 * 4);

    {
        let table = Arc::new(FileKeyTable::open(&path).expect("a table of format 4 opens"));
        assert!(table.sealed_directories().expect("asks").is_empty(), "a table of format 4 recorded a directory");
        assert!(
            engram_keystore::recorded_sealed_directories(&path).expect("read without the lock").is_empty(),
            "a table of format 4 and a ledger of format 3 recorded a directory"
        );
        let r = ring(Arc::clone(&table));
        match r.open(Realm(3), &env, &[]).expect("open") {
            OpenOutcome::Opened(p) => assert_eq!(p.expose(), b"kept"),
            other => panic!("a key of a format-4 table did not open what it sealed: {other:?}"),
        }
        r.record_sealed_directory("/srv/data").expect("record");
    }
    assert_eq!(std::fs::read(&path).expect("read")[8], 10, "the record did not rewrite the table at format 10");
    assert_eq!(std::fs::read(&ledger).expect("read")[8], 7, "the record did not rewrite the ledger at format 7");
    let table = FileKeyTable::open(&path).expect("reopen");
    assert_eq!(
        table.sealed_directories().expect("asks").into_iter().collect::<Vec<_>>(),
        vec!["/srv/data".to_string()],
        "the record did not survive the upgrade"
    );
    drop(table);
    let _ = std::fs::remove_dir_all(&d);
}

/// The opt-in of a data directory to encryption at rest is recorded in the
/// table from when its store begins to adopt what it holds (remediation plan
/// L6; table format 6): read back after a restart, and without the lock, and
/// cleared by the record that the directory is encrypted. Kept in the table
/// alone: a copy of the table from before it, put back, has lost it, and the
/// directory is refused rather than opted in again. A table of format 5 —
/// directories recorded, no opt-in — still opens, its directories kept.
#[test]
fn a_directory_whose_opt_in_has_begun_is_recorded_until_it_is_recorded_encrypted() {
    let d = dir("opt-ins");
    let path = d.join("keys.tbl");
    let before = {
        let r = ring(Arc::new(FileKeyTable::open(&path).expect("open")));
        r.provision(Realm(3), 10).expect("provision");
        r.record_sealed_directory("/srv/sealed").expect("record");
        std::fs::read(&path).expect("a copy of the table before the opt-in")
    };
    {
        let r = ring(Arc::new(FileKeyTable::open(&path).expect("reopen")));
        r.record_opt_in("/srv/data").expect("record the opt-in");
        r.record_opt_in("/srv/data").expect("recorded already: nothing to write");
    }
    let unlocked = engram_keystore::recorded_opt_ins(&path).expect("read without the lock");
    assert_eq!(unlocked.into_iter().collect::<Vec<_>>(), vec!["/srv/data".to_string()], "the opt-in did not survive a restart");
    {
        let r = ring(Arc::new(FileKeyTable::open(&path).expect("reopen")));
        r.record_sealed_directory("/srv/data").expect("the directory recorded encrypted");
        assert!(r.sealed_directory("/srv/data").expect("asks"));
    }
    assert!(engram_keystore::recorded_opt_ins(&path).expect("read").is_empty(), "the record that the directory is encrypted did not clear its opt-in");

    // Put back from before the opt-in: it is gone, and nothing else is.
    {
        let r = ring(Arc::new(FileKeyTable::open(&path).expect("reopen")));
        r.record_opt_in("/srv/later").expect("record the opt-in");
    }
    std::fs::write(&path, &before).expect("put the older table back");
    assert!(engram_keystore::recorded_opt_ins(&path).expect("read").is_empty(), "a restored table kept an opt-in it was copied before");
    assert!(
        engram_keystore::recorded_sealed_directories(&path).expect("read").contains("/srv/sealed"),
        "a restored table lost a directory recorded encrypted"
    );

    // Format 5: the same rows, without what follows the directories: the
    // counts of opt-ins, of witnesses, of anchors and of lost column
    // generations, the flag of losses a restore could not count, and the
    // count of column generations made for a directory.
    let mut b = before.clone();
    assert_eq!(b[8], 10, "the table is not at this build's format");
    assert_eq!(b[b.len() - 21..], [0; 21], "the table records an opt-in, a witness, an anchor, a loss or a generation made");
    b[8] = 5;
    b.truncate(b.len() - 21);
    std::fs::write(&path, b).expect("write format 5");
    assert!(engram_keystore::recorded_opt_ins(&path).expect("read").is_empty(), "a table of format 5 recorded an opt-in");
    let table = Arc::new(FileKeyTable::open(&path).expect("a table of format 5 opens"));
    assert!(table.sealed_directories().expect("asks").contains("/srv/sealed"), "a table of format 5 lost its directory");
    assert!(table.opt_ins().expect("asks").is_empty());
    ring(Arc::clone(&table)).record_opt_in("/srv/data").expect("record");
    drop(table);
    assert_eq!(std::fs::read(&path).expect("read")[8], 10, "the record did not rewrite the table at format 10");
    let _ = std::fs::remove_dir_all(&d);
}

/// A keystore at `d/keystore`, unlocked by the file `d/unlock`, whose root
/// rotates: what `[keys] root_rotation_days` serves with.
fn rotating_keystore(d: &std::path::Path) -> Arc<engram_keystore::RotatingCustodian> {
    use engram_keystore::{CreateOptions, Keystore, UnlockSource};
    let rng: Arc<dyn engram_crypto::KeyRng> = Arc::new(DeterministicKeyRng::from_seed(3));
    let (ks, _) = Keystore::create(&d.join("keystore"), &UnlockSource::File(d.join("unlock")), None, rng.as_ref(), CreateOptions::default())
        .expect("a keystore");
    Arc::new(ks.into_rotating_custodian(rng))
}

/// How many times `trace` rewrote a key table: each rewrite is one synced
/// temporary, published by a rename.
fn table_rewrites(trace: &engram_observe::Trace) -> usize {
    trace
        .events()
        .iter()
        .filter(|e| e.tag == engram_observe::EventTag::CrashPointPassed && e.name == "keytable.between_write_and_publish")
        .count()
}

/// A root rotation (remediation plan M25) rewraps every row the root wraps,
/// and a file table is rewritten whole, synced and renamed at every write —
/// so a write per row rewrote it once for each, with key creation held for
/// the whole pass (the R4 review's F183). The rotation writes its rewrapped
/// rows in one durable write; every row is under the new root, and every key
/// is the key it was.
#[test]
fn a_root_rotation_writes_its_rewrapped_rows_in_one_durable_write() {
    let d = dir("root-rotation");
    let path = d.join("keys.tbl");
    let keystore = rotating_keystore(&d);
    let over = |table: FileKeyTable| {
        KeyRing::new(
            Arc::clone(&keystore) as Arc<dyn Custodian>,
            Arc::new(table) as Arc<dyn KeyTable>,
            Arc::new(DeterministicKeyRng::from_seed(2)),
            KeyRingConfig::default(),
        )
    };
    let r = over(FileKeyTable::open(&path).expect("open"));
    for realm in 1..=20 {
        r.provision(Realm(realm), 10).expect("provision");
    }
    let sealed = r.sealer(Realm(1)).expect("sealer").seal(&Secret::new(b"under the first root".to_vec()));
    let (rotated, trace) = engram_observe::with_trace(|| r.rotate_root());
    let rotated = rotated.expect("the rotation").expect("a keystore rotates its root");
    assert_eq!(rotated.rewrapped, 20, "every row was rewrapped");
    assert_eq!(
        table_rewrites(&trace),
        1,
        "a root rotation of 20 rows rewrote the key table {} times: a durable write per row",
        table_rewrites(&trace)
    );
    drop(r);
    let table = FileKeyTable::open(&path).expect("reopen");
    for realm in 1..=20 {
        for id in table.keys(Realm(realm)).expect("keys") {
            match table.get(id).expect("row") {
                Some(KeyRow::Live { wrapped, .. }) => {
                    assert_eq!(wrapped.root_epoch, rotated.root, "{id} was left under root {}", wrapped.root_epoch)
                }
                other => panic!("{id}: {other:?}"),
            }
        }
    }
    let r = over(table);
    match r.open(Realm(1), &sealed, &[]).expect("open") {
        OpenOutcome::Opened(p) => assert_eq!(p.expose(), b"under the first root"),
        other => panic!("a value sealed before the rotation does not open after it: {other:?}"),
    }
    drop(r);
    let _ = std::fs::remove_dir_all(&d);
}

/// Every live row's wrapped bytes `table` holds, by key.
fn wrappings(table: &FileKeyTable) -> BTreeMap<KeyId, Vec<u8>> {
    let mut out = BTreeMap::new();
    for realm in table.realms().expect("realms") {
        for id in table.keys(realm).expect("keys") {
            if let Some(KeyRow::Live { wrapped, .. }) = table.get(id).expect("row") {
                out.insert(id, wrapped.bytes);
            }
        }
    }
    out
}

/// The keys of `old` whose wrapped bytes the file at `path` still holds,
/// anywhere in it: written whole, or appended after.
fn still_in_the_file(path: &std::path::Path, old: &BTreeMap<KeyId, Vec<u8>>) -> Vec<KeyId> {
    let file = std::fs::read(path).expect("the table's file");
    old.iter().filter(|(_, bytes)| file.windows(bytes.len()).any(|w| w == bytes.as_slice())).map(|(id, _)| *id).collect()
}

/// A root rotation (remediation plan M25) rewraps every row under a root no
/// copy from before it holds, so a root that leaked opens no row of the live
/// key table — and the live table is its FILE, which a copy of the keystore
/// taken under the old root is tried against. A rewrap appended to the file
/// as a change (L-1777) superseded the old rows only for a reader that
/// applies the changes: the table as written whole still held every row
/// under the old root until its next whole rewrite, which a small table
/// reaches only after 64 KiB of changes, so the keystore's copy and its old
/// root opened every key from the live file. A rewrap writes the table
/// whole: no row's old wrapping is left in the file.
#[test]
fn a_root_rotation_leaves_no_row_under_the_old_root_in_the_tables_file() {
    let d = dir("root-rotation-file");
    let path = d.join("keys.tbl");
    let keystore = rotating_keystore(&d);
    let table = Arc::new(FileKeyTable::open(&path).expect("open"));
    let r = KeyRing::new(
        Arc::clone(&keystore) as Arc<dyn Custodian>,
        Arc::clone(&table) as Arc<dyn KeyTable>,
        Arc::new(DeterministicKeyRng::from_seed(2)),
        KeyRingConfig::default(),
    );
    for realm in 1..=5 {
        r.provision(Realm(realm), 10).expect("provision");
    }
    let old = wrappings(&table);
    assert_eq!(still_in_the_file(&path, &old).len(), old.len(), "the control: the file holds every row's wrapping");
    let (rotated, trace) = engram_observe::with_trace(|| r.rotate_root());
    let rotated = rotated.expect("the rotation").expect("a keystore rotates its root");
    assert_eq!(rotated.rewrapped, old.len(), "every row was rewrapped");
    assert_eq!(appended(&trace), 0, "the rotation's rewrapped rows were appended to the file");
    let left = still_in_the_file(&path, &old);
    assert!(
        left.is_empty(),
        "after a root rotation the key table's file still holds {} of {} rows wrapped under the root it retired: {left:?}",
        left.len(),
        old.len()
    );
    drop(r);
    let _ = std::fs::remove_dir_all(&d);
}

/// A custodian of its own name, its rows wrapped by a local custodian: a
/// tenant's key manager, as far as the ring can tell.
struct Named {
    name: String,
    inner: LocalCustodian,
}

impl Custodian for Named {
    fn name(&self) -> &str {
        &self.name
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        let mut wrapped = self.inner.wrap(id, material)?;
        wrapped.custodian = self.name.clone();
        Ok(wrapped)
    }
    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        let mut as_made = wrapped.clone();
        as_made.custodian = self.inner.name().to_string();
        self.inner.unwrap(id, &as_made)
    }
}

/// A move of a realm's keys to its tenant's key manager — `BIND REALM … KEYS`
/// — rewraps each row under the tenant's key, so the server's own keys open
/// none of them, and a move back does the same the other way. Each rewrap
/// was appended to the file as a change (L-1777), and the table as written
/// whole kept every row under the custodian the realm left: the server's
/// keystore still opened a bound realm's keys from the live file. A rewrap
/// writes the table whole, the move and the move back alike.
#[test]
fn a_realms_rewrap_leaves_no_row_under_the_custodian_it_left_in_the_tables_file() {
    let d = dir("rewrap-file");
    let path = d.join("keys.tbl");
    let table = Arc::new(FileKeyTable::open(&path).expect("open"));
    let r = ring(Arc::clone(&table));
    let tenant: Arc<dyn Custodian> = Arc::new(Named {
        name: "tenant-key".into(),
        inner: LocalCustodian::new(vec![(1, [9; 32])], Arc::new(DeterministicKeyRng::from_seed(6))),
    });
    r.register(Arc::clone(&tenant));
    r.provision(Realm(3), 10).expect("provision");
    r.rotate(Realm(3), 11).expect("a second generation");
    r.provision(Realm(4), 10).expect("a neighbour");
    for (what, to) in [("BIND", Some(Arc::clone(&tenant))), ("UNBIND", None)] {
        let old: BTreeMap<KeyId, Vec<u8>> = wrappings(&table).into_iter().filter(|(id, _)| id.realm == Realm(3)).collect();
        assert!(old.len() >= 2, "the control: realm 3 holds rows to move: {old:?}");
        let (moved, trace) = engram_observe::with_trace(|| r.move_realm(Realm(3), to));
        assert_eq!(moved.expect("the move"), old.len(), "{what}: every row of the realm was rewrapped");
        assert_eq!(appended(&trace), 0, "{what}: the realm's rewrapped rows were appended to the file");
        let left = still_in_the_file(&path, &old);
        assert!(
            left.is_empty(),
            "after {what} the key table's file still holds {} of the realm's {} rows wrapped by the custodian it left: {left:?}",
            left.len(),
            old.len()
        );
    }
    drop(r);
    let _ = std::fs::remove_dir_all(&d);
}

/// A realm's move to its tenant's key manager, or back — `BIND REALM … KEYS`,
/// `UNBIND` — rewraps every row of the realm, and a file table is written
/// whole for a rewrap (L-1853). A write per row rewrote the whole table once
/// for each: about 3.2 MB per row moved at 10,000 tenants. The realm's
/// rewrapped rows are written in one durable write, all or none, the move
/// and the move back alike, and every row is where the move left it.
#[test]
fn a_realms_move_rewrites_the_key_table_once_whatever_its_rows() {
    let d = dir("rewrap-once");
    let path = d.join("keys.tbl");
    let table = Arc::new(FileKeyTable::open(&path).expect("open"));
    let r = ring(Arc::clone(&table));
    let tenant: Arc<dyn Custodian> = Arc::new(Named {
        name: "tenant-key".into(),
        inner: LocalCustodian::new(vec![(1, [9; 32])], Arc::new(DeterministicKeyRng::from_seed(6))),
    });
    r.register(Arc::clone(&tenant));
    r.provision(Realm(3), 10).expect("provision");
    for at in 11..15 {
        r.rotate(Realm(3), at).expect("another generation");
    }
    r.create_column_key(Realm(3), 15).expect("a column key");
    r.provision(Realm(4), 10).expect("a neighbour");
    let sealed = r.sealer(Realm(3)).expect("sealer").seal(&Secret::new(b"moved and back".to_vec()));
    for (what, to, by) in [("BIND", Some(Arc::clone(&tenant)), "tenant-key"), ("UNBIND", None, "keystore")] {
        let (moved, trace) = engram_observe::with_trace(|| r.move_realm(Realm(3), to));
        let moved = moved.unwrap_or_else(|e| panic!("{what}: {e}"));
        assert!(moved >= 6, "the control: {what} moved realm 3's {moved} rows, not every generation and its column key");
        assert_eq!(
            table_rewrites(&trace),
            1,
            "{what}: a move of {moved} rows rewrote the key table {} times: a durable write per row",
            table_rewrites(&trace)
        );
        for id in table.keys(Realm(3)).expect("keys") {
            match table.get(id).expect("row") {
                Some(KeyRow::Live { wrapped, .. }) => assert_eq!(wrapped.custodian, by, "{what}: {id} was left behind"),
                other => panic!("{what}: {id}: {other:?}"),
            }
        }
    }
    drop((r, table));
    let r = ring(Arc::new(FileKeyTable::open(&path).expect("reopen")));
    match r.open(Realm(3), &sealed, &[]).expect("open") {
        OpenOutcome::Opened(p) => assert_eq!(p.expose(), b"moved and back"),
        other => panic!("a value sealed before the moves does not open after them: {other:?}"),
    }
    drop(r);
    let _ = std::fs::remove_dir_all(&d);
}

/// OpenBao's Transit, as far as a ring over a file table can tell: a custodian
/// named `bao`, its own root, counting what it is asked — or, the keystore
/// it is moved from, counted the same.
struct Counted {
    inner: Named,
    remote: bool,
    wraps: std::sync::atomic::AtomicUsize,
    unwraps: std::sync::atomic::AtomicUsize,
}

impl Counted {
    fn bao() -> Arc<Counted> {
        Arc::new(Counted {
            inner: Named {
                name: "bao".into(),
                inner: LocalCustodian::new(vec![(1, [9; 32])], Arc::new(DeterministicKeyRng::from_seed(7))),
            },
            remote: true,
            wraps: std::sync::atomic::AtomicUsize::new(0),
            unwraps: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// The built-in keystore [`ring`] serves with, its root and all, counted.
    fn keystore() -> Arc<Counted> {
        Arc::new(Counted {
            inner: Named {
                name: "keystore".into(),
                inner: LocalCustodian::new(vec![(1, [4; 32])], Arc::new(DeterministicKeyRng::from_seed(1))),
            },
            remote: false,
            wraps: std::sync::atomic::AtomicUsize::new(0),
            unwraps: std::sync::atomic::AtomicUsize::new(0),
        })
    }
    fn asked(&self) -> (usize, usize) {
        (self.wraps.load(Ordering::SeqCst), self.unwraps.load(Ordering::SeqCst))
    }
}

impl Custodian for Counted {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn is_remote(&self) -> bool {
        self.remote
    }
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        self.wraps.fetch_add(1, Ordering::SeqCst);
        self.inner.wrap(id, material)
    }
    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        self.unwraps.fetch_add(1, Ordering::SeqCst);
        self.inner.unwrap(id, wrapped)
    }
}

/// Every live row's custodian `table` holds, by key.
fn custodians(table: &FileKeyTable) -> BTreeMap<KeyId, String> {
    let mut out = BTreeMap::new();
    for realm in table.realms().expect("realms") {
        for id in table.keys(realm).expect("keys") {
            if let Some(KeyRow::Live { wrapped, .. }) = table.get(id).expect("row") {
                out.insert(id, wrapped.custodian);
            }
        }
    }
    out
}

/// A change of the key table's custodian (`keystore change-custodian`)
/// rewraps every row the keystore wraps under OpenBao's Transit, and the live
/// table is its file, which a copy of the keystore is tried against: written
/// whole, as every rewrap is, so no row's keystore wrapping is left anywhere
/// in it — not in what the file held written whole before changes were
/// appended to it, as an appended rewrap would leave them.
#[test]
fn a_custodian_change_leaves_no_row_under_the_custodian_it_left_in_the_tables_file() {
    let d = dir("custodian-change-file");
    let path = d.join("keys.tbl");
    let table = Arc::new(FileKeyTable::open(&path).expect("open"));
    let r = ring(Arc::clone(&table));
    for realm in 1..=5 {
        r.provision(Realm(realm), 10).expect("provision");
        r.stable_key(Realm(realm), 10).expect("its stable key");
    }
    r.namespace_key(Realm(3), engram_key::Namespace(1), 11).expect("a namespace's own key");
    let old = wrappings(&table);
    assert_eq!(still_in_the_file(&path, &old).len(), old.len(), "the control: the file holds every row's wrapping");
    let (changed, trace) = engram_observe::with_trace(|| r.change_custodian("keystore", Counted::bao()));
    assert_eq!(changed.expect("the change").moved, old.len(), "every row was moved");
    assert_eq!(appended(&trace), 0, "the change's rewrapped rows were appended to the file");
    let left = still_in_the_file(&path, &old);
    assert!(
        left.is_empty(),
        "after a change of custodian the key table's file still holds {} of {} rows wrapped by the keystore: {left:?}",
        left.len(),
        old.len()
    );
    drop(r);
    drop(table);
    let reopened = FileKeyTable::open(&path).expect("reopen");
    assert!(custodians(&reopened).values().all(|c| c == "bao"), "a row reopened under the keystore");
    drop(reopened);
    let _ = std::fs::remove_dir_all(&d);
}

/// A change of custodian at 10,000 tenants (the owner's scale rule), each
/// with a data generation and a stable key: the table, rewritten whole and
/// synced at every write, is written once for the 20,000 rows, and the new
/// custodian is asked twice a row — a wrap and the unwrap that proves it —
/// and the old one once. A write per realm, as a move of one realm's keys
/// writes, would rewrite a table of megabytes 10,000 times.
#[test]
fn a_custodian_change_rewrites_the_table_once_at_ten_thousand_realms() {
    const REALMS: u32 = 10_000;
    let d = dir("custodian-change-ten-thousand");
    let path = d.join("keys.tbl");
    let table = Arc::new(FileKeyTable::open(&path).expect("open"));
    let keystore = LocalCustodian::new(vec![(1, [4; 32])], Arc::new(DeterministicKeyRng::from_seed(1)));
    let rows: Vec<(KeyId, KeyRow)> = (1..=REALMS)
        .flat_map(|t| [KeyId::new(Realm(t), KeyEpoch(1)), KeyId::new(Realm(t), engram_crypto::STABLE_EPOCH)])
        .map(|id| {
            let wrapped = keystore.wrap(id, &KeyMaterial::new([(id.realm.0 % 251) as u8; 32])).expect("wrap");
            (id, KeyRow::Live { wrapped, created_at_ms: 5 })
        })
        .collect();
    let n = rows.len();
    table.put_all(rows).expect("every tenant's keys");
    let old = Counted::keystore();
    let r = KeyRing::new(
        Arc::clone(&old) as Arc<dyn Custodian>,
        Arc::clone(&table) as Arc<dyn KeyTable>,
        Arc::new(DeterministicKeyRng::from_seed(2)),
        KeyRingConfig::default(),
    );
    let bao = Counted::bao();
    let (changed, trace) = engram_observe::with_trace(|| r.change_custodian("keystore", Arc::clone(&bao) as Arc<dyn Custodian>));
    let changed = changed.expect("the change");
    assert_eq!((changed.moved, changed.realms), (n, REALMS as usize), "every row of every realm was moved");
    assert_eq!(
        table_rewrites(&trace),
        1,
        "a change of custodian of {n} rows in {REALMS} realms rewrote the key table {} times",
        table_rewrites(&trace)
    );
    assert_eq!(bao.asked(), (n, n), "the new custodian was asked other than a wrap and an unwrap a row");
    assert_eq!(old.asked(), (0, n), "the old custodian was asked other than an unwrap a row");
    drop(r);
    drop(table);
    let reopened = FileKeyTable::open(&path).expect("reopen");
    let held = custodians(&reopened);
    assert_eq!(held.len(), n);
    assert!(held.values().all(|c| c == "bao"), "a row reopened under the keystore");
    drop(reopened);
    let _ = std::fs::remove_dir_all(&d);
}

/// A change of custodian stopped at any of its writes — after every row is
/// rewrapped and none written, between the table's temporary and its rename,
/// between the table and its ledger, or before the directory's sync — leaves
/// a table wholly under one custodian, the keystore's or OpenBao's, which one
/// configuration serves: never a table some of whose rows each wraps, which
/// none does. The next open takes it for no restored table, and a ring with
/// that custodian opens everything sealed before.
#[test]
fn a_custodian_change_stopped_at_any_write_leaves_a_table_wholly_under_one_custodian() {
    for point in [
        "keyring.between_custodian_change_rewrap_and_write",
        "keytable.between_write_and_publish",
        "keytable.between_table_and_ledger",
        "keytable.between_publish_and_directory_sync",
    ] {
        let d = dir(&format!("custodian-change-stopped-{}", point.rsplit('.').next().unwrap_or(point)));
        let path = d.join("keys.tbl");
        let sealed = {
            let r = ring(Arc::new(FileKeyTable::open(&path).expect("open")));
            (1..=4)
                .map(|realm| {
                    r.provision(Realm(realm), 10).expect("provision");
                    r.stable_key(Realm(realm), 10).expect("its stable key");
                    (realm, r.sealer(Realm(realm)).expect("sealer").seal(&Secret::new(vec![realm as u8; 3])))
                })
                .collect::<Vec<_>>()
        };
        let crashed = engram_observe::with_crash_at(point, || {
            let r = ring(Arc::new(FileKeyTable::open(&path).expect("open")));
            r.change_custodian("keystore", Counted::bao()).map(|c| c.moved)
        });
        assert!(crashed.is_err(), "{point}: the change was not stopped there");
        let table = Arc::new(FileKeyTable::open(&path).expect("the table opens after the stop"));
        assert!(!table.restored(), "{point}: a change stopped there left a table found restored");
        let held: BTreeSet<String> = custodians(&table).into_values().collect();
        assert_eq!(held.len(), 1, "{point}: a change stopped there left rows under both custodians: {held:?}");
        let under: Arc<dyn Custodian> = if held.contains("bao") {
            Counted::bao()
        } else {
            Arc::new(LocalCustodian::new(vec![(1, [4; 32])], Arc::new(DeterministicKeyRng::from_seed(1))))
        };
        let r = KeyRing::new(under, Arc::clone(&table) as Arc<dyn KeyTable>, Arc::new(DeterministicKeyRng::from_seed(2)), KeyRingConfig::default());
        for (realm, env) in &sealed {
            match r.open(Realm(*realm), env, &[]).expect("open") {
                OpenOutcome::Opened(p) => assert_eq!(p.expose(), &vec![*realm as u8; 3]),
                other => panic!("{point}: a value sealed before the change does not open after it stopped: {other:?}"),
            }
        }
        // And the change run again finishes it.
        if held.contains("keystore") {
            let again = ring(Arc::clone(&table)).change_custodian("keystore", Counted::bao()).expect("run again");
            assert_eq!(again.moved, 8, "{point}: the change run again did not move every row");
        }
        drop(r);
        drop(table);
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// A witness read only to check it (`read_witness`) finds what holding the
/// table to it would — a table put back from an older copy with its ledger,
/// one whose witness was removed, one current — and does nothing about it:
/// no fence is closed, the table is not reported restored, and not a byte of
/// the table, its ledger or the witness is written. A change of the key
/// table's custodian checks the witness so before it takes the lock and
/// after it has switched, and writes none, which leaves the witness in the
/// format of the build that served the table last.
#[test]
fn a_witness_read_to_check_it_writes_nothing_and_closes_nothing() {
    let d = dir("read-witness");
    let path = d.join("keys.tbl");
    let ledger = d.join("keys.tbl.ledger");
    let data = d.join("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let witness = data.join("witness");
    let id = KeyId::new(Realm(3), KeyEpoch(1));
    {
        let table = FileKeyTable::open(&path).expect("open");
        assert_eq!(table.read_witness(&witness, test_mac()).expect("read"), Witnessed::New, "none written yet");
        assert!(!witness.exists(), "a witness read to check it was written");
        assert_eq!(table.witness(&witness, test_mac()).expect("witnessed"), Witnessed::New);
        table.reserve_streams(id, 16).expect("a block");
        std::fs::copy(&path, d.join("table.copy")).expect("copy the table");
        std::fs::copy(&ledger, d.join("ledger.copy")).expect("copy the ledger");
        table.reserve_streams(id, 16).expect("a block past the copy");
    }
    let bytes = |at: &std::path::Path| std::fs::read(at).ok();
    let files = [path.clone(), ledger.clone(), witness.clone()];
    // Opened again as the server left it: current.
    let before: Vec<_> = files.iter().map(|f| bytes(f)).collect();
    let table = FileKeyTable::open_read_only(&path).expect("read only");
    assert_eq!(table.read_witness(&witness, test_mac()).expect("read"), Witnessed::Current);
    assert_eq!(files.iter().map(|f| bytes(f)).collect::<Vec<_>>(), before, "a witness read to check it wrote a file");
    drop(table);

    // The keys directory put back with its ledger: below the witness.
    std::fs::copy(d.join("table.copy"), &path).expect("put the table back");
    std::fs::copy(d.join("ledger.copy"), &ledger).expect("put its ledger back");
    let table = FileKeyTable::open_read_only(&path).expect("read only");
    let before: Vec<_> = files.iter().map(|f| bytes(f)).collect();
    let found = table.read_witness(&witness, test_mac()).expect("read");
    assert!(matches!(found, Witnessed::Restored { .. }), "a table put back with its ledger was not found below its witness: {found:?}");
    assert!(!table.restored(), "a witness read to check it reported the table restored");
    assert!(!table.fence_closed(id).expect("fence"), "a witness read to check it closed a fence");
    assert_eq!(files.iter().map(|f| bytes(f)).collect::<Vec<_>>(), before, "a witness read to check it wrote a file");
    drop(table);
    let table = FileKeyTable::open(&path).expect("locked");
    let before: Vec<_> = files.iter().map(|f| bytes(f)).collect();
    assert!(matches!(table.read_witness(&witness, test_mac()).expect("read"), Witnessed::Restored { .. }));
    assert!(!table.restored() && !table.fence_closed(id).expect("fence"), "a witness read to check it closed the table");
    assert_eq!(files.iter().map(|f| bytes(f)).collect::<Vec<_>>(), before, "a witness read to check it wrote a file");

    // Removed: found so, and still nothing done.
    let kept = std::fs::read(&witness).expect("the witness");
    std::fs::remove_file(&witness).expect("remove the witness");
    assert!(matches!(table.read_witness(&witness, test_mac()).expect("read"), Witnessed::Removed { .. }));
    assert!(!witness.exists() && !table.restored(), "a witness read to check it wrote one, or closed the table");

    // One that does not verify is refused by name, as holding the table to
    // it refuses it.
    std::fs::write(&witness, &kept).expect("put it back");
    let other: WitnessMac = Arc::new(|_: &[u8]| [7u8; 32]);
    let refused = table.read_witness(&witness, other).expect_err("a witness that does not verify was read");
    assert!(refused.to_string().contains("does not verify"), "{refused}");

    // Holding the table to it does what reading it did not.
    assert!(matches!(table.witness(&witness, test_mac()).expect("held"), Witnessed::Restored { .. }));
    assert!(table.restored() && table.fence_closed(id).expect("fence"));
    drop(table);
    let _ = std::fs::remove_dir_all(&d);
}

/// The keystore's rotating custodian, saying when a root rotation has
/// begun: from then until the rotation's rows are written, the ring makes
/// no key.
struct SaysWhenItRotates {
    inner: Arc<engram_keystore::RotatingCustodian>,
    begun: Mutex<Option<mpsc::Sender<()>>>,
}

impl Custodian for SaysWhenItRotates {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        self.inner.wrap(id, material)
    }
    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        self.inner.unwrap(id, wrapped)
    }
    fn rotate_root(&self) -> Result<Option<u32>, KeyError> {
        let rotated = self.inner.rotate_root();
        if let Some(begun) = self.begun.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = begun.send(());
        }
        rotated
    }
    fn retire_roots_below(&self, epoch: u32) -> Result<(), KeyError> {
        self.inner.retire_roots_below(epoch)
    }
}

/// The budget of a root rotation over a file table of thousands of rows
/// (the R4 review's F183): how long the pass takes, and how long a key made
/// while it runs — a tenant's first write — waits for it, since no key is
/// wrapped while the root changes. Five rounds over 5,000 rows, medians with
/// their ranges. Run with
/// `cargo test --release -p engram-keystore --test file_key_table -- --ignored --nocapture what_a_root_rotation_of_thousands_of_rows_holds_key_creation_for`.
#[test]
#[ignore]
fn what_a_root_rotation_of_thousands_of_rows_holds_key_creation_for() {
    use std::time::{Duration, Instant};
    const ROWS: u32 = 5_000;
    let d = dir("root-rotation-budget");
    let path = d.join("keys.tbl");
    let keystore = rotating_keystore(&d);
    let (begun_tx, begun) = mpsc::channel();
    let custodian = Arc::new(SaysWhenItRotates {
        inner: Arc::clone(&keystore),
        begun: Mutex::new(None),
    });
    let table = Arc::new(FileKeyTable::open(&path).expect("open"));
    let rng = DeterministicKeyRng::from_seed(5);
    let rows = (1..=ROWS)
        .map(|realm| {
            let id = KeyId::new(Realm(realm), KeyEpoch(1));
            let material = KeyMaterial::generate(&rng).expect("a key");
            let wrapped = keystore.wrap(id, &material).expect("wrapped");
            (id, KeyRow::Live { wrapped, created_at_ms: 10 })
        })
        .collect();
    table.put_all(rows).expect("the rows");
    let r = Arc::new(KeyRing::new(
        Arc::clone(&custodian) as Arc<dyn Custodian>,
        Arc::clone(&table) as Arc<dyn KeyTable>,
        Arc::new(DeterministicKeyRng::from_seed(2)),
        KeyRingConfig::default(),
    ));
    let (mut passes, mut waits) = (Vec::new(), Vec::new());
    for round in 0..5u32 {
        *custodian.begun.lock().unwrap_or_else(|e| e.into_inner()) = Some(begun_tx.clone());
        let rotation = {
            let r = Arc::clone(&r);
            std::thread::spawn(move || {
                let t = Instant::now();
                let rotated = r.rotate_root().expect("the rotation").expect("a keystore rotates its root");
                (t.elapsed(), rotated.rewrapped)
            })
        };
        begun.recv_timeout(Duration::from_secs(600)).expect("the rotation began");
        let t = Instant::now();
        r.provision(Realm(ROWS + 1 + round), 10).expect("a key made while the root rotates");
        waits.push(t.elapsed());
        let (pass, rewrapped) = rotation.join().expect("the rotation thread");
        assert!(rewrapped >= ROWS as usize, "the rotation rewrapped {rewrapped} rows of {ROWS}");
        passes.push(pass);
    }
    for (name, a) in [("the rotation's pass", &mut passes), ("a key made meanwhile waited", &mut waits)] {
        a.sort();
        eprintln!("[f183] {name} over {ROWS} rows: {:.1} ms ({:.1}-{:.1})", a[2].as_secs_f64() * 1e3, a[0].as_secs_f64() * 1e3, a[4].as_secs_f64() * 1e3);
    }
    // A write per row held key creation for about 107 s here; one write,
    // for about a tenth of a second.
    assert!(
        waits[2] < Duration::from_secs(2),
        "a key made while a root rotation of {ROWS} rows ran waited {:?}, past its budget of 2 s",
        waits[2]
    );
    drop(r);
    let _ = std::fs::remove_dir_all(&d);
}

/// A MAC for a test's witness: what the server keys under the store's
/// integrity key, keyed by nothing here — a test of when the witness is read
/// and written needs only that it is the same on both sides.
fn test_mac() -> WitnessMac {
    Arc::new(|body: &[u8]| {
        let mut tag = [0u8; 32];
        for (i, b) in body.iter().enumerate() {
            tag[i % 32] = tag[i % 32].rotate_left(3) ^ b;
        }
        tag
    })
}

/// What a change of the key table writes at 10,000 tenants (L-1777, the
/// owner's scale rule): a nonce-stream reservation, and a key's making, write
/// what they change — beside the table, its ledger, its witness and its
/// anchor outside the host — not the whole table. Every tenant here holds a
/// data generation, a namespace's own key and a column key, so the table
/// holds 30,000 rows and the ledger, the witness and the anchor each realm's
/// newest column generation. The table was rewritten whole and synced at
/// every change, its ledger with it, and the witness and the anchor each
/// carried every realm's newest column generation: megabytes a reservation,
/// and about one reservation a tenant at a start. What was written is read
/// back whole by the next open.
#[test]
fn a_reservation_and_a_keys_making_write_what_they_change_at_ten_thousand_tenants() {
    const TENANTS: u32 = 10_000;
    let d = dir("ten-thousand");
    let path = d.join("keys.tbl");
    let data = d.join("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let live = |b: u8| KeyRow::Live {
        wrapped: WrappedKey { custodian: "keystore".into(), root_epoch: 1, bytes: vec![b; 60] },
        created_at_ms: 5,
    };
    let column = |t: u32| KeyId::column(Realm(t), engram_key::Namespace(1), KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
    let anchor = MemoryAnchor::new(std::time::Duration::ZERO);
    let (reserved, block) = {
        let table = FileKeyTable::open(&path).expect("open");
        table.witness(&data.join("witness"), test_mac()).expect("witnessed");
        table.anchor(Arc::clone(&anchor) as Arc<dyn GenerationAnchor>).expect("anchored");
        let rows: Vec<(KeyId, KeyRow)> = (1..=TENANTS)
            .flat_map(|t| {
                [KeyId::new(Realm(t), KeyEpoch(1)), KeyId::namespace(Realm(t), engram_key::Namespace(1)), column(t)]
                    .map(|id| (id, live(t as u8)))
            })
            .collect();
        table.put_all(rows).expect("every tenant's keys");
        // What a change counts in `keytable.bytes written`: the table's
        // frame, or the table written whole; the ledger's frame, or the
        // ledger whole; the witness, written whole, and its file of column
        // generations when one moved. The anchor's record is OpenBao's, and
        // not counted. A change still written whole — a directory recorded —
        // is what every change wrote before (L-1777), measured here at the
        // same size beside the two that are appended.
        let written = |trace: &engram_observe::Trace| trace.counters().get("keytable.bytes written").copied().unwrap_or(0);
        let syncs = |trace: &engram_observe::Trace| {
            ["keytable.appended changes synced", "log.parent directory synced"]
                .map(|c| trace.counters().get(c).copied().unwrap_or(0))
        };
        let (recorded, trace) = engram_observe::with_trace(|| table.record_sealed_directory("/srv/engram/another"));
        recorded.expect("a change written whole");
        let (rewritten, rewritten_syncs) = (written(&trace), syncs(&trace));
        let whole = std::fs::metadata(&path).expect("the table").len();
        let (block, trace) =
            engram_observe::with_trace(|| table.reserve_streams(KeyId::new(Realm(5_000), KeyEpoch(1)), 4096));
        let block = block.expect("a reservation");
        let (reserved, reserved_syncs) = (written(&trace), syncs(&trace));
        let sent = anchor.with(|s| s.columns_sent);
        let (made, trace) = engram_observe::with_trace(|| table.put_new(KeyId::new(Realm(5_001), KeyEpoch(2)), live(9)));
        assert!(made.expect("a key made"), "the fixture: the key was there already");
        let (making, making_syncs) = (written(&trace), syncs(&trace));
        let measured = format!(
            "at {TENANTS} tenants, a table of {whole} bytes: a change written whole counted {rewritten} bytes \
             ({} appended syncs, {} directory syncs), a reservation {reserved} ({} appended syncs, {} directory \
             syncs), a key's making {making} ({} appended syncs, {} directory syncs)",
            rewritten_syncs[0], rewritten_syncs[1], reserved_syncs[0], reserved_syncs[1], making_syncs[0], making_syncs[1]
        );
        eprintln!("[l1777] {measured}");
        assert!(reserved > 0 && making > 0, "the control: what a change writes is counted: {measured}");
        assert!(rewritten > whole, "the control: a change written whole counts the table whole: {measured}");
        for (what, bytes) in [("a reservation", reserved), ("a key's making", making)] {
            assert!(bytes < 4_096, "{what} rewrote what it did not change: {measured}");
        }
        assert_eq!(sent, 0, "a reservation sent the anchor every realm's newest column generation");
        (reserved, block)
    };
    // The next open reads back what was written.
    let table = FileKeyTable::open(&path).expect("reopen");
    assert!(matches!(table.get(KeyId::new(Realm(5_001), KeyEpoch(2))).expect("get"), Some(KeyRow::Live { .. })), "the key made");
    assert!(matches!(table.get(column(TENANTS)).expect("get"), Some(KeyRow::Live { .. })), "a column key");
    let next = table.reserve_streams(KeyId::new(Realm(5_000), KeyEpoch(1)), 4096).expect("a reservation after the open");
    assert!(next.start >= block.end, "streams {block:?} were reserved ({reserved} bytes written) and {next:?} handed out after the open");
    assert_eq!(
        table.witness(&data.join("witness"), test_mac()).expect("witnessed again"),
        Witnessed::Current,
        "the witness fell behind the table"
    );
    assert_eq!(
        table.anchor(Arc::clone(&anchor) as Arc<dyn GenerationAnchor>).expect("anchored again"),
        Anchored::Current,
        "the anchor fell behind the table"
    );
    drop(table);
    let _ = std::fs::remove_dir_all(&d);
}

/// How many changes `trace` appended to a key table's file (L-1777).
fn appended(trace: &engram_observe::Trace) -> u64 {
    trace.counters().get("keytable.changes appended").copied().unwrap_or(0)
}

/// A live row for a test, its wrapped bytes `b`.
fn live_row(b: u8) -> KeyRow {
    KeyRow::Live {
        wrapped: WrappedKey { custodian: "keystore".into(), root_epoch: 1, bytes: vec![b; 60] },
        created_at_ms: 5,
    }
}

/// On Windows a whole write of the key table publishes its new file by a
/// rename over the old, and that rename refused to replace a file another
/// process held open — a backup agent's handle, a virus scanner's, a tool
/// reading it — so every whole write failed while it did, as "Access is
/// denied. (os error 5)" (L-1852). A holder that lets the file be deleted,
/// as the standard library's own opens do, stops it no longer: the table is
/// replaced, as on Unix, the holder still reading what it opened, and the
/// row written whole is what the table holds after a restart.
#[cfg(windows)]
#[test]
fn a_whole_write_replaces_the_key_table_while_another_process_holds_it_open() {
    let d = dir("held-open");
    let path = d.join("keys.tbl");
    let id = KeyId::new(Realm(3), KeyEpoch(1));
    let t = FileKeyTable::open(&path).expect("open");
    t.put(id, live_row(1)).expect("a key made");
    let before = std::fs::read(&path).expect("the table");
    let mut held = std::fs::File::open(&path).expect("another process's handle on the table");
    // A row that replaces another's wrapping, as a rewrap writes it: whole.
    let (put, trace) = engram_observe::with_trace(|| t.put(id, live_row(2)));
    put.unwrap_or_else(|e| panic!("a whole write of the key table failed while another process held it open: {e}"));
    assert_eq!(table_rewrites(&trace), 1, "the control: the row was written whole, not appended");
    assert_eq!(
        trace.counters().get("keystore.renamed over a file another process held open").copied(),
        Some(1),
        "the table was not replaced past its holder"
    );
    let mut read = Vec::new();
    std::io::Read::read_to_end(&mut held, &mut read).expect("the holder reads on");
    assert_eq!(read, before, "the holder no longer reads the file it opened");
    drop((held, t));
    let t = FileKeyTable::open(&path).expect("reopen");
    assert_eq!(t.get(id).expect("the row"), Some(live_row(2)), "the whole write did not land");
    drop(t);
    let _ = std::fs::remove_dir_all(&d);
}

/// A holder that does not let the key table's ledger be replaced stops its
/// rename after the table's own has landed (L-2043): the table holds the
/// change, in memory and on disk, and running it again would make it twice.
/// The refusal says so, naming the ledger, and not to run the change again;
/// once the holder has gone, the next change writes the ledger whole, and
/// the table opens again with both. It said to run the change again, as for
/// the table's own file.
#[cfg(windows)]
#[test]
fn a_ledger_held_open_after_the_tables_change_says_the_change_is_made() {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_SHARE_READ | FILE_SHARE_WRITE: deletion not shared.
    const SHARE_READ_AND_WRITE: u32 = 0x1 | 0x2;
    let d = dir("held-ledger");
    let path = d.join("keys.tbl");
    let ledger = d.join("keys.tbl.ledger");
    let id = KeyId::new(Realm(3), KeyEpoch(1));
    let t = FileKeyTable::open(&path).expect("open");
    t.put(id, live_row(1)).expect("a key made");
    drop(t);
    // Opened again, the table's next whole write writes its ledger whole too.
    let t = FileKeyTable::open(&path).expect("reopen");
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_AND_WRITE)
        .open(&ledger)
        .expect("another process's handle on the ledger, sharing no deletion");
    let refused = t.put(id, live_row(2)).expect_err("the ledger was replaced under a holder that shares no deletion");
    let said = refused.to_string();
    assert!(
        said.contains("another process holds") && said.contains("keys.tbl.ledger"),
        "refused, but not said as the ledger held open by another process: {said}"
    );
    assert!(
        said.contains(&format!("(pid {})", std::process::id())),
        "refused, but the process holding the ledger is not named: {said}"
    );
    assert!(
        said.contains("the key table holds the change already, so do not run it again")
            && !said.contains("run the change again"),
        "refused, but not said that the change is made and is not to be run again: {said}"
    );
    assert_eq!(t.get(id).expect("the row"), Some(live_row(2)), "the table does not hold the change it said it holds");
    drop(held);
    t.put(id, live_row(3)).expect("the next change, once the holder has gone");
    drop(t);
    let t = FileKeyTable::open(&path).expect("opened with the ledger written whole again");
    assert_eq!(t.get(id).expect("the row"), Some(live_row(3)), "the next change did not land");
    drop(t);
    let _ = std::fs::remove_dir_all(&d);
}

/// A holder that does not let the key table be deleted still stops its
/// whole write, on any filesystem: that is the holder's choice. The write is
/// refused by name, saying that another process holds the table open and
/// that the change is to be run again once that process has closed it,
/// rather than as "Access is denied" (L-1852). Nothing runs it again: the
/// table holds what it held, and the change lands when it is run again once
/// the holder has gone. The refusal said the table was replaced once that
/// process closed it, which nothing does.
#[cfg(windows)]
#[test]
fn a_whole_write_stopped_by_a_holder_of_the_key_table_is_refused_by_name() {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_SHARE_READ | FILE_SHARE_WRITE: deletion not shared.
    const SHARE_READ_AND_WRITE: u32 = 0x1 | 0x2;
    let d = dir("held-unshared");
    let path = d.join("keys.tbl");
    let id = KeyId::new(Realm(3), KeyEpoch(1));
    let t = FileKeyTable::open(&path).expect("open");
    t.put(id, live_row(1)).expect("a key made");
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_AND_WRITE)
        .open(&path)
        .expect("another process's handle on the table, sharing no deletion");
    let refused = t.put(id, live_row(2)).expect_err("the table was replaced under a holder that shares no deletion");
    let said = refused.to_string();
    assert!(
        said.contains("another process holds") && said.contains("keys.tbl"),
        "refused, but not said as the table held open by another process: {said}"
    );
    // The holder named, as the Restart Manager knows it: here this test's own
    // process holds the handle (L-2042).
    assert!(
        said.contains(&format!("(pid {})", std::process::id())),
        "refused, but the process holding the table is not named: {said}"
    );
    assert!(
        said.contains("run the change again once that process has closed it") && !said.contains("is replaced once"),
        "refused, but not said that the change lands only when it is run again: {said}"
    );
    assert_eq!(t.get(id).expect("the row"), Some(live_row(1)), "a refused whole write changed the table");
    drop(held);
    t.put(id, live_row(2)).expect("the change run again, once the holder has gone");
    drop(t);
    let t = FileKeyTable::open(&path).expect("reopen");
    assert_eq!(t.get(id).expect("the row"), Some(live_row(2)), "the whole write did not land");
    drop(t);
    let _ = std::fs::remove_dir_all(&d);
}

/// A change is appended to the table's file while the changes appended since
/// it was last written whole are no longer than it was then (L-1777): one
/// longer is written whole, as is the change after the appended ones reach
/// the table's length, so a table's rewrites are spread over as many changes
/// as it is long. Everything reads back after a restart, the appended change
/// in what was written whole after it.
#[test]
fn a_change_as_long_as_the_table_is_written_whole_and_a_short_one_appended() {
    let d = dir("appended-or-whole");
    let path = d.join("keys.tbl");
    let rows = |from: u32, n: u32| (from..from + n).map(|r| (KeyId::new(Realm(r), KeyEpoch(1)), live_row(r as u8))).collect::<Vec<_>>();
    let len = || std::fs::metadata(&path).expect("the table").len();
    let block = {
        let t = FileKeyTable::open(&path).expect("open");
        // Longer than the least a table appends: written whole.
        let (put, trace) = engram_observe::with_trace(|| t.put_all(rows(1, 1_000)));
        put.expect("a thousand keys");
        assert_eq!(appended(&trace), 0, "a change longer than the table it follows was appended");
        let whole = len();
        let (block, trace) = engram_observe::with_trace(|| t.reserve_streams(KeyId::new(Realm(1), KeyEpoch(1)), 4));
        let block = block.expect("a reservation");
        assert_eq!(appended(&trace), 1, "a reservation was not appended");
        assert!(len() > whole && len() - whole < 128, "a reservation grew the table from {whole} to {} bytes", len());
        // As long as the table again: written whole, with what was appended.
        let (put, trace) = engram_observe::with_trace(|| t.put_all(rows(1_001, 1_200)));
        put.expect("twelve hundred more");
        assert_eq!(appended(&trace), 0, "a change that would take the appended ones past the table's length was appended");
        block
    };
    let t = FileKeyTable::open(&path).expect("reopen");
    assert_eq!(t.realms().expect("realms").len(), 2_200, "the keys written whole and appended");
    let next = t.reserve_streams(KeyId::new(Realm(1), KeyEpoch(1)), 4).expect("a reservation");
    assert!(next.start >= block.end, "streams {block:?} were reserved and {next:?} handed out after the restart");
    drop(t);
    let _ = std::fs::remove_dir_all(&d);
}

/// A change a crash cut short as it was appended — its bytes part written —
/// is no change (L-1777): the table reads up to its last whole change, the
/// next open writes it whole without what the crash left, and the changes
/// after it are kept. And an appended change whose check does not match is no
/// change either, nor anything after it: its ledger, written after it, then
/// shows the table put back, and nothing more is sealed under its keys until
/// they move.
#[test]
fn a_change_cut_short_or_altered_as_it_was_appended_is_no_change() {
    let d = dir("appended-cut");
    let path = d.join("keys.tbl");
    let id = KeyId::new(Realm(3), KeyEpoch(1));
    {
        let t = FileKeyTable::open(&path).expect("open");
        assert_eq!(t.reserve_streams(id, 4).expect("a reservation"), 0..4);
    }
    // A frame a crash cut short: its length says 40 bytes, and 6 follow.
    let whole = std::fs::read(&path).expect("the table");
    let cut = [&whole[..], &[0, 0, 0, 40, 1, 2, 3, 4, 5, 6][..]].concat();
    std::fs::write(&path, &cut).expect("the crash's leavings");
    {
        let t = FileKeyTable::open(&path).expect("a table a crash cut short opens");
        assert!(!t.restored(), "a change cut short was taken for a table put back");
        assert_eq!(t.reserve_streams(id, 4).expect("a reservation after the open"), 4..8, "the whole change was lost");
    }
    let after = std::fs::read(&path).expect("the table");
    assert!(!after.ends_with(&cut[whole.len()..]), "the next open kept what the crash left");
    {
        let t = FileKeyTable::open(&path).expect("reopen");
        assert_eq!(t.reserve_streams(id, 4).expect("a reservation"), 8..12, "a change after the one cut short was lost");
    }
    // The last change's check altered: neither it nor what follows reads.
    let mut altered = std::fs::read(&path).expect("the table");
    let last = altered.len() - 1;
    altered[last] ^= 1;
    std::fs::write(&path, &altered).expect("an altered change");
    let t = FileKeyTable::open(&path).expect("a table with an altered change opens");
    assert!(t.restored(), "a table whose last change does not read, its ledger past it, is not taken for put back");
    let refused = t.reserve_streams(id, 4).expect_err("streams of a key whose fence the table lost were handed out");
    assert!(refused.to_string().contains("restored"), "{refused}");
    drop(t);
    let _ = std::fs::remove_dir_all(&d);
}

/// A column statement's generation is recorded, in the write that makes it,
/// as made for the data directory the statement ran in, until the catalogue
/// commit that names it lands (L-1795): one key table serves every
/// directory booted with the same keys, and the record is what lets the
/// next start of that directory alone destroy a generation whose commit did
/// not land. It reads back after a restart — appended, and then written
/// whole — names its own directory and no other, and ends when it is
/// settled or the generation is destroyed. A table found restored lets go
/// of every record and leaves each generation live: the directory may have
/// been put back with it — a directory restored in the place of the one that
/// made them leaves no witness — and a catalogue as old as the copy does not
/// name a generation a newer one names.
#[test]
fn a_column_generation_made_for_a_directory_is_recorded_until_its_commit_lands() {
    let d = dir("made-for");
    let path = d.join("keys.tbl");
    let data = d.join("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let witness = data.join("witness");
    let column = |e: u32| KeyId::column(Realm(3), engram_key::Namespace(1), KeyEpoch(engram_crypto::COLUMN_EPOCHS.start + e));
    {
        let t = FileKeyTable::open(&path).expect("open");
        t.witness(&witness, test_mac()).expect("witnessed");
        for e in 0..3 {
            assert!(t.put_new_made_for(column(e), live_row(e as u8), "/srv/a").expect("made"));
        }
        assert!(t.put_new_made_for(column(3), live_row(3), "/srv/b").expect("made"));
        assert!(t.put_new(column(4), live_row(4)).expect("made"), "a generation made for no directory");
        assert!(!t.put_new_made_for(column(4), live_row(5), "/srv/a").expect("asked"), "a second making of one id");
        assert_eq!(t.made_for("/srv/a"), Ok(vec![column(0), column(1), column(2)]), "each recorded for its directory");
        t.settle_made_for(&[column(0)]).expect("a commit landed");
        t.put(column(1), KeyRow::Destroyed { destroyed_at_ms: 9 }).expect("a generation destroyed");
        assert_eq!(t.made_for("/srv/a"), Ok(vec![column(2)]), "a settled or destroyed generation is still recorded");
        assert_eq!(t.made_for("/srv/b"), Ok(vec![column(3)]), "another directory's record");
    }
    for when in ["appended", "written whole"] {
        let t = FileKeyTable::open(&path).expect("reopen");
        assert_eq!(t.made_for("/srv/a"), Ok(vec![column(2)]), "{when}: the record did not read back");
        assert_eq!(t.made_for("/srv/b"), Ok(vec![column(3)]), "{when}: another directory's record did not read back");
        assert_eq!(t.witness(&witness, test_mac()).expect("witnessed again"), Witnessed::Current, "{when}");
    }
    // A restore found: the witness the table records writing is gone.
    std::fs::remove_file(&witness).expect("the witness goes");
    let t = FileKeyTable::open(&path).expect("reopen");
    let (found, trace) = engram_observe::with_trace(|| t.witness(&witness, test_mac()));
    assert!(matches!(found, Ok(Witnessed::Removed { .. })), "the control: the table is taken for put back: {found:?}");
    assert_eq!(
        trace.counters().get("keytable.column generations made for a directory a restore left live").copied(),
        Some(2),
        "a restore found did not let go of the records"
    );
    for (dir, id) in [("/srv/a", column(2)), ("/srv/b", column(3))] {
        assert_eq!(t.made_for(dir), Ok(Vec::new()), "{dir}'s record outlived a restore found");
        assert!(matches!(t.get(id).expect("get"), Some(KeyRow::Live { .. })), "a restore found destroyed {id}");
    }
    drop(t);
    let t = FileKeyTable::open(&path).expect("reopen");
    assert_eq!(t.made_for("/srv/a"), Ok(Vec::new()), "a record let go of came back at the next open");
    drop(t);
    let _ = std::fs::remove_dir_all(&d);
}

/// The name the key table records a data directory's made-for records under:
/// its canonical path, as the server names it.
fn directory_name(dir: &std::path::Path) -> String {
    std::fs::canonicalize(dir).expect("the data directory").to_string_lossy().into_owned()
}

/// Every file of `from`, a data directory of files alone, copied into `to`.
fn copy_directory(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).expect("the copy");
    for e in std::fs::read_dir(from).expect("the directory").flatten() {
        std::fs::copy(e.path(), to.join(e.file_name())).expect("a file copied");
    }
}

/// The records of column generations made for a data directory go with the
/// directory the key table last wrote its witness in, not with its path
/// (L-1854): the start of a directory destroys each generation its records
/// name that its catalogue does not, and only the directory whose
/// statements made them can tell. A copy booted elsewhere — a backup
/// restored there, with the same keys — and then renamed into the
/// original's place carried the witness the table wrote there, at the
/// table's latest generation, so the table was not taken for restored, and
/// it was handed the records the original's statements left: its start,
/// reading its own older catalogue, would destroy a generation the
/// original's catalogue names, irreversibly. The witness now names the
/// directory it was written for, and one found in another directory's place
/// lets go of that place's records, leaving their generations live.
#[test]
fn a_copy_booted_elsewhere_and_renamed_into_the_originals_place_is_handed_none_of_its_records() {
    let d = dir("renamed-in");
    let path = d.join("keys.tbl");
    let (original, copy, away) = (d.join("original"), d.join("copy"), d.join("away"));
    for p in [&original, &copy] {
        std::fs::create_dir_all(p).expect("a data directory");
    }
    let made = KeyId::column(Realm(3), engram_key::Namespace(1), KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
    let (at_original, at_copy) = (directory_name(&original), directory_name(&copy));
    {
        let t = FileKeyTable::open(&path).expect("open");
        t.witness(&original.join("witness"), test_mac()).expect("witnessed");
        // A column statement of the original whose commit landed, perhaps,
        // and then failed: its record is left.
        assert!(t.put_new_made_for(made, live_row(1), &at_original).expect("made"));
    }
    {
        // The copy, booted elsewhere with the same keys.
        let t = FileKeyTable::open(&path).expect("reopen");
        assert_eq!(t.witness(&copy.join("witness"), test_mac()).expect("witnessed"), Witnessed::New, "the fixture");
        assert_eq!(t.made_for(&at_original), Ok(vec![made]), "the fixture: the original's record is kept for it");
    }
    // The original moved away, and the copy renamed into its place.
    std::fs::rename(&original, &away).expect("the original moved away");
    std::fs::rename(&copy, &original).expect("the copy renamed into its place");
    let t = FileKeyTable::open(&path).expect("reopen");
    let (found, trace) = engram_observe::with_trace(|| t.witness(&original.join("witness"), test_mac()));
    let found = found.expect("the copy's witness verifies");
    assert_eq!(
        t.made_for(&directory_name(&original)),
        Ok(Vec::new()),
        "the copy renamed into the original's place was handed the record the original's statement left ({found:?}): \
         its start would destroy generation {made} against its own older catalogue"
    );
    assert!(matches!(t.get(made).expect("get"), Some(KeyRow::Live { .. })), "the generation was destroyed");
    match &found {
        Witnessed::Moved { from, rehomed, left_live } => {
            assert_eq!(from.as_deref(), Some(at_copy.as_str()), "the witness found does not name where it was written: {found:?}");
            assert_eq!((*rehomed, *left_live), (0, 1), "what the witness found did with the records: {found:?}");
        }
        other => panic!("the witness found in the original's place, written for the copy, was taken for its own: {other:?}"),
    }
    assert_eq!(
        trace.counters().get("keytable.column generations made for a data directory not found as the table last wrote it left live").copied(),
        Some(1),
        "the record let go of is not counted"
    );
    drop(t);
    // Let go of for good: the next open finds none.
    let t = FileKeyTable::open(&path).expect("reopen");
    assert_eq!(t.made_for(&directory_name(&original)), Ok(Vec::new()), "a record let go of came back");
    assert_eq!(t.witness(&original.join("witness"), test_mac()).expect("witnessed again"), Witnessed::Current);
    drop(t);
    let _ = std::fs::remove_dir_all(&d);
}

/// A data directory moved to another path, nothing served between, takes the
/// records of the column generations its statements made with it (L-1854):
/// its start at the new path acts on them as it would have at the old one.
/// They were left at the old path, which no start reads again, so each
/// generation whose commit did not land stayed live, named by nothing. A
/// move leaves nothing at the old path — no witness written for the
/// directory that was there — and that is what tells it from a copy
/// ([`a_copy_booted_elsewhere_while_its_original_is_in_place_is_handed_none_of_its_records`]).
#[test]
fn a_data_directory_moved_to_another_path_takes_its_records_with_it() {
    let d = dir("moved");
    let path = d.join("keys.tbl");
    let (original, moved) = (d.join("original"), d.join("moved"));
    std::fs::create_dir_all(&original).expect("the data directory");
    let made = KeyId::column(Realm(3), engram_key::Namespace(1), KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
    let at_original = directory_name(&original);
    {
        let t = FileKeyTable::open(&path).expect("open");
        t.witness(&original.join("witness"), test_mac()).expect("witnessed");
        assert!(t.put_new_made_for(made, live_row(1), &at_original).expect("made"));
    }
    std::fs::rename(&original, &moved).expect("the directory moved");
    let at_moved = directory_name(&moved);
    {
        let t = FileKeyTable::open(&path).expect("reopen");
        let found = t.witness(&moved.join("witness"), test_mac()).expect("witnessed");
        assert_eq!(
            t.made_for(&at_moved),
            Ok(vec![made]),
            "a data directory moved to another path left its record at the old one ({found:?})"
        );
        assert_eq!(t.made_for(&at_original), Ok(Vec::new()), "the record is still kept for the old path");
        assert_eq!(
            found,
            Witnessed::Moved {
                from: Some(at_original.clone()),
                rehomed: 1,
                left_live: 0,
            },
            "the witness found does not say where the directory was"
        );
    }
    let t = FileKeyTable::open(&path).expect("reopen");
    assert_eq!(t.made_for(&at_moved), Ok(vec![made]), "the record moved with the directory did not read back");
    assert_eq!(t.witness(&moved.join("witness"), test_mac()).expect("witnessed again"), Witnessed::Current);
    drop(t);
    let _ = std::fs::remove_dir_all(&d);
}

/// A copy of a data directory booted at another path while the original is
/// still in its place — a backup restored there with the same keys — is
/// handed none of the original's records (L-1854). A move and a copy both
/// carry the witness written for the original, at the table's latest
/// generation when nothing wrote the table since: a copy taken between a
/// statement's key and its catalogue commit, the original stopped before
/// its settle, holds the catalogue from before the commit. Handed the
/// original's record, its start destroyed the generation the original's
/// catalogue names, whose values the original then could not open. The
/// original's place still holds a witness written for itself, so the
/// directory booted elsewhere is a copy: the records stay with the
/// original, their generations live.
#[test]
fn a_copy_booted_elsewhere_while_its_original_is_in_place_is_handed_none_of_its_records() {
    let d = dir("copied-beside");
    let path = d.join("keys.tbl");
    let (original, copy) = (d.join("original"), d.join("copy"));
    std::fs::create_dir_all(&original).expect("the data directory");
    let made = KeyId::column(Realm(3), engram_key::Namespace(1), KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
    let at_original = directory_name(&original);
    {
        let t = FileKeyTable::open(&path).expect("open");
        t.witness(&original.join("witness"), test_mac()).expect("witnessed");
        // A column statement of the original whose commit landed, perhaps,
        // and whose settle was never written.
        assert!(t.put_new_made_for(made, live_row(1), &at_original).expect("made"));
    }
    // Copied, the original left in place: the copy's witness is the
    // table's latest, as a moved directory's is.
    copy_directory(&original, &copy);
    let at_copy = directory_name(&copy);
    let t = FileKeyTable::open(&path).expect("reopen");
    let (found, trace) = engram_observe::with_trace(|| t.witness(&copy.join("witness"), test_mac()));
    let found = found.expect("the copy's witness verifies");
    assert_eq!(
        t.made_for(&at_copy),
        Ok(Vec::new()),
        "a copy booted elsewhere while its original is in place was handed the record the original's statement left \
         ({found:?}): its start would destroy generation {made} against its own older catalogue"
    );
    assert_eq!(t.made_for(&at_original), Ok(vec![made]), "the original's record was taken from it ({found:?})");
    assert!(matches!(t.get(made).expect("get"), Some(KeyRow::Live { .. })), "the generation was destroyed");
    assert_eq!(
        found,
        Witnessed::Copied {
            from: Some(at_original.clone()),
            left_live: 0,
        },
        "the witness found does not say the directory is a copy of one still in its place"
    );
    assert_eq!(
        trace.counters().get("keytable.column generations made for a data directory moved elsewhere recorded for it there").copied(),
        None,
        "a record was counted as moved with its directory"
    );
    drop(t);
    // And so for good: the next open finds the record where it was.
    let t = FileKeyTable::open(&path).expect("reopen");
    assert_eq!(t.made_for(&at_copy), Ok(Vec::new()), "the copy was handed the record at the next open");
    assert_eq!(t.made_for(&at_original), Ok(vec![made]), "the original's record did not read back");
    // The original's next start (ledger L-2038): the copy's witness wrote
    // the table, so the original's is behind it, and its records are let go
    // of as one found behind lets them go, the generation left live.
    let next = t.witness(&original.join("witness"), test_mac()).expect("the original's witness verifies");
    assert!(
        matches!(next, Witnessed::Behind { left_live: 1, .. }),
        "the original's next start after its copy's did not find its witness behind the table: {next:?}"
    );
    assert_eq!(t.made_for(&at_original), Ok(Vec::new()), "the original's start behind the table kept the record");
    assert!(matches!(t.get(made).expect("get"), Some(KeyRow::Live { .. })), "the generation was destroyed");
    drop(t);
    let _ = std::fs::remove_dir_all(&d);
}

/// A copy of a data directory taken before the table's last change, booted
/// at another path once the original has moved away, is handed none of the
/// original's records (L-1854): its witness, written for the original, is
/// behind the table, so the directory as the table last served it is not
/// this one — the original, moved elsewhere, is — and the copy's catalogue
/// may be older than the commits the records wait on. Only a witness of the
/// table's latest generation takes them: one behind it, rehomed, would hand
/// the copy's start the original's unsettled generations to destroy.
#[test]
fn a_copy_behind_the_table_booted_elsewhere_once_its_original_moved_is_handed_none_of_its_records() {
    let d = dir("copied-behind");
    let path = d.join("keys.tbl");
    let (original, copy, moved) = (d.join("original"), d.join("copy"), d.join("moved"));
    std::fs::create_dir_all(&original).expect("the data directory");
    let made = KeyId::column(Realm(3), engram_key::Namespace(1), KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
    let at_original = directory_name(&original);
    {
        let t = FileKeyTable::open(&path).expect("open");
        t.witness(&original.join("witness"), test_mac()).expect("witnessed");
        assert!(t.put_new_made_for(made, live_row(1), &at_original).expect("made"));
        copy_directory(&original, &copy);
        // One more change of the table, under the original's witness.
        assert!(t.put_new(KeyId::new(Realm(4), KeyEpoch(1)), live_row(2)).expect("another key made"));
    }
    // The original moved away: nothing is left in its place.
    std::fs::rename(&original, &moved).expect("the original moved away");
    let at_copy = directory_name(&copy);
    let t = FileKeyTable::open(&path).expect("reopen");
    let found = t.witness(&copy.join("witness"), test_mac()).expect("the copy's witness verifies");
    assert_eq!(
        t.made_for(&at_copy),
        Ok(Vec::new()),
        "a copy whose witness is behind the table was handed the record its moved original's statement left \
         ({found:?}): its start would destroy generation {made} against its own older catalogue"
    );
    assert_eq!(t.made_for(&at_original), Ok(vec![made]), "the original's record was taken from it ({found:?})");
    assert_eq!(
        found,
        Witnessed::Moved {
            from: Some(at_original.clone()),
            rehomed: 0,
            left_live: 0,
        },
        "the witness found does not say where the directory was, nor what it did with the records"
    );
    drop(t);
    let _ = std::fs::remove_dir_all(&d);
}

/// A witness of format 3 — what a server of the release candidate wrote:
/// its column generations in a file beside it named by their digest, and no
/// data directory — still verifies (L-1854). Read, it names no directory,
/// and is taken for this directory's: the table is current, and the records
/// made for the directory are kept. Its decoding was rewritten beside format
/// 4's, and a witness of format 3 that no longer verified would refuse every
/// upgraded server's boot. The table's next change writes it at format 4,
/// the 97 bytes this build writes.
#[test]
fn a_witness_of_the_third_format_verifies_names_no_directory_and_is_written_at_the_fourth() {
    let d = dir("witness-format-3");
    let path = d.join("keys.tbl");
    let data = d.join("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let witness = data.join("witness");
    let made = KeyId::column(Realm(3), engram_key::Namespace(1), KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
    let at_data = directory_name(&data);
    {
        let t = FileKeyTable::open(&path).expect("open");
        t.witness(&witness, test_mac()).expect("witnessed");
        assert!(t.put_new_made_for(made, live_row(1), &at_data).expect("made"));
    }
    // What a build before format 4 wrote, at the table's generation: the
    // magic, version 3, the generation and the digest of the file of column
    // generations beside it, and their MAC.
    let written = std::fs::read(&witness).expect("the witness");
    assert_eq!((written.len(), written[8]), (97, 4), "the fixture: this build writes format 4");
    let mut body = written[..17 + 32].to_vec();
    body[8] = 3;
    let tag = test_mac()(&body);
    body.extend_from_slice(&tag);
    std::fs::write(&witness, &body).expect("the format-3 witness");
    let t = FileKeyTable::open(&path).expect("reopen");
    let found = t.witness(&witness, test_mac()).expect("a witness of format 3 verifies");
    assert_eq!(found, Witnessed::Current, "a witness of format 3 at the table's generation is not current");
    assert_eq!(t.made_for(&at_data), Ok(vec![made]), "a witness of format 3 let go of the directory's records");
    assert!(!t.restored(), "a table held to a witness of format 3 at its generation was taken for restored");
    let rewritten = std::fs::read(&witness).expect("the witness");
    assert_eq!(
        (rewritten.len(), rewritten[8]),
        (97, 4),
        "the table's next change did not write the witness at format 4"
    );
    drop(t);
    let t = FileKeyTable::open(&path).expect("reopen");
    assert_eq!(t.witness(&witness, test_mac()).expect("witnessed again"), Witnessed::Current);
    assert_eq!(t.made_for(&at_data), Ok(vec![made]), "the record did not read back");
    drop(t);
    let _ = std::fs::remove_dir_all(&d);
}

/// An older copy of a data directory put back in its place, its witness
/// with it, is handed none of the records the directory's statements left
/// after the copy was taken (L-1854): the witness is behind the table, which
/// the directory's statements wrote since, so its catalogue may be older
/// than the commits those records wait on. Kept, its start would destroy a
/// generation the directory it replaced names, wherever that one was kept.
/// They are let go of, their generations left live.
#[test]
fn an_older_copy_of_a_data_directory_put_back_in_its_place_is_handed_none_of_its_records() {
    let d = dir("put-back");
    let path = d.join("keys.tbl");
    let (original, older, away) = (d.join("original"), d.join("older"), d.join("away"));
    std::fs::create_dir_all(&original).expect("the data directory");
    let made = KeyId::column(Realm(3), engram_key::Namespace(1), KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
    let at_original = directory_name(&original);
    {
        let t = FileKeyTable::open(&path).expect("open");
        t.witness(&original.join("witness"), test_mac()).expect("witnessed");
        copy_directory(&original, &older);
        assert!(t.put_new_made_for(made, live_row(1), &at_original).expect("made"));
    }
    std::fs::rename(&original, &away).expect("the directory moved away");
    std::fs::rename(&older, &original).expect("the older copy put back in its place");
    let t = FileKeyTable::open(&path).expect("reopen");
    let found = t.witness(&original.join("witness"), test_mac()).expect("the older witness verifies");
    assert_eq!(
        t.made_for(&directory_name(&original)),
        Ok(Vec::new()),
        "an older copy put back in the directory's place was handed the record a statement left after the copy \
         ({found:?})"
    );
    assert!(matches!(t.get(made).expect("get"), Some(KeyRow::Live { .. })), "the generation was destroyed");
    assert!(
        matches!(found, Witnessed::Behind { left_live: 1, .. }),
        "the witness found does not say it was behind the table, nor what it let go of: {found:?}"
    );
    drop(t);
    let _ = std::fs::remove_dir_all(&d);
}

/// A witness is a few bytes, written whole at every change, and names each
/// realm's newest column generation in a file beside it, by their digest,
/// written only when a column key is made (L-1777): a reservation rewrites the
/// witness alone, and a column key's making writes a new file of them, the one
/// before removed once the witness names the new one. A file of them gone
/// tells nothing of them, and refuses nothing: the witness itself verifies.
#[test]
fn a_witness_names_its_column_generations_in_a_file_written_only_when_one_moves() {
    let d = dir("witness-columns");
    let path = d.join("keys.tbl");
    let data = d.join("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let witness = data.join("witness");
    let beside = || -> Vec<std::path::PathBuf> {
        let mut files: Vec<_> = std::fs::read_dir(&data)
            .expect("the data directory")
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("witness.columns-")))
            .collect();
        files.sort();
        files
    };
    let column = |r: u32| KeyId::column(Realm(r), engram_key::Namespace(1), KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
    {
        let t = FileKeyTable::open(&path).expect("open");
        t.witness(&witness, test_mac()).expect("witnessed");
        assert!(t.put_new(column(3), live_row(3)).expect("a column key"));
        let first = beside();
        assert_eq!(first.len(), 1, "one file of column generations beside the witness: {first:?}");
        t.reserve_streams(KeyId::new(Realm(3), KeyEpoch(1)), 4).expect("a reservation");
        assert_eq!(beside(), first, "a reservation wrote the column generations again");
        assert!(std::fs::metadata(&witness).expect("the witness").len() < 128, "the witness is not a few bytes");
        assert!(t.put_new(column(4), live_row(4)).expect("another column key"));
        let second = beside();
        assert!(second.len() == 1 && second != first, "a column key's making left {second:?} beside the witness");
    }
    {
        let t = FileKeyTable::open(&path).expect("reopen");
        assert_eq!(t.witness(&witness, test_mac()).expect("witnessed again"), Witnessed::Current);
    }
    for f in beside() {
        std::fs::remove_file(f).expect("the column generations' file goes");
    }
    let t = FileKeyTable::open(&path).expect("reopen");
    assert_eq!(
        t.witness(&witness, test_mac()).expect("a witness whose column generations' file is gone is refused"),
        Witnessed::Current
    );
    assert_eq!(beside().len(), 1, "the column generations were not written afresh beside the witness");
    drop(t);
    let _ = std::fs::remove_dir_all(&d);
}

/// A copy of the keys directory taken while a server runs can land between
/// the two renames of one write: the table at that write's generation, its
/// ledger still at the one before. Put back, that table is ahead of its
/// ledger, so the ledger shows no restore, and the open writes the table on
/// past both before anything asks the witness. The live table had moved one
/// write past the copy, so the witness records exactly the generation the
/// open wrote: compared with the table as the open left it, the copy was
/// taken for current and its rewound fence handed the same block of nonce
/// streams out again (the review of the R4 review's F157.b). It is compared
/// with the generation the table was found at.
#[test]
fn a_keys_directory_copied_between_a_tables_write_and_its_ledgers_is_caught_by_its_witness() {
    let d = dir("torn-copy");
    let path = d.join("keys.tbl");
    let ledger = d.join("keys.tbl.ledger");
    let data = d.join("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let witness = data.join("witness");
    let id = KeyId::new(Realm(3), KeyEpoch(1));
    let mut handed_out: BTreeSet<u32> = BTreeSet::new();
    {
        let table = FileKeyTable::open(&path).expect("open");
        assert_eq!(table.witness(&witness, test_mac()).expect("witnessed"), Witnessed::New);
        handed_out.extend(table.reserve_streams(id, 16).expect("a block"));
        // The copy: the ledger from before the next write, the table from
        // after it — what a copy landing between its two renames finds.
        std::fs::copy(&ledger, d.join("ledger.copy")).expect("copy the ledger");
        handed_out.extend(table.reserve_streams(id, 16).expect("a block"));
        std::fs::copy(&path, d.join("table.copy")).expect("copy the table");
        // One more write by the live table: its witness one past the copy.
        handed_out.extend(table.reserve_streams(id, 16).expect("a block"));
    }
    std::fs::copy(d.join("table.copy"), &path).expect("put the table back");
    std::fs::copy(d.join("ledger.copy"), &ledger).expect("put its ledger back");
    let table = FileKeyTable::open(&path).expect("the copy opens");
    let found = table.witness(&witness, test_mac()).expect("its witness verifies");
    assert!(
        matches!(found, Witnessed::Restored { .. }),
        "a table put back with a ledger one write older than it was taken for current: {found:?}"
    );
    assert!(table.restored(), "a table below its witness is not reported restored");
    match table.reserve_streams(id, 16) {
        Ok(block) => assert!(
            block.clone().all(|s| !handed_out.contains(&s)),
            "streams {block:?} were handed out before the copy was put back, and again after it"
        ),
        Err(e) => assert!(e.to_string().contains("restored"), "a closed fence is refused, and says why: {e}"),
    }
    drop(table);
    let _ = std::fs::remove_dir_all(&d);
}

/// A witness removed from the data directory, with the keys directory put
/// back from an older copy, is caught (the P-keyring follow-up): whoever can
/// write both deletes the witness along with the restore, and the table, which
/// took a missing witness for a new one, wrote it afresh at the copy's
/// generation and handed the copy's rewound fence's streams out again. The
/// table records each witness it writes — by its canonical path, in the table
/// and in its ledger — and one it records and does not find is a table that
/// may have been put back.
#[test]
fn a_witness_removed_while_the_keys_directory_is_put_back_is_caught() {
    let d = dir("removed-witness");
    let path = d.join("keys.tbl");
    let ledger = d.join("keys.tbl.ledger");
    let data = d.join("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let witness = data.join("witness");
    let id = KeyId::new(Realm(3), KeyEpoch(1));
    let mut handed_out: BTreeSet<u32> = BTreeSet::new();
    {
        let table = FileKeyTable::open(&path).expect("open");
        assert_eq!(table.witness(&witness, test_mac()).expect("witnessed"), Witnessed::New);
        handed_out.extend(table.reserve_streams(id, 16).expect("a block"));
        // The copy of the whole keys directory, taken once the table had
        // been witnessed.
        std::fs::copy(&path, d.join("table.copy")).expect("copy the table");
        std::fs::copy(&ledger, d.join("ledger.copy")).expect("copy the ledger");
        handed_out.extend(table.reserve_streams(id, 16).expect("a block"));
    }
    std::fs::copy(d.join("table.copy"), &path).expect("put the table back");
    std::fs::copy(d.join("ledger.copy"), &ledger).expect("put its ledger back");
    std::fs::remove_file(&witness).expect("the witness removed");
    let table = FileKeyTable::open(&path).expect("the copy opens");
    let found = table.witness(&witness, test_mac()).expect("held to its witness");
    assert_ne!(
        found,
        Witnessed::New,
        "a witness the table had written, removed while the keys directory was put back, was written afresh"
    );
    assert!(table.restored(), "a table whose witness was removed is not reported restored");
    match table.reserve_streams(id, 16) {
        Ok(block) => assert!(
            block.clone().all(|s| !handed_out.contains(&s)),
            "streams {block:?} were handed out before the copy was put back, and again after it"
        ),
        Err(e) => assert!(e.to_string().contains("restored"), "a closed fence is refused, and says why: {e}"),
    }
    drop(table);
    let _ = std::fs::remove_dir_all(&d);
}

/// A table held to the witnesses of several data directories — a server or a
/// command told no data directory holds it to every one the table records —
/// writes every one of them at each change, not only the last it was held to
/// (L-1535). It kept one witness, so a reservation or a destruction made after
/// rewrote the last directory's alone, and the others fell behind the table:
/// a copy of the keys directory taken after they did, put back, was found at
/// or past their generation and taken for current, its rewound fences handing
/// the same nonce streams out again.
#[test]
fn a_table_held_to_several_witnesses_writes_every_one_at_each_change() {
    let d = dir("two-witnesses");
    let path = d.join("keys.tbl");
    let ledger = d.join("keys.tbl.ledger");
    let (first, second) = (d.join("first"), d.join("second"));
    for data in [&first, &second] {
        std::fs::create_dir_all(data).expect("a data directory");
    }
    let id = KeyId::new(Realm(3), KeyEpoch(1));
    let mut handed_out: BTreeSet<u32> = BTreeSet::new();
    {
        let table = FileKeyTable::open(&path).expect("open");
        assert_eq!(table.witness(&first.join("witness"), test_mac()).expect("witnessed"), Witnessed::New);
        assert_eq!(table.witness(&second.join("witness"), test_mac()).expect("witnessed"), Witnessed::New);
        handed_out.extend(table.reserve_streams(id, 16).expect("a block"));
        // The copy of the whole keys directory, taken after both witnesses
        // were written; then one more write by the live table.
        std::fs::copy(&path, d.join("table.copy")).expect("copy the table");
        std::fs::copy(&ledger, d.join("ledger.copy")).expect("copy the ledger");
        handed_out.extend(table.reserve_streams(id, 16).expect("a block"));
    }
    std::fs::copy(d.join("table.copy"), &path).expect("put the table back");
    std::fs::copy(d.join("ledger.copy"), &ledger).expect("put its ledger back");
    for data in [&first, &second] {
        let table = FileKeyTable::open(&path).expect("the copy opens");
        let found = table.witness(&data.join("witness"), test_mac()).expect("its witness verifies");
        assert!(
            matches!(found, Witnessed::Restored { .. }),
            "the witness in {} fell behind the table's later writes, and a copy of the keys directory put back was \
             taken for current: {found:?}",
            data.display()
        );
        match table.reserve_streams(id, 16) {
            Ok(block) => assert!(
                block.clone().all(|s| !handed_out.contains(&s)),
                "streams {block:?} were handed out before the copy was put back, and again after it"
            ),
            Err(e) => assert!(e.to_string().contains("restored"), "a closed fence is refused, and says why: {e}"),
        }
        drop(table);
        // Put back again for the next directory's look.
        std::fs::copy(d.join("table.copy"), &path).expect("put the table back");
        std::fs::copy(d.join("ledger.copy"), &ledger).expect("put its ledger back");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// A keys directory put back whole — the table with its ledger, which a
/// witness catches — tells a column generation it lost from one never made
/// (L-1566): the witness records each realm's newest column generation, as
/// the ledger does, and the data directory it is kept in is not put back with
/// the copy. A generation the catalogue names past that mark was never made —
/// the catalogue altered or damaged — and is refused by name. The witness
/// recorded the table's generation alone, so every column generation the
/// table did not hold was taken for one the restore may have lost.
#[test]
fn a_keys_directory_put_back_whole_tells_a_lost_column_generation_from_one_never_made() {
    let d = dir("whole-lost");
    let path = d.join("keys.tbl");
    let ledger = d.join("keys.tbl.ledger");
    let data = d.join("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let witness = data.join("witness");
    let (kept, lost) = {
        let table = Arc::new(FileKeyTable::open(&path).expect("open"));
        table.witness(&witness, test_mac()).expect("witnessed");
        let r = ring(Arc::clone(&table));
        r.provision(Realm(3), 10).expect("provision");
        let kept = r.create_column_key(Realm(3), 10).expect("a column key the copy holds");
        std::fs::copy(&path, d.join("table.copy")).expect("copy the table");
        std::fs::copy(&ledger, d.join("ledger.copy")).expect("copy the ledger");
        let lost = r.create_column_key(Realm(3), 20).expect("a column generation made after the copy");
        (kept, lost)
    };
    std::fs::copy(d.join("table.copy"), &path).expect("put the table back");
    std::fs::copy(d.join("ledger.copy"), &ledger).expect("put its ledger back");
    let table = FileKeyTable::open(&path).expect("the copy opens");
    let found = table.witness(&witness, test_mac()).expect("its witness verifies");
    assert!(matches!(found, Witnessed::Restored { .. }), "the fixture: the copy was caught: {found:?}");
    assert!(!table.lost(kept).expect("asks"), "a generation the table holds is not lost");
    assert!(table.lost(lost).expect("asks"), "the generation made after the copy was not taken for lost");
    let never = KeyId::new(Realm(3), KeyEpoch(lost.epoch.0 + 1));
    assert!(
        !table.lost(never).expect("asks"),
        "generation {} of realm 3, past every one ever made, was taken for one the restore lost: a catalogue \
         naming it is no longer told altered",
        never.epoch.0
    );
    let other = KeyId::new(Realm(4), KeyEpoch(lost.epoch.0));
    assert!(!table.lost(other).expect("asks"), "a realm that never had a column key lost one");
    drop(table);
    let _ = std::fs::remove_dir_all(&d);
}

/// The same whole keys directory put back a second time, before the realm
/// makes another column generation, still tells the generation it lost
/// (the review of L-1566). The witness was rewritten, at the restore it
/// caught, with each realm's newest column generation as the copy's ledger
/// recorded it, which a table that holds no row of the lost one never
/// raised: its record went down. The copy put back again was still caught,
/// its table below the witness, but nothing then told that a generation
/// past the copy's had been made, and the lost one read as never made — a
/// catalogue naming it taken for altered, every statement needing it
/// refused, and its key no longer retired by a reseal.
#[test]
fn the_same_keys_directory_put_back_twice_still_tells_the_generation_it_lost() {
    let d = dir("whole-lost-twice");
    let path = d.join("keys.tbl");
    let ledger = d.join("keys.tbl.ledger");
    let data = d.join("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let witness = data.join("witness");
    let lost = {
        let table = Arc::new(FileKeyTable::open(&path).expect("open"));
        table.witness(&witness, test_mac()).expect("witnessed");
        let r = ring(Arc::clone(&table));
        r.provision(Realm(3), 10).expect("provision");
        r.create_column_key(Realm(3), 10).expect("a column key the copy holds");
        std::fs::copy(&path, d.join("table.copy")).expect("copy the table");
        std::fs::copy(&ledger, d.join("ledger.copy")).expect("copy the ledger");
        r.create_column_key(Realm(3), 20).expect("a column generation made after the copy")
    };
    let never = KeyId::new(Realm(3), KeyEpoch(lost.epoch.0 + 1));
    for time in ["first", "second"] {
        std::fs::copy(d.join("table.copy"), &path).expect("put the table back");
        std::fs::copy(d.join("ledger.copy"), &ledger).expect("put its ledger back");
        let table = FileKeyTable::open(&path).expect("the copy opens");
        let found = table.witness(&witness, test_mac()).expect("its witness verifies");
        assert!(matches!(found, Witnessed::Restored { .. }), "the fixture, the {time} time: the copy was caught: {found:?}");
        assert!(
            table.lost(lost).expect("asks"),
            "put back the {time} time, the column generation made after the copy was not taken for lost: it reads as \
             never made"
        );
        assert!(!table.lost(never).expect("asks"), "the {time} time, a generation never made was taken for lost");
        drop(table);
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// A witness of format 1 — the table's generation alone, written by a build
/// before the witness recorded column generations — still verifies (L-1566):
/// a table below it is caught as one put back, and since the witness tells
/// nothing of column generations, one the table holds no row of may be one
/// the restore lost, and reads as lost.
#[test]
fn a_witness_of_the_first_format_still_catches_a_restore_and_tells_nothing_of_column_generations() {
    let d = dir("witness-format-1");
    let path = d.join("keys.tbl");
    let data = d.join("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let witness = data.join("witness");
    let kept = {
        let table = Arc::new(FileKeyTable::open(&path).expect("open"));
        let r = ring(Arc::clone(&table));
        r.provision(Realm(3), 10).expect("provision");
        r.create_column_key(Realm(3), 10).expect("a column key the table holds")
    };
    // What a build before format 2 wrote: the magic, version 1, the
    // generation, and their MAC — a generation past the table's.
    const AHEAD: u64 = 1_000;
    let mut body = b"ENGRAMKW".to_vec();
    body.push(1);
    body.extend_from_slice(&AHEAD.to_be_bytes());
    let tag = test_mac()(&body);
    body.extend_from_slice(&tag);
    std::fs::write(&witness, &body).expect("the format-1 witness");
    let table = FileKeyTable::open(&path).expect("open");
    let found = table.witness(&witness, test_mac()).expect("a witness of format 1 verifies");
    assert!(
        matches!(found, Witnessed::Restored { witness: AHEAD, .. }),
        "a table below a witness of format 1 was not caught: {found:?}"
    );
    assert!(table.restored(), "a table below its witness is not reported restored");
    assert!(!table.lost(kept).expect("asks"), "a generation the table holds is not lost");
    let other = KeyId::new(Realm(3), KeyEpoch(kept.epoch.0 + 1));
    assert!(
        table.lost(other).expect("asks"),
        "a witness of format 1 tells nothing of column generations, and one the table holds no row of was not taken \
         for one the restore may have lost"
    );
    // Settled, the table past the generation the witness told; written since
    // in the format of this build, and read back.
    let table = Arc::new(table);
    ring(Arc::clone(&table)).settle_restore(20).expect("settled");
    drop(table);
    let table = FileKeyTable::open(&path).expect("open again");
    assert_eq!(table.witness(&witness, test_mac()).expect("verifies"), Witnessed::Current);
    drop(table);
    let _ = std::fs::remove_dir_all(&d);
}

/// A destruction is recorded in the table, durably, before any key goes
/// (remediation plan NEW-8), and from its record on nothing under it opens.
/// The witness is written after the table and its ledger, so one that cannot
/// be written — the data volume full or gone read-only — fails the call after
/// the record is published and synced: the record stands, and the next start
/// finishes it. The ring takes it as recorded now too, and forgets what it
/// holds of the keys (the review of the R4 review's F157.b). Before, it
/// returned on the error before it did: a key held resident went on opening
/// in this process, and the drop it reported recorded was not, to it.
#[test]
fn a_destruction_recorded_whose_witness_could_not_be_written_opens_nothing() {
    for (what, column) in [("a column key's drop", true), ("a tenant's shred", false)] {
        let d = dir(if column { "unwitnessed-drop" } else { "unwitnessed-shred" });
        let path = d.join("keys.tbl");
        let data = d.join("data");
        std::fs::create_dir_all(&data).expect("the data directory");
        let table = Arc::new(FileKeyTable::open(&path).expect("open"));
        table.witness(&data.join("witness"), test_mac()).expect("witnessed");
        let r = ring(Arc::clone(&table));
        r.provision(Realm(3), 10).expect("provision");
        let key = r.create_column_key(Realm(3), 10).expect("a column key");
        r.key(key).expect("the column key, held resident");
        // The data volume goes: the next witness cannot be written.
        std::fs::remove_dir_all(&data).expect("the data directory goes");
        let destroyed = if column { r.destroy_ids(&[key], 20) } else { r.destroy_realm(Realm(3), 20).map(|_| ()) };
        assert!(destroyed.is_err(), "{what}: the fixture's witness was written: {destroyed:?}");
        assert!(table.doomed(key).expect("asks"), "{what}: the fixture's record did not reach the table");
        assert!(
            r.destruction_recorded(key),
            "{what}: the table holds the destruction recorded, and the ring does not"
        );
        assert!(
            matches!(r.key(key), Err(KeyError::Destroyed(_))),
            "{what}: a key whose destruction the table holds recorded still opened: {:?}",
            r.key(key).map(|_| ())
        );
        drop(r);
        drop(table);
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// The budget of a nonce-stream reservation over a table held to a witness
/// (the review of the R4 review's F157.b): every write of a witnessed table
/// ends with a second durable write, the witness's, on the data volume — each
/// block of nonce streams included, which the ring reserves for one key at a
/// time, holding that key's pool and the table's writer, once in
/// `stream_block` sealers. Timed over a file
/// table with no witness and with one, the witness's directory under a writer
/// that syncs as a WAL does: a reservation's median and its 99th percentile,
/// and a sealer's cost with its block's reservation spread over the block —
/// with no witness at the default block of 64, and witnessed at 64 and at the
/// block a server's ring reserves over a witnessed table
/// ([`WITNESSED_STREAM_BLOCK`]), which holds a sealer to what it cost with no
/// witness. Run with
/// `cargo test --release -p engram-keystore --test file_key_table -- --ignored --nocapture what_a_witness_adds_to_a_nonce_stream_reservation`.
#[test]
#[ignore]
fn what_a_witness_adds_to_a_nonce_stream_reservation() {
    use engram_keystore::table::WITNESSED_STREAM_BLOCK;
    use std::time::{Duration, Instant};
    const RESERVATIONS: usize = 400;
    const SEALERS: u32 = 128 * 50;
    let d = dir("witness-budget");
    let data = d.join("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    // A writer on the witness's directory, syncing each block as a WAL does.
    let stop = Arc::new(AtomicBool::new(false));
    let load = {
        let (stop, at) = (Arc::clone(&stop), data.join("wal"));
        std::thread::spawn(move || {
            use std::io::Write;
            let mut f = std::fs::File::create(&at).expect("the load's file");
            let block = vec![7u8; 64 * 1024];
            let mut synced = 0u64;
            while !stop.load(Ordering::Relaxed) {
                f.write_all(&block).and_then(|()| f.sync_data()).expect("write and sync");
                synced += 1;
            }
            synced
        })
    };
    let mut rows = Vec::new();
    for (witnessed, block) in [(false, 64), (true, 64), (true, WITNESSED_STREAM_BLOCK)] {
        let name = format!("{}-{block}", if witnessed { "witnessed" } else { "bare" });
        let table = Arc::new(FileKeyTable::open(&d.join(format!("{name}.tbl"))).expect("open"));
        if witnessed {
            table.witness(&data.join(format!("{name}.witness")), test_mac()).expect("witnessed");
        }
        let id = KeyId::new(Realm(3), KeyEpoch(1));
        let mut each: Vec<Duration> = (0..RESERVATIONS)
            .map(|_| {
                let t = Instant::now();
                table.reserve_streams(id, block).expect("a block");
                t.elapsed()
            })
            .collect();
        each.sort();
        let r = KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [4; 32])], Arc::new(DeterministicKeyRng::from_seed(1)))),
            Arc::clone(&table) as Arc<dyn KeyTable>,
            Arc::new(DeterministicKeyRng::from_seed(2)),
            KeyRingConfig {
                stream_block: block,
                ..KeyRingConfig::default()
            },
        );
        r.provision(Realm(4), 10).expect("provision");
        let t = Instant::now();
        for _ in 0..SEALERS {
            r.sealer(Realm(4)).expect("a sealer");
        }
        let sealer = t.elapsed() / SEALERS;
        rows.push((witnessed, block, each[RESERVATIONS / 2], each[RESERVATIONS * 99 / 100], sealer));
    }
    stop.store(true, Ordering::Relaxed);
    let synced = load.join().expect("the load");
    for (witnessed, block, median, p99, sealer) in &rows {
        eprintln!(
            "[witness] {}, a block of {block}: a reservation {:.2} ms median, {:.2} ms p99; a sealer {:.1} us",
            if *witnessed { "witnessed" } else { "no witness" },
            median.as_secs_f64() * 1e3,
            p99.as_secs_f64() * 1e3,
            sealer.as_secs_f64() * 1e6
        );
    }
    eprintln!("[witness] the load synced {synced} blocks of 64 KiB beside the witness meanwhile");
    // What the witness adds is held to the reservation it is part of, one
    // more synced rename; and over the block a server reserves, a sealer
    // pays no more for it than it paid with no witness.
    let (bare, witnessed) = (rows[0].2, rows[1].2);
    assert!(
        witnessed < bare * 3 + Duration::from_millis(5),
        "a witnessed reservation took {witnessed:?} at the median against {bare:?} with no witness"
    );
    let (bare, held) = (rows[0].4, rows[2].4);
    assert!(
        held < bare * 3 / 2 + Duration::from_micros(200),
        "a sealer over a witnessed table, a block of {WITNESSED_STREAM_BLOCK} reserved at a time, cost {held:?} against {bare:?} with no witness"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A block of nonce streams short enough that a round of the measurements
/// below reserves many times: what they measure is reservations — what one
/// costs, what sealers of several keys pay for each other's — and at the
/// block a server's ring reserves ([`WITNESSED_STREAM_BLOCK`]) a round
/// reserves too seldom to show it. The witnessed block they were recorded
/// at, before L-1579 raised it.
///
/// [`WITNESSED_STREAM_BLOCK`]: engram_keystore::table::WITNESSED_STREAM_BLOCK
const SHORT_BLOCK: u32 = 128;

/// A writer on the witness's directory, syncing each 64 KiB block as a WAL
/// does, until `stop`: how many blocks it synced.
fn wal_load(data: &std::path::Path, stop: &Arc<AtomicBool>) -> std::thread::JoinHandle<u64> {
    let (stop, at) = (Arc::clone(stop), data.join("wal"));
    std::thread::spawn(move || {
        use std::io::Write;
        let mut f = std::fs::File::create(&at).expect("the load's file");
        let block = vec![7u8; 64 * 1024];
        let mut synced = 0u64;
        while !stop.load(Ordering::Relaxed) {
            f.write_all(&block).and_then(|()| f.sync_data()).expect("write and sync");
            synced += 1;
        }
        synced
    })
}

/// What one round of an arm of the sealer measurements below measured.
#[derive(Default)]
struct SealerRound {
    /// A sealer's cost, the round's wall time over its sealers, in µs.
    per_sealer_us: f64,
    /// The median latency of the sealers that reserved a block, in ms.
    reserving_ms: f64,
    reservations: usize,
    /// The table's rewrites, from each sealing thread's trace.
    rewrites: usize,
    /// `keytable.reservations written with another`, likewise.
    together: u64,
    /// The latency of every sealer that reserved nothing.
    served: Vec<std::time::Duration>,
}

/// One round of an arm: `threads` sealing threads, each sealing for a realm
/// of its own, `sealers` sealers in all, over a fresh file key table `tag` in
/// `d` reserving `block` streams at a time — held to a witness in `data`
/// when `witnessed`, and making every reservation alone, one at a time, as
/// the table wrote them before L-1534, when `alone`
/// ([`OneReservationAtATime`]).
#[allow(clippy::too_many_arguments)]
fn sealer_round(
    d: &std::path::Path,
    data: &std::path::Path,
    tag: &str,
    witnessed: bool,
    block: u32,
    threads: u32,
    alone: bool,
    sealers: u32,
) -> SealerRound {
    use std::time::{Duration, Instant};
    let file = Arc::new(FileKeyTable::open(&d.join(format!("{tag}.tbl"))).expect("open"));
    if witnessed {
        file.witness(&data.join(format!("{tag}.witness")), test_mac()).expect("witnessed");
    }
    let table: Arc<dyn KeyTable> = if alone {
        Arc::new(OneReservationAtATime {
            table: Arc::clone(&file),
            one: Mutex::new(()),
        })
    } else {
        Arc::clone(&file) as Arc<dyn KeyTable>
    };
    let r = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [4; 32])], Arc::new(DeterministicKeyRng::from_seed(1)))),
        table,
        Arc::new(DeterministicKeyRng::from_seed(2)),
        KeyRingConfig {
            stream_block: block,
            ..KeyRingConfig::default()
        },
    ));
    for t in 0..threads {
        r.provision(Realm(10 + t), 10).expect("provision");
    }
    let each = sealers / threads;
    let t0 = Instant::now();
    let timed: Vec<(Vec<Duration>, Vec<Duration>, usize, u64)> = (0..threads)
        .map(|t| {
            let r = Arc::clone(&r);
            std::thread::spawn(move || {
                let ((reserved, served), trace) = engram_observe::with_trace(|| {
                    let (mut reserved, mut served) = (Vec::new(), Vec::new());
                    for _ in 0..each {
                        let at = Instant::now();
                        let s = r.sealer(Realm(10 + t)).expect("a sealer");
                        let took = at.elapsed();
                        // A block begins at a multiple of its length: the
                        // sealer that took its first stream reserved it.
                        if s.stream().0.is_multiple_of(block) { reserved.push(took) } else { served.push(took) }
                    }
                    (reserved, served)
                });
                let with = trace.counters().get("keytable.reservations written with another").copied().unwrap_or(0);
                (reserved, served, table_rewrites(&trace), with)
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().expect("a sealing thread"))
        .collect();
    let wall = t0.elapsed();
    let mut round = SealerRound {
        per_sealer_us: wall.as_secs_f64() * 1e6 / f64::from(each * threads),
        ..SealerRound::default()
    };
    let mut reserved: Vec<f64> = Vec::new();
    for (r, s, w, n) in timed {
        reserved.extend(r.iter().map(|d| d.as_secs_f64() * 1e3));
        round.served.extend(s);
        round.rewrites += w;
        round.together += n;
    }
    round.reservations = reserved.len();
    reserved.sort_by(f64::total_cmp);
    round.reserving_ms = reserved[reserved.len() / 2];
    round
}

/// Run `arms` — (name, witnessed, block, threads, each reservation made
/// alone) — interleaved in each of `rounds` rounds of `sealers` sealers, the
/// witness's directory under a WAL's load, and say each arm's median and
/// range over the rounds, prefixed `[tag]`: every round of every arm.
fn sealer_arms(
    tag: &str,
    arms: &[(&str, bool, u32, u32, bool)],
    rounds: usize,
    sealers: u32,
) -> Vec<Vec<SealerRound>> {
    let d = dir(tag);
    let data = d.join("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let stop = Arc::new(AtomicBool::new(false));
    let load = wal_load(&data, &stop);
    let mut measured: Vec<Vec<SealerRound>> = arms.iter().map(|_| Vec::new()).collect();
    for round in 0..rounds {
        for (i, &(_, witnessed, block, threads, alone)) in arms.iter().enumerate() {
            measured[i].push(sealer_round(&d, &data, &format!("arm{i}-{round}"), witnessed, block, threads, alone, sealers));
        }
    }
    stop.store(true, Ordering::Relaxed);
    let synced = load.join().expect("the load");
    let range = |mut v: Vec<f64>| {
        v.sort_by(f64::total_cmp);
        (v[v.len() / 2], v[0], v[v.len() - 1])
    };
    for (i, (name, _, block, _, _)) in arms.iter().enumerate() {
        let (a, al, ah) = range(measured[i].iter().map(|r| r.per_sealer_us).collect());
        let (b, bl, bh) = range(measured[i].iter().map(|r| r.reserving_ms).collect());
        let sum = |f: &dyn Fn(&SealerRound) -> u64| measured[i].iter().map(f).sum::<u64>();
        eprintln!(
            "[{tag}] {name} (a block of {block}): a sealer {a:.1} us ({al:.1}-{ah:.1}); a sealer that reserved {b:.2} ms \
             ({bl:.2}-{bh:.2}); {} reservations, {} table rewrites, {} written with another",
            sum(&|r| r.reservations as u64),
            sum(&|r| r.rewrites as u64),
            sum(&|r| r.together)
        );
    }
    eprintln!("[{tag}] {rounds} rounds of {sealers} sealers an arm; the load synced {synced} blocks of 64 KiB beside the witness meanwhile");
    let _ = std::fs::remove_dir_all(&d);
    measured
}

/// The budget arm above with sealers of several keys at once (the P-keyring
/// follow-up's validation): each key's nonce streams are a pool of their own
/// in the ring, so a sealer with streams left in its key's pool waits on no
/// reservation; but every reservation is a write of the one key table, whose
/// writer is held across the whole durable write — over a witnessed table,
/// the witness's synced write on the data volume too. A reservation that
/// arrives while another is written waits for it, and is then written
/// together with every other one waiting (L-1534).
///
/// Four arms interleaved in each of five rounds, each sealing thread a realm
/// of its own, the witness's directory under a writer that syncs as a WAL
/// does: no witness at the default block of 64, and witnessed at
/// [`SHORT_BLOCK`], each with one sealing thread and with eight.
/// Each arm's sealer cost averaged over the round, and the median latency of
/// the sealers that reserved a block, as medians of the rounds with their
/// ranges; the table's rewrites and the reservations written with another
/// (`keytable.reservations written with another`), from each sealing
/// thread's trace. The newest build in one posture, as a pod run measures it.
/// Run with
/// `cargo test --release -p engram-keystore --test file_key_table -- --ignored --nocapture what_concurrent_sealers_of_many_keys_pay`.
#[test]
#[ignore]
fn what_concurrent_sealers_of_many_keys_pay_over_a_witnessed_table() {
    let arms = [
        ("no witness, one thread", false, 64, 1u32, false),
        ("no witness, eight threads", false, 64, 8, false),
        ("witnessed, one thread", true, SHORT_BLOCK, 1, false),
        ("witnessed, eight threads", true, SHORT_BLOCK, 8, false),
    ];
    let measured = sealer_arms("concurrent-sealers", &arms, 5, 128 * 25);
    // A sealer with streams left in its key's pool waits on no reservation,
    // another key's included: eight keys reserving over a witnessed table,
    // the rest still answer far inside one reservation's time.
    let mut served: Vec<std::time::Duration> = measured[3].iter().flat_map(|r| r.served.iter().copied()).collect();
    served.sort();
    let others = served[(served.len() - 1) * 99 / 100];
    let mut reserving: Vec<f64> = measured[3].iter().map(|r| r.reserving_ms).collect();
    reserving.sort_by(f64::total_cmp);
    let reserving = std::time::Duration::from_secs_f64(reserving[reserving.len() / 2] / 1e3);
    assert!(
        others < reserving,
        "over a witnessed table with eight keys' sealers, a sealer that reserved nothing took {others:?} at the 99th \
         percentile against a reservation's median of {reserving:?}"
    );
    assert!(
        measured[3].iter().map(|r| r.together).sum::<u64>() > 0,
        "no reservation of eight keys was written with another"
    );
}

/// What writing the reservations waiting on a write together saves (L-1534):
/// a local same-binary A/B of its design, which no pod run executes (the
/// owner's rule of 2026-10-18: a pod run measures the newest build alone).
/// Eight sealing threads over a witnessed table at
/// [`SHORT_BLOCK`], the two arms interleaved in each of five
/// rounds: every reservation made alone, one at a time, as the table wrote
/// them before ([`OneReservationAtATime`]); and the table as it is. Reported
/// as [`what_concurrent_sealers_of_many_keys_pay_over_a_witnessed_table`]
/// reports, and the counters held both ways: made alone, each reservation is
/// a rewrite of its own; written together, some share one. Run with
/// `cargo test --release -p engram-keystore --test file_key_table -- --ignored --nocapture what_writing_waiting_reservations_together_saves`.
#[test]
#[ignore]
fn what_writing_waiting_reservations_together_saves() {
    let arms = [
        ("eight threads, each reservation written alone", true, SHORT_BLOCK, 8u32, true),
        ("eight threads, waiting reservations written together", true, SHORT_BLOCK, 8, false),
    ];
    let measured = sealer_arms("reservations-together", &arms, 5, 128 * 25);
    let sum = |i: usize, f: &dyn Fn(&SealerRound) -> u64| measured[i].iter().map(f).sum::<u64>();
    assert_eq!(sum(0, &|r| r.together), 0, "a reservation made alone was written with another");
    assert_eq!(
        sum(0, &|r| r.rewrites as u64),
        sum(0, &|r| r.reservations as u64),
        "made alone, a reservation was not a rewrite of its own"
    );
    assert!(
        sum(1, &|r| r.together) > 0 && sum(1, &|r| r.rewrites as u64) < sum(1, &|r| r.reservations as u64),
        "no reservation of eight keys was written with another"
    );
}

/// A key table that makes every reservation of nonce streams alone, one at a
/// time, as [`FileKeyTable`] wrote them before it wrote those waiting
/// together (L-1534): the A arm of
/// [`what_writing_waiting_reservations_together_saves`]. Every other call is
/// the table's own.
struct OneReservationAtATime {
    table: Arc<FileKeyTable>,
    one: Mutex<()>,
}

impl KeyTable for OneReservationAtATime {
    fn get(&self, id: KeyId) -> Result<Option<KeyRow>, KeyError> {
        self.table.get(id)
    }
    fn put(&self, id: KeyId, row: KeyRow) -> Result<(), KeyError> {
        self.table.put(id, row)
    }
    fn put_new(&self, id: KeyId, row: KeyRow) -> Result<bool, KeyError> {
        self.table.put_new(id, row)
    }
    fn begin_shred(&self, realm: Realm, record: engram_crypto::ShredRecord) -> Result<(), KeyError> {
        self.table.begin_shred(realm, record)
    }
    fn finish_shred(&self, realm: Realm) -> Result<(), KeyError> {
        self.table.finish_shred(realm)
    }
    fn shreds(&self) -> Result<std::collections::BTreeMap<Realm, engram_crypto::ShredRecord>, KeyError> {
        self.table.shreds()
    }
    fn begin_destroy(&self, ids: &[KeyId], at_ms: u64) -> Result<(), KeyError> {
        self.table.begin_destroy(ids, at_ms)
    }
    fn pending_destroys(&self) -> Result<Vec<KeyId>, KeyError> {
        self.table.pending_destroys()
    }
    fn doomed(&self, id: KeyId) -> Result<bool, KeyError> {
        self.table.doomed(id)
    }
    fn epochs(&self, realm: Realm) -> Result<Vec<KeyEpoch>, KeyError> {
        self.table.epochs(realm)
    }
    fn keys(&self, realm: Realm) -> Result<Vec<KeyId>, KeyError> {
        self.table.keys(realm)
    }
    fn realms(&self) -> Result<Vec<Realm>, KeyError> {
        self.table.realms()
    }
    fn reserve_streams(&self, id: KeyId, n: u32) -> Result<std::ops::Range<u32>, KeyError> {
        let _alone = self.one.lock().unwrap_or_else(|e| e.into_inner());
        self.table.reserve_streams(id, n)
    }
    fn record_sealed_directory(&self, dir: &str) -> Result<(), KeyError> {
        self.table.record_sealed_directory(dir)
    }
    fn sealed_directories(&self) -> Result<BTreeSet<String>, KeyError> {
        self.table.sealed_directories()
    }
    fn record_opt_in(&self, dir: &str) -> Result<(), KeyError> {
        self.table.record_opt_in(dir)
    }
    fn opt_ins(&self) -> Result<BTreeSet<String>, KeyError> {
        self.table.opt_ins()
    }
}

/// A column key of a key table from before a graph's column keys named their
/// namespace opens, and is moved under its graph's namespace once, durably
/// (remediation plan L-864): after a restart the key is under its new id,
/// its old row gone, and no stream it handed out is handed out again — a
/// closed fence included. A table put back from before the move holds the
/// key in its old shape again, live, and the move is made again from it.
#[test]
fn a_key_table_from_before_namespaced_column_keys_moves_them_once_and_keeps_their_fences() {
    use engram_key::Namespace;
    let d = dir("move-column");
    let path = d.join("keys.tbl");
    let backup = d.join("keys.tbl.backup");
    let (old, used) = {
        let r = ring(Arc::new(FileKeyTable::open(&path).expect("open")));
        r.provision(Realm(3), 10).expect("provision");
        let old = r.create_column_key(Realm(3), 11).expect("a column key in the realm's shape");
        let used = r.column_sealer(old).expect("a sealer").stream().0;
        (old, used)
    };
    std::fs::copy(&path, &backup).expect("the backup");
    let new = KeyId::column(Realm(3), Namespace(1), old.epoch);
    {
        let r = ring(Arc::new(FileKeyTable::open(&path).expect("reopen")));
        assert!(r.move_column_key(Realm(3), Namespace(1), old.epoch, 12).expect("the move"));
    }
    let table = Arc::new(FileKeyTable::open(&path).expect("reopen"));
    assert!(table.get(old).expect("get").is_none(), "the realm-shaped row outlived the move");
    let r = ring(Arc::clone(&table));
    assert!(!r.move_column_key(Realm(3), Namespace(1), old.epoch, 13).expect("again"), "it moved twice");
    let next = r.column_sealer(new).expect("a sealer under the new id").stream().0;
    assert!(next > used, "stream {next} was handed out again under the moved key (it had handed out {used})");
    drop(r);
    drop(table);

    // Put back from before the move: the old row is live again, its fence
    // closed by the restore, and moved again with its fence closed.
    std::fs::copy(&backup, &path).expect("restore");
    let table = Arc::new(FileKeyTable::open(&path).expect("open the restored table"));
    assert!(table.restored(), "the control: the restore is caught");
    assert!(matches!(table.get(old).expect("get"), Some(KeyRow::Live { .. })), "the restored table lost the key");
    let r = ring(Arc::clone(&table));
    assert!(r.move_column_key(Realm(3), Namespace(1), old.epoch, 14).expect("the move again"));
    assert!(r.fence_closed(new).expect("asks"), "the restore's closed fence did not move with the key");
    assert!(r.column_sealer(new).is_err(), "a key a restore closed sealed again under its new id");
    let _ = std::fs::remove_dir_all(&d);
}

/// A key table's generation recorded in memory as OpenBao's KV version 2
/// keeps it (remediation plan L-1225): versions counted, a check-and-set
/// write refused when the version it names is not the record's, a delete
/// that keeps the count, a record another writer moves, and a write made
/// whose answer is lost. Each write carries this anchor's own mark.
struct MemoryAnchor {
    record: Mutex<AnchorState>,
    /// What every write waits before it is made: OpenBao's round trip.
    round_trip: std::time::Duration,
    /// Where it says it is.
    place: String,
}

#[derive(Default)]
struct AnchorState {
    generation: Option<u64>,
    /// Each realm's newest column generation the record holds: `None` for
    /// one an earlier build wrote, the generation alone.
    columns: Option<BTreeMap<Realm, u32>>,
    ours: bool,
    version: u64,
    lose_next_answer: bool,
    /// How many realms' newest column generations the last write sent.
    columns_sent: usize,
}

impl MemoryAnchor {
    fn new(round_trip: std::time::Duration) -> Arc<MemoryAnchor> {
        MemoryAnchor::at("memory", round_trip)
    }
    fn at(place: &str, round_trip: std::time::Duration) -> Arc<MemoryAnchor> {
        Arc::new(MemoryAnchor {
            record: Mutex::new(AnchorState::default()),
            round_trip,
            place: place.into(),
        })
    }
    fn with<T>(&self, f: impl FnOnce(&mut AnchorState) -> T) -> T {
        f(&mut self.record.lock().expect("the record"))
    }
}

impl GenerationAnchor for MemoryAnchor {
    fn place(&self) -> String {
        self.place.clone()
    }
    fn read(&self) -> Result<AnchorRecord, KeyError> {
        Ok(self.with(|s| AnchorRecord {
            generation: s.generation,
            columns_made: s.generation.and(s.columns.clone()),
            version: s.version,
            ours: s.ours && s.generation.is_some(),
        }))
    }
    fn write(&self, generation: u64, columns_made: Option<&BTreeMap<Realm, u32>>, version: u64) -> Result<u64, KeyError> {
        if !self.round_trip.is_zero() {
            std::thread::sleep(self.round_trip);
        }
        self.with(|s| {
            if version != s.version {
                return Err(KeyError::Unavailable {
                    detail: format!("check-and-set: version {version} named, {} current", s.version),
                });
            }
            s.generation = Some(generation);
            // Sent, the record holds them; not, it keeps what it holds.
            s.columns_sent = columns_made.map_or(0, BTreeMap::len);
            if let Some(columns) = columns_made {
                s.columns = Some(columns.clone());
            }
            s.ours = true;
            s.version += 1;
            if std::mem::take(&mut s.lose_next_answer) {
                return Err(KeyError::Unavailable {
                    detail: "the answer was lost".into(),
                });
            }
            Ok(s.version)
        })
    }
}

/// A change of the key table whose anchor write was made and whose answer
/// was lost left the table holding the version before it, so every later
/// change named a version the record had moved past and was refused as
/// another writer's move, until a restart (the review of remediation plan
/// L-1225). The table reads the record again: its own write, at a generation
/// it asked for, is taken for made — the change succeeds — and the changes
/// after it go on. Another writer's record is still refused.
#[test]
fn a_key_table_change_whose_anchor_answer_was_lost_is_found_made() {
    let d = dir("anchor-lost");
    let table = Arc::new(FileKeyTable::open(&d.join("keys.tbl")).expect("open"));
    let anchor = MemoryAnchor::new(std::time::Duration::ZERO);
    assert_eq!(table.anchor(Arc::clone(&anchor) as Arc<dyn GenerationAnchor>).expect("anchored"), Anchored::New);
    let r = ring(Arc::clone(&table));
    r.provision(Realm(3), 1).expect("provision");

    anchor.with(|s| s.lose_next_answer = true);
    r.rotate(Realm(3), 2).expect("a change whose anchor answer was lost");
    let at = anchor.with(|s| s.generation).expect("recorded");
    for now in 3..5 {
        r.rotate(Realm(3), now).expect("a change after a lost answer");
    }
    assert!(anchor.with(|s| s.generation).expect("recorded") > at, "the changes after the lost answer were not recorded");

    // Another writer's record is refused, and stays refused.
    anchor.with(|s| {
        s.generation = Some(999_999);
        s.ours = false;
        s.version += 1;
    });
    let refused = r.rotate(Realm(3), 5).expect_err("a change over another writer's record");
    assert!(format!("{refused}").contains("check-and-set"), "{refused}");
    drop(r);
    drop(table);
    let _ = std::fs::remove_dir_all(&d);
}

/// OpenBao's default delete takes the record away and keeps its versions:
/// a table that records anchoring there and finds nothing treats itself as
/// restored ([`Anchored::Removed`]) and writes the record afresh, at the
/// version the delete left — never 0, which the check-and-set refuses — and
/// the next open finds it current.
#[test]
fn a_deleted_anchor_is_written_afresh_at_the_version_its_delete_kept() {
    let d = dir("anchor-deleted");
    let path = d.join("keys.tbl");
    let anchor = MemoryAnchor::new(std::time::Duration::ZERO);
    {
        let table = Arc::new(FileKeyTable::open(&path).expect("open"));
        table.anchor(Arc::clone(&anchor) as Arc<dyn GenerationAnchor>).expect("anchored");
        ring(Arc::clone(&table)).provision(Realm(3), 1).expect("provision");
    }
    let kept = anchor.with(|s| {
        s.generation = None;
        s.ours = false;
        s.version
    });
    assert!(kept > 0, "the fixture: the record was written");
    {
        let table = Arc::new(FileKeyTable::open(&path).expect("reopen"));
        match table.anchor(Arc::clone(&anchor) as Arc<dyn GenerationAnchor>).expect("written afresh") {
            Anchored::Removed { .. } => {}
            other => panic!("a deleted record was taken for {other:?}"),
        }
        assert!(table.restored(), "a table whose record was deleted is not treated as restored");
        assert_eq!(anchor.with(|s| s.version), kept + 1, "the record was not written afresh at the version its delete kept");
        ring(Arc::clone(&table)).settle_restore(2).expect("settled");
    }
    let table = Arc::new(FileKeyTable::open(&path).expect("reopen"));
    assert_eq!(table.anchor(Arc::clone(&anchor) as Arc<dyn GenerationAnchor>).expect("anchored"), Anchored::Current);
    let _ = std::fs::remove_dir_all(&d);
}

/// A table held to an anchor at a place it never wrote, where it records
/// anchoring at another, is treated as restored (the review of L-1563): the
/// place comes from the configuration, so a disk rolled back with its
/// configuration — its table, ledger and witnesses below what the old place
/// records — and pointed at a new place found nothing there, was taken for a
/// table never anchored, and its rewound fences handed the same nonce
/// streams out again. Both places are named; the next open, the record
/// written at the new place, finds it current.
#[test]
fn an_anchor_at_a_place_the_table_never_wrote_while_it_anchored_elsewhere_is_a_restore() {
    let d = dir("anchor-moved");
    let path = d.join("keys.tbl");
    let id = KeyId::new(Realm(3), KeyEpoch(1));
    let old = MemoryAnchor::at("OpenBao secret/data/engram-realm-key-table", std::time::Duration::ZERO);
    let mut handed_out: BTreeSet<u32> = BTreeSet::new();
    {
        let table = FileKeyTable::open(&path).expect("open");
        assert_eq!(table.anchor(Arc::clone(&old) as Arc<dyn GenerationAnchor>).expect("anchored"), Anchored::New);
        handed_out.extend(table.reserve_streams(id, 16).expect("a block"));
        std::fs::copy(&path, d.join("table.copy")).expect("copy the table");
        std::fs::copy(beside(&path, ".ledger"), d.join("ledger.copy")).expect("copy the ledger");
        handed_out.extend(table.reserve_streams(id, 16).expect("a block"));
    }
    // The whole disk rolled back, and the configuration names a new place.
    std::fs::copy(d.join("table.copy"), &path).expect("put the table back");
    std::fs::copy(d.join("ledger.copy"), beside(&path, ".ledger")).expect("put its ledger back");
    let new = MemoryAnchor::at("OpenBao kv-eu/data/engram-realm-key-table", std::time::Duration::ZERO);
    {
        let table = Arc::new(FileKeyTable::open(&path).expect("the copy opens"));
        let found = table.anchor(Arc::clone(&new) as Arc<dyn GenerationAnchor>).expect("held to the new place");
        match &found {
            Anchored::Moved { from, to, .. } => {
                assert_eq!(from, &vec![old.place()], "the place the table anchored at is not named");
                assert_eq!(to, &new.place(), "the place the configuration names is not named");
            }
            other => panic!("a table that anchored elsewhere, held to a place it never wrote, was taken for {other:?}"),
        }
        assert!(table.restored(), "a table whose anchor moved is not treated as restored");
        match table.reserve_streams(id, 16) {
            Ok(block) => assert!(
                block.clone().all(|s| !handed_out.contains(&s)),
                "streams {block:?} were handed out before the disk was rolled back, and again after it"
            ),
            Err(e) => assert!(e.to_string().contains("restored"), "a closed fence is refused, and says why: {e}"),
        }
        assert!(new.with(|s| s.generation).is_some(), "the record was not written at the new place");
        ring(Arc::clone(&table)).settle_restore(2).expect("settled");
    }
    let table = FileKeyTable::open(&path).expect("reopen");
    assert_eq!(table.anchor(Arc::clone(&new) as Arc<dyn GenerationAnchor>).expect("anchored"), Anchored::Current);
    drop(table);
    let _ = std::fs::remove_dir_all(&d);
}

/// A whole disk rolled back — the keys directory with its ledger and every
/// witness, which nothing on the disk shows — and caught by the table's
/// anchor outside the host tells a column generation it lost from one never
/// made (L-1677): the anchor's record holds each realm's newest column
/// generation beside the table's, as a witness does (L-1566), and never
/// lower than it has held it, so the same copy put back a second time is told
/// the same. The record held the generation alone, so every column
/// generation the table did not hold was taken for one the restore may have
/// lost: a catalogue naming one never made was no longer told altered.
#[test]
fn a_whole_disk_rolled_back_tells_a_lost_column_generation_from_one_never_made_by_its_anchor() {
    let d = dir("anchor-whole-lost");
    let path = d.join("keys.tbl");
    let ledger = beside(&path, ".ledger");
    let anchor = MemoryAnchor::new(std::time::Duration::ZERO);
    let (kept, lost) = {
        let table = Arc::new(FileKeyTable::open(&path).expect("open"));
        assert_eq!(table.anchor(Arc::clone(&anchor) as Arc<dyn GenerationAnchor>).expect("anchored"), Anchored::New);
        let r = ring(Arc::clone(&table));
        r.provision(Realm(3), 10).expect("provision");
        let kept = r.create_column_key(Realm(3), 10).expect("a column key the copy holds");
        std::fs::copy(&path, d.join("table.copy")).expect("copy the table");
        std::fs::copy(&ledger, d.join("ledger.copy")).expect("copy the ledger");
        let lost = r.create_column_key(Realm(3), 20).expect("a column generation made after the copy");
        (kept, lost)
    };
    let never = KeyId::new(Realm(3), KeyEpoch(lost.epoch.0 + 1));
    for time in ["first", "second"] {
        std::fs::copy(d.join("table.copy"), &path).expect("put the table back");
        std::fs::copy(d.join("ledger.copy"), &ledger).expect("put its ledger back");
        let table = FileKeyTable::open(&path).expect("the copy opens");
        let found = table.anchor(Arc::clone(&anchor) as Arc<dyn GenerationAnchor>).expect("its anchor reads");
        assert!(matches!(found, Anchored::Restored { .. }), "the fixture, the {time} time: the copy was caught: {found:?}");
        assert!(!table.lost(kept).expect("asks"), "the {time} time, a generation the table holds is lost");
        assert!(
            table.lost(lost).expect("asks"),
            "the {time} time, the column generation made after the copy was not taken for lost"
        );
        assert!(
            !table.lost(never).expect("asks"),
            "the {time} time, generation {} of realm 3, past every one ever made, was taken for one the restore \
             lost: a catalogue naming it is no longer told altered",
            never.epoch.0
        );
        let other = KeyId::new(Realm(4), KeyEpoch(lost.epoch.0));
        assert!(!table.lost(other).expect("asks"), "the {time} time, a realm that never had a column key lost one");
        drop(table);
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// An anchor record an earlier build wrote — the table's generation alone —
/// still catches a whole disk rolled back (L-1677), and since it tells
/// nothing of column generations, one the table holds no row of may be one
/// the rollback lost, and reads as lost. The record is written afresh in
/// this build's form at the catch, and tells them from then on.
#[test]
fn an_anchor_record_of_an_earlier_build_still_catches_a_rollback_and_tells_nothing_of_column_generations() {
    let d = dir("anchor-earlier-record");
    let path = d.join("keys.tbl");
    let anchor = MemoryAnchor::new(std::time::Duration::ZERO);
    let kept = {
        let table = Arc::new(FileKeyTable::open(&path).expect("open"));
        table.anchor(Arc::clone(&anchor) as Arc<dyn GenerationAnchor>).expect("anchored");
        let r = ring(Arc::clone(&table));
        r.provision(Realm(3), 10).expect("provision");
        r.create_column_key(Realm(3), 10).expect("a column key the table holds")
    };
    // What an earlier build wrote: a generation past the table's, alone.
    const AHEAD: u64 = 1_000;
    anchor.with(|s| {
        s.generation = Some(AHEAD);
        s.columns = None;
    });
    let table = FileKeyTable::open(&path).expect("open");
    let found = table.anchor(Arc::clone(&anchor) as Arc<dyn GenerationAnchor>).expect("an earlier build's record reads");
    assert!(
        matches!(found, Anchored::Restored { anchor: AHEAD, .. }),
        "a table below an earlier build's record was not caught: {found:?}"
    );
    assert!(!table.lost(kept).expect("asks"), "a generation the table holds is not lost");
    let other = KeyId::new(Realm(3), KeyEpoch(kept.epoch.0 + 1));
    assert!(
        table.lost(other).expect("asks"),
        "an earlier build's record tells nothing of column generations, and one the table holds no row of was not \
         taken for one the rollback may have lost"
    );
    let rewritten = anchor.with(|s| s.columns.clone());
    assert_eq!(
        rewritten,
        Some(BTreeMap::from([(Realm(3), kept.epoch.0)])),
        "the record was not written afresh with realm 3's newest column generation"
    );
    drop(table);
    let _ = std::fs::remove_dir_all(&d);
}

/// `path` with `suffix` added to its file name, as the table names its
/// ledger.
fn beside(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

/// What holding a key table to its generation in OpenBao adds to a sealer
/// (remediation plan L-1225): every write of the table — a reservation of
/// nonce streams included, made on a sealer's way to its key — ends with a
/// check-and-set there, a round trip made while the reserving key's pool and
/// the table's writer wait, and on the write path the store's shard too. A
/// block of `ANCHORED_STREAM_BLOCK` streams spreads the round trip over that
/// many sealers. Same binary, a witnessed table as a server serves one, the
/// three arms interleaved in each of seven rounds — no anchor at
/// [`SHORT_BLOCK`], the anchor at it, the anchor at the anchored block —
/// with the anchor's round trip held at 2 ms: a sealer's
/// cost averaged over the round, and the latency of the sealers that
/// reserved a block — median and range. Run with
/// `cargo test --release -p engram-keystore --test file_key_table -- --ignored --nocapture what_an_anchor_adds_to_a_sealer`.
#[test]
#[ignore]
fn what_an_anchor_adds_to_a_sealer() {
    use engram_keystore::table::ANCHORED_STREAM_BLOCK;
    use std::time::{Duration, Instant};
    const ROUND_TRIP: Duration = Duration::from_millis(2);
    const SEALERS: u32 = ANCHORED_STREAM_BLOCK * 4;
    let d = dir("anchor-budget");
    let data = d.join("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let arms = [
        ("no anchor, a block of 128", false, SHORT_BLOCK),
        ("anchored, a block of 128", true, SHORT_BLOCK),
        ("anchored, anchored block", true, ANCHORED_STREAM_BLOCK),
    ];
    let mut per_sealer: Vec<Vec<f64>> = vec![Vec::new(); arms.len()];
    let mut reserving: Vec<Vec<f64>> = vec![Vec::new(); arms.len()];
    for round in 0..7 {
        for (i, (name, anchored, block)) in arms.iter().enumerate() {
            let tag = format!("{}-{round}", name.replace([',', ' '], "-"));
            let table = Arc::new(FileKeyTable::open(&d.join(format!("{tag}.tbl"))).expect("open"));
            table.witness(&data.join(format!("{tag}.witness")), test_mac()).expect("witnessed");
            if *anchored {
                table.anchor(MemoryAnchor::new(ROUND_TRIP) as Arc<dyn GenerationAnchor>).expect("anchored");
            }
            let r = KeyRing::new(
                Arc::new(LocalCustodian::new(vec![(1, [4; 32])], Arc::new(DeterministicKeyRng::from_seed(1)))),
                Arc::clone(&table) as Arc<dyn KeyTable>,
                Arc::new(DeterministicKeyRng::from_seed(2)),
                KeyRingConfig {
                    stream_block: *block,
                    ..KeyRingConfig::default()
                },
            );
            r.provision(Realm(4), 10).expect("provision");
            let mut slow = Vec::new();
            let t = Instant::now();
            for n in 0..SEALERS {
                let one = Instant::now();
                r.sealer(Realm(4)).expect("a sealer");
                if n % block == 0 {
                    slow.push(one.elapsed().as_secs_f64() * 1e6);
                }
            }
            per_sealer[i].push(t.elapsed().as_secs_f64() * 1e9 / f64::from(SEALERS));
            slow.sort_by(f64::total_cmp);
            reserving[i].push(slow[slow.len() / 2]);
        }
    }
    for (i, (name, _, block)) in arms.iter().enumerate() {
        per_sealer[i].sort_by(f64::total_cmp);
        reserving[i].sort_by(f64::total_cmp);
        let (a, b) = (&per_sealer[i], &reserving[i]);
        eprintln!(
            "[anchor] {name} (a block of {block}): a sealer {:.1} ns ({:.1}-{:.1}); a sealer that reserved {:.1} us ({:.1}-{:.1})",
            a[3], a[0], a[6], b[3], b[0], b[6]
        );
    }
    eprintln!("[anchor] each round: {SEALERS} sealers per arm, the anchor's round trip held at {ROUND_TRIP:?}");
    let _ = std::fs::remove_dir_all(&d);
}
