#![allow(clippy::disallowed_methods)]
//! A tenant shred is one step (remediation plan NEW-8): the moment it is
//! recorded, nothing of the realm opens, whatever stops it afterwards. The
//! per-generation tombstones and the custodian's own destroy are completion
//! work a restart finishes. Driven over the file-backed key table, which is
//! what a restart reads, with a custodian that dies at a chosen step.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use engram_crypto::{
    Custodian, DeterministicKeyRng, KeyEpoch, KeyError, KeyId, KeyMaterial, KeyRing, KeyRingConfig,
    KeyRow, KeyTable, LocalCustodian, OpenOutcome, STABLE_EPOCH, Secret, WrappedKey,
};
use engram_key::Realm;
use engram_keystore::FileKeyTable;

const SHREDDED: Realm = Realm(5);
const NEIGHBOUR: Realm = Realm(6);
const ROOT: [u8; 32] = [4; 32];

fn dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("engram-shred-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// The panic a "kill" unwinds with, told apart from a real failure.
struct Killed;

/// The built-in custodian, killed at its `die_at`-th call to destroy a
/// generation (0-based), or — `die_at` past the last generation — at its
/// call to destroy what it holds for the realm. Counts the realm destroys
/// that were answered.
struct DiesAt {
    inner: LocalCustodian,
    die_at: usize,
    seen: AtomicUsize,
    realm_destroys: Arc<AtomicUsize>,
}

impl Custodian for DiesAt {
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
    fn destroy(&self, _id: KeyId) -> Result<(), KeyError> {
        if self.seen.fetch_add(1, Ordering::SeqCst) == self.die_at {
            std::panic::panic_any(Killed);
        }
        Ok(())
    }
    fn destroy_realm(&self, _realm: Realm) -> Result<(), KeyError> {
        if self.seen.load(Ordering::SeqCst) == self.die_at {
            std::panic::panic_any(Killed);
        }
        self.realm_destroys.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn custodian(die_at: usize, realm_destroys: &Arc<AtomicUsize>) -> Arc<DiesAt> {
    Arc::new(DiesAt {
        inner: LocalCustodian::new(vec![(1, ROOT)], Arc::new(DeterministicKeyRng::from_seed(1))),
        die_at,
        seen: AtomicUsize::new(0),
        realm_destroys: Arc::clone(realm_destroys),
    })
}

fn ring(table: Arc<FileKeyTable>, c: Arc<dyn Custodian>, seed: u64) -> KeyRing {
    KeyRing::new(
        c,
        table as Arc<dyn KeyTable>,
        Arc::new(DeterministicKeyRng::from_seed(seed)),
        KeyRingConfig::default(),
    )
}

fn seal(r: &KeyRing, realm: Realm, what: &[u8]) -> Vec<u8> {
    r.sealer(realm).expect("sealer").seal(&Secret::new(what.to_vec())).to_vec()
}

/// What the realm held before its shred: one envelope under each of three
/// data generations, one under a column key, and its stable key.
struct Before {
    envelopes: Vec<Vec<u8>>,
    neighbour: Vec<u8>,
    generations: usize,
}

fn populate(r: &KeyRing) -> Before {
    r.provision(SHREDDED, 1).expect("provision");
    let mut envelopes = vec![seal(r, SHREDDED, b"one")];
    r.rotate(SHREDDED, 2).expect("rotate");
    envelopes.push(seal(r, SHREDDED, b"two"));
    r.rotate(SHREDDED, 3).expect("rotate");
    envelopes.push(seal(r, SHREDDED, b"three"));
    r.stable_key(SHREDDED, 4).expect("the stable key");
    let column = r.create_column_key(SHREDDED, 5).expect("a column key");
    envelopes.push(
        r.column_sealer(column)
            .expect("column sealer")
            .seal(&Secret::new(b"column".to_vec()))
            .to_vec(),
    );
    r.provision(NEIGHBOUR, 6).expect("a neighbour");
    let neighbour = seal(r, NEIGHBOUR, b"neighbour");
    // Data generations 1-3, the column key's and the stable key's.
    Before {
        envelopes,
        neighbour,
        generations: 5,
    }
}

/// Nothing of the shredded realm opens, and nothing new is made for it.
fn opens_nothing(r: &KeyRing, before: &Before, at: &str) {
    for (i, env) in before.envelopes.iter().enumerate() {
        let outcome = r.open(SHREDDED, env, &[]);
        assert!(
            matches!(outcome, Ok(OpenOutcome::Shredded(_))),
            "{at}: envelope {i} of the shredded realm must not open, got {outcome:?}"
        );
    }
    assert!(
        matches!(r.stable_key(SHREDDED, 10), Err(KeyError::Destroyed(_))),
        "{at}: the stable key is refused"
    );
    assert!(
        matches!(r.provision(SHREDDED, 10), Err(KeyError::Destroyed(_))),
        "{at}: a shredded realm is not provisioned again"
    );
    assert!(r.sealer(SHREDDED).is_err(), "{at}: nothing seals under the realm");
    assert!(r.is_shredded(SHREDDED).expect("asks"), "{at}: the realm reads shredded");
}

/// The neighbour is untouched: what it sealed opens, and it seals again.
fn neighbour_untouched(r: &KeyRing, before: &Before, at: &str) {
    match r.open(NEIGHBOUR, &before.neighbour, &[]) {
        Ok(OpenOutcome::Opened(p)) => assert_eq!(p.expose(), b"neighbour", "{at}"),
        other => panic!("{at}: the neighbour's value must open, got {other:?}"),
    }
    let again = seal(r, NEIGHBOUR, b"again");
    assert!(matches!(r.open(NEIGHBOUR, &again, &[]), Ok(OpenOutcome::Opened(_))), "{at}");
    assert!(!r.is_shredded(NEIGHBOUR).expect("asks"), "{at}");
}

#[test]
fn a_shred_interrupted_at_any_epoch_opens_nothing_after_restart() {
    // Killed at each generation's destroy in turn, then at the custodian's
    // destroy of the realm, after every generation.
    for die_at in 0..=5 {
        let d = dir(&format!("epoch-{die_at}"));
        let path = d.join("keys.tbl");
        let realm_destroys = Arc::new(AtomicUsize::new(0));
        let before = {
            let table = Arc::new(FileKeyTable::open(&path).expect("open"));
            let r = ring(Arc::clone(&table), custodian(die_at, &realm_destroys), 2);
            let before = populate(&r);
            assert_eq!(before.generations, 5);
            let killed = catch_unwind(AssertUnwindSafe(|| r.destroy_realm(SHREDDED, 7)));
            match killed {
                Err(p) if p.is::<Killed>() => {}
                Err(p) => std::panic::resume_unwind(p),
                Ok(r) => panic!("killed at step {die_at}, the shred returned {r:?}"),
            }
            // The process is gone: its ring, its table and its lock with it.
            drop(r);
            drop(table);
            before
        };
        let at = format!("killed at step {die_at}, after a restart");
        let table = Arc::new(FileKeyTable::open(&path).expect("reopen"));
        let r = ring(Arc::clone(&table), custodian(usize::MAX, &realm_destroys), 3);
        opens_nothing(&r, &before, &at);
        neighbour_untouched(&r, &before, &at);
        assert!(!table.shreds().expect("shreds")[&SHREDDED].complete, "{at}: the record says what is left");

        // The start finishes what the kill left: every generation a
        // tombstone, the custodian asked once for the realm, the record done.
        let resumed = r.resume_destruction(8).expect("resume");
        assert_eq!(resumed.realms.len(), 1, "{at}: {resumed:?}");
        assert!(matches!(resumed.realms[0], (SHREDDED, Ok(5))), "{at}: {resumed:?}");
        assert_eq!(realm_destroys.load(Ordering::SeqCst), 1, "{at}: the custodian destroyed the realm's key once");
        for epoch in table.epochs(SHREDDED).expect("epochs") {
            assert!(
                matches!(table.get(KeyId::new(SHREDDED, epoch)).expect("get"), Some(KeyRow::Destroyed { .. })),
                "{at}: generation {epoch:?} is a tombstone after the completion"
            );
        }
        assert!(table.shreds().expect("shreds")[&SHREDDED].complete, "{at}");
        assert!(table.pending_destroys().expect("pending").is_empty(), "{at}");
        opens_nothing(&r, &before, &at);
        neighbour_untouched(&r, &before, &at);
        let again = r.resume_destruction(9).expect("resume again");
        assert!(again.realms.is_empty() && again.keys.is_empty(), "{at}: nothing is left: {again:?}");
        drop(r);
        drop(table);

        // And the record outlives the next restart: nothing opens there
        // either, and nothing is finished twice.
        let table = Arc::new(FileKeyTable::open(&path).expect("reopen again"));
        let r = ring(Arc::clone(&table), custodian(usize::MAX, &realm_destroys), 4);
        opens_nothing(&r, &before, &at);
        assert!(r.resume_destruction(10).expect("resume").realms.is_empty());
        assert_eq!(realm_destroys.load(Ordering::SeqCst), 1);
        drop(r);
        drop(table);
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// A column key's drop takes the same shape: every generation's destruction
/// is recorded in one write before any is destroyed, so a kill between two
/// generations leaves none of them opening, and the start finishes it.
#[test]
fn a_column_key_drop_interrupted_between_its_generations_opens_no_generation_after_restart() {
    let d = dir("column");
    let path = d.join("keys.tbl");
    let realm_destroys = Arc::new(AtomicUsize::new(0));
    let (generations, envelopes, other) = {
        let table = Arc::new(FileKeyTable::open(&path).expect("open"));
        // Killed at the second generation's destroy.
        let r = ring(Arc::clone(&table), custodian(1, &realm_destroys), 2);
        r.provision(SHREDDED, 1).expect("provision");
        let first = r.create_column_key(SHREDDED, 2).expect("a column key");
        let second = r.create_column_key(SHREDDED, 3).expect("its next generation");
        let other = r.create_column_key(SHREDDED, 4).expect("another column's key");
        let envelopes: Vec<Vec<u8>> = [first, second]
            .iter()
            .map(|id| r.column_sealer(*id).expect("sealer").seal(&Secret::new(b"col".to_vec())).to_vec())
            .collect();
        let other_env = r.column_sealer(other).expect("sealer").seal(&Secret::new(b"other".to_vec())).to_vec();
        let killed = catch_unwind(AssertUnwindSafe(|| r.destroy_keys(SHREDDED, &[first.epoch, second.epoch], 5)));
        match killed {
            Err(p) if p.is::<Killed>() => {}
            Err(p) => std::panic::resume_unwind(p),
            Ok(r) => panic!("the drop returned {r:?}"),
        }
        drop(r);
        drop(table);
        (vec![first, second], envelopes, other_env)
    };
    let table = Arc::new(FileKeyTable::open(&path).expect("reopen"));
    let r = ring(Arc::clone(&table), custodian(usize::MAX, &realm_destroys), 3);
    for (id, env) in generations.iter().zip(&envelopes) {
        assert!(matches!(r.open(SHREDDED, env, &[]), Ok(OpenOutcome::Shredded(_))), "{id} opens nothing");
        assert!(r.is_destroyed(*id).expect("asks"), "{id} reads destroyed");
        assert!(r.column_sealer(*id).is_err(), "{id} seals nothing");
    }
    assert!(matches!(r.open(SHREDDED, &other, &[]), Ok(OpenOutcome::Opened(_))), "another column is untouched");
    assert!(!r.is_shredded(SHREDDED).expect("asks"), "a column's drop is not the realm's shred");
    let resumed = r.resume_destruction(6).expect("resume");
    assert_eq!(resumed.keys.len(), 1, "the generation the kill left: {resumed:?}");
    assert!(table.pending_destroys().expect("pending").is_empty());
    for id in &generations {
        assert!(matches!(table.get(*id).expect("get"), Some(KeyRow::Destroyed { .. })), "{id} is a tombstone");
    }
    drop(r);
    drop(table);
    let _ = std::fs::remove_dir_all(&d);
}

/// The table, not only the ring, refuses a key for a realm whose shred is
/// recorded and a live row over a tombstone — so a writer that looked before
/// the record cannot slip one in after it.
#[test]
fn the_table_refuses_a_live_row_for_a_doomed_realm_or_over_a_tombstone() {
    let d = dir("table-rule");
    let path = d.join("keys.tbl");
    let table = FileKeyTable::open(&path).expect("open");
    let live = |b: u8| KeyRow::Live {
        wrapped: WrappedKey {
            custodian: "keystore".into(),
            root_epoch: 1,
            bytes: vec![b; 8],
        },
        created_at_ms: 0,
    };
    let id = |e: u32| KeyId::new(SHREDDED, KeyEpoch(e));
    table.put(id(1), live(1)).expect("a live row");
    table.put(id(2), KeyRow::Destroyed { destroyed_at_ms: 1 }).expect("a tombstone");
    assert!(matches!(table.put(id(2), live(2)), Err(KeyError::Destroyed(_))), "never over a tombstone");
    table
        .begin_shred(
            SHREDDED,
            engram_crypto::ShredRecord {
                begun_at_ms: 2,
                custodians: vec!["keystore".into()],
                complete: false,
            },
        )
        .expect("record");
    assert!(matches!(table.put_new(id(3), live(3)), Err(KeyError::Destroyed(_))), "no new key for the realm");
    assert!(matches!(table.put(id(1), live(4)), Err(KeyError::Destroyed(_))), "nor a rewrap of a doomed one");
    assert!(table.doomed(id(1)).expect("asks") && !table.doomed(id(2)).expect("asks"));
    let other = KeyId::new(NEIGHBOUR, KeyEpoch(1));
    assert!(table.put_new(other, live(5)).expect("another realm's key"), "another realm is untouched");
    drop(table);
    let reopened = FileKeyTable::open(&path).expect("reopen");
    assert!(reopened.doomed(id(1)).expect("asks"), "the record is durable");
    drop(reopened);
    let _ = std::fs::remove_dir_all(&d);
}

/// A table put back from before a shred began gets the shred back from its
/// ledger: the realm stays shredded, and the start finishes the shred.
#[test]
fn a_key_table_restored_from_before_a_shred_keeps_the_shred() {
    let d = dir("restore");
    let path = d.join("keys.tbl");
    let realm_destroys = Arc::new(AtomicUsize::new(0));
    let before = {
        let table = Arc::new(FileKeyTable::open(&path).expect("open"));
        let r = ring(Arc::clone(&table), custodian(usize::MAX, &realm_destroys), 2);
        let before = populate(&r);
        drop(r);
        drop(table);
        before
    };
    let backup = std::fs::read(&path).expect("a copy of the table before the shred");
    {
        let table = Arc::new(FileKeyTable::open(&path).expect("open"));
        let r = ring(Arc::clone(&table), custodian(usize::MAX, &realm_destroys), 3);
        // Killed right after the record, before any generation went.
        let killed = catch_unwind(AssertUnwindSafe(|| {
            engram_observe::with_crash_at("keyring.after_shred_recorded", || r.destroy_realm(SHREDDED, 7))
        }));
        assert!(matches!(killed, Ok(Err(_))), "the crash point fired");
        drop(r);
        drop(table);
    }
    std::fs::write(&path, backup).expect("put the old table back");
    let table = Arc::new(FileKeyTable::open(&path).expect("reopen"));
    let r = ring(Arc::clone(&table), custodian(usize::MAX, &realm_destroys), 4);
    opens_nothing(&r, &before, "restored from before the shred");
    // The boot's order: the destruction finished, then the restore settled
    // (every live realm on a fresh generation), and the shredded realm is not
    // among the realms it rotates.
    let resumed = r.resume_destruction(8).expect("resume");
    assert!(matches!(resumed.realms[..], [(SHREDDED, Ok(5))]), "{resumed:?}");
    let rotated = r.settle_restore(9).expect("settle");
    assert!(rotated.iter().all(|(realm, _)| *realm != SHREDDED), "{rotated:?}");
    opens_nothing(&r, &before, "restored from before the shred, settled");
    neighbour_untouched(&r, &before, "restored from before the shred, settled");
    drop(r);
    drop(table);
    let _ = std::fs::remove_dir_all(&d);
}

/// A shred that ran to its end, for the comparison: every generation is a
/// tombstone, and the custodian destroyed what it held, once.
#[test]
fn an_uninterrupted_shred_tombstones_every_generation_and_asks_the_custodian_once() {
    let d = dir("whole");
    let path = d.join("keys.tbl");
    let realm_destroys = Arc::new(AtomicUsize::new(0));
    let table = Arc::new(FileKeyTable::open(&path).expect("open"));
    let r = ring(Arc::clone(&table), custodian(usize::MAX, &realm_destroys), 2);
    let before = populate(&r);
    assert_eq!(r.destroy_realm(SHREDDED, 7).expect("shred"), before.generations);
    assert_eq!(realm_destroys.load(Ordering::SeqCst), 1);
    for epoch in table.epochs(SHREDDED).expect("epochs") {
        assert!(
            matches!(table.get(KeyId::new(SHREDDED, epoch)).expect("get"), Some(KeyRow::Destroyed { .. })),
            "generation {epoch:?} is a tombstone"
        );
    }
    assert!(table.epochs(SHREDDED).expect("epochs").contains(&STABLE_EPOCH));
    assert!(table.epochs(SHREDDED).expect("epochs").contains(&KeyEpoch(3)));
    opens_nothing(&r, &before, "after the shred");
    neighbour_untouched(&r, &before, "after the shred");
    drop(r);
    drop(table);
    let _ = std::fs::remove_dir_all(&d);
}
