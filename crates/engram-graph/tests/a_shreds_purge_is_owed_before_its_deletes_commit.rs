#![allow(clippy::disallowed_methods)]
//! A column shred deletes what its destroyed key leaves: the blind-index
//! rows, whose keys say which entities shared a value, and the values its
//! backfill never reached, in the clear. A delete writes a tombstone; the
//! versions under it stay in the segments and the log until a history purge
//! (remediation plan L10), which the store records as owed beside its log
//! so a stop before the purge's pass does not lose it. The purge was asked
//! only after the delete committed: a crash between the two left no record,
//! and the next start, finding nothing more to delete, asked nothing — the
//! deleted rows stayed in the files for good. The purge is owed before the
//! delete commits: at the moment the delete is visible, its record is
//! beside the log.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::parse_statement;
use engram_graph::{ColumnDef, ColumnPhase, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("engram-shred-owed-{tag}-{}", std::process::id()));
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

fn ring() -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

fn ok(g: &Graph, q: &str) {
    run_query(g, &parse_statement(q).expect("parses"), BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
}

/// A graph over a sealed store with a log at `wal`, `email` SEARCHABLE under
/// a column key of its own, holding `n` values.
fn graph(wal: &Path, n: usize) -> (Store, Graph, Arc<KeyRing>) {
    let ring = ring();
    let store = Store::open_wal_with(wal, Some(AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)))).expect("open");
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("the tenant's key");
    let k = ring.create_column_key(Realm(7), 1).expect("a column key");
    let mut cat = g.column_catalog();
    cat.columns.insert(
        "email".into(),
        ColumnDef { mode: Mode::Searchable, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(cat).expect("encrypt email");
    for i in 0..n {
        ok(&g, &format!("CREATE (:P {{email: 'e{i}@example.com'}})"));
    }
    (store, g, ring)
}

/// Arm `g`'s next commit to look, once its rows are visible, at whether the
/// purge is recorded as owed beside `wal`: what a crash there would leave.
fn owed_at_the_commit(g: &Graph, wal: &Path) -> Arc<Mutex<Option<bool>>> {
    let seen = Arc::new(Mutex::new(None));
    let (slot, record) = (Arc::clone(&seen), engram_store::history_purge_record(wal));
    let fired = Arc::new(AtomicBool::new(false));
    g.set_commit_record_hook_for_test(Some(Arc::new(move |_: &Graph| {
        if !fired.swap(true, Ordering::SeqCst) {
            *slot.lock().expect("slot") = Some(record.exists());
        }
    })));
    seen
}

/// The property shredded, as a dropped column key leaves it.
fn shredded(g: &Graph) {
    let mut cat = g.column_catalog();
    let def = cat.columns.get_mut("email").expect("email");
    def.state = ColumnPhase::Shredded;
    g.set_columns(cat).expect("shred email");
    g.settle_column_writers().expect("settled");
}

#[test]
fn a_shreds_blind_row_delete_owes_its_purge_before_it_commits() {
    let d = Dir::new("blind");
    let wal = d.0.join("engram.wal");
    let (store, g, _ring) = graph(&wal, 5);
    shredded(&g);
    assert!(!engram_store::history_purge_record(&wal).exists(), "nothing owed before the shred");
    let seen = owed_at_the_commit(&g, &wal);
    let n = g.shred_blind_rows_with(&["email".to_string()], &mut |_| Ok(())).expect("the shred");
    assert!(n > 0, "the shred deleted blind rows");
    assert_eq!(
        *seen.lock().expect("seen"),
        Some(true),
        "the blind rows' delete was visible before its purge was owed: a crash there loses the purge"
    );
    drop((g, store));
}

#[test]
fn a_shreds_delete_of_values_in_the_clear_owes_its_purge_before_it_commits() {
    let d = Dir::new("clear");
    let wal = d.0.join("engram.wal");
    let ring = ring();
    let store = Store::open_wal_with(&wal, Some(AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)))).expect("open");
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("the tenant's key");
    // Values in the clear a backfill never reached, of a property whose key
    // was destroyed.
    for i in 0..5 {
        ok(&g, &format!("CREATE (:P {{note: 'n{i}'}})"));
    }
    let k = ring.create_column_key(Realm(7), 1).expect("a column key");
    let mut cat = g.column_catalog();
    cat.columns.insert(
        "note".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Shredded },
    );
    g.set_columns(cat).expect("note shredded");
    assert!(!engram_store::history_purge_record(&wal).exists(), "nothing owed before the delete");
    let seen = owed_at_the_commit(&g, &wal);
    let n = g.remove_plaintext("note").expect("the delete");
    assert_eq!(n, 5, "every value in the clear deleted");
    assert_eq!(
        *seen.lock().expect("seen"),
        Some(true),
        "a delete of values in the clear was visible before its purge was owed: a crash there loses the purge"
    );
    drop((g, store));
}
