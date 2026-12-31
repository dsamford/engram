//! A pin keeps the versions it can read, so an ENCRYPT ends every pin taken before it: what
//! they held in the clear goes, and whoever reads at one is told that it has ended, and why.
//! And no pin is taken for longer than the longest one may be.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::parse_any;
use engram_graph::{ColumnCatalog, ColumnDef, ColumnPhase, DEFAULT_SNAPSHOT_PIN_MAX_SECS, Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

/// A graph that seals at rest, with one person, and what encrypts `pay` on it.
fn graph() -> (Graph, ColumnCatalog) {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    ring.provision(Realm(7), 1).expect("the realm's key");
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(7), Namespace(1));
    g.set_columns(ColumnCatalog::default()).expect("no columns yet");
    let create = parse_any("CREATE (:P {name: 'ann', pay: 123})").expect("parse");
    run_stmt(&g, &create, BTreeMap::new()).expect("a write");
    let mut encrypted = g.column_catalog();
    let key = ring.create_column_key(Realm(7), 1).expect("a column key");
    encrypted.columns.insert(
        "pay".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
    );
    (g, encrypted)
}

#[test]
fn a_pin_before_an_encrypt_ends_with_it_and_its_reader_is_told_why() {
    let (g, encrypted) = graph();
    let before = g.snapshot_pin("before", 600_000, 0).expect("a pin");
    let held = Arc::downgrade(&g.snapshot_graph(before, 0).expect("its view"));
    assert!(held.upgrade().is_some(), "the premise: the pin keeps its view");
    // What encrypts nothing ends nothing.
    g.set_columns(g.column_catalog()).expect("the same columns");
    assert_eq!(g.snapshots(0).len(), 1);

    g.set_columns(encrypted).expect("ENCRYPT");
    assert_eq!(g.snapshots(0), Vec::new(), "a pin outlived the ENCRYPT of a property it reads in the clear");
    assert!(held.upgrade().is_none(), "the view of an ended pin is still held");
    let refused = g.snapshot_graph(before, 0).err().map(|e| e.to_string()).unwrap_or_default();
    assert!(refused.contains("has ended") && refused.contains("encrypted after"), "its reader is told: {refused:?}");
    assert!(!g.snapshot_release("before", 0), "an ended pin was released once more");

    let after = g.snapshot_pin("before", 600_000, 0).expect("the name is free");
    assert!(g.snapshot_graph(after, 0).is_ok(), "a pin after the ENCRYPT is read");
    g.set_columns(g.column_catalog()).expect("the same columns");
    assert_eq!(g.snapshots(0).len(), 1, "columns installed again end no pin");
}

#[test]
fn no_pin_is_taken_for_longer_than_the_longest() {
    let (g, _) = graph();
    let day = DEFAULT_SNAPSHOT_PIN_MAX_SECS * 1000;
    assert!(g.snapshot_pin("a day", day, 0).is_ok());
    let refused = g.snapshot_pin("longer", day + 1000, 0).err().map(|e| e.to_string()).unwrap_or_default();
    assert!(
        refused.contains("at most 86400 seconds") && refused.contains("86401"),
        "it is refused by name, at most 86400 seconds: {refused:?}"
    );
    assert_eq!(g.snapshots(0).len(), 1, "a pin past the longest was taken");
}
