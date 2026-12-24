//! A column key, once its server's boot completes, is opened only for work
//! under a key view (remediation plan NEW-1's follow-up).
//!
//! The store refuses a read, a write or a key open of its rows for work with
//! no view once the boot completes ([`Store::require_key_views`]). A column
//! key is not one of those: the engine fetches it from the key ring itself,
//! for a statement's reads of an encrypted property and for a column's
//! rewrite. Fetched for work with no view, it would be unwrapped — a remote
//! custodian's round trip among it — and held in the work's reader before the
//! first row read refused it. So it is refused where it is fetched, by the
//! same name, and counted.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::Value;
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphError};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, MaintenanceView, Store, StoreError, UNVIEWED_ACCESSES_REFUSED, with_key_view};

const R: Realm = Realm(7);
const NS: Namespace = Namespace(1);

/// Whether `r` is the refusal of work with no key view.
fn refused_with_no_view<T>(r: &Result<T, GraphError>) -> bool {
    matches!(r, Err(GraphError::Store(StoreError::NoKeyView { write: false })))
}

#[test]
fn after_boot_no_column_key_is_opened_for_work_with_no_key_view() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let g = Graph::new(store.clone(), R, NS);
    ring.provision(R, 1).expect("the tenant's key");
    // `salary`, encrypted under a column key rotated once: what a reseal
    // retires is its first generation.
    let first = ring.create_column_key(R, 1).expect("a column key");
    let second = ring.create_column_key(R, 1).expect("its second generation");
    let def = ColumnDef {
        mode: Mode::Randomized,
        keys: vec![first, second],
        audit_reads: false,
        state: ColumnPhase::Active,
    };
    let mut catalog = ColumnCatalog::default();
    catalog.columns.insert("salary".into(), def.clone());
    g.set_columns(catalog).expect("installed");
    let props = [("salary".to_string(), Value::Str("salarymarker".into()))].into_iter().collect();
    g.create_node(&["P".to_string()], &props).expect("a node");
    let grants = ColumnGrants {
        decrypt: ["salary".to_string()].into_iter().collect(),
        search: BTreeSet::new(),
    };

    store.require_key_views();
    let before = UNVIEWED_ACCESSES_REFUSED.load(Ordering::Relaxed);
    let read = g.with_columns(&grants, || ()).map(|_| ());
    assert!(refused_with_no_view(&read), "a statement's column keys were opened for work with no view: {read:?}");
    let decrypted = g.decrypt_existing("salary", &def);
    assert!(refused_with_no_view(&decrypted), "a column's keys were opened to decrypt it for work with no view: {decrypted:?}");
    let resealed = g.reseal_existing("salary", &[first], &mut |_, _| Ok(()));
    assert!(refused_with_no_view(&resealed), "a column's keys were opened to reseal it for work with no view: {resealed:?}");
    assert!(
        UNVIEWED_ACCESSES_REFUSED.load(Ordering::Relaxed) >= before + 3,
        "each refusal is counted"
    );

    // Under the graph's own view the same keys open, as they did.
    let view = MaintenanceView::graph(R, NS);
    with_key_view(Arc::clone(&view), || {
        let read = g.with_columns(&grants, || ()).map(|_| ());
        assert!(read.is_ok(), "a statement's column keys under its graph's view: {read:?}");
    });
    assert_eq!(view.refusal(), None, "nothing under the view was refused");
}
