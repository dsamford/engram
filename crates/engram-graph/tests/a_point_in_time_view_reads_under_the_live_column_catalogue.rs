//! A point-in-time view is read under the live column catalogue (the rev 275
//! review's majors 1 and 11). A pinned view, or a point-in-time
//! transaction's, was taken under the catalogue of its moment and kept it, so
//! a property encrypted — or a column key shredded — after the pin read in
//! the clear through it for as long as the pin lived. Values written before
//! the encryption are plaintext in the store at the pin's point; what
//! withholds them is the catalogue, so the catalogue must be the live one.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

fn grants(decrypt: &[&str]) -> ColumnGrants {
    ColumnGrants { decrypt: decrypt.iter().map(|s| s.to_string()).collect(), search: Default::default() }
}

fn read(g: &Graph, gr: &ColumnGrants, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(gr, || run_query(g, &stmt, BTreeMap::new())).expect("keys").0.map(|r| r.rows)
}

#[test]
fn a_property_encrypted_after_a_pin_is_withheld_through_the_pin() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    g.set_columns(ColumnCatalog::default()).expect("no columns yet");
    let (none, hr) = (grants(&[]), grants(&["ssn"]));
    read(&g, &none, "CREATE (:P {name: 'ann', ssn: 123})").expect("write");

    // A pin, read once while `ssn` is an ordinary property: its view has read it.
    let ts = g.snapshot_pin("before", 600_000, 0).expect("pin");
    let held = g.snapshot_graph(ts, 0).expect("view");
    let q = "MATCH (p:P) RETURN p.ssn AS ssn";
    assert_eq!(read(&held, &none, q).expect("before"), vec![vec![Value::Int(123)]]);

    // `ssn` is encrypted.
    let mut cat = g.column_catalog();
    let k = ring.create_column_key(Realm(7), 1).expect("column key");
    cat.columns.insert(
        "ssn".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(cat).expect("encrypt");

    // The pin has ended. Through a view held from before, refreshed as a
    // transaction's is: the value is refused by name to a session without
    // DECRYPT, as it is live.
    let refused = |v: &Graph, why: &str| match read(v, &none, q) {
        Err(RunError::Forbidden(m)) => assert!(m.contains("`ssn`") && m.contains("DECRYPT"), "{why}: {m}"),
        other => panic!("{why}: read in the clear: {other:?}"),
    };
    assert!(g.snapshot_graph(ts, 0).is_err_and(|e| e.to_string().contains("has ended")), "the pin is still read");
    refused(&g.view_refreshed(&held).expect("refreshed"), "a view held from before the encryption");
    refused(&g, "the live graph");
    // A DECRYPT holder still reads the point's value through that view, and
    // through a pin taken since.
    assert_eq!(read(&g.view_refreshed(&held).expect("view"), &hr, q).expect("decrypt"), vec![vec![Value::Int(123)]]);
    let ts = g.snapshot_pin("since", 600_000, 0).expect("pin");
    refused(&g.snapshot_graph(ts, 0).expect("pinned view"), "a pin taken since");
    assert_eq!(read(&g.snapshot_graph(ts, 0).expect("view"), &hr, q).expect("decrypt"), vec![vec![Value::Int(123)]]);
    // Unmoved, the pin serves the same view, with the live limits lent again.
    let a = g.snapshot_graph(ts, 0).expect("view");
    g.set_row_budget(Some(4_321));
    let b = g.snapshot_graph(ts, 0).expect("view");
    assert!(Arc::ptr_eq(&a, &b), "an unmoved catalogue serves the pinned view itself");
    assert_eq!(b.row_budget(), Some(4_321), "the live row budget is lent to the pinned view");
}
