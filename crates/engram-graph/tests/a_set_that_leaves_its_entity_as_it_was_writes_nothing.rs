//! A SET that leaves its entity as it was writes nothing (ledger L-2397).
//!
//! An hourly statement under replayed load sets one small property of some 19,000
//! large records to the value nearly every one already holds: each SET read
//! the record, decoded it, re-encoded the whole of it and put it, about 82 KB
//! a record, so the run's transaction held some 1.2 GB to change a few dozen
//! values. A value already held in the very bytes the
//! write would store, or the removal of a property that is not there, now
//! writes nothing: no record, no blind index row, no change noted. It still
//! counts as Neo4j counts it, the write and not the change.
//!
//! Not where a constraint of the entity names the key: its enforcement marks
//! a tuple left with no marker and refuses a twin, whatever the value was.
//! Not a sealed value either: it is sealed afresh, its bytes differ, and it
//! is written as before.
//!
//! The read stays in the transaction's read set: a transaction that writes
//! anything else still conflicts with a concurrent change of the entity. One
//! that writes nothing serialises at its snapshot, as any read does.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{
    ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphTxn, StatementCounts, run_stmt,
    run_stmt_counted,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const LEFT: &str = "graph.a SET left its entity as it was: nothing written";

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("`{q}`: {e}"))
        .rows
}

/// `q` in `txn`: its counts, and the counters it moved.
fn inside(g: &Graph, txn: GraphTxn, q: &str) -> (GraphTxn, StatementCounts, BTreeMap<String, u64>) {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let ((txn, r), c) = engram_observe::with_counters(|| g.with_txn(txn, || run_stmt_counted(g, &stmt, BTreeMap::new())));
    (txn, r.unwrap_or_else(|e| panic!("`{q}` in a transaction: {e}")).1, c)
}

/// `q` alone in a transaction of its own, left open: whether it wrote, what
/// it counted, and how often the skip was taken. The transaction is rolled
/// back, so each case starts from the same graph.
fn probe(g: &Graph, q: &str) -> (bool, u64, u64) {
    let (txn, counts, c) = inside(g, g.open_txn(), q);
    let wrote = txn.has_writes();
    g.rollback_owned(txn);
    (wrote, counts.properties_set, c.get(LEFT).copied().unwrap_or(0))
}

/// One `:E` with a small property beside a large one, and a relationship.
fn estate() -> Graph {
    let g = graph();
    let big = "r".repeat(64 * 1024);
    run(&g, &format!("CREATE (:E {{k: 1, v: 5, w: 'w', raw: '{big}'}})-[:R {{n: 1}}]->(:F {{k: 2}})"));
    g
}

#[test]
fn a_value_already_held_is_counted_and_not_written() {
    let g = estate();
    for (q, wrote, set, left) in [
        // The hourly reprioritisation's shape.
        ("MATCH (e:E {k: 1}) SET e.v = 5", false, 1, 1),
        ("MATCH (e:E {k: 1}) SET e.v = e.v", false, 1, 1),
        ("MATCH (e:E {k: 1}) SET e.v = coalesce(e.missing, 5)", false, 1, 1),
        // A removal of what is not there: counted as before (nothing), written as nothing.
        ("MATCH (e:E {k: 1}) SET e.missing = null", false, 0, 1),
        // A map's entries, each set on its own, and a run of items, one write;
        // every one held already.
        ("MATCH (e:E {k: 1}) SET e += {v: 5}", false, 1, 1),
        ("MATCH (e:E {k: 1}) SET e += {v: 5, w: 'w'}", false, 2, 2),
        ("MATCH (e:E {k: 1}) SET e.v = 5, e.w = 'w'", false, 2, 1),
        // A relationship's, as a node's.
        ("MATCH (:E)-[r:R]->(:F) SET r.n = 1", false, 1, 1),
        // Any change at all is the one write, as before.
        ("MATCH (e:E {k: 1}) SET e.v = 6", true, 1, 0),
        ("MATCH (e:E {k: 1}) SET e.v = 5.0", true, 1, 0),
        ("MATCH (e:E {k: 1}) SET e.v = null", true, 1, 0),
        ("MATCH (e:E {k: 1}) SET e.v = 5, e.w = 'x'", true, 2, 0),
        ("MATCH (:E)-[r:R]->(:F) SET r.n = 2", true, 1, 0),
    ] {
        assert_eq!(probe(&g, q), (wrote, set, left), "`{q}`: (wrote, properties set, skipped)");
    }
    assert_eq!(
        run(&g, "MATCH (e:E {k: 1})-[r:R]->() RETURN e.v, e.w, e.missing, r.n"),
        [vec![Value::Int(5), Value::Str("w".into()), Value::Null, Value::Int(1)]],
        "every probe rolled back"
    );
}

#[test]
fn a_run_that_changes_one_of_its_properties_writes_that_one() {
    let g = estate();
    run(&g, "CREATE INDEX e_v FOR (e:E) ON (e.v)");
    run(&g, "CREATE INDEX e_w FOR (e:E) ON (e.w)");
    let (txn, counts, _) = inside(&g, g.open_txn(), "MATCH (e:E {k: 1}) SET e.v = 5, e.w = 'x'");
    assert!(txn.has_writes());
    assert_eq!(counts.properties_set, 2);
    g.commit_owned(txn).expect("commit");
    assert_eq!(run(&g, "MATCH (e:E) WHERE e.v = 5 RETURN e.w"), [vec![Value::Str("x".into())]]);
    assert_eq!(run(&g, "MATCH (e:E) WHERE e.w = 'x' RETURN e.v"), [vec![Value::Int(5)]]);
    assert!(run(&g, "MATCH (e:E) WHERE e.w = 'w' RETURN e.v").is_empty(), "the old value's entry is gone");
}

#[test]
fn a_key_a_constraint_names_is_written_as_before() {
    let g = graph();
    run(&g, "CREATE CONSTRAINT a_code FOR (a:A) REQUIRE a.code IS UNIQUE");
    run(&g, "CREATE (:A {k: 1, code: 'c1', v: 5})");
    // The constraint's own key, set to its value: held to the constraint, so written.
    assert_eq!(probe(&g, "MATCH (a:A {k: 1}) SET a.code = a.code"), (true, 1, 0));
    // Another property of the same entity: no constraint names it.
    assert_eq!(probe(&g, "MATCH (a:A {k: 1}) SET a.v = 5"), (false, 1, 1));
    // A run that names the key goes one at a time, each item as above.
    assert_eq!(probe(&g, "MATCH (a:A {k: 1}) SET a.code = 'c1', a.v = 5"), (true, 2, 1));
}

/// A graph whose `email` is encrypted and searchable by equality.
fn sealed_graph() -> Graph {
    let rng = Arc::new(SystemKeyRng::new());
    let store = Store::with_at_rest(AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    ));
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    let ring = Arc::clone(store.at_rest().expect("at rest").ring());
    ring.provision(Realm(7), 1).expect("tenant key");
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    let mut catalog = ColumnCatalog::default();
    catalog.columns.insert("email".to_string(), ColumnDef {
        mode: Mode::Searchable,
        keys: vec![key],
        audit_reads: false,
        state: ColumnPhase::Active,
    });
    g.set_columns(catalog).expect("columns");
    g
}

fn grants(decrypt: &[&str], search: &[&str]) -> ColumnGrants {
    ColumnGrants {
        decrypt: decrypt.iter().map(|s| s.to_string()).collect(),
        search: search.iter().map(|s| s.to_string()).collect(),
    }
}

#[test]
fn a_sealed_value_set_to_itself_is_sealed_afresh_and_written() {
    let g = sealed_graph();
    let none = grants(&[], &[]);
    let reader = grants(&["email"], &[]);
    let search = grants(&[], &["email"]);
    let session = |grants: &ColumnGrants, q: &str| g.with_columns(grants, || run(&g, q)).expect("keys").0;
    session(&none, "CREATE (:P {name: 'ann', email: 'ann@x'})");
    let stmt = parse_any("MATCH (p:P {name: 'ann'}) SET p.email = 'ann@x'").expect("parse");
    let (txn, r) = g.with_txn(g.open_txn(), || g.with_columns(&none, || run_stmt_counted(&g, &stmt, BTreeMap::new())));
    let counts = r.expect("keys").0.expect("set").1;
    assert!(txn.has_writes(), "a fresh seal is new bytes: written");
    assert_eq!(counts.properties_set, 1);
    g.commit_owned(txn).expect("commit");
    assert_eq!(session(&reader, "MATCH (p:P) RETURN p.email"), [vec![Value::Str("ann@x".into())]]);
    assert_eq!(session(&search, "MATCH (p:P {email: 'ann@x'}) RETURN p.name"), [vec![Value::Str("ann".into())]]);
}

/// The read of an entity a SET left as it was stays in the read set: a
/// transaction that writes anything else conflicts with a change of it
/// committed meanwhile, as it did when the SET was written. One that writes
/// nothing serialises at its snapshot, before the change.
#[test]
fn the_read_stays_and_a_transaction_that_writes_nothing_serialises_before_the_change() {
    // Writes elsewhere: the concurrent change of the entity refuses its commit.
    let g = estate();
    let (t1, counts, _) = inside(&g, g.open_txn(), "MATCH (e:E {k: 1}) SET e.v = 5 CREATE (:Other)");
    assert_eq!(counts.properties_set, 1);
    run(&g, "MATCH (e:E {k: 1}) SET e.v = 7");
    assert!(g.commit_owned(t1).is_err(), "the entity it read moved before it committed");
    assert!(run(&g, "MATCH (o:Other) RETURN o").is_empty());
    assert_eq!(run(&g, "MATCH (e:E {k: 1}) RETURN e.v"), [vec![Value::Int(7)]]);

    // Writes nothing: it commits, and the change stands.
    let g = estate();
    let (t1, counts, _) = inside(&g, g.open_txn(), "MATCH (e:E {k: 1}) SET e.v = 5");
    assert!(!t1.has_writes());
    assert_eq!(counts.properties_set, 1);
    run(&g, "MATCH (e:E {k: 1}) SET e.v = 7");
    g.commit_owned(t1).expect("a transaction that wrote nothing serialises at its snapshot");
    assert_eq!(run(&g, "MATCH (e:E {k: 1}) RETURN e.v"), [vec![Value::Int(7)]]);

    // And against a delete of the entity: it commits, the delete stands.
    let g = estate();
    let (t1, _, _) = inside(&g, g.open_txn(), "MATCH (e:E {k: 1}) SET e.v = 5");
    run(&g, "MATCH (e:E {k: 1}) DETACH DELETE e");
    g.commit_owned(t1).expect("before the delete");
    assert!(run(&g, "MATCH (e:E) RETURN e").is_empty());
}
