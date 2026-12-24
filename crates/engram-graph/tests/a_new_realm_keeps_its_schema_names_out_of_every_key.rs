//! The keyed schema dictionary (security milestone §2.10, decision 7): on a
//! store that seals at rest, a NEW realm's labels, relationship types and
//! property names are keyed by a keyed hash, with each name stored only as a
//! sealed value — so its log and its files carry no schema name at all. A
//! realm whose dictionary predates the keyed form keeps it as it was.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const NAMES: [&str; 3] = ["DiagnosisHIV", "SECRET_REFERRAL", "undisclosed_income"];

fn at_rest() -> Arc<AtRest> {
    let rng = Arc::new(SystemKeyRng::new());
    AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    )
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run_query(g, &parse_statement(src).expect("parses"), BTreeMap::new())
        .expect("runs")
        .rows
}

fn load(g: &Graph) {
    rows(
        g,
        "CREATE (a:DiagnosisHIV {undisclosed_income: 90000})-[:SECRET_REFERRAL]->(b:DiagnosisHIV {undisclosed_income: 1})",
    );
}

fn answers(g: &Graph) -> Vec<Vec<Value>> {
    rows(
        g,
        "MATCH (a:DiagnosisHIV)-[:SECRET_REFERRAL]->(b:DiagnosisHIV) \
         RETURN a.undisclosed_income, b.undisclosed_income, labels(a), keys(b)",
    )
}

/// Whether any schema name occurs anywhere in the store's log — every key
/// body and every value it ever wrote.
fn log_names(s: &Store) -> Vec<&'static str> {
    let log = s.log_tail(0);
    NAMES
        .iter()
        .copied()
        .filter(|n| log.iter().any(|e| e.payload.windows(n.len()).any(|w| w == n.as_bytes())))
        .collect()
}

#[test]
fn a_new_realm_on_a_sealing_store_writes_no_schema_name_anywhere() {
    let ar = at_rest();
    let store = Store::with_at_rest(Arc::clone(&ar));
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    load(&g);
    let before = answers(&g);
    assert_eq!(before.len(), 1, "{before:?}");
    assert_eq!(log_names(&store), Vec::<&str>::new(), "a schema name reached the log");
    // Found again by recomputing the hash, after a restart.
    let recovered = Store::recover_with(&store.log_tail(0), Some(ar)).expect("recovers");
    let g2 = Graph::new(recovered, Realm(1), Namespace(1));
    assert_eq!(answers(&g2), before, "a keyed dictionary did not resolve its names after a restart");
    // And names are still enumerable, from the sealed reverse rows.
    let keys = rows(&g2, "CALL db.propertyKeys() YIELD propertyKey RETURN propertyKey");
    assert!(
        keys.iter().any(|r| r.first() == Some(&Value::Str("undisclosed_income".into()))),
        "{keys:?}"
    );
    let labels = rows(&g2, "CALL db.labels() YIELD label RETURN label");
    assert!(labels.iter().any(|r| r.first() == Some(&Value::Str("DiagnosisHIV".into()))), "{labels:?}");
}

#[test]
fn the_control_a_store_that_does_not_seal_keys_its_dictionary_by_name() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    load(&g);
    assert_eq!(log_names(&store), NAMES.to_vec(), "the control proves nothing if the names are absent");
}

#[test]
fn a_dictionary_written_before_the_keyed_form_is_kept_and_keeps_working() {
    let plain_store = Store::new();
    let plain = Graph::new(plain_store.clone(), Realm(1), Namespace(1));
    load(&plain);
    let before = answers(&plain);
    // The same corpus, reopened by a store that now seals at rest: its old
    // names are rows keyed by the name, so the dictionary stays that way.
    // The open is the one that opts the corpus in, which adopts what it
    // holds in the clear; any later open of a sealed store refuses a value
    // in the clear (remediation plan M20).
    let ar = at_rest();
    assert!(
        Store::recover_with(&plain_store.log_tail(0), Some(Arc::clone(&ar))).is_err(),
        "a sealed store that is not opting in replayed a plaintext corpus"
    );
    ar.set_opting_in(true);
    let reopened = Store::recover_with(&plain_store.log_tail(0), Some(Arc::clone(&ar))).expect("recovers");
    ar.set_opting_in(false);
    let g = Graph::new(reopened, Realm(1), Namespace(1));
    assert_eq!(answers(&g), before);
    rows(&g, "CREATE (:DiagnosisHIV {undisclosed_income: 5})");
    assert_eq!(rows(&g, "MATCH (n:DiagnosisHIV) RETURN count(n)"), vec![vec![Value::Int(3)]]);
}

#[test]
fn two_realms_hash_the_same_name_differently() {
    let ar = at_rest();
    let store = Store::with_at_rest(Arc::clone(&ar));
    let a = Graph::new(store.clone(), Realm(1), Namespace(1));
    let b = Graph::new(store.clone(), Realm(2), Namespace(1));
    rows(&a, "CREATE (:DiagnosisHIV)");
    rows(&b, "CREATE (:DiagnosisHIV)");
    let bodies: Vec<Vec<u8>> = store
        .log_tail(0)
        .iter()
        .map(|e| {
            let len = (u32::from_be_bytes(e.payload[..4].try_into().unwrap()) & 0x7FFF_FFFF) as usize;
            e.payload[4..4 + len].to_vec()
        })
        .filter(|b| b.starts_with(b"lbl:"))
        .collect();
    assert_eq!(bodies.len(), 2, "{bodies:?}");
    assert_ne!(bodies[0], bodies[1], "one name hashed the same in two realms: a cross-tenant equality oracle");
}

/// The namespace joins the schema-name hash (remediation plan NEW-3): a
/// namespace's names are keyed by its own key, not its realm's, so one name
/// in two namespaces of a realm is two keys. Hashed alike, the files would
/// say which namespaces of a tenant share a label.
#[test]
fn one_schema_name_in_two_namespaces_of_a_realm_hashes_apart() {
    let ar = at_rest();
    let store = Store::with_at_rest(Arc::clone(&ar));
    let a = Graph::new(store.clone(), Realm(1), Namespace(1));
    let b = Graph::new(store.clone(), Realm(1), Namespace(2));
    rows(&a, "CREATE (:DiagnosisHIV)");
    rows(&b, "CREATE (:DiagnosisHIV)");
    let bodies: Vec<Vec<u8>> = store
        .log_tail(0)
        .iter()
        .map(|e| {
            let len = (u32::from_be_bytes(e.payload[..4].try_into().unwrap()) & 0x7FFF_FFFF) as usize;
            e.payload[4..4 + len].to_vec()
        })
        .filter(|b| b.starts_with(b"lbl:"))
        .collect();
    assert_eq!(bodies.len(), 2, "{bodies:?}");
    assert_ne!(
        bodies[0], bodies[1],
        "one name hashed the same in two namespaces of a realm: the namespace is not in the schema-name hash"
    );
}

const SCHEMA: [&str; 2] = ["idx_diagnosis_income", "con_diagnosis_income_unique"];

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parses"), BTreeMap::new()).expect("ddl");
}

fn load_schema(g: &Graph) {
    // Over the income and one more property: an index over the income alone
    // is the constraint's schema, refused beside it (ledger L-2185).
    ddl(g, "CREATE INDEX idx_diagnosis_income FOR (n:DiagnosisHIV) ON (n.undisclosed_income, n.code)");
    ddl(
        g,
        "CREATE CONSTRAINT con_diagnosis_income_unique FOR (n:DiagnosisHIV) REQUIRE n.undisclosed_income IS UNIQUE",
    );
}

/// The constraint's marker rows: index-partition bodies tagged `U`.
fn marker_bodies(s: &Store) -> std::collections::BTreeSet<Vec<u8>> {
    s.log_tail(0)
        .iter()
        .filter_map(|e| {
            let len = (u32::from_be_bytes(e.payload[..4].try_into().unwrap()) & 0x7FFF_FFFF) as usize;
            let body = &e.payload[4..4 + len];
            body.first().is_some_and(|b| *b == b'U').then(|| body.to_vec())
        })
        .collect()
}

#[test]
fn index_and_constraint_names_and_unique_markers_are_keyed_too() {
    let ar = at_rest();
    let store = Store::with_at_rest(Arc::clone(&ar));
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    load(&g);
    load_schema(&g);
    let log = store.log_tail(0);
    for n in SCHEMA {
        assert!(
            !log.iter().any(|e| e.payload.windows(n.len()).any(|w| w == n.as_bytes())),
            "the schema object name {n} reached the log"
        );
    }
    // After a restart the catalogue still answers by name, and the unique
    // constraint still refuses a duplicate — its keyed markers recomputed.
    let recovered = Store::recover_with(&store.log_tail(0), Some(Arc::clone(&ar))).expect("recovers");
    let g2 = Graph::new(recovered.clone(), Realm(1), Namespace(1));
    let shown = run_stmt(&g2, &parse_any("SHOW INDEXES").expect("parses"), BTreeMap::new())
        .expect("show")
        .rows;
    assert!(
        shown.iter().any(|r| r.iter().any(|v| *v == Value::Str(SCHEMA[0].into()))),
        "{shown:?}"
    );
    let dup = run_query(
        &g2,
        &parse_statement("CREATE (:DiagnosisHIV {undisclosed_income: 90000})").expect("parses"),
        BTreeMap::new(),
    );
    assert!(dup.is_err(), "a keyed unique constraint admitted a duplicate after a restart");
    rows(&g2, "CREATE (:DiagnosisHIV {undisclosed_income: 7})");
    ddl(&g2, "DROP CONSTRAINT con_diagnosis_income_unique");
    rows(&g2, "CREATE (:DiagnosisHIV {undisclosed_income: 7})");
    // The same data on a store that does not seal writes UNKEYED markers — a
    // digest anyone can recompute from a guessed value. The keyed ones share
    // none of them.
    let plain_store = Store::new();
    let plain = Graph::new(plain_store.clone(), Realm(1), Namespace(1));
    load(&plain);
    load_schema(&plain);
    let (keyed, unkeyed) = (marker_bodies(&store), marker_bodies(&plain_store));
    assert!(!keyed.is_empty() && !unkeyed.is_empty(), "no marker rows: {keyed:?} {unkeyed:?}");
    assert!(keyed.is_disjoint(&unkeyed), "a keyed marker equals the unkeyed digest of its value");
}
