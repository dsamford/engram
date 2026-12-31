#![allow(clippy::disallowed_methods)]
//! Column encryption in the engine (security milestone §6.5, step 13): a
//! property encrypted under a column key of its own, readable only by a
//! statement whose session holds `DECRYPT` on it, looked up by equality with
//! `SEARCH`, and refused — by name, never answered wrongly — for every shape
//! its mode does not answer.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyId, KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, QueryResult, RunError, ScopedExec, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

fn store() -> Store {
    let rng = Arc::new(SystemKeyRng::new());
    Store::with_at_rest(AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    ))
}

fn ring(g: &Graph, s: &Store) -> Arc<KeyRing> {
    let _ = g;
    Arc::clone(s.at_rest().expect("at rest").ring())
}

/// A graph whose `columns` are encrypted, each under a column key of its own.
fn graph(columns: &[(&str, Mode)]) -> (Graph, Store, BTreeMap<String, KeyId>) {
    let s = store();
    let g = Graph::new(s.clone(), Realm(7), Namespace(1));
    let r = ring(&g, &s);
    r.provision(Realm(7), 1).expect("tenant key");
    let mut keys = BTreeMap::new();
    let mut cat = ColumnCatalog::default();
    for (name, mode) in columns {
        let k = r.create_column_key(Realm(7), 1).expect("column key");
        keys.insert(name.to_string(), k);
        cat.columns.insert(
            name.to_string(),
            ColumnDef {
                mode: *mode,
                keys: vec![k],
                audit_reads: false,
                state: ColumnPhase::Active,
            },
        );
    }
    g.set_columns(cat).expect("columns");
    (g, s, keys)
}

fn grants(decrypt: &[&str], search: &[&str]) -> ColumnGrants {
    ColumnGrants {
        decrypt: decrypt.iter().map(|s| s.to_string()).collect(),
        search: search.iter().map(|s| s.to_string()).collect(),
    }
}

fn as_session(g: &Graph, gr: &ColumnGrants, q: &str, params: BTreeMap<String, Value>) -> Result<QueryResult, RunError> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(gr, || run_query(g, &stmt, params)).expect("keys").0
}

fn ok(g: &Graph, gr: &ColumnGrants, q: &str) -> Vec<Vec<Value>> {
    as_session(g, gr, q, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}")).rows
}

fn refused(g: &Graph, gr: &ColumnGrants, q: &str) -> RunError {
    match as_session(g, gr, q, BTreeMap::new()) {
        Ok(r) => panic!("{q} was answered: {:?}", r.rows),
        Err(e) => e,
    }
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn props_of(v: &Value) -> BTreeSet<String> {
    match v {
        Value::Node { props, .. } => props.keys().cloned().collect(),
        other => panic!("not a node: {other:?}"),
    }
}

#[test]
fn a_session_without_decrypt_sees_an_encrypted_column_as_absent_and_cannot_filter_on_it() {
    let (g, _, _) = graph(&[("salary", Mode::Randomized)]);
    let writer = grants(&[], &[]);
    ok(&g, &writer, "CREATE (:P {name: 'ann', salary: 100})");
    ok(&g, &writer, "CREATE (:P {name: 'bob', salary: 250})");

    // Whole-node materialisation leaves it out; the other properties stay.
    let rows = ok(&g, &writer, "MATCH (n:P) RETURN n ORDER BY n.name");
    assert_eq!(rows.len(), 2);
    assert_eq!(props_of(&rows[0][0]), ["name".to_string()].into_iter().collect());
    let rows = ok(&g, &writer, "MATCH (n:P) RETURN properties(n) AS p, keys(n) AS k ORDER BY n.name");
    assert_eq!(rows[0][1], Value::List(vec![s("name")].into()), "keys(n) omits it");

    // Every use of its value is refused by name — never answered over nulls.
    for q in [
        "MATCH (n:P) RETURN n.salary",
        "MATCH (n:P) WHERE n.salary IS NULL RETURN n.name",
        "MATCH (n:P) RETURN n {.salary}",
        "MATCH (n:P) RETURN n.salary + 1 AS x",
        "MATCH (n:P) WITH n.salary AS s RETURN s",
        "MATCH (n:P) RETURN n['salary']",
        "MATCH (n:P) RETURN properties(n)['salary']",
    ] {
        match refused(&g, &writer, q) {
            RunError::Forbidden(m) => assert!(m.contains("`salary`") && m.contains("DECRYPT"), "{q}: {m}"),
            other => panic!("{q}: {other:?}"),
        }
        // THE CONTROL: the same of a property that is not encrypted.
        ok(&g, &writer, &q.replace("salary", "name"));
    }
    let mut p = BTreeMap::new();
    p.insert("k".to_string(), s("salary"));
    assert!(
        matches!(
            as_session(&g, &writer, "MATCH (n:P) RETURN n[$k]", p.clone()),
            Err(RunError::Forbidden(m)) if m.contains("looked up by a computed name") && m.contains("`salary`")
        ),
        "a computed property name could be the encrypted one"
    );
    as_session(&g, &grants(&["salary"], &[]), "MATCH (n:P) RETURN n[$k]", p).expect("THE CONTROL: with DECRYPT on it");
    assert_eq!(ok(&g, &writer, "MATCH (n:P) RETURN n['name'] ORDER BY n.name"), vec![vec![s("ann")], vec![s("bob")]]);
    // Equality on a RANDOMIZED column is the mode's refusal, for anyone.
    for gr in [&writer, &grants(&["salary"], &[])] {
        match refused(&g, gr, "MATCH (n:P) WHERE n.salary = 100 RETURN n.name") {
            RunError::Semantic(m) => assert!(m.contains("RANDOMIZED") && m.contains("SEARCHABLE"), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    // DECRYPT returns it, everywhere a value goes.
    let reader = grants(&["salary"], &[]);
    assert_eq!(
        ok(&g, &reader, "MATCH (n:P) RETURN n.name, n.salary ORDER BY n.name"),
        vec![vec![s("ann"), Value::Int(100)], vec![s("bob"), Value::Int(250)]]
    );
    let rows = ok(&g, &reader, "MATCH (n:P {name: 'ann'}) RETURN n");
    assert!(props_of(&rows[0][0]).contains("salary"));
    assert_eq!(ok(&g, &reader, "MATCH (n:P) WHERE n.salary IS NOT NULL RETURN count(n)"), vec![vec![Value::Int(2)]]);
}

#[test]
fn an_encrypted_column_refuses_a_range_predicate_by_name_and_never_falls_back_to_a_scan() {
    let (g, _, _) = graph(&[("email", Mode::Searchable)]);
    let all = grants(&["email"], &["email"]);
    ok(&g, &all, "CREATE (:P {email: 'ann@example.com'})");
    for q in [
        "MATCH (n:P) WHERE n.email > 'a' RETURN n",
        "MATCH (n:P) WHERE n.email STARTS WITH 'ann' RETURN n",
        "MATCH (n:P) WHERE n.email ENDS WITH '.com' RETURN n",
        "MATCH (n:P) WHERE n.email CONTAINS '@' RETURN n",
        "MATCH (n:P) WHERE n.email =~ 'a.*' RETURN n",
        "MATCH (n:P) RETURN n ORDER BY n.email",
        "MATCH (n:P) RETURN min(n.email)",
    ] {
        match refused(&g, &all, q) {
            RunError::Semantic(m) => {
                assert!(m.contains("`email`") && m.contains("order-revealing"), "{q}: {m}");
            }
            other => panic!("{q}: {other:?}"),
        }
        // THE CONTROL: the same of a property that is not encrypted.
        ok(&g, &all, &q.replace("n.email", "n.name"));
    }
    // What a SEARCHABLE column does answer, for a DECRYPT session.
    assert_eq!(ok(&g, &all, "MATCH (n:P) WHERE n.email = 'ann@example.com' RETURN count(n)"), vec![vec![Value::Int(1)]]);
    assert_eq!(ok(&g, &all, "MATCH (n:P) RETURN DISTINCT n.email"), vec![vec![s("ann@example.com")]]);
}

#[test]
fn a_search_grant_finds_by_email_without_returning_any_email() {
    let (g, _, _) = graph(&[("email", Mode::Searchable)]);
    let w = grants(&[], &[]);
    for (name, email) in [("ann", "ann@example.com"), ("bob", "bob@example.com"), ("cat", "ann@example.com")] {
        ok(&g, &w, &format!("CREATE (:P {{name: '{name}', email: '{email}'}})"));
    }
    let support = grants(&[], &["email"]);
    assert_eq!(
        ok(&g, &support, "MATCH (n:P {email: 'ann@example.com'}) RETURN n.name ORDER BY n.name"),
        vec![vec![s("ann")], vec![s("cat")]],
        "an inline equality, answered from the blind index"
    );
    assert_eq!(
        ok(&g, &support, "MATCH (n:P) WHERE n.email = 'bob@example.com' AND n.name = 'bob' RETURN n.name"),
        vec![vec![s("bob")]]
    );
    assert_eq!(
        ok(&g, &support, "MATCH (n:P) WHERE n.email IN ['bob@example.com', 'nobody@example.com'] RETURN n.name"),
        vec![vec![s("bob")]]
    );
    let mut p = BTreeMap::new();
    p.insert("e".to_string(), s("ann@example.com"));
    let r = as_session(&g, &support, "MATCH (n:P) WHERE $e = n.email RETURN count(n)", p).expect("runs");
    assert_eq!(r.rows, vec![vec![Value::Int(2)]], "a parameter is a value the statement names");
    assert_eq!(ok(&g, &support, "MATCH (n:P {email: 'zed@example.com'}) RETURN n"), Vec::<Vec<Value>>::new());
    // A changed value moves its tag: the old value finds nothing.
    ok(&g, &w, "MATCH (n:P {name: 'cat'}) SET n.email = 'cat@example.com'");
    assert_eq!(
        ok(&g, &support, "MATCH (n:P {email: 'ann@example.com'}) RETURN n.name"),
        vec![vec![s("ann")]],
        "cat's old value no longer finds cat"
    );
    assert_eq!(ok(&g, &support, "MATCH (n:P {email: 'cat@example.com'}) RETURN n.name"), vec![vec![s("cat")]]);

    // It never returns an email, and never evaluates one it cannot see.
    let rows = ok(&g, &support, "MATCH (n:P {email: 'ann@example.com'}) RETURN n");
    assert!(rows.iter().all(|r| !props_of(&r[0]).contains("email")));
    for q in [
        "MATCH (n:P) RETURN n.email",
        "MATCH (n:P) WHERE n.email <> 'ann@example.com' RETURN n",
        "MATCH (n:P) WHERE NOT n.email = 'ann@example.com' RETURN n",
        "MATCH (n:P), (m:P) WHERE n.email = m.email RETURN n",
        "MATCH (:P {email: 'ann@example.com'}) RETURN 1",
    ] {
        match refused(&g, &support, q) {
            RunError::Forbidden(m) => assert!(m.contains("`email`") && m.contains("holds no DECRYPT"), "{q}: {m}"),
            other => panic!("{q}: {other:?}"),
        }
        // THE CONTROL: the same of a property that is not encrypted.
        ok(&g, &support, &q.replace("email:", "name:").replace(".email", ".name"));
    }
    // A session with neither grant is refused the lookup outright.
    match refused(&g, &w, "MATCH (n:P {email: 'ann@example.com'}) RETURN n.name") {
        RunError::Forbidden(m) => assert!(m.contains("`email`") && m.contains("holds no DECRYPT"), "{m}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_encrypted_column_leaves_no_plaintext_in_the_stores_records() {
    let (g, st, _) = graph(&[("ssn", Mode::Randomized), ("email", Mode::Searchable)]);
    let w = grants(&[], &[]);
    ok(&g, &w, "CREATE (:P {name: 'plainmarker', ssn: 'ssnmarker-123-45-6789', email: 'emailmarker@example.com'})");
    ok(&g, &w, "MATCH (n:P) SET n.ssn = 'ssnmarker-987'");
    let hay: Vec<u8> = [engram_key::Kind::NODE, engram_key::Kind::PROTECTED_INDEX_ENTRY, engram_key::Kind::INDEX_ENTRY]
        .iter()
        .flat_map(|k| {
            st.scan(&engram_key::KeyPrefix {
                realm: Realm(7),
                namespace: Namespace(1),
                kind: *k,
                partition: engram_key::Partition(0),
            })
        })
        .flat_map(|(k, v)| k.into_iter().chain(v))
        .collect();
    let has = |needle: &str| hay.windows(needle.len()).any(|w| w == needle.as_bytes());
    assert!(has("plainmarker"), "the control: an unencrypted property is found");
    assert!(!has("ssnmarker"), "a RANDOMIZED value is in no row");
    assert!(!has("emailmarker"), "a SEARCHABLE value is in no row either — only its tag is");
}

#[test]
fn declaring_an_index_or_a_constraint_on_an_encrypted_property_is_refused() {
    let (g, _, _) = graph(&[("email", Mode::Searchable)]);
    let w = grants(&["email"], &["email"]);
    for q in [
        "CREATE INDEX FOR (n:P) ON (n.email)",
        "CREATE INDEX FOR (n:P) ON (n.name, n.email)",
        "CREATE CONSTRAINT FOR (n:P) REQUIRE n.email IS UNIQUE",
        "CREATE CONSTRAINT FOR (n:P) REQUIRE n.email IS :: STRING",
        "CREATE TRIGRAM INDEX tri FOR (n:P) ON (n.email)",
        "CREATE FULLTEXT INDEX ft FOR (n:P) ON EACH [n.email]",
    ] {
        let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        let r = g.with_columns(&w, || engram_graph::run_stmt(&g, &stmt, BTreeMap::new())).expect("keys").0;
        match r {
            Err(e) => assert!(e.to_string().contains("`email` is encrypted"), "{q}: {e}"),
            Ok(_) => panic!("{q} was accepted"),
        }
        // THE CONTROL: the same over a property that is not encrypted.
        let (g, _, _) = graph(&[("email", Mode::Searchable)]);
        let plain = q.replace("n.email", "n.nick");
        let stmt = engram_cypher::parse_any(&plain).unwrap_or_else(|e| panic!("{plain}: {e}"));
        let r = g.with_columns(&w, || engram_graph::run_stmt(&g, &stmt, BTreeMap::new())).expect("keys").0;
        r.unwrap_or_else(|e| panic!("{plain}: {e}"));
    }
    let stmt = engram_cypher::parse_any("CREATE INDEX FOR (n:P) ON (n.name)").expect("parses");
    engram_graph::run_stmt(&g, &stmt, BTreeMap::new()).expect("an unencrypted property is indexed as before");
}

#[test]
fn an_encrypted_column_is_never_cached_as_a_plaintext_column() {
    let (g, _, _) = graph(&[("salary", Mode::Randomized)]);
    let w = grants(&[], &[]);
    for i in 0..300 {
        ok(&g, &w, &format!("CREATE (:P {{id: {i}, salary: {}}})", i * 10));
    }
    let reader = grants(&["salary"], &[]);
    // Whatever a DECRYPT statement reads, repeatedly, is not kept for the next.
    for _ in 0..3 {
        assert_eq!(ok(&g, &reader, "MATCH (n:P) RETURN sum(n.salary)"), vec![vec![Value::Int((0..300).map(|i| i * 10).sum())]]);
    }
    let rows = ok(&g, &w, "MATCH (n:P) RETURN n LIMIT 5");
    assert!(rows.iter().all(|r| !props_of(&r[0]).contains("salary")), "a later session without DECRYPT sees none of it");
    // Nor is what a session WITHOUT it saw kept for a session with it.
    // A hop's end is materialised from cached columns where there are some:
    // a DECRYPT statement's read must leave none behind for the next session.
    for i in 0..300 {
        ok(&g, &w, &format!("MATCH (n:P {{id: {i}}}) CREATE (:A {{id: {i}}})-[:R]->(n)"));
    }
    for _ in 0..3 {
        let _ = ok(&g, &reader, "MATCH (a:A)-[:R]->(n:P) RETURN n.salary");
    }
    let rows = ok(&g, &w, "MATCH (a:A)-[:R]->(n:P) RETURN n");
    assert!(rows.iter().all(|r| !props_of(&r[0]).contains("salary")), "no hop end carries a salary");
    let (g2, _, _) = graph(&[("salary", Mode::Randomized)]);
    for i in 0..300 {
        ok(&g2, &w, &format!("CREATE (:P {{id: {i}, salary: {i}}})"));
    }
    for _ in 0..3 {
        let _ = ok(&g2, &w, "MATCH (n:P) RETURN n.id, properties(n)");
    }
    assert_eq!(ok(&g2, &reader, "MATCH (n:P) RETURN count(n.salary)"), vec![vec![Value::Int(300)]]);
}

/// The property-column cache keeps no column of an encrypted property, which
/// it would hold for every statement after the one that read it, whatever
/// that statement's grants: a warm-up asked for one keeps nothing, beside a
/// plain property's column it keeps.
#[test]
fn the_property_column_cache_keeps_no_column_of_an_encrypted_property() {
    let (g, _, _) = graph(&[("salary", Mode::Randomized)]);
    ok(&g, &grants(&[], &[]), "UNWIND range(1, 40) AS i CREATE (:P {name: 'p' + toString(i), salary: i * 10})");
    let column = |p: &str| [("P".to_string(), p.to_string(), false)];
    let cached = |p: &str| g.cached_prop_columns().iter().filter(|(_, q, _)| q == p).count();
    assert_eq!(g.warm_prop_columns(&column("name")), 1, "the control: a plain property's column is kept");
    assert_eq!(cached("name"), 1, "the control: a plain property's column is kept");
    assert_eq!(g.warm_prop_columns(&column("salary")), 0, "a column of an encrypted property was kept");
    assert_eq!(cached("salary"), 0, "a column of an encrypted property is cached");
}

#[test]
fn dropping_a_column_key_shreds_that_column_and_leaves_the_row_readable() {
    let (g, st, keys) = graph(&[("salary", Mode::Randomized), ("email", Mode::Searchable)]);
    let w = grants(&[], &[]);
    ok(&g, &w, "CREATE (:P {name: 'ann', salary: 100, email: 'ann@example.com'})");
    let all = grants(&["salary", "email"], &["email"]);
    assert_eq!(ok(&g, &all, "MATCH (n:P) RETURN n.salary"), vec![vec![Value::Int(100)]]);
    ring(&g, &st).destroy(keys["salary"], 2).expect("destroy the column key");
    assert_eq!(
        ok(&g, &all, "MATCH (n:P) RETURN n.name, n.salary, n.email"),
        vec![vec![s("ann"), Value::Null, s("ann@example.com")]],
        "the shredded column reads as nothing; the rest of the row, and the other column, are untouched"
    );
}

/// A statement that needs a column key no retry can produce is refused by
/// name, never as a key that is unavailable, which its client would retry
/// for ever and its server would log as an outage. A write that seals under a
/// key destroyed before the catalogue was told — what a `DROP COLUMN KEY …
/// CASCADE` leaves between destroying the key and recording the shred — is
/// refused as a write to a shredded property is, and writes nothing; a read
/// of the property reads it as absent, as a shredded column does. And a
/// property whose catalogue names a generation the key table never held —
/// neither made nor lost by a restore, which points to a catalogue altered or
/// damaged — refuses the statement that needs it at its start, by name
/// (remediation plan L-1406, restoring L-097's check; what a restore lost
/// reads as absent, below): never as a key that is unavailable.
#[test]
fn a_statement_reading_a_destroyed_column_key_is_refused_by_name_not_as_unavailable() {
    let (g, st, keys) = graph(&[("salary", Mode::Randomized)]);
    let w = grants(&[], &[]);
    let (whole, _, _) = graph(&[("salary", Mode::Randomized)]);
    ok(&whole, &w, "CREATE (:P {name: 'ann', salary: 100})");
    ring(&g, &st).destroy(keys["salary"], 2).expect("destroy the column key");
    match refused(&g, &w, "CREATE (:P {name: 'ann', salary: 100})") {
        RunError::Forbidden(m) => assert!(m.contains("`salary`") && m.contains("destroyed"), "refused by name: {m}"),
        other => panic!("a write under a destroyed column key was refused as {other:?}, not by name"),
    }
    assert_eq!(ok(&g, &w, "MATCH (n:P) RETURN count(n)"), vec![vec![Value::Int(0)]], "nothing was written");
    let reader = grants(&["salary"], &[]);
    ok(&g, &w, "CREATE (:Q {name: 'bob'})");
    assert_eq!(
        ok(&g, &reader, "MATCH (n:Q) RETURN n.name, n.salary"),
        vec![vec![s("bob"), Value::Null]],
        "a read of the property under the destroyed key reads it as absent"
    );

    // A generation the key table never held.
    let mut cat = g.column_catalog();
    let never = KeyId::new(Realm(7), engram_crypto::KeyEpoch(engram_crypto::COLUMN_EPOCHS.start + 500));
    cat.columns.insert(
        "ssn".into(),
        ColumnDef {
            mode: Mode::Randomized,
            keys: vec![never],
            audit_reads: false,
            state: ColumnPhase::Active,
        },
    );
    g.set_columns(cat).expect("columns");
    let ssn = grants(&["ssn"], &[]);
    match g.with_columns(&ssn, || ()) {
        Err(engram_graph::GraphError::SchemaConflict(m)) => {
            assert!(m.contains("never made"), "refused, but not by name: {m}")
        }
        Err(e) => panic!("a column key the table never held refused the statement as {e:?}, not by name"),
        Ok(_) => panic!("a statement needing a column key the table never held was not refused"),
    }
    match refused(&g, &w, "CREATE (:R {name: 'di', ssn: 1})") {
        RunError::Graph(engram_graph::GraphError::SchemaConflict(m)) => {
            assert!(m.contains("never made"), "refused by name: {m}")
        }
        other => panic!("a write under a generation the table never held was refused as {other:?}, not by name"),
    }
}

/// The keystore's custodian, whose answer for a column key stops
/// authenticating once told to: what a tampered key-table row, or one
/// wrapped under another root, is — the keystore's own open failing, or
/// OpenBao's "message authentication failed". Every other key it unwraps as
/// the keystore does.
struct Tampered {
    inner: LocalCustodian,
    refuse: std::sync::atomic::AtomicBool,
}

impl engram_crypto::Custodian for Tampered {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn wrap(&self, id: KeyId, material: &engram_crypto::KeyMaterial) -> Result<engram_crypto::WrappedKey, engram_crypto::KeyError> {
        self.inner.wrap(id, material)
    }
    fn unwrap(&self, id: KeyId, wrapped: &engram_crypto::WrappedKey) -> Result<engram_crypto::KeyMaterial, engram_crypto::KeyError> {
        if self.refuse.load(std::sync::atomic::Ordering::SeqCst) && engram_crypto::COLUMN_EPOCHS.contains(&id.epoch.0) {
            return Err(engram_crypto::KeyError::Refused);
        }
        self.inner.unwrap(id, wrapped)
    }
}

/// A column key whose stored row the custodian's answer does not
/// authenticate is a key no retry produces: the row is what it is until an
/// operator restores it. A statement that needs it is refused by name — the
/// read that would open it and the write that would seal under it — never as
/// a key that is unavailable, which its client would retry for ever and its
/// server would log as an outage.
#[test]
fn a_column_key_whose_row_does_not_authenticate_is_refused_by_name_not_as_unavailable() {
    let rng = Arc::new(SystemKeyRng::new());
    let custodian = Arc::new(Tampered {
        inner: LocalCustodian::new(vec![(1, [6; 32])], rng.clone()),
        refuse: std::sync::atomic::AtomicBool::new(false),
    });
    let ring = Arc::new(KeyRing::new(
        Arc::clone(&custodian) as Arc<dyn engram_crypto::Custodian>,
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let k = ring.create_column_key(Realm(7), 1).expect("column key");
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "salary".into(),
        ColumnDef {
            mode: Mode::Randomized,
            keys: vec![k],
            audit_reads: false,
            state: ColumnPhase::Active,
        },
    );
    g.set_columns(cat).expect("columns");
    g.with_columns(&grants(&["salary"], &[]), || ()).expect("THE CONTROL: with the row as it was made");
    custodian.refuse.store(true, std::sync::atomic::Ordering::SeqCst);
    // Out of the ring, so the next use unwraps it; the realm's own keys
    // still unwrap.
    ring.evict(Realm(7));

    match g.with_columns(&grants(&["salary"], &[]), || ()) {
        Err(engram_graph::GraphError::SchemaConflict(m)) => {
            assert!(m.contains("column key") && m.contains("did not authenticate"), "refused by name: {m}")
        }
        Err(other) => panic!("a column key whose row did not authenticate was refused as {other:?}, not by name"),
        Ok(_) => panic!("a column key whose row did not authenticate was opened"),
    }
    let w = grants(&[], &[]);
    match refused(&g, &w, "CREATE (:P {name: 'ann', salary: 100})") {
        RunError::Graph(engram_graph::GraphError::SchemaConflict(m)) => {
            assert!(m.contains("column key") && m.contains("did not authenticate"), "refused by name: {m}")
        }
        other => panic!("a write under a column key whose row did not authenticate was refused as {other:?}, not by name"),
    }
    assert_eq!(ok(&g, &w, "MATCH (n:P) RETURN count(n)"), vec![vec![Value::Int(0)]], "nothing was written");
}

#[test]
fn a_populated_property_is_backfilled_and_a_forced_decrypt_puts_it_back() {
    let s0 = store();
    let g = Graph::new(s0.clone(), Realm(7), Namespace(1));
    let w = grants(&[], &[]);
    for i in 0..40 {
        ok(&g, &w, &format!("CREATE (:P {{id: {i}, email: 'user{}@example.com'}})", i % 4));
    }
    let r = ring(&g, &s0);
    r.provision(Realm(7), 1).expect("tenant");
    let k = r.create_column_key(Realm(7), 1).expect("key");
    let mut cat = ColumnCatalog::default();
    cat.columns.insert("email".into(), ColumnDef { mode: Mode::Searchable, keys: vec![k], audit_reads: false, state: ColumnPhase::Pending });
    g.set_columns(cat).expect("columns");
    assert_eq!(g.plaintext_count("email").expect("counted"), 40, "encrypting protects the future; the past waits for its backfill");
    let b = g.encrypt_existing("email").expect("backfill");
    assert_eq!((b.rewritten, b.distinct, b.sampled), (40, 4, false), "and it counts what a SEARCHABLE column would reveal");
    assert_eq!(g.plaintext_count("email").expect("counted"), 0);
    assert_eq!(g.encrypt_existing("email").expect("again").rewritten, 0, "idempotent");
    let support = grants(&[], &["email"]);
    assert_eq!(ok(&g, &support, "MATCH (n:P {email: 'user1@example.com'}) RETURN count(n)"), vec![vec![Value::Int(10)]]);

    let def = g.column_catalog().columns["email"].clone();
    g.set_columns(ColumnCatalog::default()).expect("no columns");
    assert_eq!(g.decrypt_existing("email", &def).expect("decrypt"), 40);
    assert_eq!(ok(&g, &w, "MATCH (n:P) WHERE n.email = 'user2@example.com' RETURN count(n)"), vec![vec![Value::Int(10)]]);
}

/// Runs morsels on real threads, as the server's pool does, counting the
/// morsels it ran so a stage that never parallelised cannot pass for one.
struct Threads(usize, std::sync::atomic::AtomicUsize);

impl ScopedExec for Threads {
    fn width(&self) -> usize {
        self.0
    }
    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        self.1.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        std::thread::scope(|sc| {
            for w in 0..self.0 {
                sc.spawn(move || {
                    let mut i = w;
                    while i < n {
                        f(i);
                        i += self.0;
                    }
                });
            }
        });
    }
}

#[test]
fn a_parallel_stage_decrypts_exactly_what_the_serial_one_does() {
    let (g, _, _) = graph(&[("salary", Mode::Randomized)]);
    let w = grants(&[], &[]);
    for i in 0..2_000 {
        ok(&g, &w, &format!("CREATE (:P {{id: {i}, salary: {}}})-[:R]->(:Q {{id: {i}}})", i % 97));
    }
    // A pattern comprehension is a heavy projection item, evaluated on the
    // worker that produced the row — so the salary is decoded THERE.
    let q = "MATCH (n:P) RETURN n.id, [(n)-[:R]->(m:Q) | n.salary + m.id] AS s ORDER BY n.id";
    let reader = grants(&["salary"], &[]);
    let serial = ok(&g, &reader, q);
    let threads = Arc::new(Threads(4, std::sync::atomic::AtomicUsize::new(0)));
    g.set_exec(Some(Arc::clone(&threads) as Arc<dyn ScopedExec>));
    g.set_parallel_min_rows(2);
    let parallel = ok(&g, &reader, q);
    g.set_exec(None);
    assert!(threads.1.load(std::sync::atomic::Ordering::Relaxed) > 1, "the stage ran on the workers");
    assert_eq!(serial.len(), 2_000);
    assert!(
        serial.iter().all(|r| matches!(&r[1], Value::List(l) if l.len() == 1 && l[0] != Value::Null)),
        "every salary opened serially"
    );
    assert_eq!(parallel, serial, "and on the workers");
}

#[test]
fn a_relationships_encrypted_property_is_searched_and_withheld_the_same_way() {
    let (g, st, _) = graph(&[("iban", Mode::Searchable)]);
    let w = grants(&[], &[]);
    ok(&g, &w, "CREATE (:A {n: 1})-[:MOORS_AT {iban: 'GB00XX1', amount: 5}]->(:B {n: 2})");
    ok(&g, &w, "CREATE (:A {n: 3})-[:MOORS_AT {iban: 'GB00XX2', amount: 7}]->(:B {n: 4})");
    let support = grants(&[], &["iban"]);
    assert_eq!(
        ok(&g, &support, "MATCH (a)-[r:MOORS_AT {iban: 'GB00XX2'}]->(b) RETURN a.n, r.amount"),
        vec![vec![Value::Int(3), Value::Int(7)]]
    );
    match refused(&g, &support, "MATCH ()-[r:MOORS_AT]->() RETURN r.iban") {
        RunError::Forbidden(m) => assert!(m.contains("`iban`") && m.contains("holds no DECRYPT"), "{m}"),
        other => panic!("{other:?}"),
    }
    let rows = ok(&g, &grants(&["iban"], &[]), "MATCH ()-[r:MOORS_AT]->() RETURN r.iban ORDER BY r.amount");
    assert_eq!(rows, vec![vec![s("GB00XX1")], vec![s("GB00XX2")]]);
    // A deleted relationship leaves the blind index with it — its row gone
    // from the store, not merely unreachable.
    let blind_rows = || {
        st.scan(&engram_key::KeyPrefix {
            realm: Realm(7),
            namespace: Namespace(1),
            kind: engram_key::Kind::PROTECTED_INDEX_ENTRY,
            partition: engram_key::Partition(0),
        })
        .len()
    };
    assert_eq!(blind_rows(), 2, "one row per SEARCHABLE value");
    ok(&g, &w, "MATCH ()-[r:MOORS_AT {amount: 7}]->() DELETE r");
    assert_eq!(blind_rows(), 1);
    assert_eq!(ok(&g, &support, "MATCH ()-[r:MOORS_AT {iban: 'GB00XX2'}]->() RETURN count(r)"), vec![vec![Value::Int(0)]]);
}

#[test]
fn replacing_every_property_is_refused_to_a_session_that_cannot_see_them_all() {
    let (g, _, _) = graph(&[("salary", Mode::Randomized)]);
    let w = grants(&[], &[]);
    ok(&g, &w, "CREATE (:P {name: 'ann', salary: 100})");
    match refused(&g, &w, "MATCH (n:P) SET n = {name: 'anne'}") {
        RunError::Forbidden(m) => assert!(m.contains("it would remove the encrypted property `salary`"), "{m}"),
        other => panic!("{other:?}"),
    }
    // THE CONTROL: who sees them all replaces them.
    let (seen, _, _) = graph(&[("salary", Mode::Randomized)]);
    ok(&seen, &w, "CREATE (:P {name: 'ann', salary: 100})");
    ok(&seen, &grants(&["salary"], &[]), "MATCH (n:P) SET n = {name: 'anne'}");
    // Setting by name is a write, and needs no DECRYPT.
    ok(&g, &w, "MATCH (n:P) SET n.salary = 120, n += {name: 'anne'}");
    assert_eq!(ok(&g, &grants(&["salary"], &[]), "MATCH (n:P) RETURN n.name, n.salary"), vec![vec![s("anne"), Value::Int(120)]]);
    ok(&g, &grants(&["salary"], &[]), "MATCH (n:P) SET n = {name: 'x'}");
}

#[test]
fn an_equality_on_an_encrypted_column_is_never_answered_from_a_range_index() {
    let (g, _, _) = graph(&[("email", Mode::Searchable)]);
    let w = grants(&[], &[]);
    for i in 0..3_000 {
        ok(&g, &w, &format!("CREATE (:P {{id: {i}, email: 'u{i}@example.com'}})"));
    }
    let all = grants(&["email"], &["email"]);
    for _ in 0..3 {
        assert_eq!(
            ok(&g, &all, "MATCH (n:P) WHERE n.email = 'u1234@example.com' RETURN n.id"),
            vec![vec![Value::Int(1234)]],
            "an index built over ciphertext would answer nothing"
        );
        assert_eq!(ok(&g, &all, "MATCH (n:P {email: 'u77@example.com'}) RETURN n.id"), vec![vec![Value::Int(77)]]);
    }
}

/// An algorithm weighted by an encrypted property reads its values, so it
/// is a use of them like `r.cost` is (remediation plan H13): refused by name
/// to a session without `DECRYPT`, never run over weights silently defaulted
/// to 1.0, and never handed a projection or a result that a `DECRYPT` session
/// built. A session holding `DECRYPT` is refused it too, as an order over the
/// property ([`an_algorithm_weighted_by_an_encrypted_property_is_refused_to_every_session`]).
#[test]
fn an_algorithm_weighted_by_an_encrypted_property_is_refused_by_name_without_decrypt() {
    let (g, _, _) = graph(&[("cost", Mode::Randomized)]);
    let finance = grants(&["cost"], &[]);
    let none = grants(&[], &[]);
    ok(&g, &none, "UNWIND range(0, 3) AS i CREATE (:N {k: i})");
    ok(
        &g,
        &none,
        "UNWIND range(0, 2) AS i MATCH (a:N {k: i}), (b:N {k: i + 1}) CREATE (a)-[:R {cost: 10.0 * (i + 1), w: 1.0}]->(b)",
    );
    let src = match ok(&g, &none, "MATCH (n:N {k: 0}) RETURN id(n)").as_slice() {
        [row] => row[0].clone(),
        other => panic!("{other:?}"),
    };
    let Value::Int(src) = src else { panic!("{src:?}") };
    let sssp = format!(
        "CALL engram.algo.sssp.stream({{relationshipWeightProperty: 'cost', sourceNode: {src}}}) \
         YIELD distance RETURN distance ORDER BY distance"
    );
    let named = |e: &RunError| matches!(e, RunError::Forbidden(m) if m.contains("`cost`") && m.contains("DECRYPT"));

    // The DECRYPT session is refused it as well, as an order over the
    // weights (changed deliberately: this was its control, answered with the
    // distances, and an order over them, until the plan's order rule held
    // for an algorithm's weights). The session without DECRYPT is refused
    // as before, by name, though nothing commits between the two.
    let e = refused(&g, &finance, &sssp);
    assert!(
        matches!(&e, RunError::Semantic(m) if m.contains("`cost`") && m.contains("order-revealing")),
        "the DECRYPT session is refused the weights' order: {e}"
    );
    let e = refused(&g, &none, &sssp);
    assert!(named(&e), "refused by name: {e}");
    // Nor, once something commits and no projection is kept, is it answered
    // over weights of 1.0.
    ok(&g, &none, "CREATE (:Other)");
    let e = refused(&g, &none, &sssp);
    assert!(named(&e), "refused by name: {e}");
    let cfg = Value::Map([("relationshipWeightProperty".to_string(), s("cost"))].into_iter().collect());
    let e = as_session(
        &g,
        &none,
        "CALL engram.algo.pageRank.stream($cfg) YIELD nodeId RETURN count(nodeId)",
        [("cfg".to_string(), cfg)].into_iter().collect(),
    )
    .expect_err("a configuration handed as a parameter");
    assert!(named(&e), "{e}");

    // A result a DECRYPT session's statement computed from rows, which could
    // have read the property. One it computed from the property itself, by
    // name or from rows of it, it can no longer compute (changed
    // deliberately: both were answered to it, and cached for it, before).
    for q in [
        "CALL engram.algo.pageRank.mutate({nodeLabels: ['N'], relationshipWeightProperty: 'cost', mutateKey: 'by_cost'}) YIELD nodeCount RETURN nodeCount",
        "MATCH (a:N)-[r:R]->(b:N) WITH collect({source: id(a), target: id(b), weight: r.cost}) AS edges \
         CALL engram.algo.project({name: 'costs', nodeLabels: ['N'], edges: edges}) YIELD projection \
         CALL engram.algo.pageRank.mutate({projection: projection, mutateKey: 'rows_of_costs'}) YIELD nodeCount \
         RETURN nodeCount",
    ] {
        let e = refused(&g, &finance, q);
        assert!(matches!(&e, RunError::Semantic(m) if m.contains("`cost`") && m.contains("order-revealing")), "{q}: {e}");
    }
    ok(
        &g,
        &finance,
        "MATCH (a:N)-[r:R]->(b:N) WITH collect({source: id(a), target: id(b), weight: r.w}) AS edges \
         CALL engram.algo.project({name: 'plain', nodeLabels: ['N'], edges: edges}) YIELD projection \
         CALL engram.algo.pageRank.mutate({projection: projection, mutateKey: 'rows_of_finance'}) YIELD nodeCount \
         RETURN nodeCount",
    );
    let key = "rows_of_finance";
    let q = format!("CALL engram.algo.result.stream({{mutateKey: '{key}'}}) YIELD value RETURN count(value)");
    // Withheld from the session without DECRYPT, it is answered as a result
    // never cached (changed deliberately: it was refused by name, which told
    // a guessed key's result existed).
    let e = refused(&g, &none, &q);
    assert!(matches!(&e, RunError::Semantic(m) if m.contains("no cached result") && m.contains(key)), "`{key}`: {e}");
    assert_eq!(ok(&g, &finance, &q), vec![vec![Value::Int(4)]], "the control: `{key}` serves DECRYPT");
    // What names no encrypted property is answered.
    assert_eq!(ok(&g, &none, "CALL engram.algo.wcc.stream({nodeLabels: ['N']}) YIELD nodeId RETURN count(nodeId)"), vec![vec![Value::Int(4)]]);
}

/// A result an algorithm cached weighted by a property before the property
/// was encrypted is computed from the property's plaintext, and so is one
/// built from rows by a statement that could read it: an ENCRYPT drops both,
/// as it drops every other cache that may hold the property's plaintext, and
/// neither is served afterwards to any session, one holding `DECRYPT`
/// included, which may no longer run an algorithm weighted by it (changed
/// deliberately: the result by name was served to `DECRYPT` and refused by
/// name to a session without it, which `forget_property` left in the cache).
/// A result computed from neither is kept.
#[test]
fn a_result_weighted_by_a_property_before_it_was_encrypted_is_dropped_by_the_encrypt() {
    let (g, st, _) = graph(&[]);
    let none = grants(&[], &[]);
    ok(&g, &none, "UNWIND range(0, 3) AS i CREATE (:N {k: i})");
    ok(&g, &none, "UNWIND range(0, 2) AS i MATCH (a:N {k: i}), (b:N {k: i + 1}) CREATE (a)-[:R {cost: 10.0 * (i + 1), w: 1.0}]->(b)");
    ok(
        &g,
        &none,
        "CALL engram.algo.pageRank.mutate({nodeLabels: ['N'], relationshipWeightProperty: 'cost', mutateKey: 'by_cost'}) \
         YIELD nodeCount RETURN nodeCount",
    );
    ok(
        &g,
        &none,
        "MATCH (a:N)-[r:R]->(b:N) WITH collect({source: id(a), target: id(b), weight: r.cost}) AS edges \
         CALL engram.algo.project({name: 'costs', nodeLabels: ['N'], edges: edges}) YIELD projection \
         CALL engram.algo.pageRank.mutate({projection: projection, mutateKey: 'rows_of_costs'}) YIELD nodeCount \
         RETURN nodeCount",
    );
    ok(
        &g,
        &none,
        "CALL engram.algo.pageRank.mutate({nodeLabels: ['N'], relationshipWeightProperty: 'w', mutateKey: 'by_w'}) \
         YIELD nodeCount RETURN nodeCount",
    );
    let ring = ring(&g, &st);
    let mut cat = g.column_catalog();
    let k = ring.create_column_key(Realm(7), 1).expect("column key");
    cat.columns.insert("cost".into(), ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active });
    g.set_columns(cat).expect("encrypt cost");
    let stream = |key: &str| format!("CALL engram.algo.result.stream({{mutateKey: '{key}'}}) YIELD value RETURN count(value)");
    for key in ["by_cost", "rows_of_costs"] {
        for (who, gr) in [("DECRYPT", grants(&["cost"], &[])), ("no DECRYPT", none.clone())] {
            let e = refused(&g, &gr, &stream(key));
            assert!(matches!(&e, RunError::Semantic(m) if m.contains("no cached result")), "{who}, `{key}`: dropped: {e}");
        }
    }
    let list = ok(&g, &grants(&["cost"], &[]), "CALL engram.algo.result.list() YIELD mutateKey RETURN mutateKey");
    assert_eq!(list, vec![vec![s("by_w")]], "only the result computed from no encrypted property is kept");
    assert_eq!(ok(&g, &none, &stream("by_w")), vec![vec![Value::Int(4)]], "the control: it is served");
}

/// The test above, for an ENCRYPT that lands while the `mutate` runs: after
/// it read the property in the clear and before it published its result (the
/// review of the follow-up L-1329). The ENCRYPT's drop found nothing to take,
/// and the result, published after it, was served to a session holding
/// `DECRYPT`. A mutate weighted by the property, and one over a projection
/// built from its rows, are each not kept, and counted; one weighted by
/// another property, across the same ENCRYPT, is kept. The call that names
/// the property is refused by its name besides, as the next one is.
#[test]
fn a_result_computed_while_its_property_was_encrypted_is_not_kept() {
    const NOT_KEPT: &str = "algo.result not kept: a property it may be computed from was encrypted while it ran";
    let by_name = |key: &str, weight: &str| {
        format!(
            "CALL engram.algo.pageRank.mutate({{nodeLabels: ['N'], relationshipWeightProperty: '{weight}', mutateKey: '{key}'}}) \
             YIELD nodeCount RETURN nodeCount"
        )
    };
    let from_rows = "MATCH (a:N)-[r:R]->(b:N) WITH collect({source: id(a), target: id(b), weight: r.cost}) AS edges \
                     CALL engram.algo.project({name: 'costs', nodeLabels: ['N'], edges: edges}) YIELD projection \
                     CALL engram.algo.pageRank.mutate({projection: projection, mutateKey: 'rows_of_costs'}) YIELD nodeCount \
                     RETURN nodeCount"
        .to_string();
    for (key, q, kept) in [
        ("by_cost", by_name("by_cost", "cost"), false),
        ("rows_of_costs", from_rows, false),
        ("by_w", by_name("by_w", "w"), true),
    ] {
        let (g, st, _) = graph(&[]);
        let none = grants(&[], &[]);
        ok(&g, &none, "UNWIND range(0, 3) AS i CREATE (:N {k: i})");
        ok(&g, &none, "UNWIND range(0, 2) AS i MATCH (a:N {k: i}), (b:N {k: i + 1}) CREATE (a)-[:R {cost: 10.0 * (i + 1), w: 1.0}]->(b)");
        let keys = ring(&g, &st);
        let landed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&landed);
        engram_graph::set_algo_publish_race_hook_for_test(Some(Box::new(move |g: &Graph| {
            let mut cat = g.column_catalog();
            let k = keys.create_column_key(Realm(7), 1).expect("column key");
            cat.columns.insert("cost".into(), ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active });
            g.set_columns(cat).expect("encrypt cost");
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        })));
        let (answer, t) = engram_observe::with_trace(|| as_session(&g, &none, &q, BTreeMap::new()));
        engram_graph::set_algo_publish_race_hook_for_test(None);
        match answer {
            Ok(r) => assert_ne!(key, "by_cost", "a call that names a property encrypted as it ran was answered: {:?}", r.rows),
            Err(e) => assert!(
                key == "by_cost" && matches!(&e, RunError::Semantic(m) if m.contains("the encrypted property `cost`")),
                "`{key}`: refused otherwise: {e}"
            ),
        }
        assert!(landed.load(std::sync::atomic::Ordering::SeqCst), "`{key}`: the premise: the ENCRYPT landed before the publish");
        let stream = format!("CALL engram.algo.result.stream({{mutateKey: '{key}'}}) YIELD value RETURN count(value)");
        let not_kept = t.counters().get(NOT_KEPT).copied().unwrap_or(0);
        if kept {
            assert_eq!(not_kept, 0, "`{key}`: computed from no encrypted property, not kept");
            assert_eq!(ok(&g, &none, &stream), vec![vec![Value::Int(4)]], "`{key}`: the control is served");
            continue;
        }
        for (who, gr) in [("DECRYPT", grants(&["cost"], &[])), ("no DECRYPT", none.clone())] {
            let e = refused(&g, &gr, &stream);
            assert!(matches!(&e, RunError::Semantic(m) if m.contains("no cached result")), "{who}, `{key}`: kept: {e}");
        }
        assert_eq!(not_kept, 1, "`{key}`: not counted as not kept");
    }
}

/// A session whose statement began before the `ENCRYPT` is told what holds for
/// every session, and not that it holds no `DECRYPT`, which it may: in the words
/// its next call is refused in.
#[test]
fn a_weight_encrypted_as_a_call_ran_is_refused_for_a_reason_that_is_true() {
    let q = "CALL engram.algo.pageRank.mutate({nodeLabels: ['N'], relationshipWeightProperty: 'cost', mutateKey: 'by_cost'}) \
             YIELD nodeCount RETURN nodeCount";
    let (holder, none) = (grants(&["cost"], &[]), grants(&[], &[]));
    for (who, gr) in [("DECRYPT", &holder), ("no DECRYPT", &none)] {
        let (g, st, _) = graph(&[]);
        ok(&g, &none, "CREATE (:N)-[:R {cost: 10.0}]->(:N)");
        let keys = ring(&g, &st);
        engram_graph::set_algo_publish_race_hook_for_test(Some(Box::new(move |g: &Graph| {
            let mut cat = g.column_catalog();
            let k = keys.create_column_key(Realm(7), 1).expect("column key");
            cat.columns.insert("cost".into(), ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active });
            g.set_columns(cat).expect("encrypt cost");
        })));
        let told = refused(&g, gr, q).to_string();
        engram_graph::set_algo_publish_race_hook_for_test(None);
        assert!(
            told.contains("is refused to every session") && !told.contains("holds no DECRYPT"),
            "{who}: the reason is not one that holds for every session: {told}"
        );
        assert_eq!(refused(&g, &holder, q).to_string(), told, "{who}: the next call is refused in other words");
    }
}

/// An algorithm weighted by an encrypted property orders and compares its
/// weights inside it — a shortest path sorts sums of them — and every value it
/// yields is computed from them, so it is refused to every session, one
/// holding `DECRYPT` included, as an order over the property is (remediation
/// plan M24; the security review's F198). That holds however the property
/// reaches it: named by its configuration — a literal, a parameter, a name the
/// statement computes — or as the weights of a projection built from rows of
/// it. A `DECRYPT` session's sssp over a RANDOMIZED weight used to be
/// answered, distances and an order over them.
#[test]
fn an_algorithm_weighted_by_an_encrypted_property_is_refused_to_every_session() {
    let (g, _, _) = graph(&[("cost", Mode::Randomized), ("toll", Mode::Searchable)]);
    let finance = grants(&["cost", "toll"], &["toll"]);
    let none = grants(&[], &[]);
    ok(&g, &none, "UNWIND range(0, 3) AS i CREATE (:N {k: i})");
    ok(
        &g,
        &none,
        "UNWIND range(0, 2) AS i MATCH (a:N {k: i}), (b:N {k: i + 1}) \
         CREATE (a)-[:R {cost: 10.0 * (i + 1), toll: 1.0 * i, w: 1.0 + i}]->(b)",
    );
    let src = match ok(&g, &none, "MATCH (n:N {k: 0}) RETURN id(n)").as_slice() {
        [row] => row[0].clone(),
        other => panic!("{other:?}"),
    };
    let Value::Int(src) = src else { panic!("{src:?}") };
    let cfg = |p: &str| Value::Map([("relationshipWeightProperty".to_string(), s(p))].into_iter().collect());
    let rows = |weight: &str, then: &str| {
        format!(
            "MATCH (a:N)-[r:R]->(b:N) WITH collect({{source: id(a), target: id(b), weight: {weight}}}) AS edges \
             CALL engram.algo.project({{name: 'rows', nodeLabels: ['N'], edges: edges}}) YIELD projection {then}"
        )
    };
    let cases: Vec<(&str, String, BTreeMap<String, Value>)> = vec![
        (
            "literal",
            format!("CALL engram.algo.sssp.stream({{relationshipWeightProperty: 'cost', sourceNode: {src}}}) YIELD nodeId, distance RETURN nodeId, distance"),
            BTreeMap::new(),
        ),
        (
            "SEARCHABLE",
            "CALL engram.algo.pageRank.stream({relationshipWeightProperty: 'toll'}) YIELD nodeId, score RETURN nodeId, score".into(),
            BTreeMap::new(),
        ),
        (
            "mutate",
            "CALL engram.algo.pageRank.mutate({relationshipWeightProperty: 'cost', mutateKey: 'by_cost'}) YIELD nodeCount RETURN nodeCount".into(),
            BTreeMap::new(),
        ),
        (
            "k shortest",
            format!(
                "MATCH (t:N {{k: 3}}) CALL engram.algo.kShortestPaths.stream({{relationshipWeightProperty: 'cost', \
                 sourceNode: {src}, targetNode: id(t), k: 2}}) YIELD totalCost RETURN totalCost"
            ),
            BTreeMap::new(),
        ),
        (
            "parameter",
            "CALL engram.algo.pageRank.stream($cfg) YIELD nodeId, score RETURN nodeId, score".into(),
            [("cfg".to_string(), cfg("cost"))].into(),
        ),
        (
            "parameter",
            "CALL engram.algo.pageRank.stream({relationshipWeightProperty: $p}) YIELD nodeId RETURN count(nodeId)".into(),
            [("p".to_string(), s("cost"))].into(),
        ),
        (
            "computed",
            "WITH 'co' + 'st' AS p CALL engram.algo.pageRank.stream({relationshipWeightProperty: p}) YIELD nodeId \
             RETURN count(nodeId)"
                .into(),
            BTreeMap::new(),
        ),
        (
            "rows",
            rows("r.cost", &format!("CALL engram.algo.sssp.stream({{projection: projection, sourceNode: {src}}}) YIELD distance RETURN distance")),
            BTreeMap::new(),
        ),
        (
            "rows",
            rows("r.toll * 2", "CALL engram.algo.pageRank.stream({projection: 'rows'}) YIELD score RETURN score"),
            BTreeMap::new(),
        ),
        // A property the statement would write a value computed from one into,
        // for the algorithm to read through the statement's buffered writes:
        // the write itself is refused to a session holding DECRYPT, as a copy
        // of the value into a plain property (F199).
        (
            "written",
            format!(
                "MATCH ()-[r:R]->() SET r.copy = r.cost WITH count(*) AS c \
                 CALL engram.algo.sssp.stream({{relationshipWeightProperty: 'copy', sourceNode: {src}}}) YIELD distance \
                 RETURN distance ORDER BY distance"
            ),
            BTreeMap::new(),
        ),
        (
            "written",
            "MATCH ()-[r:R]->() SET r.copy = r.toll WITH count(*) AS c \
             CALL engram.algo.pageRank.stream($cfg) YIELD score RETURN score"
                .into(),
            [("cfg".to_string(), cfg("copy"))].into(),
        ),
        (
            "written",
            "MATCH ()-[r:R]->() SET r.copy = r.cost WITH collect(r)[0] AS r, 'co' + 'py' AS p \
             CALL engram.algo.pageRank.stream({relationshipWeightProperty: p}) YIELD score RETURN score"
                .into(),
            BTreeMap::new(),
        ),
        // A value written back into its own encrypted property is kept, and
        // the algorithm would read it through the statement's buffered
        // writes. The check where the call runs knows nothing of those
        // writes, so after one a configuration the statement computes is
        // refused here, whatever property it would name, and so is one that
        // names the property written, as an order over it.
        (
            "written back",
            "MATCH ()-[r:R]->() SET r.cost = r.cost * 1.0 WITH count(*) AS c, 'w' AS p \
             CALL engram.algo.pageRank.stream({relationshipWeightProperty: p}) YIELD score RETURN score"
                .into(),
            BTreeMap::new(),
        ),
        (
            "written back",
            "MATCH ()-[r:R]->() SET r.toll = r.toll + 0.0 WITH count(*) AS c \
             CALL engram.algo.pageRank.stream({relationshipWeightProperty: 'toll'}) YIELD score RETURN score"
                .into(),
            BTreeMap::new(),
        ),
    ];
    let order_refused = |e: &RunError| {
        matches!(e, RunError::Semantic(m) if (m.contains("`cost`") || m.contains("`toll`")) && m.contains("order-revealing"))
    };
    let written_back = |e: &RunError| {
        order_refused(e) && matches!(e, RunError::Semantic(m) if m.contains("wrote a value computed from the encrypted property"))
    };
    let named = |e: &RunError| {
        matches!(e, RunError::Forbidden(m) if (m.contains("`cost`") || m.contains("`toll`")) && m.contains("DECRYPT"))
    };
    let copy_refused = |e: &RunError| {
        matches!(e, RunError::Forbidden(m)
            if m.contains("`copy`") && (m.contains("`cost`") || m.contains("`toll`")) && m.contains("written only back into"))
    };
    let mut out = Vec::new();
    for (carrier, q, params) in &cases {
        match as_session(&g, &finance, q, params.clone()) {
            Err(e) if !carrier.starts_with("written") && order_refused(&e) => {}
            Err(e) if *carrier == "written" && copy_refused(&e) => {}
            Err(e) if *carrier == "written back" && written_back(&e) => {}
            other => out.push(format!("DECRYPT, {carrier}: {q}\n    -> {other:?}")),
        }
        // The session without DECRYPT is refused it as before, by name.
        match as_session(&g, &none, q, params.clone()) {
            Err(e) if named(&e) => {}
            other => out.push(format!("no DECRYPT, {carrier}: {q}\n    -> {other:?}")),
        }
    }
    assert!(out.is_empty(), "an algorithm weighted by an encrypted property was answered:\n{}", out.join("\n"));
    let stream = "CALL engram.algo.result.stream({mutateKey: 'by_cost'}) YIELD value RETURN count(value)";
    assert!(as_session(&g, &finance, stream, BTreeMap::new()).is_err(), "no refused mutate cached a result");
    assert!(ok(&g, &finance, "MATCH ()-[r:R]->() WHERE r.copy IS NOT NULL RETURN r").is_empty(), "no refused SET wrote a weight");
    // A property the statement wrote nothing computed from one into is
    // weighed: its write is not a read of an encrypted value.
    let plain_write = format!(
        "MATCH ()-[r:R]->() SET r.copy = r.w WITH count(*) AS c \
         CALL engram.algo.sssp.stream({{relationshipWeightProperty: 'copy', sourceNode: {src}}}) YIELD distance \
         RETURN distance ORDER BY distance"
    );
    assert_eq!(ok(&g, &finance, &plain_write).len(), 4, "{plain_write}");
    ok(&g, &finance, "MATCH ()-[r:R]->() REMOVE r.copy");
    // Without the write back, the computed configuration is checked where the
    // call runs, and one naming a plain property is answered.
    let computed = "MATCH ()-[r:R]->() WITH count(*) AS c, 'w' AS p \
                    CALL engram.algo.pageRank.stream({relationshipWeightProperty: p}) YIELD score RETURN score";
    assert_eq!(ok(&g, &finance, computed).len(), 4, "{computed}");

    // The control: the same session's algorithm weighted by a property that
    // is not encrypted, by name or from rows, is answered, and its distances
    // ordered; and one whose configuration names no property at all.
    let distances: Vec<Vec<Value>> = [0.0, 1.0, 3.0, 6.0].iter().map(|d| vec![Value::Float(*d)]).collect();
    let plain = format!(
        "CALL engram.algo.sssp.stream({{relationshipWeightProperty: 'w', sourceNode: {src}}}) YIELD distance \
         RETURN distance ORDER BY distance"
    );
    assert_eq!(ok(&g, &finance, &plain), distances);
    let from_rows = rows(
        "r.w",
        &format!("CALL engram.algo.sssp.stream({{projection: projection, sourceNode: {src}}}) YIELD distance RETURN distance ORDER BY distance"),
    );
    assert_eq!(ok(&g, &finance, &from_rows), distances);
    assert_eq!(
        ok(&g, &finance, "CALL engram.algo.wcc.stream({nodeLabels: ['N']}) YIELD nodeId RETURN count(nodeId)"),
        vec![vec![Value::Int(4)]]
    );
}

/// A vector search ranks what it answers by a score computed from its query,
/// and keeps the best `k`: an order over the query's values. One whose query
/// is computed from an encrypted property is refused to every session, one
/// holding `DECRYPT` included, as an order over the property is — through the
/// SEARCH clause, the vector procedures, a rerank and a hybrid search
/// (remediation plan M24; the security review's F198). Its score was held to
/// the rule; the order of its results was answered.
#[test]
fn a_vector_query_computed_from_an_encrypted_property_is_refused_to_every_session() {
    let g = people();
    let pay = grants(&["salary", "email", "score"], &["email", "score"]);
    for ddl in ["CREATE VECTOR INDEX docs FOR (d:Doc) ON d.v", "CREATE FULLTEXT INDEX notes FOR (d:Doc) ON EACH [d.note]"] {
        let index = engram_cypher::parse_any(ddl).expect("parses");
        engram_graph::run_stmt(&g, &index, BTreeMap::new()).expect("an index over a plain property");
    }
    ok(&g, &pay, "UNWIND range(1, 4) AS i CREATE (:Doc {i: i, v: [toFloat(i), 1.0], note: ['ann', 'bob', 'cat', 'dan'][i - 1]})");
    let cases: Vec<(&str, String)> = vec![
        (
            "SEARCH",
            "MATCH (m:P {name: 'bob'}) MATCH (d:Doc) SEARCH d IN (VECTOR INDEX docs FOR [toFloat(m.score), 1.0] LIMIT 2) \
             RETURN d.i"
                .into(),
        ),
        (
            "SEARCH",
            "MATCH (m:P {name: 'bob'}) WITH [m.salary / 100.0, 1.0] AS q MATCH (d:Doc) \
             SEARCH d IN (VECTOR INDEX docs FOR q LIMIT 1) RETURN d.i"
                .into(),
        ),
        (
            "procedure",
            "MATCH (m:P {name: 'bob'}) CALL db.index.vector.queryNodes('docs', 2, [toFloat(m.score), 1.0]) YIELD node \
             RETURN node.i"
                .into(),
        ),
        (
            "procedure",
            "MATCH (m:P {name: 'bob'}) CALL engram.vector.search('docs', 2, [toFloat(size(m.email)), 1.0]) YIELD id \
             RETURN id"
                .into(),
        ),
        (
            "rerank",
            "MATCH (n:P) WITH collect(id(n)) AS ids MATCH (m:P {name: 'bob'}) \
             CALL engram.rerank.maxsim([[m.salary * 1.0]], ids, {property: 'm', k: 1}) YIELD node RETURN node.name"
                .into(),
        ),
        (
            "hybrid",
            "MATCH (m:P {name: 'bob'}) CALL engram.search.hybrid({sources: [{name: 'dense', vector: {index: 'docs', \
             query: [toFloat(m.score), 1.0], k: 2}}], limit: 2}) YIELD node RETURN node.i"
                .into(),
        ),
        // A full-text search ranks by its query text as a vector search does.
        (
            "full-text",
            "MATCH (m:P {name: 'bob'}) CALL db.index.fulltext.queryNodes('notes', split(m.email, '@')[0]) YIELD node \
             RETURN node.i"
                .into(),
        ),
        (
            "full-text",
            "MATCH (m:P {name: 'bob'}) MATCH (d:Doc) SEARCH d IN (FULLTEXT INDEX notes FOR split(m.email, '@')[0] LIMIT 1) \
             RETURN d.i"
                .into(),
        ),
    ];
    let order_refused = |e: &RunError| {
        matches!(e, RunError::Semantic(m)
            if (m.contains("`salary`") || m.contains("`email`") || m.contains("`score`")) && m.contains("order-revealing"))
    };
    let answered = escaped(&g, &pay, &cases, order_refused);
    assert!(answered.is_empty(), "a vector search ranked by an encrypted property was answered:\n{}", answered.join("\n"));
    // A session without DECRYPT cannot compute the query at all.
    let named = |e: &RunError| matches!(e, RunError::Forbidden(m) if m.contains("`score`") && m.contains("DECRYPT"));
    assert!(escaped(&g, &grants(&[], &[]), &cases[..1], named).is_empty());

    // The control: a query the statement names, or computes from a property
    // that is not encrypted, is ranked, and its score ordered.
    assert_eq!(
        ok(
            &g,
            &pay,
            "MATCH (d:Doc) SEARCH d IN (VECTOR INDEX docs FOR [4.0, 1.0] LIMIT 2) SCORE AS sc RETURN d.i ORDER BY sc DESC"
        ),
        vec![vec![Value::Int(4)], vec![Value::Int(3)]]
    );
    assert_eq!(
        ok(
            &g,
            &pay,
            "MATCH (m:P {name: 'bob'}) CALL db.index.vector.queryNodes('docs', 1, [toFloat(size(m.name)), 1.0]) YIELD node \
             RETURN node.i"
        ),
        vec![vec![Value::Int(3)]]
    );
}

/// A DECRYPT holder's read of an audited column's history is on the record
/// (the rev 275 review's minors 6 and 15). A point before the column was
/// encrypted holds its values in the clear, and a read was counted only where
/// a sealed value was opened, so one read through `engram.snapshot.run` (or
/// any point-in-time view) left no DataAccess record. It is counted by the
/// catalogue now, not the stored form.
#[test]
fn a_read_of_an_encrypted_columns_history_is_counted_for_its_audit() {
    let (g, s, _) = graph(&[]);
    let none = grants(&[], &[]);
    ok(&g, &none, "CREATE (:Emp {name: 'eve', salary: 100})");
    let point = g.commit_point();
    let ring = ring(&g, &s);
    let mut cat = g.column_catalog();
    let k = ring.create_column_key(Realm(7), 1).expect("column key");
    cat.columns.insert(
        "salary".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: true, state: ColumnPhase::Active },
    );
    g.set_columns(cat).expect("encrypt salary");
    let hr = grants(&["salary"], &[]);
    let q = format!(
        "CALL engram.snapshot.run('eg:{point}', 'MATCH (e:Emp) RETURN e.salary AS s') YIELD value RETURN value.s"
    );
    let stmt = parse_statement(&q).unwrap_or_else(|e| panic!("{q}: {e}"));
    let (rows, report) = g.with_columns(&hr, || run_query(&g, &stmt, BTreeMap::new())).expect("keys");
    assert_eq!(rows.expect("read").rows, vec![vec![Value::Int(100)]], "the point's value, in the clear");
    assert_eq!(
        report.decrypted.get("salary").copied(),
        Some(1),
        "the audited column's value was read off the record: {:?}",
        report.decrypted
    );
}

// ─── A column value is bound to its row (remediation plan L16) ──────────────

/// The records of the test graph's `kind` rows: its nodes' or its
/// relationships'.
fn records(kind: engram_key::Kind) -> engram_key::KeyPrefix {
    engram_key::KeyPrefix {
        realm: Realm(7),
        namespace: Namespace(1),
        kind,
        partition: engram_key::Partition(0),
    }
}

/// The stored form of property `t` in the record at `(kind, id)`.
fn stored(st: &Store, kind: engram_key::Kind, id: u64, t: u32) -> Vec<u8> {
    let bytes = st.get(&records(kind), &id.to_be_bytes()).expect("the record");
    let rec = engram_store::Record::decode(&bytes).expect("decodes");
    rec.get(engram_store::PropertyId(t)).expect("the property").to_vec()
}

/// Put `value` as property `t` of the record at `(kind, id)`, as a writer who
/// holds the tenant key and not the column key can: the record is re-sealed
/// at rest for its own row, and the column envelope inside it is moved whole.
fn plant(st: &Store, kind: engram_key::Kind, id: u64, t: u32, value: &[u8]) {
    let bytes = st.get(&records(kind), &id.to_be_bytes()).expect("the record");
    let mut rec = engram_store::Record::decode(&bytes).expect("decodes");
    rec.set(engram_store::PropertyId(t), value.to_vec());
    st.put(&records(kind), &id.to_be_bytes(), engram_store::StoredValue::Plain(rec.encode())).expect("plant");
}

fn id_of(g: &Graph, gr: &ColumnGrants, q: &str) -> u64 {
    match ok(g, gr, q).as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(i)] => *i as u64,
            other => panic!("{q}: {other:?}"),
        },
        other => panic!("{q}: {other:?}"),
    }
}

/// An encrypted value's associated data named its realm, namespace and
/// property, and not its row. Whoever can write the records — a holder of
/// the tenant key, which reads the column as noise — could move ann's
/// encrypted salary into bob's record, and a session holding DECRYPT read it
/// as bob's. The row key (which holds the entity's family and id) is in the
/// binding now: the moved value refuses to open, and reads as absent. A
/// node's value moved into the relationship of the same id refuses too.
#[test]
fn a_column_value_swapped_between_rows_refuses_to_open() {
    let (g, st, _) = graph(&[("salary", Mode::Randomized)]);
    let w = grants(&[], &[]);
    let reader = grants(&["salary"], &[]);
    ok(&g, &w, "CREATE (:P {name: 'ann', salary: 100})");
    ok(&g, &w, "CREATE (:P {name: 'bob', salary: 250})");
    ok(&g, &w, "MATCH (a:P {name: 'ann'}), (b:P {name: 'bob'}) CREATE (a)-[:R {salary: 7}]->(b)");
    let ann = id_of(&g, &w, "MATCH (n:P {name: 'ann'}) RETURN id(n)");
    let bob = id_of(&g, &w, "MATCH (n:P {name: 'bob'}) RETURN id(n)");
    let rel = id_of(&g, &w, "MATCH ()-[r:R]->() RETURN id(r)");
    let t = g.prop_token_peek("salary").expect("minted");
    let (node, rels) = (engram_key::Kind::NODE, engram_key::Kind::EDGE);
    let anns = stored(&st, node, ann, t);
    assert_eq!(anns.first(), Some(&engram_graph::ENCRYPTED_TAG), "the premise: the stored value is encrypted");
    let salary_of = |who: &str| ok(&g, &reader, &format!("MATCH (n:P {{name: '{who}'}}) RETURN n.salary"));

    // Ann's value moved into bob's record.
    let bobs = stored(&st, node, bob, t);
    plant(&st, node, bob, t, &anns);
    let (rows, trace) = engram_observe::with_trace(|| salary_of("bob"));
    assert_eq!(
        rows,
        vec![vec![Value::Null]],
        "ann's salary, moved into bob's record, opened as bob's ({}): {rows:?}",
        if rows == vec![vec![Value::Int(100)]] { "ann's value" } else { "some value" }
    );
    assert!(
        trace.counters().get("columns.encrypted values refused").copied().unwrap_or(0) >= 1,
        "the moved value was refused: {:?}",
        trace.counters()
    );
    assert_eq!(salary_of("ann"), vec![vec![Value::Int(100)]], "the control: ann's own value opens where it is");
    plant(&st, node, bob, t, &bobs);
    assert_eq!(salary_of("bob"), vec![vec![Value::Int(250)]], "and bob's own value, put back, opens");

    // A node's value moved into the relationship with its id: node and
    // relationship ids are counted apart, so the first of each share one.
    assert!(rel == ann || rel == bob, "the premise: a node with the relationship's id ({rel}: {ann}, {bob})");
    let rels_own = stored(&st, rels, rel, t);
    plant(&st, rels, rel, t, &stored(&st, node, rel, t));
    let rows = ok(&g, &reader, "MATCH ()-[r:R]->() RETURN r.salary");
    assert_eq!(rows, vec![vec![Value::Null]], "a node's value, moved into the relationship of its id, opened");
    plant(&st, rels, rel, t, &rels_own);
    assert_eq!(ok(&g, &reader, "MATCH ()-[r:R]->() RETURN r.salary"), vec![vec![Value::Int(7)]]);
}

/// The row binds the row key, never the commit timestamp: a value keeps
/// opening when its record is read at an older point (a pinned snapshot)
/// and when compaction re-seals its record under a rotated tenant key.
#[test]
fn a_column_value_opens_on_a_snapshot_read_and_after_a_compaction_re_seal() {
    let dir = std::env::temp_dir().join(format!("engram-col-reseal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let (g, st, _) = graph(&[("salary", Mode::Randomized)]);
    let w = grants(&[], &[]);
    let reader = grants(&["salary"], &[]);
    for (name, pay) in [("ann", 100), ("bob", 250)] {
        ok(&g, &w, &format!("CREATE (:P {{name: '{name}', salary: {pay}}})"));
    }
    st.seal();
    let q = "MATCH (n:P) RETURN n.name, n.salary ORDER BY n.name";
    let before = vec![vec![s("ann"), Value::Int(100)], vec![s("bob"), Value::Int(250)]];
    let pin = g.snapshot_pin("before", 600_000, 0).expect("pin");
    ok(&g, &w, "MATCH (n:P {name: 'ann'}) SET n.salary = 175");
    ok(&g, &w, "CREATE (:Q {name: 'another segment'})");
    let after = vec![vec![s("ann"), Value::Int(175)], vec![s("bob"), Value::Int(250)]];
    assert_eq!(ok(&g, &reader, q), after, "the live value");
    let view = g.snapshot_graph(pin, 0).expect("view");
    assert_eq!(ok(&view, &reader, q), before, "a snapshot read opens the value of its point");

    // To disk, the tenant key rotated, and every segment rewritten: each
    // record re-sealed at rest under the new generation, its column envelope
    // carried across unchanged.
    st.seal();
    let cache = st.into_paged(&dir, 8 << 20).expect("into paged");
    st.at_rest().expect("at rest").rotate(Realm(7)).expect("rotate");
    let (merged, trace) = engram_observe::with_trace(|| st.compact_paged_to_dir(&dir, &cache).expect("compaction"));
    assert!(
        trace.counters().get("store.values sealed at rest").copied().unwrap_or(0) > 0,
        "the premise: the compaction re-sealed what it rewrote ({merged:?}): {:?}",
        trace.counters()
    );
    assert_eq!(ok(&g, &reader, q), after, "the values open after the compaction re-sealed their records");
    assert_eq!(
        ok(&g.snapshot_graph(pin, 0).expect("view"), &reader, q),
        before,
        "and the snapshot's values too"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ─── What a value computed from an encrypted property may do (M24) ──────────

/// Three people with a RANDOMIZED salary, a SEARCHABLE email and a SEARCHABLE
/// numeric score, a one-row token matrix each for the rerank, and ann knows
/// bob.
fn people() -> Graph {
    let (g, _, _) = graph(&[("salary", Mode::Randomized), ("email", Mode::Searchable), ("score", Mode::Searchable)]);
    let w = grants(&[], &[]);
    for (name, salary, email, score) in
        [("ann", 100, "ann@example.com", 3), ("bob", 250, "bob@example.com", 9), ("cat", 175, "cat@example.com", 5)]
    {
        ok(
            &g,
            &w,
            &format!(
                "CREATE (:P {{name: '{name}', salary: {salary}, email: '{email}', score: {score}, \
                 m: engram.matrix([[1.0]], 1, FLOAT16)}})"
            ),
        );
    }
    ok(&g, &w, "MATCH (a:P {name: 'ann'}), (b:P {name: 'bob'}) CREATE (a)-[:R]->(b)");
    g
}

/// The cases of `cases` that were not refused as `want` says, each with what
/// it was answered instead.
fn escaped(g: &Graph, gr: &ColumnGrants, cases: &[(&str, String)], want: impl Fn(&RunError) -> bool) -> Vec<String> {
    cases
        .iter()
        .filter_map(|(carrier, q)| match as_session(g, gr, q, BTreeMap::new()) {
            Err(e) if want(&e) => None,
            other => Some(format!("{carrier}: {q}\n    -> {other:?}")),
        })
        .collect()
}

/// The cases of `cases` of the kinds `kinds` that are refused with a plain value where the encrypted one stood: what is
/// refused there is not the encrypted value, so that its refusal shows nothing.
fn refused_of_a_plain_value_too(g: &Graph, gr: &ColumnGrants, cases: &[(&str, String)], kinds: &[&str]) -> Vec<String> {
    let mut asked = 0;
    let mut out = Vec::new();
    for (kind, q) in cases.iter().filter(|(kind, _)| kinds.contains(kind)) {
        // A number for the salary, a text for the email, and the name where a property is named.
        let plain = q.replace("n.salary", "size(n.name)").replace("n.email", "n.name").replace("salary", "name");
        // Of `apoc.any.properties` with names, each entry is held to be computed from the whole node, whatever it is.
        let whole = plain.contains("apoc.any.properties(n, ");
        if whole || plain == *q || plain.contains("score") || plain.contains("email") {
            continue;
        }
        asked += 1;
        // An error of the function's own, met as it ran, is none of the check's.
        let of_the_check = |e: &RunError| ["encrypted", "`salary`", "`email`", "`score`"].iter().any(|word| e.to_string().contains(word));
        if let Err(e) = as_session(g, gr, &plain, BTreeMap::new())
            && of_the_check(&e)
        {
            out.push(format!("{kind}: {plain}\n    -> {e:?}"));
        }
    }
    assert!(asked > 3, "{asked} of {kinds:?} asked of a plain value");
    out
}

/// An order over a value computed from an encrypted property is an order over
/// the property: the engine has no order-preserving form of either mode, so it
/// is refused to every session, DECRYPT included, by name, however far from
/// the property the order is written. The shape check used to look only at an
/// operator's direct operand, so `ORDER BY toLower(n.email)`, an alias, an
/// UNWIND, a comprehension, a FOREACH, a subquery's column or a procedure's
/// YIELD each sorted the decrypted column (the security review's W-R7).
///
/// An order or range hidden behind an implicit flow is one too: a presence
/// test, a count, a comparison's answer, a comprehension's filter, a CASE's
/// WHEN, the rows a subquery or an UNWIND makes, or a SEARCH clause's
/// in-index filter, each computed from the column (the R3 review of M24).
#[test]
fn an_encrypted_column_refuses_order_hidden_behind_an_expression() {
    let g = people();
    let pay = grants(&["salary", "email", "score"], &["email", "score"]);
    let index = engram_cypher::parse_any("CREATE VECTOR INDEX docs FOR (d:Doc) ON d.v WITH [d.year]").expect("parses");
    engram_graph::run_stmt(&g, &index, BTreeMap::new()).expect("a vector index over plain properties");
    ok(&g, &pay, "UNWIND range(1, 4) AS i CREATE (:Doc {i: i, v: [toFloat(i), 1.0], year: 90 + i * 40})");
    let pt = g.commit_point();
    let cases: Vec<(&str, String)> = vec![
        ("function", "MATCH (n:P) RETURN n.name ORDER BY toLower(n.email)".into()),
        ("function", "MATCH (n:P) WHERE n.salary + 0 > 150 RETURN n.name".into()),
        ("function", "MATCH (n:P) WHERE toString(n.email) STARTS WITH 'a' RETURN n.name".into()),
        ("function", "MATCH (n:P) RETURN max(n.salary * 1) AS top".into()),
        ("function", "MATCH (n:P) RETURN apoc.coll.min(collect(n.salary)) AS low".into()),
        ("function", "MATCH (n:P) RETURN apoc.coll.max(collect(n.salary)) AS top".into()),
        ("function", "MATCH (n:P) RETURN apoc.coll.sort(collect(n.salary)) AS ss".into()),
        ("function", "MATCH (n:P) RETURN n.name ORDER BY apoc.coll.sum([n.salary])".into()),
        ("pattern", "MATCH (n:P) RETURN 'ann@x' =~ n.email AS m".into()),
        ("pattern", "MATCH (n:P) RETURN apoc.text.replace('ann@x', n.email, '') AS m".into()),
        ("pattern", "MATCH (n:P) RETURN apoc.text.split('ann@x', n.email) AS m".into()),
        ("pattern", "MATCH (n:P) RETURN apoc.text.regexGroups('ann@x', toLower(n.email)) AS m".into()),
        ("function", "MATCH (n:P) RETURN n.name ORDER BY apoc.map.setKey({}, 's', n.salary).s".into()),
        ("function", "MATCH (n:P) RETURN percentileDisc(n.salary, 0.5) AS median".into()),
        ("function", "MATCH (n:P) RETURN n.name ORDER BY properties(n)".into()),
        ("alias", "MATCH (n:P) WITH n.email AS e RETURN e ORDER BY e".into()),
        ("alias", "MATCH (n:P) RETURN n.salary AS s ORDER BY s".into()),
        ("alias", "MATCH (n:P) WITH n.salary AS s WHERE s > 150 RETURN s".into()),
        ("alias", "MATCH (n:P) WITH {s: n.salary} AS m RETURN m.s ORDER BY m.s".into()),
        ("UNWIND", "MATCH (n:P) WITH collect(n.salary) AS ss UNWIND ss AS s RETURN s ORDER BY s".into()),
        ("UNWIND", "MATCH (n:P) UNWIND [n.email] AS e WITH e WHERE e < 'c' RETURN e".into()),
        ("comprehension", "MATCH (n:P) WITH collect(n.salary) AS ss RETURN [s IN ss WHERE s > 150] AS rich".into()),
        ("comprehension", "MATCH (n:P) RETURN n.name, [(n)-[:R]->(m) | m.salary] AS ms ORDER BY ms".into()),
        ("comprehension", "MATCH (n:P) WITH collect(n.salary) AS ss RETURN any(s IN ss WHERE s >= 200) AS some".into()),
        (
            "comprehension",
            "MATCH (n:P) WITH collect(n.salary) AS ss RETURN reduce(top = 0, s IN ss | CASE WHEN s > top THEN s ELSE top END) AS top".into(),
        ),
        ("FOREACH", "MATCH (n:P) FOREACH (s IN [n.salary] | SET n.rich = s > 150)".into()),
        ("subquery", "CALL { MATCH (n:P) RETURN n.email AS e } RETURN e ORDER BY e".into()),
        ("subquery", "MATCH (n:P) CALL { WITH n RETURN n.salary AS s } WITH n, s WHERE s >= 200 RETURN n.name".into()),
        ("subquery", "MATCH (n:P) WITH n.salary AS s CALL { WITH s RETURN s AS t ORDER BY t } RETURN t".into()),
        ("subquery", "MATCH (n:P) WHERE EXISTS { MATCH (n)-[:R]->(m:P) WHERE m.salary * 1 > 100 } RETURN n.name".into()),
        (
            "YIELD",
            format!("CALL engram.snapshot.run('eg:{pt}', 'MATCH (n:P) RETURN n.email AS e') YIELD value RETURN value.e ORDER BY value.e"),
        ),
        (
            "YIELD",
            format!(
                "MATCH (n:P) WITH collect(n.salary) AS ss \
                 CALL engram.snapshot.run('eg:{pt}', 'UNWIND $ss AS s RETURN s ORDER BY s', {{ss: ss}}) YIELD value RETURN value.s"
            ),
        ),
        (
            "YIELD",
            "MATCH (n:P) CALL engram.rerank.maxsim([[n.salary * 1.0]], [id(n)], {property: 'm', k: 1}) YIELD score \
             RETURN score ORDER BY score"
                .into(),
        ),
        (
            "YIELD",
            "MATCH (p:P) WITH collect(id(p)) AS ids CALL engram.rerank.maxsim([[1.0]], ids, {property: 'm', k: 10}) YIELD node \
             RETURN node.name ORDER BY node.email"
                .into(),
        ),
        // The implicit flows: what a value computed from the column decides.
        (
            "presence",
            "MATCH (n:P) RETURN n.name ORDER BY size([i IN range(0, 20) WHERE range(0, n.score)[i] IS NULL])".into(),
        ),
        ("presence", "MATCH (n:P) WITH n.name AS name, count(range(0, n.score)[4]) AS c RETURN name ORDER BY c".into()),
        ("comparison", "MATCH (n:P) RETURN n.name ORDER BY [i IN range(0, 20) WHERE i = n.score][0]".into()),
        ("comparison", "MATCH (n:P) RETURN n.name, n.score = 9 AS top ORDER BY top".into()),
        ("comparison", "MATCH (n:P) RETURN n.name ORDER BY any(i IN range(0, 5) WHERE i = n.score)".into()),
        (
            "CASE",
            "MATCH (n:P) RETURN n.name ORDER BY reduce(a = 0, i IN range(0, 20) | CASE WHEN i = n.score THEN i ELSE a END)".into(),
        ),
        ("CASE", "MATCH (n:P) RETURN n.name ORDER BY CASE n.score WHEN 9 THEN 1 ELSE 0 END".into()),
        // A node a CASE chose turned into its property map: every entry of
        // it is computed from what chose it (the review of M24/after).
        (
            "CASE",
            "MATCH (n:P), (m:P) WITH CASE WHEN n.score = 9 THEN n ELSE m END AS x RETURN x.name ORDER BY properties(x).name".into(),
        ),
        ("pattern", "MATCH (n:P) RETURN n.name ORDER BY size([(n)-[:R]->(m:P) WHERE m.score = 9 | m])".into()),
        ("subquery", "MATCH (n:P) RETURN n.name ORDER BY COUNT { UNWIND range(1, n.score) AS i RETURN i }".into()),
        ("subquery", "MATCH (n:P) RETURN n.name ORDER BY EXISTS { MATCH (m:P) WHERE m.score = n.score + 4 }".into()),
        ("rows", "MATCH (n:P) UNWIND range(1, n.score) AS i WITH n.name AS name, count(*) AS c RETURN name ORDER BY c".into()),
        (
            "rows",
            "MATCH (n:P) CALL { WITH n UNWIND range(1, n.score) AS i RETURN i } WITH n.name AS name, collect(i) AS xs \
             RETURN name ORDER BY size(xs)"
                .into(),
        ),
        (
            "SEARCH",
            "MATCH (m:P {name: 'ann'}) MATCH (d:Doc) SEARCH d IN (VECTOR INDEX docs FOR [1.0, 1.0] WHERE d.year > m.salary LIMIT 10) \
             RETURN d.i"
                .into(),
        ),
    ];
    let order_refused = |e: &RunError| {
        matches!(e, RunError::Semantic(m)
            if (m.contains("`salary`") || m.contains("`email`") || m.contains("`score`")) && m.contains("order-revealing"))
    };
    let answered = escaped(&g, &pay, &cases, order_refused);

    // A statement engram.snapshot.run computes as it runs is handed what it
    // is spelled from: one spelled from a decrypted value is refused by name,
    // however the value reaches it — its parameters, or its text.
    let spelled = |e: &RunError| {
        matches!(e, RunError::Forbidden(m) if m.contains("`salary`") && m.contains("engram.snapshot.run"))
    };
    let computed: Vec<(&str, String)> = vec![
        (
            "text",
            format!(
                "MATCH (n:P) WITH collect(n.salary) AS ss CALL engram.snapshot.run('eg:{pt}', \
                 'UNWIND ' + apoc.convert.toJson(ss) + ' AS s RETURN s ORDER BY s') YIELD value RETURN value.s"
            ),
        ),
        (
            "text",
            format!(
                "MATCH (n:P) CALL engram.snapshot.run('eg:{pt}', 'RETURN ' + toString(n.salary) + ' = 100 AS eq') YIELD value \
                 RETURN n.name, value.eq"
            ),
        ),
    ];
    let spelled_from = escaped(&g, &pay, &computed, spelled);
    let plain = refused_of_a_plain_value_too(&g, &pay, &cases, &["function", "pattern"]);
    assert!(plain.is_empty(), "refused of a plain value too:\n{}", plain.join("\n"));
    assert!(
        answered.is_empty() && spelled_from.is_empty(),
        "an order over an encrypted property was answered:\n{}\na decrypted value spelled a nested statement:\n{}",
        answered.join("\n"),
        spelled_from.join("\n")
    );

    // The control: the same carriers ordering a property that is not
    // encrypted are answered, for the same session.
    for q in [
        "MATCH (n:P) RETURN n.name AS s ORDER BY toLower(s)",
        "MATCH (n:P) WITH collect(n.name) AS ns UNWIND ns AS s RETURN s ORDER BY s",
        "CALL { MATCH (n:P) RETURN n.name AS e } RETURN e ORDER BY e",
        "MATCH (n:P) WITH {s: n.salary, nm: n.name} AS m RETURN m.s ORDER BY m.nm",
    ] {
        assert_eq!(ok(&g, &pay, q).len(), 3, "{q}");
    }
    let q = format!(
        "CALL engram.snapshot.run('eg:{pt}', 'MATCH (n:P) RETURN n.name AS nm, n.salary AS s') YIELD value \
         RETURN value.nm, value.s ORDER BY value.nm"
    );
    assert_eq!(
        ok(&g, &pay, &q),
        vec![vec![s("ann"), Value::Int(100)], vec![s("bob"), Value::Int(250)], vec![s("cat"), Value::Int(175)]],
        "a nested statement's plain column orders its decrypted one"
    );
}

/// A property that an equality holds equal to a value computed from an
/// encrypted property is that value in the clauses after it, as a variable
/// so held is: `WHERE m.copy = n.score` makes `m.copy` the score, so an order,
/// a range or an ordering aggregate over it is an order over the score,
/// refused to every session, one holding `DECRYPT` included. So is one a
/// pattern's property map holds equal, a named element's or an anonymous
/// one's; one the statement would set to such a value, by `SET` or a
/// procedure, is refused at the write (F199). However the
/// comparison is written: before or after the range in one `WHERE`, under
/// `NOT`, `OR` or a `CASE`, on either side of an `IN`, inside a computed
/// operand, or in an `EXISTS` or `COUNT` subquery or a pattern predicate; or
/// through another property held equal to the first, or a join on a plain
/// property of the node it pins (C2.1, after the R3 review of M24: only a bare
/// variable was held, and only by an equality written before the range; then,
/// after the review of M24/after, only by a top-level equality of a bare
/// variable or property).
#[test]
fn a_property_held_equal_to_an_encrypted_value_is_that_value_after_it() {
    let g = people();
    let pay = grants(&["salary", "email", "score"], &["email", "score"]);
    ok(&g, &pay, "UNWIND [3, 9, 5] AS c CREATE (:C {name: 'c' + toString(c), copy: c})");
    let ordered = |filter: &str| format!("MATCH (n:P), (m:C) WHERE {filter} RETURN m.name ORDER BY m.copy");
    let cases: Vec<(&str, String)> = vec![
        // The forms an equality takes in a WHERE.
        ("IN's list", ordered("n.score IN [m.copy]")),
        ("computed", ordered("m.copy - n.score = 0")),
        ("computed", ordered("m.copy + 0 = n.score")),
        ("computed", ordered("[m.copy] = [n.score]")),
        ("computed", ordered("{a: m.copy} = {a: n.score}")),
        ("NOT", ordered("NOT m.copy <> n.score")),
        ("comparison", ordered("(m.copy = n.score) = true")),
        ("OR", ordered("m.copy = n.score OR false")),
        ("OR", ordered("m.copy = n.score OR m.copy = n.score")),
        ("CASE", ordered("CASE WHEN m.copy = n.score THEN true ELSE false END")),
        ("CASE", ordered("CASE m.copy WHEN n.score THEN true ELSE false END")),
        ("comprehension", ordered("any(x IN [1] WHERE m.copy = n.score)")),
        ("range first", "MATCH (n:P), (m:C) WHERE m.copy > 4 AND NOT m.copy <> n.score RETURN m.name".into()),
        ("EXISTS", ordered("EXISTS { MATCH (m) WHERE m.copy = n.score }")),
        ("EXISTS", "MATCH (m:C) WHERE EXISTS { MATCH (n:P) WHERE n.score = m.copy } RETURN m.name ORDER BY m.copy".into()),
        ("COUNT", ordered("COUNT { MATCH (m) WHERE m.copy = n.score } = 1")),
        (
            "subquery operand",
            "MATCH (n:P), (m:C) WHERE COUNT { MATCH (m)--() } = n.score RETURN m.name ORDER BY COUNT { MATCH (m)--() }".into(),
        ),
        (
            "map",
            "MATCH (n:P), (m:C) WITH n, m, {copy: m.copy} AS x WHERE x.copy = n.score RETURN m.name ORDER BY x.copy".into(),
        ),
        // An alias of the property, held equal: the property it was read as.
        ("alias held", "MATCH (n:P), (m:C) WITH n, m, m.copy AS c WHERE c = n.score RETURN m.name ORDER BY m.copy".into()),
        (
            "alias held",
            "MATCH (n:P), (m:C) WITH n, m, {c: m.copy} AS x WHERE x.c = n.score RETURN m.name ORDER BY m.copy".into(),
        ),
        (
            "alias held",
            "MATCH (n:P), (m:C) WITH n, m AS z, m.copy AS c WHERE c = n.score RETURN z.name ORDER BY z.copy".into(),
        ),
        (
            "pattern predicate",
            "MATCH (a:P {name: 'ann'}), (m:C) WHERE (a)-[:R]->(:P {score: m.copy}) RETURN m.name ORDER BY m.copy".into(),
        ),
        // An anonymous pattern element's property map, and a MERGE's.
        ("anonymous", "MATCH (m:C) MATCH (:P {score: m.copy}) RETURN m.name ORDER BY m.copy".into()),
        ("anonymous", "MATCH (m:C), ()-[:R {score: m.copy}]->() RETURN m.name ORDER BY m.copy".into()),
        ("anonymous", "MATCH (m:C), (:P {score: m.copy}) WHERE m.copy > 4 RETURN m.name".into()),
        ("anonymous", "MATCH (m:C) MATCH (k:C {copy: m.copy}), (:P {score: m.copy}) RETURN k.name ORDER BY k.copy".into()),
        ("MERGE", "MATCH (m:C) MERGE (:P {score: m.copy}) RETURN m.name ORDER BY m.copy".into()),
        // A join on a plain property of the node the equality pinned.
        (
            "join",
            "MATCH (n:P), (m:C), (k:C) WHERE m.copy = n.score AND k.name = m.name RETURN k.name ORDER BY k.copy".into(),
        ),
        (
            "join",
            "MATCH (n:P), (m:C) WHERE m.copy = n.score WITH m.name AS nm MATCH (k:C) WHERE k.name = nm \
             RETURN k.name ORDER BY k.copy"
                .into(),
        ),
        ("ORDER BY", "MATCH (n:P), (m:C) WHERE m.copy = n.score RETURN m.name ORDER BY m.copy".into()),
        ("range", "MATCH (n:P), (m:C) WHERE m.copy = n.score AND m.copy > 4 RETURN m.name".into()),
        ("range", "MATCH (n:P), (m:C) WHERE m.copy > 4 AND m.copy = n.score RETURN m.name".into()),
        ("range", "MATCH (n:P), (m:C) WHERE n.score = m.copy WITH m WHERE m.copy < 6 RETURN m.name".into()),
        ("aggregate", "MATCH (n:P), (m:C) WHERE m.copy = n.score RETURN max(m.copy) AS top".into()),
        ("aggregate", "MATCH (n:P), (m:C) WHERE m.copy IN [n.score] RETURN percentileDisc(m.copy, 0.5) AS mid".into()),
        ("pattern", "MATCH (n:P) MATCH (m:C {copy: n.score}) RETURN m.name ORDER BY m.copy".into()),
        ("alias", "MATCH (n:P), (m:C) WHERE m.copy = n.score WITH m AS x RETURN x.name ORDER BY x.copy".into()),
        ("alias", "MATCH (n:P), (m:C) WHERE m.copy = n.score WITH collect(m) AS ms UNWIND ms AS x RETURN x.name ORDER BY x.copy".into()),
        ("map", "MATCH (n:P), (m:C) WHERE m.copy = n.score RETURN m.name ORDER BY properties(m).copy".into()),
        ("map", "MATCH (n:P), (m:C) WHERE m.copy = n.score RETURN m.name ORDER BY m {.copy}.copy".into()),
        ("rebound", "MATCH (n:P), (m:C) WHERE m.copy = n.score MATCH (m) RETURN m.name ORDER BY m.copy".into()),
        ("through another", "MATCH (n:P), (m:C), (k:C) WHERE k.copy = m.copy AND m.copy = n.score RETURN k.name ORDER BY k.copy".into()),
        ("variable", "MATCH (n:P) UNWIND range(0, 10) AS i WITH n, i WHERE i > 4 AND i = n.score RETURN n.name".into()),
    ];
    let order_refused = |e: &RunError| matches!(e, RunError::Semantic(m) if m.contains("`score`") && m.contains("order-revealing"));
    let mut answered = escaped(&g, &pay, &cases, order_refused);
    // A statement that would write the score into a property, by SET or a
    // procedure, and order by it after, is refused at the write: the value is
    // written only back into the score (F199).
    let writes: Vec<(&str, String)> = vec![
        ("set", "MATCH (n:P) CALL db.create.setNodeVectorProperty(n, 'vs', [toFloat(n.score)]) RETURN n.name ORDER BY n.vs".into()),
        ("set", "MATCH (n:P) SET n.copy = n.score RETURN n.name ORDER BY n.copy".into()),
    ];
    let copy_refused = |e: &RunError| {
        matches!(e, RunError::Forbidden(m) if m.contains("`score`") && m.contains("written only back into"))
    };
    answered.extend(escaped(&g, &pay, &writes, copy_refused));
    assert!(answered.is_empty(), "an order over a property held equal to the score was answered:\n{}", answered.join("\n"));
    assert!(
        ok(&g, &pay, "MATCH (n:P) WHERE n.copy IS NOT NULL OR n.vs IS NOT NULL RETURN n").is_empty(),
        "no refused SET copied a score"
    );
    assert_eq!(ok(&g, &pay, "MATCH (n:P) RETURN count(n)"), vec![vec![Value::Int(3)]], "no refused MERGE created a node");
    // A procedure that writes one into a property whose name the statement
    // computes cannot be followed, and is refused by name.
    let e = refused(&g, &pay, "MATCH (n:P) WITH n, 'v' + 's' AS k CALL db.create.setNodeVectorProperty(n, k, [toFloat(n.score)]) RETURN n.name");
    assert!(
        matches!(&e, RunError::Forbidden(m) if m.contains("`score`") && m.contains("computes the name")),
        "{e}"
    );

    // The control: what the rows the equality kept hold may be returned, and
    // ordered by a property it holds nothing equal to; the property is
    // ordered where no equality held it, on a node the equality did not
    // hold; and a join on the column itself is counted.
    let rows = |q: &str| ok(&g, &pay, q).len();
    assert_eq!(rows("MATCH (n:P), (m:C) WHERE m.copy = n.score RETURN m.name, m.copy"), 3);
    assert_eq!(rows("MATCH (n:P), (m:C) WHERE m.copy = n.score RETURN m.name ORDER BY m.name"), 3);
    assert_eq!(rows("MATCH (n:P), (m:C) WHERE m.copy = n.score MATCH (k:C) RETURN k.name ORDER BY k.copy"), 9);
    assert_eq!(rows("MATCH (n:P) MATCH (m:C) RETURN m.name, n.score ORDER BY m.copy"), 9);
    assert_eq!(ok(&g, &pay, "MATCH (n:P), (m:P) WHERE m.email = n.email RETURN count(*)"), vec![vec![Value::Int(3)]]);
    // A comparison holds equal only what it compares: a property the other
    // side of an OR compares with a plain value is not the score.
    assert_eq!(
        ok(&g, &pay, "MATCH (n:P) WHERE n.score = 9 OR n.name = 'ann' RETURN n.name ORDER BY n.name"),
        vec![vec![s("ann")], vec![s("bob")]]
    );
    assert_eq!(rows("MATCH (n:P), (m:C) WHERE m.copy = n.score MATCH (k:C) WHERE k.name <> 'x' RETURN k.name ORDER BY k.copy"), 9);
    // A subquery whose own answer is computed from the column, compared with
    // a plain value, holds nothing of the node it is asked about.
    assert_eq!(rows("MATCH (n:P) WHERE COUNT { MATCH (n)-[:R]->(x:P) WHERE x.email = n.email } = 0 RETURN n.name ORDER BY n.name"), 3);
}

/// A value computed from an encrypted property is written only back into that
/// property (the owner's answer to the security review's F199, 2026-10-17: "We
/// should definitely not allow copying decrypted values directly into ordinary
/// properties"). Written into any other property, by `SET`, a `CREATE` or
/// `MERGE` map or a procedure that sets one, it would be stored as that
/// property's own: in the clear for every session that reads it, or under
/// another column's grants and mode. So the write is refused by name, to every
/// session, naming the property written and the one the value came from. A
/// session holding `DECRYPT` used to be let write it, and the copy was read
/// without `DECRYPT` by every session after. A map computed from one whose
/// entries the check cannot follow — a value that may be a map or a node, the
/// property map of a node one chose — is refused written whole: such a map
/// used to be taken for a node's property map, every entry it did not list
/// plain (the review of M24/after).
#[test]
fn a_value_computed_from_an_encrypted_property_is_not_written_into_a_plaintext_one() {
    let g = people();
    let pay = grants(&["salary", "email", "score"], &["email", "score"]);
    let pt = g.commit_point();
    let cases: Vec<(&str, &str, String)> = vec![
        ("SET", "copy", "MATCH (n:P) SET n.copy = n.salary".into()),
        ("SET", "copy", "MATCH (n:P) SET n.copy = n.salary + 1".into()),
        ("SET", "domain", "MATCH (n:P) SET n.domain = split(n.email, '@')[1]".into()),
        ("SET", "copy", "MATCH (n:P) WITH n, n.salary AS s SET n.copy = s".into()),
        ("SET", "flag", "MATCH (n:P) SET n.flag = CASE n.score WHEN 9 THEN 'top' ELSE 'rest' END".into()),
        ("SET", "odd", "MATCH (n:P) SET n.odd = n.score % 2 = 1".into()),
        ("SET", "copy", "MATCH (n:P) CALL { WITH n RETURN n.salary AS s } SET n.copy = s".into()),
        ("SET", "copy", "MATCH (n:P) FOREACH (s IN [n.salary] | SET n.copy = s)".into()),
        ("SET +=", "copy", "MATCH (n:P) SET n += {copy: n.salary}".into()),
        ("SET =", "copy", "MATCH (n:P) CREATE (c:C) SET c = {copy: n.score}".into()),
        ("SET +=", "x", "MATCH (n:P) UNWIND [{c: n.salary}] AS m CREATE (x:C) SET x += m".into()),
        // Another encrypted property is another column, with its own grants
        // and its own mode: a RANDOMIZED salary copied into a SEARCHABLE
        // email would be compared there.
        ("SET", "email", "MATCH (n:P) SET n.email = toString(n.salary)".into()),
        ("CREATE", "copy", "MATCH (n:P) CREATE (:C {copy: n.salary})".into()),
        ("CREATE", "copy", "MATCH (n:P) CREATE (n)-[:R {copy: n.score}]->(:C)".into()),
        ("CREATE", "copy", "MATCH (n:P) CREATE (:C {name: n.name, copy: toString(n.salary)})".into()),
        ("CREATE", "copy", "MATCH (n:P) WITH properties(n) AS p CREATE (:C {copy: p.salary})".into()),
        ("MERGE", "copy", "MATCH (n:P) MERGE (:C {copy: n.email})".into()),
        ("MERGE", "copy", "MATCH (n:P) MERGE (c:C {name: n.name}) ON CREATE SET c.copy = n.salary".into()),
        ("MERGE", "copy", "MATCH (n:P) MERGE (c:C {name: n.name}) ON MATCH SET c.copy = n.salary".into()),
        ("procedure", "vs", "MATCH (n:P) CALL db.create.setNodeVectorProperty(n, 'vs', [toFloat(n.score)]) RETURN n.name".into()),
        (
            "YIELD",
            "copy",
            format!("CALL engram.snapshot.run('eg:{pt}', 'MATCH (n:P) RETURN n.salary AS s') YIELD value CREATE (:C {{copy: value.s}})"),
        ),
        (
            "YIELD",
            "copy",
            "CALL engram.export.nodes('P', {properties: ['salary']}) YIELD properties CREATE (:C {copy: properties.salary})".into(),
        ),
        ("apoc.create.node", "copy", "MATCH (n:P) CALL apoc.create.node(['C'], {copy: n.salary}) YIELD node RETURN node".into()),
        ("apoc.merge.node", "copy", "MATCH (n:P) CALL apoc.merge.node(['C'], {name: n.name}, {copy: n.salary}) YIELD node RETURN node".into()),
        ("apoc.merge.node", "copy", "MATCH (n:P) CALL apoc.merge.node(['C'], {copy: n.email}) YIELD node RETURN node".into()),
        (
            "apoc.create.relationship",
            "copy",
            "MATCH (n:P) CALL apoc.create.relationship(n, 'R', {copy: n.salary}, n) YIELD rel RETURN rel".into(),
        ),
        // A column with no name of its own is still computed from what it is:
        // read out of the row by its text, or written with the row whole.
        (
            "YIELD",
            "copy",
            format!("CALL engram.snapshot.run('eg:{pt}', 'MATCH (n:P) RETURN n.salary') YIELD value CREATE (:C {{copy: value.`n.salary`}})"),
        ),
        (
            "YIELD",
            "n.salary",
            format!("CALL engram.snapshot.run('eg:{pt}', 'MATCH (n:P) RETURN n.name AS nm, n.salary') YIELD value CREATE (c:C) SET c += value"),
        ),
        ("COLLECT", "copy", "MATCH (n:P) SET n.copy = COLLECT { MATCH (m:P) RETURN m.salary }".into()),
        ("COLLECT", "copy", "MATCH (n:P) SET n.copy = COLLECT { MATCH (m:P) RETURN m.salary + 1 }[0]".into()),
        ("COLLECT", "copy", "MATCH (n:P) SET n.copy = COLLECT { RETURN 1 UNION ALL RETURN 1 }[0] + COLLECT { WITH n RETURN n.salary }[0]".into()),
        // A value that may be a map rather than a node, or a node a value
        // computed from an encrypted property chose, turned into a map: which
        // entries it holds, and what each is computed from, the check cannot
        // follow, so written whole it is refused as a map computed from the
        // property, and an entry read off it carries what chose it (the
        // review of M24/after). `properties()` of a map is the map.
        ("SET =", "c", "MATCH (n:P) CREATE (c:C) SET c = properties(coalesce({copy: n.salary}, n))".into()),
        ("SET +=", "c", "MATCH (n:P) CREATE (c:C) SET c += properties(head([{copy: n.salary}, n]))".into()),
        ("SET =", "c", "MATCH (n:P) CREATE (c:C) SET c = coalesce({copy: n.salary}, n) {.*}".into()),
        ("SET =", "c", "MATCH (n:P), (m:P) CREATE (c:C) SET c = properties(CASE WHEN n.score = 9 THEN n ELSE m END)".into()),
        (
            "SET +=",
            "c",
            "MATCH (n:P), (m:P) WITH CASE WHEN n.email = m.email THEN n ELSE m END AS x CREATE (c:C) SET c += x {.*}".into(),
        ),
        (
            "CREATE",
            "name",
            "MATCH (n:P), (m:P) WITH CASE WHEN n.score = 9 THEN n ELSE m END AS x CREATE (:C {name: properties(x).name})".into(),
        ),
        // An entry such a map does not list may be a node itself.
        ("SET", "copy", "MATCH (n:P) CREATE (c:C) SET c.copy = properties(coalesce({a: n}, n)).a.salary".into()),
    ];
    let mut out = Vec::new();
    for (carrier, target, q) in &cases {
        match as_session(&g, &pay, q, BTreeMap::new()) {
            Err(RunError::Forbidden(m))
                if m.contains(&format!("`{target}`"))
                    && ["`salary`", "`email`", "`score`"].iter().any(|p| m.contains(p))
                    && m.contains("written only back into") => {}
            other => out.push(format!("{carrier}: {q}\n    -> {other:?}")),
        }
    }
    // A session holding DECRYPT on the salary alone is refused it as well:
    // `SET +=` removes no property, so no encrypted one it cannot see refuses
    // it first.
    let q = "MATCH (n:P) CREATE (c:C) SET c += properties(coalesce({copy: n.salary}, n))";
    match as_session(&g, &grants(&["salary"], &[]), q, BTreeMap::new()) {
        Err(RunError::Forbidden(m)) if m.contains("`c`") && m.contains("`salary`") && m.contains("written only back into") => {}
        other => out.push(format!("DECRYPT on the salary alone: {q}\n    -> {other:?}")),
    }
    assert!(out.is_empty(), "a value computed from an encrypted property was written into another property:\n{}", out.join("\n"));
    assert!(
        ok(
            &g,
            &pay,
            "MATCH (n) WHERE n.copy IS NOT NULL OR n.domain IS NOT NULL OR n.flag IS NOT NULL OR n.odd IS NOT NULL \
             OR n.vs IS NOT NULL OR n.c IS NOT NULL RETURN n"
        )
        .is_empty(),
        "no refused write stored a copy"
    );
    assert!(ok(&g, &pay, "MATCH (c:C) RETURN c").is_empty(), "no refused CREATE or MERGE made a node");
    assert_eq!(
        ok(&g, &pay, "MATCH (n:P) RETURN n.email ORDER BY n.name"),
        vec![vec![s("ann@example.com")], vec![s("bob@example.com")], vec![s("cat@example.com")]],
        "no refused SET overwrote the email"
    );

    // The control: a value written back into its own encrypted property is
    // kept, on the node it came from or another, by SET, a CREATE or MERGE
    // map, or a whole property map; it stays encrypted, so a session without
    // DECRYPT does not see the copy. A key holder still reads the cleartext.
    ok(&g, &pay, "MATCH (n:P {name: 'ann'}) SET n.salary = n.salary + 1");
    ok(&g, &pay, "MATCH (n:P {name: 'ann'}) FOREACH (s IN [n.score] | SET n.score = s)");
    ok(&g, &pay, "MATCH (n:P {name: 'bob'}) CREATE (:Q {name: 'bob2', email: n.email, salary: n.salary})");
    ok(&g, &pay, "MATCH (n:P {name: 'cat'}) MERGE (q:Q {email: n.email}) ON CREATE SET q.name = 'cat2'");
    ok(&g, &pay, "MATCH (n:P {name: 'cat'}) CREATE (q:Q) SET q = properties(n), q.name = 'cat3'");
    ok(&g, &pay, "MATCH (n:P {name: 'ann'}) CREATE (q:Q {name: 'ann2'}) SET q += properties(n), q.name = 'ann2'");
    assert_eq!(
        ok(&g, &pay, "MATCH (q:Q) RETURN q.name, q.email, q.salary ORDER BY q.name"),
        vec![
            vec![s("ann2"), s("ann@example.com"), Value::Int(101)],
            vec![s("bob2"), s("bob@example.com"), Value::Int(250)],
            vec![s("cat2"), s("cat@example.com"), Value::Null],
            vec![s("cat3"), s("cat@example.com"), Value::Int(175)],
        ]
    );
    for row in ok(&g, &grants(&[], &[]), "MATCH (q:Q) RETURN q") {
        let props = props_of(&row[0]);
        assert!(!props.contains("email") && !props.contains("salary"), "a copy into its own property stays encrypted: {props:?}");
    }
    // A plain value written where a filter on an encrypted property chose the
    // row is not a copy of the value, nor is one computed from a plain
    // property.
    ok(&g, &pay, "MATCH (n:P) WHERE n.email = 'bob@example.com' SET n.seen = true");
    ok(&g, &pay, "MATCH (n:P) SET n.copy = n.name + '!'");
    assert_eq!(
        ok(&g, &pay, "MATCH (n:P) WHERE n.seen RETURN n.name, n.copy"),
        vec![vec![s("bob"), s("bob!")]]
    );
    // That is the rule's limit: the rows a write goes to may record which
    // ones a filter on an encrypted property kept, as `SET n.odd = n.score %
    // 2 = 1`, refused above, would have.
    ok(&g, &pay, "MATCH (n:P) WHERE n.score % 2 = 1 SET n.odd = true");
    assert_eq!(ok(&g, &pay, "MATCH (n:P) WHERE n.odd RETURN count(n)"), vec![vec![Value::Int(3)]]);
    assert_eq!(ok(&g, &pay, "MATCH (n:P {name: 'ann'}) RETURN n.salary"), vec![vec![Value::Int(101)]], "the key holder reads it");
}

/// A RANDOMIZED column answers a projection and `IS NULL`, and nothing that
/// compares its value — through any expression. Equality on one is answered
/// by no index, only by decrypting every row, which the column's mode exists
/// to refuse; it used to be refused only when the property was the operator's
/// own operand.
#[test]
fn a_randomized_column_answers_only_projection_and_is_null_through_any_expression() {
    let g = people();
    let pay = grants(&["salary", "email"], &["email"]);
    let cases: Vec<(&str, String)> = vec![
        ("function", "MATCH (n:P) WHERE n.salary + 0 = 100 RETURN n.name".into()),
        ("alias", "MATCH (n:P) WITH n.salary AS s WHERE s = 100 RETURN s".into()),
        ("alias", "MATCH (n:P) WITH n.salary AS s WHERE s IN [100, 250] RETURN s".into()),
        ("DISTINCT", "MATCH (n:P) RETURN DISTINCT n.salary * 1 AS s".into()),
        ("grouping", "MATCH (n:P) RETURN n.salary % 2 AS parity, count(*) AS c".into()),
        ("membership", "MATCH (n:P) WITH collect(n.salary) AS ss RETURN 100 IN ss AS has".into()),
        ("pattern", "MATCH (a:P {name: 'ann'}) MATCH (b:P {copy: a.salary}) RETURN b.name".into()),
        ("CASE", "MATCH (n:P) RETURN CASE n.salary WHEN 100 THEN 'a' ELSE 'b' END AS c".into()),
        ("MERGE", "MATCH (n:P) MERGE (:Pay {amount: n.salary})".into()),
        // A presence test of a value computed from it is a filter computed
        // from it: `IS NULL`, `exists()` and `count()` are presence only of
        // the property itself (the R3 review of M24).
        ("presence", "MATCH (n:P) WHERE range(0, n.salary)[200] IS NULL RETURN n.name".into()),
        ("presence", "MATCH (n:P) WHERE {`100`: 1}[toString(n.salary)] IS NOT NULL RETURN n.name".into()),
        ("presence", "MATCH (n:P) RETURN count(range(0, n.salary)[200]) AS c".into()),
        ("presence", "MATCH (n:P) RETURN size([i IN range(0, 300) WHERE range(0, n.salary)[i] IS NULL]) AS c".into()),
        // Two deduplications compare the values they keep apart.
        ("UNION", "MATCH (n:P) RETURN n.salary AS s UNION MATCH (n:P) WHERE false RETURN n.salary AS s".into()),
        ("OPTIONAL CALL", "MATCH (n:P) OPTIONAL CALL (n) { RETURN n.salary AS s } WITH s WHERE s = 100 RETURN s".into()),
        ("UNION", "MATCH (n:P) RETURN n.salary UNION MATCH (n:P) RETURN n.salary".into()),
        ("UNION", "MATCH (n:P) RETURN n.name, n.salary + 0 UNION MATCH (n:P) RETURN n.name, n.salary + 0".into()),
        ("UNION", "MATCH (n:P) RETURN COUNT { RETURN n.salary UNION RETURN n.salary } AS c".into()),
        ("toSet", "MATCH (n:P) RETURN apoc.coll.toSet(collect(n.salary)) AS s".into()),
        ("toSet", "MATCH (n:P) RETURN size(apoc.coll.toSet(collect(n.salary))) AS c".into()),
        // The other functions that put values beside one another, in either argument.
        ("APOC", "MATCH (n:P) RETURN apoc.coll.contains(collect(n.salary), 100) AS c".into()),
        ("APOC", "MATCH (n:P) RETURN apoc.coll.contains([100], n.salary) AS c".into()),
        ("APOC", "MATCH (n:P) RETURN apoc.coll.indexOf([100], n.salary) AS c".into()),
        ("APOC", "MATCH (n:P) RETURN apoc.coll.union(collect(n.salary), [100]) AS c".into()),
        ("APOC", "MATCH (n:P) RETURN apoc.coll.union([100], collect(n.salary)) AS c".into()),
        ("APOC", "MATCH (n:P) RETURN apoc.coll.intersection([100], [n.salary]) AS c".into()),
        ("APOC", "MATCH (n:P) RETURN apoc.coll.subtract([100], [n.salary]) AS c".into()),
        ("APOC", "MATCH (n:P) RETURN apoc.coll.frequencies(collect(n.salary)) AS c".into()),
        ("APOC", "MATCH (n:P) RETURN apoc.map.groupBy(collect({s: n.salary}), 's') AS c".into()),
        ("APOC", "MATCH (n:P) RETURN apoc.map.fromPairs(collect([n.salary, 1])) AS c".into()),
        ("APOC", "MATCH (n:P) RETURN apoc.map.fromLists(collect(n.salary), [1, 2, 3]) AS c".into()),
        // What only carries a value carries what it is.
        ("APOC", "MATCH (n:P) WITH apoc.map.setKey({}, 's', n.salary) AS m WHERE m.s = 100 RETURN m".into()),
        ("APOC", "MATCH (n:P) WITH apoc.map.merge({}, {s: n.salary}).s AS s WHERE s = 100 RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.map.submap({s: n.salary}, ['s']).s AS s WHERE s = 100 RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.map.values({s: n.salary}, ['s'])[0] AS s WHERE s = 100 RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.map.fromLists(['s'], [n.salary]).s AS s WHERE s = 100 RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.map.mergeList([{s: n.salary}]).s AS s WHERE s = 100 RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.map.removeKey({s: n.salary, t: 1}, 't').s AS s WHERE s = 100 RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.map.removeKeys({s: n.salary, t: 1}, ['t']).s AS s WHERE s = 100 RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.coll.flatten([[n.salary]])[0] AS s WHERE s = 100 RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.coll.zip([n.salary], [1])[0][0] AS s WHERE s = 100 RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.coll.pairs([n.salary, 1])[0][0] AS s WHERE s = 100 RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.coll.avg([n.salary]) AS s WHERE s = 100 RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.text.join([toString(n.salary)], '') AS s WHERE s = '100' RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.text.replace(toString(n.salary), '0', '') AS s WHERE s = '1' RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.text.split(toString(n.salary), '0')[0] AS s WHERE s = '1' RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.text.regexGroups(toString(n.salary), '1')[0][0] AS s WHERE s = '1' RETURN s".into()),
        ("normal form", "MATCH (n:P) WITH normalize(toString(n.salary)) AS s WHERE s = '100' RETURN s".into()),
        ("normal form", "MATCH (n:P) WITH toString(n.salary) IS NORMALIZED AS s WHERE s = true RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.any.properties(n) AS m WHERE m.salary = 100 RETURN m".into()),
        ("APOC", "MATCH (n:P) WITH apoc.any.properties(n, ['salary']).salary AS s WHERE s = 100 RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.number.format(n.salary) AS s WHERE s = '100' RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.date.format(n.salary) AS s WHERE s = 'x' RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.date.parse(toString(n.salary), 'ms', 'yyy') AS s WHERE s = 1 RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.util.sha256([n.salary]) AS s WHERE s = 'x' RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.text.clean(toString(n.salary)) AS s WHERE s = '100' RETURN s".into()),
        ("APOC", "MATCH (n:P) WITH apoc.text.capitalize(toString(n.salary)) AS s WHERE s = '100' RETURN s".into()),
        // A procedure that reads the properties itself yields them decrypted.
        ("YIELD", "CALL engram.export.nodes('P', {properties: ['salary']}) YIELD properties RETURN DISTINCT properties".into()),
        (
            "YIELD",
            "CALL engram.export.nodes('P', {properties: ['salary']}) YIELD properties WITH properties, count(*) AS c RETURN c".into(),
        ),
        (
            "YIELD",
            "CALL engram.export.nodes('P', {properties: ['salary']}) YIELD properties WHERE properties = {salary: 100} \
             RETURN properties"
                .into(),
        ),
        (
            "YIELD",
            "CALL engram.export.nodes('P', {properties: ['salary']}) YIELD properties WITH properties.salary AS s WHERE s = 100 \
             RETURN s"
                .into(),
        ),
        // An entry of a value that may be a map may be a node, whatever its
        // name: the salary read off it is the graph's (the review of
        // M24/after).
        ("map entry", "MATCH (n:P) WITH n, coalesce({email: n}, n) AS x WHERE x.email.salary = 100 RETURN n.name".into()),
        (
            "map entry",
            "MATCH (n:P) WITH n, properties(coalesce({email: n}, n)) AS x WHERE x.email.salary = 100 RETURN n.name".into(),
        ),
    ];
    let mode_refused = |e: &RunError| {
        matches!(e, RunError::Semantic(m) if m.contains("`salary`") && m.contains("RANDOMIZED") && m.contains("SEARCHABLE"))
    };
    let escaped = escaped(&g, &pay, &cases, mode_refused);
    assert!(escaped.is_empty(), "a RANDOMIZED value was compared:\n{}", escaped.join("\n"));
    let plain = refused_of_a_plain_value_too(&g, &pay, &cases, &["APOC", "UNION", "OPTIONAL CALL", "toSet", "normal form"]);
    assert!(plain.is_empty(), "refused of a plain value too:\n{}", plain.join("\n"));
    assert!(ok(&g, &pay, "MATCH (p:Pay) RETURN p").is_empty(), "no refused MERGE wrote");
    // The control: projection and IS NULL, through the same carriers.
    assert_eq!(
        ok(&g, &pay, "MATCH (n:P) WITH n.name AS nm, n.salary AS s WHERE s IS NOT NULL RETURN nm, s + 1 ORDER BY nm"),
        vec![vec![s("ann"), Value::Int(101)], vec![s("bob"), Value::Int(251)], vec![s("cat"), Value::Int(176)]]
    );
    assert_eq!(ok(&g, &pay, "MATCH (n:P) WHERE n.salary IS NULL RETURN count(n)"), vec![vec![Value::Int(0)]]);
    assert_eq!(ok(&g, &pay, "MATCH (n:P) RETURN count(n.salary) AS c"), vec![vec![Value::Int(3)]]);
    assert_eq!(
        ok(&g, &pay, "MATCH (n:P {name: 'ann'}) RETURN apoc.map.fromLists(['s'], [n.salary]).s, apoc.coll.sum([n.salary])"),
        vec![vec![Value::Int(100), Value::Float(100.0)]],
        "a function that only carries the value, or adds it, projects it"
    );
    assert_eq!(
        ok(&g, &pay, "MATCH (n:P {name: 'ann'}) RETURN size(apoc.coll.union([n.email], [n.email]))"),
        vec![vec![Value::Int(1)]],
        "a SEARCHABLE column is told apart for a session holding DECRYPT"
    );
    assert_eq!(
        ok(&g, &pay, "MATCH (n:P) RETURN n.name ORDER BY n.salary IS NULL, n.name"),
        vec![vec![s("ann")], vec![s("bob")], vec![s("cat")]],
        "an order by whether a row has the property is an order by its structure"
    );
    assert_eq!(ok(&g, &pay, "MATCH (n:P) RETURN n.salary AS s UNION ALL MATCH (n:P) RETURN n.salary AS s").len(), 6);
    assert_eq!(
        ok(&g, &pay, "MATCH (n:P) RETURN n.email AS e UNION MATCH (n:P) RETURN n.email AS e").len(),
        3,
        "a UNION of a SEARCHABLE column is told apart for a session holding DECRYPT"
    );
    assert_eq!(ok(&g, &pay, "CALL engram.export.nodes('P', {properties: ['salary']}) YIELD properties RETURN properties").len(), 3);
}

/// A variable whose kind the checker cannot tell — bound by UNWIND, a
/// comprehension, FOREACH, a procedure's YIELD, or a WITH of a computed value
/// — may hold a node. A property read off it is a read of the node's property,
/// so a session without DECRYPT is refused it by name; it used to be passed
/// over as if the variable were a map, and the property read as missing: a
/// wrong answer, and a membership oracle besides.
#[test]
fn a_variable_the_checker_cannot_type_is_never_evaluated_as_missing() {
    let g = people();
    let none = grants(&[], &[]);
    let support = grants(&[], &["email"]);
    let named = |e: &RunError| matches!(e, RunError::Forbidden(m) if (m.contains("`salary`") || m.contains("`email`")) && m.contains("DECRYPT"));
    let cases: Vec<(&str, String)> = vec![
        ("UNWIND", "MATCH (n:P) WITH collect(n) AS ns UNWIND ns AS m RETURN m.salary".into()),
        ("comprehension", "MATCH (n:P) RETURN [x IN collect(n) | x.salary] AS ss".into()),
        ("comprehension", "MATCH (n:P) WITH collect(n) AS ns RETURN [x IN ns WHERE x.salary IS NULL | x.name] AS ss".into()),
        ("FOREACH", "MATCH (n:P) WITH collect(n) AS ns FOREACH (x IN ns | SET x.copy = x.salary)".into()),
        ("alias", "MATCH (n:P) WITH head(collect(n)) AS m RETURN m.salary".into()),
        ("subquery", "CALL { MATCH (n:P) RETURN collect(n) AS ns } UNWIND ns AS m RETURN m.salary".into()),
        (
            "YIELD",
            "MATCH (p:P) WITH collect(id(p)) AS ids CALL engram.rerank.maxsim([[1.0]], ids, {property: 'm', k: 10}) YIELD node \
             RETURN node.salary"
                .into(),
        ),
        // An entry the property map of such a value does not list: the value
        // may be a map, and the entry a node (the review of M24/after).
        ("map entry", "MATCH (n:P) RETURN properties(coalesce({a: n}, n)).a.salary".into()),
        ("map entry", "MATCH (n:P) RETURN coalesce({a: n}, n) {.*}.a.salary".into()),
    ];
    let mut out = escaped(&g, &none, &cases, named);
    // So may an entry of it named as an encrypted property the session may
    // open: what is read off that entry is the graph's.
    out.extend(escaped(
        &g,
        &grants(&["email"], &[]),
        &[
            ("map entry", "MATCH (n:P) RETURN coalesce({email: n}, n).email.salary".into()),
            ("map entry", "MATCH (n:P) RETURN properties(coalesce({email: n}, n)).email.salary".into()),
        ],
        named,
    ));
    // A searching session's equality off such a variable cannot be answered
    // from the blind index — which needs a node it knows — and is refused,
    // never evaluated over nulls into an empty answer.
    out.extend(escaped(
        &g,
        &support,
        &[(
            "UNWIND",
            "MATCH (n:P) WITH collect(n) AS ns UNWIND ns AS m WITH m WHERE m.email = 'ann@example.com' RETURN m.name".into(),
        )],
        named,
    ));
    assert!(out.is_empty(), "an encrypted property was read as missing:\n{}", out.join("\n"));
    assert!(
        ok(&g, &grants(&["salary"], &[]), "MATCH (n:P) WHERE n.copy IS NOT NULL RETURN n").is_empty(),
        "no refused FOREACH copied a salary read as missing"
    );

    // The control: a variable that provably holds no entity — a map, or a
    // row of a parameter — reads its own entries, encrypted names included.
    let rows = Value::List(
        vec![Value::Map([("name".to_string(), s("dan")), ("salary".to_string(), Value::Int(90))].into_iter().collect())].into(),
    );
    as_session(&g, &none, "UNWIND $rows AS row CREATE (:P {name: row.name, salary: row.salary})", [("rows".to_string(), rows)].into())
        .expect("a writer without DECRYPT ingests rows of a parameter");
    assert_eq!(ok(&g, &none, "WITH {salary: 5} AS m RETURN m.salary"), vec![vec![Value::Int(5)]]);
    assert_eq!(
        ok(&g, &grants(&["salary"], &[]), "MATCH (n:P {name: 'dan'}) RETURN n.salary"),
        vec![vec![Value::Int(90)]],
        "and the row's salary was written, encrypted, as given"
    );
}

/// A `SEARCH` without `DECRYPT` looks up at most 64 values in one statement,
/// whether one `IN` list names them, several lookups do, or nested statements
/// do on its behalf: each value is a membership test against the column, and
/// an unbounded list is a dictionary attack in one statement (the security
/// review's W-R7). A list compared by `=` is one value, not a membership.
#[test]
fn a_search_in_list_is_bounded() {
    let (g, _, _) = graph(&[("email", Mode::Searchable)]);
    let w = grants(&[], &[]);
    ok(&g, &w, "UNWIND range(0, 69) AS i CREATE (:P {i: i, email: 'u' + toString(i) + '@example.com'})");
    let support = grants(&[], &["email"]);
    let emails = |from: i64, n: i64| Value::List((from..from + n).map(|i| s(&format!("u{i}@example.com"))).collect::<Vec<_>>().into());
    let run = |q: &str, p: &[(&str, Value)]| as_session(&g, &support, q, p.iter().map(|(k, v)| (k.to_string(), v.clone())).collect());
    let bounded = |e: &RunError| matches!(e, RunError::Forbidden(m) if m.contains("`email`") && m.contains("64"));

    let at = run("MATCH (n:P) WHERE n.email IN $l RETURN count(n)", &[("l", emails(0, 64))]).expect("64 values are looked up");
    assert_eq!(at.rows, vec![vec![Value::Int(64)]]);
    let mut out = Vec::new();
    for (what, r) in [
        ("an IN list of 65", run("MATCH (n:P) WHERE n.email IN $l RETURN count(n)", &[("l", emails(0, 65))])),
        (
            "two lists of 40",
            run(
                "MATCH (n:P) WHERE n.email IN $a MATCH (m:P) WHERE m.email IN $b RETURN count(*)",
                &[("a", emails(0, 40)), ("b", emails(30, 40))],
            ),
        ),
        (
            "65 nested statements of one",
            run(
                &format!(
                    "UNWIND range(0, 64) AS i CALL engram.snapshot.run('eg:{}', 'MATCH (n:P {{email: $e}}) RETURN n.i AS i', \
                     {{e: 'u' + toString(i) + '@example.com'}}) YIELD value RETURN count(value)",
                    g.commit_point()
                ),
                &[],
            ),
        ),
    ] {
        match r {
            Err(e) if bounded(&e) => {}
            other => out.push(format!("{what}: {other:?}")),
        }
    }
    assert!(out.is_empty(), "a SEARCH looked up more than 64 values:\n{}", out.join("\n"));
    // A list compared by `=` is one value: no email equals a list.
    let pair = run("MATCH (n:P {email: $l}) RETURN count(n)", &[("l", emails(0, 2))]).expect("an equality");
    assert_eq!(pair.rows, vec![vec![Value::Int(0)]], "an equality with a list is not a membership of its items");
    let pair = run("MATCH (n:P) WHERE n.email = $l RETURN count(n)", &[("l", emails(0, 2))]).expect("an equality");
    assert_eq!(pair.rows, vec![vec![Value::Int(0)]]);
    // A DECRYPT session compares values it can read, and is not bounded.
    let all = as_session(
        &g,
        &grants(&["email"], &["email"]),
        "MATCH (n:P) WHERE n.email IN $l RETURN count(n)",
        [("l".to_string(), emails(0, 70))].into(),
    )
    .expect("a DECRYPT session's IN");
    assert_eq!(all.rows, vec![vec![Value::Int(70)]]);
}

/// The positive controls: what an encrypted column answers, it still answers
/// through every carrier — projection of a computed value, `IS NULL`, an
/// equality on a SEARCHABLE column (looked up for a searching session,
/// compared for a decrypting one), and a write back into the column.
#[test]
fn what_an_encrypted_column_answers_it_still_answers_through_every_carrier() {
    let g = people();
    let pay = grants(&["salary", "email"], &["email"]);
    let pt = g.commit_point();
    let by_name = |rows: &[(&str, i64)]| rows.iter().map(|(n, v)| vec![s(n), Value::Int(*v)]).collect::<Vec<_>>();
    for (q, want) in [
        ("MATCH (n:P) RETURN n.name, n.salary * 2 AS d ORDER BY n.name", by_name(&[("ann", 200), ("bob", 500), ("cat", 350)])),
        ("MATCH (n:P) WITH n, n.salary AS s RETURN n.name, s ORDER BY n.name", by_name(&[("ann", 100), ("bob", 250), ("cat", 175)])),
        (
            "MATCH (n:P) WITH n ORDER BY n.name WITH collect(n.name) AS ns, collect(n.salary) AS ss \
             UNWIND range(0, 2) AS i RETURN ns[i], ss[i]",
            by_name(&[("ann", 100), ("bob", 250), ("cat", 175)]),
        ),
        (
            "MATCH (n:P) RETURN n.name, [x IN [n.salary] | x + 1][0] AS s ORDER BY n.name",
            by_name(&[("ann", 101), ("bob", 251), ("cat", 176)]),
        ),
        (
            "MATCH (n:P) CALL { WITH n RETURN n.salary AS s } RETURN n.name, s ORDER BY n.name",
            by_name(&[("ann", 100), ("bob", 250), ("cat", 175)]),
        ),
    ] {
        assert_eq!(ok(&g, &pay, q), want, "{q}");
    }
    let q = format!("CALL engram.snapshot.run('eg:{pt}', 'MATCH (n:P) RETURN sum(n.salary) AS t') YIELD value RETURN value.t");
    assert_eq!(ok(&g, &pay, &q), vec![vec![Value::Int(525)]], "a YIELD carries a decrypted total");
    // IS NULL, through an alias, and its function form.
    assert_eq!(ok(&g, &pay, "MATCH (n:P) WITH n.salary AS s WHERE s IS NULL RETURN count(*)"), vec![vec![Value::Int(0)]]);
    assert_eq!(ok(&g, &pay, "MATCH (n:P) WHERE exists(n.salary) RETURN count(n)"), vec![vec![Value::Int(3)]]);
    // Equality on a SEARCHABLE column through an expression, for DECRYPT;
    // grouping on it, and DISTINCT.
    assert_eq!(ok(&g, &pay, "MATCH (n:P) WHERE toUpper(n.email) = 'BOB@EXAMPLE.COM' RETURN n.name"), vec![vec![s("bob")]]);
    assert_eq!(ok(&g, &pay, "MATCH (n:P) RETURN DISTINCT toLower(n.email) AS e").len(), 3);
    assert_eq!(ok(&g, &pay, "MATCH (n:P) RETURN n.email AS e, count(*) AS c").len(), 3);
    // For a searching session, an equality looked up from the blind index.
    let support = grants(&[], &["email"]);
    assert_eq!(ok(&g, &support, "MATCH (n:P {email: 'cat@example.com'}) RETURN n.name"), vec![vec![s("cat")]]);
    assert_eq!(
        ok(&g, &support, "MATCH (n:P) WHERE n.email IN ['ann@example.com', 'bob@example.com'] RETURN n.name ORDER BY n.name"),
        vec![vec![s("ann")], vec![s("bob")]]
    );
    // What such an equality answers is a SEARCH's answer, for either session:
    // the rows it keeps may be counted and the count ordered, and a
    // subquery's answer to one used as a filter.
    let two = "MATCH (n:P) WHERE n.email IN ['ann@example.com', 'bob@example.com'] WITH n.name AS nm, count(*) AS c \
               RETURN nm ORDER BY c, nm";
    for gr in [&support, &pay] {
        assert_eq!(ok(&g, gr, two), vec![vec![s("ann")], vec![s("bob")]], "{gr:?}");
        assert_eq!(
            ok(&g, gr, "MATCH (n:P) WHERE EXISTS { MATCH (m:P) WHERE m.email = 'ann@example.com' } RETURN count(n)"),
            vec![vec![Value::Int(3)]],
            "{gr:?}"
        );
    }
    // Presence, through IS NULL, exists() and count(), orders and counts.
    assert_eq!(
        ok(&g, &pay, "MATCH (n:P) RETURN n.name, exists(n.salary) AS has ORDER BY has, n.name"),
        vec![vec![s("ann"), Value::Bool(true)], vec![s("bob"), Value::Bool(true)], vec![s("cat"), Value::Bool(true)]]
    );
    assert_eq!(
        ok(&g, &pay, "MATCH (n:P) WITH count(n.salary) AS c, count(n.email) AS e RETURN c + e AS t ORDER BY t"),
        vec![vec![Value::Int(6)]]
    );
    // A write back into the column through a FOREACH.
    ok(&g, &pay, "MATCH (n:P {name: 'ann'}) FOREACH (s IN [n.salary] | SET n.salary = s + 1)");
    assert_eq!(ok(&g, &pay, "MATCH (n:P {name: 'ann'}) RETURN n.salary"), vec![vec![Value::Int(101)]]);
}

/// A term, trigram, range or composite index whose build an `ENCRYPT` of a
/// property it holds lands in is not kept (the R3 review of NEW-7). The build
/// looked and saw the property in the clear; the `ENCRYPT` installed and
/// dropped every cache over the property before the build took its slot, so
/// no drop saw that slot, and the build filled it with the property's values
/// read in the clear. It answers the work that asked for it, and no later
/// statement answers from it.
#[test]
fn a_term_trigram_or_range_index_built_across_an_encrypt_is_not_kept() {
    const NOT_KEPT: &str = "columns.retrieval structures built across an ENCRYPT of a property they hold not kept";
    #[derive(Clone, Copy)]
    enum Build {
        Warm,
        Range,
        Composite,
    }
    let mut out = Vec::new();
    for (what, declared, prop, build, not_kept) in [
        ("a fulltext index", Some("CREATE FULLTEXT INDEX notes FOR (n:Doc) ON EACH [n.note]"), "note", Build::Warm, 1),
        ("a trigram index", Some("CREATE TRIGRAM INDEX tri FOR (n:Doc) ON (n.note)"), "note", Build::Warm, 1),
        ("a range index", None, "rank", Build::Range, 1),
        // The look is its first component's: that component, and the
        // composite derived from it, are each not kept.
        ("a composite index", None, "code", Build::Composite, 2),
    ] {
        let (g, st, _) = graph(&[]);
        ok(
            &g,
            &grants(&[], &[]),
            "UNWIND range(1, 40) AS i CREATE (:Doc {note: 'note ' + toString(i), rank: i % 7, code: 'c' + toString(i % 5), kind: 'k' + toString(i % 3)})",
        );
        if let Some(q) = declared {
            let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
            engram_graph::run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
        }
        let keys = ring(&g, &st);
        let landed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (p, flag) = (prop.to_string(), Arc::clone(&landed));
        engram_graph::set_index_build_race_hook_for_test(Some(Box::new(move |g: &Graph| {
            let mut cat = g.column_catalog();
            let k = keys.create_column_key(Realm(7), 1).expect("column key");
            cat.columns.insert(p, ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active });
            g.set_columns(cat).expect("encrypt");
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        })));
        let (served, t) = engram_observe::with_trace(|| match build {
            Build::Warm => {
                let _ = g.warm();
                true
            }
            Build::Range => g.ensure_range_index_for_test("rank", Some("Doc")).is_some(),
            Build::Composite => matches!(
                g.index_probe_composite("Doc", &["code".into(), "kind".into()], &[s("c1"), s("k1")], None),
                Ok(Some(_))
            ),
        });
        engram_graph::set_index_build_race_hook_for_test(None);
        assert!(landed.load(std::sync::atomic::Ordering::SeqCst), "{what}: the control: the ENCRYPT landed in the build");
        if !served {
            out.push(format!("{what}: the build did not answer the work that asked for it"));
        }
        let kept = g.index_snapshots_over_for_test(prop);
        if kept != 0 {
            out.push(format!("{what}: {kept} cache slot(s) over `{prop}` hold a snapshot built across its ENCRYPT"));
        }
        let counted = t.counters().get(NOT_KEPT).copied().unwrap_or(0);
        if counted != not_kept {
            out.push(format!("{what}: {counted} build(s) counted not kept, where {not_kept} were built across the ENCRYPT"));
        }
    }
    assert!(out.is_empty(), "an index built across an ENCRYPT was kept:\n{}", out.join("\n"));
}

/// The range case of the test above, for an index the store holds on disk
/// (index-at-seal), which the build serves without a scan. An `ENCRYPT` that
/// drops the property's slots before the build takes its slot, and forgets
/// the persisted index after the store has handed it over, leaves that slot
/// to be filled with the index of the property's values in the clear. It
/// answers the work that asked for it, and is not kept.
#[test]
fn a_range_index_served_from_disk_across_an_encrypt_is_not_kept() {
    const NOT_KEPT: &str = "columns.retrieval structures built across an ENCRYPT of a property they hold not kept";
    let dir = std::env::temp_dir().join(format!("engram-col-disk-race-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let (g, st, _) = graph(&[]);
    ok(&g, &grants(&[], &[]), "UNWIND range(1, 40) AS i CREATE (:Doc {rank: i % 7})");
    st.seal();
    let _ = st.into_paged(&dir, 1 << 20).expect("into paged");
    assert_eq!(g.persist_indexes(&dir, &["rank"]).expect("persist"), 1, "the premise: the index is on disk");
    let keys = ring(&g, &st);
    drop((g, st));
    let (st, _cache) =
        Store::open_paged_dir_with(&dir, 1 << 20, Some(AtRest::new(Arc::clone(&keys), Arc::new(|| 1)))).expect("reopen");
    let g = Graph::new(st, Realm(7), Namespace(1));

    let landed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&landed);
    // An ENCRYPT at the build's look forgets the persisted index with the
    // property's other caches, and the build scans instead (the test above):
    // the step there sets the ENCRYPT for the next point, once the store has
    // handed the index over.
    engram_graph::set_index_build_race_hook_for_test(Some(Box::new(move |_: &Graph| {
        engram_graph::set_index_build_race_hook_for_test(Some(Box::new(move |g: &Graph| {
            let mut cat = g.column_catalog();
            let k = keys.create_column_key(Realm(7), 1).expect("column key");
            cat.columns
                .insert("rank".into(), ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active });
            g.set_columns(cat).expect("encrypt");
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        })));
    })));
    let (served, t) = engram_observe::with_trace(|| g.ensure_range_index_for_test("rank", Some("Doc")));
    engram_graph::set_index_build_race_hook_for_test(None);
    let c = t.counters();
    let count = |k: &str| c.get(k).copied().unwrap_or(0);
    assert!(landed.load(std::sync::atomic::Ordering::SeqCst), "the control: the ENCRYPT landed in the build: {c:?}");
    assert_eq!(
        count("graph.range index served from disk") + count("graph.range index served from disk, restricted to the label"),
        1,
        "the control: the index was served from disk: {c:?}"
    );
    assert_eq!(count("graph.range index builds"), 0, "the control: nothing was scanned: {c:?}");
    assert!(served.is_some(), "the build did not answer the work that asked for it");
    assert_eq!(g.index_snapshots_over_for_test("rank"), 0, "a slot over `rank` holds the index served across its ENCRYPT");
    assert_eq!(count(NOT_KEPT), 1, "the index served across the ENCRYPT was not counted not kept: {c:?}");
    drop(g);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A property column gathered before an `ENCRYPT` of its property and filed
/// after it is not kept (the R3 review of NEW-7). The keeping looked and saw
/// the property in the clear; the `ENCRYPT` installed and dropped every
/// cached column of the property before the keeping took the cache's lock,
/// so no drop saw the column it then filed: the property's values, read in
/// the clear, kept for every later statement that reads the column aligned
/// to its label.
#[test]
fn a_property_column_gathered_across_an_encrypt_is_not_kept() {
    const NOT_KEPT: &str = "columns.retrieval structures built across an ENCRYPT of a property they hold not kept";
    let (g, st, _) = graph(&[]);
    ok(&g, &grants(&[], &[]), "UNWIND range(1, 40) AS i CREATE (:Doc {rank: i % 7, kind: 'k' + toString(i % 3)})");
    let column = |p: &str| [("Doc".to_string(), p.to_string(), false)];
    let cached = |p: &str| g.cached_prop_columns().iter().filter(|(_, q, _)| q == p).count();
    // The control: with nothing landing in it, the keeping keeps.
    assert_eq!(g.warm_prop_columns(&column("kind")), 1, "the control: a column is kept");
    assert_eq!(cached("kind"), 1, "the control: a column is kept");

    let keys = ring(&g, &st);
    let landed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&landed);
    engram_graph::set_index_build_race_hook_for_test(Some(Box::new(move |g: &Graph| {
        let mut cat = g.column_catalog();
        let k = keys.create_column_key(Realm(7), 1).expect("column key");
        cat.columns
            .insert("rank".into(), ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active });
        g.set_columns(cat).expect("encrypt");
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
    })));
    let (kept, t) = engram_observe::with_trace(|| g.warm_prop_columns(&column("rank")));
    engram_graph::set_index_build_race_hook_for_test(None);
    let c = t.counters();
    assert!(landed.load(std::sync::atomic::Ordering::SeqCst), "the control: the ENCRYPT landed in the keeping: {c:?}");
    let mut out = Vec::new();
    if kept != 0 || cached("rank") != 0 {
        out.push(format!("{kept} column(s) of `rank` kept, {} cached", cached("rank")));
    }
    let counted = c.get(NOT_KEPT).copied().unwrap_or(0);
    if counted != 1 {
        out.push(format!("{counted} keeping(s) counted not kept, where one was read across the ENCRYPT"));
    }
    assert!(out.is_empty(), "a column read across an ENCRYPT was kept: {out:?}: {c:?}");
    assert_eq!(cached("kind"), 1, "the other property's column stays");
}

/// A directory for one test, removed when it ends.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "engram-encrypt-purge-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Scratch(d)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The key ring both layouts' stores seal under, kept across a reopen.
fn file_ring() -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

/// Graph 7/1's catalogue: `salary` encrypted under the graph's first column
/// key, in `state`.
fn salary_catalogue(state: ColumnPhase) -> ColumnCatalog {
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "salary".into(),
        ColumnDef {
            mode: Mode::Randomized,
            keys: vec![KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(engram_crypto::COLUMN_EPOCHS.start))],
            audit_reads: false,
            state,
        },
    );
    cat
}

/// Graph 7/1 over `store`, `n` nodes `(:P {name, salary})` written in the
/// clear and `salary` then installed encrypted, its backfill not yet run;
/// and the timestamp the plaintext values were readable at.
fn written_then_encrypted(store: &Store, ring: &KeyRing, n: usize) -> (Graph, u64) {
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    for i in 0..n {
        let props = [
            ("name".to_string(), s(&format!("p{i}"))),
            ("salary".to_string(), s(&format!("plainsalary-{i}"))),
        ]
        .into_iter()
        .collect();
        g.create_node(&["P".to_string()], &props).expect("a node");
    }
    let before = store.now_ts();
    let k = ring.create_column_key_in(Realm(7), Namespace(1), None, 1).expect("column key");
    assert_eq!(k.epoch.0, engram_crypto::COLUMN_EPOCHS.start, "the fixture: the graph's first column key");
    g.set_columns(salary_catalogue(ColumnPhase::Pending)).expect("columns");
    (g, before)
}

/// The node records of graph 7/1 a reader of `store` finds at `ts` holding a
/// plaintext salary.
fn plaintext_at(store: &Store, ts: u64) -> usize {
    let prefix = engram_key::KeyPrefix {
        realm: Realm(7),
        namespace: Namespace(1),
        kind: engram_key::Kind::NODE,
        partition: engram_key::Partition(0),
    };
    store
        .scan_body_prefix(&prefix, b"")
        .into_iter()
        .filter_map(|(body, _)| store.get_at(&prefix, &body, ts))
        .filter(|v| v.windows(12).any(|w| w == b"plainsalary-"))
        .count()
}

/// How many of graph `g`'s salaries a `DECRYPT` session reads.
fn salaries_read(g: &Graph) -> Vec<Vec<Value>> {
    ok(g, &grants(&["salary"], &[]), "MATCH (n:P) WHERE n.salary IS NOT NULL RETURN count(n)")
}

/// `ALTER PROPERTY … ENCRYPT` of a populated property asks for the history
/// purge a column's shred asks for (remediation plan L-817), recorded as owed
/// beside the log before its rewrite commits: run as the server's
/// maintenance runs it, the purge leaves no version of the property's old
/// plaintext values in a data directory's log, which is never checkpointed,
/// or in a paged directory's segments — a store reopened from either finds
/// none at a timestamp before the `ENCRYPT` — while every value opens,
/// encrypted, to a session holding `DECRYPT`. A stop between two of the
/// rewrite's batches leaves the purge owed for the next start.
#[test]
fn after_encrypt_of_a_populated_property_no_plaintext_version_of_its_old_values_remains() {
    const N: usize = 300;

    // A data directory's log: one file, its whole history.
    {
        let d = Scratch::new("log");
        let wal = d.0.join("engram.wal");
        let ring = file_ring();
        let store = Store::open_wal_with(&wal, Some(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)))).expect("open");
        let (g, before) = written_then_encrypted(&store, &ring, N);
        assert_eq!(plaintext_at(&store, before), N, "the control: the old values are there to purge");
        assert_eq!(g.encrypt_existing("salary").expect("the backfill").rewritten, N as u64);
        assert!(store.take_history_purge(), "ENCRYPT of a populated property asked for no history purge");
        let pass = store.history_purge_pass();
        // The server's maintenance pass, as it serves a purge over a data
        // directory: the tail sealed, every segment compacted, then the log
        // rewritten.
        store.seal();
        store.compact_all();
        store.purge_log_history().expect("the log's rewrite");
        store.history_purge_done(pass);
        assert_eq!(salaries_read(&g), vec![vec![Value::Int(N as i64)]], "every value opens, encrypted");
        drop(g);
        drop(store);
        let reopened = Store::open_wal_with(&wal, Some(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)))).expect("reopen");
        assert_eq!(plaintext_at(&reopened, before), 0, "the log still holds the old plaintext values");
        let g = Graph::new(reopened, Realm(7), Namespace(1));
        g.set_columns(salary_catalogue(ColumnPhase::Active)).expect("columns");
        assert_eq!(salaries_read(&g), vec![vec![Value::Int(N as i64)]], "every value opens after the reopen");
    }

    // A paged directory: its segments, with its log beside them.
    {
        let d = Scratch::new("paged");
        let ring = file_ring();
        let ar = AtRest::new(Arc::clone(&ring), Arc::new(|| 1));
        let wal = d.0.join("engram.wal");
        let (store, cache) = Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &wal, Some(Arc::clone(&ar))).expect("open paged");
        let (g, before) = written_then_encrypted(&store, &ring, N);
        store.seal();
        let (_, upto) = store.spill_sealed_into_reporting(&d.0, &cache).expect("spill");
        store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
        assert_eq!(plaintext_at(&store, before), N, "the control: the old values are in the segments");
        g.encrypt_existing("salary").expect("the backfill");
        assert!(store.take_history_purge(), "ENCRYPT of a populated property asked for no history purge");
        let pass = store.history_purge_pass();
        // As the server serves a purge over a paged directory: a seal, a
        // spill and a checkpoint of the log, then every segment rewritten.
        store.seal();
        let (_, upto) = store.spill_sealed_into_reporting(&d.0, &cache).expect("spill");
        store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
        store.compact_paged_purging(&d.0, &cache, None).expect("the purge");
        store.history_purge_done(pass);
        assert_eq!(salaries_read(&g), vec![vec![Value::Int(N as i64)]], "every value opens, encrypted");
        drop(g);
        drop(store);
        drop(cache);
        let (reopened, _) = Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &wal, Some(ar)).expect("reopen");
        assert_eq!(plaintext_at(&reopened, before), 0, "a segment still holds the old plaintext values");
    }

    // A stop between two of the rewrite's batches leaves the purge owed,
    // beside the log, for the next start to ask again.
    {
        let d = Scratch::new("stop");
        let wal = d.0.join("engram.wal");
        let ring = file_ring();
        let store = Store::open_wal_with(&wal, Some(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)))).expect("open");
        let (g, _) = written_then_encrypted(&store, &ring, N);
        let stopped = engram_observe::with_crash_at("columns.between_backfilled_rows", || g.encrypt_existing("salary"));
        assert!(stopped.is_err(), "the control: the rewrite stopped after a batch committed");
        assert!(
            engram_store::history_purge_record(&wal).exists(),
            "an ENCRYPT stopped after a batch of its rewrite committed left no purge owed"
        );
    }
}

/// What a purge pass run while a walk stood between its windows left.
#[derive(Debug, Default)]
struct HeldPass {
    /// Whether the pass's end said it served the purge.
    done: Option<bool>,
    /// Whether the record that a purge is owed was still beside the log.
    recorded: bool,
    /// How many of the old plaintext values a reader at the ENCRYPT's start
    /// still found.
    plaintext: usize,
}

/// The purge pass the server runs, over a data directory or a paged one: the
/// tail sealed, every segment compacted (for a paged directory, after a
/// spill and a checkpoint of the log), the log rewritten; and whether its
/// end said it served the purge.
fn purge_pass(store: &Store, paged: Option<&(std::path::PathBuf, Arc<engram_store::paged::BlockCache>)>) -> bool {
    let pass = store.history_purge_pass();
    store.seal();
    match paged {
        None => {
            store.compact_all();
            store.purge_log_history().expect("the log's rewrite");
        }
        Some((dir, cache)) => {
            let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
            if let Some(upto) = upto {
                store.checkpoint_wal(upto).expect("checkpoint");
            }
            store.compact_paged_purging(dir, cache, None).expect("the purge");
        }
    }
    store.history_purge_done(pass)
}

/// AN ENCRYPT'S PURGE HELD BELOW ITS CUT BY A WALK'S PIN STAYS OWED UNTIL
/// THE WALK ENDS (the review of ledgers L-2095 and L-2102). A span walk pins
/// its point for as long as it runs, and a purge's compaction retires
/// against the oldest pin: a walk that began before an `ENCRYPT`'s backfill
/// and stands between its windows while the purge's pass runs keeps each
/// row's old plaintext as the newest version at or below its point. The pass
/// was recorded as done all the same, its record beside the log removed,
/// and on a paged directory nothing but a later purge rewrites the base, so
/// the plaintext stayed in the files. Now the pass's end finds its
/// compaction held below the purge's cut, says so, and leaves the purge
/// owed and asked; once the walk has ended the next pass takes the plaintext
/// out of the files. Over a data directory's log and over a paged
/// directory's segments.
#[test]
fn an_encrypts_purge_held_below_its_cut_by_a_walks_pin_stays_owed_until_the_walk_ends() {
    const N: usize = 300;
    let nodes = engram_key::KeyPrefix {
        realm: Realm(7),
        namespace: Namespace(1),
        kind: engram_key::Kind::NODE,
        partition: engram_key::Partition(0),
    };
    for paged in [false, true] {
        let d = Scratch::new(if paged { "pinned-paged" } else { "pinned-log" });
        let wal = d.0.join("engram.wal");
        let ring = file_ring();
        let ar = AtRest::new(Arc::clone(&ring), Arc::new(|| 1));
        let (store, dir) = if paged {
            let (store, cache) =
                Store::open_paged_dir_with_wal_with(&d.0, 1 << 20, &wal, Some(Arc::clone(&ar))).expect("open paged");
            (store, Some((d.0.clone(), cache)))
        } else {
            (Store::open_wal_with(&wal, Some(Arc::clone(&ar))).expect("open"), None)
        };
        let (g, before) = written_then_encrypted(&store, &ring, N);
        if let Some((dir, cache)) = dir.as_ref() {
            // The old values in the paged base, and rows in the tail beside
            // it, so a walk reads its span a window at a time.
            store.seal();
            let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
            store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
            for i in 0..40 {
                let props = [("name".to_string(), s(&format!("q{i}")))].into_iter().collect();
                g.create_node(&["Q".to_string()], &props).expect("a node in the tail");
            }
        }
        assert_eq!(plaintext_at(&store, before), N, "the control: the old values are there to purge");
        store.set_span_window_blocks(1);
        store.set_tail_copyout_cap(4);
        // At the walk's first window edge: the ENCRYPT's backfill, and the
        // purge's pass, as the maintenance thread runs it.
        let held = Arc::new(std::sync::Mutex::new(HeldPass::default()));
        let edges = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (hooked, h, e, backfilled, dir_h, wal_h) =
            (store.clone(), Arc::clone(&held), Arc::clone(&edges), Arc::new(g), dir.clone(), wal.clone());
        let g = Arc::clone(&backfilled);
        store.set_span_window_hook(Some(Arc::new(move || {
            if e.fetch_add(1, std::sync::atomic::Ordering::SeqCst) != 0 {
                return;
            }
            assert_eq!(backfilled.encrypt_existing("salary").expect("the backfill").rewritten, N as u64);
            assert!(hooked.take_history_purge(), "ENCRYPT of a populated property asked for no history purge");
            let done = purge_pass(&hooked, dir_h.as_ref());
            let mut held = h.lock().unwrap_or_else(|e| e.into_inner());
            held.done = Some(done);
            held.recorded = engram_store::history_purge_record(&wal_h).exists();
            held.plaintext = plaintext_at(&hooked, before);
        })));
        // The walk, pinned at its point before the backfill.
        let at = store.now_ts();
        let mut walked = 0usize;
        store.for_each_span(&nodes, &[], at, &mut |_, _| {
            walked += 1;
            true
        });
        store.set_span_window_hook(None);
        let arm = if paged { "a paged directory" } else { "a data directory" };
        assert!(edges.load(std::sync::atomic::Ordering::SeqCst) > 0, "the premise: the walk crossed a window's edge");
        assert!(walked >= N, "the premise: the walk read the partition at its point, {walked} rows");
        let held = std::mem::take(&mut *held.lock().unwrap_or_else(|e| e.into_inner()));
        assert_eq!(
            held.plaintext, N,
            "the premise: a pass while the walk stood pinned before the backfill kept the old values ({arm})"
        );
        assert!(
            held.recorded,
            "the purge's pass, held below its cut by a walk's pin, was recorded as done over {arm}: its record \
             beside the log is gone while the old plaintext values are still in the files"
        );
        assert_eq!(held.done, Some(false), "the pass held below its cut said it served the purge ({arm})");
        // The walk has ended: the purge is still asked, and the next pass
        // takes the plaintext out of the files.
        assert!(store.take_history_purge(), "the purge a pin held was not asked again ({arm})");
        assert!(purge_pass(&store, dir.as_ref()), "the pass after the walk did not serve the purge ({arm})");
        assert!(!engram_store::history_purge_record(&wal).exists(), "the purge was left owed once served ({arm})");
        assert_eq!(plaintext_at(&store, before), 0, "the old plaintext values are still in the files ({arm})");
        assert_eq!(salaries_read(&g), vec![vec![Value::Int(N as i64)]], "every value opens, encrypted ({arm})");
        drop(g);
        drop(store);
        let reopened = match dir {
            Some((dir, cache)) => {
                drop(cache);
                Store::open_paged_dir_with_wal_with(&dir, 1 << 20, &wal, Some(ar)).expect("reopen").0
            }
            None => Store::open_wal_with(&wal, Some(ar)).expect("reopen"),
        };
        assert_eq!(plaintext_at(&reopened, before), 0, "the reopened store holds the old plaintext values ({arm})");
    }
}

/// A ring over the key table at `path`, under the keystore's custodian with a
/// root of its own, kept across the table's reopening.
fn ring_over_table(path: &std::path::Path) -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [9; 32])], rng.clone())),
        Arc::new(engram_keystore::FileKeyTable::open(path).expect("the key table")),
        rng,
        KeyRingConfig::default(),
    ))
}

/// A key table put back from an older copy keeps what it lost apart from
/// what it never held (remediation plan L-1406): the table records what a
/// restore lost. A column generation made after the copy was taken is lost —
/// what was sealed under it reads as absent, and a write under it is refused
/// by name as lost — while a generation the catalogue names and the table
/// never held at all, which points to a catalogue altered or damaged, refuses
/// the statement that needs it at the statement's start, by name.
#[test]
fn after_a_restore_a_generation_never_made_is_refused_by_name_and_a_lost_one_reads_as_absent() {
    let d = Scratch::new("lost");
    let path = d.0.join("keys.tbl");
    let backup = d.0.join("keys.tbl.backup");
    let lost = {
        let r = ring_over_table(&path);
        r.provision(Realm(7), 1).expect("tenant key");
        r.create_column_key_in(Realm(7), Namespace(1), None, 1).expect("a column key the copy holds");
        std::fs::copy(&path, &backup).expect("the copy");
        r.create_column_key_in(Realm(7), Namespace(1), None, 2).expect("a column key made after the copy")
    };
    std::fs::copy(&backup, &path).expect("the table put back, its ledger kept");
    let r = ring_over_table(&path);
    r.settle_restore(3).expect("the restore settled");
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&r), Arc::new(|| 4)));
    let g = Graph::new(store, Realm(7), Namespace(1));
    let never = KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(lost.epoch.0 + 500));
    let mut cat = ColumnCatalog::default();
    for (property, key) in [("ssn", lost), ("pin", never)] {
        cat.columns.insert(
            property.into(),
            ColumnDef {
                mode: Mode::Randomized,
                keys: vec![key],
                audit_reads: false,
                state: ColumnPhase::Active,
            },
        );
    }
    g.set_columns(cat).expect("columns");
    let w = grants(&[], &[]);
    ok(&g, &w, "CREATE (:R {name: 'cy'})");

    // The generation the restore lost reads as absent, and a write under it
    // is refused by name as lost.
    let ssn = grants(&["ssn"], &[]);
    if let Err(e) = g.with_columns(&ssn, || ()) {
        panic!("a column generation the restore lost refused the statement as {e:?}, not reading as absent");
    }
    assert_eq!(ok(&g, &ssn, "MATCH (n:R) RETURN n.name, n.ssn"), vec![vec![s("cy"), Value::Null]]);
    match refused(&g, &w, "CREATE (:R {name: 'di', ssn: 1})") {
        RunError::Graph(engram_graph::GraphError::SchemaConflict(m)) => {
            assert!(m.contains("`ssn`") && m.contains("lost"), "refused by name: {m}")
        }
        other => panic!("a write under a generation the restore lost was refused as {other:?}, not by name"),
    }

    // The generation never made refuses the statement that needs it, by name,
    // at its start.
    let pin = grants(&["pin"], &[]);
    match g.with_columns(&pin, || ()) {
        Err(engram_graph::GraphError::SchemaConflict(m)) => {
            assert!(m.contains("never made"), "refused, but not by name: {m}")
        }
        Err(e) => panic!("a generation never made was refused as {e:?}, not by name"),
        Ok(_) => panic!("a statement needing a column generation the key table never held was not refused"),
    }
}

/// Rewrite the key-table file at `at`, of format `now`, as a build of format
/// `then` wrote it: the same bytes without what the newer format adds,
/// `tail`, at the end — checked to be there first.
fn as_an_earlier_build_wrote_it(at: &std::path::Path, now: u8, then: u8, tail: &[u8]) {
    let mut b = std::fs::read(at).expect("read");
    assert_eq!(b[8], now, "{} is not at this build's format", at.display());
    assert!(b.ends_with(tail), "{} does not end in what format {now} adds: {:?}", at.display(), &b[b.len().saturating_sub(tail.len())..]);
    b[8] = then;
    b.truncate(b.len() - tail.len());
    std::fs::write(at, b).expect("write the earlier format");
}

/// A catalogue of graph 7/1 naming `key` for property `ssn`, active.
fn ssn_under(key: KeyId) -> ColumnCatalog {
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "ssn".into(),
        ColumnDef {
            mode: Mode::Randomized,
            keys: vec![key],
            audit_reads: false,
            state: ColumnPhase::Active,
        },
    );
    cat
}

/// A column generation an earlier build's restore lost still reads as absent
/// once this build opens the key table (the review of remediation plan
/// L-1406): a table of format 7 recorded nothing of what a restore lost, and
/// a ledger of format 5 kept no column generation. Told nothing, the table
/// takes a generation it holds no row of for one a restore may have lost —
/// as every build before took it — never for one never made, which would
/// refuse every statement of a session reading the property, with no remedy.
/// Two ways in: a table an earlier build found restored and settled, its
/// fences closed for good; and a table put back alone beside a ledger of
/// format 5.
#[test]
fn a_generation_an_earlier_builds_restore_lost_still_reads_as_absent() {
    let reads_as_absent = |r: Arc<KeyRing>, lost: KeyId| {
        let g = Graph::new(Store::with_at_rest(AtRest::new(r, Arc::new(|| 4))), Realm(7), Namespace(1));
        g.set_columns(ssn_under(lost)).expect("columns");
        ok(&g, &grants(&[], &[]), "CREATE (:R {name: 'cy'})");
        let ssn = grants(&["ssn"], &[]);
        if let Err(e) = g.with_columns(&ssn, || ()) {
            panic!("a generation an earlier build's restore lost refused the statement as {e:?}, not reading as absent");
        }
        assert_eq!(ok(&g, &ssn, "MATCH (n:R) RETURN n.name, n.ssn"), vec![vec![s("cy"), Value::Null]]);
    };
    let tail = |parts: &[u32], flag: Option<u8>| -> Vec<u8> {
        let mut b: Vec<u8> = parts.iter().flat_map(|p| p.to_be_bytes()).collect();
        b.extend(flag);
        b
    };

    // Found restored and settled by an earlier build: the table of format
    // 7, its fences closed, beside a ledger of format 5.
    let d = Scratch::new("lost-upgrade");
    let (path, backup) = (d.0.join("keys.tbl"), d.0.join("keys.tbl.backup"));
    let (kept, lost) = {
        let r = ring_over_table(&path);
        r.provision(Realm(7), 1).expect("tenant key");
        let kept = r.create_column_key_in(Realm(7), Namespace(1), None, 1).expect("a column key the copy holds");
        std::fs::copy(&path, &backup).expect("the copy");
        (kept, r.create_column_key_in(Realm(7), Namespace(1), None, 2).expect("a column key made after the copy"))
    };
    std::fs::copy(&backup, &path).expect("the table put back, its ledger kept");
    ring_over_table(&path).settle_restore(3).expect("the restore settled");
    // A change is appended after the table and its ledger (L-1777); the
    // next open writes both whole, at formats 10 and 7. Format 10 written
    // whole is format 8 with the column generations made for a data
    // directory after it (none here: L-1795), and format 7 written whole is
    // format 6. Format 8 adds, to the table, the anchors (none) and what each
    // realm lost (realm 7, one range) and the flag; format 6, to the ledger,
    // the anchors (none) and each realm's newest column generation.
    drop(engram_keystore::FileKeyTable::open(&path).expect("the table reopened, written whole"));
    let mut added = tail(&[0, 1, 7, 1, kept.epoch.0, lost.epoch.0], Some(0));
    added.extend(tail(&[0], None));
    as_an_earlier_build_wrote_it(&path, 10, 7, &added);
    as_an_earlier_build_wrote_it(&d.0.join("keys.tbl.ledger"), 7, 5, &tail(&[0, 1, 7, lost.epoch.0], None));
    reads_as_absent(ring_over_table(&path), lost);

    // Put back alone, now, beside a ledger of format 5.
    let d = Scratch::new("lost-old-ledger");
    let (path, backup) = (d.0.join("keys.tbl"), d.0.join("keys.tbl.backup"));
    let lost = {
        let r = ring_over_table(&path);
        r.provision(Realm(7), 1).expect("tenant key");
        r.create_column_key_in(Realm(7), Namespace(1), None, 1).expect("a column key the copy holds");
        std::fs::copy(&path, &backup).expect("the copy");
        r.create_column_key_in(Realm(7), Namespace(1), None, 2).expect("a column key made after the copy")
    };
    drop(engram_keystore::FileKeyTable::open(&path).expect("the table reopened, its ledger written whole"));
    as_an_earlier_build_wrote_it(&d.0.join("keys.tbl.ledger"), 7, 5, &tail(&[0, 1, 7, lost.epoch.0], None));
    std::fs::copy(&backup, &path).expect("the table put back, its ledger kept");
    let r = ring_over_table(&path);
    r.settle_restore(3).expect("the restore settled");
    reads_as_absent(r, lost);
}

/// An `ENCRYPT` whose backfill finds nothing left to rewrite — writers sealed
/// every value while the property was pending — still asks for the history
/// purge (the review of remediation plan L-817; the owner's "always"): their
/// writes left the old values' plaintext versions behind as surely as a
/// rewrite does, and the purge takes them out of a data directory's log. It
/// asked for none when it counted only what it rewrote.
#[test]
fn an_encrypt_whose_values_writers_sealed_first_still_purges_their_plaintext() {
    const N: usize = 50;
    let d = Scratch::new("sealed-first");
    let wal = d.0.join("engram.wal");
    let ring = file_ring();
    let store = Store::open_wal_with(&wal, Some(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)))).expect("open");
    let (g, before) = written_then_encrypted(&store, &ring, N);
    ok(&g, &grants(&[], &[]), "MATCH (n:P) SET n.salary = 'overwritten'");
    assert_eq!(plaintext_at(&store, before), N, "the control: the old values are there to purge");
    assert_eq!(
        g.encrypt_existing("salary").expect("the backfill").rewritten,
        0,
        "the fixture: writers sealed every value before the backfill"
    );
    assert!(store.take_history_purge(), "ENCRYPT of a property its writers sealed first asked for no history purge");
    let pass = store.history_purge_pass();
    store.seal();
    store.compact_all();
    store.purge_log_history().expect("the log's rewrite");
    store.history_purge_done(pass);
    drop(g);
    drop(store);
    let reopened = Store::open_wal_with(&wal, Some(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)))).expect("reopen");
    assert_eq!(plaintext_at(&reopened, before), 0, "the log still holds the old plaintext values");
}

/// The in-index filter of `engram.vector.search` and `engram.sparse.search`
/// compares each operand with the filter column as its operator compares, as
/// a SEARCH clause's in-index filter does: one computed from an encrypted
/// property is checked as that comparison of it. The options were only an
/// argument whose value taints what the call yields, so a DECRYPT session's
/// `{filter: [['year', '>', m.salary]]}` answered which documents' year
/// exceeds the salary — a range over it — and an equality filter compared a
/// RANDOMIZED value. An operand whose operator the check cannot read, or a
/// filter the statement computes, is checked as a range.
#[test]
fn an_in_index_filter_of_a_search_procedure_compares_an_encrypted_value_as_its_operator_does() {
    let g = people();
    let pay = grants(&["salary", "email", "score"], &["email", "score"]);
    for ddl in [
        "CREATE VECTOR INDEX docs FOR (d:Doc) ON d.v WITH [d.year]",
        "CREATE SPARSE INDEX words FOR (d:Doc) ON (d.words) WITH [d.year]",
    ] {
        let index = engram_cypher::parse_any(ddl).expect("parses");
        engram_graph::run_stmt(&g, &index, BTreeMap::new()).expect("an index over plain properties");
    }
    ok(
        &g,
        &pay,
        "UNWIND range(1, 4) AS i CREATE (:Doc {i: i, v: [toFloat(i), 1.0], year: 90 + i * 40, \
         words: engram.sparse([1, 2], [1.0, toFloat(i)])})",
    );
    let vector = |options: &str| {
        format!("MATCH (m:P {{name: 'ann'}}) CALL engram.vector.search('docs', 4, [1.0, 1.0], {options}) YIELD id RETURN count(id)")
    };
    let sparse = |options: &str| {
        format!("MATCH (m:P {{name: 'ann'}}) CALL engram.sparse.search('words', {{`1`: 1.0}}, 4, {options}) YIELD node RETURN count(node)")
    };
    let ranges: Vec<(&str, String)> = vec![
        ("vector, range", vector("{filter: [['year', '>', m.salary]]}")),
        ("vector, range", vector("{filter: [['year', '<=', m.score * 10]]}")),
        ("vector, anyOf", vector("{anyOf: [[['year', '>=', m.salary]], [['i', '=', 1]]]}")),
        ("vector, operator unread", "MATCH (m:P {name: 'ann'}) WITH m, '>' AS op \
             CALL engram.vector.search('docs', 4, [1.0, 1.0], {filter: [['year', op, m.salary]]}) YIELD id RETURN count(id)"
            .into()),
        ("vector, computed options", "MATCH (m:P {name: 'ann'}) WITH {filter: [['year', '>', m.salary]]} AS o \
             CALL engram.vector.search('docs', 4, [1.0, 1.0], o) YIELD id RETURN count(id)"
            .into()),
        ("sparse, range", sparse("{filter: [['year', '>', m.salary]]}")),
    ];
    let order_refused = |e: &RunError| {
        matches!(e, RunError::Semantic(m) if (m.contains("`salary`") || m.contains("`score`")) && m.contains("order-revealing"))
    };
    let mut answered = escaped(&g, &pay, &ranges, order_refused);
    // An equality compares a RANDOMIZED value, which only a SEARCHABLE
    // property answers.
    let equalities: Vec<(&str, String)> = vec![
        ("vector, map", vector("{filter: {year: m.salary}}")),
        ("vector, triple", vector("{filter: [['year', '=', m.salary]]}")),
        ("vector, IN", vector("{filter: [['year', 'IN', [m.salary]]]}")),
        ("sparse, map", sparse("{filter: {year: m.salary}}")),
    ];
    let mode_refused =
        |e: &RunError| matches!(e, RunError::Semantic(m) if m.contains("`salary`") && m.contains("RANDOMIZED") && m.contains("SEARCHABLE"));
    answered.extend(escaped(&g, &pay, &equalities, mode_refused));
    assert!(answered.is_empty(), "an in-index filter compared an encrypted value unchecked:\n{}", answered.join("\n"));

    // The control: a filter over a value the statement names, or computes
    // from a property that is not encrypted, is answered; and an equality
    // with a SEARCHABLE value, as `WHERE d.year = m.score` is.
    for q in [
        vector("{filter: [['year', '>', 200]]}"),
        vector("{filter: {year: size(m.name) * 70}}"),
        vector("{filter: [['year', '=', m.score]]}"),
        sparse("{filter: [['year', '>', 200]]}"),
    ] {
        ok(&g, &pay, &q);
    }
    assert_eq!(ok(&g, &pay, &vector("{filter: [['year', '>', 200]]}")), vec![vec![Value::Int(2)]]);
}
