#![allow(clippy::disallowed_methods)]
//! A property sketch (`engram.stats.property`, the remediation plan's P1) is a
//! read of the values it summarises: its most common values and histogram
//! bounds are values, and its counts say which rows hold one. So it is held as
//! the security milestone holds a read (at the rebase onto its R1):
//!
//! - an encrypted property's sketch is refused to a session holding no
//!   `DECRYPT` on it, by name, as an algorithm weighted by it is (H13). The
//!   sketch reads what is stored, and its `nonNull` and `nullFraction` say
//!   how many rows hold a value: what the column's refusal of even
//!   `IS NULL` withholds from such a session;
//! - a sketch built across a read the statement's key view refused is not
//!   kept for the statements after it (NEW-1): it holds every value that read
//!   was not shown as absent, and the next statement would be answered, and
//!   planned, from it.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, QueryResult, RunError, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));

/// A key ring whose custodian answers from a table a test can take offline.
fn ring() -> (Arc<KeyRing>, Arc<MemoryKeyTable>) {
    let rng = Arc::new(SystemKeyRng::new());
    let table = Arc::new(MemoryKeyTable::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        table.clone(),
        rng,
        KeyRingConfig::default(),
    ));
    (ring, table)
}

fn grants(decrypt: &[&str]) -> ColumnGrants {
    ColumnGrants {
        decrypt: decrypt.iter().map(|s| s.to_string()).collect(),
        search: Default::default(),
    }
}

fn as_session(g: &Graph, gr: &ColumnGrants, q: &str) -> Result<QueryResult, RunError> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(gr, || run_query(g, &stmt, BTreeMap::new())).expect("keys").0
}

#[test]
fn an_encrypted_propertys_sketch_is_refused_without_decrypt() {
    let (ring, _) = ring();
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let g = Graph::new(store, Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let mut cat = ColumnCatalog::default();
    for (name, mode) in [("salary", Mode::Randomized), ("grade", Mode::Searchable)] {
        let k = ring.create_column_key(Realm(7), 1).expect("column key");
        cat.columns.insert(
            name.to_string(),
            ColumnDef {
                mode,
                keys: vec![k],
                audit_reads: false,
                state: ColumnPhase::Active,
            },
        );
    }
    g.set_columns(cat).expect("columns");
    let (hr, none) = (grants(&["salary", "grade"]), grants(&[]));
    as_session(&g, &none, "UNWIND range(1, 20) AS i CREATE (:Emp {k: i, salary: i * 100, grade: i % 3})")
        .expect("setting by name needs no DECRYPT");

    for prop in ["salary", "grade"] {
        let q = format!("CALL engram.stats.property('Emp', '{prop}') YIELD rows RETURN rows");
        let rows = as_session(&g, &hr, &q).unwrap_or_else(|e| panic!("the control: DECRYPT reads `{prop}`'s sketch: {e}"));
        assert_eq!(rows.rows, vec![vec![Value::Int(20)]], "{prop}");
        match as_session(&g, &none, &q) {
            Err(RunError::Forbidden(m)) => {
                assert!(m.contains(&format!("`{prop}`")) && m.contains("DECRYPT"), "refused, but not by name: {m}")
            }
            Err(e) => panic!("`{prop}`: refused, but not as a read it may not make: {e}"),
            Ok(r) => panic!("`{prop}`'s sketch was answered to a session without DECRYPT: {:?}", r.rows),
        }
    }
    // A property that is not encrypted is sketched for anyone who may read it.
    let q = "CALL engram.stats.property('Emp', 'k') YIELD nonNull RETURN nonNull";
    assert_eq!(as_session(&g, &none, q).expect("k").rows, vec![vec![Value::Int(20)]]);
}

/// A store sealed at rest, written, then reopened paged over its directory
/// so every value is opened with the realm's key as it is read.
struct Sealed {
    ring: Arc<KeyRing>,
    table: Arc<MemoryKeyTable>,
    store: Store,
    dir: PathBuf,
}

impl Drop for Sealed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

#[test]
fn a_sketch_read_across_a_key_outage_is_never_kept() {
    let (ring, table) = ring();
    let dir = std::env::temp_dir().join(format!("engram-sketch-outage-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let s = Sealed {
        store: Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))),
        ring,
        table,
        dir,
    };
    let writer = Graph::new(s.store.clone(), MINE.0, MINE.1);
    // Fewer rows than a sketch's staleness floor: a sketch kept from the
    // outage would be judged current, and served.
    run(&writer, "UNWIND range(1, 50) AS i CREATE (:Person {age: i % 7, k: i})").expect("load");
    s.store.into_paged(&s.dir, 64 << 10).expect("into paged");
    let g = Graph::new(s.store.clone(), MINE.0, MINE.1);
    // The graph serves with its key resident first: its tokens, its column
    // catalogue and the label's members are in hand when the key goes (a
    // sketch of another property, and a read of this one), so the outage
    // refuses only the sketch's scan of the values — and the sketch is built
    // across that refusal, holding every value as absent.
    assert_eq!(run(&g, "MATCH (p:Person) RETURN count(p)").expect("count"), vec![vec![Value::Int(50)]]);
    let k = "CALL engram.stats.property('Person', 'k') YIELD nonNull RETURN nonNull";
    assert_eq!(run(&g, k).expect("k"), vec![vec![Value::Int(50)]]);
    assert_eq!(run(&g, "MATCH (p:Person) WHERE p.age >= 0 RETURN count(p)").expect("age"), vec![vec![Value::Int(50)]]);

    let q = "CALL engram.stats.property('Person', 'age') YIELD nonNull RETURN nonNull";
    s.ring.evict(MINE.0);
    s.table.set_offline(true);
    match run(&g, q) {
        Err(e) => assert!(e.contains("was not opened"), "refused, but not as a value that did not open: {e}"),
        Ok(rows) => panic!("a sketch whose values did not open was answered: {rows:?}"),
    }

    // The custodian answers again: the sketch is the store's, not the one the
    // refused statement built from the values it was not shown.
    s.table.set_offline(false);
    assert_eq!(
        run(&g, q).expect("after the outage"),
        vec![vec![Value::Int(50)]],
        "the sketch built across the refused read was kept, and served"
    );
}
