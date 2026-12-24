//! A property a statement tests for presence before its filters and reads
//! after them, encrypted, answers as a plain read of it does in the session
//! (ledger L-2646).
//!
//! The breaker's read of a property its stage's seed bound by presence
//! leaves out an encrypted value the session may not open, as every read
//! does; the seed's stand-in must not stay in its place. A session without
//! the key is refused the statement by the property's name, as it is
//! refused a plain read of it, so no stand-in is bound; a session with the
//! key answers what the road that binds everything at the seed answers, and
//! what the general path answers.

#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, QueryResult, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

/// A graph whose `vec` is encrypted under a column key of its own.
fn graph() -> Graph {
    let rng = Arc::new(SystemKeyRng::new());
    let s = Store::with_at_rest(AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    ));
    let g = Graph::new(s.clone(), Realm(7), Namespace(1));
    let ring = Arc::clone(s.at_rest().expect("at rest").ring());
    ring.provision(Realm(7), 1).expect("tenant key");
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "vec".to_string(),
        ColumnDef {
            mode: Mode::Randomized,
            keys: vec![key],
            audit_reads: false,
            state: ColumnPhase::Active,
        },
    );
    g.set_columns(cat).expect("columns");
    g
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

fn ok(g: &Graph, gr: &ColumnGrants, q: &str) -> Vec<Vec<Value>> {
    as_session(g, gr, q).unwrap_or_else(|e| panic!("{q}: {e}")).rows
}

/// The constrained search's shape: presence before the breaker, the value
/// read after it, and the labels. Its `WHERE size(n.vec) = 64` is left out:
/// a comparison of a value computed from a `RANDOMIZED` property is refused
/// to every session, the key held or not (remediation plan M24), as `=` on
/// the property itself is.
const SEARCH: &str = "MATCH (n:Item) WHERE n.status = 'open' WITH n WHERE n.vec IS NOT NULL AND n.tenant = 't4' \
                      WITH DISTINCT n WITH n, n.vec[0] AS score \
                      RETURN n.id AS id, score, size(labels(n)) AS ls ORDER BY id";

#[test]
fn an_encrypted_property_tested_for_presence_answers_as_a_plain_read_of_it() {
    let g = graph();
    let writer = grants(&[]);
    ok(
        &g,
        &writer,
        "UNWIND range(0, 199) AS i CREATE (:Item {id: i, status: CASE WHEN i % 2 = 0 THEN 'open' ELSE 'done' END, \
         tenant: 't' + toString(i % 10), vec: [k IN range(0, 63) | CASE WHEN k = 0 THEN toFloat(i) ELSE 0.5 END]})",
    );

    // Without the key: refused by the property's name, as a plain read is.
    for q in [SEARCH, "MATCH (n:Item) RETURN n.vec"] {
        match as_session(&g, &writer, q) {
            Err(RunError::Forbidden(m)) => assert!(m.contains("`vec`") && m.contains("DECRYPT"), "{q}: {m}"),
            other => panic!("{q}: a session without the key was answered: {other:?}"),
        }
    }

    // With the key: the vectors' values, on every road.
    let reader = grants(&["vec"]);
    let want: Vec<Vec<Value>> = (0..200i64)
        .filter(|i| i % 2 == 0 && i % 10 == 4)
        .map(|i| vec![Value::Int(i), Value::Float(i as f64), Value::Int(1)])
        .collect();
    assert_eq!(want.len(), 20);
    assert_eq!(ok(&g, &reader, SEARCH), want, "bound at the breaker");
    g.set_bind_at_the_breaker(false);
    assert_eq!(ok(&g, &reader, SEARCH), want, "everything bound at the seed");
    g.set_bind_at_the_breaker(true);
    g.set_columnar_scans(false);
    assert_eq!(ok(&g, &reader, SEARCH), want, "the general path");
}
