//! What a statement decrypted is counted for its access record whatever it came to: refused as one
//! to run again because its columns moved under it, or failed in the part of it that reads another
//! namespace.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::parse_statement;
use engram_graph::{
    ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, ColumnReport, Federation, FederationView, Graph, GraphError,
    RunError, Source, run_query, with_federation,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const TENANT: (Realm, Namespace) = (Realm(7), Namespace(1));
const SHARED: (Realm, Namespace) = (Realm(0), Namespace(5));

fn keyed_store() -> (Store, Arc<KeyRing>) {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    (Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), ring)
}

/// `graph`'s `secret` encrypted under a new key of `realm`, with `AUDIT READS`: the
/// catalogue, installed.
fn encrypted(graph: &Graph, ring: &KeyRing, realm: Realm) -> ColumnCatalog {
    let _ = ring.provision(realm, 1);
    let keys = vec![ring.create_column_key(realm, 1).expect("column key")];
    let mut columns = ColumnCatalog::default();
    let secret = ColumnDef { mode: Mode::Randomized, keys, audit_reads: true, state: ColumnPhase::Active };
    columns.columns.insert("secret".to_string(), secret);
    graph.set_columns(columns.clone()).expect("columns");
    columns
}

fn holder() -> ColumnGrants {
    ColumnGrants { decrypt: ["secret".to_string()].into_iter().collect(), search: BTreeSet::new() }
}

fn rows(graph: &Graph, q: &str) -> Result<usize, RunError> {
    let q = parse_statement(q).expect("parses");
    run_query(graph, &q, BTreeMap::new()).map(|r| r.rows.len())
}

/// Whether `report` counts reads of `secret`, as of a property under `AUDIT READS`.
fn counted(report: &ColumnReport) -> bool {
    report.decrypted.get("secret").is_some_and(|n| *n > 0) && report.audited.contains("secret")
}

#[test]
fn a_statement_its_columns_moved_under_counts_what_it_decrypted() {
    let (store, ring) = keyed_store();
    let g = Graph::new(store, TENANT.0, TENANT.1);
    let mut columns = encrypted(&g, &ring, TENANT.0);
    let wrote = g.with_columns(&holder(), || rows(&g, "CREATE (:Emp {name: 'eve', secret: 'the cellar'})"));
    wrote.expect("keys").0.expect("written");
    let next = ring.create_column_key(TENANT.0, 1).expect("the next generation");
    let secret = columns.columns.get_mut("secret").expect("the column");
    secret.keys.push(next);
    secret.audit_reads = false;

    let mut report = ColumnReport::default();
    let out = g.with_columns_in(&holder(), None, &mut report, || {
        let read = rows(&g, "MATCH (n:Emp) RETURN n.secret").expect("read");
        g.set_columns(columns.clone()).expect("rotated");
        let wrote = g.with_columns(&holder(), || rows(&g, "CREATE (:Emp {name: 'bob', secret: 'the attic'})"));
        wrote.expect("keys").0.expect("written");
        (read, rows(&g, "MATCH (n:Emp) RETURN n.secret"))
    });
    assert!(matches!(out, Err(GraphError::ColumnsChanged)), "the premise: refused as one to run again: {out:?}");
    assert!(counted(&report), "a refused statement's reads are not counted: {report:?}");
}

#[test]
fn a_statement_that_fails_in_another_namespace_counts_what_it_decrypted_there() {
    let (store, ring) = keyed_store();
    let tenant = Graph::new(store.clone(), TENANT.0, TENANT.1);
    let shared = Arc::new(Graph::new(store, SHARED.0, SHARED.1));
    ring.provision(TENANT.0, 1).expect("tenant key");
    encrypted(&shared, &ring, SHARED.0);
    let wrote = shared.with_columns(&holder(), || rows(&shared, "CREATE (:Emp {name: 'eve', secret: 'the cellar'})"));
    wrote.expect("keys").0.expect("written");
    for (q, fails) in [
        ("CALL { USE NAMESPACE 5 MATCH (n:Emp) RETURN n.secret AS s } RETURN s", false),
        // Its text is no date, which it has to be read to be told.
        ("CALL { USE NAMESPACE 5 MATCH (n:Emp) RETURN date(n.secret) AS s } RETURN s", true),
    ] {
        let view = FederationView::Overlay { primary: TENANT, system: vec![SHARED].into() };
        let fed = Arc::new(Federation::new(view, vec![Source::new(Arc::clone(&shared), holder())]).expect("a view"));
        let out = with_federation(Some(Arc::clone(&fed)), || rows(&tenant, q));
        assert_eq!(out.is_err(), fails, "the premise: `{q}`: {out:?}");
        let reports = fed.take_reports();
        assert!(
            reports.get(&SHARED).is_some_and(counted),
            "what was decrypted in another namespace is not counted: `{q}`: {reports:?}"
        );
    }
}
