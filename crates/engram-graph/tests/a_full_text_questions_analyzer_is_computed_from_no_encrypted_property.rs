//! THE ANALYZER OF A FULL-TEXT QUESTION IS COMPUTED FROM NO ENCRYPTED PROPERTY. It says which words are scored, so what
//! is answered would be ranked by the property, and the refusal of a name that is no analyzer's would hold its value.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const REALM: Realm = Realm(7);

/// `q` run by a session that holds DECRYPT on `asks`.
fn asked(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let grants = ColumnGrants { decrypt: ["asks".to_string()].into_iter().collect(), search: Default::default() };
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(&grants, || run_stmt(g, &stmt, BTreeMap::new())).expect("keys").0.map(|r| r.rows)
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    asked(g, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

#[test]
fn a_question_whose_analyzer_is_an_encrypted_value_is_refused_and_its_refusal_holds_no_value() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let g = Graph::new(store, REALM, Namespace(1));
    ring.provision(REALM, 1).expect("tenant key");
    let key = ring.create_column_key(REALM, 1).expect("column key");
    let mut columns = ColumnCatalog::default();
    columns.columns.insert(
        "asks".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(columns).expect("encrypt");
    ok(&g, "CREATE FULLTEXT INDEX pages FOR (n:Page) ON EACH [n.text]");
    ok(&g, "CREATE FULLTEXT INDEX notes FOR ()-[r:NOTED]-() ON EACH [r.text]");
    ok(&g, "CREATE (:Page {text: 'late parcel'})-[:NOTED {text: 'late parcel'}]->(:Page {text: 'crate'})");
    ok(&g, "CREATE (:Desk {asks: 'marzipan', plain: 'standard'})");
    for (call, yields) in [
        ("db.index.fulltext.queryNodes('pages', 'late'", "node"),
        ("db.index.fulltext.queryRelationships('notes', 'late'", "relationship"),
        ("engram.fulltext.search('pages', 'late'", "node"),
    ] {
        let with = |options: &str| {
            asked(&g, &format!("MATCH (d:Desk) {options} CALL {call}, o) YIELD {yields} RETURN count({yields})"))
        };
        assert_eq!(with("WITH {analyzer: d.plain} AS o").expect("the control"), [[Value::Int(1)]], "{call}");
        for options in ["WITH {analyzer: d.asks} AS o", "WITH {limit: 1, analyzer: toLower(d.asks)} AS o"] {
            let said = match with(options) {
                Err(e) => e.to_string(),
                Ok(rows) => panic!("an analyzer computed from an encrypted property, by {call}: {rows:?}"),
            };
            assert!(!said.contains("marzipan"), "a refusal holds the value: {said}");
            assert!(
                said.contains("a score computed from the `analyzer` of its `options`"),
                "an analyzer computed from an encrypted property is refused for another reason: {said}"
            );
        }
    }
}
