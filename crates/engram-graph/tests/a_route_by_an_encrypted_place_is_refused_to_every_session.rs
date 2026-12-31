#![allow(clippy::disallowed_methods)]
//! `engram.algo.astar.stream` reads no node's place from an encrypted property:
//! a call that names one is refused by name, to a session that holds `DECRYPT`
//! on it as to one that does not, as an algorithm weighted by one is
//! (`column_encryption.rs`). The refusal says no value.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

/// A graph in which the property `lat` is encrypted.
fn graph() -> Graph {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let g = Graph::new(store, Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "lat".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(cat).expect("columns");
    g
}

fn run(g: &Graph, who: &ColumnGrants, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let s = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let (answer, _) = g.with_columns(who, || run_query(g, &s, BTreeMap::new())).expect("keys");
    answer.map(|r| r.rows).map_err(|e| e.to_string())
}

#[test]
fn a_route_by_an_encrypted_latitude_is_refused_to_every_session() {
    let g = graph();
    let holds = ColumnGrants { decrypt: ["lat".to_string()].into(), search: Default::default() };
    let none = ColumnGrants { decrypt: Default::default(), search: Default::default() };
    run(
        &g,
        &none,
        "CREATE (:Stop {k: 0, lat: 41.25, north: 41.25, lon: 0.0})-[:WAY]->(:Stop {k: 1, lat: 42.25, north: 42.25, lon: 0.0})",
    )
    .expect("two stops");
    let call = |before: &str, latitude: &str| {
        format!(
            "MATCH (a:Stop {{k: 0}}), (b:Stop {{k: 1}}){before} CALL engram.algo.astar.stream({{nodeLabels: ['Stop'], \
             sourceNode: id(a), targetNode: id(b), latitudeProperty: {latitude}, longitudeProperty: 'lon'}}) \
             YIELD totalCost RETURN totalCost"
        )
    };
    // Named in the text, and by a name the statement works out as it runs.
    for q in [call("", "'lat'"), call(" WITH a, b, 'la' + 't' AS p", "p")] {
        for (who, grants) in [("without DECRYPT", &none), ("with DECRYPT", &holds)] {
            let e = run(&g, grants, &q).err().unwrap_or_else(|| panic!("{who}, `{q}` was answered"));
            assert!(
                e.contains("names the encrypted property `lat` in its configuration, as `latitudeProperty`"),
                "an encrypted place is refused by name, {who}: {e}"
            );
            assert!(!e.contains("41.25") && !e.contains("42.25"), "and its value is not told: {e}");
        }
    }
    let plain = run(&g, &none, &call("", "'north'"));
    assert_eq!(plain, Ok(vec![vec![Value::Float(1.0)]]), "the control: the same places, not encrypted");
}
