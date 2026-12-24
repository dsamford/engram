#![allow(clippy::disallowed_methods)]
//! A statement that reads an encrypted property opens its values with the
//! column's keys, fetched once as the statement starts so no read waits on a
//! custodian (the R4 review's F228). Those keys are no exception to a shred:
//! a `DROP COLUMN KEY … CASCADE` or a `DESTROY KEYS` recorded while the
//! statement runs reaches it, and it opens nothing under the destroyed keys
//! from the record on — as every statement after it opens nothing. Before,
//! the statement's reader opened from the keys it had fetched for as long as
//! it ran, under any custodian: the keystore's here, whose keys are no
//! network round trip away and so are never carried with the statement.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyId, KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

/// A graph of realm 7 whose `salary` is encrypted under a column key of its
/// own, over the keystore's custodian.
fn graph() -> (Graph, Arc<KeyRing>, KeyId) {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "salary".to_string(),
        ColumnDef {
            mode: Mode::Randomized,
            keys: vec![key],
            audit_reads: false,
            state: ColumnPhase::Active,
        },
    );
    g.set_columns(cat).expect("columns");
    (g, ring, key)
}

fn grants(decrypt: &[&str]) -> ColumnGrants {
    ColumnGrants {
        decrypt: decrypt.iter().map(|s| s.to_string()).collect(),
        search: Default::default(),
    }
}

/// `q`'s first column, or why it failed: a read run inside the statement
/// already open on this thread.
fn read(g: &Graph, q: &str) -> Result<Vec<Value>, String> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    run_query(g, &stmt, BTreeMap::new())
        .map(|r| r.rows.into_iter().map(|row| row[0].clone()).collect())
        .map_err(|e| e.to_string())
}

#[test]
fn a_column_read_whose_statement_spans_its_keys_drop_opens_nothing_after_the_drop() {
    type Destroy = fn(&KeyRing, KeyId);
    let drops: [(&str, Destroy); 2] = [
        // What `DROP COLUMN KEY … CASCADE` asks of the ring: every generation
        // of the column key destroyed together.
        ("DROP COLUMN KEY … CASCADE", |ring, key| {
            ring.destroy_ids(&[key], 2).expect("the column key's drop");
        }),
        // And `DESTROY KEYS`: the tenant's shred.
        ("DESTROY KEYS", |ring, key| {
            ring.destroy_realm(key.realm, 2).expect("the tenant's shred");
        }),
    ];
    for (what, destroy) in drops {
        let (g, ring, key) = graph();
        g.with_columns(&grants(&[]), || read(&g, "CREATE (:P {name: 'ann', salary: 100})"))
            .expect("keys")
            .0
            .expect("the write");
        let ((before, after), report) = g
            .with_columns(&grants(&["salary"]), || {
                let before = read(&g, "MATCH (n:P) RETURN n.salary");
                destroy(&ring, key);
                (before, read(&g, "MATCH (n:P) RETURN n.salary"))
            })
            .expect("the column's keys, at the statement's start");
        assert_eq!(before, Ok(vec![Value::Int(100)]), "{what}: the fixture reads the value before the drop");
        assert!(
            !after.as_ref().is_ok_and(|v| v.contains(&Value::Int(100))),
            "{what}: the statement that spans the drop opened a value under the destroyed key after it: {after:?}"
        );
        assert_eq!(
            report.decrypted.get("salary").copied(),
            Some(1),
            "{what}: the statement's report counts a value opened after the drop: {:?}",
            report.decrypted
        );
        // And the next statement, as before, opens nothing either.
        let next = g.with_columns(&grants(&["salary"]), || read(&g, "MATCH (n:P) RETURN n.salary"));
        assert!(
            !matches!(&next, Ok((Ok(v), _)) if v.contains(&Value::Int(100))),
            "{what}: the statement after the drop opened its value: {next:?}"
        );
    }
}
