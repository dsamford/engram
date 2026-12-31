//! An algorithm's weight that is encrypted while the call runs is refused by its name, as it is
//! where it was encrypted before; so is one whose column key is destroyed meanwhile. It was held
//! to that as the call began, and what lands after must not be answered from: a value sealed by
//! then is not opened, and would count as a relationship with no weight, which is a weight of 1.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{
    ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, RunError, run_stmt, set_statement_read_race_hook_for_test,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const DEGREE: &str = "CALL engram.algo.degree.stream({relationshipWeightProperty: 'w'}) YIELD degree \
                      RETURN max(degree) AS most";

/// A graph that seals at rest, one relationship of weight 5 in it, and the catalogue under which
/// `w` is encrypted, in `state`.
fn graph(state: ColumnPhase) -> (Graph, ColumnCatalog) {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    ring.provision(Realm(7), 1).expect("the realm's key");
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(7), Namespace(1));
    g.set_columns(ColumnCatalog::default()).expect("no columns yet");
    run(&g, "CREATE (:P)-[:T {w: 5.0}]->(:P)").expect("a write");
    let mut encrypted = g.column_catalog();
    let key = ring.create_column_key(Realm(7), 1).expect("a column key");
    encrypted
        .columns
        .insert("w".into(), ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state });
    (g, encrypted)
}

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), BTreeMap::new()).map(|r| r.rows)
}

/// What becomes of `w` once the call was held to its rights and before its values are read. It is
/// written again by a statement of its own, on a thread of its own, as another session's is.
fn lands(encrypted: &ColumnCatalog, sealed: bool) {
    let encrypted = encrypted.clone();
    set_statement_read_race_hook_for_test(Some(Box::new(move |g: &Graph| {
        g.set_columns(encrypted).expect("installed");
        if sealed {
            std::thread::scope(|s| {
                s.spawn(|| {
                    run(g, "MATCH ()-[r:T]->() SET r.w = 5.0").expect("written again, sealed");
                });
            });
        }
    })));
}

#[test]
fn it_is_refused_by_its_name_and_never_counted_as_one() {
    for (state, sealed) in [(ColumnPhase::Active, false), (ColumnPhase::Active, true), (ColumnPhase::Shredded, false)] {
        let (g, encrypted) = graph(state);
        assert_eq!(run(&g, DEGREE).expect("the control"), vec![vec![Value::Float(5.0)]]);
        // What the control kept goes with a commit, and the next call reads the weights again.
        run(&g, "CREATE (:Q)").expect("a write");
        lands(&encrypted, sealed);
        let answered = run(&g, DEGREE);
        let refusal = answered.as_ref().err().map(ToString::to_string).unwrap_or_default();
        assert!(
            refusal.contains("the encrypted property `w`"),
            "a weight encrypted as the call ran ({state:?}, sealed: {sealed}) is not refused as one encrypted before: \
             {answered:?}"
        );
        assert_eq!(run(&g, DEGREE).err().map(|e| e.to_string()), Some(refusal), "and the next call in the same words");
    }
}

/// A statement of a session, which carries the catalogue it began under, is told to run again.
#[test]
fn a_sessions_statement_is_not_answered_either() {
    let (g, encrypted) = graph(ColumnPhase::Active);
    lands(&encrypted, true);
    let answered = g.with_columns(&ColumnGrants::default(), || run(&g, DEGREE));
    assert!(
        !matches!(answered, Ok((Ok(_), _))),
        "a session was answered from a weight encrypted as its statement ran: {answered:?}"
    );
}
