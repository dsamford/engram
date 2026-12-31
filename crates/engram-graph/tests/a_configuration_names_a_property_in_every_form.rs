//! A call's configuration names the properties it reads, and is held to its
//! session by them in whatever form they stand: a string, a list, a map's keys
//! and values at any depth, written in the statement, handed as a parameter or
//! computed as the statement runs. What is none of these counts as naming every
//! property: a session with one it may not read is refused, and one that may read
//! all is told by the call itself what it takes.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, RunError, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const MADE: &str = "CREATE (:Stop {k: 0})-[:WAY {w: 1.0, fee: 2.0}]->(:Stop {k: 1})";

/// Each names `fee`.
const FORMS: [&str; 8] = [
    "'fee'",
    "['fee']",
    "['w', 'fee']",
    "{fee: 'DEFAULT'}",
    "{fee: 0.5, w: 1}",
    "{x: {property: 'fee'}}",
    "[{fee: null}]",
    "{x: ['w', 'fee']}",
];

/// None of these says what it names.
const UNREAD: [&str; 4] = ["5", "true", "['w', 1.5]", "{w: date('2024-05-01')}"];

fn run(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params).map(|r| r.rows)
}

/// What `literal` is, worked out on a graph of its own.
fn value_of(literal: &str) -> Value {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let rows = run(&g, &format!("RETURN {literal} AS v"), BTreeMap::new()).unwrap_or_else(|e| panic!("`{literal}`: {e}"));
    rows[0][0].clone()
}

/// The call of `named` under `key`, in each way it can be handed: the statement
/// and its parameters.
fn handed(named: &str) -> Vec<(String, BTreeMap<String, Value>)> {
    let key = "relationshipWeightProperty";
    let call = |config: &str| format!("CALL engram.algo.degree.stream({config}) YIELD degree RETURN degree");
    let value = value_of(named);
    let whole = Value::Map([(key.to_string(), value.clone())].into());
    vec![
        (call(&format!("{{{key}: {named}}}")), BTreeMap::new()),
        (call(&format!("{{{key}: $named}}")), [("named".to_string(), value)].into()),
        (call("$whole"), [("whole".to_string(), whole)].into()),
        (format!("WITH {named} AS named {}", call(&format!("{{{key}: named}}"))), BTreeMap::new()),
        (format!("WITH {{{key}: {named}}} AS config {}", call("config")), BTreeMap::new()),
    ]
}

#[test]
fn a_denied_property_is_refused_in_every_form() {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    run(&g, MADE, BTreeMap::new()).expect("made");
    let scope = Arc::new(AccessScope { denied_props: ["fee".to_string()].into(), ..AccessScope::default() });
    let held = |src: &str, params| with_access(Some(Arc::clone(&scope)), || run(&g, src, params));
    for named in FORMS {
        for (src, params) in handed(named) {
            match held(&src, params) {
                Err(RunError::Forbidden(m)) => {
                    assert!(m.contains("`fee` is not readable by this session"), "`{src}`: refused by name: {m}");
                }
                other => panic!("the session's hold let `{src}` by: {other:?}"),
            }
        }
    }
    for named in UNREAD {
        for (src, params) in handed(named) {
            match held(&src, params.clone()) {
                Err(RunError::Forbidden(m)) => assert!(m.contains("cannot be checked"), "`{src}`: {m}"),
                other => panic!("the hold let by what it could not read, `{src}`: {other:?}"),
            }
            // A session that may read everything has nothing to be held to.
            match run(&g, &src, params) {
                Err(RunError::Semantic(m)) => assert!(m.contains("must be a string"), "`{src}`: {m}"),
                other => panic!("`{src}` with no scope: {other:?}"),
            }
        }
    }
    // A rerank's configuration is held by the same rule.
    let rerank = "CALL engram.rerank.maxsim([[1.0, 0.0]], [], {property: {fee: 1}}) YIELD score RETURN score";
    let e = held(rerank, BTreeMap::new()).expect_err("a rerank's property");
    assert!(e.to_string().contains("`fee` is not readable by this session"), "{e}");
    // The control: a property the session reads, in each way it is handed.
    for (src, params) in handed("'w'") {
        assert_eq!(held(&src, params).unwrap_or_else(|e| panic!("`{src}`: {e}")).len(), 2, "`{src}`");
    }
}

/// An encrypted property is refused in every form to every session: to one that
/// may open it, as an order over it; to one that may not, by name.
#[test]
fn an_encrypted_property_is_refused_in_every_form() {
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
    let mut columns = ColumnCatalog::default();
    columns.columns.insert(
        "fee".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(columns).expect("columns");
    let opens = ColumnGrants { decrypt: ["fee".to_string()].into(), search: Default::default() };
    let closed = ColumnGrants { decrypt: Default::default(), search: Default::default() };
    let as_session =
        |grants: &ColumnGrants, src: &str, params| g.with_columns(grants, || run(&g, src, params)).expect("keys").0;
    as_session(&opens, MADE, BTreeMap::new()).expect("made");
    for named in FORMS {
        for (src, params) in handed(named) {
            match as_session(&opens, &src, params.clone()) {
                Err(RunError::Semantic(m)) => {
                    assert!(m.contains("names the encrypted property `fee`"), "`{src}`: refused as an order: {m}");
                }
                other => panic!("`{src}` by a session that opens it: {other:?}"),
            }
            match as_session(&closed, &src, params) {
                Err(RunError::Forbidden(m)) => {
                    assert!(m.contains("names the encrypted property `fee`") && m.contains("DECRYPT"), "`{src}`: {m}");
                }
                other => panic!("`{src}` by a session that does not open it: {other:?}"),
            }
        }
    }
    for named in UNREAD {
        for (src, params) in handed(named) {
            match as_session(&opens, &src, params) {
                Err(RunError::Forbidden(m)) => assert!(m.contains("cannot be checked"), "`{src}`: {m}"),
                other => panic!("the hold let by what it could not read, `{src}`: {other:?}"),
            }
        }
    }
    for (src, params) in handed("'w'") {
        assert_eq!(as_session(&closed, &src, params).unwrap_or_else(|e| panic!("`{src}`: {e}")).len(), 2, "`{src}`");
    }
}
