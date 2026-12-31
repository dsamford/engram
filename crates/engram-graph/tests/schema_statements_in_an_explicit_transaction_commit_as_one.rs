#![allow(clippy::disallowed_methods)]
//! Schema statements in an explicit transaction, as Neo4j 5.26.27 takes them
//! (ledger L-2370).
//!
//! Neo4j types a transaction by its statements' KINDS: one that may write and
//! a schema statement never share one, in either order, whatever either did.
//! A transaction of schema statements, with reads beside them, holds any
//! number of them and commits or rolls them back as one: nothing of it is seen
//! before its commit, a rollback undoes a CREATE and a DROP, and its COMMIT
//! decides `IF NOT EXISTS` again against what another transaction committed
//! meanwhile. engram refused constraint DDL in any open transaction, and wrote
//! index DDL at once, before the COMMIT and past a ROLLBACK.
//!
//! The case it was found by: an application's schema setup runs each `CREATE
//! CONSTRAINT … IF NOT EXISTS` in a managed write transaction, which Neo4j
//! commits.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, Graph, GraphError, GraphTxn, RunError, Visibility, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

/// `src` as its own statement, outside any transaction.
fn auto(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("`{src}`: {e}"));
}

/// `src` inside `txn`, an explicit transaction: its answer.
fn inside(g: &Graph, txn: GraphTxn, src: &str) -> (GraphTxn, Result<Vec<Vec<Value>>, RunError>) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (txn, r) = g.with_txn(txn, || run_stmt(g, &stmt, BTreeMap::new()));
    (txn, r.map(|r| r.rows))
}

fn ok(g: &Graph, txn: GraphTxn, src: &str) -> GraphTxn {
    let (txn, r) = inside(g, txn, src);
    r.unwrap_or_else(|e| panic!("`{src}` in a transaction: {e}"));
    txn
}

/// The names `SHOW {what}` lists, outside any transaction.
fn shown(g: &Graph, what: &str) -> BTreeSet<String> {
    run_stmt(g, &parse_any(&format!("SHOW {what} YIELD name")).expect("parses"), BTreeMap::new())
        .expect("show")
        .rows
        .into_iter()
        .filter_map(|r| match r.into_iter().next() {
            Some(Value::Str(s)) => Some(s),
            _ => None,
        })
        .collect()
}

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

#[test]
fn a_schema_transaction_commits_its_statements_as_one_and_shows_nothing_before() {
    let g = graph();
    let txn = g.open_txn();
    let txn = ok(&g, txn, "CREATE CONSTRAINT c_a IF NOT EXISTS FOR (n:A) REQUIRE n.id IS UNIQUE");
    let txn = ok(&g, txn, "CREATE INDEX i_c IF NOT EXISTS FOR (n:C) ON (n.k)");
    // A read goes with schema statements, before them and after (Neo4j's E, F).
    let txn = ok(&g, txn, "MATCH (n) RETURN count(n) AS c");
    // Nothing is seen before the commit (Neo4j's R): neither the constraint nor
    // the index, which used to be written as its statement ran.
    assert!(!shown(&g, "CONSTRAINTS").contains("c_a"), "before the commit");
    assert!(!shown(&g, "INDEXES").contains("i_c"), "before the commit");
    g.commit_owned(txn).expect("the schema transaction commits");
    assert!(shown(&g, "CONSTRAINTS").contains("c_a"));
    assert!(shown(&g, "INDEXES").contains("i_c"));
    // And the constraint is built, and enforced.
    auto(&g, "CREATE (:A {id: 1})");
    let dup = run_stmt(&g, &parse_any("CREATE (:A {id: 1})").expect("parses"), BTreeMap::new());
    assert!(matches!(dup, Err(RunError::Graph(GraphError::ConstraintViolation(_)))), "{dup:?}");
}

#[test]
fn a_schema_setup_commits_in_a_managed_transaction_every_boot() {
    // As `write()` runs it: one statement in a transaction, its COMMIT, and
    // the same again at the next boot, which finds it made.
    let g = graph();
    for boot in 0..2 {
        let txn = g.open_txn();
        let txn = ok(&g, txn, "CREATE CONSTRAINT kg_req IF NOT EXISTS FOR (r:AcornCanopy) REQUIRE r.id IS UNIQUE");
        g.commit_owned(txn).unwrap_or_else(|e| panic!("boot {boot}: {e}"));
    }
    assert_eq!(
        shown(&g, "CONSTRAINTS").into_iter().filter(|n| n == "kg_req").count(),
        1,
        "one constraint, made once"
    );
}

#[test]
fn the_threads_own_transaction_takes_schema_statements_as_a_sessions_does() {
    // The embedded API's transaction, installed on the thread by `begin_txn`.
    let g = graph();
    g.begin_txn().expect("begins");
    auto(&g, "CREATE CONSTRAINT c_t IF NOT EXISTS FOR (n:T) REQUIRE n.id IS UNIQUE");
    assert!(!shown(&g, "CONSTRAINTS").contains("c_t"), "nothing before the commit");
    g.commit_txn().expect("commits");
    assert!(shown(&g, "CONSTRAINTS").contains("c_t"));
    g.begin_txn().expect("begins");
    auto(&g, "CREATE INDEX i_t FOR (n:T) ON (n.k)");
    g.rollback_txn();
    assert!(!shown(&g, "INDEXES").contains("i_t"), "a rollback undoes it");
}

#[test]
fn a_rollback_undoes_a_create_and_a_drop() {
    let g = graph();
    auto(&g, "CREATE CONSTRAINT c_x FOR (n:X) REQUIRE n.id IS UNIQUE");
    auto(&g, "CREATE INDEX i_z FOR (n:Z) ON (n.k)");
    let txn = g.open_txn();
    let txn = ok(&g, txn, "DROP CONSTRAINT c_x");
    let txn = ok(&g, txn, "DROP INDEX i_z");
    let txn = ok(&g, txn, "CREATE INDEX i_y FOR (n:Y) ON (n.k)");
    g.rollback_owned(txn);
    assert!(shown(&g, "CONSTRAINTS").contains("c_x"), "the drop was rolled back");
    let indexes = shown(&g, "INDEXES");
    assert!(indexes.contains("i_z") && !indexes.contains("i_y"), "{indexes:?}");
}

#[test]
fn a_write_and_a_schema_statement_never_share_a_transaction() {
    let g = graph();
    auto(&g, "CREATE CONSTRAINT c_e FOR (n:E) REQUIRE n.id IS UNIQUE");
    let refused = |r: Result<Vec<Vec<Value>>, RunError>, text: &str| match r {
        Err(RunError::Graph(GraphError::TransactionType(t))) => assert_eq!(t, text),
        other => panic!("not refused by the transaction's type: {other:?}"),
    };
    // Each kind refuses the other after it, whatever either did: a SET that
    // matches nothing, and an IF NOT EXISTS that makes nothing (Neo4j's T, P).
    for (first, second, text) in [
        ("CREATE (:D {id: 1})", "CREATE CONSTRAINT c_a IF NOT EXISTS FOR (n:A) REQUIRE n.id IS UNIQUE", "Tried to execute Schema modification after executing Write query"),
        ("MATCH (n:Nothing) SET n.x = 1", "CREATE INDEX i_q FOR (n:Q) ON (n.k)", "Tried to execute Schema modification after executing Write query"),
        ("CREATE CONSTRAINT c_e IF NOT EXISTS FOR (n:E) REQUIRE n.id IS UNIQUE", "MATCH (n:Nothing) SET n.x = 1", "Tried to execute Write query after executing Schema modification"),
        ("CREATE INDEX i_r FOR (n:R) ON (n.k)", "CREATE (:D {id: 2})", "Tried to execute Write query after executing Schema modification"),
    ] {
        let txn = g.open_txn();
        let txn = ok(&g, txn, first);
        let (txn, r) = inside(&g, txn, second);
        refused(r, text);
        g.rollback_owned(txn);
    }
    assert!(!shown(&g, "INDEXES").contains("i_r"), "nothing of a rolled back transaction stands");
    // Outside a transaction a statement is its own: no type to hold.
    auto(&g, "CREATE (:D {id: 3})");
    auto(&g, "CREATE INDEX i_s FOR (n:S) ON (n.k)");
}

#[test]
fn if_not_exists_is_decided_again_at_the_commit() {
    let g = graph();
    // Two transactions queue the same constraint and index: the first COMMIT
    // makes them, the second finds them made — nothing, not a failure (Neo4j's
    // R2 and R7s, alone).
    let one = ok(&g, g.open_txn(), "CREATE CONSTRAINT c_n IF NOT EXISTS FOR (n:N) REQUIRE n.id IS UNIQUE");
    let two = ok(&g, g.open_txn(), "CREATE CONSTRAINT c_n IF NOT EXISTS FOR (n:N) REQUIRE n.id IS UNIQUE");
    let one = ok(&g, one, "CREATE INDEX i_n IF NOT EXISTS FOR (n:M) ON (n.k)");
    let two = ok(&g, two, "CREATE INDEX i_n IF NOT EXISTS FOR (n:M) ON (n.k)");
    g.commit_owned(one).expect("the first commits");
    g.commit_owned(two).expect("the second finds both made, and commits nothing");
    assert!(shown(&g, "CONSTRAINTS").contains("c_n") && shown(&g, "INDEXES").contains("i_n"));
    // The plain form found made at its COMMIT is refused (Neo4j's R3), and
    // leaves the other transaction's alone.
    let one = ok(&g, g.open_txn(), "CREATE CONSTRAINT c_p FOR (n:P) REQUIRE n.id IS UNIQUE");
    let two = ok(&g, g.open_txn(), "CREATE CONSTRAINT c_p FOR (n:P) REQUIRE n.id IS UNIQUE");
    g.commit_owned(one).expect("the first commits");
    assert!(g.commit_owned(two).is_err(), "the plain form found made is refused");
    assert!(shown(&g, "CONSTRAINTS").contains("c_p"));
}

#[test]
fn a_commit_that_fails_leaves_nothing_of_its_transaction() {
    let g = graph();
    // Data the constraint would break: its build fails at the COMMIT, and the
    // index committed beside it is not made either.
    auto(&g, "CREATE (:V {id: 1}), (:V {id: 1})");
    let txn = ok(&g, g.open_txn(), "CREATE INDEX i_w FOR (n:W) ON (n.k)");
    let txn = ok(&g, txn, "CREATE CONSTRAINT c_v FOR (n:V) REQUIRE n.id IS UNIQUE");
    let r = g.commit_owned(txn);
    assert!(matches!(r, Err(GraphError::ConstraintViolation(_))), "{r:?}");
    assert!(!shown(&g, "CONSTRAINTS").contains("c_v"));
    assert!(!shown(&g, "INDEXES").contains("i_w"));
    // A constraint built, and an index another session declared under the
    // queued name meanwhile: the COMMIT is refused, and the constraint its
    // prepare built is dropped again.
    let txn = ok(&g, g.open_txn(), "CREATE CONSTRAINT c_ok FOR (n:K) REQUIRE n.id IS UNIQUE");
    let txn = ok(&g, txn, "CREATE INDEX i_dup FOR (n:J) ON (n.k)");
    auto(&g, "CREATE INDEX i_dup FOR (n:J) ON (n.k)");
    assert!(g.commit_owned(txn).is_err(), "the queued index found made is refused");
    assert!(!shown(&g, "CONSTRAINTS").contains("c_ok"), "what the prepare built went with it");
    assert!(shown(&g, "INDEXES").contains("i_dup"), "the other session's index stands");
}

#[test]
fn a_stop_before_the_commit_leaves_only_what_the_next_start_drops() {
    let store = Store::new();
    {
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        auto(&g, "CREATE CONSTRAINT c_before FOR (n:B) REQUIRE n.id IS UNIQUE");
        let txn = ok(&g, g.open_txn(), "CREATE CONSTRAINT c_before IF NOT EXISTS FOR (n:B) REQUIRE n.id IS UNIQUE");
        let txn = ok(&g, txn, "CREATE CONSTRAINT c_new FOR (n:New) REQUIRE n.id IS UNIQUE");
        // Prepared, its constraint built, and then the process stops: the
        // commit that would have decided it never runs.
        let prepared = g.prepare_schema_commit(txn).expect("prepares");
        assert!(!shown(&g, "CONSTRAINTS").contains("c_new"), "a prepared constraint is not shown");
        std::mem::forget(prepared);
    }
    // The next start finds the intent, drops what it lists, and only that: the
    // constraint that stood before, found made by the transaction's IF NOT
    // EXISTS, is not its to drop.
    let g = Graph::new(store, Realm(1), Namespace(1));
    let lines = g.recover_schema_intents();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("c_new"), "{lines:?}");
    let cs = shown(&g, "CONSTRAINTS");
    assert!(cs.contains("c_before") && !cs.contains("c_new"), "{cs:?}");
    assert!(g.recover_schema_intents().is_empty(), "the intent is gone");
}

#[test]
fn a_constraint_another_commit_built_and_has_not_decided_is_waited_out() {
    // Two boots of an application's schema setup at once: A's COMMIT has built
    // `kg` and not decided it. B's IF NOT EXISTS must not take it as made — A
    // may yet fail, and its revert drop it — so B waits, and makes it itself
    // once A is undone.
    let g = Arc::new(graph());
    let ddl = "CREATE CONSTRAINT kg IF NOT EXISTS FOR (n:Kg) REQUIRE n.id IS UNIQUE";
    let a = g.prepare_schema_commit(ok(&g, g.open_txn(), ddl)).expect("A prepares: kg built, undecided");
    let (done, finished) = mpsc::channel();
    let gb = Arc::clone(&g);
    let b = std::thread::spawn(move || {
        let r = gb.commit_owned(ok(&gb, gb.open_txn(), ddl));
        let _ = done.send(());
        r
    });
    assert!(finished.recv_timeout(Duration::from_millis(400)).is_err(), "B answered before A decided");
    g.rollback_owned(a);
    b.join().expect("B's thread").expect("B commits");
    assert!(shown(&g, "CONSTRAINTS").contains("kg"), "the constraint B was told of stands");

    // A drop waits too, and drops what A then committed (decided at its own
    // statement, outside a transaction).
    let a = g
        .prepare_schema_commit(ok(&g, g.open_txn(), "CREATE CONSTRAINT kh FOR (n:Kh) REQUIRE n.id IS UNIQUE"))
        .expect("A prepares kh");
    let (done, finished) = mpsc::channel();
    let gb = Arc::clone(&g);
    let b = std::thread::spawn(move || {
        auto(&gb, "DROP CONSTRAINT kh IF EXISTS");
        let _ = done.send(());
    });
    assert!(finished.recv_timeout(Duration::from_millis(400)).is_err(), "the drop answered before A decided");
    g.commit_owned(a).expect("A commits");
    b.join().expect("the drop's thread");
    assert!(!shown(&g, "CONSTRAINTS").contains("kh"), "the drop took what A committed");
}

#[test]
fn an_index_over_an_undecided_constraints_schema_waits_for_it() {
    // A range index over a uniqueness constraint's schema is answered as the
    // constraint's own. Over one a COMMIT holds undecided, IF NOT EXISTS must
    // not be answered as made: the COMMIT may be undone, and then no index
    // stands. It waits, and makes it once A is undone.
    let g = Arc::new(graph());
    let a = g
        .prepare_schema_commit(ok(&g, g.open_txn(), "CREATE CONSTRAINT kc FOR (n:Kc) REQUIRE n.id IS UNIQUE"))
        .expect("A prepares kc");
    let (done, finished) = mpsc::channel();
    let gb = Arc::clone(&g);
    let b = std::thread::spawn(move || {
        auto(&gb, "CREATE INDEX kc_id IF NOT EXISTS FOR (n:Kc) ON (n.id)");
        let _ = done.send(());
    });
    assert!(finished.recv_timeout(Duration::from_millis(400)).is_err(), "the index answered before A decided");
    g.rollback_owned(a);
    b.join().expect("the index's thread");
    assert!(shown(&g, "INDEXES").contains("kc_id"), "with A undone, the index is made");
    assert!(!shown(&g, "CONSTRAINTS").contains("kc"));
}

#[test]
fn a_commit_holding_constraints_of_its_own_never_waits_on_another() {
    // B holds `y` built and undecided. A's COMMIT builds `x`, then meets `y`:
    // waiting there, it could wait on a COMMIT that waits on `x`, and neither
    // would ever decide. It is answered as a conflict at once, a driver's
    // managed transaction's cue to run it again, and leaves nothing.
    let g = Arc::new(graph());
    let b = g
        .prepare_schema_commit(ok(&g, g.open_txn(), "CREATE CONSTRAINT y FOR (n:Y) REQUIRE n.id IS UNIQUE"))
        .expect("B prepares y");
    let a = ok(&g, g.open_txn(), "CREATE CONSTRAINT x FOR (n:X) REQUIRE n.id IS UNIQUE");
    let a = ok(&g, a, "CREATE CONSTRAINT y IF NOT EXISTS FOR (n:Y) REQUIRE n.id IS UNIQUE");
    let (done, finished) = mpsc::channel();
    let ga = Arc::clone(&g);
    let t = std::thread::spawn(move || {
        let r = ga.commit_owned(a);
        let _ = done.send(());
        r
    });
    finished.recv_timeout(Duration::from_secs(10)).expect("A answered: it did not wait holding `x`");
    assert!(matches!(t.join().expect("A's thread"), Err(GraphError::TxnConflict)));
    assert!(!shown(&g, "CONSTRAINTS").contains("x"), "A's own constraint went with it");
    g.commit_owned(b).expect("B commits");
    assert!(shown(&g, "CONSTRAINTS").contains("y"));
}

#[test]
fn a_property_encrypted_between_a_statement_and_its_commit_is_never_indexed() {
    use engram_crypto::column::Mode;
    use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
    use engram_graph::{ColumnCatalog, ColumnDef, ColumnPhase};
    use engram_store::AtRest;
    let rng = Arc::new(SystemKeyRng::new());
    let store = Store::with_at_rest(AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    ));
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    let ring = Arc::clone(store.at_rest().expect("at rest").ring());
    ring.provision(Realm(7), 1).expect("tenant key");
    // Each declared over `ssn` while it was plaintext, and queued.
    let constraint = ok(&g, g.open_txn(), "CREATE CONSTRAINT u_ssn FOR (p:P) REQUIRE p.ssn IS UNIQUE");
    let index = ok(&g, g.open_txn(), "CREATE INDEX i_ssn FOR (p:Q) ON (p.ssn)");
    // Then `ssn` is encrypted, before either COMMIT.
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "ssn".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(cat).expect("ssn encrypted");
    for txn in [constraint, index] {
        let r = g.commit_owned(txn);
        assert!(r.as_ref().is_err_and(|e| e.to_string().contains("`ssn` is encrypted")), "{r:?}");
    }
    assert!(!shown(&g, "CONSTRAINTS").contains("u_ssn"), "no constraint over an encrypted property");
    assert!(!shown(&g, "INDEXES").contains("i_ssn"), "no index over an encrypted property");
}

#[test]
fn a_scoped_drop_queued_in_a_transaction_is_decided_under_its_scope_at_the_commit() {
    let g = graph();
    auto(&g, "CREATE INDEX secret_code FOR (n:Secret) ON (n.code)");
    let scope = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(&["Secret"]) },
        types: Visibility::all(),
        denied_props: BTreeSet::new(),
    });
    // The COMMIT runs under no scope of its own: the drop it applies is still
    // decided under the statement's, which hides the index, so IF EXISTS of it
    // is nothing and it stands.
    let txn = with_access(Some(Arc::clone(&scope)), || ok(&g, g.open_txn(), "DROP INDEX secret_code IF EXISTS"));
    g.commit_owned(txn).expect("commits");
    assert!(shown(&g, "INDEXES").contains("secret_code"), "a hidden index is not a scoped session's to drop");
    // Without IF EXISTS the COMMIT answers it as missing, as autocommit does,
    // and not before: whether a hidden name exists is not told by when the
    // refusal comes.
    let (txn, r) = with_access(Some(Arc::clone(&scope)), || inside(&g, g.open_txn(), "DROP INDEX secret_code"));
    assert!(r.is_ok(), "queued, undecided: {r:?}");
    let missing = with_access(Some(Arc::clone(&scope)), || inside(&g, g.open_txn(), "DROP INDEX no_such_index")).1;
    assert!(missing.is_ok(), "a missing name is queued alike: {missing:?}");
    assert!(g.commit_owned(txn).is_err(), "refused at the commit");
    assert!(shown(&g, "INDEXES").contains("secret_code"));
}
