#![allow(clippy::disallowed_methods)]
//! A statement counts what it changed, as Neo4j's result summary counts it
//! (ledger L-2371), whatever path its writes take: a `CALL {} IN
//! TRANSACTIONS` commits a transaction a batch and is counted whole, an
//! executor installed changes no count, and a statement that fails returns
//! no counts.
//!
//! And a count never says what the statement's scope hides (remediation
//! plan M8): a statement that would remove a property the session may not
//! read (`REMOVE`, `SET n = map`) is refused, and any removal that runs is
//! counted only where the session may read the property; a detach that
//! would take a relationship the session cannot see is refused; a node a
//! hidden label hides is not there to change. A refused statement sends no
//! counts.
//!
//! Neo4j's rule for each statement shape is held by engram-bolt's
//! `a_statement_reports_what_it_changed_as_neo4j_does`, against Neo4j
//! 5.26.27's answers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::parse_any;
use engram_graph::{
    AccessScope, Graph, GraphTxn, ScopedExec, StatementCounts, Visibility, run_stmt, run_stmt_counted, with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn ddl(g: &Graph, q: &str) {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e}"));
}

/// `q` as an autocommit statement, in the transaction a server puts around
/// one: its counts, or its refusal.
fn autocommit(g: &Graph, q: &str) -> Result<StatementCounts, String> {
    let stmt = parse_any(q).map_err(|e| e.to_string())?;
    let txn = g.open_txn();
    let (txn, r) = g.with_autocommit_txn(txn, || run_stmt_counted(g, &stmt, BTreeMap::new()));
    match r {
        Ok((_, counts)) => {
            g.commit_owned(txn).map_err(|e| e.to_string())?;
            Ok(counts)
        }
        Err(e) => {
            g.rollback_owned(txn);
            Err(e.to_string())
        }
    }
}

/// `q` with no transaction around it, each write publishing as it runs (an
/// embedding's direct write), under `scope`.
fn direct(g: &Graph, scope: Option<&Arc<AccessScope>>, q: &str) -> Result<StatementCounts, String> {
    let stmt = parse_any(q).map_err(|e| e.to_string())?;
    with_access(scope.cloned(), || run_stmt_counted(g, &stmt, BTreeMap::new()))
        .map(|(_, counts)| counts)
        .map_err(|e| e.to_string())
}

fn said(c: &StatementCounts) -> String {
    c.entries().iter().filter(|(_, n)| *n > 0).map(|(k, n)| format!("{k}={n}")).collect::<Vec<_>>().join(" ")
}

#[test]
fn a_call_in_transactions_is_counted_whole_across_its_batches() {
    let g = graph();
    let c = autocommit(&g, "UNWIND range(1, 25) AS i CALL { WITH i CREATE (:X {i: i}) } IN TRANSACTIONS OF 10 ROWS")
        .expect("runs");
    assert_eq!(said(&c), "nodes-created=25 properties-set=25 labels-added=25", "three batches, one statement");
}

#[test]
fn a_statement_that_fails_returns_no_counts() {
    let g = graph();
    let r = autocommit(&g, "UNWIND [1, 0] AS d CREATE (:X {v: 1 / d})");
    assert!(r.is_err(), "the premise: it fails part way: {r:?}");
    let c = autocommit(&g, "MATCH (n:X) RETURN count(n) AS n").expect("a read");
    assert!(c.is_empty(), "a read changes nothing, and nothing of the failed one is left to it: {c:?}");
}

/// A regression guard: the same writing statement counts the same on a
/// graph with an executor installed as on one with none. A write clause
/// writes its rows on the statement's own thread, so the executor may run
/// none of it; the statement's tally is handed to every worker all the
/// same, so a write moved onto one would still count (`counts`' own
/// tests).
#[test]
fn an_executor_installed_changes_no_count() {
    const Q: &str = "MATCH (s:Seed) UNWIND range(1, 300) AS i CREATE (:W {i: i, j: s.id})";
    let serial = graph();
    ddl(&serial, "UNWIND [1, 2] AS id CREATE (:Seed {id: id})");
    let one = direct(&serial, None, Q).expect("runs");
    let wide = graph();
    ddl(&wide, "UNWIND [1, 2] AS id CREATE (:Seed {id: id})");
    wide.set_exec(Some(Arc::new(TestExec(4)) as Arc<dyn ScopedExec>));
    wide.set_parallel_min_rows(2);
    let many = direct(&wide, None, Q).expect("runs");
    assert_eq!(said(&one), "nodes-created=600 properties-set=1200 labels-added=600");
    assert_eq!(many, one, "the same statement, the same counts");
}

fn scope(hidden_labels: &[&str], hidden_types: &[&str], denied: &[&str]) -> Arc<AccessScope> {
    let set = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
    Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(hidden_labels) },
        types: Visibility { only: None, hidden: set(hidden_types) },
        denied_props: set(denied),
    })
}

/// Refused, or counting nothing: either way no count says it was there.
fn says_nothing(r: Result<StatementCounts, String>) -> bool {
    r.map_or(true, |c| c.is_empty())
}

#[test]
fn a_removal_of_a_property_the_scope_denies_says_nothing_of_it() {
    let denied = scope(&[], &[], &["secret"]);
    let open = graph();
    ddl(&open, "CREATE (:P {id: 1, secret: 's'})");
    assert_eq!(
        said(&direct(&open, None, "MATCH (n:P {id: 1}) REMOVE n.secret").expect("runs")),
        "properties-set=1",
        "the control: a session that may read it is told it was there"
    );
    let g = graph();
    ddl(&g, "CREATE (:P {id: 1, secret: 's'})");
    let r = direct(&g, Some(&denied), "MATCH (n:P {id: 1}) REMOVE n.secret");
    assert!(r.is_err(), "a REMOVE of a property the session may not read is refused: {r:?}");
    for q in ["MATCH (n:P {id: 1}) SET n.secret = null", "MATCH (n:P {id: 1}) SET n += {secret: null}"] {
        let r = direct(&g, Some(&denied), q);
        assert!(says_nothing(r.clone()), "`{q}` says nothing of `secret`: {r:?}");
    }
    let r = direct(&g, Some(&denied), "MATCH (n:P {id: 1}) SET n = {a: 2}");
    assert!(r.is_err(), "a SET of the whole map, which would remove `secret`, is refused: {r:?}");
    // A write of it counts the write, whatever was there, which says nothing.
    if let Ok(c) = direct(&g, Some(&denied), "MATCH (n:P {id: 1}) SET n.secret = 't'") {
        assert_eq!(said(&c), "properties-set=1");
    }
}

#[test]
fn a_detach_that_would_take_a_hidden_relationship_is_refused_and_counts_nothing() {
    let g = graph();
    ddl(&g, "CREATE (:P {id: 2})-[:SECRET]->(:Q {id: 2})");
    let r = direct(&g, Some(&scope(&[], &["SECRET"], &[])), "MATCH (n:P {id: 2}) DETACH DELETE n");
    assert!(r.is_err(), "refused, so no count says a hidden relationship was there: {r:?}");
}

#[test]
fn a_node_a_hidden_label_hides_is_not_there_to_count() {
    let g = graph();
    ddl(&g, "CREATE (:H {id: 3})");
    let c = direct(&g, Some(&scope(&["H"], &[], &[])), "MATCH (n:H) REMOVE n:H").expect("runs");
    assert!(c.is_empty(), "nothing the session can see changed: {c:?}");
}

/// `q` inside `txn`, an explicit transaction: its counts at its RUN.
fn counted_inside(g: &Graph, txn: GraphTxn, q: &str) -> (GraphTxn, StatementCounts) {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let (txn, r) = g.with_txn(txn, || run_stmt_counted(g, &stmt, BTreeMap::new()));
    (txn, r.unwrap_or_else(|e| panic!("`{q}` in a transaction: {e}")).1)
}

/// A schema statement in an explicit transaction is counted at its RUN as
/// its COMMIT will decide it, as Neo4j's statement, which holds the schema
/// lock, reports it: a drop of what the transaction's own counted create
/// made counts; one of a constraint's own index, whose drop alone the COMMIT
/// refuses, does not; nor does one of a constraint another COMMIT holds built
/// and undecided, which SHOW does not list, nor a drop after a create that
/// queued behind that hold.
#[test]
fn a_schema_statement_in_a_transaction_is_counted_as_its_commit_will_decide() {
    let g = graph();
    let (txn, c) = counted_inside(&g, g.open_txn(), "CREATE INDEX ti FOR (n:T) ON (n.a)");
    assert_eq!(said(&c), "indexes-added=1");
    let (txn, c) = counted_inside(&g, txn, "DROP INDEX ti");
    assert_eq!(said(&c), "indexes-removed=1", "the drop of what this transaction made");
    g.commit_owned(txn).expect("commits");

    ddl(&g, "CREATE INDEX tv FOR (n:V) ON (n.a)");
    let (txn, c) = counted_inside(&g, g.open_txn(), "DROP INDEX tv");
    assert_eq!(said(&c), "indexes-removed=1", "the control: a drop of an index the catalogue holds");
    g.rollback_owned(txn);

    // An index under a uniqueness constraint's own name, over its schema, is
    // the constraint's (ledger L-2167): dropped with it, never alone.
    ddl(&g, "CREATE INDEX tu FOR (n:U) ON (n.k)");
    ddl(&g, "CREATE CONSTRAINT tu FOR (n:U) REQUIRE n.k IS UNIQUE");
    let (txn, c) = counted_inside(&g, g.open_txn(), "DROP INDEX tu");
    assert!(c.is_empty(), "a constraint's own index is not dropped alone: {c:?}");
    assert!(g.commit_owned(txn).is_err(), "the premise: its COMMIT refuses the drop");

    // Another COMMIT holds `kp` built and undecided.
    let held = g
        .prepare_schema_commit(
            counted_inside(&g, g.open_txn(), "CREATE CONSTRAINT kp FOR (n:Kp) REQUIRE n.id IS UNIQUE").0,
        )
        .expect("prepared: kp built, undecided");
    let (txn, c) = counted_inside(&g, g.open_txn(), "DROP CONSTRAINT kp IF EXISTS");
    assert!(c.is_empty(), "a constraint held undecided is not there to drop: {c:?}");
    g.rollback_owned(txn);
    let (txn, c) =
        counted_inside(&g, g.open_txn(), "CREATE CONSTRAINT kp IF NOT EXISTS FOR (n:Kp) REQUIRE n.id IS UNIQUE");
    assert!(c.is_empty(), "a create queued behind the hold, undecided, counts nothing: {c:?}");
    let (txn, c) = counted_inside(&g, txn, "DROP CONSTRAINT kp");
    assert!(c.is_empty(), "nor does the drop of what it may not make: {c:?}");
    g.rollback_owned(txn);
    g.rollback_owned(held);
}
