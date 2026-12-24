//! A WRITE WHOSE TARGET WAS COMMITTED AFTER ITS TRANSACTION BEGAN ANSWERS THE
//! CONFLICT IT IS (ledger L-2630).
//!
//! A statement that may write matches the graph as it stands, and a write reads
//! its target at its transaction's snapshot. A node or relationship another
//! transaction committed after this one began is matched, and the write does
//! not find it there. A delete was marked so that its commit is refused as a
//! conflict; every other write answered `Missing`, "node N does not exist", a
//! client's error that no driver and no autocommit runs again, though running
//! again is the remedy. Each write now answers `TxnConflict` there, and marks
//! the transaction so its commit is refused too. A target the committed store
//! does not hold either, never made or deleted before the transaction began,
//! and one the transaction deleted itself, answer `Missing` as before.
//!
//! One test for each write, both ways, at the graph's primitives; one of each
//! form a statement takes to them; and the delete a scope that names labels
//! lost without a word: the write check read the relationship's ends at the
//! snapshot, answered `Missing`, and the delete took that as a delete made.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, Graph, GraphError, RunError, Visibility, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn node(g: &Graph, label: &str, id: i64) -> u64 {
    let props = BTreeMap::from([("id".to_string(), Value::Int(id))]);
    g.create_node(&[label.to_string()], &props).expect("a node")
}

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), BTreeMap::new()).map(|r| r.rows)
}

/// A write to one target, by the graph's primitive.
type Write = fn(&Graph, Target) -> Result<(), GraphError>;

/// What a write is aimed at: a node, or a relationship, and a node that is in
/// every transaction's snapshot to stand at the relationship's other end.
#[derive(Clone, Copy)]
struct Target {
    id: u64,
    old: u64,
}

/// Each write a statement reaches that reads its target at its snapshot,
/// named as the assertion names it, and whether it aims at a relationship.
fn writes() -> Vec<(&'static str, bool, Write)> {
    vec![
        ("SET a property", false, |g, t| g.set_prop(true, t.id, "x", &Value::Int(1))),
        ("REMOVE a property", false, |g, t| g.set_prop(true, t.id, "id", &Value::Null)),
        ("SET a map", false, |g, t| g.set_props(true, t.id, &[("x", Value::Int(1)), ("y", Value::Int(2))])),
        ("SET a label", false, |g, t| g.add_labels(t.id, &["M".to_string()])),
        ("REMOVE a label", false, |g, t| g.remove_labels(t.id, &["L".to_string()])),
        ("CREATE a relationship from it", false, |g, t| g.create_rel(t.id, "R", t.old, &BTreeMap::new()).map(drop)),
        ("CREATE a relationship to it", false, |g, t| g.create_rel(t.old, "R", t.id, &BTreeMap::new()).map(drop)),
        ("adopt an imported identity", false, |g, t| g.adopt_identity(t.id, "outside-1")),
        ("SET a relationship's property", true, |g, t| g.set_prop(false, t.id, "x", &Value::Int(1))),
    ]
}

/// A target of the kind a write aims at, made now, beside `old`.
fn make(g: &Graph, rel: bool, old: u64, id: i64) -> u64 {
    let n = node(g, "L", id);
    if rel { g.create_rel(old, "RR", n, &BTreeMap::new()).expect("a relationship") } else { n }
}

/// Run `write` inside `txn`, which the caller opened earlier.
fn in_txn(g: &Graph, txn: engram_graph::GraphTxn, write: impl FnOnce() -> Result<(), GraphError>) -> (engram_graph::GraphTxn, Result<(), GraphError>) {
    g.with_txn(txn, write)
}

/// EACH WRITE OF A TARGET COMMITTED AFTER ITS TRANSACTION BEGAN ANSWERS THE
/// CONFLICT, AND ITS TRANSACTION'S COMMIT IS REFUSED. A transaction opens; the
/// target is committed after it, outside it; the write, inside it, answers
/// `TxnConflict` where it answered `Missing`, and committing the transaction
/// is refused as a conflict too, nothing published. Run again in a new
/// transaction, the write applies.
#[test]
fn each_write_of_a_target_committed_after_its_transaction_began_answers_the_conflict() {
    for (name, rel, write) in writes() {
        let g = graph();
        let old = node(&g, "L", 0);
        let txn = g.open_txn();
        let newer = make(&g, rel, old, 1);
        let (txn, got) = in_txn(&g, txn, || write(&g, Target { id: newer, old }));
        assert!(
            matches!(got, Err(GraphError::TxnConflict)),
            "{name}: a target committed after the transaction began answered {got:?}, not the conflict"
        );
        assert!(
            matches!(g.commit_owned(txn), Err(GraphError::TxnConflict)),
            "{name}: the transaction's commit was not refused as a conflict"
        );
        let again = g.open_txn();
        let (again, got) = in_txn(&g, again, || write(&g, Target { id: newer, old }));
        assert!(got.is_ok(), "{name}: run again in a new transaction, the write did not apply: {got:?}");
        g.commit_owned(again).unwrap_or_else(|e| panic!("{name}: the new transaction did not commit: {e:?}"));
    }
}

/// A TARGET THAT NEVER WAS, ONE DELETED BEFORE THE TRANSACTION BEGAN, AND ONE
/// THE TRANSACTION DELETED ITSELF STILL ANSWER `MISSING`. None is in the
/// committed store, or the transaction itself took it: no other transaction's
/// commit is behind it, and running again changes nothing.
#[test]
fn a_target_that_never_was_or_was_deleted_still_answers_missing() {
    for (name, rel, write) in writes() {
        let g = graph();
        let old = node(&g, "L", 0);
        // Never made.
        let txn = g.open_txn();
        let (txn, got) = in_txn(&g, txn, || write(&g, Target { id: 1_000_000, old }));
        g.rollback_owned(txn);
        assert!(matches!(got, Err(GraphError::Missing(..))), "{name}: a target that never was answered {got:?}");
        // Deleted, and the delete committed, before the transaction began.
        let gone = make(&g, rel, old, 2);
        if rel {
            g.delete_rel(gone).expect("the relationship deleted");
        } else {
            g.delete_node(gone, true).expect("the node deleted");
        }
        let txn = g.open_txn();
        let (txn, got) = in_txn(&g, txn, || write(&g, Target { id: gone, old }));
        g.rollback_owned(txn);
        assert!(
            matches!(got, Err(GraphError::Missing(..))),
            "{name}: a target deleted before the transaction began answered {got:?}"
        );
        // Deleted by the transaction itself.
        let mine = make(&g, rel, old, 3);
        let txn = g.open_txn();
        let (txn, got) = in_txn(&g, txn, || {
            (if rel { g.delete_rel(mine) } else { g.delete_node(mine, true) }).expect("deleted in the transaction");
            write(&g, Target { id: mine, old })
        });
        g.rollback_owned(txn);
        assert!(
            matches!(got, Err(GraphError::Missing(..))),
            "{name}: a target the transaction deleted itself answered {got:?}"
        );
    }
}

/// EACH FORM A STATEMENT TAKES TO THOSE WRITES ENDS AS THE CONFLICT. In a
/// transaction opened before the nodes were committed, a statement that
/// matches them — as a statement that may write matches the graph as it
/// stands — and writes them ended with "node N does not exist"; it ends with
/// the conflict now.
#[test]
fn each_writing_statement_on_a_node_committed_after_its_transaction_began_ends_as_the_conflict() {
    let statements = [
        "MATCH (n:L {id: 1}) SET n.x = 1",
        "MATCH (n:L {id: 1}) SET n += {x: 1, y: 2}",
        "MATCH (n:L {id: 1}) SET n:M",
        "MATCH (n:L {id: 1}) REMOVE n.id",
        "MATCH (n:L {id: 1}) REMOVE n:L",
        "MERGE (n:L {id: 1}) SET n.x = 1",
        "MATCH (n:L {id: 1}) CREATE (n)-[:R]->(:L {id: 9})",
        "MATCH (:L {id: 1})-[r:RR]->() SET r.x = 1",
        "UNWIND [0, 1] AS i MATCH (n:L {id: i}) SET n.x = i",
    ];
    for q in statements {
        let g = graph();
        node(&g, "L", 0);
        let txn = g.open_txn();
        run(&g, "CREATE (:L {id: 1})-[:RR]->(:L {id: 3})").expect("committed after the transaction began");
        let (txn, got) = g.with_txn(txn, || run(&g, q));
        g.rollback_owned(txn);
        assert!(
            matches!(got, Err(RunError::Graph(GraphError::TxnConflict))),
            "`{q}` on a node committed after its transaction began ended {got:?}, not as the conflict"
        );
    }
}

/// UNDER A SCOPE THAT NAMES LABELS, A DELETE OF A RELATIONSHIP COMMITTED AFTER
/// ITS TRANSACTION BEGAN IS NEVER ACKNOWLEDGED WITHOUT DELETING. The write
/// check reads a relationship's ends' labels when the session sees only some
/// labels, and read them at the snapshot: an end committed after it answered
/// `Missing`, the delete took that for a delete made, the statement answered,
/// the transaction — writing nothing — committed, and the relationship stood.
/// It ends as the conflict now, and run again the relationship is deleted.
#[test]
fn under_a_label_scope_a_delete_of_a_relationship_newer_than_its_transaction_is_never_lost() {
    let g = graph();
    node(&g, "V", 0);
    let scope = Arc::new(AccessScope {
        labels: Visibility {
            only: Some(["V".to_string()].into_iter().collect()),
            hidden: Default::default(),
        },
        types: Visibility::all(),
        denied_props: Default::default(),
    });
    let txn = g.open_txn();
    run(&g, "CREATE (:V {id: 1})-[:R]->(:V {id: 2})").expect("committed after the transaction began");
    let (txn, got) = g.with_txn(txn, || with_access(Some(Arc::clone(&scope)), || run(&g, "MATCH (:V)-[r:R]->(:V) DELETE r")));
    let committed = if got.is_ok() {
        g.commit_owned(txn)
    } else {
        g.rollback_owned(txn);
        Ok(())
    };
    let left = run(&g, "MATCH ()-[r:R]->() RETURN count(r) AS n").expect("count");
    assert!(
        matches!(got, Err(RunError::Graph(GraphError::TxnConflict))),
        "the delete under a label scope ended {got:?} (its transaction's commit {committed:?}), and the relationship \
         stood: {left:?}"
    );
    assert_eq!(left, vec![vec![Value::Int(1)]], "the refused delete removed the relationship");
    let again = g.open_txn();
    let (again, got) = g.with_txn(again, || with_access(Some(Arc::clone(&scope)), || run(&g, "MATCH (:V)-[r:R]->(:V) DELETE r")));
    got.expect("run again, the delete applies");
    g.commit_owned(again).expect("and commits");
    let left = run(&g, "MATCH ()-[r:R]->() RETURN count(r) AS n").expect("count");
    assert_eq!(left, vec![vec![Value::Int(0)]], "run again, the relationship was not deleted");
}
