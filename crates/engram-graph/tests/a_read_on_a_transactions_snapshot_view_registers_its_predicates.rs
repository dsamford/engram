#![allow(clippy::disallowed_methods)]
//! A READ ON A TRANSACTION'S SNAPSHOT VIEW REGISTERS ITS PREDICATES (ledger
//! L-2382).
//!
//! A served explicit transaction that has written nothing reads at its
//! snapshot; once its graph has moved past it, from a point-in-time view of
//! the graph (`Graph::view_at_snapshot`, engram-bolt's `read_at_snapshot`),
//! with the transaction installed so what it reads is in the read set its
//! COMMIT validates should it write later. Under precision locking that read
//! also registers its predicates, which refuse the COMMIT if another
//! transaction committed a row they match meanwhile: the phantom. The view
//! was not lent the graph's precision-locking switch, so a read on it
//! registered none, and a transaction that read there and then wrote
//! committed beside the phantom its read missed. Held as a differential: the
//! same race on the graph itself, which stands at the snapshot, and on the
//! view, end alike.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Arc<Graph> {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_precision_locking(true);
    Arc::new(g)
}

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("`{q}`: {e}"))
        .rows
}

/// The race: a transaction reads `(:Item {k: 1})`, finds none, another
/// commits one, and the first then writes. On `view` or on the graph itself.
fn race(on_view: bool) -> Result<(), GraphError> {
    let g = graph();
    run(&g, "CREATE (:Item {k: 0})");
    let (txn, at) = g.open_txn_at();
    // The graph moves past the snapshot, so a served read takes the view.
    run(&g, "CREATE (:Elsewhere {k: 0})");
    let read = parse_any("MATCH (n:Item {k: 1}) RETURN count(n) AS n").expect("parses");
    let (txn, found, hold) = if on_view {
        let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
        let (txn, r) = g.with_txn(txn, || run_stmt(&view, &read, BTreeMap::new()));
        (txn, r, Some((view, hold)))
    } else {
        let (txn, r) = g.with_txn(txn, || run_stmt(&g, &read, BTreeMap::new()));
        (txn, r, None)
    };
    assert_eq!(found.expect("the read").rows, vec![vec![Value::Int(0)]], "the read finds none");
    // The phantom, committed by another transaction.
    run(&g, "CREATE (:Item {k: 1})");
    let write = parse_any("CREATE (:Decided {on: 'no item 1'})").expect("parses");
    let (txn, w) = g.with_txn(txn, || run_stmt(&g, &write, BTreeMap::new()));
    w.expect("the write");
    drop(hold);
    g.commit_owned(txn)
}

#[test]
fn a_phantom_into_a_read_on_the_snapshot_view_refuses_the_commit_as_one_into_a_read_on_the_graph() {
    let on_graph = race(false);
    assert!(matches!(on_graph, Err(GraphError::TxnConflict)), "the control, on the graph: {on_graph:?}");
    let on_view = race(true);
    assert!(
        matches!(on_view, Err(GraphError::TxnConflict)),
        "a read on the transaction's snapshot view registered no predicate: {on_view:?}"
    );
}

/// The view holds the graph's switch whichever way it is set, and is lent it
/// again as the graph's settings move (`Graph::view_refreshed`).
#[test]
fn a_snapshot_view_holds_its_graphs_precision_locking_switch() {
    let g = graph();
    let (txn, at) = g.open_txn_at();
    run(&g, "CREATE (:Elsewhere {k: 0})");
    let (view, hold) = g.view_at_snapshot(&at).expect("the view");
    assert!(view.precision_locking_enabled(), "lent on");
    g.set_precision_locking(false);
    let view = g.view_refreshed(&Arc::new(view)).expect("the view, again");
    assert!(!view.precision_locking_enabled(), "lent off again");
    drop((view, hold));
    g.rollback_owned(txn);
}

/// A transaction that only read commits whatever was committed meanwhile: its
/// reads on its view register predicates now, and a commit that wrote nothing
/// tests none of them, nor builds them.
#[test]
fn a_transaction_that_only_read_on_its_view_commits() {
    let g = graph();
    run(&g, "CREATE (:Item {k: 0})");
    let (txn, at) = g.open_txn_at();
    run(&g, "CREATE (:Elsewhere {k: 0})");
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let read = parse_any("MATCH (n:Item {k: 1}) RETURN count(n) AS n").expect("parses");
    let (txn, r) = g.with_txn(txn, || run_stmt(&view, &read, BTreeMap::new()));
    r.expect("the read");
    run(&g, "CREATE (:Item {k: 1})");
    drop((view, hold));
    g.commit_owned(txn).expect("a transaction that wrote nothing commits");
}
