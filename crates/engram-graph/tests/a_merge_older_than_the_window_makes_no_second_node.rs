//! A MERGE IN A TRANSACTION OLDER THAN THE COMMIT WINDOW MAKES NO SECOND NODE
//! OF A KEY ANOTHER MADE MEANWHILE (ledger L-2773), with no uniqueness
//! constraint and precision locking on.
//!
//! What was committed beside a transaction is read from the store's commit
//! window, its last 65,536 committed keys, every tenant's together. A commit
//! whose transaction had begun before it tested its predicates against nothing.
//! It now reads the store for what was changed since. Here another tenant's
//! nodes push the window past the transaction.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use engram_cypher::parse_any;
use engram_graph::{Graph, GraphError, GraphTxn, QueryResult, run_stmt, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::{COMMITS_THAT_WALKED, Store};

/// One test at a time: they read the process's counters.
static ONE: Mutex<()> = Mutex::new(());

fn run(g: &Graph, src: &str) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}"))
}

fn open(g: &Graph, src: &str) -> GraphTxn {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_stmt(g, &stmt, BTreeMap::new()));
    r.unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    txn
}

fn refused(g: &Graph, txn: GraphTxn) -> bool {
    match g.commit_owned(txn) {
        Ok(()) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    }
}

fn doubled(g: &Graph) -> usize {
    run(g, "MATCH (n:Left) WITH n.key AS k, count(*) AS c WHERE c > 1 RETURN k").rows.len()
}

/// A tenant's graph with an index on the key and a node of its own, and
/// another tenant's beside it, over a store whose window keeps `window` keys.
fn graphs(window: usize) -> (Store, Graph, Graph) {
    let store = Store::new();
    store.set_commit_window_capacity(window);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let far = Graph::new(store.clone(), Realm(2), Namespace(1));
    run(&g, "CREATE INDEX left_key FOR (n:Left) ON (n.key)");
    run(&g, "CREATE (:Left {key: -1, seen: 0})");
    g.set_precision_locking(true);
    (store, g, far)
}

/// THE DUPLICATE, at the store's own window: one key and twenty thousand,
/// beside 65,537 keys of another tenant's.
#[test]
fn a_merge_older_than_the_window_is_refused_for_a_key_another_made() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for keys in [1, 20_000] {
        let (_store, g, far) = graphs(65_536);
        let load = format!("UNWIND range(1, {keys}) AS k MERGE (:Left {{key: k}})");
        let txn = open(&g, &load);
        run(&g, &format!("CREATE (:Left {{key: {keys}}})"));
        run(&far, "UNWIND range(1, 65537) AS i CREATE (:Far {i: i})");
        let walked = COMMITS_THAT_WALKED.load(Relaxed);
        assert!(refused(&g, txn), "{keys} key(s): committed beside a node another had made of one");
        assert_eq!(COMMITS_THAT_WALKED.load(Relaxed), walked + 1, "the premise: the window did not reach it");
        assert!(!refused(&g, open(&g, &load)), "run again it was refused");
        assert_eq!(doubled(&g), 0);
    }
}

/// And wherever the node has gone meanwhile; another key refuses nothing.
#[test]
fn it_is_refused_wherever_the_node_has_gone_and_for_no_other_key() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for place in ["the tail", "a segment", "a compacted segment"] {
        for (made, refuses) in [(7, true), (8, false)] {
            let (store, g, far) = graphs(20);
            let txn = open(&g, "MERGE (:Left {key: 7})");
            run(&g, &format!("CREATE (:Left {{key: {made}}})"));
            run(&far, "UNWIND range(1, 50) AS i CREATE (:Far {i: i})");
            if place != "the tail" {
                store.seal();
            }
            if place == "a compacted segment" {
                store.compact_all();
            }
            assert_eq!(refused(&g, txn), refuses, "a node of key {made}, in {place}");
        }
    }
}

/// A NODE THAT COMES TO MATCH refuses it, and one a reader was not told of,
/// changed in what the pattern does not ask, does not.
#[test]
fn a_node_that_comes_to_match_refuses_it() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for (beside, refuses) in [
        ("MATCH (n:Left {key: -1}) SET n.key = 7", true),
        ("CREATE (:Left:Kept {key: 7})", true),
        ("MATCH (n:Left {key: -1}) SET n.seen = 1", false),
        ("CREATE (:Kept {key: 7})", false),
    ] {
        let (_store, g, far) = graphs(20);
        let txn = open(&g, "MERGE (:Left {key: 7})");
        run(&g, beside);
        run(&far, "UNWIND range(1, 50) AS i CREATE (:Far {i: i})");
        assert_eq!(refused(&g, txn), refuses, "beside `{beside}`");
    }
}

/// ITS STATEMENT'S STOP ENDS THE COMMIT, and it publishes nothing.
#[test]
fn a_stop_ends_a_commit_that_walks() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let (_store, g, far) = graphs(20);
    let txn = open(&g, "MERGE (:Left {key: 7})");
    run(&far, "UNWIND range(1, 50) AS i CREATE (:Far {i: i})");
    let r = with_cancel(Some(Arc::new(AtomicBool::new(true))), || g.commit_owned(txn));
    assert!(matches!(r, Err(GraphError::Cancelled)), "{r:?}");
    assert_eq!(run(&g, "MATCH (n:Left {key: 7}) RETURN n.key").rows.len(), 0, "a stopped commit published");
}
