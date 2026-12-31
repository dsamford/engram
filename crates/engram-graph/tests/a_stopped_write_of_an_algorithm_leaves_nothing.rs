//! An algorithm's `write` hears a stop while it sets its properties, and what it
//! had set by then goes with the statement's transaction.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use engram_cypher::{Value, parse_statement};
use engram_graph::algo::{AlgoResult, AlgoValues, ComputedFrom};
use engram_graph::{Graph, GraphError, run_query, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const NODES: usize = 5_000;

/// The result of a run over all of `ids`, each with a value of its own.
fn result(g: &Graph, ids: Vec<u64>) -> AlgoResult {
    let values = AlgoValues::Count((1..=ids.len() as u64).collect());
    AlgoResult {
        algorithm: "degree".into(),
        ids,
        values,
        as_of: g.commit_seq(),
        iterations: 1,
        graphalytics: false,
        converged: true,
        outside: 0,
        relationships: 0,
        extra: Vec::new(),
        computed_from: ComputedFrom::Properties(Vec::new()),
    }
}

fn with_a_score(g: &Graph) -> Vec<Vec<Value>> {
    let q = parse_statement("MATCH (n:N) WHERE n.score IS NOT NULL RETURN count(n)").expect("parses");
    run_query(g, &q, BTreeMap::new()).expect("reads").rows
}

#[test]
fn a_write_that_is_stopped_ends_at_its_next_look_and_leaves_nothing() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let ids: Vec<u64> = (0..NODES).map(|_| g.create_node(&["N".into()], &BTreeMap::new()).expect("a node")).collect();
    let r = result(&g, ids);
    for batch in [700, 10_000] {
        let stop = Arc::new(AtomicBool::new(true));
        // As the server wraps a statement that writes.
        let (txn, written) = with_cancel(Some(Arc::clone(&stop)), || {
            g.with_autocommit_txn(g.open_txn(), || g.algo_write_back(&r, "score", batch))
        });
        g.rollback_owned(txn);
        assert!(matches!(written, Err(GraphError::Cancelled)), "a stopped write went on to its end: {written:?}");
        assert_eq!(with_a_score(&g), [[Value::Int(0)]], "a stopped write left some");

        stop.store(false, Ordering::Relaxed);
        let (txn, written) =
            with_cancel(Some(stop), || g.with_autocommit_txn(g.open_txn(), || g.algo_write_back(&r, "score", batch)));
        assert_eq!(written.expect("not stopped").0, NODES as u64);
        g.commit_owned(txn).expect("committed");
        assert_eq!(with_a_score(&g), [[Value::Int(NODES as i64)]]);
        let forget = engram_cypher::parse_any("MATCH (n:N) REMOVE n.score").expect("parses");
        engram_graph::run_stmt(&g, &forget, BTreeMap::new()).expect("removed");
    }
}
