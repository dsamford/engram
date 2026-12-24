//! A parallel path that declines asks its cheap questions before it builds
//! the morsel executor (ledger L-1219). `Graph::exec` wraps the installed
//! executor in a carrier for each of the statement's thread-local states a
//! worker must see — its projections, its list allowance, its access scope,
//! its column reader, its realm's count, its cancel flag, its key view — an
//! `Arc` apiece, every call. The grouped fold on the workers built all of
//! them and then declined a statement in a transaction, which never runs on
//! the workers.
//!
//! The executor is four workers wide and runs inline, so nothing declines
//! for want of workers; the answers are the serial ones either way.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, ScopedExec, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BUILT: &str = "graph.morsel executors built with the statement's carriers";

/// Four workers wide, run inline.
struct Wide;

impl ScopedExec for Wide {
    fn width(&self) -> usize {
        4
    }
    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        for i in 0..n {
            f(i);
        }
    }
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

#[test]
fn a_grouped_fold_in_a_transaction_builds_no_executor() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, "UNWIND range(0, 599) AS i CREATE (:L {k: i % 6, v: i})");
    g.set_exec(Some(Arc::new(Wide)));
    // Led by a carried constant, the shape the columnar stage takes, whose
    // fold is the one that may run on the workers.
    let grouped = "WITH 1 AS one MATCH (n:L) WITH n.k AS k, count(*) AS c RETURN k, c ORDER BY k";
    // Warm the label's columns, so the fold's stage reads them as it would
    // on a serving graph.
    let outside = rows(&g, grouped);
    assert_eq!(outside.len(), 6);
    // Its one input row is under every floor: it runs on this thread, and
    // builds no executor to decline.
    let (again, trace) = engram_observe::with_trace(|| rows(&g, grouped));
    assert_eq!(again, outside);
    let built = trace.counters().get(BUILT).copied().unwrap_or(0);
    assert_eq!(built, 0, "a stage of one row, under every floor, built the executor's carriers {built} time(s)");
    // In a transaction, nothing runs on the workers at all.
    let txn = g.open_txn();
    let (txn, (inside, trace)) = g.with_txn(txn, || engram_observe::with_trace(|| rows(&g, grouped)));
    g.rollback_owned(txn);
    assert_eq!(inside, outside, "the transaction's answer is the statement's");
    let built = trace.counters().get(BUILT).copied().unwrap_or(0);
    assert_eq!(
        built, 0,
        "a grouped fold in a transaction, which never runs on the workers, built the executor's carriers {built} time(s)"
    );
}
