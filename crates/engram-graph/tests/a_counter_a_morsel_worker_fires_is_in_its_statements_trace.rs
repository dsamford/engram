#![allow(clippy::disallowed_methods)]
//! A counter a morsel worker fires is in the trace of the statement whose
//! morsel it ran (ledger L-1240).
//!
//! A trace is its thread's own (`engram_observe::with_trace`), and the
//! test-lane executor runs every morsel on a thread of its own: a counter
//! fired there was recorded nowhere the test could read. A test asserting a
//! counter's absence under that executor then passed whether or not the
//! workers fired it, and one asserting its presence failed where the work
//! went parallel. The executor the tests share
//! (`support/morsel_exec.rs`) traces each worker and adds its counters to
//! the caller's, as the isolation differential's executor does.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{parse_any, parse_statement};
use engram_graph::{Graph, ScopedExec, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

fn ddl(g: &Graph, q: &str) {
    run_stmt(g, &parse_any(q).expect("parse"), BTreeMap::new()).expect("run");
}

fn counters(g: &Graph, q: &str) -> BTreeMap<String, u64> {
    let s = parse_statement(q).expect("parse");
    let (_, t) = engram_observe::with_trace(|| run_query(g, &s, BTreeMap::new()).expect("run"));
    t.counters().clone()
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// Every morsel's counter reaches the caller's trace, once.
#[test]
fn a_counter_every_morsel_fires_is_counted_once_per_morsel() {
    let exec = TestExec(4);
    let ((), t) = engram_observe::with_trace(|| {
        exec.for_each(16, &|_| engram_observe::count("test.morsel ran", 1));
    });
    assert_eq!(
        count(t.counters(), "test.morsel ran"),
        16,
        "the counters the executor's workers fired are not in the caller's trace: {:?}",
        t.counters()
    );
}

/// What a statement's hops read through the adjacency tables is counted the
/// same whether its rows are expanded on one thread or across the workers.
#[test]
fn a_statement_counts_on_the_workers_what_it_counts_on_one_thread() {
    const VISITS: &str = "graph.adjacency visit served by a table";
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ddl(&g, "UNWIND range(0, 499) AS i CREATE (:P {id: i, v: i % 7})");
    ddl(&g, "MATCH (a:P), (b:P) WHERE b.id = (a.id + 1) % 500 OR b.id = (a.id * 3) % 500 CREATE (a)-[:R]->(b)");
    let q = "MATCH (a:P)-[:R]->(b:P) RETURN a.v AS v, count(*) AS n ORDER BY v";
    // A walk builds the adjacency table the runs after it read.
    let _ = counters(&g, "MATCH (a:P)-[:R*1..3]->(b:P) RETURN count(DISTINCT b) AS n");
    let serial = counters(&g, q);
    g.set_exec(Some(Arc::new(TestExec(4)) as Arc<dyn ScopedExec>));
    g.set_parallel_expand(true);
    g.set_parallel_fold(true);
    g.set_parallel_group_fold(true);
    g.set_parallel_min_rows(2);
    let parallel = counters(&g, q);
    assert!(count(&serial, VISITS) > 0, "the premise: the serial run reads its hops through a table: {serial:?}");
    assert!(
        count(&parallel, "interp.pipeline fold parallel") > 0,
        "the premise: the rows were folded across the workers: {parallel:?}"
    );
    assert_eq!(
        count(&parallel, VISITS),
        count(&serial, VISITS),
        "the workers' reads are missing from the statement's trace: {parallel:?}"
    );
}
