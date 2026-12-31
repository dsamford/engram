//! The values a statement read of its relationships are kept for the next one where there is room
//! beside the statement, and are no reason to refuse it or to send it another way where there is
//! none.
//!
//! The ceiling, the pool and the share are the process's: this file has one test.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak};
use engram_graph::{Graph, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const KEPT: &str = "graph.relationship property values kept for the next statement";
const NO_ROOM: &str = "graph.relationship property values not kept: no room beside their statement";
const GAVE_UP: &str = "interp.pipeline columns gave up past their statement's room: the general path answers";
const PIPES: usize = 20_000;
const READ: &str = "MATCH (p:Pot)<-[m:FILLS]-(t:Tap) WHERE m.mark >= 'a' RETURN count(m) AS n";

type Counts = BTreeMap<String, u64>;

fn run(g: &Graph, src: &str) -> (Result<Vec<Vec<Value>>, RunError>, Counts) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    engram_observe::with_counters(|| run_stmt(g, &stmt, BTreeMap::new()).map(|out| out.rows))
}

/// Each statement may hold `bytes`; as much as it likes for 0.
fn share(bytes: u64) {
    MEMORY_MAX_MB.store(1_000, Relaxed);
    STATEMENT_POOL.store(bytes, Relaxed);
    STATEMENT_SHARE_FLOOR.store(bytes.max(1 << 20), Relaxed);
}

/// [`READ`] with nothing kept before it, and `budget` for what it keeps: what was counted, and the
/// most it held.
fn cold(g: &Graph, budget: usize) -> (Counts, u64) {
    g.set_prop_column_budget(0);
    g.set_prop_column_budget(budget);
    let (rows, counts) = run(g, READ);
    let rows = rows.unwrap_or_else(|e| panic!("a statement went another way for a column it need not keep: {e}"));
    assert_eq!(count(&counts, GAVE_UP), 0, "a statement went another way for a column it need not keep: {counts:?}");
    assert_eq!(rows, [[Value::Int(PIPES as i64)]], "with a budget of {budget}");
    (counts, last_statement_peak())
}

fn count(counts: &Counts, what: &str) -> u64 {
    counts.get(what).copied().unwrap_or(0)
}

#[test]
fn a_statement_with_no_room_beside_it_is_answered_and_keeps_nothing() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    share(0);
    let mark = "a".repeat(100);
    let made = format!(
        "CREATE (p:Pot) WITH p UNWIND range(1, {PIPES}) AS i CREATE (:Tap)-[:FILLS {{mark: '{mark}' + toString(i)}}]->(p)"
    );
    run(&g, &made).0.expect("the fixture");

    let (counts, alone) = cold(&g, 0);
    assert_eq!(count(&counts, KEPT), 0, "the premise: with no budget nothing is kept: {counts:?}");
    let (counts, beside) = cold(&g, 1 << 30);
    assert_eq!(count(&counts, KEPT), 1, "the premise: it reads by the road that keeps: {counts:?}");
    assert!(beside > alone + (1 << 20), "the premise: keeping is the most it holds: {beside} against {alone}");

    share(alone + (beside - alone) / 2);
    let (counts, peak) = cold(&g, 1 << 30);
    assert_eq!(count(&counts, NO_ROOM), 1, "the statement's room was not asked: {counts:?}");
    assert_eq!((count(&counts, KEPT), g.memory_report().rel_prop_bytes), (0, 0));
    assert!(peak <= alone + (beside - alone) / 2, "it held {peak} bytes, past its share");
}
