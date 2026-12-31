//! The nodes a statement leaves short of a required property are kept for its transaction's commit,
//! and are charged to the statement as it goes, with the writes it buffers.
//!
//! The one test of its binary: it governs the process's memory.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::parse_any;
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, take_last_statement_peak};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MIB: u64 = 1024 * 1024;

/// The most a statement making 60,000 people without a name was charged, `name` being required of
/// `label`.
fn peak(label: &str) -> u64 {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let run = |q: &str| run_stmt(&g, &parse_any(q).expect("parses"), BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    run(&format!("CREATE CONSTRAINT c FOR (n:{label}) REQUIRE n.name IS NOT NULL"));
    take_last_statement_peak();
    let (txn, _) = g.with_txn(g.open_txn(), || run("UNWIND range(1, 60000) AS k CREATE (:Person {k: k})"));
    g.rollback_owned(txn);
    take_last_statement_peak()
}

#[test]
fn a_statement_is_charged_for_the_nodes_its_commit_will_ask_again() {
    // A ceiling governed, so that a statement is metered, and nothing bounded.
    MEMORY_MAX_MB.store(1000, Relaxed);
    STATEMENT_POOL.store(0, Relaxed);
    STATEMENT_SHARE_FLOOR.store(64 * MIB, Relaxed);
    let (noted, not) = (peak("Person"), peak("Cactus"));
    assert!(not > MIB, "the premise: the statement is metered: {not}");
    assert!(noted >= not + MIB, "60,000 noted nodes are on no meter: {noted} beside {not}");
}
