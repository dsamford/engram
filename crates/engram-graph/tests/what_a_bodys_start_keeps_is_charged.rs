//! What a body looks for, where its value has to be worked out, is kept for the body's other rows: charged to the
//! statement for as long as it is kept, and given back with it.
//!
//! One test in this file, since it sets the process's own limits.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak, statement_bytes};
use engram_graph::{Graph, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MIB: u64 = 1024 * 1024;

#[test]
fn a_list_looked_for_in_a_body_is_held_on_its_statement() {
    let share_of = |bytes: u64| {
        MEMORY_MAX_MB.store(1000, Relaxed);
        STATEMENT_POOL.store(bytes, Relaxed);
        STATEMENT_SHARE_FLOOR.store(bytes, Relaxed);
    };
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_precision_locking(true);
    let run = |q: &str| {
        let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
        let (txn, r) = g.with_txn(g.open_txn(), || run_stmt(&g, &stmt, BTreeMap::new()));
        g.rollback_owned(txn);
        r.map(|r| r.rows)
    };
    let run_and_commit = |q: &str| {
        let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
        let (txn, r) = g.with_txn(g.open_txn(), || run_stmt(&g, &stmt, BTreeMap::new()));
        r.expect("the fixture");
        g.commit_owned(txn).expect("the fixture");
    };
    let places = std::mem::size_of::<Value>() as u64;
    // A list of 16 MiB of places, looked for by a body of ten rows, whose own look makes it anew and lets it go.
    let n = 16 * MIB / places;
    let q = format!("UNWIND range(1, 10) AS i CALL {{ MATCH (x:Leaf {{k: range(1, {n})}}) RETURN count(x) AS c }} RETURN sum(c) AS s");
    share_of(256 * MIB);
    // One node there is: a body that looks through a label nobody has looks at nothing.
    run_and_commit("CREATE (:Leaf {k: 1})");
    // The premise: what the body makes for itself, where nothing is kept for a commit.
    g.set_precision_locking(false);
    assert_eq!(run(&q).expect("well within the share"), vec![vec![Value::Int(0)]]);
    let alone = last_statement_peak();
    assert!(alone >= 12 * MIB, "the body makes no list of its own, so this shows nothing: {alone} bytes at the most");
    g.set_precision_locking(true);
    assert_eq!(run(&q).expect("well within the share"), vec![vec![Value::Int(0)]]);
    let peak = last_statement_peak();
    assert!(peak >= alone + 12 * MIB, "the list kept beside the one a row makes is on nobody's account: {peak} bytes at the most, and {alone} without it");
    assert_eq!(statement_bytes(), 0, "it is given back");
    // Past the share it is refused, and nothing stays behind.
    share_of(8 * MIB);
    let said = run(&q);
    assert!(matches!(said, Err(RunError::StatementMemory { .. })), "{said:?}");
    assert_eq!(statement_bytes(), 0, "it is given back");
}
