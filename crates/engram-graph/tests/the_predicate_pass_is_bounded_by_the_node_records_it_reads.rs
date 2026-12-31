//! Under precision locking, the commit's predicate pass is bounded by the node
//! records committed meanwhile, the rows it reads, and a pass skipped is
//! exported (ledger L-2451).
//!
//! The store skipped the pass when the keys committed since the reader's
//! snapshot passed 4,096, counting every key: a node's record and every other
//! row its commit wrote, and every tenant's on the same store. A reader that
//! found no Depot 9 and wrote committed beside a Depot 9 made among 4,000
//! other nodes, which the pass would have read 4,001 records to refuse, and
//! beside one made while another tenant made 5,000 nodes. It now counts its
//! own tenant's node records alone, and refuses both. Among 5,000 of its own
//! the records are read before the commit latch, and it refuses there too
//! (ledger L-2770). For a reader older than the commit window, which keeps the
//! last 65,536 keys committed, the store's node records are walked in place of
//! it, and it refuses there too (ledger L-2773). The store's exported atomics
//! count each, with the records walked.
//!
//! One test, so no other in this binary moves the atomics between its reads.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::parse_statement;
use engram_graph::{Graph, GraphTxn, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}"));
}

fn open(g: &Graph, srcs: &[&str]) -> GraphTxn {
    let mut txn = g.open_txn();
    for src in srcs {
        let (t, ()) = g.with_txn(txn, || run(g, src));
        txn = t;
    }
    txn
}

fn depots(g: &Graph) -> String {
    let q = parse_statement("MATCH (d:Depot {n: 9}) RETURN count(d) AS k").expect("parse");
    format!("{:?}", run_query(g, &q, BTreeMap::new()).expect("count").rows)
}

/// The store's atomics, read together: the passes made before the latch, the
/// commits that walked for want of a window, and the records they looked at.
fn skips() -> [u64; 3] {
    [
        engram_store::PRECISION_TESTED_BEFORE_THE_LATCH.load(Relaxed),
        engram_store::COMMITS_THAT_WALKED.load(Relaxed),
        engram_store::RECORDS_WALKED_BY_COMMITS.load(Relaxed),
    ]
}

/// T1 finds no Depot 9 and writes; T2 makes a Depot 9 among `others` other
/// nodes and commits; then T1 commits. The store's window keeps `window`
/// keys where one is given. T1's verdict, and the movement of `skips`.
fn staged(precise: bool, others: usize, window: Option<usize>) -> (Result<(), String>, [u64; 3]) {
    let store = Store::new();
    if let Some(keys) = window {
        store.set_commit_window_capacity(keys);
    }
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(0, 2) AS d CREATE (:Depot {n: d})");
    run(&g, "CREATE (:Marker {n: 0})");
    g.set_precision_locking(precise);
    let t1 = open(&g, &["MATCH (d:Depot {n: 9}) RETURN count(d) AS k", "MATCH (m:Marker) SET m.seen = 1"]);
    let fillers = format!("UNWIND range(1, {others}) AS i CREATE (:Filler {{i: i}})");
    let t2 = open(&g, &[&fillers, "CREATE (:Depot {n: 9})"]);
    g.commit_owned(t2).expect("T2 commits");
    let before = skips();
    let r = g.commit_owned(t1).map(|_| ()).map_err(|e| format!("{e:?}"));
    let after = skips();
    assert_eq!(depots(&g), "[[Int(1)]]", "T2's Depot 9 stands, once");
    (r, [after[0] - before[0], after[1] - before[1], after[2] - before[2]])
}

#[test]
fn the_predicate_pass_is_bounded_by_the_node_records_it_reads() {
    // The control: with no other node made, the phantom refuses the commit.
    let (r, moved) = staged(true, 0, None);
    assert!(r.as_ref().is_err_and(|e| e.contains("Conflict")), "the control: a Depot 9 made meanwhile did not refuse the reader: {r:?}");
    assert_eq!(moved, [0, 0, 0]);

    // 4,000 other nodes: 4,001 node records to read, under the bound.
    let (r, moved) = staged(true, 4_000, None);
    assert!(r.as_ref().is_err_and(|e| e.contains("Conflict")), "the pass was skipped under its bound in records: {r:?}");
    assert_eq!(moved, [0, 0, 0], "a pass under its bound in records was counted as skipped");

    // 5,000: past it, read before the latch and counted, and refused.
    let (r, moved) = staged(true, 5_000, None);
    assert!(r.as_ref().is_err_and(|e| e.contains("Conflict")), "past the bound the pass was skipped: {r:?}");
    assert_eq!(moved, [1, 0, 0], "the pass before the latch was not counted as one");
    let max = engram_store::PRECISION_DELTA_MAX.load(Relaxed);
    assert!(max >= 5_001, "the gauge: {max}");

    // Older than the window: T2 committed more keys than it keeps, so the
    // delta cannot be read: the records are walked, and counted apart. A window
    // of 1,000 keys stands in for 65,536.
    let (r, moved) = staged(true, 1_000, Some(1_000));
    assert!(r.as_ref().is_err_and(|e| e.contains("Conflict")), "a reader older than the window went untested: {r:?}");
    assert_eq!(moved[..2], [0, 1], "the walk for want of a window was not counted as one");
    assert!((1..=1_006).contains(&moved[2]), "records walked: {moved:?}");

    // Without precision locking nothing is guarded, skipped or counted.
    let (r, moved) = staged(false, 5_000, None);
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(moved, [0, 0, 0]);

    // Another tenant's commits on the same store: 5,000 of its nodes are
    // none of the reader's records, so the pass runs and refuses.
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let other = Graph::new(store, Realm(1), Namespace(2));
    run(&g, "UNWIND range(0, 2) AS d CREATE (:Depot {n: d})");
    run(&g, "CREATE (:Marker {n: 0})");
    g.set_precision_locking(true);
    let t1 = open(&g, &["MATCH (d:Depot {n: 9}) RETURN count(d) AS k", "MATCH (m:Marker) SET m.seen = 1"]);
    run(&other, "UNWIND range(1, 5000) AS i CREATE (:Filler {i: i})");
    let t2 = open(&g, &["CREATE (:Depot {n: 9})"]);
    g.commit_owned(t2).expect("T2 commits");
    let before = skips();
    let r = g.commit_owned(t1).map(|_| ()).map_err(|e| format!("{e:?}"));
    let after = skips();
    assert!(r.as_ref().is_err_and(|e| e.contains("Conflict")), "another tenant's nodes skipped the reader's pass: {r:?}");
    assert_eq!(after[..2], before[..2], "{before:?} {after:?}");
}
