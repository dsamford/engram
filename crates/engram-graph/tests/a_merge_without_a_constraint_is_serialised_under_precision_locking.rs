#![allow(non_snake_case)]
//! Precision locking, extended (the remediation plan's A2): a MERGE's own
//! pattern, and a MATCH whose map READS THE ROW, register their predicates
//! per row — so the phantoms they left open are closed when precision
//! locking is on.
//!
//! The race is made deterministic with the MERGE race hook: between the
//! MERGE's empty match and its create, another writer — a real second
//! thread, so outside this transaction — commits the node the MERGE is
//! about to create. With no constraint to refuse the second create:
//!
//! * precision locking OFF: both commit — a DUPLICATE (the anomaly A2 names);
//! * precision locking ON: the MERGE's commit sees a committed row its
//!   predicate matches, conflicts, and a re-run finds the winner — one node.
//!
//! The correlated MATCH is the same phantom through a map like `{k: k}`
//! that `Restriction::extract` cannot see before the statement runs.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn count(g: &Graph, src: &str) -> i64 {
    match run(g, src)[0][0] {
        Value::Int(n) => n,
        ref other => panic!("{other:?}"),
    }
}

/// A graph with the label and property already minted. A label or property
/// no one has minted yet is registered by its name, and races the same way:
/// `a_phantom_into_a_name_never_used_is_refused_as_into_one_in_use`.
fn graph(precision: bool) -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    run(&g, "CREATE (:P {k: 0})");
    g.set_precision_locking(precision);
    g
}

/// Install a race hook that commits `(:P {k})` from ANOTHER thread — outside
/// the running transaction — the moment the MERGE finds nothing.
fn competitor(g: &Arc<Graph>, k: i64) {
    let other = Arc::clone(g);
    g.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
        let other = Arc::clone(&other);
        std::thread::scope(|s| {
            s.spawn(move || run(&other, &format!("CREATE (:P {{k: {k}}})")));
        });
    })));
}

/// Run `src` in one explicit transaction and commit it.
fn in_txn(g: &Graph, src: &str) -> Result<(), GraphError> {
    let stmt = parse_any(src).expect("parses");
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_stmt(g, &stmt, BTreeMap::new()));
    r.expect("the statement runs");
    g.commit_owned(txn)
}

#[test]
fn off_a_racing_merge_duplicates_and_on_it_conflicts_and_converges() {
    // OFF: the anomaly, reproduced.
    let g = graph(false);
    competitor(&g, 1);
    in_txn(&g, "MERGE (n:P {k: 1})").expect("commits");
    assert_eq!(count(&g, "MATCH (n:P {k: 1}) RETURN count(n)"), 2, "the duplicate A2 is about");

    // ON: the same race conflicts; the re-run finds the winner.
    let g = graph(true);
    competitor(&g, 1);
    let e = in_txn(&g, "MERGE (n:P {k: 1})").expect_err("the phantom is caught");
    assert!(matches!(e, GraphError::TxnConflict), "{e:?}");
    // The hook fired once; the retry takes the match arm.
    in_txn(&g, "MERGE (n:P {k: 1})").expect("the re-run commits");
    assert_eq!(count(&g, "MATCH (n:P {k: 1}) RETURN count(n)"), 1, "one node");
}

#[test]
fn a_merge_whose_map_reads_the_row_is_covered_per_row() {
    let g = graph(true);
    competitor(&g, 2);
    let e = in_txn(&g, "UNWIND [1, 2, 3] AS k MERGE (n:P {k: k})").expect_err("caught");
    assert!(matches!(e, GraphError::TxnConflict), "{e:?}");
    in_txn(&g, "UNWIND [1, 2, 3] AS k MERGE (n:P {k: k})").expect("re-run");
    for k in 1..=3 {
        assert_eq!(count(&g, &format!("MATCH (n:P {{k: {k}}}) RETURN count(n)")), 1, "k = {k}");
    }
}

#[test]
fn a_correlated_match_registers_its_predicate_per_row() {
    for (precision, conflicts) in [(false, false), (true, true)] {
        let g = graph(precision);
        let stmt = parse_any(
            "UNWIND [5, 6] AS k OPTIONAL MATCH (n:P {k: k}) \
             WITH k, count(n) AS seen CREATE (:Seen {k: k, seen: seen})",
        )
        .expect("parses");
        let txn = g.open_txn();
        let (txn, r) = g.with_txn(txn, || run_stmt(&g, &stmt, BTreeMap::new()));
        r.expect("runs");
        // The phantom: a `(:P {k: 6})` committed after the read saw none.
        let other = Arc::clone(&g);
        std::thread::scope(|s| {
            s.spawn(move || run(&other, "CREATE (:P {k: 6})"));
        });
        let result = g.commit_owned(txn);
        assert_eq!(
            matches!(result, Err(GraphError::TxnConflict)),
            conflicts,
            "precision locking {precision}: {result:?}"
        );
    }
}

#[test]
fn an_unrelated_commit_does_not_conflict() {
    let g = graph(true);
    g.set_merge_race_hook_for_test(Some(Arc::new({
        let other = Arc::clone(&g);
        move |_: &Graph| {
            let other = Arc::clone(&other);
            std::thread::scope(|s| {
                // Another key: the MERGE's predicate does not match it.
                s.spawn(move || run(&other, "CREATE (:P {k: 99})"));
            });
        }
    })));
    in_txn(&g, "MERGE (n:P {k: 7})").expect("no phantom, no conflict");
    assert_eq!(count(&g, "MATCH (n:P) RETURN count(n)"), 3);
}
