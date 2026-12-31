#![allow(clippy::disallowed_methods)]
//! A seek's rows are read from their records a batch at a time and over the
//! executor, not each by itself on the statement's thread (ledger L-2779).
//!
//! `MATCH (e:Run) WHERE e.status IN ['pending', 'running'] AND .. RETURN e ORDER
//! BY e.started DESC LIMIT 500` sought its runs by their status and then read
//! record after record, long texts and all, for the few its WHERE keeps.
//!
//! Held here: the batches are taken, and a LIMIT with no order reads little past
//! what fills it; the rows are those of one read at a time (a seek that is off
//! walks the label); a node deleted as the rows are read is left out; a
//! transaction reads its own writes, and one that writes on what it read still
//! notes every row.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt, set_node_read_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;
use morsel_exec::TestExec;

const BATCH: &str = "interp.columnar sought rows read a batch at a time";
const TOGETHER: &str = "graph.nodes read together by projected reads";

/// The runs, and those of them that wait: 100 `pending` and 100 `running`,
/// taken in turn with the 6,800 that are done.
const RUNS: i64 = 7_000;
const WAIT: i64 = 200;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e}")).rows
}

fn counted(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    engram_observe::with_counters(|| run(g, src))
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// Every 35th run waits. `updated` is on two of three, `lease` on every fourth.
fn runs() -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    run(&g, "CREATE INDEX run_status FOR (e:Run) ON (e.status)");
    run(
        &g,
        &format!(
            "UNWIND range(0, {RUNS} - 1) AS i CREATE (:Run {{n: i, started: (i * 7919) % 5000, \
             updated: CASE WHEN i % 3 = 0 THEN null ELSE i END, lease: CASE WHEN i % 4 = 0 THEN i ELSE null END, \
             status: CASE WHEN i % 35 <> 0 THEN 'done' WHEN i % 70 = 0 THEN 'pending' ELSE 'running' END}})"
        ),
    );
    // No column is kept: the rows come from their records.
    g.set_prop_column_budget(0);
    g
}

const SOUGHT: &str = "MATCH (e:Run) WHERE e.status IN ['pending', 'running']";

/// THE ROWS ARE READ TOGETHER, on one thread or several, and are the rows the
/// label's walk gives, in the order it gives them.
#[test]
fn a_seeks_rows_are_read_together_and_are_the_same_rows() {
    let g = runs();
    for src in [
        format!("{SOUGHT} AND toString(coalesce(e.updated, e.started)) < '3' AND (e.lease IS NULL OR e.lease < 5000) RETURN e ORDER BY e.started DESC LIMIT 50"),
        format!("{SOUGHT} RETURN e.n AS n, e.updated AS u ORDER BY e.started, e.n"),
        format!("{SOUGHT} RETURN e.n AS n"),
        format!("{SOUGHT} AND e.lease IS NULL RETURN count(e) AS n, sum(e.updated) AS s"),
        format!("{SOUGHT} RETURN DISTINCT e.status AS s, e.lease IS NULL AS l ORDER BY s, l"),
    ] {
        g.set_property_seek(false);
        let want = run(&g, &src);
        g.set_property_seek(true);
        assert!(!want.is_empty(), "{src}");
        for width in [1, 4] {
            g.set_exec(Some(Arc::new(TestExec(width))));
            let (got, c) = counted(&g, &src);
            assert_eq!(got, want, "{width} wide: other rows than the label's walk gives: {src}");
            // 16, 32, 64 and the 88 left.
            assert_eq!(count(&c, BATCH), 4, "{width} wide: the rows were read one at a time: {src}: {c:#?}");
            assert_eq!(count(&c, TOGETHER), WAIT as u64, "{width} wide: {src}");
        }
    }
}

/// A LIMIT WITH NO ORDER reads the newest first and stops: at most the batch
/// that fills it is read past it.
#[test]
fn a_limit_reads_little_past_what_fills_it() {
    let g = runs();
    let (got, c) = counted(&g, &format!("{SOUGHT} RETURN e.n AS n LIMIT 5"));
    let newest: Vec<Vec<Value>> = (0..RUNS).filter(|i| i % 35 == 0).rev().take(5).map(|i| vec![Value::Int(i)]).collect();
    assert_eq!(got, newest.into_iter().rev().collect::<Vec<_>>(), "the page is not the newest runs");
    assert_eq!(count(&c, TOGETHER), 16, "more was read than the first batch: {c:#?}");
}

/// A NODE DELETED BEFORE ITS BATCH IS READ IS LEFT OUT, and the others stand.
#[test]
fn a_run_deleted_as_the_rows_are_read_is_left_out() {
    let g = runs();
    let other = Arc::clone(&g);
    let mut left = 1;
    set_node_read_hook_for_test(Some(Box::new(move |_: &Graph, id: u64| {
        if left == 0 {
            return;
        }
        left -= 1;
        let g = Arc::clone(&other);
        std::thread::spawn(move || run(&g, &format!("MATCH (n) WHERE id(n) = {id} DETACH DELETE n")))
            .join()
            .expect("the delete");
    })));
    let got = run(&g, &format!("{SOUGHT} RETURN e.n AS n"));
    set_node_read_hook_for_test(None);
    assert_eq!(got.len() as i64, WAIT - 1, "a run that was deleted has a row, or another has none");
    assert!(got.iter().all(|r| matches!(r[0], Value::Int(_))), "{got:?}");
}

/// A TRANSACTION THAT MAY WRITE NOTES EVERY ROW IT READ: another session's
/// change to one of them refuses its commit. And once it has written it reads
/// its own writes.
#[test]
fn a_transactions_rows_are_noted_and_its_own_writes_read() {
    let g = runs();
    // By the records it read, and by no range they stand for.
    g.set_precision_locking(false);
    let (txn, c) = g.with_txn(g.open_txn(), || {
        let (got, c) = counted(&g, &format!("{SOUGHT} RETURN e.n AS n, e.updated AS u"));
        assert_eq!(got.len() as i64, WAIT);
        c
    });
    assert_eq!(count(&c, BATCH), 0, "{c:#?}");
    run(&g, "MATCH (e:Run {n: 70}) SET e.updated = -5");
    let (txn, ()) = g.with_txn(txn, || {
        run(&g, "CREATE (:Told {of: 'the runs'})");
    });
    assert!(g.commit_owned(txn).is_err(), "a row it read was changed beside it, and it committed");

    let (txn, ()) = g.with_txn(g.open_txn(), || {
        run(&g, "MATCH (e:Run {n: 70}) SET e.updated = -1");
        run(&g, "MATCH (e:Run {n: 71}) SET e.status = 'running'");
        let got = run(&g, &format!("{SOUGHT} RETURN e.n AS n, e.updated AS u"));
        assert_eq!(got.len() as i64, WAIT + 1, "the run it set to running is not among them");
        assert!(got.contains(&vec![Value::Int(70), Value::Int(-1)]), "its own write was not read: {got:?}");
    });
    g.rollback_owned(txn);
}

/// ONE THAT COUNTS THEM ALONE takes a road of its own, over the sought rows as well: a
/// change of a row it counted refuses its commit.
#[test]
fn a_transactions_counted_rows_are_noted() {
    let g = runs();
    // By the records it read, and by no range they stand for.
    g.set_precision_locking(false);
    let (txn, c) = g.with_txn(g.open_txn(), || {
        let (got, c) = counted(&g, &format!("{SOUGHT} AND e.updated > 0 RETURN count(e) AS n"));
        // Every third of those that wait has no `updated`.
        let some = (0..RUNS).filter(|i| i % 35 == 0 && i % 3 != 0).count() as i64;
        assert_eq!(got, [vec![Value::Int(some)]]);
        run(&g, "CREATE (:Told {of: 'the count'})");
        c
    });
    assert!(count(&c, "interp.columnar aggregate scans") > 0, "the premise: counted over the rows it sought: {c:#?}");
    run(&g, "MATCH (e:Run {n: 70}) SET e.updated = -5");
    assert!(g.commit_owned(txn).is_err(), "a row it counted was changed beside it, and it committed");
}
