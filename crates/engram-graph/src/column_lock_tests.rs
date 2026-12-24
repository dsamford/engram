//! The property-column cache's lock, taken one way (ledger L-2626): a lock
//! found held by another thread is counted before it is waited for; the
//! cache is locked in one place in the code; work the size of a column panics
//! in a build with the test hooks where it runs under that lock, but for the
//! work the cache's code still does there; and every fold that lands is
//! counted by who read the column.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::{ColumnReader, Graph, counters, run_query, run_stmt};

/// Every member's `p`, read whole: what keeps `p`'s column.
const LIST: &str = "MATCH (a:A) RETURN a.i AS i, a.p AS p";

/// The write a fold folds: twelve members' `p` changed.
const CHANGE: &str = "MATCH (a:A) WHERE a.i % 50 = 3 SET a.p = 'changed'";

/// Six hundred `:A`, `i` indexed and `p` a short text on each, their writes
/// noted on the cached columns for a fold.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_restamp(true);
    run(&g, "UNWIND range(0, 599) AS i CREATE (:A {i: i, p: 'v' + toString(i)})");
    g
}

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_query(g, &engram_cypher::parse_statement(q).expect("parse"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e:?}"))
        .rows
}

/// A write as the server runs it: a statement in a transaction of its own.
fn commit(g: &Graph, q: &str) {
    g.begin_txn().expect("begin");
    run_stmt(g, &engram_cypher::parse_any(q).expect("parse"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e:?}"));
    g.commit_txn().expect("commit");
}

fn n(t: &engram_observe::Trace, k: &str) -> u64 {
    t.counters().get(k).copied().unwrap_or(0)
}

/// A LOCK FOUND HELD IS COUNTED, AND WAITED FOR. This thread holds the
/// cache's lock while another asks for it: the other counts the lock found
/// taken, waits, and has its answer once the lock is let go.
#[test]
fn a_lock_found_held_is_counted_and_waited_for() {
    let g = graph();
    run(&g, LIST);
    let before = counters::PROP_COLUMN_LOCK_FOUND_TAKEN.load(Relaxed);
    let (found, held) = std::thread::scope(|s| {
        let guard = g.columns_lock();
        let reader = s.spawn(|| g.cached_prop_columns().len());
        // Until the reader has found the lock held: a bounded spin, no clock.
        let mut spins = 0u64;
        while counters::PROP_COLUMN_LOCK_FOUND_TAKEN.load(Relaxed) == before && spins < 50_000_000 {
            std::thread::yield_now();
            spins += 1;
        }
        let found = counters::PROP_COLUMN_LOCK_FOUND_TAKEN.load(Relaxed) - before;
        drop(guard);
        (found, reader.join().expect("the reader"))
    });
    assert!(held >= 1, "the fixture: no column was kept");
    assert!(found >= 1, "a lock found held was not counted");
}

/// THE CACHE IS LOCKED IN ONE PLACE: `Graph::columns_lock`. A road that took
/// the lock itself would pass by the count and by the mark the panic below
/// reads.
#[test]
fn the_cache_is_locked_in_one_place() {
    fn locks(src: &str) -> usize {
        let mut n = 0;
        let mut rest = src;
        while let Some(at) = rest.find("prop_columns") {
            rest = &rest[at + "prop_columns".len()..];
            if rest.trim_start().starts_with(".lock()") {
                n += 1;
            }
        }
        n
    }
    assert_eq!(locks(include_str!("lib.rs")), 1, "lib.rs takes the cache's lock past `Graph::columns_lock`");
    assert_eq!(locks(include_str!("columns.rs")), 0, "columns.rs takes the cache's lock past `Graph::columns_lock`");
    assert_eq!(locks(include_str!("reclaim.rs")), 0, "reclaim.rs takes the cache's lock past `Graph::columns_lock`");
}

/// WORK THE SIZE OF A COLUMN PANICS UNDER THE LOCK, in a build with the test
/// hooks: a fold's copy of a held column, made with the lock let go, is named
/// work that may not run under it.
#[test]
fn work_the_size_of_a_column_panics_under_the_lock() {
    let g = graph();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _locked = g.columns_lock();
        crate::work_outside_the_columns_lock("fold_a_held_column");
    }));
    assert!(caught.is_err(), "work the size of a column ran under the cache's lock without a panic");
    // The mark went with the guard as it unwound: the same work, unlocked, passes.
    crate::work_outside_the_columns_lock("fold_a_held_column");
}

/// THE WORK THE CACHE'S CODE STILL DOES UNDER THE LOCK PASSES THERE, by name,
/// until it moves out (ledger L-2626).
#[test]
fn the_work_still_done_under_the_lock_passes_there() {
    let g = graph();
    let _locked = g.columns_lock();
    for what in crate::STILL_UNDER_THE_COLUMNS_LOCK.iter().copied() {
        crate::work_outside_the_columns_lock(what);
    }
}

/// ONLY AN ALIGN IS LEFT UNDER THE LOCK (ledger L-2626): a fold writes there
/// only where its column lies, in O(k), and merges, copies and sizes with the
/// lock let go.
#[test]
fn only_an_align_is_left_under_the_lock() {
    assert_eq!(
        crate::STILL_UNDER_THE_COLUMNS_LOCK,
        ["align"],
        "work the size of a column is let pass under the cache's lock"
    );
}

/// A MERGE PANICS UNDER THE LOCK, in a build with the test hooks: road II
/// merges into its copy with the lock let go (ledger L-2626).
#[test]
fn a_merge_panics_under_the_lock() {
    let g = graph();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _locked = g.columns_lock();
        crate::merge_folded(vec![(1u64, ())], &[1], Vec::new(), &mut Vec::new())
    }));
    assert!(caught.is_err(), "a column was merged under the cache's lock without a panic");
}

/// A FOLD INTO A COLUMN PANICS UNDER THE LOCK, in a build with the test
/// hooks: road II folds into its copy with the lock let go (ledger L-2626).
#[test]
fn a_fold_into_a_column_panics_under_the_lock() {
    let g = graph();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _locked = g.columns_lock();
        // A read of the other kind than the column: nothing is merged.
        crate::fold_into(crate::PropColumn::Presence(std::sync::Arc::new(vec![1])), Ok(Vec::new()), &[], &[1], None)
            .col
    }));
    assert!(caught.is_err(), "a fold merged into a column under the cache's lock without a panic");
}

/// SIZING A COLUMN PANICS UNDER THE LOCK, in a build with the test hooks: a
/// walk of every value's heap is work the size of the column, and a landing
/// moves the charge by what it knows instead (ledger L-2626).
#[test]
fn sizing_a_column_panics_under_the_lock() {
    let g = graph();
    run(&g, LIST);
    let col = g.prop_column("A", "p", false).expect("the column");
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _locked = g.columns_lock();
        crate::prop_column_charge(&col)
    }));
    assert!(caught.is_err(), "a column was sized under the cache's lock without a panic");
}

/// A FOLD IS COUNTED BY ITS READER. A whole-label read folds a commit's
/// notes as a statement reading the label whole; a seek whose rows come from
/// the label's columns folds the next commit's as a seek.
#[test]
fn a_fold_is_counted_by_its_reader() {
    let g = graph();
    run_stmt(&g, &engram_cypher::parse_any("CREATE INDEX a_i FOR (a:A) ON (a.i)").expect("parse"), BTreeMap::new())
        .expect("the index");
    run(&g, LIST);
    let whole = &counters::PROP_COLUMN_FOLDS_BY_READER[ColumnReader::Whole as usize];
    let seek = &counters::PROP_COLUMN_FOLDS_BY_READER[ColumnReader::Seek as usize];
    commit(&g, CHANGE);
    let before = whole.load(Relaxed);
    let rows = run(&g, LIST);
    assert!(
        rows.iter().filter(|r| r.get(1) == Some(&Value::Str("changed".into()))).count() == 12,
        "the whole read's answer"
    );
    assert!(whole.load(Relaxed) > before, "a whole-label read's fold was not counted as a whole read's");
    commit(&g, "MATCH (a:A) WHERE a.i = 3 SET a.p = 'again'");
    let before = seek.load(Relaxed);
    let (rows, t) = engram_observe::with_trace(|| run(&g, "MATCH (a:A) WHERE a.i = 3 RETURN a.p AS p"));
    assert_eq!(rows, vec![vec![Value::Str("again".into())]], "the seek's answer");
    assert!(
        n(&t, "interp.columnar sought rows read from the cached columns") >= 1,
        "the fixture: the seek's rows were not read from the columns: {:#?}",
        t.counters()
    );
    assert!(seek.load(Relaxed) > before, "a seek's fold was not counted as a seek's");
}
