// Real threads: two statements binding one cached column at once is the
// behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A walk that reads a label whole through the property-column cache binds
//! a view of the cache's column, not a copy, and its statement is not
//! charged for the column (ledger L-2407).
//!
//! A walk copied every column it read through the cache, charged the copy to
//! its statement and judged it against the statement's share: memory the
//! cache already held, charged a second time. On a loaded server a statement that
//! reads a label of 1.23M members whole every minute held a copy of about
//! 1,350 MB by its meter, and was refused whenever its share was under
//! that, at boot and beside other statements. Now one label read whole binds
//! views of the cache's columns: each bind clones the one value it binds,
//! the meter holds the rows and none of the column, two statements binding
//! one column at once leave it whole, and a share narrower than the column
//! answers. The pool, its share floor and the ceiling are the process's:
//! every test here runs under one lock.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak};
use engram_graph::{Graph, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MIB: u64 = 1024 * 1024;

const VIEW: &str = "graph.a walk bound a view of a cached column";
const KEPT: &str = "graph.property column kept";
const READ_FROM_CACHE: &str = "interp.columnar column read served from the property-column cache";

/// Each member's id and its text's length: the walk binds both columns and
/// the rows hold two integers.
const SIZES: &str = "MATCH (a:A) RETURN a.i AS i, size(a.t) AS n";
/// Each member's id and text: the rows hold the texts.
const LIST: &str = "MATCH (a:A) RETURN a.i AS i, a.t AS t";

static PROCESS: Mutex<()> = Mutex::new(());

/// A governed ceiling with a statement pool and share floor, put back when
/// dropped.
struct Pool {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, u64),
}

impl Pool {
    /// A pool of `pool` bytes (0 bounds nothing) and a share floor of the same.
    fn of(pool: u64) -> Pool {
        let held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.swap(1000, Relaxed),
            STATEMENT_POOL.swap(pool, Relaxed),
            STATEMENT_SHARE_FLOOR.swap(if pool == 0 { 64 * MIB } else { pool }, Relaxed),
        );
        Pool { _held: held, was }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        STATEMENT_POOL.store(self.was.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.was.2, Relaxed);
    }
}

fn run(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), BTreeMap::new())
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run(g, src).unwrap_or_else(|e| panic!("`{src}`: {e}")).rows
}

fn count(trace: &engram_observe::Trace, counter: &str) -> u64 {
    trace.counters().get(counter).copied().unwrap_or(0)
}

/// `n` members of `:A`, `i` from 1 and `t` a text of `width` bytes and then
/// `i`; with the property-column cache keeping columns (`cache`), or none.
fn label(n: i64, width: usize, cache: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_budget(if cache { 1 << 30 } else { 0 });
    let mut params = BTreeMap::new();
    params.insert("n".to_string(), Value::Int(n));
    params.insert("t".to_string(), Value::Str("x".repeat(width)));
    let src = "UNWIND range(1, $n) AS i CREATE (:A {i: i, t: $t + toString(i)})";
    run_stmt(&g, &parse_any(src).expect("parse"), params).expect("the fixture's members");
    g
}

/// The rows sorted by their first value, the member's `i`.
fn by_id(mut rows: Vec<Vec<Value>>) -> Vec<Vec<Value>> {
    rows.sort_by_key(|r| match r.first() {
        Some(Value::Int(i)) => *i,
        _ => i64::MIN,
    });
    rows
}

/// ONE LABEL READ WHOLE THROUGH THE CACHE BINDS VIEWS, AND ITS METER HOLDS
/// NONE OF THE COLUMN. Two thousand members with a text of 2 KiB each,
/// about 4 MB a column, under a pool that bounds nothing: the first run
/// gathers the column, its meter holding it, and keeps it; the second binds
/// views of the cache's columns, counted, and its meter's peak is under a
/// mebibyte, the rows' integers and none of the texts. The rows are those a
/// graph keeping no column answers. Without the remedy the second run held
/// a copy of the column, as the first did.
#[test]
fn one_label_read_whole_through_the_cache_binds_views_and_holds_none_of_the_column() {
    let _pool = Pool::of(1 << 30);
    let g = label(2_000, 2 << 10, true);
    let twin = label(2_000, 2 << 10, false);
    let want = by_id(rows(&twin, SIZES));
    assert_eq!(want.len(), 2_000, "the fixture");
    let (first, trace) = engram_observe::with_trace(|| rows(&g, SIZES));
    let gathered = last_statement_peak();
    assert_eq!(by_id(first), want, "the first run");
    assert!(count(&trace, KEPT) >= 1, "the premise: the first run kept nothing: {:#?}", trace.counters());
    assert!(
        gathered >= 4_000_000,
        "the premise: the first run's meter peaked at {gathered} bytes, under the text column it gathered"
    );
    let (second, trace) = engram_observe::with_trace(|| rows(&g, SIZES));
    let viewed = last_statement_peak();
    assert_eq!(by_id(second), want, "the run through the cache");
    assert!(count(&trace, READ_FROM_CACHE) >= 2, "not read through the cache: {:#?}", trace.counters());
    assert!(count(&trace, VIEW) >= 2, "no view bound: {:#?}", trace.counters());
    assert_eq!(count(&trace, KEPT), 0, "{:#?}", trace.counters());
    assert!(
        viewed < MIB,
        "the run through the cache peaked at {viewed} bytes on its meter: it was charged the column it read"
    );
}

/// TWO STATEMENTS BINDING ONE CACHED COLUMN AT ONCE LEAVE IT WHOLE. A
/// column kept by a first run is read by two threads at once, ten runs
/// each, every row bound from a view: each answers every member's text, and
/// the run after them is served the same column from the cache, answering
/// what a graph keeping no column answers. A bind that took the value out
/// of the cache's column would leave the other statement, and every run
/// after, a member with no text.
#[test]
fn two_statements_binding_one_cached_column_at_once_leave_it_whole() {
    let _pool = Pool::of(0);
    let g = label(1_000, 64, true);
    let twin = label(1_000, 64, false);
    let want = by_id(rows(&twin, LIST));
    assert_eq!(by_id(rows(&g, LIST)), want, "the first run, which keeps the columns");
    std::thread::scope(|s| {
        for side in 0..2 {
            let (g, want) = (&g, &want);
            s.spawn(move || {
                for run_no in 0..10 {
                    assert_eq!(by_id(rows(g, LIST)), *want, "side {side}, run {run_no}");
                }
            });
        }
    });
    let (after, trace) = engram_observe::with_trace(|| rows(&g, LIST));
    assert_eq!(by_id(after), want, "the run after the two");
    assert!(count(&trace, VIEW) >= 2, "the run after the two bound no view: {:#?}", trace.counters());
    assert_eq!(count(&trace, KEPT), 0, "the column was gathered again: {:#?}", trace.counters());
}

/// A SHARE NARROWER THAN THE CACHED TEXTS ANSWERS. Six hundred members with
/// a text of 32 KiB each, about 20 MB a column, kept by a run with no
/// share; under a share of 8 MiB the next run binds views of the cache's
/// columns and answers, its meter's peak under the share. Without the remedy
/// its copy of the column passed the share and it was refused.
#[test]
fn a_share_narrower_than_the_cached_texts_answers() {
    let (g, want) = {
        let _ungoverned = Pool::of(0);
        let g = label(600, 32 << 10, true);
        let want = by_id(rows(&label(600, 32 << 10, false), SIZES));
        assert_eq!(by_id(rows(&g, SIZES)), want, "the first run, which keeps the columns");
        (g, want)
    };
    let share = 8 * MIB;
    let (answered, peak, trace) = {
        let _pool = Pool::of(share);
        let (r, trace) = engram_observe::with_trace(|| run(&g, SIZES));
        (r, last_statement_peak(), trace)
    };
    let answered = answered.unwrap_or_else(|e| panic!("a read of 20 MB of cached text under a share of 8 MiB: {e}"));
    assert_eq!(by_id(answered.rows), want);
    assert!(count(&trace, VIEW) >= 2, "no view bound: {:#?}", trace.counters());
    assert!(peak < share, "the run peaked at {} MiB on its meter under a share of 8 MiB", peak / MIB);
}
