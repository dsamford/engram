//! A top-k charges a shared value once and lets it go with its last row
//! (ledger L-2408).
//!
//! A top-k's heap keeps its rows on its statement's meter, each sized once as
//! it comes in and given back at that figure as a row sorting before it takes
//! its place (ledger L-2404). A shared value a row holds (a list, a path, a
//! vector or a matrix behind an `Arc` another holder shares) is charged with
//! the first kept row holding it, whole and once, and given back with the
//! last: the charge holds an address only while a kept row keeps its value
//! alive. Held here: rows each naming a fresh list twice, whose every
//! displacement lets one list go, so the addresses held are the heap's and
//! not the rows seen; and a list carried into every row, whose first holder
//! is displaced early, charged once for the statement, never let go while a
//! row holds it, and never charged once a row, on one thread and on an
//! executor eight wide.
//!
//! The pool, its share floor and the ceiling are the process's: every
//! statement here runs under one lock, so each meter's share is its own.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak};
use engram_graph::{Graph, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

const MIB: u64 = 1024 * 1024;

/// What the charge counts as it lets a shared value go with its last row.
const LET_GO: &str = "graph.a top-k's shared value was let go with its last row";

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
            MEMORY_MAX_MB.swap(4000, Relaxed),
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

fn run_with(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params)
}

/// What a counter of `trace` reads.
fn count(trace: &engram_observe::Trace, counter: &str) -> u64 {
    trace.counters().get(counter).copied().unwrap_or(0)
}

/// Its answer, its meter's peak and its trace, under a pool of `pool`.
fn bounded(
    g: &Graph,
    src: &str,
    params: BTreeMap<String, Value>,
    pool: u64,
) -> (Result<QueryResult, RunError>, u64, engram_observe::Trace) {
    let _pool = Pool::of(pool);
    let (r, trace) = engram_observe::with_trace(|| run_with(g, src, params));
    (r, last_statement_peak(), trace)
}

/// EVERY DISPLACEMENT LETS THE DISPLACED ROW'S LIST GO. A hundred thousand
/// rows, each binding a fresh list under two names and projecting it twice
/// (`[l, m]`: the outer list its own, the inner one shared by its two
/// places), arrive against a top-k of ten's order, so each after the tenth
/// displaces the heap's last: each of those 99,990 lets its list go with
/// it, whichever heap holds the rows, the heap holding ten lists at most,
/// and the statement answers the last ten ids with their lists. Before, the
/// charge kept each list's address for the rest of the statement.
#[test]
fn every_displacement_lets_the_displaced_rows_list_go() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let src = "UNWIND range(1, 100000) AS i WITH i, range(i, i + 100) AS l WITH i, l, l AS m RETURN i AS id, [l, m] \
               AS ll ORDER BY id DESC LIMIT 10";
    let (r, _, trace) = bounded(&g, src, BTreeMap::new(), 1024 * MIB);
    let rows = r.unwrap_or_else(|e| panic!("`{src}`: {e}")).rows;
    let ids: Vec<Value> = rows.iter().map(|row| row[0].clone()).collect();
    assert_eq!(ids, (99_991..=100_000).rev().map(Value::Int).collect::<Vec<_>>());
    for row in &rows {
        let Value::Int(i) = row[0] else { panic!("an id: {row:?}") };
        let l = Value::List(Arc::new((i..=i + 100).map(Value::Int).collect()));
        assert_eq!(row[1], Value::List(Arc::new(vec![l.clone(), l])), "row {i}'s lists");
    }
    assert_eq!(count(&trace, LET_GO), 99_990, "one list let go with each displaced row: {:?}", trace.counters());
}

/// A LIST CARRIED INTO EVERY ROW IS CHARGED ONCE, AND NOT LET GO WITH ITS
/// FIRST HOLDER. Ten thousand runs, each projected with one list of 4 MiB
/// the statement's parameter holds, into a top-k of a hundred whose order
/// their arrival runs against, so the first row to hold the list is
/// displaced at the hundred-and-first: the list is charged once by the heap
/// (the meter's peak at least its size and short of four times it, a place
/// before the heap that materialises the rows charging it once too, where
/// once a row it is a hundred times), and never let go while a row of the
/// heap holds it. On one
/// thread and on an executor eight wide, whose workers drive the rows into
/// the one heap.
#[test]
fn a_list_carried_into_every_row_is_charged_once_and_not_let_go_with_its_first_holder() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut params = BTreeMap::new();
    params.insert("n".to_string(), Value::Int(10_000));
    {
        let _ungoverned = Pool::of(0);
        run_with(&g, "UNWIND range(1, $n) AS i CREATE (:Run {id: i})", params).expect("the runs");
    }
    let big: Vec<Value> = (0..64).map(|i| Value::Str(format!("{i}{}", "x".repeat(64 << 10)))).collect();
    let list_bytes = 64 * (64u64 << 10);
    let big = Value::List(Arc::new(big));
    let src = "MATCH (r:Run) WITH r, $big AS l RETURN r.id AS id, l ORDER BY id DESC LIMIT 100";
    for width in [0usize, 8] {
        g.set_exec((width > 0).then(|| Arc::new(TestExec(width)) as Arc<dyn engram_graph::ScopedExec>));
        let mut params = BTreeMap::new();
        params.insert("big".to_string(), big.clone());
        let (r, peak, trace) = bounded(&g, src, params, 1024 * MIB);
        let rows = r.unwrap_or_else(|e| panic!("`{src}` at width {width}: {e}")).rows;
        let ids: Vec<Value> = rows.iter().map(|row| row[0].clone()).collect();
        assert_eq!(ids, (9_901..=10_000).rev().map(Value::Int).collect::<Vec<_>>(), "width {width}");
        assert!(rows.iter().all(|row| row[1] == big), "width {width}: every row carries the list");
        assert_eq!(count(&trace, LET_GO), 0, "width {width}: the list was let go while rows held it");
        assert!(
            peak >= list_bytes && peak < 4 * list_bytes,
            "width {width}: the meter's peak {} MiB, the list {} MiB",
            peak / MIB,
            list_bytes / MIB
        );
    }
    g.set_exec(None);
}
