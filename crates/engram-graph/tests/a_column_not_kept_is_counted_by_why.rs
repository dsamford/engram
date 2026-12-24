// The hold on the commit is bounded by the wall clock, and nothing here runs
// in the simulation.
#![allow(clippy::disallowed_methods)]
//! A COLUMN GATHERED AND NOT KEPT IS COUNTED, BY WHY (ledger L-2580).
//!
//! A walk that gathers a property column and does not keep it leaves the
//! next statement to gather it again. The release counters say how often
//! that happens and why, with the bytes:
//!
//! * `PROP_COLUMNS_NOT_KEPT` by reason: a commit publishing at the walk's
//!   stamp, over the graph's budget, a subset of the label, or a refused
//!   view or an encrypted property;
//! * `PROP_COLUMN_GATHERS_UNNOTED`, whole-label gathers begun without a note:
//!   the re-stamp off, or a commit still publishing;
//! * `PROP_COLUMNS_RETIRED_UNSERVED`, kept columns a read retired before any
//!   read served them.
//!
//! The counters are the process's, so each test reads them before and after
//! and asserts that they grew. A refused key view and an encrypted property
//! need a key ring, and are not tested here.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::counters as c;
use engram_graph::{Graph, MergeRaceHook, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const COUNT: &str = "MATCH (a:A) WHERE a.p >= 2 AND a.s IS NOT NULL RETURN count(a) AS n";

fn run(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, params).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).expect("ddl");
}

/// 4,000 `:A`, each with an int `p` and a string `s`.
fn graph() -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    run(
        &g,
        "UNWIND range(0, 3999) AS i CREATE (:A {i: i, p: i % 5, s: 'x' + toString(i)})",
        BTreeMap::new(),
    );
    g
}

/// A reason's count and bytes now.
fn not_kept(reason: &str) -> (u64, u64) {
    let i = c::PROP_COLUMN_NOT_KEPT_REASONS
        .iter()
        .position(|r| *r == reason)
        .expect("a reason");
    (
        c::PROP_COLUMNS_NOT_KEPT[i].load(Ordering::Relaxed),
        c::PROP_COLUMN_BYTES_NOT_KEPT[i].load(Ordering::Relaxed),
    )
}

fn unnoted(reason: &str) -> u64 {
    let i = c::PROP_COLUMN_UNNOTED_REASONS
        .iter()
        .position(|r| *r == reason)
        .expect("a reason");
    c::PROP_COLUMN_GATHERS_UNNOTED[i].load(Ordering::Relaxed)
}

/// A column larger than the graph's budget is counted not kept, with its
/// bytes, and the answer is the same.
#[test]
fn a_column_over_the_graphs_budget_is_counted_not_kept() {
    let g = graph();
    let expect = run(&g, COUNT, BTreeMap::new());
    let fresh = graph();
    fresh.set_prop_column_budget(1024);
    let (n, bytes) = not_kept("over_budget");
    assert_eq!(run(&fresh, COUNT, BTreeMap::new()), expect);
    let (n2, bytes2) = not_kept("over_budget");
    assert!(n2 > n, "a column over the budget was not counted not kept");
    assert!(bytes2 - bytes > 1024, "its bytes were not counted: {} more", bytes2 - bytes);
}

/// A whole-label walk that takes its stamp while a commit of its graph is
/// publishing keeps nothing, and its columns are counted not kept, for that
/// reason. With the re-stamp off (the default) the gather is counted as
/// begun without a note, for that reason; with it on, the gather's bounded
/// wait for the publishing commit runs out, and it is counted for that.
#[test]
fn a_column_read_beside_a_publishing_commit_is_counted_not_kept() {
    for restamp in [false, true] {
        let g = graph();
        g.set_prop_column_restamp(restamp);
        g.set_prop_column_fold(true);
        let done = Arc::new(AtomicBool::new(false));
        let (at_record, reached) = std::sync::mpsc::channel::<()>();
        let at_record = std::sync::Mutex::new(at_record);
        let held = Arc::clone(&done);
        let hook: MergeRaceHook = Arc::new(move |_: &Graph| {
            let _ = at_record.lock().expect("the sender").send(());
            let until = Instant::now() + Duration::from_secs(5);
            while !held.load(Ordering::Acquire) && Instant::now() < until {
                std::thread::yield_now();
            }
        });
        g.set_commit_record_hook_for_test(Some(hook));
        let (n, bytes) = not_kept("publishing");
        let (off, publishing) = (unnoted("off"), unnoted("publishing"));
        std::thread::scope(|s| {
            let writer = Arc::clone(&g);
            s.spawn(move || {
                writer.begin_txn().expect("begin");
                run_stmt(&writer, &parse_any("CREATE (:B {x: 1})").expect("parse"), BTreeMap::new())
                    .expect("the write");
                writer.commit_txn().expect("commit");
            });
            reached.recv().expect("the commit reached its record");
            let _ = run(&g, COUNT, BTreeMap::new());
            done.store(true, Ordering::Release);
        });
        g.set_commit_record_hook_for_test(None);
        let (n2, bytes2) = not_kept("publishing");
        assert!(n2 > n, "re-stamp {restamp}: a column read beside a publishing commit was not counted not kept");
        assert!(bytes2 > bytes, "re-stamp {restamp}: its bytes were not counted");
        if restamp {
            assert!(
                unnoted("publishing") > publishing,
                "a gather whose wait for the publishing commit ran out was not counted"
            );
        } else {
            assert!(unnoted("off") > off, "a gather with the re-stamp off was not counted as begun without a note");
        }
    }
}

/// A walk over a seek's population, its columns not cached and the
/// population not widened to the label, gathers columns it never offers to
/// keep: counted not kept, as a subset.
#[test]
fn a_column_read_over_a_subset_of_its_label_is_counted_not_kept() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_label_scoped_indexes(true);
    ddl(&g, "CREATE INDEX ev_id IF NOT EXISTS FOR (n:Ev) ON (n.eventId)");
    run(
        &g,
        "UNWIND range(0, 5999) AS i CREATE (:Ev {n: i, eventId: CASE WHEN i % 5 < 2 THEN 'edgar-8k-' ELSE 'other-' END + toString(i)})",
        BTreeMap::new(),
    );
    // Never widened to the whole label, so the walk reads the seek's ids.
    g.set_whole_label_read_max(0);
    let mut params = BTreeMap::new();
    params.insert("pre".to_string(), Value::Str("edgar-8k-".to_string()));
    // The bytes are the ones the statement's charge summed: metered, as the
    // server runs every statement (`run_stmt`: a bare `run_query` has no
    // meter), at a bound nothing here nears.
    let was = engram_graph::interp::MEMORY_MAX_MB.swap(100_000, std::sync::atomic::Ordering::SeqCst);
    let (n, bytes) = not_kept("subset");
    run_stmt(
        &g,
        &parse_any("MATCH (e:Ev) WHERE e.eventId STARTS WITH $pre AND e.n % 5 = 0 RETURN count(e) AS n").expect("parse"),
        params,
    )
    .expect("the count over the seek's ids");
    let (n2, bytes2) = not_kept("subset");
    engram_graph::interp::MEMORY_MAX_MB.store(was, std::sync::atomic::Ordering::SeqCst);
    assert!(n2 > n, "a column read over a subset of its label was not counted not kept");
    assert!(bytes2 > bytes, "its bytes were not counted");
}

/// A kept column that a read retires before any read served it is counted,
/// with its bytes.
#[test]
fn a_kept_column_retired_before_any_read_served_it_is_counted() {
    let g = graph();
    let _ = run(&g, COUNT, BTreeMap::new()); // gathered whole and kept
    let (n, bytes) = (
        c::PROP_COLUMNS_RETIRED_UNSERVED.load(Ordering::Relaxed),
        c::PROP_COLUMN_BYTES_RETIRED_UNSERVED.load(Ordering::Relaxed),
    );
    // Through a transaction's commit, which the next read sees past the
    // column's stamp and retires it for.
    g.begin_txn().expect("begin");
    run_stmt(&g, &parse_any("CREATE (:A {i: 9999, p: 4, s: 'y'})").expect("parse"), BTreeMap::new())
        .expect("the write");
    g.commit_txn().expect("commit");
    let _ = run(&g, COUNT, BTreeMap::new()); // retires the unserved columns
    assert!(
        c::PROP_COLUMNS_RETIRED_UNSERVED.load(Ordering::Relaxed) > n,
        "a kept column retired unserved was not counted"
    );
    assert!(c::PROP_COLUMN_BYTES_RETIRED_UNSERVED.load(Ordering::Relaxed) > bytes, "its bytes were not counted");
}
