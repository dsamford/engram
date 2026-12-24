// The holds on the commits are bounded by the wall clock, and nothing here
// runs in the simulation.
#![allow(clippy::disallowed_methods)]
//! A read of a cached property column that finds a commit still publishing
//! once its wait is over goes round again, instead of walking its label
//! (ledger L-2343).
//!
//! A read waited out one publishing commit (ledger L-2217), folded, and
//! walked the label if it then found another publishing. On a loaded server every
//! read that walked with a column held was such a read (1,037 of 1,037 in 30
//! minutes on build 1062, beside 3,109 waits), and each walk of the lease
//! sweep's label read 738k records where the next commit was microseconds
//! from done. Here two commits publish together: the count waits out the
//! first, finds the second still publishing, goes round again, and is
//! answered from its columns with both commits' nodes folded in.
//!
//! The label is 4,000 members, under the built-in cut of a round (65,536
//! members, ledger L-2346), so the test sets one round for every 1,000
//! members (`Graph::set_prop_column_round_members`): four rounds.
//!
//! One test, in a process of its own: each commit is held at its record until
//! the count has begun its wait for it, by the process's count of such waits
//! from the moment both are publishing. The writers find their nodes by an
//! index, so their own statements read no cached column and wait for nothing.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::counters::PROP_COLUMN_READS_WAITED_FOR_A_COMMIT as WAITS;
use engram_graph::{Graph, MergeRaceHook, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const COUNT: &str = "MATCH (a:A) WHERE a.q IS NULL AND coalesce(a.p, 0) >= 3 RETURN count(a) AS n";

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e:?}"))
        .rows
}

fn count_of(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// Hold until `cond`, two seconds at most.
fn hold_until(cond: impl Fn() -> bool) {
    let until = Instant::now() + Duration::from_secs(2);
    while !cond() && Instant::now() < until {
        std::thread::yield_now();
    }
}

/// A transaction of its own that gives five members what the count counts.
fn write(g: &Graph, ids: &str) {
    g.begin_txn().expect("begin");
    let w = format!("MATCH (a:A) WHERE a.i IN {ids} SET a.p = 4");
    run_stmt(g, &parse_any(&w).expect("parse"), BTreeMap::new()).expect("the write");
    g.commit_txn().expect("commit");
}

#[test]
fn a_count_waits_again_for_a_second_commit_still_publishing_and_is_answered_from_its_columns() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    g.set_prop_column_restamp(true);
    g.set_prop_column_round_members(1_000);
    let ddl = "CREATE INDEX a_i IF NOT EXISTS FOR (a:A) ON (a.i)";
    run_stmt(&g, &parse_any(ddl).expect("parse"), BTreeMap::new()).expect("ddl");
    run(
        &g,
        "UNWIND range(0, 3999) AS i CREATE (:A {i: i, p: CASE WHEN i % 9 = 0 THEN null ELSE i % 5 END, \
         q: CASE WHEN i % 5 = 1 THEN null ELSE 'x' END})",
    );
    assert_eq!(run(&g, COUNT), vec![vec![Value::Int(0)]]);
    assert_eq!(run(&g, COUNT), vec![vec![Value::Int(0)]]); // from its columns by now

    // The process's count of waits once both commits are publishing, taken
    // by the count's thread just before it reads: the holds count from it.
    let base = Arc::new(AtomicU64::new(u64::MAX));
    let waited = |base: &AtomicU64, n: u64| {
        let b = base.load(Ordering::SeqCst);
        b != u64::MAX && WAITS.load(Ordering::SeqCst) >= b + n
    };

    // The second commit: held at its record until the count has waited for
    // it, its second wait.
    let (b_at_record, b_reached) = std::sync::mpsc::channel::<()>();
    let b_at_record = Mutex::new(b_at_record);
    let b_base = Arc::clone(&base);
    let hook_b: MergeRaceHook = Arc::new(move |_: &Graph| {
        let _ = b_at_record.lock().expect("the sender").send(());
        hold_until(|| waited(&b_base, 2));
    });

    // The first commit: arms the second's hook (a hook is consumed by the
    // commit that fires it), then is held at its record until the second is
    // publishing beside it and the count has waited for them.
    let (a_at_record, a_reached) = std::sync::mpsc::channel::<()>();
    let a_at_record = Mutex::new(a_at_record);
    let a_base = Arc::clone(&base);
    let hook_b = Mutex::new(Some(hook_b));
    let hook_a: MergeRaceHook = Arc::new(move |g: &Graph| {
        g.set_commit_record_hook_for_test(hook_b.lock().expect("the second hook").take());
        let _ = a_at_record.lock().expect("the sender").send(());
        hold_until(|| waited(&a_base, 1));
    });
    g.set_commit_record_hook_for_test(Some(hook_a));

    let (rows, counters) = std::thread::scope(|s| {
        let first = Arc::clone(&g);
        s.spawn(move || write(&first, "[1, 6, 21, 26, 31]"));
        a_reached.recv().expect("the first commit reached its record");
        let second = Arc::clone(&g);
        s.spawn(move || write(&second, "[11, 16, 36, 41, 46]"));
        b_reached.recv().expect("the second commit reached its record beside the first");
        base.store(WAITS.load(Ordering::SeqCst), Ordering::SeqCst);
        let (rows, t) = engram_observe::with_trace(|| run(&g, COUNT));
        (rows, t.counters().clone())
    });

    assert_eq!(rows, vec![vec![Value::Int(10)]], "the count did not read both commits");
    assert!(
        count_of(&counters, "graph.property column read waited for a publishing commit") >= 2,
        "the count did not wait for both commits: {counters:#?}"
    );
    assert!(
        count_of(&counters, "graph.property column read went round again: a commit still publishing") >= 1,
        "the count did not go round again for the second commit: {counters:#?}"
    );
    assert_eq!(
        count_of(&counters, "interp.columnar aggregate walked whole to keep its columns"),
        0,
        "the count walked its label: {counters:#?}"
    );
    assert_eq!(count_of(&counters, "graph.property column kept"), 0, "{counters:#?}");
    assert!(count_of(&counters, "graph.property column folded its pending delta") >= 1, "{counters:#?}");
    // Quiescent, the columns answer what was committed.
    assert_eq!(run(&g, COUNT), vec![vec![Value::Int(10)]]);
}
