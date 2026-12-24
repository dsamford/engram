// The hold on the commit is bounded by the wall clock, and nothing here runs
// in the simulation.
#![allow(clippy::disallowed_methods)]
//! A read of a cached property column waits for a commit that is publishing,
//! instead of walking its label (ledger L-2217).
//!
//! While one of a graph's commits publishes nothing says what the cached
//! columns hold of it, so none is served, and a read that found one
//! publishing walked the whole label: on the repro of a loaded server's Basin
//! counts beside six commits a second, one count in 200, 4.8 s where the
//! column answers in 20 ms. A commit publishes in microseconds, so the read
//! waits for it, bounded, and is then answered from the column with the
//! commit's nodes read into it.
//!
//! One test, in a process of its own: it holds a commit at its record until
//! a read has begun to wait, by the process's count of such waits.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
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

#[test]
fn a_count_waits_for_a_publishing_commit_and_is_answered_from_its_columns() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    g.set_prop_column_restamp(true);
    run(
        &g,
        "UNWIND range(0, 3999) AS i CREATE (:A {i: i, p: CASE WHEN i % 9 = 0 THEN null ELSE i % 5 END, \
         q: CASE WHEN i % 5 = 1 THEN null ELSE 'x' END})",
    );
    assert_eq!(run(&g, COUNT), vec![vec![Value::Int(0)]]);
    assert_eq!(run(&g, COUNT), vec![vec![Value::Int(0)]]); // from its columns by now

    // The commit is held at its record, publishing, until a read has begun
    // to wait for it; two seconds bound the hold where no read waits.
    let waits = WAITS.load(Ordering::Relaxed);
    let (at_record, reached) = std::sync::mpsc::channel::<()>();
    let at_record = std::sync::Mutex::new(at_record);
    let hook: MergeRaceHook = Arc::new(move |_: &Graph| {
        let _ = at_record.lock().expect("the sender").send(());
        let until = Instant::now() + Duration::from_secs(2);
        while WAITS.load(Ordering::Relaxed) == waits && Instant::now() < until {
            std::thread::yield_now();
        }
    });
    g.set_commit_record_hook_for_test(Some(hook));

    let (rows, counters) = std::thread::scope(|s| {
        let writer = Arc::clone(&g);
        s.spawn(move || {
            writer.begin_txn().expect("begin");
            // Five members gain what the count counts.
            let w = "MATCH (a:A) WHERE a.i IN [1, 6, 21, 26, 31] SET a.p = 4";
            run_stmt(&writer, &parse_any(w).expect("parse"), BTreeMap::new()).expect("the write");
            writer.commit_txn().expect("commit");
        });
        reached.recv().expect("the commit reached its record");
        let (rows, t) = engram_observe::with_trace(|| run(&g, COUNT));
        (rows, t.counters().clone())
    });

    assert_eq!(rows, vec![vec![Value::Int(5)]], "the count waited for the commit and did not read it");
    assert_eq!(
        count_of(&counters, "graph.property column read waited for a publishing commit"),
        1,
        "the read did not wait for the commit: {counters:#?}"
    );
    assert_eq!(count_of(&counters, "graph.property column read walked past a commit still publishing"), 0);
    assert_eq!(
        count_of(&counters, "interp.columnar aggregate walked whole to keep its columns"),
        0,
        "the count walked its label: {counters:#?}"
    );
    assert_eq!(count_of(&counters, "graph.property column kept"), 0, "{counters:#?}");
    assert!(count_of(&counters, "graph.property column folded its pending delta") >= 1, "{counters:#?}");
}
