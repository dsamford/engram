#![allow(clippy::disallowed_methods)]
//! A statement sees the clock its transaction names (ledger L-2666), on its
//! own thread and on every worker of it, for its run alone: the graph's own
//! clock before and after it, and on every other thread meanwhile.
//!
//! `engram_graph::with_statement_clock` is how a server's follower replay
//! runs each statement of a transaction that named its clock: what
//! `timestamp()` and the temporal constructors read is that clock, and
//! nothing of it stays on the thread or on a worker once the run is over.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, ScopedExec, run_query, with_statement_clock};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The clock the statements here name: 2023-11-14T22:13:20.123Z.
const AT: i64 = 1_700_000_000_123;

/// The graph's own clock, as a server injects it.
const WALL: i64 = 1_800_000_000_000;

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    run_query(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e:?}")).rows
}

fn int(g: &Graph, q: &str) -> i64 {
    match rows(g, q).first().and_then(|r| r.first()) {
        Some(Value::Int(n)) => *n,
        other => panic!("{q}: {other:?}"),
    }
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_wall_ms(WALL);
    g
}

/// Runs morsels on real threads, counting them.
struct Threads(usize, AtomicUsize);

impl ScopedExec for Threads {
    fn width(&self) -> usize {
        self.0
    }
    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        self.1.fetch_add(n, Ordering::Relaxed);
        std::thread::scope(|sc| {
            for w in 0..self.0 {
                sc.spawn(move || {
                    let mut i = w;
                    while i < n {
                        f(i);
                        i += self.0;
                    }
                });
            }
        });
    }
}

/// THE CLOCK IS THE RUN'S ALONE: inside it every statement reads it, in each
/// form; before and after it, and when the run fails, the graph's own clock.
#[test]
fn the_named_clock_is_the_runs_alone() {
    let g = graph();
    assert_eq!(int(&g, "RETURN timestamp()"), WALL, "the graph's own clock before");
    with_statement_clock(Some(AT), || {
        for q in [
            "RETURN timestamp()",
            "RETURN datetime().epochMillis",
            "RETURN datetime.transaction().epochMillis",
            "RETURN datetime.statement().epochMillis",
            "RETURN datetime.realtime().epochMillis",
        ] {
            assert_eq!(int(&g, q), AT, "{q}");
        }
        assert_eq!(int(&g, "RETURN date().day"), 14, "date()");
        assert_eq!(int(&g, "RETURN time().millisecond"), 123, "time()");
        assert_eq!(int(&g, "RETURN localtime().hour"), 22, "localtime()");
        assert_eq!(int(&g, "RETURN localdatetime().minute"), 13, "localdatetime()");
    });
    assert_eq!(int(&g, "RETURN timestamp()"), WALL, "the graph's own clock after the run");
    // A run that fails ends it too.
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        with_statement_clock(Some(AT), || panic!("the run fails"))
    }));
    assert!(failed.is_err(), "the premise: the run failed");
    assert_eq!(int(&g, "RETURN timestamp()"), WALL, "the graph's own clock after a failed run");
    // With no clock named, the graph's own.
    with_statement_clock(None, || assert_eq!(int(&g, "RETURN timestamp()"), WALL, "no clock named"));
}

/// ANOTHER THREAD AT THE SAME TIME reads the graph's own clock while a run on
/// this one holds the named one.
#[test]
fn another_thread_beside_the_run_reads_the_graphs_own_clock() {
    let g = Arc::new(graph());
    with_statement_clock(Some(AT), || {
        assert_eq!(int(&g, "RETURN timestamp()"), AT, "this thread's run");
        let other = Arc::clone(&g);
        let beside = std::thread::spawn(move || int(&other, "RETURN timestamp()")).join().expect("the other thread");
        assert_eq!(beside, WALL, "another thread at the same time");
        assert_eq!(int(&g, "RETURN timestamp()"), AT, "this thread's run still");
    });
}

/// THE MORSEL ROAD: a statement whose rows are evaluated on workers, at a
/// width above one, reads the named clock on every worker, and the workers
/// keep nothing of it once the run is over.
#[test]
fn every_worker_of_the_run_reads_the_named_clock() {
    let g = graph();
    rows(&g, "UNWIND range(1, 200) AS i CREATE (:P {id: i})-[:R]->(:Q {id: i})");
    let threads = Arc::new(Threads(4, AtomicUsize::new(0)));
    g.set_exec(Some(Arc::clone(&threads) as Arc<dyn ScopedExec>));
    g.set_parallel_min_rows(2);
    let per_row = "MATCH (n:P) RETURN n.id AS id, [(n)-[:R]->(q) | timestamp()] AS t ORDER BY id";
    let each = |answered: Vec<Vec<Value>>| -> Vec<Value> {
        answered
            .into_iter()
            .flat_map(|r| match r.get(1) {
                Some(Value::List(l)) => l.to_vec(),
                other => panic!("{per_row}: {other:?}"),
            })
            .collect()
    };
    let under = with_statement_clock(Some(AT), || each(rows(&g, per_row)));
    assert!(threads.1.load(Ordering::Relaxed) > 1, "the statement ran on the workers");
    assert_eq!(under.len(), 200, "a value a row");
    assert!(under.iter().all(|v| *v == Value::Int(AT)), "a row read another clock: {:?}", &under[..4]);
    // A stage that folds a label's rows reads it too, on whichever road it
    // takes: the columnar stage folds on the workers, which the trace says.
    let (folded, trace) = engram_observe::with_trace(|| {
        with_statement_clock(Some(AT), || {
            (
                int(&g, "MATCH (n:P) UNWIND range(n.id, n.id) AS i RETURN min(timestamp() + 0 * i) AS t"),
                int(&g, "MATCH (n:P) UNWIND range(n.id, n.id) AS i RETURN max(timestamp() + 0 * i) AS t"),
            )
        })
    });
    let on_workers =
        trace.counters().get("interp.columnar stage folded its survivors on the workers").copied().unwrap_or(0);
    assert_eq!(folded, (AT, AT), "the folded stage's clock ({on_workers} folds on the workers)");
    // After the run, the workers read the graph's own clock.
    let after = each(rows(&g, per_row));
    assert!(after.iter().all(|v| *v == Value::Int(WALL)), "a worker kept the run's clock: {:?}", &after[..4]);
    g.set_exec(None);
}
