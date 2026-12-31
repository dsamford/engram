//! A gather split over the executor is cut into more runs than the executor has threads, so
//! that a helper that comes free after it began finds one to read; it is counted by who read
//! its runs, a helper or its own thread alone; and after a run that failed, as each does once
//! its statement is stopped, no other is begun.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use engram_cypher::{Value, parse_any};
use engram_graph::counters::{COLUMN_GATHER_IDS, COLUMN_GATHER_ROADS, COLUMN_GATHERS};
use engram_graph::{Graph, RunError, ScopedExec, run_stmt, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const NOT_BEGUN: &str = "graph.column gather's run not begun after one that failed";
const WIDTH: usize = 4;

/// The counters by road are the process's: one test at a time.
fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

/// An executor [`WIDTH`] wide that runs what it is given in order, on the thread that asks or
/// on one beside it, notes how many parts the largest had, and sets a flag as a part begins.
struct InOrder {
    beside: bool,
    most: AtomicUsize,
    stops: Option<(usize, Arc<AtomicBool>)>,
}

impl InOrder {
    fn new(beside: bool, stops: Option<(usize, Arc<AtomicBool>)>) -> Arc<InOrder> {
        Arc::new(InOrder { beside, most: AtomicUsize::new(0), stops })
    }
}

impl ScopedExec for InOrder {
    fn width(&self) -> usize {
        WIDTH
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        self.most.fetch_max(n, Ordering::Relaxed);
        let all = || {
            for i in 0..n {
                if let Some((_, stop)) = self.stops.as_ref().filter(|(at, _)| *at == i) {
                    stop.store(true, Ordering::Release);
                }
                f(i);
            }
        };
        if self.beside {
            std::thread::scope(|s| {
                s.spawn(all);
            });
        } else {
            all();
        }
    }
}

type Asked = (Result<Vec<Vec<Value>>, RunError>, BTreeMap<String, u64>);

fn ask(g: &Graph, src: &str) -> Asked {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, t) = engram_observe::with_trace(|| run_stmt(g, &stmt, BTreeMap::new()));
    (r.map(|r| r.rows), t.counters().clone())
}

/// 2,000 of 20,000 nodes named by an indexed value, spread over their label, and no column kept.
fn spread() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_budget(0);
    ask(&g, "CREATE INDEX plum_g FOR (n:Plum) ON (n.g)").0.expect("the index");
    let made = "UNWIND range(0, 19999) AS i CREATE (:Plum {x: i % 97, y: i % 13, \
                g: CASE WHEN i % 10 = 0 THEN 'many' ELSE null END})";
    ask(&g, made).0.expect("the fixture");
    g
}

const GATHERS: &str = "MATCH (a:Plum {g: 'many'}) WITH DISTINCT a WHERE a.y >= 0 RETURN a.x AS x ORDER BY x LIMIT 5";

/// The reads of values made while `run` ran, by road, with their ids.
fn by_road(run: impl FnOnce()) -> BTreeMap<&'static str, (u64, u64)> {
    let read = || -> Vec<(u64, u64)> {
        let of = COLUMN_GATHERS.iter().zip(&COLUMN_GATHER_IDS);
        of.map(|(n, ids)| (n.load(Ordering::Relaxed), ids.load(Ordering::Relaxed))).collect()
    };
    let before = read();
    run();
    let moved = COLUMN_GATHER_ROADS.iter().zip(read().into_iter().zip(before));
    moved.map(|(road, (now, then))| (*road, (now.0 - then.0, now.1 - then.1))).filter(|(_, (n, _))| *n > 0).collect()
}

/// MORE RUNS THAN THREADS, AND THE ROAD IS WHAT IT GOT: read by a thread beside its own it is
/// `split`, and by its own alone `split_alone`; the rows are those of a gather that is not split.
#[test]
fn a_split_gather_is_cut_finer_than_its_threads_and_counted_by_who_read_it() {
    let _one = alone();
    let g = spread();
    let want = ask(&g, GATHERS).0.expect("answers");
    assert_eq!(want.len(), 5);
    for (beside, road, other) in [(true, "split", "split_alone"), (false, "split_alone", "split")] {
        let exec = InOrder::new(beside, None);
        g.set_exec(Some(exec.clone()));
        let mut got = None;
        let roads = by_road(|| got = Some(ask(&g, GATHERS)));
        let (rows, c) = got.expect("asked");
        assert_eq!(rows.expect("answers"), want, "helped: {beside}");
        assert!(roads.get(road).is_some_and(|(_, ids)| *ids >= 2_000), "who read it, helped: {beside}: {roads:?}");
        assert_eq!(roads.get(other), None, "who read it, helped: {beside}: {roads:?}");
        assert_eq!(c.get(NOT_BEGUN), None, "{c:#?}");
        let most = exec.most.load(Ordering::Relaxed);
        assert!(most > WIDTH, "a gather of 2,000 is cut into {most} runs for {WIDTH} threads");
        g.set_exec(None);
    }
}

/// STOPPED, IT BEGINS NO OTHER RUN, and the statement is told it was stopped; the next answers.
#[test]
fn a_gather_stopped_between_two_runs_begins_no_other() {
    let _one = alone();
    let g = spread();
    g.set_gathers_in_turn(true);
    let want = ask(&g, GATHERS).0.expect("answers");
    let stop = Arc::new(AtomicBool::new(false));
    g.set_exec(Some(InOrder::new(false, Some((1, Arc::clone(&stop))))));
    let (got, c) = with_cancel(Some(stop), || ask(&g, GATHERS));
    assert!(matches!(got, Err(RunError::Cancelled)), "stopped, it answered: {got:?}");
    assert!(c.get(NOT_BEGUN).is_some_and(|n| *n >= 1), "runs were begun after the stop: {c:#?}");
    assert_eq!(ask(&g, GATHERS).0.expect("the next answers"), want);
}
