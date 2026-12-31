#![allow(clippy::disallowed_methods)]
//! A list of a label's nodes by a state most of them have, a time written in one
//! property or another, and an order, while a commit of the graph publishes: the
//! label's columns are held, so its records are not read, and the answer is the
//! general plan's, the commit in it.
//!
//! The commit is a real one, held in its window: its rows are visible and the graph
//! has not noted it. What reads the label comes to the hook before a column is kept;
//! a walk served from the cache never does.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use engram_cypher::{Value, parse_statement};
use engram_graph::counters::{GATHERS_WAITING, PROP_COLUMN_READS_WALKED_PAST_A_PUBLISHING_COMMIT as NOT_SERVED};
use engram_graph::{Graph, RunError, run_query, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// More than a seek for a walk takes have the states asked for, so each is a walk of
/// the label's columns.
const CRATES: usize = 40_000;
const PATIENCE: Duration = Duration::from_secs(60);

/// The statements, by the ways such a list is asked.
const LISTS: [&str; 3] = [
    "MATCH (x:Crate) WHERE x.state = 'f' AND toString(coalesce(x.last, x.born, '')) >= $since \
     RETURN x.k AS k, coalesce(x.last, x.born) AS at ORDER BY at DESC, k LIMIT 50",
    "MATCH (x:Crate) WHERE x.state IN ['f', 'b'] AND ($since IS NULL OR toString(coalesce(x.last, x.born)) >= $since) \
     AND x.kind <> 'none' RETURN x.k AS k, coalesce(x.last, x.born) AS at ORDER BY at DESC, k LIMIT 50",
    "MATCH (x:Crate) WHERE x.state IN ['f', 'b'] AND ($since IS NULL OR toString(coalesce(x.last, x.born)) >= $since) \
     WITH x ORDER BY coalesce(x.last, x.born) DESC, x.k LIMIT 50 RETURN x.k AS k, coalesce(x.last, x.born) AS at",
];

type Rows = Vec<Vec<Value>>;

/// The counters read here are the process's: one test at a time.
fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

fn ask(g: &Graph, q: &str) -> Result<Rows, RunError> {
    let params = BTreeMap::from([("since".to_string(), Value::Str("2030-01-20".to_string()))]);
    run_query(g, &parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}")), params).map(|r| r.rows)
}

/// The crates, their states indexed, and the columns the lists read held: a list
/// asked again reads nothing of the label.
fn world() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    g.set_gathers_in_turn(true);
    g.set_prop_column_restamp(true);
    g.set_prop_column_fold(true);
    for i in 0..CRATES {
        let state =
            ["f", "f", "f", "f", "f", "f", "f", "f", "f", "f", "f", "b", "b", "c", "c", "c", "c", "c", "c", "c"]
                [i % 20];
        let mut props = BTreeMap::from([
            ("k".to_string(), Value::Int(i as i64)),
            ("state".to_string(), Value::Str(state.to_string())),
            ("kind".to_string(), Value::Str("some".to_string())),
            ("born".to_string(), Value::Str(format!("2030-01-{:02}T{:05}", 1 + i % 28, i))),
        ]);
        if i % 3 == 0 {
            props.insert("last".to_string(), Value::Str(format!("2030-02-{:02}T{:05}", 1 + i % 28, i)));
        }
        g.create_node(&["Crate".to_string()], &props).expect("a crate");
    }
    let index = engram_cypher::parse_any("CREATE INDEX crate_state FOR (x:Crate) ON (x.state)").expect("parses");
    engram_graph::run_stmt(&g, &index, BTreeMap::new()).expect("the index");
    for q in LISTS {
        ask(&g, q).expect("the fixture");
        let read = reads_of_the_label(&g, |_| ());
        ask(&g, q).expect("the fixture");
        assert_eq!(read.load(Ordering::SeqCst), 0, "the fixture: its columns are not all held: {q}");
        g.set_column_gather_hook_for_test(true, None);
    }
    g
}

/// How many walks come to keep a column they read from the label; the first of them
/// runs `first` there.
fn reads_of_the_label(g: &Graph, first: impl Fn(&Graph) + Send + Sync + 'static) -> Arc<AtomicUsize> {
    fn arm(g: &Graph, reads: &Arc<AtomicUsize>, first: &Arc<dyn Fn(&Graph) + Send + Sync>) {
        let (n, f) = (Arc::clone(reads), Arc::clone(first));
        g.set_column_gather_hook_for_test(
            true,
            Some(Arc::new(move |g: &Graph| {
                arm(g, &n, &f);
                if n.fetch_add(1, Ordering::SeqCst) == 0 {
                    f(g);
                }
            })),
        );
    }
    let reads = Arc::new(AtomicUsize::new(0));
    let first: Arc<dyn Fn(&Graph) + Send + Sync> = Arc::new(first);
    arm(g, &reads, &first);
    reads
}

/// The commit that gives crate 20 the latest time of all, held while `beside` runs;
/// what lets it go on, and what tells that it has ended.
fn beside_a_commit<T>(g: &Graph, beside: impl FnOnce(Sender<()>, Receiver<()>) -> T) -> T {
    let id = g.members_ids(Some("Crate")).expect("members")[20];
    let ((there, came), (go, gone), (ended, end)) = (channel::<()>(), channel::<()>(), channel::<()>());
    let hold = (Mutex::new(there), Mutex::new(gone));
    std::thread::scope(|s| {
        s.spawn(move || {
            g.begin_txn().expect("begin");
            g.set_prop(true, id, "last", &Value::Str("2031-01-01".to_string())).expect("the write");
            g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| {
                let _ = hold.0.lock().expect("the sender").send(());
                let _ = hold.1.lock().expect("the receiver").recv_timeout(PATIENCE);
            })));
            g.commit_txn().expect("commit");
            let _ = ended.send(());
        });
        came.recv_timeout(PATIENCE).expect("the commit is held");
        beside(go, end)
    })
}

/// `asked`'s rows are the general plan's, and the commit's crate leads them.
fn holds_the_commit(g: &Graph, q: &str, asked: &Rows) {
    g.set_columnar_scans(false);
    let general = ask(g, q).expect("the general plan");
    g.set_columnar_scans(true);
    assert_eq!(asked[0][0], Value::Int(20), "an answer older than a commit that was visible: {q}");
    assert_eq!(asked, &general, "{q}");
}

/// Until the cache has once not served a column it holds, past all the serve waits,
/// or `ended`.
fn until_one_is_not_served(before: u64, ended: &dyn Fn() -> bool) {
    while NOT_SERVED.load(Ordering::SeqCst) == before && !ended() {
        std::thread::yield_now();
    }
}

/// One statement beside a commit that goes on `after` the cache did not serve it:
/// its rows, how often the label was read, and how long it took.
fn one_beside(g: &Graph, q: &'static str, after: Duration) -> (Rows, usize, Duration) {
    let reads = reads_of_the_label(g, |_| ());
    let (rows, took) = beside_a_commit(g, |go, end| {
        let before = NOT_SERVED.load(Ordering::SeqCst);
        std::thread::scope(|s| {
            let asking = s.spawn(move || {
                let from = Instant::now();
                (ask(g, q).expect("its rows"), from.elapsed())
            });
            until_one_is_not_served(before, &|| asking.is_finished());
            std::thread::sleep(after);
            let _ = go.send(());
            let got = asking.join().expect("the statement");
            end.recv_timeout(PATIENCE).expect("the commit ends");
            got
        })
    });
    g.set_column_gather_hook_for_test(true, None);
    (rows, reads.load(Ordering::SeqCst), took)
}

/// ALONE, and the commit ends as the serve has given up waiting for it.
#[test]
fn a_list_alone_is_served_once_the_commit_has_just_ended() {
    let _one = alone();
    for q in LISTS {
        let g = world();
        let (rows, reads, took) = one_beside(&g, q, Duration::ZERO);
        holds_the_commit(&g, q, &rows);
        assert_eq!(reads, 0, "it read the label of columns held, in {took:?}: {q}");
    }
}

/// ALONE, and the commit publishes for 50 ms more: less than reading the records of
/// 40,000 crates takes from memory at 4 us each.
#[test]
fn a_list_alone_does_not_read_the_label_beside_a_commit_of_fifty_milliseconds() {
    let _one = alone();
    for q in LISTS {
        let g = world();
        let (rows, reads, took) = one_beside(&g, q, Duration::from_millis(50));
        holds_the_commit(&g, q, &rows);
        assert_eq!(reads, 0, "it read the label of columns held, in {took:?}: {q}");
    }
}

/// THREE AT ONCE: the first to read the label is held there until the others wait or
/// two seconds have gone; then the commit ends, and the others are served.
#[test]
fn of_three_lists_at_once_no_more_than_one_reads_the_label() {
    let _one = alone();
    for q in LISTS {
        let g = world();
        let (rows, reads) = beside_a_commit(&g, |go, end| {
            let (go, end) = (Mutex::new(go), Mutex::new(end));
            let reads = reads_of_the_label(&g, move |_| {
                let from = Instant::now();
                while GATHERS_WAITING.load(Ordering::SeqCst) < 2 && from.elapsed() < Duration::from_secs(2) {
                    std::thread::yield_now();
                }
                let _ = go.lock().expect("the sender").send(());
                let _ = end.lock().expect("the receiver").recv_timeout(PATIENCE);
            });
            let rows: Vec<Rows> = std::thread::scope(|s| {
                let three: Vec<_> = (0..3).map(|_| s.spawn(|| ask(&g, q).expect("its rows"))).collect();
                three.into_iter().map(|t| t.join().expect("a statement")).collect()
            });
            // Where none read the label, nothing let the commit go: the hook goes, and
            // with it the sender.
            g.set_column_gather_hook_for_test(true, None);
            (rows, reads.load(Ordering::SeqCst))
        });
        rows.iter().for_each(|r| holds_the_commit(&g, q, r));
        assert!(reads <= 1, "{reads} statements of three read the label of columns held: {q}");
    }
}

/// A STOP raised while the cache does not serve it is heard, the commit held still.
#[test]
fn a_list_stopped_beside_the_commit_ends_there() {
    let _one = alone();
    for q in LISTS {
        let g = world();
        beside_a_commit(&g, |go, end| {
            let (before, stop) = (NOT_SERVED.load(Ordering::SeqCst), Arc::new(AtomicBool::new(false)));
            let (told, answered) = channel();
            std::thread::scope(|s| {
                let (g, flag) = (&g, Arc::clone(&stop));
                let asking = s.spawn(move || {
                    let _ = told.send(with_cancel(Some(flag), || ask(g, q)));
                });
                until_one_is_not_served(before, &|| asking.is_finished());
                stop.store(true, Ordering::SeqCst);
                let ended = answered.recv_timeout(Duration::from_secs(20));
                let _ = go.send(());
                let ended = ended.expect("a stop was not heard in twenty seconds");
                assert!(matches!(ended, Err(RunError::Cancelled)), "it went on past its stop: {q}");
            });
            end.recv_timeout(PATIENCE).expect("the commit ends");
        });
    }
}
