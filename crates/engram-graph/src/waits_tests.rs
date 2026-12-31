//! One count for whatever a server's statements wait on (ledger L-2709).

use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use engram_cypher::{Value, parse_statement};
use engram_key::{Namespace, Realm};

use crate::waits::{self, Waits};
use crate::{Graph, MergeRaceHook, run_query, with_cancel};

const ITEMS: usize = 3_000;
const LONG: Duration = Duration::from_secs(20);

fn graph(realm: u32) -> Graph {
    let g = Graph::new(engram_store::Store::new(), Realm(realm), Namespace(1));
    g.set_columnar_scans(true);
    ask(&g, &format!("UNWIND range(1, {ITEMS}) AS i CREATE (:Item {{k: i, fill: 'some text of an item'}})"));
    ask(&g, "CREATE (:Small {k: 7})");
    g
}

fn ask(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_query(g, &parse_statement(q).unwrap_or_else(|e| panic!("parse {q}: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e:?}"))
        .rows
}

fn until(done: impl Fn() -> bool) -> bool {
    let began = Instant::now();
    while !done() {
        if began.elapsed() > LONG {
            return false;
        }
        std::thread::yield_now();
    }
    true
}

/// Half of the workers and the standby workers together may wait, and half of
/// the workers alone while memory is short: no standby worker is called then to
/// add a statement.
#[test]
fn the_standby_workers_count_among_those_that_may_wait_but_not_while_memory_is_short() {
    let waits = Waits::new();
    assert_eq!((waits.most_while(false), waits.most_while(true)), (usize::MAX, usize::MAX), "no server, no bound");
    waits.serve_with_standby(6, 26);
    assert_eq!((waits.most_while(false), waits.most_while(true)), (16, 3));
    waits.serve_with_standby(1, 1);
    assert_eq!((waits.most_while(false), waits.most_while(true)), (1, 0));
    waits.serve(4);
    assert_eq!((waits.most_while(false), waits.most_while(true)), (2, 2), "without standby workers, as it is");
}

/// FOUR WORKERS, TWO GRAPHS. One gathers a column of the first, held; one
/// waits for that gather, and one for an index of the second that its thread
/// has not come to build. That is half of them: a fourth statement, which
/// would wait for the index too, does without, and its worker answers a
/// one-row seek. Each count alone would have let it wait, and nobody would
/// have answered.
#[test]
fn a_seek_is_answered_while_statements_of_two_graphs_wait_for_a_gather_and_an_index() {
    static OF_FOUR: Waits = Waits::new();
    OF_FOUR.serve(4);
    let (first, second) = (graph(1), graph(2));
    first.set_gathers_in_turn(true);
    second.set_index_build_on_thread(true);
    second.index_asks.set_stays_up_to(ITEMS as u64 - 1);
    let (reading, reached) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let (reading, released) = (Mutex::new(reading), Mutex::new(released));
    let hook: MergeRaceHook = Arc::new(move |_: &Graph| {
        let _ = reading.lock().expect("the sender").send(());
        let _ = released.lock().expect("the receiver").recv(); // or its sender dropped
    });
    first.set_column_gather_hook_for_test(false, Some(hook));
    let never = Arc::new(AtomicBool::new(false));
    let largest = || ask(&first, "MATCH (i:Item) RETURN max(i.k) AS m");
    let sought =
        || with_cancel(Some(Arc::clone(&never)), || second.ensure_range_index_scoped("k", Some("Item")).is_some());

    type Job<'j> = Box<dyn FnOnce() + Send + 'j>;
    let (jobs, taken) = mpsc::channel::<Job<'_>>();
    let taken = Mutex::new(taken);
    let (gathered, gathers) = mpsc::channel();
    let (had, looks) = mpsc::channel();
    let (found, seeks) = mpsc::channel();
    let (half_wait, copy, seek, waiting) = std::thread::scope(|s| {
        let (jobs, release) = (jobs, release);
        for _ in 0..4 {
            s.spawn(|| {
                waits::here_for_test(&OF_FOUR);
                loop {
                    let job = taken.lock().unwrap_or_else(|e| e.into_inner()).recv();
                    let Ok(job) = job else { return };
                    job();
                }
            });
        }
        let gather = |told: mpsc::Sender<Vec<Vec<Value>>>| -> Job<'_> {
            let largest = &largest;
            Box::new(move || drop(told.send(largest())))
        };
        let look = |told: mpsc::Sender<bool>| -> Job<'_> {
            let sought = &sought;
            Box::new(move || {
                let _ = told.send(sought());
            })
        };
        jobs.send(gather(gathered.clone())).expect("the first gather");
        let began = reached.recv_timeout(LONG).is_ok();
        jobs.send(gather(gathered)).expect("its waiter");
        let one = until(|| OF_FOUR.now() == 1);
        jobs.send(look(had.clone())).expect("the index's");
        let two = until(|| OF_FOUR.now() == 2);
        let (copied, copies) = mpsc::channel();
        jobs.send(look(copied)).expect("its copy");
        let copy = copies.recv_timeout(LONG);
        let second = &second;
        jobs.send(Box::new(move || drop(found.send(ask(second, "MATCH (s:Small {k: 7}) RETURN s.k AS k")))))
            .expect("the seek");
        let seek = seeks.recv_timeout(LONG);
        let waiting = OF_FOUR.now();
        // Whatever came of them, every worker goes on and the scope ends.
        drop(release);
        second.build_asked_range_indexes(&|| false);
        if copy.is_err() {
            never.store(true, SeqCst);
        }
        drop((jobs, had));
        (began && one && two, copy, seek, waiting)
    });
    assert!(half_wait, "the premise: one waits for a gather and one for an index");
    assert_eq!(
        seek,
        Ok(vec![vec![Value::Int(7)]]),
        "a one-row seek was not answered while statements waited for a gather and an index"
    );
    assert_eq!(copy, Ok(false), "a statement past half the workers waited for an index");
    assert_eq!(waiting, 2);
    let largest = vec![vec![Value::Int(ITEMS as i64)]];
    assert_eq!(gathers.iter().collect::<Vec<_>>(), vec![largest.clone(), largest], "a gather's statement answered wrong");
    assert_eq!(looks.iter().collect::<Vec<_>>(), vec![true], "the statement that waited for the index had none");
    assert_eq!(OF_FOUR.now(), 0, "a place was not given back");
}

/// THE GAUGES tell the process's count and none of a test's: its highest is
/// one that was reached, and stands when the place is given back.
#[test]
fn the_gauges_tell_the_highest_that_waited_at_once() {
    use crate::counters::STATEMENTS_WAITING_MAX;
    let held = (waits::place().expect("no bound"), waits::place().expect("no bound"));
    assert!(STATEMENTS_WAITING_MAX.load(SeqCst) >= 2, "two that waited at once were not told");
    drop(held);
    let told = STATEMENTS_WAITING_MAX.load(SeqCst);
    assert!(told >= 2, "the highest fell to {told} as they ended");
}

/// A WORKER AT A BUILD'S GUARD TAKES A PLACE, past half of them too, and any
/// other thread takes none.
#[test]
fn a_worker_that_waits_at_a_builds_guard_is_counted_and_not_refused() {
    static OF_TWO: Waits = Waits::new();
    OF_TWO.serve(2);
    let flight = crate::derived::SingleFlight::default();
    let held = flight.enter();
    std::thread::scope(|s| {
        for worker in [true, true, false] {
            let flight = &flight;
            s.spawn(move || {
                waits::here_for_test(&OF_TWO);
                if worker {
                    crate::gather_gate::on_a_servers_worker(Arc::new(AtomicBool::new(false)));
                }
                drop(flight.enter_unless(&|| false));
            });
        }
        let counted = until(|| OF_TWO.now() == 2);
        drop(held);
        assert!(counted, "{} of two workers at a build's guard were counted", OF_TWO.now());
    });
    assert_eq!(OF_TWO.now(), 0, "a place was not given back");
}
