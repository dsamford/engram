#![allow(clippy::disallowed_methods)]
//! What a statement waits for its turn to gather a label's columns is told by a
//! name of its own, and whether the turn came (ledger L-2710): the wait stood on
//! no clock, and a statement out for half a minute had a slow line that named
//! nothing. How many wait is a gauge.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use engram_cypher::{Value, parse_any};
use engram_graph::counters::GATHERS_WAITING;
use engram_graph::{Graph, RunError, SPENT_KINDS, SpentOn, run_stmt, set_spent_clock, take_spent, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The clock the statements' times are read by, and the gauge, are the process's.
static ONE: Mutex<()> = Mutex::new(());
/// The time, in microseconds, which moves as a test says.
static NOW: AtomicU64 = AtomicU64::new(1);

const WAIT: u64 = 5_000_000;

fn ask(g: &Graph) -> Result<Vec<Vec<Value>>, RunError> {
    run_stmt(g, &parse_any("MATCH (c:Crate) RETURN max(c.k) AS m").expect("parses"), BTreeMap::new()).map(|r| r.rows)
}

/// One statement gathers a column and is held as it does; another that wants it
/// waits for [`WAIT`], and is stopped then or let go on. How the other ended, and
/// what it spent, by kind.
fn waited(stopped: bool) -> (Result<Vec<Vec<Value>>, RunError>, [u64; SPENT_KINDS]) {
    set_spent_clock(Box::new(|| NOW.load(SeqCst)));
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_gathers_in_turn(true);
    g.set_columnar_scans(true);
    run_stmt(&g, &parse_any("UNWIND range(1, 4000) AS i CREATE (:Crate {k: i})").expect("parses"), BTreeMap::new())
        .expect("the fixture");
    let (reading, reached) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let (reading, released) = (Mutex::new(reading), Mutex::new(released));
    g.set_column_gather_hook_for_test(
        false,
        Some(Arc::new(move |_: &Graph| {
            let _ = reading.lock().expect("the sender").send(());
            let _ = released.lock().expect("the receiver").recv(); // or its sender dropped
        })),
    );
    let g = &g;
    std::thread::scope(|s| {
        // Let go of however this ends.
        let release = release;
        s.spawn(move || ask(g));
        reached.recv().expect("the first gather began");
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let second = s.spawn(move || {
            let _ = take_spent();
            let answer = with_cancel(Some(flag), || ask(g));
            (answer, take_spent())
        });
        let since = Instant::now();
        while GATHERS_WAITING.load(SeqCst) == 0 {
            assert!(since.elapsed() < Duration::from_secs(20), "the gauge told of nobody that waits");
            std::thread::yield_now();
        }
        NOW.fetch_add(WAIT, SeqCst);
        if stopped {
            stop.store(true, SeqCst);
            // The first still reads: it is the stop that ends the wait.
            let since = Instant::now();
            while !second.is_finished() && since.elapsed() < Duration::from_secs(20) {
                std::thread::yield_now();
            }
        }
        drop(release);
        second.join().expect("the second")
    })
}

#[test]
fn what_a_statement_waited_for_its_turn_is_told() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let (answer, spent) = waited(false);
    assert_eq!(answer.expect("the second"), vec![vec![Value::Int(4_000)]]);
    assert_eq!(spent[SpentOn::GatherTurn as usize], WAIT, "the wait for a turn was not told as one: {spent:?}");
    assert_eq!(spent.iter().sum::<u64>(), WAIT, "and nothing else took time by this clock: {spent:?}");
    assert_eq!(GATHERS_WAITING.load(SeqCst), 0, "the gauge tells of one that waits no more");
}

#[test]
fn a_turn_that_never_came_is_told_as_that() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let (answer, spent) = waited(true);
    assert!(matches!(answer, Err(RunError::Cancelled)), "the premise: it was stopped: {answer:?}");
    assert_eq!(
        (spent[SpentOn::GatherTurnNotHad as usize], spent[SpentOn::GatherTurn as usize]),
        (WAIT, 0),
        "a turn that never came was not told as that: {spent:?}"
    );
    assert_eq!(GATHERS_WAITING.load(SeqCst), 0, "the gauge tells of one that waits no more");
}
