//! A label's cold columns are gathered once, however many statements want them
//! (ledger L-2708). Held here, by who waits, what is read and what is held, and by
//! no clock:
//! - a statement that wants a column another gathers waits for it, and reads it
//!   from the cache;
//! - one stopped as it waits ends there, and the gather goes on;
//! - where the gather it waited for kept nothing, it gathers for itself, and the
//!   next waits for none;
//! - what gathers in flight hold together stays under the bound, and one larger
//!   than the bound runs alone;
//! - no more than half the workers wait, and one past that gathers for itself;
//! - a waiter hears its stop with nothing to wake it;
//! - a gather refused reads no further, and one in its turn whose client has gone
//!   reads on and keeps its column, but not through its server's stop.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use engram_cypher::{Value, parse_statement};
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::gather_gate::{self, Asked, ColumnKey, Turn};
use crate::{ColumnFamily, Graph, MergeRaceHook, RunError, WarmedColumn, cancel, run_query, stmt_memory};

/// The gathers' bound is the process's, and so is the line of those that wait for
/// room: tests that give one hold this.
static BOUNDED: Mutex<()> = Mutex::new(());

const MEMBERS: i64 = 4_000;
const MAX: &str = "MATCH (c:Crate) RETURN max(c.k) AS m";
const WAITED: &str = "graph.a whole-label gather waited for another's of its column";
const CACHE: &str = "interp.columnar column read served from the property-column cache";
const KEPT: &str = "graph.property column kept";
const GETS: &str = "store.gets";

fn ask(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    run_query(g, &parse_statement(q).unwrap_or_else(|e| panic!("parse {q}: {e}")), BTreeMap::new()).map(|r| r.rows)
}

/// A statement's rows, or how it ended.
type Rows = Result<Vec<Vec<Value>>, RunError>;

fn traced(g: &Graph, q: &str) -> (Rows, BTreeMap<String, u64>) {
    let (r, t) = engram_observe::with_trace(|| ask(g, q));
    (r, t.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn world() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_gathers_in_turn(true);
    g.set_columnar_scans(true);
    ask(&g, &format!("UNWIND range(1, {MEMBERS}) AS i CREATE (:Crate {{k: i, fill: 'some text of a crate'}})"))
        .expect("the fixture");
    g
}

fn largest() -> Vec<Vec<Value>> {
    vec![vec![Value::Int(MEMBERS)]]
}

/// The key of `:Crate`'s column of `k`.
fn key(g: &Graph) -> ColumnKey {
    (g.label_token_peek("Crate").expect("the label"), g.prop_token_peek("k").expect("the property"), false)
}

fn turn(asked: Asked) -> Turn {
    match asked {
        Asked::Turn(t) => t,
        Asked::Look { .. } => panic!("waited for a gather"),
        Asked::Stopped => panic!("stopped"),
    }
}

/// Until a statement of `g` waits for its turn, or `ended`.
fn until_one_waits(g: &Graph, ended: &dyn Fn() -> bool) {
    while gather_gate::waiting(g.graph_id) == 0 && !ended() {
        std::thread::yield_now();
    }
}

/// TWO STATEMENTS AT ONCE GATHER THEIR COLUMN ONCE: the second, begun while the
/// first reads, waits for it and takes the column it kept.
#[test]
fn two_statements_that_want_one_cold_column_gather_it_once() {
    let g = world();
    let (reading, reached) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let (reading, released) = (Mutex::new(reading), Mutex::new(released));
    let hook: MergeRaceHook = Arc::new(move |_: &Graph| {
        let _ = reading.lock().expect("the sender").send(());
        let _ = released.lock().expect("the receiver").recv(); // or its sender dropped
    });
    g.set_column_gather_hook_for_test(false, Some(hook));
    let g = &g;
    let (first, second) = std::thread::scope(|s| {
        let freed = release;
        let first = s.spawn(move || traced(g, MAX));
        reached.recv().expect("the first gather began");
        let second = s.spawn(move || traced(g, MAX));
        until_one_waits(g, &|| second.is_finished());
        freed.send(()).expect("the first gather waits");
        (first.join().expect("the first"), second.join().expect("the second"))
    });
    assert_eq!(first.0.expect("the first"), largest());
    assert_eq!(second.0.expect("the second"), largest());
    assert_eq!(count(&first.1, KEPT), 1, "the fixture: the first kept no column: {:#?}", first.1);
    assert_eq!(count(&second.1, KEPT), 0, "the second statement gathered the column again: {:#?}", second.1);
    assert_eq!(count(&second.1, WAITED), 1, "{:#?}", second.1);
    assert!(count(&second.1, CACHE) >= 1, "{:#?}", second.1);
}

/// UNASKED, NO GATHER TAKES A TURN (ledger L-2721): while one statement's gather of
/// a column is held, another that wants it waits for nothing, gathers it for itself
/// and answers.
#[test]
fn by_default_a_statement_waits_for_no_gather() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    ask(&g, &format!("UNWIND range(1, {MEMBERS}) AS i CREATE (:Crate {{k: i}})")).expect("the fixture");
    let (reading, reached) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let (reading, released) = (Mutex::new(reading), Mutex::new(released));
    let held = AtomicBool::new(false);
    let hook: MergeRaceHook = Arc::new(move |_: &Graph| {
        // The first alone is held.
        if !held.swap(true, Ordering::AcqRel) {
            let _ = reading.lock().expect("the sender").send(());
            let _ = released.lock().expect("the receiver").recv(); // or its sender dropped
        }
    });
    g.set_column_gather_hook_for_test(false, Some(hook));
    let g = &g;
    let (first, second) = std::thread::scope(|s| {
        let freed = release;
        let first = s.spawn(move || traced(g, MAX));
        reached.recv().expect("the first gather began");
        let (told, answered) = mpsc::channel();
        s.spawn(move || {
            let _ = told.send(traced(g, MAX));
        });
        let second = answered.recv_timeout(PATIENCE);
        drop(freed);
        (first.join().expect("the first"), second)
    });
    let (rows, c) = second.expect("a statement waited for another's gather, of a graph whose gathers take no turns");
    assert_eq!((first.0.expect("the first"), rows.expect("the second")), (largest(), largest()));
    assert_eq!(count(&c, WAITED), 0, "{c:#?}");
    assert_eq!(count(&c, KEPT), 1, "the second statement did not gather the column for itself: {c:#?}");
}

/// AND ONE STOPPED READS ITS WHOLE LABEL, its column kept for the next, but
/// where its meter refuses it: it hears no stop between its records.
#[test]
fn by_default_a_stopped_gather_of_little_reads_to_the_end() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ask(&g, "UNWIND range(1, 2000) AS i CREATE (:Crate {k: i})").expect("the fixture");
    let ids: Vec<u64> = g.members(Some("Crate")).expect("the members").iter().collect();
    let got = cancel::with_cancel(Some(Arc::new(AtomicBool::new(true))), || {
        let values = g.column_entries_gather_many(ColumnFamily::Nodes, &["k".to_string()], &ids).map(|c| c[0].len());
        (values, g.column_presence_gather(ColumnFamily::Nodes, "k", &ids).map(|c| c.len()))
    });
    assert!(matches!(got, (Ok(2_000), Ok(2_000))), "a gather in no turn ended at its statement's stop: {got:?}");
}

/// A COLUMN THE WARM READS IS WAITED FOR as one a statement gathers is: the
/// statement begun meanwhile reads no record, and takes the column the warm kept.
#[test]
fn a_statement_that_wants_a_column_the_warm_reads_waits_for_it() {
    let g = world();
    let (reading, reached) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let (reading, released) = (Mutex::new(reading), Mutex::new(released));
    let hook: MergeRaceHook = Arc::new(move |_: &Graph| {
        let _ = reading.lock().expect("the sender").send(());
        let _ = released.lock().expect("the receiver").recv(); // or its sender dropped
    });
    g.set_column_gather_hook_for_test(false, Some(hook));
    let g = &g;
    let (warmed, asked) = std::thread::scope(|s| {
        let freed = release;
        let warm = s.spawn(move || g.warm_prop_column_within_room("Crate", "k", false, 0, &|| false));
        reached.recv().expect("the warm began to read");
        let asked = s.spawn(move || traced(g, MAX));
        until_one_waits(g, &|| asked.is_finished());
        freed.send(()).expect("the warm waits");
        (warm.join().expect("the warm"), asked.join().expect("the statement"))
    });
    assert!(matches!(warmed, WarmedColumn::Kept(_)), "the fixture: the warm kept no column: {warmed:?}");
    assert_eq!(asked.0.expect("the statement"), largest());
    assert_eq!(count(&asked.1, WAITED), 1, "a statement read a label's rows beside the warm that reads them: {:#?}", asked.1);
    assert!(count(&asked.1, CACHE) >= 1, "{:#?}", asked.1);
    assert_eq!(count(&asked.1, KEPT), 0, "{:#?}", asked.1);
}

/// A CROWD WAITS FOR THE WARM NO LONGER THAN ITS LIMIT, AND THEN FOR ONE OF ITS
/// OWN. The warm is held as it reads a label; twenty statements want one of its
/// columns. Past the limit the first gathers it, the others wait for that one, and
/// the label is read once more, not twenty times. The warm, let go, finds the column
/// kept and leaves it.
#[test]
fn a_crowd_that_waited_for_the_warm_long_enough_gathers_its_column_once() {
    const CROWD: usize = 20;
    let g = world();
    gather_gate::set_time_for_test(g.graph_id, 1_000);
    let (reading, reached) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let (reading, released) = (Mutex::new(reading), Mutex::new(released));
    let hook: MergeRaceHook = Arc::new(move |_: &Graph| {
        let _ = reading.lock().expect("the sender").send(());
        let _ = released.lock().expect("the receiver").recv(); // or its sender dropped
    });
    g.set_column_gather_hook_for_test(false, Some(hook));
    let g = &g;
    let (warmed, asked) = std::thread::scope(|s| {
        let freed = release;
        let warm = s.spawn(move || g.warm_prop_column_within_room("Crate", "k", false, 0, &|| false));
        reached.recv().expect("the warm began to read");
        let crowd: Vec<_> = (0..CROWD).map(|_| s.spawn(move || traced(g, MAX))).collect();
        while gather_gate::waiting(g.graph_id) < CROWD && !crowd.iter().any(|c| c.is_finished()) {
            std::thread::yield_now();
        }
        gather_gate::set_time_for_test(g.graph_id, 4_000);
        // The warm stands still until the last of them is answered.
        let asked: Vec<_> = crowd.into_iter().map(|c| c.join().expect("a statement")).collect();
        drop(freed);
        (warm.join().expect("the warm"), asked)
    });
    let mut gathered = 0;
    for (answer, c) in asked {
        assert_eq!(answer.expect("a statement"), largest());
        gathered += count(&c, KEPT);
    }
    assert_eq!(gathered, 1, "a crowd tired of waiting for the warm read the label other than once more");
    assert_eq!(warmed, WarmedColumn::Held, "the warm did not leave the column a statement had kept");
    let (answer, c) = traced(g, MAX);
    assert_eq!((answer.expect("one after"), count(&c, KEPT)), (largest(), 0), "the column was gathered again: {c:#?}");
}

/// ONE STOPPED AS IT WAITS ENDS THERE, the gather it waited for still in flight.
#[test]
fn a_statement_stopped_as_it_waits_ends_there() {
    let g = world();
    let held = turn(gather_gate::ask(g.graph_id, &[key(&g)], 0, true, &|| false));
    let stop = Arc::new(AtomicBool::new(false));
    let g = &g;
    let answered = std::thread::scope(|s| {
        // Let go of however this ends, so that a waiter that heard no stop ends.
        let its = held;
        let flag = Arc::clone(&stop);
        let (done, ended) = mpsc::channel();
        s.spawn(move || {
            let _ = done.send(cancel::with_cancel(Some(flag), || ask(g, MAX)));
        });
        until_one_waits(g, &|| false);
        stop.store(true, Ordering::Release);
        // Nothing wakes it: the gather it waits for reads nothing.
        let answer = ended.recv_timeout(std::time::Duration::from_secs(20)).ok();
        drop(its);
        answer
    });
    assert!(
        matches!(answered, Some(Err(RunError::Cancelled))),
        "a statement stopped as it waited for a gather was answered {answered:?}"
    );
}

/// A GATHER THAT KEPT NOTHING leaves its waiter to gather for itself, and nobody
/// waits for the next gather of a column the cache did not keep.
#[test]
fn a_waiter_whose_gather_kept_nothing_gathers_for_itself() {
    let g = world();
    let (graph, keys) = (g.graph_id, [key(&g)]);
    let first = turn(gather_gate::ask(graph, &keys, 0, true, &|| false));
    let g = &g;
    let (rows, c) = std::thread::scope(|s| {
        let its = first;
        let second = s.spawn(move || traced(g, MAX));
        until_one_waits(g, &|| second.is_finished());
        drop(its);
        second.join().expect("the second")
    });
    assert_eq!(rows.expect("the second"), largest());
    assert_eq!((count(&c, WAITED), count(&c, KEPT)), (1, 1), "{c:#?}");

    // One whose column was not kept, and another's of it in flight.
    let other: [ColumnKey; 1] = [(keys[0].0, u32::MAX, false)];
    turn(gather_gate::ask(graph, &other, 0, true, &|| false)).ended_without(&other);
    let running = turn(gather_gate::ask(graph, &other, 0, true, &|| false));
    let asked = std::thread::scope(|s| {
        s.spawn(|| matches!(gather_gate::ask(graph, &other, 0, true, &|| true), Asked::Turn(_))).join().expect("the ask")
    });
    drop(running);
    assert!(asked, "a gather of a column the cache does not keep was waited for");
}

/// WHAT GATHERS HOLD TOGETHER STAYS UNDER THE BOUND: one past what is left waits
/// for another to end, and one larger than the bound runs, alone.
#[test]
fn gathers_in_flight_hold_no_more_than_their_bound() {
    let _one = BOUNDED.lock().unwrap_or_else(|e| e.into_inner());
    const BOUND: u64 = 1 << 40;
    // A graph's ids of no graph's, and columns of no two alike.
    let (a, b): ([ColumnKey; 1], [ColumnKey; 1]) = ([(1, 1, false)], [(1, 2, false)]);
    let graph = u64::MAX;
    let first = turn(gather_gate::ask_within_for_test(BOUND, usize::MAX, graph, &a, BOUND * 2));
    let told = crate::counters::GATHERS_HOLD_BYTES_MAX.load(Ordering::Relaxed);
    assert!(told >= BOUND * 2, "what the gathers in flight hold was not told: {told} at the highest");
    let most = std::thread::scope(|s| {
        let its = first;
        let second = s.spawn(move || {
            let t = turn(gather_gate::ask_within_for_test(BOUND, usize::MAX, graph, &b, BOUND / 2));
            let held = gather_gate::held_by(graph);
            drop(t);
            held
        });
        while gather_gate::waiting(graph) == 0 && !second.is_finished() {
            std::thread::yield_now();
        }
        drop(its);
        second.join().expect("the second")
    });
    assert_eq!(most, BOUND / 2, "a gather ran beside one that left it no room");
}

/// ONE OF A SMALL ESTIMATE waits for no room, and one past the waiters' bound waits
/// for nothing: neither sleeps on its worker behind a gather that has nothing to do
/// with it.
#[test]
fn a_small_gather_and_one_past_the_waiters_bound_wait_for_nothing() {
    let _one = BOUNDED.lock().unwrap_or_else(|e| e.into_inner());
    const BOUND: u64 = 1 << 40;
    let graph = u64::MAX - 1;
    let (a, b, c): ([ColumnKey; 1], [ColumnKey; 1], [ColumnKey; 1]) = ([(2, 1, false)], [(2, 2, false)], [(2, 3, false)]);
    let large = turn(gather_gate::ask_within_for_test(BOUND, usize::MAX, graph, &a, BOUND * 2));
    let past_before = crate::counters::GATHERS_PAST_THE_WAITERS_BOUND.load(Ordering::Relaxed);
    let (small, past) = std::thread::scope(|s| {
        let its = large;
        let small = s.spawn(move || drop(gather_gate::ask_within_for_test(BOUND, usize::MAX, graph, &b, BOUND / 64)));
        let past = s.spawn(move || drop(gather_gate::ask_within_for_test(BOUND, 0, graph, &c, BOUND)));
        let looked = until_ended_or_waiting(graph, &|| small.is_finished() && past.is_finished());
        let ran = (small.is_finished(), past.is_finished());
        drop(its);
        assert!(looked, "the asks neither ended nor waited");
        ran
    });
    assert!(small, "a small gather waited for room behind a large one");
    assert!(past, "a gather waited past the waiters' bound");
    assert!(crate::counters::GATHERS_PAST_THE_WAITERS_BOUND.load(Ordering::Relaxed) > past_before, "it was not counted");
}

/// A bound of the order's tests, and the columns of its gathers, no two alike.
const ROOM: u64 = 1 << 40;

fn column(n: u32) -> [ColumnKey; 1] {
    [(77, n, false)]
}

/// Within [`PATIENCE`], or panics with `what`.
fn soon(what: &str, done: &dyn Fn() -> bool) {
    // The test's own patience, no engine time.
    #[allow(clippy::disallowed_methods)]
    let since = std::time::Instant::now();
    while !done() {
        assert!(since.elapsed() < PATIENCE, "{what}");
        std::thread::yield_now();
    }
}

const PATIENCE: std::time::Duration = std::time::Duration::from_secs(20);

/// A gather on a thread of its own: it asks for room for `bytes`, says on `came`
/// that it has its turn, and holds it until `go` says so or is dropped.
fn gather_on(graph: u64, n: u32, bytes: u64, came: mpsc::Sender<u32>, go: mpsc::Receiver<()>) {
    let its = turn(gather_gate::ask_within_for_test(ROOM, usize::MAX, graph, &column(n), bytes));
    let _ = came.send(n);
    let _ = go.recv();
    drop(its);
}

/// A LARGE GATHER IS NOT PASSED OVER BY THOSE THAT COME AFTER IT. One reads, holding
/// half the room; one that needs three quarters waits; and as each that reads ends,
/// another of a half has just asked. Each of those had room at once, and the large
/// one never: a client waited half a minute for it and left.
#[test]
fn a_gather_that_waits_for_room_is_not_passed_over_again_and_again() {
    let _one = BOUNDED.lock().unwrap_or_else(|e| e.into_inner());
    let graph = u64::MAX - 2;
    let (came, comes) = mpsc::channel();
    let passed = std::thread::scope(|s| {
        let on = |n: u32, bytes: u64| {
            let (go, goes) = mpsc::channel::<()>();
            let came = came.clone();
            s.spawn(move || gather_on(graph, n, bytes, came, goes));
            go
        };
        let mut reads = on(0, ROOM / 2);
        assert_eq!(comes.recv_timeout(PATIENCE), Ok(0));
        let large = on(1, ROOM / 4 * 3);
        soon("the premise: the large one waits", &|| gather_gate::waiting(graph) == 1);
        let (mut passed, mut later) = (0, Vec::new());
        for n in 2..6 {
            let go = on(n, ROOM / 2);
            soon("one after the large one neither waited nor had its turn", &|| {
                gather_gate::held_by(graph) > ROOM / 2 || gather_gate::waiting(graph) == n as usize - passed
            });
            if gather_gate::held_by(graph) > ROOM / 2 {
                // It went ahead: the one before it ends, and leaves too little again.
                passed += 1;
                assert_eq!(comes.recv_timeout(PATIENCE), Ok(n));
                reads = go;
            } else {
                later.push(go);
            }
        }
        // All end, whatever order they had.
        drop((reads, large, later));
        passed
    });
    assert_eq!(passed, 0, "a gather that waited for room was passed over {passed} times by some that asked later");
}

/// THE ORDER OF ASKING is the order of having: three that must each run by
/// themselves, behind one that reads.
#[test]
fn those_that_wait_for_room_have_it_in_the_order_they_asked() {
    let _one = BOUNDED.lock().unwrap_or_else(|e| e.into_inner());
    let graph = u64::MAX - 3;
    let (came, comes) = mpsc::channel();
    let order = std::thread::scope(|s| {
        let first = turn(gather_gate::ask_within_for_test(ROOM, usize::MAX, graph, &column(0), ROOM / 2));
        for n in 1..=3u32 {
            let came = came.clone();
            // Each ends as soon as it has its turn: its sender is gone before it asks. Made
            // within the call, it would have lived as long as the call that waits for it.
            let (go, goes) = mpsc::channel::<()>();
            drop(go);
            s.spawn(move || gather_on(graph, n, ROOM / 4 * 3, came, goes));
            soon("one that asked did not wait", &|| gather_gate::in_line() == n as usize);
        }
        drop(first);
        (1..=3).map(|_| comes.recv_timeout(PATIENCE).expect("one of them had its turn")).collect::<Vec<u32>>()
    });
    assert_eq!(order, [1, 2, 3], "room was not given in the order it was asked for");
}

/// A WALK THAT WAITED FOR ANOTHER'S COLUMN asks for room only then: a gather begun
/// while it waited is before it, and it does not go beside one that leaves it too
/// little.
#[test]
fn a_walk_that_waited_for_a_column_counts_what_was_begun_meanwhile() {
    let _one = BOUNDED.lock().unwrap_or_else(|e| e.into_inner());
    let graph = u64::MAX - 8;
    let (came, comes) = mpsc::channel();
    let (beside, then) = std::thread::scope(|s| {
        let on = |n: u32, bytes: u64| {
            let (go, goes) = mpsc::channel::<()>();
            let came = came.clone();
            s.spawn(move || gather_on(graph, n, bytes, came, goes));
            go
        };
        let first = on(1, ROOM / 2);
        assert_eq!(comes.recv_timeout(PATIENCE), Ok(1));
        // It wants the first one's column, and kept nothing of it, needs three quarters.
        let its = came.clone();
        s.spawn(move || {
            let turn = gather_gate::walk_for_test(ROOM, graph, &column(1), ROOM / 4 * 3, false);
            let _ = its.send(10);
            drop(turn);
        });
        soon("the premise: the walk waits for the column", &|| gather_gate::waiting(graph) == 1);
        assert_eq!(gather_gate::in_line(), 0, "the premise: and not for room");
        let meanwhile = on(2, ROOM / 2);
        assert_eq!(comes.recv_timeout(PATIENCE), Ok(2));
        drop(first);
        soon("the walk neither waited nor had its turn", &|| gather_gate::in_line() == 1 || comes_ten(&comes));
        let beside = gather_gate::in_line() == 0;
        drop(meanwhile);
        (beside, if beside { Ok(10) } else { comes.recv_timeout(PATIENCE) })
    });
    assert!(!beside, "a walk that had waited for a column went beside a gather begun meanwhile, past the bound");
    assert_eq!(then, Ok(10), "it had no turn once that gather ended");
}

/// Whether the walk has said it had its turn.
fn comes_ten(comes: &mpsc::Receiver<u32>) -> bool {
    comes.try_recv() == Ok(10)
}

/// A WALK LEAVES THE LINE FOR A COLUMN ONCE. Others that wait for nothing gather its
/// column again and again; each time it left, it came back behind all that had asked
/// meanwhile, and nothing bounded how often.
#[test]
fn a_walk_leaves_the_line_for_a_column_once_at_most() {
    let _one = BOUNDED.lock().unwrap_or_else(|e| e.into_inner());
    let graph = u64::MAX - 9;
    let left = std::thread::scope(|s| {
        let reads = turn(gather_gate::ask_within_for_test(ROOM, usize::MAX, graph, &column(0), ROOM / 2));
        let walk = s.spawn(move || drop(gather_gate::walk_for_test(ROOM, graph, &column(1), ROOM / 4 * 3, true)));
        soon("the premise: the walk waits for room", &|| gather_gate::in_line() == 1);
        let mut left = 0;
        for round in 0..3 {
            // Past the waiters' bound, so it waits for nothing.
            let (came, comes) = mpsc::channel();
            let (go, goes) = mpsc::channel::<()>();
            let another = s.spawn(move || {
                let its = turn(gather_gate::ask_within_for_test(ROOM, 0, graph, &column(1), ROOM / 2));
                let _ = came.send(());
                let _ = goes.recv();
                drop(its);
            });
            comes.recv_timeout(PATIENCE).expect("the premise: another gathers its column");
            // It looks again within a moment: the first time it leaves, however late.
            let long = if round == 0 { PATIENCE } else { std::time::Duration::from_secs(1) };
            // The test's own patience, no engine time.
            #[allow(clippy::disallowed_methods)]
            let since = std::time::Instant::now();
            while gather_gate::in_line() == 1 && since.elapsed() < long {
                std::thread::yield_now();
            }
            left += usize::from(gather_gate::in_line() == 0);
            drop(go);
            another.join().expect("the other");
            soon("the walk did not come back to the line", &|| gather_gate::in_line() == 1);
        }
        drop(reads);
        walk.join().expect("the walk");
        left
    });
    assert_eq!(left, 1, "a walk left the line for a column {left} times");
}

/// ONE THAT NEEDS MORE THAN THERE IS AT ALL has its turn once those before it have
/// ended, whatever small one passed it meanwhile and reads on; and one behind it
/// waits until it ends.
#[test]
fn a_gather_larger_than_the_bound_runs_once_those_before_it_have_ended() {
    let _one = BOUNDED.lock().unwrap_or_else(|e| e.into_inner());
    let graph = u64::MAX - 4;
    let (came, comes) = mpsc::channel();
    let (large, behind) = std::thread::scope(|s| {
        let on = |n: u32, bytes: u64| {
            let (go, goes) = mpsc::channel::<()>();
            let came = came.clone();
            s.spawn(move || gather_on(graph, n, bytes, came, goes));
            go
        };
        let first = on(0, ROOM / 2);
        assert_eq!(comes.recv_timeout(PATIENCE), Ok(0));
        let largest = on(1, ROOM * 2);
        soon("the premise: the largest waits", &|| gather_gate::in_line() == 1);
        let small = on(2, ROOM / 64);
        assert_eq!(comes.recv_timeout(PATIENCE), Ok(2), "a small gather waited for room");
        let behind = on(3, ROOM / 2);
        soon("the premise: one waits behind it", &|| gather_gate::in_line() == 2);
        drop(first);
        // The small one reads on.
        let large = comes.recv_timeout(PATIENCE);
        let waits = gather_gate::in_line();
        drop(largest);
        let next = comes.recv_timeout(PATIENCE);
        drop((small, behind));
        (large, (waits, next))
    });
    assert_eq!(large, Ok(1), "a gather was held back by one that had passed it");
    assert_eq!(behind, (1, Ok(3)), "one behind the largest did not wait for it, and then have its turn");
}

/// ONE WHOSE CLIENT HAS GONE LEAVES THE LINE, and the next has the room it stood
/// before, with no gather ended; and so does one whose wait panics.
#[test]
fn one_that_ends_as_it_waits_leaves_the_line_to_the_next() {
    let _one = BOUNDED.lock().unwrap_or_else(|e| e.into_inner());
    for panics in [false, true] {
        let graph = u64::MAX - 5 - u64::from(panics);
        let (came, comes) = mpsc::channel();
        // The head's client has gone; and this test has seen enough.
        let (gone, over) = (AtomicBool::new(false), AtomicBool::new(false));
        let next = std::thread::scope(|s| {
            // Half the room; the second needs more than is left, the third does not.
            let first = turn(gather_gate::ask_within_for_test(ROOM, usize::MAX, graph, &column(0), ROOM / 2));
            let (gone, over) = (&gone, &over);
            let head = s.spawn(move || {
                let stopped = || {
                    let now = gone.load(Ordering::Acquire);
                    assert!(!(now && panics), "the wait of this test's own panics");
                    now
                };
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    matches!(gather_gate::ask_stopped_for_test(ROOM, graph, &column(1), ROOM / 4 * 3, &stopped), Asked::Stopped)
                }))
            });
            soon("the premise: the head waits", &|| gather_gate::in_line() == 1);
            s.spawn(move || {
                let over = || over.load(Ordering::Acquire);
                if let Asked::Turn(its) = gather_gate::ask_stopped_for_test(ROOM, graph, &column(2), ROOM / 2, &over) {
                    let _ = came.send(2);
                    drop(its);
                }
            });
            soon("the premise: the next waits behind it", &|| gather_gate::in_line() == 2);
            gone.store(true, Ordering::Release);
            let next: Result<u32, _> = comes.recv_timeout(PATIENCE);
            over.store(true, Ordering::Release);
            drop(first);
            let ended = head.join().expect("the head's thread");
            assert_eq!(ended.is_err(), panics, "the premise: how the head's wait ended");
            next
        });
        assert_eq!(next, Ok(2), "one that waited no more held back the next, panicking: {panics}");
        assert_eq!(gather_gate::in_line(), 0, "the line was not left, panicking: {panics}");
    }
}

/// A GATHER THAT PANICS gives its room back.
#[test]
fn a_gather_that_panics_gives_its_room_back() {
    let _one = BOUNDED.lock().unwrap_or_else(|e| e.into_inner());
    let graph = u64::MAX - 7;
    let read = std::panic::catch_unwind(|| {
        let _turn = turn(gather_gate::ask_within_for_test(ROOM, usize::MAX, graph, &column(0), ROOM));
        assert_eq!(gather_gate::held_by(graph), 0, "the gather of this test's own panics");
    });
    assert!(read.is_err(), "the premise: it held its room and panicked");
    assert_eq!(gather_gate::held_by(graph), 0, "a gather that panicked kept its room");
    drop(turn(gather_gate::ask_within_for_test(ROOM, usize::MAX, graph, &column(1), ROOM)));
}

/// Until `ended`, or a statement of `graph` has waited for a while. `false` for
/// neither.
fn until_ended_or_waiting(graph: u64, ended: &dyn Fn() -> bool) -> bool {
    let mut waited = 0u32;
    for _ in 0..200_000_000u64 {
        if ended() {
            return true;
        }
        waited = if gather_gate::waiting(graph) > 0 { waited + 1 } else { 0 };
        if waited > 200_000 {
            return true;
        }
        std::thread::yield_now();
    }
    false
}

/// A GATHER REFUSED OR STOPPED READS NO FURTHER, and one in its turn whose client
/// has gone reads its label to the end, for those who want the column: but not
/// through its server's stop, and not where no server says that it stops.
#[test]
fn a_stopped_gather_reads_no_further_but_in_its_turn() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_gathers_in_turn(true);
    // 4 KiB a text: a mebibyte of them, a charge's step, is 256 members.
    ask(&g, "UNWIND range(1, 2000) AS i CREATE (:Crate {fill: reduce(s = 'abcd', x IN range(1, 10) | s + s)})").expect("the fixture");
    let ids: Vec<u64> = g.members(Some("Crate")).expect("the members").iter().collect();
    let fill = ["fill".to_string()];
    let gather = |metered: bool| {
        let gone = Some(Arc::new(AtomicBool::new(true)));
        let meter = metered.then(|| stmt_memory::test_meter(9_301));
        let (r, t) = engram_observe::with_trace(|| {
            stmt_memory::with_meter(meter, || {
                cancel::with_cancel(gone, || {
                    let values = g.column_entries_gather_many(ColumnFamily::Nodes, &fill, &ids).map(|c| c[0].len());
                    (values, g.column_presence_gather(ColumnFamily::Nodes, "fill", &ids).map(|c| c.len()))
                })
            })
        });
        (r, count(t.counters(), GETS))
    };
    let stops = Arc::new(AtomicBool::new(false));
    crate::on_a_servers_worker(Arc::clone(&stops));
    for metered in [true, false] {
        let (r, gets) = gather(metered);
        assert!(matches!(r, (Err(_), Err(_))), "the fixture: a gather was not stopped: {r:?}");
        assert!(gets < 1_000, "a gather stopped after a mebibyte read on: {gets} records");
    }

    let held = turn(gather_gate::ask(g.graph_id, &[(1, 1, false)], 0, true, &|| false));
    for metered in [true, false] {
        let (r, _) = gather(metered);
        assert!(matches!(r, (Ok(2_000), Ok(2_000))), "a gather in its turn whose client had gone kept nothing: {r:?}");
    }
    stops.store(true, Ordering::Release);
    for metered in [true, false] {
        let (r, gets) = gather(metered);
        assert!(
            matches!(r, (Err(_), Err(_))) && gets < 1_000,
            "a gather read on through its server's stop: {gets} records, {r:?}"
        );
    }
    drop(held);
}

/// A gather of `key` on a thread of its own, its statement stopped where `stopped`:
/// whether it reads on, asked each time the test asks, until the test lets it go.
struct Gathers {
    ask: mpsc::Sender<()>,
    answer: mpsc::Receiver<bool>,
}

impl Gathers {
    fn reads_on(&self) -> bool {
        self.ask.send(()).expect("the gather's thread");
        self.answer.recv().expect("the gather's answer")
    }
}

fn gathers<'s>(s: &'s std::thread::Scope<'s, '_>, graph: u64, keys: &'static [ColumnKey], stopped: bool) -> Gathers {
    let (ask, asked) = mpsc::channel::<()>();
    let (told, answer) = mpsc::channel();
    let (began, begins) = mpsc::channel();
    s.spawn(move || {
        crate::on_a_servers_worker(Arc::new(AtomicBool::new(false)));
        // Past the waiters' bound, so that it waits for no other's gather.
        let _turn = turn(gather_gate::ask_within_for_test(u64::MAX, 0, graph, keys, 0));
        began.send(()).expect("the test waits");
        let reads = gather_gate::Reads::here(true, false);
        cancel::with_cancel(Some(Arc::new(AtomicBool::new(stopped))), || {
            while asked.recv().is_ok() {
                if told.send(!reads.end_here()).is_err() {
                    break;
                }
            }
        });
    });
    begins.recv().expect("the gather began");
    Gathers { ask, answer }
}

/// AN ORPHAN ENDS WHERE ANOTHER GATHERS ITS COLUMNS, and goes on where one of them is
/// gathered by nobody else; of two orphans of one column the first goes on.
#[test]
fn an_orphan_reads_on_only_where_no_other_gathers_its_columns() {
    const ONE: &[ColumnKey] = &[(3, 1, false)];
    const BOTH: &[ColumnKey] = &[(3, 1, false), (3, 2, false)];
    let graph = u64::MAX - 2;
    let answers = std::thread::scope(|s| {
        let whole = gathers(s, graph, ONE, false);
        let orphan = gathers(s, graph, ONE, true);
        let beside_a_whole_one = (whole.reads_on(), orphan.reads_on());
        let wider = gathers(s, graph, BOTH, true);
        let wider_goes_on = wider.reads_on();
        drop((whole, orphan, wider));
        // Another graph's, and nobody else's.
        let (first, second) = (gathers(s, graph - 1, ONE, true), gathers(s, graph - 1, ONE, true));
        // The later asks first, and the first is not an orphan yet by then.
        let later = second.reads_on();
        (beside_a_whole_one, wider_goes_on, first.reads_on(), later)
    });
    let ((whole, orphan), wider, first, later) = answers;
    assert!(whole, "a gather whose statement runs ended");
    assert!(!orphan, "an orphan read on where another gathers its column");
    assert!(wider, "an orphan ended though nobody else gathers one of its columns");
    assert!(first, "two orphans of one column both ended");
    assert!(!later, "two orphans of one column both read on");
}

/// AN ORPHAN GIVES WAY TO NONE BEGUN LATER, whose statement runs or was stopped: of any number
/// of one column's gathers the first goes on, and once it has ended the next of them.
#[test]
fn an_orphan_gives_way_to_no_gather_begun_after_it() {
    const ONE: &[ColumnKey] = &[(4, 1, false)];
    const OTHER: &[ColumnKey] = &[(4, 2, false)];
    const BOTH: &[ColumnKey] = &[(4, 1, false), (4, 2, false)];
    let graph = u64::MAX - 4;
    let (beside_a_retry, then, chain, alone) = std::thread::scope(|s| {
        let older = gathers(s, graph, ONE, true);
        let retry = gathers(s, graph, ONE, false);
        let beside_a_retry = (older.reads_on(), retry.reads_on());
        // The retry is stopped as well, and another comes.
        drop(retry);
        let (second, third) = (gathers(s, graph, ONE, true), gathers(s, graph, ONE, true));
        let then = (third.reads_on(), second.reads_on(), older.reads_on());
        drop((older, second, third));
        // Each gathers a column of the next one's: the wide one's are both had before it.
        let (first, other, wide) = (gathers(s, graph - 1, ONE, true), gathers(s, graph - 1, OTHER, true), gathers(s, graph - 1, BOTH, true));
        let chain = (wide.reads_on(), other.reads_on(), first.reads_on());
        drop((first, other, wide));
        let alone = gathers(s, graph - 1, BOTH, true).reads_on();
        (beside_a_retry, then, chain, alone)
    });
    assert_eq!(beside_a_retry, (true, true), "a gather gave way to one begun after it, which has less of the column");
    assert_eq!(then, (false, false, true), "of three stopped gathers of one column the first alone does not go on");
    assert_eq!(chain, (false, true, true), "a gather whose columns are both had before it, or one that has its own first");
    assert!(alone, "a gather ended for others that have ended");
}

/// AND ITS COLUMN IS KEPT: a statement stopped as it gathers, a retry's gather of the same column
/// begun meanwhile, reads its label to the end, and the next statement has the column.
#[test]
fn a_stopped_gathers_column_is_kept_beside_a_retry_begun_after_it() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_gathers_in_turn(true);
    g.set_columnar_scans(true);
    // Ten nodes of another label after each: past the scan's budget, so the column is gathered
    // record by record.
    ask(&g, &format!("UNWIND range(1, 3000) AS i CREATE (:Crate {{k: i}}){}", ", (:Filler)".repeat(10))).expect("the fixture");
    g.set_columnar_column_budget_factor(1);
    let column: &'static [ColumnKey] = Box::leak(Box::new([key(&g)]));
    let (reading, reached) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let (reading, released) = (Mutex::new(reading), Mutex::new(released));
    let hook: MergeRaceHook = Arc::new(move |_: &Graph| {
        let _ = reading.lock().expect("the sender").send(());
        let _ = released.lock().expect("the receiver").recv(); // or its sender dropped
    });
    g.set_column_gather_hook_for_test(false, Some(hook));
    let stop = Arc::new(AtomicBool::new(false));
    let (g, stopping) = (&g, Arc::clone(&stop));
    let older = std::thread::scope(|s| {
        let freed = release;
        let older = s.spawn(move || {
            crate::on_a_servers_worker(Arc::new(AtomicBool::new(false)));
            cancel::with_cancel(Some(stopping), || traced(g, MAX))
        });
        reached.recv().expect("the first gather began");
        let retry = gathers(s, g.graph_id, column, false);
        stop.store(true, Ordering::Release);
        freed.send(()).expect("the first gather waits");
        let older = older.join().expect("the first");
        drop(retry);
        older
    });
    assert_eq!(count(&older.1, KEPT), 1, "a stopped gather gave way to one begun after it: {:#?}", older.1);
    let (rows, c) = traced(g, MAX);
    assert_eq!(rows.expect("the next"), vec![vec![Value::Int(3_000)]]);
    assert!(count(&c, CACHE) >= 1 && count(&c, KEPT) == 0, "the next statement gathered the column again: {c:#?}");
}
