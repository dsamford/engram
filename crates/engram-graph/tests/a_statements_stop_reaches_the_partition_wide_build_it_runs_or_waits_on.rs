#![allow(clippy::disallowed_methods)]
//! A statement's stop reaches the partition-wide build it runs, and the one
//! it waits on; a build declined for memory is not walked again until room
//! moves; and a label's walk holds a window of the store's blocks, which its
//! statement's stop ends (ledger L-2086).
//!
//! On a loaded server (build 1029) the partition-wide range build over an
//! undeclared key copied the whole node partition before its first row,
//! looked only at the server's stop — never at its statement's — and the
//! statements waiting on the slot's build mutex could not be stopped at all:
//! three connections ended in one millisecond with about 11 GB let go of.
//! A stopped or declined build left the slot empty, so the next statement
//! walked again. Here the store is paged, its tail holds versions as a
//! server's does once it takes writes, and its windows are narrowed so a few
//! thousand nodes cross many of them.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering::{Relaxed, SeqCst};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use engram_cypher::{Value, parse_statement};
use engram_graph::build_budget::RECLAIM_ACTIVE;
use engram_graph::interp::MEMORY_RSS_MB;
use engram_graph::{Graph, GraphError, run_query, set_build_reserved_hook_for_test, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::{Store, take_span_window_rows_peak};

/// The tests here move process-wide flags and read the store's window
/// edges: one at a time.
static PROCESS: Mutex<()> = Mutex::new(());

/// A directory removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let p = std::env::temp_dir().join(format!("engram-stop-reaches-build-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("a scratch directory");
        Scratch(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_query(g, &parse_statement(q).expect("parses"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e}"))
        .rows
}

/// Nodes of `:A`, each with an integer `p`.
const N: usize = 20_000;

/// A graph of [`N`] `:A` nodes, each an integer `p` no index covers yet and
/// a `k`, in one paged segment, with versions in the
/// tail; its store's windows narrowed to `blocks` blocks, each still holding
/// more rows than a build reads between two looks at its stops (1,024).
fn paged_graph(tag: &str, blocks: usize) -> (Scratch, Store, Arc<Graph>) {
    let dir = Scratch::new(tag);
    let store = Store::new();
    let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    ok(&g, &format!("UNWIND range(1, {N}) AS i CREATE (:A {{p: i, k: i}})"));
    let _cache = store.into_paged(&dir.0, 1 << 20).expect("the store paged");
    ok(&g, "CREATE (:A {p: -1})");
    // Sought by `k`, not `p`: nothing here builds an index over `p`.
    ok(&g, "MATCH (n:A {k: 7}) SET n.q = 1");
    assert!(store.tail_versions() > 0, "the premise: the tail holds versions");
    store.set_span_window_blocks(blocks);
    (dir, store, g)
}

/// Count the windows the store's walks cross, and run `at_first` at the
/// first edge: on the thread walking, between two windows.
fn count_windows(store: &Store, at_first: impl Fn() + Send + Sync + 'static) -> Arc<AtomicU64> {
    let windows = Arc::new(AtomicU64::new(0));
    let w = Arc::clone(&windows);
    store.set_span_window_hook(Some(Arc::new(move || {
        if w.fetch_add(1, SeqCst) == 0 {
            at_first();
        }
    })));
    windows
}

/// A STOPPED STATEMENT'S PARTITION-WIDE BUILD STOPS WITHIN ONE WINDOW. Its
/// stop set, the build reads at most the window it stands in before it
/// stops, holds that window's rows at most, and publishes nothing; stopped
/// in the middle of its walk, it reads no window past the one in which its
/// next look comes.
#[test]
fn a_stopped_statements_partition_wide_build_stops_within_one_window() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, store, g) = paged_graph("stopped", 8);
    let windows = count_windows(&store, || {});
    let stopped = Arc::new(AtomicBool::new(true));
    let _ = take_span_window_rows_peak();
    let built = with_cancel(Some(Arc::clone(&stopped)), || g.ensure_range_index_for_test("p", None));
    let peak = take_span_window_rows_peak();
    assert!(
        built.is_none(),
        "a stopped statement's partition-wide build ran to its end and published: its stop never reached it"
    );
    assert!(
        windows.load(SeqCst) == 0,
        "a stopped statement's build read {} window(s) past the one it stood in",
        windows.load(SeqCst)
    );
    assert!(peak <= (N / 4) as u64, "a stopped build held {peak} of {N} rows at once: it copied the partition");

    // Stopped part way: the stop set at the first window's edge.
    let flag = Arc::new(AtomicBool::new(false));
    let f = Arc::clone(&flag);
    let windows = count_windows(&store, move || f.store(true, SeqCst));
    let built = with_cancel(Some(Arc::clone(&flag)), || g.ensure_range_index_for_test("p", None));
    store.set_span_window_hook(None);
    assert!(flag.load(SeqCst), "the premise: the statement was stopped while its build walked");
    assert!(built.is_none(), "a statement stopped while its build walked had the build run on and publish");
    assert_eq!(windows.load(SeqCst), 1, "the build read past the window in which its next look came");
    // Not stopped, the same build is built and served.
    assert!(g.ensure_range_index_for_test("p", None).is_some(), "the build, unstopped, publishes");
}

/// A STOPPED STATEMENT'S BUILD OVER LARGE RECORDS STOPS WITHIN ONE WINDOW
/// (ledger L-2097). A build read its stops every 1,024 records, and a window
/// of the store's 64 blocks of 16 KiB holds some 260 records of 4,000 bytes
/// (about 580 of a loaded server's 1.75 KB): a statement stopped at a window's edge
/// had its build read four windows on before it looked. It looks every
/// quarter of a window's bytes as well, and ends in the window it was
/// stopped in.
#[test]
fn a_stopped_statements_build_over_large_records_stops_within_one_window() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let dir = Scratch::new("large");
    let store = Store::new();
    let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    let mut params = BTreeMap::new();
    params.insert("b".to_string(), Value::Str("x".repeat(4_000)));
    run_query(&g, &parse_statement("UNWIND range(1, 3000) AS i CREATE (:A {p: i, k: i, b: $b})").expect("parses"), params)
        .expect("the nodes");
    let _cache = store.into_paged(&dir.0, 1 << 20).expect("the store paged");
    ok(&g, "CREATE (:A {p: -1})");
    assert!(store.tail_versions() > 0, "the premise: the tail holds versions");
    // The width a server walks with: 64 blocks a window.
    store.set_span_window_blocks(engram_store::SPAN_WINDOW_BLOCKS);
    let flag = Arc::new(AtomicBool::new(false));
    let f = Arc::clone(&flag);
    let windows = count_windows(&store, move || f.store(true, SeqCst));
    let built = with_cancel(Some(Arc::clone(&flag)), || g.ensure_range_index_for_test("p", None));
    store.set_span_window_hook(None);
    assert!(flag.load(SeqCst), "the premise: the statement was stopped while its build walked");
    assert!(built.is_none(), "a statement stopped while its build walked had the build run on and publish");
    assert_eq!(
        windows.load(SeqCst),
        1,
        "a build over records of 4,000 bytes read past the window it was stopped in: its look came every 1,024 \
         records"
    );
}

/// A STATEMENT WAITING ON ANOTHER'S MEMBERSHIP REBUILD ENDS WHEN IT IS
/// STOPPED (ledger L-2096). A label's membership is rebuilt under its slot's
/// build guard, and a statement asking for it meanwhile waited on the guard,
/// out of reach of any stop, for the whole walk: on a loaded server two statements
/// waited on a build mutex past every stop. The rebuild is never declined —
/// a reader of a label has no other path — but its waiter's stop ends the
/// waiter, which answers as stopped, while the rebuild goes on.
///
/// The waiter is stopped only once it waits (the review of L-2096): stopped
/// before it asked, it ended at its first look and never waited, and the
/// rebuild's waking of its waiters at each step of its walk was never what
/// ended it. Here the rebuild walks on after the stop, and its next step
/// wakes the waiter, which ends within the rebuild's walk; unwoken, it would
/// wait for the rebuild to let go.
#[test]
fn a_statement_waiting_on_another_s_membership_rebuild_ends_when_it_is_stopped() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    // Windows of two blocks: the rebuild's walk crosses many edges, and
    // between two of them takes a step of its walk or more.
    let (_dir, store, _g) = paged_graph("membership-waiting", 2);
    // A graph opened over the store: no membership of `:A` kept, so the
    // first to ask rebuilds it.
    let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    let (holds_tx, holds_rx) = mpsc::channel::<()>();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (holds_tx, go_rx) = (Mutex::new(Some(holds_tx)), Mutex::new(go_rx));
    let builder_done = Arc::new(AtomicBool::new(false));
    let waiter_ended = Arc::new(AtomicBool::new(false));
    let hold_until: Arc<Mutex<Option<std::time::Instant>>> = Arc::new(Mutex::new(None));
    // The rebuild, at its walk's first window edge, says it holds the slot's
    // build and waits for the test's go; at each edge after, it waits until
    // the waiter has ended, or long enough to say it did not, so it is still
    // walking when the waiter ends.
    let (ended, until) = (Arc::clone(&waiter_ended), Arc::clone(&hold_until));
    store.set_span_window_hook(Some(Arc::new(move || {
        if let Some(tx) = holds_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = tx.send(());
            let _ = go_rx.lock().unwrap_or_else(|e| e.into_inner()).recv_timeout(Duration::from_secs(30));
            *until.lock().unwrap_or_else(|e| e.into_inner()) = Some(std::time::Instant::now() + Duration::from_secs(15));
            return;
        }
        let deadline = until.lock().unwrap_or_else(|e| e.into_inner()).unwrap_or_else(std::time::Instant::now);
        while !ended.load(SeqCst) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
    })));
    let builder = {
        let (g, done) = (Arc::clone(&g), Arc::clone(&builder_done));
        std::thread::spawn(move || {
            let got = g.members_ids(Some("A")).map(|ids| ids.len());
            done.store(true, SeqCst);
            got
        })
    };
    holds_rx.recv_timeout(Duration::from_secs(30)).expect("the rebuild holds the slot's build");
    // The waiter's stop, not raised as it asks: it waits on the rebuild.
    let stop = Arc::new(AtomicBool::new(false));
    let waiter = {
        let (g, done, stop, ended) = (Arc::clone(&g), Arc::clone(&builder_done), Arc::clone(&stop), Arc::clone(&waiter_ended));
        std::thread::spawn(move || {
            let (got, trace) = engram_observe::with_trace(|| with_cancel(Some(stop), || g.members_ids(Some("A"))));
            let builder_had_ended = done.load(SeqCst);
            ended.store(true, SeqCst);
            let waits = trace.counters().get("derived.a build's waiter waited for it").copied().unwrap_or(0);
            (got.map(|ids| ids.len()), builder_had_ended, waits)
        })
    };
    // Long enough for the waiter to have asked and begun to wait; then it is
    // stopped, and the rebuild walks on.
    std::thread::sleep(Duration::from_millis(500));
    stop.store(true, SeqCst);
    let raised = std::time::Instant::now();
    go_tx.send(()).expect("the rebuild listens");
    let (waited, builder_had_ended, waits) = waiter.join().expect("the waiter");
    let took = raised.elapsed();
    let built = builder.join().expect("the builder");
    store.set_span_window_hook(None);
    assert!(waits > 0, "the premise: the waiter waited on the rebuild's build before it was stopped");
    assert!(
        !builder_had_ended && matches!(waited, Err(GraphError::Cancelled)) && took < Duration::from_secs(10),
        "a statement stopped while it waited on another's membership rebuild ended {took:?} after its stop, the \
         rebuild ended first: {builder_had_ended}, answered {waited:?}: the rebuild's steps never woke it"
    );
    assert_eq!(built.expect("the rebuild, never stopped, is done"), N + 1, "every member of `:A`");
}

/// A STATEMENT WAITING ON ANOTHER'S BUILD ENDS WHEN IT IS STOPPED. One
/// statement holds the slot's build; a second asks for the same index and
/// waits. Stopped while it waits, the second ends at the first one's next
/// look at its stops — while the first is still building — and answers
/// without the index, where it waited for the whole build and took it.
#[test]
fn a_statement_waiting_on_a_partition_wide_build_ends_when_it_is_stopped() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, store, g) = paged_graph("waiting", 8);
    let (holds_tx, holds_rx) = mpsc::channel::<()>();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (waiter_done_tx, waiter_done_rx) = mpsc::channel::<()>();
    let waiter_done_rx = Mutex::new(waiter_done_rx);
    let builder_done = Arc::new(AtomicBool::new(false));
    // The builder holds at its first window's edge until the waiter has
    // ended, or long enough to say it did not.
    store.set_span_window_hook(Some(Arc::new(move || {
        let _ = waiter_done_rx.lock().unwrap_or_else(|e| e.into_inner()).recv_timeout(Duration::from_secs(10));
    })));
    let builder = {
        let (g, done) = (Arc::clone(&g), Arc::clone(&builder_done));
        std::thread::spawn(move || {
            // Inside its build, its bytes reserved and the slot's build held:
            // where the waiter is let in.
            set_build_reserved_hook_for_test(Some(Box::new(move || {
                holds_tx.send(()).expect("the test listens");
                go_rx.recv().expect("the test lets the build go on");
            })));
            let built = g.ensure_range_index_for_test("p", None);
            done.store(true, SeqCst);
            built.is_some()
        })
    };
    holds_rx.recv_timeout(Duration::from_secs(30)).expect("the builder holds the slot's build");
    let stop = Arc::new(AtomicBool::new(false));
    let waiter = {
        let (g, stop, done) = (Arc::clone(&g), Arc::clone(&stop), Arc::clone(&builder_done));
        std::thread::spawn(move || {
            let got = with_cancel(Some(stop), || g.ensure_range_index_for_test("p", None));
            let builder_had_ended = done.load(SeqCst);
            let _ = waiter_done_tx.send(());
            (got.is_some(), builder_had_ended)
        })
    };
    // Let the waiter reach the slot's build and wait on it, then stop it and
    // let the build go on.
    std::thread::sleep(Duration::from_millis(300));
    stop.store(true, SeqCst);
    go_tx.send(()).expect("the builder listens");
    let (waiter_got_index, builder_had_ended) = waiter.join().expect("the waiter");
    let built = builder.join().expect("the builder");
    store.set_span_window_hook(None);
    assert!(
        !waiter_got_index,
        "a statement stopped while it waited on another's build waited for the whole build and took its index"
    );
    assert!(!builder_had_ended, "the stopped waiter ended only once the build it waited on had");
    assert!(built, "the builder, never stopped, built and published its index");
}

/// A PARTITION-WIDE BUILD DECLINED FOR MEMORY IS NOT WALKED AGAIN UNTIL ROOM
/// MOVES. While the reclaim is at work an undeclared build is declined; the
/// next statement in the same room is answered at once, the build not tried
/// again, and once the room moves the build is tried again.
#[test]
fn a_declined_partition_wide_build_is_not_tried_again_before_room_moves() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, _store, g) = paged_graph("declined", engram_store::SPAN_WINDOW_BLOCKS);
    struct Restore(bool, u64);
    impl Drop for Restore {
        fn drop(&mut self) {
            RECLAIM_ACTIVE.store(self.0, SeqCst);
            MEMORY_RSS_MB.store(self.1, SeqCst);
        }
    }
    let _restore = Restore(RECLAIM_ACTIVE.swap(true, SeqCst), MEMORY_RSS_MB.load(SeqCst));
    const TRIED: &str = "graph.an undeclared build was declined while the memory reclaim was at work";
    let ask = || {
        let (built, trace) = engram_observe::with_trace(|| g.ensure_range_index_for_test("p", None));
        assert!(built.is_none(), "an undeclared build was made while the reclaim was at work");
        trace.counters().get(TRIED).copied().unwrap_or(0)
    };
    assert_eq!(ask(), 1, "the premise: the build is declined while the reclaim is at work");
    assert_eq!(
        ask(),
        0,
        "the next statement, in the same room, tried the declined build again: each walked to be declined again"
    );
    // Room moves: the governor's sample crosses a 64 MiB step.
    MEMORY_RSS_MB.fetch_add(64, Relaxed);
    assert_eq!(ask(), 1, "once room moved the build was not tried again");
}

/// A LABEL'S WALK HOLDS A WINDOW, AND ITS STATEMENT'S STOP ENDS IT. The walk
/// of a label's members beside the tail's versions holds the rows of the
/// window it stands in, not the label's every row, and stopped part way it
/// ends in the window after its stop with the statement's stop as its
/// answer.
#[test]
fn a_label_walk_beside_the_tails_versions_holds_a_window_and_its_stop_ends_it() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, store, g) = paged_graph("label", 4);
    let _ = take_span_window_rows_peak();
    let ids = g.nodes_by_label(Some("A")).expect("the label's members");
    let peak = take_span_window_rows_peak();
    assert_eq!(ids.len(), N + 1, "every member once");
    assert!(
        peak <= (N / 4) as u64,
        "a walk of a label of {} members held {peak} of its rows at once: it copied the label",
        N + 1
    );
    let flag = Arc::new(AtomicBool::new(false));
    let f = Arc::clone(&flag);
    let windows = count_windows(&store, move || f.store(true, SeqCst));
    let walked = with_cancel(Some(Arc::clone(&flag)), || g.nodes_by_label(Some("A")));
    store.set_span_window_hook(None);
    assert!(flag.load(SeqCst), "the premise: the statement was stopped while its label was walked");
    assert!(
        matches!(walked, Err(GraphError::Cancelled)),
        "a label walk ran on past its statement's stop: {:?}",
        walked.map(|ids| ids.len())
    );
    assert_eq!(windows.load(SeqCst), 1, "the label walk read past the window in which its next look came");
}
