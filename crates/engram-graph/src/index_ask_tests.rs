//! The undeclared indexes asked of the build thread (ledger L-2709): a build
//! outlives its asker and serves the next, the server's stop ends it and lets
//! every asker go, and a graph with no such thread builds where it is asked.
//! A small build stays with its asker, whatever the thread builds.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use engram_key::{Namespace, Realm};

use crate::derived::set_at_a_look_for_test;
use crate::waits::{self, Waits};
use crate::{Graph, run_query, with_cancel};

/// The members a build reads: two looks of its, at 1,024 and 2,048.
const N: usize = 3_000;

const BUILDS: &str = "graph.range index builds";
const THROWN_AWAY: &str = "graph.an undeclared range index build was thrown away";
const HANDED_OVER: &str =
    "graph.a small undeclared range index build was handed to the build thread as its statement stopped";
const LONG: Duration = Duration::from_secs(60);

fn fixture(on_thread: bool) -> Graph {
    let g = Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    let load = format!("UNWIND range(1, {N}) AS i CREATE (:A {{p: i}})");
    run_query(&g, &engram_cypher::parse_statement(&load).expect("parses"), BTreeMap::new()).expect("loads");
    assert_eq!(g.members(Some("A")).expect("the membership").len(), N);
    g.set_index_build_on_thread(on_thread);
    // The label is one past what stays with its asker.
    g.index_asks.set_stays_up_to(N as u64 - 1);
    g
}

/// The label that stays with its asker: read past a build's first look.
const SMALL: usize = 2_000;

/// [`fixture`] with the thread, and a small label beside the large one.
fn with_a_small_label() -> Graph {
    let g = fixture(true);
    let load = format!("UNWIND range(1, {SMALL}) AS i CREATE (:B {{p: i}})");
    run_query(&g, &engram_cypher::parse_statement(&load).expect("parses"), BTreeMap::new()).expect("loads");
    g
}

/// [`sought`] over the small label, and its counters.
fn small_sought(g: &Graph, flag: &Arc<AtomicBool>) -> (bool, BTreeMap<String, u64>) {
    let (had, t) = engram_observe::with_trace(|| {
        with_cancel(Some(Arc::clone(flag)), || g.ensure_range_index_scoped("p", Some("B")).is_some())
    });
    (had, t.counters().iter().map(|(k, v)| (k.to_string(), *v)).collect())
}

/// A seek's look at the index over `p`, as a statement under `flag` makes
/// it: whether it had it.
fn sought(g: &Graph, flag: &Arc<AtomicBool>) -> bool {
    with_cancel(Some(Arc::clone(flag)), || g.ensure_range_index_scoped("p", Some("A")).is_some())
}

/// What the build thread did: how many indexes it had, and its counters.
type Built = (usize, BTreeMap<String, u64>);

/// The build thread, until it has had one build: under `stop`, as the server's
/// is, telling `looked` of its build's first look and waiting there on `on`.
fn build_thread(g: &Graph, stop: &Arc<AtomicBool>, looked: mpsc::Sender<()>, on: mpsc::Receiver<()>) -> Built {
    let began = Rc::new(Cell::new(false));
    let first = Rc::clone(&began);
    set_at_a_look_for_test(Some(Box::new(move || {
        if !first.replace(true) {
            let _ = looked.send(());
            let _ = on.recv_timeout(LONG);
        }
    })));
    let (had, t) = engram_observe::with_trace(|| {
        with_cancel(Some(Arc::clone(stop)), || {
            for _ in 0..6_000 {
                let had = g.build_asked_range_indexes(&|| stop.load(SeqCst));
                if began.get() {
                    return had;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            0
        })
    });
    set_at_a_look_for_test(None);
    (had, t.counters().iter().map(|(k, v)| (k.to_string(), *v)).collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// A BUILD OUTLIVES ITS ASKER. The first statement asks, and is stopped
/// while its index is built: it ends then, with nothing. The second asks
/// meanwhile and is served by the same build, the only one, and a third
/// finds the index held.
#[test]
fn a_build_goes_on_when_its_asker_is_stopped_and_serves_the_next() {
    let g = fixture(true);
    let (stop, first) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let never = Arc::new(AtomicBool::new(false));
    let (looked, looks) = mpsc::channel();
    let (go_on, on) = mpsc::channel();
    let (built, second) = std::thread::scope(|s| {
        let thread = s.spawn(|| build_thread(&g, &stop, looked, on));
        let asker = s.spawn(|| sought(&g, &first));
        let begun = looks.recv_timeout(LONG);
        first.store(true, SeqCst);
        let first_had = asker.join().expect("the first asker");
        assert!(begun.is_ok(), "the asked build did not begin on the build thread: its asker built it, or nobody did");
        assert!(!first_had, "a statement stopped while its index was built had it all the same");
        let next = s.spawn(|| sought(&g, &never));
        go_on.send(()).expect("the build waits at its look");
        (thread.join().expect("the build thread"), next.join().expect("the second asker"))
    });
    assert!(second, "the statement after a stopped one was not served by the build it had left");
    assert_eq!((built.0, count(&built.1, BUILDS), count(&built.1, THROWN_AWAY)), (1, 1, 0), "{:?}", built.1);
    let (third, t) = engram_observe::with_trace(|| sought(&g, &never));
    assert!(third && t.counters().get(BUILDS).is_none(), "the index was built again: {:?}", t.counters());
}

/// THE SERVER'S STOP ENDS A BUILD PART WAY, which is counted thrown away; its
/// asker, not stopped itself, is let go of; and its graph's share holds
/// nothing of it.
#[test]
fn a_servers_stop_ends_the_build_and_lets_its_askers_go() {
    let g = fixture(true);
    let (stop, never) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let (looked, looks) = mpsc::channel();
    let (go_on, on) = mpsc::channel();
    let (built, had) = std::thread::scope(|s| {
        let thread = s.spawn(|| build_thread(&g, &stop, looked, on));
        let (told, ended) = mpsc::channel();
        let (graph, flag) = (&g, &never);
        s.spawn(move || {
            let _ = told.send(sought(graph, flag));
        });
        let begun = looks.recv_timeout(LONG);
        stop.store(true, SeqCst);
        let _ = go_on.send(());
        let built = thread.join().expect("the build thread");
        let had = ended.recv_timeout(Duration::from_secs(20));
        // Whatever came of it, the scope ends.
        never.store(true, SeqCst);
        assert!(begun.is_ok(), "the premise: the build began");
        (built, had)
    });
    assert_eq!(had, Ok(false), "an asker of a build the server's stop ended was left waiting, or had an index");
    assert_eq!((built.0, count(&built.1, BUILDS), count(&built.1, THROWN_AWAY)), (0, 1, 1), "{:?}", built.1);
    assert_eq!(g.index_share.reserved(), 0, "a stopped build kept its room");
    assert!(g.index_asks_are_none(), "an ended build is still asked for");
}

/// COPIES OF ONE STATEMENT SHARE ONE BUILD, AND NO MORE OF THEM WAIT THAN
/// MAY: with one place, the first waits; while its index is built the others
/// answer at once that they have none, and read their label. One build
/// serves the first, and every one after it.
#[test]
fn copies_share_one_build_and_those_past_the_places_do_not_wait() {
    static OF_TWO: Waits = Waits::new();
    OF_TWO.serve(2);
    let g = fixture(true);
    let (stop, never) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let (looked, looks) = mpsc::channel();
    let (go_on, on) = mpsc::channel();
    let (built, first, others) = std::thread::scope(|s| {
        let thread = s.spawn(|| build_thread(&g, &stop, looked, on));
        let first = s.spawn(|| {
            waits::here_for_test(&OF_TWO);
            sought(&g, &never)
        });
        let begun = looks.recv_timeout(LONG);
        let (told, answers) = mpsc::channel();
        for _ in 0..4 {
            let (told, graph, flag) = (told.clone(), &g, &never);
            s.spawn(move || {
                waits::here_for_test(&OF_TWO);
                let _ = told.send(sought(graph, flag));
            });
        }
        let others: Vec<_> = (0..4).map(|_| answers.recv_timeout(Duration::from_secs(20))).collect();
        let _ = go_on.send(());
        let built = thread.join().expect("the build thread");
        assert!(begun.is_ok(), "the premise: the build began");
        (built, first.join().expect("the first asker"), others)
    });
    assert_eq!(others, vec![Ok(false); 4], "a copy past the places waited for the build, and held its worker");
    assert!(first, "the copy that waited was not served");
    assert_eq!((built.0, count(&built.1, BUILDS)), (1, 1), "copies did not share one build: {:?}", built.1);
    assert!(sought(&g, &never), "a copy after the build was not served");
}

/// A SMALL BUILD WAITS FOR NO LARGE ONE. While the thread is held in the
/// large label's build, a statement over the small one has its index, built
/// where it was asked; the large one goes on after.
#[test]
fn a_small_index_is_had_while_a_large_one_is_built() {
    let g = with_a_small_label();
    let (stop, never) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let (looked, looks) = mpsc::channel();
    let (go_on, on) = mpsc::channel();
    let (built, large, small) = std::thread::scope(|s| {
        let thread = s.spawn(|| build_thread(&g, &stop, looked, on));
        let large = s.spawn(|| sought(&g, &never));
        let begun = looks.recv_timeout(LONG);
        let (told, answer) = mpsc::channel();
        let (graph, flag) = (&g, &never);
        s.spawn(move || {
            let _ = told.send(small_sought(graph, flag));
        });
        let small = answer.recv_timeout(Duration::from_secs(20));
        let _ = go_on.send(());
        let built = thread.join().expect("the build thread");
        // Whatever came of the small one, the scope ends.
        let large = large.join().expect("the large label's asker");
        never.store(small.is_err(), SeqCst);
        assert!(begun.is_ok(), "the premise: the large build began");
        (built, large, small)
    });
    let (had, c) = small.expect("a statement over a small label waited behind the build of a large one");
    assert_eq!((had, count(&c, BUILDS), count(&c, THROWN_AWAY)), (true, 1, 0), "{c:?}");
    assert!(large, "the large label's asker was not served");
    assert_eq!((built.0, count(&built.1, BUILDS)), (1, 1), "{:?}", built.1);
}

/// A SMALL BUILD STOPPED WITH ITS STATEMENT is no waste of the next one's: it
/// is counted handed over and not thrown away, the thread is asked for the
/// index, and the next statement finds it.
#[test]
fn a_small_build_stopped_with_its_statement_is_left_to_the_thread() {
    let g = with_a_small_label();
    let (flag, never) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let stops = Arc::clone(&flag);
    set_at_a_look_for_test(Some(Box::new(move || stops.store(true, SeqCst))));
    let (had, c) = small_sought(&g, &flag);
    set_at_a_look_for_test(None);
    assert_eq!(
        (had, count(&c, BUILDS), count(&c, THROWN_AWAY), count(&c, HANDED_OVER)),
        (false, 1, 0, 1),
        "the premise: a small build stopped part way: {c:?}"
    );
    assert_eq!(g.index_share.reserved(), 0, "a stopped build kept its room");
    assert_eq!(g.build_asked_range_indexes(&|| false), 1, "a small build stopped with its statement was asked of nobody");
    let (had, c) = small_sought(&g, &never);
    assert!(had && count(&c, BUILDS) == 0, "the next statement did not find it: {c:?}");
}

/// A SMALL INDEX A START ASKED FOR, NOT BEGUN YET, is built by the statement
/// that seeks it; the thread, coming to it, finds it and builds nothing.
#[test]
fn a_small_index_asked_for_already_is_built_by_the_statement_that_comes_first() {
    let g = with_a_small_label();
    let never = Arc::new(AtomicBool::new(false));
    g.ask_for_range_index(Some("B"), "p");
    let (had, c) = small_sought(&g, &never);
    assert!(had && count(&c, BUILDS) == 1, "{c:?}");
    let (_, t) = engram_observe::with_trace(|| g.build_asked_range_indexes(&|| false));
    assert!(t.counters().get(BUILDS).is_none(), "the thread built it again: {:?}", t.counters());
    assert!(g.index_asks_are_none(), "an index had is still asked for");
}

/// WITH NO BUILD THREAD a statement builds the index where it asks, as an
/// embedding's does; and a declared index is never asked of the thread.
#[test]
fn a_graph_without_the_thread_and_a_declared_index_build_where_they_are_asked() {
    let never = Arc::new(AtomicBool::new(false));
    let g = fixture(false);
    let (had, t) = engram_observe::with_trace(|| sought(&g, &never));
    assert!(had && t.counters().get(BUILDS).copied() == Some(1), "{:?}", t.counters());
    let g = fixture(true);
    let declare = engram_cypher::parse_any("CREATE INDEX a_p FOR (n:A) ON (n.p)").expect("parses");
    crate::run_stmt(&g, &declare, BTreeMap::new()).expect("declares");
    let (had, t) = engram_observe::with_trace(|| sought(&g, &never));
    assert!(had && t.counters().get(BUILDS).copied() == Some(1), "{:?}", t.counters());
}

/// UNASKED, A GRAPH HAS NO SUCH THREAD (ledger L-2721): the statement builds the
/// index it seeks where it is, whatever its size, asks nobody for it, and what it
/// read is thrown away where it is stopped and handed to nobody.
#[test]
fn by_default_a_statement_builds_its_index_and_hands_it_to_nobody() {
    let g = Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    let load = format!("UNWIND range(1, {N}) AS i CREATE (:A {{p: i}})");
    run_query(&g, &engram_cypher::parse_statement(&load).expect("parses"), BTreeMap::new()).expect("loads");
    // Its members are held, so the first look below is the build's and not that of reading them.
    assert_eq!(g.members(Some("A")).expect("the members").len(), N, "the premise: the label is read");
    // Neither a small build nor a large one goes anywhere else.
    for most in [N as u64 - 1, N as u64] {
        g.index_asks.set_stays_up_to(most);
        let flag = Arc::new(AtomicBool::new(false));
        // Off this thread, where one that waits for a thread is seen to.
        let (had, c) = std::thread::scope(|s| {
            let (told, ended) = mpsc::channel();
            let (graph, asker, stops) = (&g, Arc::clone(&flag), Arc::clone(&flag));
            s.spawn(move || {
                set_at_a_look_for_test(Some(Box::new(move || stops.store(true, SeqCst))));
                let (had, t) = engram_observe::with_trace(|| sought(graph, &asker));
                let c: BTreeMap<String, u64> = t.counters().iter().map(|(k, v)| (k.to_string(), *v)).collect();
                let _ = told.send((had, c));
            });
            let got = ended.recv_timeout(Duration::from_secs(20));
            flag.store(true, SeqCst);
            got.expect("a statement waited for a thread its graph does not have")
        });
        assert_eq!(
            (had, count(&c, BUILDS), count(&c, THROWN_AWAY), count(&c, HANDED_OVER)),
            (false, 1, 1, 0),
            "a stopped statement's build was not its own: {c:?}"
        );
        assert!(g.index_asks_are_none(), "a build thread was asked by a graph that has none");
    }
}

/// AN INDEX ASKED FOR WITH NOBODY WAITING, as a start asks for those its last
/// run sought, is built; a name never written asks for nothing.
#[test]
fn an_index_asked_for_by_a_start_is_built_with_nobody_waiting() {
    let g = fixture(true);
    g.ask_for_range_index(Some("Nowhere"), "p");
    g.ask_for_range_index(Some("A"), "nothing");
    assert!(g.index_asks_are_none());
    g.ask_for_range_index(Some("A"), "p");
    assert_eq!(g.build_asked_range_indexes(&|| false), 1);
    let never = Arc::new(AtomicBool::new(false));
    let (had, t) = engram_observe::with_trace(|| sought(&g, &never));
    assert!(had && t.counters().get(BUILDS).is_none(), "{:?}", t.counters());
}

impl Graph {
    fn index_asks_are_none(&self) -> bool {
        self.index_asks.is_empty()
    }
}
