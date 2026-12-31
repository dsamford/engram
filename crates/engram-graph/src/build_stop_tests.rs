//! A statement's stop reaches every kind of derived build it runs, and every
//! build it waits on (ledger L-2096).
//!
//! On a loaded server (build 1029) two statements waited on a build's guard out of
//! any stop's reach, and only a range index's build read its statement's
//! stop. A composite derivation, an adjacency table's build, and a term or
//! trigram index's build now read their stops every 1,024 records, publishing
//! nothing when stopped, and wake the statements waiting on their guard at
//! each look, so a waiter stopped meanwhile ends then rather than when the
//! build does. The membership rebuild's waiter is tested beside the range
//! builds' (`tests/a_statements_stop_reaches_the_partition_wide_build_it_runs_or_waits_on.rs`).
//!
//! Each build here runs on the test's own thread, which a hook at each of its
//! looks ([`crate::derived::set_at_a_look_for_test`]) holds or stops.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use engram_key::{Namespace, Realm};

use crate::derived::set_at_a_look_for_test;
use crate::{Graph, RefreshBudget, run_query, with_cancel};

/// Records each fixture holds: two looks of a build's, at 1,024 and 2,048.
const N: usize = 3_000;

fn ok(g: &Graph, q: &str) {
    run_query(g, &engram_cypher::parse_statement(q).expect("parses"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e}"));
}

/// A kind of derived build.
#[derive(Debug, Clone, Copy)]
enum Kind {
    Composite,
    Adjacency,
    Term,
    Trigram,
}

impl Kind {
    /// A graph whose build of this kind reads [`N`] records, with what that
    /// build reads first already built: a composite's component indexes, a
    /// term or trigram index's label membership. Their builds look at their
    /// own stops, and a look of theirs is not this kind's.
    fn fixture(self) -> Arc<Graph> {
        let g = Arc::new(Graph::new(engram_store::Store::new(), Realm(1), Namespace(1)));
        match self {
            Kind::Composite => {
                ok(&g, &format!("UNWIND range(1, {N}) AS i CREATE (:A {{p: 'p' + toString(i), q: 'q' + toString(i)}})"));
                for p in ["p", "q"] {
                    assert!(g.ensure_range_index_scoped(p, Some("A")).is_some(), "the fixture: the component over {p}");
                }
            }
            Kind::Adjacency => ok(&g, &format!("UNWIND range(1, {N}) AS i CREATE (:A {{p: i}})-[:R]->(:B {{p: i}})")),
            Kind::Term | Kind::Trigram => {
                ok(&g, &format!("UNWIND range(1, {N}) AS i CREATE (:D {{t: 'word ' + toString(i)}})"));
                assert_eq!(g.members(Some("D")).expect("the membership of `:D`").len(), N, "the fixture: `:D`'s members");
            }
        }
        g
    }

    /// This kind's build, or a wait on another's: whether the structure was
    /// had.
    fn build(self, g: &Graph) -> bool {
        match self {
            Kind::Composite => g.ensure_composite_index("A", &["p".to_string(), "q".to_string()]).is_some(),
            Kind::Adjacency => {
                let epoch = g.adjacency_epoch(&None);
                g.adj_table_snapshot_reporting(crate::TAG_OUT, &None, epoch, true, RefreshBudget::reader(), true, 0)
                    .0
                    .is_some()
            }
            Kind::Term => g.ensure_term_index("docs", &["D".to_string()], &["t".to_string()], Default::default()).is_some(),
            Kind::Trigram => g.ensure_trigram_index_scoped("t", "D").is_some(),
        }
    }

    /// Whether a structure of this kind is published.
    fn published(self, g: &Graph) -> bool {
        match self {
            Kind::Composite => g.composite_cache.load().values().any(|s| s.load().is_some()),
            Kind::Adjacency => g.adj_tables.load().values().any(|s| s.load().is_some()),
            Kind::Term => g.term_cache.borrow().values().any(|s| s.load().is_some()),
            Kind::Trigram => g.trigram_cache.load().values().any(|s| s.load().is_some()),
        }
    }

    /// What this kind's build counts when its stop ends it.
    fn stopped(self) -> &'static str {
        match self {
            Kind::Composite => "graph.a composite index derivation was stopped part way",
            Kind::Adjacency => "graph.adjacency table build ended by a stop",
            Kind::Term | Kind::Trigram => "graph.a term or trigram index build was stopped with its statement",
        }
    }
}

/// A STOPPED STATEMENT'S BUILD OF `kind` ENDS AT THE LOOK IT WAS STOPPED AT,
/// within 1,024 records, and publishes nothing. The statement is stopped at
/// its build's first look; the build reads no further, answers that it has
/// nothing, and leaves nothing published. Not stopped, the same build is
/// built and published.
fn a_stopped_build_of(kind: Kind) {
    let g = kind.fixture();
    let stop = Arc::new(AtomicBool::new(false));
    let looks = Rc::new(Cell::new(0usize));
    let (s, l) = (Arc::clone(&stop), Rc::clone(&looks));
    set_at_a_look_for_test(Some(Box::new(move || {
        l.set(l.get() + 1);
        s.store(true, SeqCst);
    })));
    let (built, trace) = engram_observe::with_trace(|| with_cancel(Some(Arc::clone(&stop)), || kind.build(&g)));
    set_at_a_look_for_test(None);
    assert!(stop.load(SeqCst), "the premise: the {kind:?} build looked at its stop, and was stopped there");
    assert!(
        !built && !kind.published(&g),
        "a stopped statement's {kind:?} build ran on to its end and published: its stop never reached it"
    );
    assert_eq!(
        looks.get(),
        1,
        "a stopped statement's {kind:?} build read past the look it was stopped at, {} looks of 1,024 records",
        looks.get()
    );
    assert_eq!(trace.counters().get(kind.stopped()).copied().unwrap_or(0), 1, "the {kind:?} build's stop is counted");
    assert!(kind.build(&g) && kind.published(&g), "the {kind:?} build, not stopped, is built and published");
}

/// A STATEMENT WAITING ON ANOTHER'S BUILD OF `kind` ENDS WHEN IT IS STOPPED,
/// at the build's next look. One statement's build holds the slot's guard,
/// held at its first look until the second statement waits on the guard;
/// the second is then stopped, and the build goes on. At its next look it
/// wakes the waiter, which reads its stop and ends with nothing, while the
/// build still runs; unwoken, the waiter waited for the build to let go and
/// took what it built.
///
/// Marked as the test it is, as the module is where `lib.rs` declares it,
/// so the library's thread ratchet, which reads each file alone, reads its
/// threads as a test's.
#[cfg(test)]
fn a_waiter_on(kind: Kind) {
    let g = kind.fixture();
    let (holds_tx, holds_rx) = mpsc::channel::<()>();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let waiter_ended = Arc::new(AtomicBool::new(false));
    let builder_done = Arc::new(AtomicBool::new(false));
    let builder = {
        let (g, done, ended) = (Arc::clone(&g), Arc::clone(&builder_done), Arc::clone(&waiter_ended));
        std::thread::spawn(move || {
            // At the first look: say the guard is held, and wait for the go.
            // At each look after: wait until the waiter has ended, or long
            // enough to say it did not, so the build is still running then.
            let mut first = Some((holds_tx, go_rx));
            set_at_a_look_for_test(Some(Box::new(move || {
                if let Some((holds, go)) = first.take() {
                    let _ = holds.send(());
                    let _ = go.recv_timeout(Duration::from_secs(30));
                    return;
                }
                let deadline = Instant::now() + Duration::from_secs(15);
                while !ended.load(SeqCst) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
            })));
            let built = kind.build(&g);
            set_at_a_look_for_test(None);
            done.store(true, SeqCst);
            built
        })
    };
    holds_rx.recv_timeout(Duration::from_secs(30)).expect("the build holds its slot's guard");
    let stop = Arc::new(AtomicBool::new(false));
    let waiter = {
        let (g, stop, done, ended) =
            (Arc::clone(&g), Arc::clone(&stop), Arc::clone(&builder_done), Arc::clone(&waiter_ended));
        std::thread::spawn(move || {
            let (got, trace) = engram_observe::with_trace(|| with_cancel(Some(stop), || kind.build(&g)));
            let builder_had_ended = done.load(SeqCst);
            ended.store(true, SeqCst);
            let waits = trace.counters().get("derived.a build's waiter waited for it").copied().unwrap_or(0);
            (got, builder_had_ended, waits)
        })
    };
    // Long enough for the waiter to have asked and begun to wait; then it is
    // stopped, and the build goes on.
    std::thread::sleep(Duration::from_millis(500));
    stop.store(true, SeqCst);
    let raised = Instant::now();
    go_tx.send(()).expect("the build listens");
    let (got, builder_had_ended, waits) = waiter.join().expect("the waiter");
    let took = raised.elapsed();
    let built = builder.join().expect("the builder");
    assert!(waits > 0, "the premise: the waiter waited on the {kind:?} build before it was stopped");
    assert!(
        !builder_had_ended && !got && took < Duration::from_secs(10),
        "a statement stopped while it waited on another's {kind:?} build ended {took:?} after its stop, the build \
         ended first: {builder_had_ended}, had the structure: {got}: the build's looks never woke it"
    );
    assert!(built && kind.published(&g), "the {kind:?} build, never stopped, is built and published");
}

#[test]
fn a_stopped_statements_composite_derivation_ends_within_1024_records_and_publishes_nothing() {
    a_stopped_build_of(Kind::Composite);
}

#[test]
fn a_stopped_statements_adjacency_table_build_ends_within_1024_records_and_publishes_nothing() {
    a_stopped_build_of(Kind::Adjacency);
}

#[test]
fn a_stopped_statements_term_index_build_ends_within_1024_records_and_publishes_nothing() {
    a_stopped_build_of(Kind::Term);
}

#[test]
fn a_stopped_statements_trigram_index_build_ends_within_1024_records_and_publishes_nothing() {
    a_stopped_build_of(Kind::Trigram);
}

#[test]
fn a_statement_waiting_on_another_s_composite_derivation_ends_when_it_is_stopped() {
    a_waiter_on(Kind::Composite);
}

#[test]
fn a_statement_waiting_on_another_s_adjacency_table_build_ends_when_it_is_stopped() {
    a_waiter_on(Kind::Adjacency);
}

#[test]
fn a_statement_waiting_on_another_s_term_index_build_ends_when_it_is_stopped() {
    a_waiter_on(Kind::Term);
}

#[test]
fn a_statement_waiting_on_another_s_trigram_index_build_ends_when_it_is_stopped() {
    a_waiter_on(Kind::Trigram);
}
