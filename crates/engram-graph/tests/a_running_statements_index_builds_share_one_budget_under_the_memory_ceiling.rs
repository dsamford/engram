#![allow(clippy::disallowed_methods)]
//! The builds a running statement makes are reserved against the memory
//! ceiling before they allocate, from one budget (ledger L-1972).
//!
//! The ceiling admitted statements and never looked inside one. A range
//! index built on first use allocated outside every attributed figure until
//! it published, up to one build per worker at once, and on a loaded server every
//! attributed figure held still while the process grew 7 GB past them and
//! was killed, the ceiling refusing new statements all the while.
//!
//! Now a build reserves its estimated peak before it reads a record, against
//! the governor's LOW-water mark less the memory the governor last sampled
//! and every reservation in flight: a build held to the high-water mark could
//! leave memory in the band between the two, where the governor, once
//! tripped, refuses every new statement and never admits them again while
//! the indexes it published are held. One that does not fit is not started:
//! its statement answers from a scan, and its first decline names it in the
//! log. The memory line counts the builds in flight. And an undeclared index
//! nobody holds is let go of, least recently used first, to make room; a
//! declared one never is.
//!
//! The ceiling and the sampled memory are the process's (the server's
//! governor publishes them), so every test here sets them under one lock and
//! puts them back.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::interp::{MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_graph::{Graph, builds_in_flight, run_query, run_stmt, set_build_reserved_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_observe::log::{Level, LogSink};
use engram_store::Store;

/// Rows of each label: a build over one reserves about 2.3 MiB, its rows at
/// the 96 bytes one of an integer key costs at the build's peak.
const ROWS: i64 = 25_000;
/// The ceiling every test sets, in MiB: its low-water mark, the line builds
/// are held to, is 80 MiB, and its high-water mark, where the governor
/// starts refusing statements, 90 MiB.
const CEILING_MB: u64 = 100;
const BUILD_LINE_MB: u64 = 80;
const MIB: u64 = 1024 * 1024;

static CEILING: Mutex<()> = Mutex::new(());

/// The process's ceiling and sampled memory, set for one test and put back
/// when it ends.
struct Ceiling {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, u64),
}

impl Ceiling {
    /// A ceiling whose low-water mark leaves `headroom_mb` above the memory
    /// the governor sampled.
    fn with_headroom(headroom_mb: u64) -> Ceiling {
        let held = CEILING.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.load(Relaxed),
            MEMORY_RSS_MB.load(Relaxed),
            MEMORY_PUBLISHED_SINCE_SAMPLE.load(Relaxed),
        );
        MEMORY_MAX_MB.store(CEILING_MB, Relaxed);
        let c = Ceiling { _held: held, was };
        c.headroom(headroom_mb);
        c
    }

    fn headroom(&self, headroom_mb: u64) {
        self.sampled(BUILD_LINE_MB - headroom_mb);
    }

    /// The governor's sample, in MiB, taken as the governor takes one: what
    /// builds published since its last is in it (L-1975).
    fn sampled(&self, mb: u64) {
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(0, Relaxed);
        MEMORY_RSS_MB.store(mb, Relaxed);
    }
}

/// Every line the log is handed while it is installed: the process's sink,
/// so only under the ceiling's lock, which every test here holds.
struct Lines(Mutex<Vec<String>>);

impl LogSink for Lines {
    fn log(&self, _level: Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// The log's lines while `f` runs.
fn logged<R>(f: impl FnOnce() -> R) -> (R, Vec<String>) {
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let was = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn LogSink>));
    let out = f();
    engram_observe::log::set_sink(was);
    let lines = std::mem::take(&mut *lines.0.lock().unwrap_or_else(|e| e.into_inner()));
    (out, lines)
}

impl Drop for Ceiling {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        MEMORY_RSS_MB.store(self.was.1, Relaxed);
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(self.was.2, Relaxed);
    }
}

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("`{src}`: {e:?}"));
}

fn rows(g: &Graph, src: &str) -> usize {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows.len()
}

/// `ROWS` nodes of `:A` and of `:B`, each with an integer `k`.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for label in ["A", "B"] {
        rows(&g, &format!("UNWIND range(1, {ROWS}) AS i CREATE (:{label} {{k: i}})"));
    }
    g
}

/// The seek a `(n:<label> {k: 5})` lookup makes: `Some` from an index, `None`
/// when the statement must scan.
fn seek(g: &Graph, label: &str) -> Option<Vec<u64>> {
    g.index_probe_eq_scoped("k", &Value::Int(5), None, Some(label)).expect("a seek")
}

fn indexes_held(g: &Graph) -> usize {
    g.memory_report().range_indexes
}

/// Two statements' first-use builds over two large labels, and room under
/// the ceiling for one of them: the second is not started while the first is
/// in flight, its statement answers from a scan, the reservation never
/// passes the ceiling's high-water mark, and the memory line counts the build
/// in flight.
#[test]
fn two_first_use_builds_that_do_not_both_fit_leave_the_reservation_under_the_ceiling_and_one_scans() {
    let ceiling = Ceiling::with_headroom(80);
    let g = corpus();
    ceiling.headroom(4);
    let declined_before = builds_in_flight().declined;
    let (reserved_tx, reserved_rx) = channel::<()>();
    let (go_tx, go_rx) = channel::<()>();
    std::thread::scope(|s| {
        // Held in here, so that a failed assertion lets the first build go
        // on as it unwinds, and the scope's join does not wait for ever.
        let go_tx = go_tx;
        let first = s.spawn(|| {
            set_build_reserved_hook_for_test(Some(Box::new(move || {
                reserved_tx.send(()).expect("the test waits");
                go_rx.recv().expect("the test lets the build go on");
            })));
            seek(&g, "A")
        });
        reserved_rx.recv().expect("the first build reaches its reservation");
        // The first build is in flight: the memory line counts it.
        let flight = builds_in_flight();
        assert_eq!(
            flight.builds, 1,
            "{} builds in flight while the first statement's build ran: the memory line cannot name it, and \
             what it calls unattributed is that build",
            flight.builds
        );
        assert!(
            flight.bytes > 0 && flight.bytes <= 4 * MIB,
            "the build in flight reserved {} bytes against 4 MiB of headroom",
            flight.bytes
        );
        // The second build does not fit beside it: not started, and its
        // statement answers from a scan.
        let second = seek(&g, "B");
        assert!(
            second.is_none(),
            "the second first-use build was started beside the first with room for one: {} builds in flight",
            builds_in_flight().builds
        );
        assert_eq!(builds_in_flight().declined, declined_before + 1, "the declined build is counted");
        assert!(
            MEMORY_RSS_MB.load(Relaxed) * MIB + builds_in_flight().bytes <= BUILD_LINE_MB * MIB,
            "the reservation passed the ceiling's low-water mark"
        );
        assert_eq!(rows(&g, "MATCH (n:B {k: 5}) RETURN n.k"), 1, "the declined statement answers from a scan");
        go_tx.send(()).expect("the first build goes on");
        let first = first.join().expect("the first statement");
        assert_eq!(first.map(|ids| ids.len()), Some(1), "the first build serves its seek");
    });
    let after = builds_in_flight();
    assert_eq!((after.builds, after.bytes), (0, 0), "a finished build gave its reservation back");
    assert_eq!(indexes_held(&g), 1, "only the build that fitted was kept");
    // With the first build done there is room again, and the slot the second
    // left empty is built by the next statement that asks.
    assert_eq!(seek(&g, "B").map(|ids| ids.len()), Some(1), "a later statement builds what fits now");
    drop(ceiling);
}

/// A statement whose first-use build does not fit under the ceiling at all:
/// nothing is reserved or built, and it answers from a scan.
#[test]
fn a_statement_whose_index_build_does_not_fit_under_the_ceiling_answers_from_a_scan_and_builds_nothing() {
    let ceiling = Ceiling::with_headroom(80);
    let g = corpus();
    ceiling.headroom(2);
    let declined_before = builds_in_flight().declined;
    let builds_before = engram_store::INDEX_BUILDS.load(Relaxed);
    let (answered, lines) = logged(|| rows(&g, "MATCH (n:A {k: 5}) RETURN n.k"));
    assert_eq!(answered, 1, "the statement answers");
    // An undeclared probe takes the partition-wide index.
    assert!(
        lines.iter().any(|l| l.contains("did not build the partition-wide range index over .k")),
        "the decline was not logged, naming its index: {lines:?}"
    );
    assert_eq!(
        engram_store::INDEX_BUILDS.load(Relaxed) - builds_before,
        0,
        "an index build that does not fit under the ceiling was run: a running statement grew past what the \
         ceiling leaves it"
    );
    assert_eq!(builds_in_flight().declined, declined_before + 1, "the declined build is counted");
    assert_eq!(builds_in_flight().bytes, 0, "nothing is left reserved");
    assert_eq!(indexes_held(&g), 0, "nothing is cached for a build that never ran");
    // A declared composite whose derivation does not fit takes its per-key path.
    ceiling.headroom(40);
    ddl(&g, "CREATE INDEX a_kj FOR (n:A) ON (n.k, n.j)");
    rows(&g, "MATCH (n:A) WHERE n.k <= 10 SET n.j = 'j', n.k = toString(n.k)");
    assert!(seek(&g, "A").is_some(), "the components are built while there is room");
    assert!(
        g.index_probe_eq_scoped("j", &Value::Str("j".to_string()), None, Some("A")).expect("a seek").is_some(),
        "the components are built while there is room"
    );
    let composite = |g: &Graph| {
        g.index_probe_composite(
            "A",
            &["k".to_string(), "j".to_string()],
            &[Value::Str("5".to_string()), Value::Str("j".to_string())],
            None,
        )
        .expect("a composite seek")
    };
    // A derivation of 1 MiB or less, as this one is, is made at any level
    // under 97% of the ceiling, whatever the low-water mark says (ledger
    // L-2055): at 98% it does not fit.
    ceiling.sampled(98);
    let declined_before = builds_in_flight().declined;
    assert!(composite(&g).is_none(), "a composite derivation that does not fit was run");
    assert_eq!(builds_in_flight().declined, declined_before + 1, "the declined derivation is counted");
    ceiling.headroom(40);
    assert_eq!(composite(&g).map(|ids| ids.len()), Some(1), "derived once it fits");
}

/// No room for a build: an undeclared index no statement holds is let go of
/// to make it, and a declared one never is.
#[test]
fn an_undeclared_index_nobody_holds_makes_room_for_a_build_and_a_declared_one_never_does() {
    // Undeclared: `:A`'s index goes to make room for `:B`'s.
    let ceiling = Ceiling::with_headroom(80);
    let g = corpus();
    ceiling.headroom(4);
    assert!(seek(&g, "A").is_some(), "`:A`'s index is built while there is room");
    ceiling.headroom(2);
    assert_eq!(
        seek(&g, "B").map(|ids| ids.len()),
        Some(1),
        "an undeclared index nobody holds was kept while a build it would have made room for was declined"
    );
    assert_eq!(indexes_held(&g), 1, "the undeclared index was let go of for the room");
    drop(ceiling);

    // Declared: `:A`'s index stays, and `:B`'s build is declined.
    let ceiling = Ceiling::with_headroom(80);
    let g = corpus();
    ddl(&g, "CREATE INDEX a_k FOR (n:A) ON (n.k)");
    ceiling.headroom(4);
    assert!(seek(&g, "A").is_some(), "`:A`'s declared index is built while there is room");
    ceiling.headroom(2);
    assert!(seek(&g, "B").is_none(), "a declared index was let go of to make room for an undeclared build");
    assert_eq!(indexes_held(&g), 1, "the declared index is held");
    assert_eq!(rows(&g, "MATCH (n:B {k: 5}) RETURN n.k"), 1, "the declined statement answers from a scan");
    drop(ceiling);
}

/// Room is made only when it covers the build: undeclared indexes whose
/// total is below a declined build's shortfall are all still held after the
/// decline, under the ceiling and within the graph's share alike. Every one
/// was let go of first and the build declined anyway: the ad-hoc cache
/// cleared for nothing, and on a settled tick that tried a deferred declared
/// build again whenever room might have appeared — which those very let-gos
/// said it had — cleared again at every tick of whatever the statements had
/// built in between.
#[test]
fn undeclared_indexes_that_cannot_make_a_builds_room_are_all_still_held_after_its_decline() {
    // `:C` is four times `:A` or `:B`: its build is past what letting both go
    // would free.
    let big = |g: &Graph| rows(g, &format!("UNWIND range(1, {}) AS i CREATE (:C {{k: i}})", 4 * ROWS));
    // Under the ceiling.
    let ceiling = Ceiling::with_headroom(80);
    let g = corpus();
    big(&g);
    assert!(seek(&g, "A").is_some() && seek(&g, "B").is_some(), "the premise: two undeclared indexes are built");
    ceiling.headroom(2);
    assert!(seek(&g, "C").is_none(), "the premise: `:C`'s build does not fit under the ceiling");
    assert_eq!(
        indexes_held(&g),
        2,
        "undeclared indexes whose total could not make a declined build's room were let go of anyway"
    );
    drop(ceiling);
    // Within the graph's share.
    let ceiling = Ceiling::with_headroom(80);
    let g = corpus();
    big(&g);
    assert!(seek(&g, "A").is_some() && seek(&g, "B").is_some(), "the premise: two undeclared indexes are built");
    g.set_derived_index_budget(g.memory_report().range_index_bytes + (1 << 20));
    assert_eq!(indexes_held(&g), 2, "the premise: a share above what the graph holds lets go of nothing");
    assert!(seek(&g, "C").is_none(), "the premise: `:C`'s build does not fit the graph's share");
    assert_eq!(
        indexes_held(&g),
        2,
        "undeclared indexes whose total could not make a declined build's room within the share were let go of \
         anyway"
    );
    drop(ceiling);
}

/// Under the ceiling an undeclared index a running statement holds is not
/// let go of to make room. It frees nothing until the statement ends, so it
/// cannot make the room, and taken out of the cache it had the next
/// statement build a second copy while the first was still alive: the
/// coexisting copies behind a loaded server's growth, for ad-hoc indexes. Once the
/// statement has let it go, it makes the room.
#[test]
fn an_undeclared_index_a_statement_holds_is_not_let_go_of_under_the_ceiling() {
    let ceiling = Ceiling::with_headroom(80);
    let g = corpus();
    ceiling.headroom(4);
    let held = g.ensure_range_index_for_test("k", Some("A")).expect("`:A`'s index, held as a statement holds it");
    ceiling.headroom(2);
    assert!(seek(&g, "B").is_none(), "a build was admitted on room an index a statement holds cannot free");
    assert_eq!(
        indexes_held(&g),
        1,
        "an undeclared index a running statement holds was let go of under the ceiling, where it frees nothing: \
         the next statement builds a second copy beside it"
    );
    drop(held);
    assert_eq!(
        seek(&g, "B").map(|ids| ids.len()),
        Some(1),
        "an undeclared index no statement holds any more did not make the room it frees"
    );
    assert_eq!(indexes_held(&g), 1, "`:A`'s index was let go of for `:B`'s");
    drop(ceiling);
}

/// A build is held to the governor's LOW-water mark, never its high-water
/// mark. The governor refuses every new statement once memory reaches the
/// high-water mark and admits them again only at or below the low-water
/// mark, and nothing frees a declared index under pressure: a build that
/// fitted under the high-water mark left memory in the band between the two,
/// where one transient past the high-water mark had every new statement
/// refused for as long as the indexes stayed. With the governor's sample
/// between the two marks a build is declined; below the low-water mark, with
/// room for it, it is built.
#[test]
fn a_build_that_would_keep_memory_in_the_governors_refusal_band_is_declined() {
    let ceiling = Ceiling::with_headroom(80);
    let g = corpus();
    // 82 MiB sampled: above the low-water mark and 8 MiB under the high-water
    // mark, room for a 2.5 MiB build under the second and none under the
    // first.
    ceiling.sampled(82);
    let declined_before = builds_in_flight().declined;
    assert!(
        seek(&g, "A").is_none(),
        "a build was started with the governor's sample at 82 MiB, above its low-water mark of {BUILD_LINE_MB} \
         MiB: what it publishes keeps memory where the governor, once tripped, refuses every statement"
    );
    assert_eq!(builds_in_flight().declined, declined_before + 1, "the declined build is counted");
    assert_eq!(indexes_held(&g), 0, "nothing was built");
    // Under the low-water mark with room for it: built.
    ceiling.sampled(BUILD_LINE_MB - 4);
    assert_eq!(seek(&g, "A").map(|ids| ids.len()), Some(1), "a build that fits under the low-water mark is built");
    drop(ceiling);
}

/// The first decline of each declared index is named in the log, as well as
/// every thousandth decline: one line in the whole process, as it was, told
/// an operator of the first index declined and of none of the others a
/// statement went on scanning for. A slot already named is not named again.
#[test]
fn the_first_decline_of_each_declared_index_is_named_in_the_log() {
    let ceiling = Ceiling::with_headroom(80);
    let g = corpus();
    ddl(&g, "CREATE INDEX a_k FOR (n:A) ON (n.k)");
    ddl(&g, "CREATE INDEX b_k FOR (n:B) ON (n.k)");
    ceiling.headroom(0);
    let (_, lines) = logged(|| {
        assert!(seek(&g, "A").is_none(), "`:A`'s build fitted with no room");
        assert!(seek(&g, "B").is_none(), "`:B`'s build fitted with no room");
        assert!(seek(&g, "A").is_none(), "`:A`'s build fitted with no room");
    });
    let named = |what: &str| lines.iter().filter(|l| l.contains("did not build") && l.contains(what)).count();
    assert_eq!(
        (named("(:A).k"), named("(:B).k")),
        (1, 1),
        "each declared index's first decline is named once, and a second decline of the same is not: {lines:?}"
    );
    drop(ceiling);
}

/// A declared index whose build its graph's share declined is named in the
/// log once for the graph and every point-in-time view of it together. A
/// view is a graph of its own, with slots of its own, and a graph at its
/// share holds none of the index it declined, so each view that seeks it
/// builds it itself and is declined for the same share: named at each view's
/// first decline, the line was printed once for every explicit transaction,
/// pin and `BEGIN {engram.asOf}` read that sought the index, for as long as
/// the graph stayed at its share — and under a steady writer almost every
/// explicit transaction reads a view.
#[test]
fn a_declared_index_its_graphs_share_declined_is_named_once_for_the_graph_and_all_its_views() {
    // Room under the ceiling for every build here: only the share declines.
    let ceiling = Ceiling::with_headroom(80);
    let g = Arc::new(corpus());
    ddl(&g, "CREATE INDEX a_k FOR (n:A) ON (n.k)");
    ddl(&g, "CREATE INDEX b_k FOR (n:B) ON (n.k)");
    assert!(seek(&g, "A").is_some(), "the premise: `:A`'s declared index is built");
    // What `:A`'s index holds and part of `:B`'s build: `:B`'s is declined.
    g.set_derived_index_budget(g.memory_report().range_index_bytes + (1 << 20));
    let declined_before = builds_in_flight().declined;
    let (_, lines) = logged(|| {
        assert!(seek(&g, "B").is_none(), "the premise: the graph, at its share, declines `:B`'s build");
        for _ in 0..10 {
            // A transaction whose graph moved past its snapshot reads a view.
            let (txn, at) = g.open_txn_at();
            rows(&g, "CREATE (:Other {k: 1})");
            let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
            assert!(seek(&view, "B").is_none(), "the premise: the view, within its graph's share, declines it too");
            drop((view, hold));
            g.rollback_owned(txn);
        }
        let at_point = g.snapshot_graph(g.commit_point(), 0).expect("a read at a point");
        assert!(seek(&at_point, "B").is_none(), "the premise: a read at a point declines it too");
    });
    assert!(
        builds_in_flight().declined >= declined_before + 12,
        "the premise: the graph and its twelve views each declined `:B`'s build"
    );
    let named: Vec<&String> = lines.iter().filter(|l| l.contains("did not build")).collect();
    assert_eq!(
        named.len(),
        1,
        "a declared index its graph's share declined was named again by each view that sought it, one line per \
         transaction for as long as the graph stays at its share: {named:?}"
    );
    assert!(
        named[0].contains("(:B).k") && named[0].contains("its graph's share"),
        "the line names the index and the share it did not fit: {named:?}"
    );
    drop(ceiling);
}

/// A view declined a build for its part of its graph's share, which its
/// graph never sought: the first decline is the view's, and its line names
/// the index by its label and property, and the line as the view's part. A
/// view's caches start empty, so it named the index by its tokens'
/// numbers, `(:#9).#8`, and it was told it passed "its graph's share, 0 MB".
/// Later views' and the graph's own declines of it are not named again.
#[test]
fn a_views_declined_build_is_named_by_its_index_and_as_the_views_part() {
    let ceiling = Ceiling::with_headroom(80);
    let g = Arc::new(corpus());
    ddl(&g, "CREATE INDEX b_k FOR (n:B) ON (n.k)");
    // The graph reads its names back, as any statement returning a node
    // does; it seeks nothing.
    assert_eq!(rows(&g, "MATCH (n:B) RETURN n LIMIT 1"), 1);
    g.set_derived_index_budget(1);
    let (_, lines) = logged(|| {
        for _ in 0..10 {
            let (txn, at) = g.open_txn_at();
            rows(&g, "CREATE (:Other {k: 1})");
            let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
            assert!(seek(&view, "B").is_none(), "the premise: the view declines `:B`'s build for its part");
            drop((view, hold));
            g.rollback_owned(txn);
        }
        assert!(seek(&g, "B").is_none(), "the premise: the graph declines it for its share");
    });
    let named: Vec<&String> = lines.iter().filter(|l| l.contains("did not build")).collect();
    assert_eq!(named.len(), 1, "a declined declared index was named more than once: {named:?}");
    assert!(
        named[0].contains("(:B).k") && named[0].contains("a point-in-time view's part of its graph's share"),
        "a view's line names its index by its label and property, and the view's part as the line it passed: \
         {named:?}"
    );
    drop(ceiling);
}

/// A composite's derivation reserves the lookup it makes of EACH leading
/// component at that component's own size: a `(body, key)` pair of
/// references, 24 bytes, for every entry of the component. It reserved for
/// the LAST component's rows alone, 16 bytes a component for each, so a
/// composite over `(k, j)` with `k` on every member of a large label and `j`
/// on ten of them reserved about two kilobytes and held a lookup of every
/// member's `k`.
#[test]
fn a_composite_reserves_the_lookup_of_each_leading_component_at_its_own_size() {
    let ceiling = Ceiling::with_headroom(80);
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, &format!("UNWIND range(1, {ROWS}) AS i CREATE (:A {{k: toString(i)}})"));
    rows(&g, "MATCH (n:A) WHERE n.k IN ['1', '2', '3', '4', '5', '6', '7', '8', '9', '10'] SET n.j = 'j'");
    ddl(&g, "CREATE INDEX a_kj FOR (n:A) ON (n.k, n.j)");
    // The components built first, so the derivation is the one build the
    // hook sees.
    assert!(g.index_probe_eq_scoped("k", &Value::Str("5".to_string()), None, Some("A")).expect("a seek").is_some());
    assert!(g.index_probe_eq_scoped("j", &Value::Str("j".to_string()), None, Some("A")).expect("a seek").is_some());
    let reserved = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let seen = Arc::clone(&reserved);
    set_build_reserved_hook_for_test(Some(Box::new(move || {
        seen.store(builds_in_flight().bytes, Relaxed);
    })));
    let ids = g
        .index_probe_composite(
            "A",
            &["k".to_string(), "j".to_string()],
            &[Value::Str("5".to_string()), Value::Str("j".to_string())],
            None,
        )
        .expect("a composite seek");
    set_build_reserved_hook_for_test(None);
    assert_eq!(ids.map(|ids| ids.len()), Some(1), "the composite is derived and answers");
    let lookup = ROWS as u64 * 24;
    assert!(
        reserved.load(Relaxed) >= lookup,
        "the derivation reserved {} bytes, and its lookup of the leading component `k` holds {lookup}: one entry \
         of 24 bytes for each of its {ROWS} entries",
        reserved.load(Relaxed)
    );
    drop(ceiling);
}
