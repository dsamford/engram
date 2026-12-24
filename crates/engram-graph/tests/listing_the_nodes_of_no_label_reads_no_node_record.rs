#![allow(clippy::disallowed_methods)]
//! A statement listing the nodes of no label — a start with no label that no
//! index serves — reads no node record: it takes the kept membership of every
//! node, or, where none is kept, walks the node keys alone, its stop read as
//! it goes; what it holds of them is charged to its meter until it lets them
//! go. The rebuild of the membership of every node walks the keys alone too,
//! and it and a label's are reserved and measured at their size while they
//! run; and on a transaction's view of its snapshot the seed rebuilds no
//! membership of every node for a build's figure, and an undeclared build
//! the reclaim would decline is declined there before it reads a node, a
//! figure kept or not (ledger L-2081).
//!
//! On a loaded server (build 1029) four such statements read every node record
//! into memory, about 1.75 KB a node over 7,968,693 nodes, their meters at
//! 0 MB and the stop unable to reach the walk, which returned only once every
//! record was read: the server was killed 108 s after its listener opened.
//! On its first boot the rebuild of the membership of every node held about
//! 14 GB that no figure named, to produce a 61 MB membership.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering::{Relaxed, SeqCst};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::build_budget::RECLAIM_ACTIVE;
use engram_graph::counters::{EVERY_NODE_LISTED_BY_WALK, EVERY_NODE_LISTED_FROM_MEMBERSHIP, EVERY_NODE_WALKED_ROWS};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, statement_bytes};
use engram_graph::{Graph, GraphError, builds_in_flight, run_stmt, set_statement_read_race_hook_for_test, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::{Store, take_span_window_rows_peak};

/// The tests here move process-wide flags and read process-wide figures:
/// one at a time.
static PROCESS: Mutex<()> = Mutex::new(());

/// A directory removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let p = std::env::temp_dir().join(format!("engram-no-label-listing-{tag}-{}", std::process::id()));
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

/// A governed ceiling, no statement pool (nothing refused), and the memory
/// reclaim at work, so no undeclared index is built for the seek and the
/// statement lists the nodes of no label; put back when dropped. A ceiling
/// of 4,096 MiB, whose small builds, made while the reclaim is at work, are
/// a mebibyte at most (a 4,096th of it, ledger L-2164): the partition-wide
/// index over the fixture's nodes, about a megabyte and a half, is none.
struct Reclaiming {
    _one: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, bool),
}

impl Reclaiming {
    fn new() -> Reclaiming {
        let one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.swap(4_096, SeqCst),
            STATEMENT_POOL.swap(0, SeqCst),
            RECLAIM_ACTIVE.swap(true, SeqCst),
        );
        Reclaiming { _one: one, was }
    }
}

impl Drop for Reclaiming {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, SeqCst);
        STATEMENT_POOL.store(self.was.1, SeqCst);
        RECLAIM_ACTIVE.store(self.was.2, SeqCst);
    }
}

/// Run `q` as a statement: under a governed ceiling, with its meter.
fn run_with(g: &Graph, q: &str, params: BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    run_stmt(g, &parse_any(q).expect("parses"), params)
        .unwrap_or_else(|e| panic!("{q}: {e}"))
        .rows
}

fn run(g: &Graph, q: &str, v: i64) -> Vec<Vec<Value>> {
    run_with(g, q, BTreeMap::from([("v".to_string(), Value::Int(v))]))
}

/// Nodes in the store.
const N: usize = 10_000;

/// A node record's body of several kilobytes, as a loaded server's are about 1.75
/// KB: a walk that held every record would hold 40 MB of them.
const LARGE_BODY: usize = 4_000;

/// [`N`] nodes with no label, each an integer `p` and a body of `body`
/// bytes no listing reads, written through one graph into a store then
/// paged, with versions in its tail; and a second graph over the same store,
/// opened after, which keeps no membership of every node and no count of
/// its nodes — as a server's graph after a restart, before either is
/// rebuilt.
fn nodes(tag: &str, body: usize) -> (Scratch, Store, Arc<Graph>) {
    written(tag, "", body)
}

/// [`nodes`], each of the [`N`] carrying `label` (`":Item"`, or `""` for
/// none); the graph opened after keeps no membership and no count of the
/// label either.
fn written(tag: &str, label: &str, body: usize) -> (Scratch, Store, Arc<Graph>) {
    let dir = Scratch::new(tag);
    let store = Store::new();
    {
        let writer = Graph::new(store.clone(), Realm(1), Namespace(1));
        run_with(
            &writer,
            &format!("UNWIND range(1, {N}) AS i CREATE (n{label} {{p: i, k: i, body: $body}})"),
            BTreeMap::from([("body".to_string(), Value::Str("x".repeat(body)))]),
        );
        let _cache = store.into_paged(&dir.0, 1 << 20).expect("the store paged");
        run(&writer, "CREATE ({p: -1})", 0);
        // Sought by `k`, not `p`: nothing here builds an index over `p`.
        run(&writer, "MATCH (n {k: 9}) SET n.q = 1", 0);
    }
    assert!(store.tail_versions() > 0, "the premise: the tail holds versions");
    let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    (dir, store, g)
}

/// Store in `seen` what the statements' meters read at the first read of a
/// node or a column that the statement running on this thread makes once it
/// has listed its seed — once `listings`, the listings of the nodes of no
/// label by a walk or from the kept membership, has passed `before`.
fn meter_once_listed(listings: &'static AtomicU64, before: u64, seen: Arc<AtomicU64>) {
    set_statement_read_race_hook_for_test(Some(Box::new(move |_: &Graph| {
        if listings.load(SeqCst) > before {
            seen.store(statement_bytes(), SeqCst);
        } else {
            meter_once_listed(listings, before, seen);
        }
    })));
}

/// A start whose own conjunct is read as a column over its population: the
/// membership of every node.
const SEEK: &str = "MATCH (n) WHERE n.p = $v RETURN n.p";

/// A start whose WHERE reads another variable, which no column filter
/// takes: its seed lists the nodes of no label.
const LISTING: &str = "WITH $v AS v MATCH (n) WHERE n.p = v RETURN n.p";

/// AN UNLABELLED SEEK NO INDEX SERVES READS NO NODE RECORD, AND A LISTING'S
/// IDS ARE CHARGED TO ITS STATEMENT. With no membership of every node kept,
/// the listing walks the node keys — no scan resolving every record —
/// counted as a walk with the keys it read, and the ids it holds are on its
/// statement's meter while it walks and for as long as the statement holds
/// them as its seed, given back with it. A seek whose conjunct is read as a
/// column rebuilds the membership of every node from the keys, and keeps it;
/// the listing after it is served by that membership, nothing walked. The
/// answers are the same throughout.
#[test]
fn an_unlabelled_seek_no_index_serves_reads_no_node_record_and_is_charged_to_its_statement() {
    let _pressure = Reclaiming::new();
    let (_dir, store, g) = nodes("seek", 2_000);
    store.set_span_window_blocks(64);
    // The meter, read on the statement's thread between two of the walk's
    // windows: the statement's figure, which the walk's ids are charged to.
    let charged = Arc::new(AtomicU64::new(0));
    let c = Arc::clone(&charged);
    store.set_span_window_hook(Some(Arc::new(move || {
        c.fetch_max(statement_bytes(), SeqCst);
    })));
    let (walked, rows) = (EVERY_NODE_LISTED_BY_WALK.load(SeqCst), EVERY_NODE_WALKED_ROWS.load(SeqCst));
    // And read again once the listing has returned its ids, at the first
    // read of a node or a column the statement makes with them: the seed it
    // holds for the rest of its path.
    let held = Arc::new(AtomicU64::new(u64::MAX));
    meter_once_listed(&EVERY_NODE_LISTED_BY_WALK, walked, Arc::clone(&held));
    let _ = take_span_window_rows_peak();
    let (answer, trace) = engram_observe::with_trace(|| run(&g, LISTING, 5));
    let peak = take_span_window_rows_peak();
    set_statement_read_race_hook_for_test(None);
    store.set_span_window_hook(None);
    assert_eq!(answer, vec![vec![Value::Int(5)]], "the listing's answer");
    let counted = |trace: &engram_observe::Trace, name: &str| trace.counters().get(name).copied().unwrap_or(0);
    assert!(
        counted(&trace, "store.scan rows resolved") < 100,
        "the listing of the nodes of no label read every node record: a scan resolved {} rows into memory",
        counted(&trace, "store.scan rows resolved")
    );
    assert_eq!(EVERY_NODE_LISTED_BY_WALK.load(SeqCst) - walked, 1, "the listing walked the node keys, once");
    assert_eq!(EVERY_NODE_WALKED_ROWS.load(SeqCst) - rows, (N + 1) as u64, "every node's key, once");
    assert!(
        charged.load(SeqCst) >= 1_024 * 8,
        "the ids the walk held were not on its statement's meter while it walked: {} bytes",
        charged.load(SeqCst)
    );
    assert!(
        charged.load(SeqCst) <= (N as u64 + 1) * 16 + (1 << 20),
        "the statement's meter read {} bytes for {} ids while the walk ran",
        charged.load(SeqCst),
        N + 1
    );
    assert!(peak <= (N / 2) as u64, "the walk held {peak} of {} node rows at once", N + 1);
    let held = held.load(SeqCst);
    assert_ne!(held, u64::MAX, "the premise: the statement read a node or a column once its seed was listed");
    assert!(
        held >= (N as u64 + 1) * 8,
        "the ids the listing returned were not on its statement's meter while the statement held them: {held} \
         bytes for {} ids",
        N + 1
    );
    assert_eq!(statement_bytes(), 0, "what the walk charged was given back with its statement");

    // The seek: its population, the membership of every node, rebuilt from
    // the keys and kept.
    let (answer, trace) = engram_observe::with_trace(|| run(&g, SEEK, 7));
    assert_eq!(answer, vec![vec![Value::Int(7)]], "the seek's answer");
    assert!(
        counted(&trace, "store.scan rows resolved") < 100,
        "the seek's population read every node record: a scan resolved {} rows into memory",
        counted(&trace, "store.scan rows resolved")
    );

    // A membership of every node kept: it serves the listing, nothing walked.
    let (walked, served) = (EVERY_NODE_LISTED_BY_WALK.load(SeqCst), EVERY_NODE_LISTED_FROM_MEMBERSHIP.load(SeqCst));
    assert_eq!(run(&g, LISTING, 9), vec![vec![Value::Int(9)]]);
    assert_eq!(EVERY_NODE_LISTED_BY_WALK.load(SeqCst), walked, "a kept membership of every node and a walk all the same");
    assert!(EVERY_NODE_LISTED_FROM_MEMBERSHIP.load(SeqCst) > served, "the kept membership did not serve the listing");
}

/// INSIDE A WRITING TRANSACTION, THE LISTING OF THE KEPT MEMBERSHIP OF EVERY
/// NODE IS CHARGED TO ITS STATEMENT. The kept membership is the graph's, and
/// charged to no statement; the transaction's writes laid over it make a
/// copy of every id, which the statement alone holds as its seed, and which
/// no meter counted.
#[test]
fn inside_a_writing_transaction_the_listing_of_the_kept_membership_is_charged_to_its_statement() {
    let _pressure = Reclaiming::new();
    let (_dir, _store, g) = nodes("overlaid", 16);
    // The membership of every node, rebuilt and kept by a seek.
    assert_eq!(run(&g, SEEK, 7), vec![vec![Value::Int(7)]], "the seek's answer");
    let served = EVERY_NODE_LISTED_FROM_MEMBERSHIP.load(SeqCst);
    let held = Arc::new(AtomicU64::new(u64::MAX));
    let txn = g.open_txn();
    let (txn, answer) = g.with_txn(txn, || {
        run(&g, "CREATE ({p: -3})", 0);
        meter_once_listed(&EVERY_NODE_LISTED_FROM_MEMBERSHIP, served, Arc::clone(&held));
        let answer = run(&g, LISTING, 9);
        set_statement_read_race_hook_for_test(None);
        answer
    });
    g.rollback_owned(txn);
    assert_eq!(answer, vec![vec![Value::Int(9)]], "the listing's answer inside the transaction");
    let held = held.load(SeqCst);
    assert_ne!(held, u64::MAX, "the premise: the kept membership served the listing, and a node was read after");
    assert!(
        held >= (N as u64 + 2) * 8,
        "the copy of every node's id the transaction's writes made was not on its statement's meter: {held} bytes \
         for {} ids",
        N + 2
    );
    assert_eq!(statement_bytes(), 0, "what the listing charged was given back with its statement");
}

/// A STOP ENDS AN UNLABELLED LISTING WITHIN A THOUSAND RECORDS. Stopped
/// while it walks the node keys, the listing reads the stop within the next
/// 1,024 keys — here inside the window after the one at whose edge it was
/// stopped — and answers the stop, where it read every node first.
#[test]
fn a_stop_ends_an_unlabelled_listing_within_a_thousand_records() {
    let _pressure = Reclaiming::new();
    let (_dir, store, g) = nodes("stop", 16);
    // Windows wider than the 1,024 keys between two looks at the stop.
    store.set_span_window_blocks(16);
    let flag = Arc::new(AtomicBool::new(false));
    let windows = Arc::new(AtomicU64::new(0));
    let (f, w) = (Arc::clone(&flag), Arc::clone(&windows));
    store.set_span_window_hook(Some(Arc::new(move || {
        if w.fetch_add(1, SeqCst) == 0 {
            f.store(true, SeqCst);
        }
    })));
    let listed = with_cancel(Some(Arc::clone(&flag)), || g.nodes_by_label(None));
    store.set_span_window_hook(None);
    assert!(
        matches!(listed, Err(GraphError::Cancelled)),
        "a stopped statement's listing of the nodes of no label ran on to its end: {:?}",
        listed.map(|ids| ids.len())
    );
    assert!(flag.load(SeqCst), "the premise: the statement was stopped while it walked");
    assert_eq!(windows.load(SeqCst), 1, "the listing read past the window in which its next look came");
}

/// ON A TRANSACTION'S VIEW OF ITS SNAPSHOT NEITHER A BUILD'S FIGURE NOR THE
/// SEED REBUILDS THE MEMBERSHIP OF EVERY NODE. The view keeps no count of its
/// nodes, and a partition-wide build's figure was the membership of every
/// node, rebuilt on the view from every node record before the reclaim's
/// decline was judged. Now the view takes its graph's figure, and the build
/// is declined having read nothing; and the listing's seed walks the node
/// keys, rebuilding nothing.
#[test]
fn on_a_snapshot_view_the_unlabelled_seed_rebuilds_no_membership_of_every_node() {
    let _pressure = Reclaiming::new();
    let store = Store::new();
    let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    run(&g, &format!("UNWIND range(1, {N}) AS i CREATE ({{p: i}})"), 0);
    let (txn, at) = g.open_txn_at();
    run(&g, "CREATE ({p: -2})", 0);
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let (built, build_trace) = engram_observe::with_trace(|| view.ensure_range_index_for_test("p", None));
    let (answer, trace) = engram_observe::with_trace(|| run(&view, LISTING, 11));
    drop((view, hold));
    g.rollback_owned(txn);
    assert!(built.is_none(), "an undeclared build was made on a view while the reclaim was at work");
    let counted = |trace: &engram_observe::Trace, name: &str| trace.counters().get(name).copied().unwrap_or(0);
    assert_eq!(
        counted(&build_trace, "graph.membership snapshots built"),
        0,
        "the view rebuilt the membership of every node for a build's figure, the build then declined"
    );
    assert!(
        counted(&build_trace, "store.scan rows resolved") < 100,
        "the view read every node record for a build's figure: a scan resolved {} rows",
        counted(&build_trace, "store.scan rows resolved")
    );
    assert_eq!(answer, vec![vec![Value::Int(11)]], "the view's answer");
    assert_eq!(counted(&trace, "graph.membership snapshots built"), 0, "the view's listing rebuilt a membership");
    assert!(
        counted(&trace, "store.scan rows resolved") < 100,
        "the view's listing read every node record: a scan resolved {} rows",
        counted(&trace, "store.scan rows resolved")
    );
}

/// ON A VIEW WITH NO FIGURE KEPT, AN UNDECLARED BUILD THE RECLAIM WOULD
/// DECLINE IS DECLINED BEFORE IT READS A NODE. A graph opened over a store
/// already written keeps no count of its nodes and no membership of every
/// node until one is built — as a server's graph after a restart — so a
/// transaction's view of it has no figure for a partition-wide build, in
/// itself or in its graph. Taken as 0, the build was admitted as small,
/// ahead of the reclaim's decline, and walked every node while the reclaim
/// was letting structures go.
#[test]
fn on_a_view_with_no_figure_kept_the_reclaim_declines_an_undeclared_build_before_it_walks() {
    let _pressure = Reclaiming::new();
    let (_dir, _store, g) = nodes("view-no-figure", 16);
    let (txn, at) = g.open_txn_at();
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let (built, trace) = engram_observe::with_trace(|| view.ensure_range_index_for_test("p", None));
    drop((view, hold));
    g.rollback_owned(txn);
    let counted = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    assert!(
        built.is_none(),
        "an undeclared build with no figure kept was made on a view while the reclaim was at work"
    );
    assert_eq!(counted("graph.range index builds"), 0, "the declined build began on the view");
    assert_eq!(
        counted("graph.an undeclared build was declined while the memory reclaim was at work"),
        1,
        "the view's build was not declined for the reclaim"
    );
    assert_eq!(counted("graph.membership snapshots built"), 0, "the view rebuilt a membership for a build's figure");
}

/// Every line the log is handed while it is installed.
struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _level: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// A BUILD DECLINED BEFORE ANY FIGURE OF ITS SIZE EXISTS SAYS SO, NOT "0 MB"
/// (ledger L-2098). With no count of the graph's nodes kept and the reclaim
/// at work, an undeclared partition-wide build is declined before anything
/// is read for its size; its line said "(0 MB", which an operator reads as
/// a build of nothing. It says no figure of its size is kept.
#[test]
fn a_build_declined_before_any_figure_of_its_size_says_so_not_zero_megabytes() {
    let _pressure = Reclaiming::new();
    let (_dir, _store, g) = nodes("decline-line", 16);
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let was = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
    let (txn, at) = g.open_txn_at();
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let built = view.ensure_range_index_for_test("p", None);
    drop((view, hold));
    g.rollback_owned(txn);
    engram_observe::log::set_sink(was);
    assert!(built.is_none(), "the premise: the build was declined for the reclaim");
    let lines = lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let line = lines
        .iter()
        .find(|l| l.contains("did not build") && l.contains("while reclaiming"))
        .unwrap_or_else(|| panic!("no line named the declined build: {lines:?}"));
    assert!(
        line.contains("no figure of its size kept") && !line.contains("(0 MB"),
        "the declined build's line gave a size no figure was kept of: {line}"
    );
}

/// A LABEL'S MEMBERSHIP, REBUILT WITH NO COUNT OF IT KEPT, IS NAMED AT ITS
/// SIZE WHILE IT RUNS. Reserved at eight bytes a member from the count kept
/// of its label, it reserved nothing where none was kept, as at a start, and
/// was measured only once it had finished: the memory line named it at 0
/// bytes while it walked. It is measured, and its reservation grown, as it
/// walks, as the membership of every node's is.
#[test]
fn a_labels_membership_rebuilt_with_no_count_kept_is_named_at_its_size_while_it_runs() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, store, g) = written("label-rebuild", ":Item", 16);
    store.set_span_window_blocks(1);
    let (builds, reserved, measured) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let (b, r, m) = (Arc::clone(&builds), Arc::clone(&reserved), Arc::clone(&measured));
    store.set_span_window_hook(Some(Arc::new(move || {
        let now = builds_in_flight();
        b.fetch_max(now.builds, Relaxed);
        r.fetch_max(now.bytes, Relaxed);
        m.fetch_max(now.measured, Relaxed);
    })));
    let ids = g.members_ids(Some("Item")).expect("the label's membership");
    store.set_span_window_hook(None);
    assert_eq!(ids.len(), N, "every member once");
    assert!(builds.load(Relaxed) >= 1, "the label's rebuild was not among the builds in flight while it ran");
    let (reserved, measured) = (reserved.load(Relaxed), measured.load(Relaxed));
    assert!(
        measured >= 1_024 * 8,
        "the memory line named the label's rebuild at {measured} bytes while it walked {N} members"
    );
    assert!(reserved >= measured, "the label's rebuild held {measured} bytes on {reserved} reserved");
    assert!(measured <= N as u64 * 16, "the label's rebuild measured {measured} bytes for {N} ids of 8 bytes");
}

/// THE REBUILD OF THE MEMBERSHIP OF EVERY NODE WALKS KEYS, AND THE MEMORY LINE
/// NAMES IT AT ITS SIZE WHILE IT RUNS. With no count of the graph's nodes
/// kept, the rebuild reserves as it walks: between two of its windows the
/// builds in flight show it, reserved and measured, and what it measured is
/// the ids it holds, never more than twice their 8 bytes; over node records
/// of several kilobytes, as a loaded server's are, the store held a window of them
/// at a time, a megabyte or less, however many there are.
#[test]
fn the_rebuild_of_the_membership_of_every_node_holds_its_ids_and_is_named_while_it_runs() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, store, g) = nodes("rebuild", LARGE_BODY);
    store.set_span_window_blocks(4);
    let (builds, reserved, measured) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let (b, r, m) = (Arc::clone(&builds), Arc::clone(&reserved), Arc::clone(&measured));
    store.set_span_window_hook(Some(Arc::new(move || {
        let now = builds_in_flight();
        b.fetch_max(now.builds, Relaxed);
        r.fetch_max(now.bytes, Relaxed);
        m.fetch_max(now.measured, Relaxed);
    })));
    let _ = take_span_window_rows_peak();
    let (ids, trace) = engram_observe::with_trace(|| g.members_ids(None).expect("the membership of every node"));
    let peak = take_span_window_rows_peak();
    store.set_span_window_hook(None);
    assert_eq!(ids.len(), N + 1, "every node once");
    let resolved = trace.counters().get("store.scan rows resolved").copied().unwrap_or(0);
    assert!(resolved < 100, "the rebuild read every node record: a scan resolved {resolved} rows");
    assert!(builds.load(Relaxed) >= 1, "the rebuild was not among the builds in flight while it ran");
    let (reserved, measured) = (reserved.load(Relaxed), measured.load(Relaxed));
    assert!(measured > 0, "the memory line named the rebuild at 0 bytes while it ran");
    assert!(reserved >= measured, "the rebuild held {measured} bytes on {reserved} reserved");
    assert!(
        measured <= (N as u64 + 1) * 16,
        "the rebuild measured {measured} bytes for {} ids of 8 bytes",
        N + 1
    );
    assert!(peak <= (N / 4) as u64, "the rebuild's walk held {peak} of {} node rows at once", N + 1);
    assert!(
        peak * LARGE_BODY as u64 <= 1 << 20,
        "the rebuild's walk held {peak} node records of {LARGE_BODY} bytes at once, past a megabyte"
    );
}
