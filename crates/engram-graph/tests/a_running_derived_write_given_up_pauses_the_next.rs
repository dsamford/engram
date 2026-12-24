// Real threads: a write of the graph's lands while its sidecar is written.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A running write of a graph's derived sidecar that a write of the graph
//! gives up pauses the graph's next running write (ledger L-2618): five
//! seconds after the first one given up, twice as long after each one given
//! up after it, up to thirty minutes. A file written ends the pause; a sealed
//! set that moves does not. A stop does not wait for the pause. One running
//! write at a time is begun for a directory, and asked for only by a graph
//! with a file to write.
//!
//! The graph's store is paged, its sidecar written in chunks of 64 bytes, and
//! the store's write pacer lands a write of the graph's (a node of a label no
//! base describes, so every base stays current) as the first chunk of a
//! running write is written: the write is given up. The clock is the
//! caller's monotonic seconds, given to each try.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use engram_cypher::parse_statement;
use engram_graph::{Dir, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Counters = BTreeMap<String, u64>;

const GIVEN_UP: &str = "graph.derived sidecar deferred: a write of this graph landed mid-write";
const PAUSED: &str = "graph.derived sidecar running write paused after one was given up";
const WAITED: &str = "graph.derived sidecar running write waited for another graph's";
const SKIPPED: &str = "graph.derived sidecar skipped: the sealed set has not moved";

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::AtomicU64;
        static N: AtomicU64 = AtomicU64::new(0);
        let mut p = std::env::temp_dir();
        p.push(format!("engram-pause-{}-{}-{}", tag, std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn stmt(g: &Graph, src: &str) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    match r {
        Ok(_) => g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}")),
        Err(e) => {
            g.rollback_owned(txn);
            panic!("run {src}: {e:?}");
        }
    }
}

fn count(c: &Counters, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// `:P` nodes, `:R` from the first to each, and the graph's bases warm.
fn bases(g: &Graph) {
    g.set_degree_table_after(0);
    for i in 0..24i64 {
        stmt(g, &format!("CREATE (:P {{id: {i}}})"));
    }
    for i in 1..24i64 {
        stmt(g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
    let _ = g.members(Some("P")).expect("members P");
    for i in 0..32u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &None);
    }
}

/// A graph with bases on a paged store in `dir`, written in chunks of 64
/// bytes, and the switch of the write that gives its running writes up: set,
/// the next chunk written lands a node of the graph's, `:Q` with an id of its
/// own, and clears it.
struct Fixture {
    store: Store,
    g: Arc<Graph>,
    land: Arc<AtomicBool>,
    /// The paged store's block cache, held as long as the fixture.
    _cache: Box<dyn std::any::Any>,
}

fn fixture(dir: &std::path::Path) -> Fixture {
    let store = Store::new();
    let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    bases(&g);
    store.seal();
    let cache = store.into_paged(dir, 8 << 20).expect("into_paged");
    store.set_background_sync_bytes(64);
    let land = Arc::new(AtomicBool::new(false));
    let next_id = Arc::new(AtomicI64::new(1_000));
    let (l, writer) = (Arc::clone(&land), Arc::clone(&g));
    store.set_write_pacer(Some(Arc::new(move |_: u64| {
        if l.swap(false, Ordering::SeqCst) {
            stmt(&writer, &format!("CREATE (:Q {{id: {}}})", next_id.fetch_add(1, Ordering::Relaxed)));
        }
    })));
    Fixture { store, g, land, _cache: Box::new(cache) }
}

impl Fixture {
    /// A running write at `now`, a write of the graph's landing as it writes
    /// where `give_up`: whether a file was written, and what it counted. The
    /// graph's rows are sealed first, so that none is in the tail of a store
    /// with no log, where a running write declines.
    fn running(&self, dir: &std::path::Path, now: u64, give_up: bool) -> (bool, Counters) {
        self.store.seal();
        self.land.store(give_up, Ordering::SeqCst);
        let (wrote, tr) = engram_observe::with_trace(|| self.g.persist_derived_now(dir, now));
        self.land.store(false, Ordering::SeqCst);
        (wrote, tr.counters().clone())
    }
}

/// THE PAUSE DOUBLES. Given up at 0, the next running write waits five
/// seconds: one at 1 is not begun, and counted. Given up at 5, ten; at 15,
/// twenty. (Its bound, thirty minutes, is the pause rule's unit test's.)
#[test]
fn a_running_write_given_up_waits_and_the_wait_doubles() {
    let dir = TmpDir::new("doubles");
    let f = fixture(dir.path());
    let paused_before = engram_graph::counters::DERIVED_SIDECAR_WRITES_PAUSED.load(Ordering::Relaxed);
    let (wrote, c) = f.running(dir.path(), 0, true);
    assert!(!wrote && count(&c, GIVEN_UP) == 1, "setup: the first running write was not given up: {c:?}");
    assert_eq!(f.g.derived_write_paused_for(0), 5, "the pause after the first given up");
    let (wrote, c) = f.running(dir.path(), 1, false);
    assert!(!wrote, "a running write began inside the pause: {c:?}");
    assert_eq!(count(&c, PAUSED), 1, "the try inside the pause was not counted paused: {c:?}");
    assert_eq!(count(&c, GIVEN_UP), 0, "the try inside the pause began a write: {c:?}");
    assert!(
        engram_graph::counters::DERIVED_SIDECAR_WRITES_PAUSED.load(Ordering::Relaxed) > paused_before,
        "engram_derived_sidecar_writes_paused_total did not move"
    );
    for (now, want) in [(5u64, 10u64), (15, 20)] {
        let (wrote, c) = f.running(dir.path(), now, true);
        assert!(!wrote && count(&c, GIVEN_UP) == 1, "setup: the running write at {now} was not given up: {c:?}");
        assert_eq!(f.g.derived_write_paused_for(now), want, "the pause after the running write given up at {now}");
    }
    assert_eq!(f.g.derived_write_paused_for(35), 0, "the pause stood past its end");
}

/// A FILE WRITTEN ENDS THE PAUSE. Given up at 0; at 5 the running write is
/// written, and a running write at 6 is not paused.
#[test]
fn a_file_written_ends_the_pause() {
    let dir = TmpDir::new("written");
    let f = fixture(dir.path());
    let (wrote, c) = f.running(dir.path(), 0, true);
    assert!(!wrote && count(&c, GIVEN_UP) == 1, "setup: the first running write was not given up: {c:?}");
    let (wrote, c) = f.running(dir.path(), 5, false);
    assert!(wrote, "setup: the running write after the pause wrote no file: {c:?}");
    assert_eq!(f.g.derived_write_paused_for(6), 0, "a file written did not end the pause");
    let (_, c) = f.running(dir.path(), 6, false);
    assert_eq!(count(&c, PAUSED), 0, "a running write after a file written was paused: {c:?}");
}

/// A MOVED SEALED SET DOES NOT END THE PAUSE. Given up at 0; the graph's rows
/// are sealed, its set moved, and a running write at 2 is paused still.
#[test]
fn a_moved_sealed_set_does_not_end_the_pause() {
    let dir = TmpDir::new("moved");
    let f = fixture(dir.path());
    let (wrote, c) = f.running(dir.path(), 0, true);
    assert!(!wrote && count(&c, GIVEN_UP) == 1, "setup: the first running write was not given up: {c:?}");
    let set_before = f.g.derived_set_id();
    stmt(&f.g, "CREATE (:Q {id: 1})");
    f.store.seal();
    assert_ne!(f.g.derived_set_id(), set_before, "setup: the graph's sealed set did not move");
    let (wrote, c) = f.running(dir.path(), 2, false);
    assert!(!wrote, "a running write began inside the pause, its sealed set moved: {c:?}");
    assert_eq!(count(&c, PAUSED), 1, "a moved sealed set ended the pause: {c:?}");
    assert_eq!(f.g.derived_write_paused_for(2), 5, "a moved sealed set changed the pause");
}

/// A STOP DOES NOT WAIT FOR THE PAUSE, and its file ends it.
#[test]
fn a_stop_does_not_wait_for_the_pause() {
    let dir = TmpDir::new("stop");
    let f = fixture(dir.path());
    let (wrote, c) = f.running(dir.path(), 0, true);
    assert!(!wrote && count(&c, GIVEN_UP) == 1, "setup: the first running write was not given up: {c:?}");
    assert_eq!(f.g.derived_write_paused_for(1), 5, "setup: no pause after the running write given up");
    f.store.seal();
    assert!(f.g.persist_derived_at_stop(dir.path(), 1), "a stop inside the pause wrote no file");
    assert_eq!(f.g.derived_write_paused_for(1), 0, "the stop's file did not end the pause");
}

/// ONE RUNNING WRITE AT A TIME FOR A DIRECTORY. While one graph's running
/// write writes, another graph's of the same store and directory is not
/// begun, and counted; once the first is written, the second is.
#[test]
fn one_running_write_at_a_time_is_begun_for_a_directory() {
    let dir = TmpDir::new("one");
    let store = Store::new();
    let first = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    let second = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(2)));
    bases(&first);
    bases(&second);
    store.seal();
    let _cache = store.into_paged(dir.path(), 8 << 20).expect("into_paged");
    store.set_background_sync_bytes(64);
    let asked = Arc::new(AtomicBool::new(false));
    let beside: Arc<std::sync::Mutex<Option<(bool, Counters)>>> = Arc::new(std::sync::Mutex::new(None));
    let (a, b, other, path) = (Arc::clone(&asked), Arc::clone(&beside), Arc::clone(&second), dir.path().to_path_buf());
    store.set_write_pacer(Some(Arc::new(move |_: u64| {
        if !a.swap(true, Ordering::SeqCst) {
            let (wrote, tr) = engram_observe::with_trace(|| other.persist_derived_now(&path, 0));
            *b.lock().unwrap_or_else(|e| e.into_inner()) = Some((wrote, tr.counters().clone()));
        }
    })));
    let wrote_first = first.persist_derived_now(dir.path(), 0);
    store.set_write_pacer(None);
    assert!(wrote_first, "setup: the first graph's running write wrote no file");
    let (wrote, c) = beside
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .unwrap_or_else(|| panic!("setup: the first graph's write paced nothing"));
    assert!(!wrote, "the second graph's running write was begun beside the first's: {c:?}");
    assert_eq!(count(&c, WAITED), 1, "the second graph's running write was not counted waiting: {c:?}");
    assert!(second.persist_derived_now(dir.path(), 0), "the second graph's running write after the first's wrote no file");
}

/// A GRAPH WITH NOTHING TO WRITE DOES NOT WAIT FOR ANOTHER GRAPH'S RUNNING
/// WRITE. Its checks find its file current before it asks for the
/// directory, so it neither waits nor holds the directory from a graph with
/// a file to write. While one graph's running write writes, another graph
/// of the same store and directory, its file just written, is asked: it
/// skips, and is not counted waiting.
#[test]
fn a_graph_with_nothing_to_write_does_not_wait_for_another_graphs_running_write() {
    let dir = TmpDir::new("idle");
    let store = Store::new();
    let first = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    let second = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(2)));
    bases(&first);
    bases(&second);
    store.seal();
    let _cache = store.into_paged(dir.path(), 8 << 20).expect("into_paged");
    store.set_background_sync_bytes(64);
    assert!(second.persist_derived_now(dir.path(), 0), "setup: the second graph's file was not written");
    let asked = Arc::new(AtomicBool::new(false));
    let beside: Arc<std::sync::Mutex<Option<(bool, Counters)>>> = Arc::new(std::sync::Mutex::new(None));
    let (a, b, other, path) = (Arc::clone(&asked), Arc::clone(&beside), Arc::clone(&second), dir.path().to_path_buf());
    store.set_write_pacer(Some(Arc::new(move |_: u64| {
        if !a.swap(true, Ordering::SeqCst) {
            let (wrote, tr) = engram_observe::with_trace(|| other.persist_derived_now(&path, 0));
            *b.lock().unwrap_or_else(|e| e.into_inner()) = Some((wrote, tr.counters().clone()));
        }
    })));
    let wrote_first = first.persist_derived_now(dir.path(), 0);
    store.set_write_pacer(None);
    assert!(wrote_first, "setup: the first graph's running write wrote no file");
    let (wrote, c) = beside
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .unwrap_or_else(|| panic!("setup: the first graph's write paced nothing"));
    assert!(!wrote, "setup: the second graph's current file was written again: {c:?}");
    assert_eq!(
        count(&c, WAITED),
        0,
        "a graph with nothing to write waited for another graph's running write: {c:?}"
    );
    assert_eq!(count(&c, SKIPPED), 1, "the second graph's checks did not find its file current: {c:?}");
}
