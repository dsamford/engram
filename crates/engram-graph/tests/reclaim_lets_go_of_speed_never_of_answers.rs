#![allow(clippy::disallowed_methods)]
//! Under memory pressure a graph gives back what it holds for speed, and
//! never an answer (ledger L-1976).
//!
//! The governor refused new statements past its high-water mark and admitted
//! them again only under its low-water mark, while nothing the engine held
//! ever fell: the block cache sat at its budget, adjacency tables and
//! memberships stayed, and declared indexes were never let go of. On the
//! benchmark machine one transient past the high-water mark left the process at
//! 19,945 of 21,800 MiB with every statement refused for as long as it ran.
//!
//! Now the server's memory reclaim takes, rung by rung, what each graph holds
//! for speed alone: undeclared indexes, property columns, adjacency tables,
//! label memberships, and declared indexes last. Each is a structure whose
//! absence is a path the engine already serves: a seek scans its label, a
//! hop walks its node's rows, a membership is read again. So every answer is
//! the same before and after; a declared index let go of is named once and
//! rebuilt, under the build budget, once there is room.
//!
//! The ceiling and the governor's verdicts are the process's, so every test
//! here sets them under one lock and puts them back.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::interp::{
    MEMORY_CEILING_REACHED, MEMORY_MAX_MB, MEMORY_NARROWED, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB,
};
use engram_graph::{
    Graph, RECLAIM_HOT_EPOCHS, RECLAIM_SMALL_FLOOR, ReclaimRung, RunError, run_stmt, set_build_reserved_hook_for_test,
};
use engram_key::{Namespace, Realm};
use engram_observe::log::{Level, LogSink};
use engram_store::Store;
use engram_store::paged::BlockCache;

/// Nodes of each label.
const ROWS: i64 = 2_000;
const CEILING_MB: u64 = 1000;

static CEILING: Mutex<()> = Mutex::new(());

/// The process's ceiling, sample and verdicts, set for one test and put back
/// when it ends.
struct Ceiling {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, u64, u64, u32),
}

impl Ceiling {
    /// A ceiling with room for every build. The structures here are all
    /// under the reclaim's small floor, which keeps them (ledger L-2055),
    /// and every one was just sought, which keeps it as hot: the rungs these
    /// tests take apart are the order of what goes, so neither is in force.
    /// `reclaim_keeps_what_hot_statements_seek.rs` holds both rules.
    fn roomy() -> Ceiling {
        let held = CEILING.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.load(Relaxed),
            MEMORY_RSS_MB.load(Relaxed),
            MEMORY_PUBLISHED_SINCE_SAMPLE.load(Relaxed),
            RECLAIM_SMALL_FLOOR.swap(0, Relaxed),
            RECLAIM_HOT_EPOCHS.swap(0, Relaxed),
        );
        MEMORY_MAX_MB.store(CEILING_MB, Relaxed);
        let c = Ceiling { _held: held, was };
        c.room();
        c
    }

    /// The governor's sample with room for every build.
    fn room(&self) {
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(0, Relaxed);
        MEMORY_RSS_MB.store(0, Relaxed);
    }

    /// The governor's sample past the low-water mark, and past 97%, where
    /// a build of 1 MiB or less is declined too (ledger L-2055): no build
    /// fits.
    fn pressed(&self) {
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(0, Relaxed);
        MEMORY_RSS_MB.store(CEILING_MB * 98 / 100, Relaxed);
    }
}

impl Drop for Ceiling {
    fn drop(&mut self) {
        MEMORY_CEILING_REACHED.store(false, Relaxed);
        MEMORY_NARROWED.store(false, Relaxed);
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        MEMORY_RSS_MB.store(self.was.1, Relaxed);
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(self.was.2, Relaxed);
        RECLAIM_SMALL_FLOOR.store(self.was.3, Relaxed);
        RECLAIM_HOT_EPOCHS.store(self.was.4, Relaxed);
    }
}

/// Every line the log is handed while it is installed.
struct Lines(Mutex<Vec<String>>);

impl LogSink for Lines {
    fn log(&self, _level: Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

fn logged<R>(f: impl FnOnce() -> R) -> (R, Vec<String>) {
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let was = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn LogSink>));
    let out = f();
    engram_observe::log::set_sink(was);
    let lines = std::mem::take(&mut *lines.0.lock().unwrap_or_else(|e| e.into_inner()));
    (out, lines)
}

fn run(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, RunError> {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), BTreeMap::new()).map(|r| r.rows)
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run(g, src).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

/// `:A` and `:B` nodes with `k` and `v`, each `:A` related to a `:B`, and a
/// declared index over `(:A).k` (with `declared_b`, over `(:B).k` too).
fn corpus(declared_b: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, &format!("UNWIND range(1, {ROWS}) AS i CREATE (:A {{k: i, v: i % 7}})-[:R]->(:B {{k: i, v: i % 5}})"));
    rows(&g, "CREATE INDEX a_k FOR (n:A) ON (n.k)");
    if declared_b {
        rows(&g, "CREATE INDEX b_k FOR (n:B) ON (n.k)");
    }
    g
}

/// The statements whose answers must not move, each with its rows sorted.
const ASKED: [&str; 6] = [
    "MATCH (n:A {k: 5}) RETURN n.k, n.v",
    "MATCH (n:A) WHERE n.k > 1990 RETURN n.k ORDER BY n.k",
    "MATCH (n:B {k: 7}) RETURN n.k, n.v",
    "MATCH (b:B) WHERE b.v >= 3 RETURN count(b)",
    "MATCH (a:A)-[:R]->(b:B) WHERE a.k < 50 RETURN a.k, b.k ORDER BY a.k",
    "MATCH (n:B) RETURN count(n)",
];

fn answers(g: &Graph) -> Vec<Vec<Vec<Value>>> {
    ASKED
        .iter()
        .map(|q| {
            let mut r = rows(g, q);
            r.sort_by_key(|row| format!("{row:?}"));
            r
        })
        .collect()
}

/// Everything warmed and asked once: a declared index, an undeclared one,
/// a property column, adjacency tables and label memberships, all held.
fn warmed(g: &Graph) -> Vec<Vec<Vec<Value>>> {
    let _ = g.warm();
    let before = answers(g);
    let m = g.memory_report();
    assert!(
        m.range_indexes >= 2 && m.prop_columns >= 1 && m.adjacency_tables >= 1 && m.memberships >= 2,
        "the fixture: every kind of structure is held: {m:?}"
    );
    before
}

/// THE RUNGS UNDER THE LAST TAKE NOTHING DECLARED. Each of the first four
/// rungs lets go of what it names, nothing else held it, and every declared
/// index stays held through all four; the answers are the same after each.
/// Only the last rung lets go of a declared index.
#[test]
fn reclaim_takes_undeclared_indexes_columns_adjacency_and_memberships_before_any_declared_index() {
    let ceiling = Ceiling::roomy();
    let g = corpus(false);
    let before = warmed(&g);
    let held = g.reclaimable();
    for rung in ReclaimRung::LADDER {
        assert!(held.at(rung) > 0, "the graph holds nothing it says may be taken at {rung:?}: {held:?}");
    }
    for rung in &ReclaimRung::LADDER[..4] {
        let declared = g.reclaimable().declared_index;
        let r = g.reclaim(*rung, u64::MAX);
        assert!(
            r.freed > 0 && r.alone > 0 && r.structures > 0,
            "{rung:?} let go of nothing nothing else held: {r:?}"
        );
        let after = g.reclaimable();
        assert_eq!(after.at(*rung), 0, "{rung:?} left some of what it names held: {after:?}");
        assert_eq!(after.declared_index, declared, "{rung:?} took a declared index");
        assert!(after.declared_index > 0, "the declared index is gone before the last rung");
        if *rung == ReclaimRung::Memberships {
            assert_eq!(g.memory_report().memberships, 1, "the all-nodes view is kept");
        }
        assert_eq!(answers(&g), before, "an answer moved once {rung:?} was let go of");
    }
    let r = g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX);
    assert!(r.alone > 0 && r.structures == 1, "the last rung let go of the declared index: {r:?}");
    assert_eq!(g.reclaimable().declared_index, 0);
    assert_eq!(answers(&g), before, "an answer moved once the declared index was let go of");
    drop(ceiling);
}

/// A DECLARED INDEX LET GO OF IS NAMED, ONCE, AND ITS SEEKS SCAN. Under
/// pressure no build fits, so the seek finds no index and scans, with the
/// same rows; letting the same index go a second time names nothing more.
#[test]
fn a_declared_index_let_go_under_pressure_is_named_once_and_its_seeks_answer_alike() {
    let ceiling = Ceiling::roomy();
    let g = corpus(false);
    let before = warmed(&g);
    ceiling.pressed();
    let (r, lines) = logged(|| g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX));
    assert_eq!(r.structures, 1, "the declared index was let go of: {r:?}");
    let named: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("let go of the range index over (:A).k") && l.contains("under memory pressure"))
        .collect();
    assert_eq!(named.len(), 1, "a declared index let go of under pressure is named, once: {lines:?}");
    assert!(
        g.index_probe_eq_scoped("k", &Value::Int(5), None, Some("A")).expect("a seek").is_none(),
        "under pressure the seek built the index it let go of"
    );
    assert_eq!(answers(&g), before, "the seeks of an index let go of answer otherwise");
    // Built again with room, and let go of again under pressure: the line
    // is not said again.
    ceiling.room();
    assert!(g.index_probe_eq_scoped("k", &Value::Int(5), None, Some("A")).expect("a seek").is_some());
    ceiling.pressed();
    let (r, lines) = logged(|| g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX));
    assert_eq!(r.structures, 1, "let go of again: {r:?}");
    assert!(
        !lines.iter().any(|l| l.contains("let go of the range index over (:A).k")),
        "a declared index let go of twice is named twice: {lines:?}"
    );
    drop(ceiling);
}

/// A DECLARED INDEX LET GO OF IS REBUILT ONCE THERE IS ROOM, AND NOT
/// BEFORE. The restore asks each one's build of the build budget: under
/// pressure it declines and the index stays let go of; with room it is
/// built, its seeks are served by it again, and the answers are the same.
#[test]
fn a_declared_index_let_go_is_rebuilt_once_there_is_room_and_not_before() {
    let ceiling = Ceiling::roomy();
    let g = corpus(true);
    let before = warmed(&g);
    ceiling.pressed();
    let r = g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX);
    assert_eq!(r.structures, 2, "both declared indexes were let go of: {r:?}");
    assert_eq!(g.declared_let_go(), 2);
    assert_eq!(g.restore_declared_let_go(), 0, "a declared index was rebuilt with no room for it");
    assert_eq!(g.declared_let_go(), 2, "the restore forgot an index it did not rebuild");
    assert_eq!(answers(&g), before);
    ceiling.room();
    assert_eq!(g.restore_declared_let_go(), 2, "with room, the declared indexes let go of are rebuilt");
    assert_eq!(g.declared_let_go(), 0);
    for label in ["A", "B"] {
        assert!(
            g.index_probe_eq_scoped("k", &Value::Int(5), None, Some(label)).expect("a seek").is_some(),
            "the index over (:{label}).k does not serve its seek once rebuilt"
        );
    }
    assert_eq!(answers(&g), before);
    // One a seek rebuilt meanwhile is not rebuilt again: it drops out.
    ceiling.pressed();
    let _ = g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX);
    ceiling.room();
    assert!(g.index_probe_eq_scoped("k", &Value::Int(5), None, Some("A")).expect("a seek").is_some());
    assert_eq!(g.restore_declared_let_go(), 1, "the index a seek rebuilt was rebuilt again");
    assert_eq!(g.declared_let_go(), 0);
    drop(ceiling);
}

/// A temp dir that removes itself; unique by pid and a process-local count.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::AtomicU64;
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-reclaim-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The paged directory, opened.
fn open_paged(dir: &Path) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir(dir, 4 << 20).expect("open the paged directory")
}

/// `corpus(true)`'s graph in a paged directory, settled — sealed and
/// spilled, nothing of it in the tail — and warmed, with each declared
/// index's label-scoped sidecar written as an idle server's settled tick
/// writes it.
fn persisted(dir: &Path) {
    let (store, cache) = open_paged(dir);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    rows(&g, &format!("UNWIND range(1, {ROWS}) AS i CREATE (:A {{k: i, v: i % 7}})-[:R]->(:B {{k: i, v: i % 5}})"));
    rows(&g, "CREATE INDEX a_k FOR (n:A) ON (n.k)");
    rows(&g, "CREATE INDEX b_k FOR (n:B) ON (n.k)");
    store.seal();
    store.spill_sealed_into_reporting(dir, &cache).expect("spill");
    let _ = g.warm();
    assert_eq!(g.persist_indexes_behind(dir).expect("persist"), 2, "the fixture: both sidecars written");
}

/// What `traced` counted of `event`.
fn count_of(t: &BTreeMap<String, u64>, event: &str) -> u64 {
    t.get(event).copied().unwrap_or(0)
}

/// THE LAST RUNG TAKES A DECLARED INDEX ADOPTED FROM ITS SIDECAR (ledger
/// L-1976's review). A graph that has committed nothing since it opened —
/// A loaded server's read-only shadow after any restart, any tenant idle since its
/// boot — serves each declared index from the copy the store loaded from
/// its sidecar, and its slot shares that copy with the store's map. The
/// slot was never alone, so the reclaim counted it under no rung and its
/// last rung let go of nothing: on a loaded server's shape every declared index
/// stayed held while the reclaim said nothing was left. Now the rung lets
/// go of the store's copy with the slot, the index goes, and every answer
/// is the same; once there is room it is built again.
#[test]
fn a_declared_index_adopted_from_its_sidecar_is_let_go_of_at_the_last_rung() {
    let ceiling = Ceiling::roomy();
    let dir = TmpDir::new("adopted");
    persisted(&dir.0);
    let (store, _cache) = open_paged(&dir.0);
    let g = Graph::new(store, Realm(1), Namespace(1));
    let (_, warm) = engram_observe::with_trace(|| g.warm());
    assert_eq!(
        count_of(warm.counters(), "graph.range index served from disk, scoped to its label"),
        2,
        "the premise: the warm adopted both declared indexes from their sidecars: {:?}",
        warm.counters()
    );
    let before = answers(&g);
    let held = g.memory_report();
    assert_eq!(held.range_indexes, 2, "the premise: both adopted indexes are held: {held:?}");
    let r = g.reclaimable();
    assert!(
        r.declared_index >= held.range_index_bytes as u64,
        "the adopted declared indexes are counted under no rung: {r:?}, {held:?}"
    );
    // Under pressure no build fits, and a seek does not take the store's
    // copy back: it is let go of with the slot, so the seek scans.
    ceiling.pressed();
    let taken = g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX);
    assert_eq!(taken.structures, 2, "the last rung let go of the adopted declared indexes: {taken:?}");
    assert!(taken.alone >= held.range_index_bytes as u64, "letting them go freed nothing: {taken:?}");
    assert_eq!(g.memory_report().range_indexes, 0, "an adopted declared index is still held");
    assert_eq!(g.reclaimable().declared_index, 0);
    assert!(
        g.index_probe_eq_scoped("k", &Value::Int(5), None, Some("A")).expect("a seek").is_none(),
        "the store's copy of an index let go of was served again"
    );
    assert_eq!(answers(&g), before, "an answer moved once the adopted declared indexes were let go of");
    ceiling.room();
    assert_eq!(g.restore_declared_let_go(), 2, "with room, the declared indexes let go of are rebuilt");
    assert_eq!(answers(&g), before, "an answer moved once the declared indexes were rebuilt");
    drop(ceiling);
}

/// THE COPIES NO SLOT HOLDS GO AT THE UNDECLARED RUNG. A graph opened and
/// never warmed holds its sidecars' indexes in the store's map alone: they
/// serve no seek until one adopts them, and they were in no figure the
/// reclaim counted, so a graph holding nothing else was never asked for
/// them. They are counted with the undeclared indexes now, and let go of
/// there; the files stay.
#[test]
fn the_sidecar_copies_no_slot_holds_are_counted_and_let_go_of_at_the_undeclared_rung() {
    let ceiling = Ceiling::roomy();
    let dir = TmpDir::new("unheld");
    persisted(&dir.0);
    let (store, _cache) = open_paged(&dir.0);
    let g = Graph::new(store, Realm(1), Namespace(1));
    let r = g.reclaimable();
    assert!(r.undeclared_index > 0, "the store's copies no slot holds are counted under no rung: {r:?}");
    let taken = g.reclaim(ReclaimRung::UndeclaredIndexes, u64::MAX);
    assert_eq!(taken.structures, 2, "the undeclared rung let go of both copies: {taken:?}");
    assert!(taken.alone >= r.undeclared_index, "letting them go freed less than was counted: {taken:?}, {r:?}");
    assert_eq!(g.reclaimable().undeclared_index, 0);
    assert_eq!(scoped_sidecars(&dir.0), 2, "a sidecar file went with its copy");
    // A seek builds what the copy would have served, and answers alike.
    let (_, built) = engram_observe::with_trace(|| {
        assert!(g.index_probe_eq_scoped("k", &Value::Int(5), None, Some("A")).expect("a seek").is_some());
    });
    assert_eq!(
        count_of(built.counters(), "graph.range index served from disk, scoped to its label"),
        0,
        "a copy let go of was served"
    );
    drop(ceiling);
}

/// The label-scoped range-index sidecars of realm 1 namespace 1 in `dir`.
fn scoped_sidecars(dir: &Path) -> usize {
    engram_store::scoped_index_sidecars(dir, Realm(1), Namespace(1)).len()
}

/// A SLOT BEING BUILT IS NEVER TAKEN: what its build publishes would go into
/// a slot the cache no longer holds. Asked mid-build, the reclaim lets go of
/// the other declared index and leaves the one being built, which publishes.
#[test]
fn reclaim_never_takes_a_slot_being_built() {
    let ceiling = Ceiling::roomy();
    let g = corpus(true);
    let _ = warmed(&g);
    // Every look at a moved clock rebuilds, under the slot's build guard.
    g.set_incremental_caches(false);
    rows(&g, "CREATE (:C {k: 1})");
    let taken = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&taken);
    let g = Arc::new(g);
    let inner = Arc::clone(&g);
    set_build_reserved_hook_for_test(Some(Box::new(move || {
        *seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(inner.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX));
    })));
    assert!(
        g.index_probe_eq_scoped("k", &Value::Int(5), None, Some("B")).expect("a seek").is_some(),
        "the rebuilt index serves its seek"
    );
    set_build_reserved_hook_for_test(None);
    let r = taken.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the reclaim ran inside the build");
    assert_eq!(r.structures, 1, "the reclaim took a slot being built, or nothing: {r:?}");
    assert_eq!(g.memory_report().range_indexes, 1, "the index being built was let go of under its build");
    assert!(g.reclaimable().declared_index > 0, "the index built is held");
    drop(ceiling);
}

/// NARROWED ADMISSION ADMITS ONE STATEMENT A REALM, AND ONE ADMITTED
/// FINISHES. A write admitted while the governor admits one statement per
/// realm runs to its end when the governor goes back to refusing
/// mid-statement: every row lands and it answers, never told to retry after
/// its writes took effect (L-1947). Meanwhile a second statement of its
/// realm is refused at the door, before it can write anything.
#[test]
fn a_write_admitted_while_narrowed_finishes_when_refusal_returns() {
    let ceiling = Ceiling::roomy();
    let g = Arc::new(corpus(false));
    MEMORY_NARROWED.store(true, Relaxed);
    let second = Arc::new(Mutex::new(None));
    let (seen, other) = (Arc::clone(&second), Arc::clone(&g));
    set_build_reserved_hook_for_test(Some(Box::new(move || {
        // The first statement is in flight: a second of its realm, from
        // another session's thread, is refused while admission is narrowed.
        let r = std::thread::spawn(move || run(&other, "RETURN 1 AS n")).join().expect("the second statement");
        *seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
        // And the governor goes back to refusing every statement.
        MEMORY_NARROWED.store(false, Relaxed);
        MEMORY_CEILING_REACHED.store(true, Relaxed);
    })));
    let first = run(
        &g,
        "UNWIND range(1, 100) AS i CREATE (:W {i: i}) WITH count(*) AS made MATCH (n:A {k: 5}) RETURN made, n.k",
    );
    set_build_reserved_hook_for_test(None);
    MEMORY_CEILING_REACHED.store(false, Relaxed);
    let second = second.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the build's hook ran");
    assert!(
        matches!(second, Err(RunError::MemoryPressure { .. })),
        "a second statement of the realm was admitted while admission was narrowed: {second:?}"
    );
    assert_eq!(
        first.expect("the statement admitted while narrowed finishes"),
        vec![vec![Value::Int(100), Value::Int(5)]]
    );
    assert_eq!(rows(&g, "MATCH (w:W) RETURN count(w)"), vec![vec![Value::Int(100)]], "every row landed");
    drop(ceiling);
}

/// A STATEMENT RUN INSIDE AN ADMITTED ONE IS NEVER REFUSED FOR MEMORY. The
/// statement `engram.snapshot.run` runs is part of the statement that called
/// it, already admitted: refused at its own door, the outer statement failed
/// part-way, after whatever it had done. Admission narrowed to one statement
/// per realm counts the outer one in flight, and the inner one, of the same
/// realm, would otherwise be its realm's second.
#[test]
fn a_statement_run_inside_an_admitted_one_is_never_refused_for_memory() {
    let ceiling = Ceiling::roomy();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_wall_ms(1_000_000);
    rows(&g, "UNWIND range(1, 40) AS i CREATE (:P {k: i})");
    let pinned = rows(&g, "CALL engram.snapshot.pin('p', 3600) YIELD bookmark RETURN bookmark");
    let Value::Str(bookmark) = &pinned[0][0] else {
        panic!("a bookmark: {pinned:?}")
    };
    MEMORY_NARROWED.store(true, Relaxed);
    let answered = run(
        &g,
        &format!(
            "CALL engram.snapshot.run('{bookmark}', 'MATCH (p:P) RETURN count(p) AS n') YIELD value RETURN value.n"
        ),
    );
    MEMORY_NARROWED.store(false, Relaxed);
    assert_eq!(
        answered.expect("a statement admitted while narrowed was refused the statement it runs inside it"),
        vec![vec![Value::Int(40)]]
    );
    drop(ceiling);
}
