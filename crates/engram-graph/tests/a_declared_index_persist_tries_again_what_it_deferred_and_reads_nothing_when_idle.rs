#![allow(clippy::disallowed_methods)]
//! The settled tick's persist of declared range indexes (ledger L-1958)
//! tries again what it deferred, and an idle graph's tick reads nothing.
//!
//! The persist reads its files' headers once for each sealed set, commit and
//! count of built declared indexes of its graph's, so an idle store reads
//! nothing tick after tick. It recorded that look before it wrote anything:
//! a pair whose build was declined for room under the memory ceiling, or
//! whose write failed, ended the pass with the three figures where they were,
//! and every later tick of an idle store found them unmoved and wrote
//! nothing, for the life of the process. Now a pass that deferred a pair for
//! room looks again at that pair once room may have appeared — a build ended,
//! an index was let go of, or the governor's sample moved — and one cut short
//! by a failed write looks again at the next tick.
//!
//! And a declared label or property never minted kept the declared keys
//! incomplete, so every tick read the token dictionary again for each such
//! name, for every graph, before it found its look unmoved. A name is read
//! again now only once the graph has minted a name since.
//!
//! A pass cut short by a read its maintenance view refused records no look
//! however the look that read across the refusal ended (ledger L-1985), and
//! a build that does not fit moves no room, so no graph's next look tries
//! its deferred builds again (ledger L-1995).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::parse_any;
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::paged::BlockCache;

#[path = "support/governor_sample.rs"]
mod governor_sample;

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));

static CEILING: Mutex<()> = Mutex::new(());

/// A temp dir that removes itself; unique by pid + a process-local counter.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-persist-again-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(g: &Graph, q: &str) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}"));
}

/// The paged directory opened with its WAL, as a server opens it.
fn open(dir: &Path) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("open the paged directory")
}

/// What a server's tick does before it persists: the tail sealed, spilled to
/// a file, and the log checkpointed behind it.
fn settle(store: &Store, dir: &Path, cache: &Arc<BlockCache>) {
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint");
    }
}

const DEFERRED: &str = "graph.range index sidecar deferred: its build did not fit under the memory ceiling";
const LOOKED_AGAIN: &str = "graph.range index sidecars looked at again: room may have appeared for a deferred build";
const CUT_SHORT: &str = "graph.range index sidecars' pass cut short: a read under its view was refused";

/// One ask of `g`'s settled persist: what it answered, and what it counted.
fn ask(g: &Graph, dir: &Path) -> (std::io::Result<usize>, BTreeMap<String, u64>) {
    engram_observe::with_counters(|| g.persist_indexes_behind(dir))
}

fn count(counters: &BTreeMap<String, u64>, name: &str) -> u64 {
    counters.get(name).copied().unwrap_or(0)
}

/// The label-scoped range-index sidecars of `MINE` in `dir`.
fn scoped_files(dir: &Path) -> usize {
    engram_store::scoped_index_sidecars(dir, MINE.0, MINE.1).len()
}

/// A graph with one declared index over 500 `:Item`s, settled: nothing of
/// it in the tail.
fn declared(dir: &Path) -> (Store, Arc<BlockCache>, Graph) {
    let (store, cache) = open(dir);
    let g = Graph::new(store.clone(), MINE.0, MINE.1);
    run(&g, "CREATE INDEX item_code FOR (n:Item) ON (n.code)");
    run(&g, "UNWIND range(1, 500) AS i CREATE (:Item {code: i})");
    settle(&store, dir, &cache);
    (store, cache, g)
}

/// The process's ceiling and sampled memory, set for one test and put back.
struct Ceiling {
    /// The governor's figures, put back before the lock is let go of: fields
    /// drop in their order, so this one is first (ledger L-2017).
    _taken: governor_sample::Taken,
    _held: std::sync::MutexGuard<'static, ()>,
    was: u64,
}

impl Ceiling {
    fn set(ceiling_mb: u64, sampled_mb: u64) -> Ceiling {
        let held = CEILING.lock().unwrap_or_else(|e| e.into_inner());
        let taken = governor_sample::Taken::now();
        let was = MEMORY_MAX_MB.load(Relaxed);
        MEMORY_MAX_MB.store(ceiling_mb, Relaxed);
        governor_sample::sample(sampled_mb, 0);
        Ceiling { _taken: taken, _held: held, was }
    }

    /// A sample of `mb`, taken as the governor takes one.
    fn sampled(&self, mb: u64) {
        governor_sample::sample(mb, 0);
    }
}

impl Drop for Ceiling {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was, Relaxed);
    }
}

/// A declared index whose build the persist declined for room is written by
/// a later look once room appears, with nothing written to the store
/// between the two.
#[test]
fn a_declared_index_whose_persist_build_was_declined_is_written_once_room_appears_without_a_write() {
    let dir = TmpDir::new("declined");
    let ceiling = Ceiling::set(100, 99);
    let (_store, _cache, g) = declared(dir.path());
    assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 0, "the premise: no room for the build");
    assert_eq!(scoped_files(dir.path()), 0, "the premise: nothing written");
    // The same tick's figures again: nothing has room, nothing is written.
    assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 0);
    // Memory falls, with nothing written to the store.
    ceiling.sampled(10);
    assert_eq!(
        g.persist_indexes_behind(dir.path()).expect("persist"),
        1,
        "the declared index the persist deferred for room was never tried again, room or no room: on an idle store \
         nothing moves the look the pass recorded"
    );
    assert_eq!(scoped_files(dir.path()), 1);
    drop(ceiling);
}

/// A pass whose write failed is tried again at the next look.
#[test]
fn a_declared_index_whose_sidecar_write_failed_is_written_at_the_next_look() {
    let dir = TmpDir::new("failed");
    let ceiling = Ceiling::set(0, 0);
    let (_store, _cache, g) = declared(dir.path());
    // Built first, so the pass that fails builds nothing: its look's figures
    // are the next look's.
    assert!(
        g.index_probe_eq_scoped("code", &engram_cypher::Value::Int(7), None, Some("Item"))
            .expect("a seek")
            .is_some(),
        "the premise: the declared index is built"
    );
    // A file where the directory should be: the write fails.
    let target = dir.path().join("sidecars");
    std::fs::write(&target, b"not a directory").expect("a file in the way");
    assert!(g.persist_indexes_behind(&target).is_err(), "the premise: the write fails");
    std::fs::remove_file(&target).expect("out of the way");
    std::fs::create_dir_all(&target).expect("the directory");
    assert_eq!(
        g.persist_indexes_behind(&target).expect("persist"),
        1,
        "a pass cut short by a failed write was never tried again: its look was recorded before it wrote"
    );
    drop(ceiling);
}

/// A declared label never minted costs an idle graph's later looks no read
/// of the store.
#[test]
fn an_idle_graph_with_a_declared_label_never_minted_reads_nothing_at_a_later_look() {
    let dir = TmpDir::new("idle");
    let ceiling = Ceiling::set(0, 0);
    let (store, cache, g) = declared(dir.path());
    run(&g, "CREATE INDEX ghost_code FOR (n:Ghost) ON (n.code)");
    run(&g, "CREATE INDEX item_spectre FOR (n:Item) ON (n.spectre)");
    settle(&store, dir.path(), &cache);
    assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 1, "the premise: the declared index written");
    let (written, trace) = engram_observe::with_trace(|| g.persist_indexes_behind(dir.path()).expect("persist"));
    assert_eq!(written, 0, "nothing moved, and nothing was written");
    let reads = trace.counters().get("store.gets").copied().unwrap_or(0);
    assert_eq!(
        reads, 0,
        "an idle graph's look read the store {reads} time(s): a declared label and a declared property never \
         minted are read again from the token dictionary at every tick"
    );
    drop(ceiling);
}

/// A range index the store loaded at its open from a sidecar no start can
/// adopt — written over segments a full compaction has since merged with a
/// write of its graph's above its stamp (ledger L-2225) — is let go of by a
/// graph that never commits. It was let go of only after the graph's
/// first commit, so on a store served read-only, a loaded server's shape, every
/// such file stayed in memory for the life of the process beside the index
/// the graph built in its place, and the memory line named none of it. A
/// file a start can still adopt stays.
#[test]
fn a_loaded_sidecar_no_start_can_adopt_is_let_go_of_by_a_graph_that_never_commits() {
    const THEIRS: (Realm, Namespace) = (Realm(2), Namespace(1));
    let dir = TmpDir::new("unadoptable");
    let ceiling = Ceiling::set(0, 0);
    {
        let (store, cache, mine) = declared(dir.path());
        let theirs = Graph::new(store.clone(), THEIRS.0, THEIRS.1);
        run(&theirs, "CREATE INDEX item_code FOR (n:Item) ON (n.code)");
        run(&theirs, "UNWIND range(1, 50) AS i CREATE (:Item {code: i})");
        settle(&store, dir.path(), &cache);
        assert_eq!(mine.persist_indexes_behind(dir.path()).expect("persist"), 1, "the premise: our file written");
        // Our graph's sealed set moves past our file, and a full compaction
        // merges the segments it names with that write; theirs is written
        // over the set the compaction left.
        run(&mine, "CREATE (:Item {code: 0})");
        settle(&store, dir.path(), &cache);
        store.compact_paged_to_dir(dir.path(), &cache).expect("the full compaction");
        assert_eq!(theirs.persist_indexes_behind(dir.path()).expect("persist"), 1, "the premise: theirs written");
    }
    let (store, _cache) = open(dir.path());
    let (mine, theirs) = (Graph::new(store.clone(), MINE.0, MINE.1), Graph::new(store.clone(), THEIRS.0, THEIRS.1));
    let loaded = |g: &Graph, at: (Realm, Namespace)| {
        let (Some(label), Some(prop)) = (g.label_token_peek("Item"), g.prop_token_peek("code")) else {
            return false;
        };
        store.persisted_scoped_index_with_set(at.0, at.1, label, prop).is_some()
    };
    assert!(loaded(&mine, MINE) && loaded(&theirs, THEIRS), "the premise: the open loaded both files");
    mine.let_go_of_persisted_indexes_past_adoption();
    theirs.let_go_of_persisted_indexes_past_adoption();
    assert!(
        !loaded(&mine, MINE),
        "a sidecar over segments a full compaction merged past its stamp, which no start can adopt, is held in \
         memory by a graph that never commits"
    );
    assert!(loaded(&theirs, THEIRS), "a sidecar a start can still adopt was let go of");
    // And it serves: their seek adopts it without a build.
    let (_, trace) = engram_observe::with_trace(|| {
        theirs
            .index_probe_eq_scoped("code", &engram_cypher::Value::Int(7), None, Some("Item"))
            .expect("a seek")
            .expect("served")
    });
    assert_eq!(trace.counters().get("graph.range index builds").copied().unwrap_or(0), 0, "their file was rebuilt");
    drop(ceiling);
}

/// A PASS CUT SHORT BY A READ ITS VIEW REFUSED RECORDS NO LOOK, HOWEVER THE
/// LOOK THAT READ ACROSS THE REFUSAL ENDED (ledger L-1985). The pass asked
/// about a refusal only after a look that answered an index. A look made
/// across a refused read may answer none: its build is declined, or its
/// members read as none. Such a pass went on to its end, recorded its look
/// with the pair deferred for room, and on an idle store the pair was not
/// looked at again until room moved, though the read that was refused could
/// be had again at the next tick.
///
/// Here the refused read is one of another realm's graph, made at the
/// build's seam under the persist's maintenance view, and the look ends
/// declined for room. The next ask, with nothing moved, looks at the pair
/// again.
#[test]
fn a_pass_whose_view_refused_a_read_is_looked_at_again_though_its_look_ended_declined() {
    const THEIRS: (Realm, Namespace) = (Realm(2), Namespace(1));
    let dir = TmpDir::new("refused");
    let ceiling = Ceiling::set(100, 99);
    let (store, _cache, g) = declared(dir.path());
    let theirs = Graph::new(store.clone(), THEIRS.0, THEIRS.1);
    let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = Arc::clone(&ran);
    engram_graph::set_index_build_race_hook_for_test(Some(Box::new(move |_: &Graph| {
        seen.store(true, Relaxed);
        // Outside the view of the graph whose pass this is: refused, and
        // latched in the view.
        let _ = theirs.node(0);
    })));
    let (first, counters) = ask(&g, dir.path());
    assert!(ran.load(Relaxed), "the premise: the build's seam was reached under the pass");
    assert!(first.is_err(), "the premise: the pass's view refused a read, and the ask says so: {first:?}");
    assert_eq!(count(&counters, DEFERRED) + count(&counters, CUT_SHORT), 1, "{counters:#?}");
    assert_eq!(scoped_files(dir.path()), 0, "the premise: nothing written");

    // The next ask: nothing has been written, no room has moved.
    let (second, counters) = ask(&g, dir.path());
    assert_eq!(second.expect("an ask no read of which is refused"), 0, "still no room for the build");
    assert_eq!(
        count(&counters, DEFERRED),
        1,
        "a pass whose view refused a read recorded its look, its pair deferred for room: the next ask did not look \
         at the pair again: {counters:#?}"
    );
    assert_eq!(count(&counters, LOOKED_AGAIN), 0, "it is looked at whole, not as a pair deferred for room");

    // And that ask's look is recorded as any is: the one after reads nothing.
    let (third, counters) = ask(&g, dir.path());
    assert_eq!(third.expect("an idle ask"), 0);
    assert_eq!((count(&counters, DEFERRED), count(&counters, "store.gets")), (0, 0), "{counters:#?}");
    drop(ceiling);
}

/// A BUILD THAT DOES NOT FIT MOVES NO ROOM (ledger L-1995). A pass that
/// defers a build for room is looked at again once room may have appeared
/// (`build_budget::room_epoch`), and a reservation given back is room. So a
/// build must be judged before anything is reserved for it: one that
/// reserved at the ceiling, was found past its graph's share and gave the
/// reservation back would say room had appeared, and every other graph with
/// a deferred build would try it again at its next tick, be declined, and
/// say so in its turn: at ten thousand graphs, every declared build tried at
/// every tick for nothing.
///
/// Two graphs of one store, each with a declared build that does not fit:
/// once for the memory ceiling, once for its graph's share. Each defers its
/// pair. Once the memberships their first looks built are settled, with
/// nothing else moved, neither looks again, and neither reads the store:
/// were a decline room, each graph's decline would have the other look
/// again, round after round.
#[test]
fn a_build_that_does_not_fit_moves_no_room_so_no_graphs_next_look_tries_its_deferred_builds_again() {
    const THEIRS: (Realm, Namespace) = (Realm(2), Namespace(1));
    for (case, (ceiling_mb, sampled_mb), share) in
        [("the memory ceiling", (100, 99), None), ("its graph's share", (0, 0), Some(1usize))]
    {
        let dir = TmpDir::new("unmoved");
        let ceiling = Ceiling::set(ceiling_mb, sampled_mb);
        let (store, cache, mine) = declared(dir.path());
        let theirs = Graph::new(store.clone(), THEIRS.0, THEIRS.1);
        run(&theirs, "CREATE INDEX item_code FOR (n:Item) ON (n.code)");
        run(&theirs, "UNWIND range(1, 500) AS i CREATE (:Item {code: i})");
        settle(&store, dir.path(), &cache);
        if let Some(share) = share {
            mine.set_derived_index_budget(share);
            theirs.set_derived_index_budget(share);
        }
        for g in [&mine, &theirs] {
            let (written, counters) = ask(g, dir.path());
            assert_eq!(
                (written.expect("persist"), count(&counters, DEFERRED)),
                (0, 1),
                "the premise: the build is declined for {case}, and its pair deferred: {counters:#?}"
            );
        }
        // A round to settle. Each graph's first look built its label's
        // membership, whose reservation it gave back as it finished: that is
        // room, and the graph that looked before it may look once more. From
        // here nothing is built and nothing given back but by a decline.
        for g in [&mine, &theirs] {
            let (written, counters) = ask(g, dir.path());
            assert_eq!(written.expect("persist"), 0, "{case}: {counters:#?}");
        }
        for (who, g) in [("the first graph", &mine), ("the second graph", &theirs)] {
            let (written, counters) = ask(g, dir.path());
            assert_eq!(written.expect("persist"), 0, "{case}, {who}");
            assert_eq!(
                count(&counters, LOOKED_AGAIN),
                0,
                "{case}: a build that was declined said room had appeared, and {who} tried its deferred build \
                 again with nothing moved: {counters:#?}"
            );
            assert_eq!(
                (count(&counters, DEFERRED), count(&counters, "store.gets")),
                (0, 0),
                "{case}: the idle look of {who} read the store: {counters:#?}"
            );
        }
        drop(ceiling);
    }
}
