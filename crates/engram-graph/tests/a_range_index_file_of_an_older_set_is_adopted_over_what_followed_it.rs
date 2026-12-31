#![allow(clippy::disallowed_methods)]
//! A start adopts a range-index file written over a sealed set its graph has
//! since left while that set's segments stand, caught up over what followed
//! them (ledger L-2225).
//!
//! A range-index sidecar records the sealed set of its graph it was written
//! over, and the segments that set is the identity of, each by its seal
//! sequence and greatest commit timestamp. Over the set as it stands, or as
//! the store's open found it, it is adopted as a file of that set (ledger
//! L-2084). Over a set the graph has left — a checkpoint sealed a write of
//! the graph's after the file — it is adopted while the store is not behind
//! its stamp and the segments it records stand, as themselves, inside a
//! young merge's output, or inside a full compaction's output given nothing
//! above the stamp: caught up over each node key with a version above the
//! stamp in the tail and in every segment the file does not name, each read
//! again at the adoption's point where the index or its label holds it. Past
//! the ids a build of the slot costs in re-reads
//! ([`engram_graph::range_sidecar_catch_up_bound`]) it is refused, and the
//! index built.
//!
//! Each adoption answers as a fresh build of the store's rows does.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::parse_any;
use engram_graph::{Graph, RangeRowsForTest, RangeSidecarRace, range_sidecar_catch_up_bound, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::paged::BlockCache;
use engram_store::{AtRest, Store};

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));
const THEIRS: (Realm, Namespace) = (Realm(2), Namespace(1));

const SERVED: &str = "graph.range index served from disk, scoped to its label";
const OLDER: &str = "graph.range index adopted over an older sealed set, caught up over what followed it";
const IDS: &str = "graph.range index sidecar of an older set: node ids read again for its catch-up";
const BUILT: &str = "graph.range index builds";
const GONE: &str = "graph.range index sidecar of an older set refused: a segment it names no longer stands";
const BEHIND: &str = "graph.range index sidecar of an older set refused: the store is behind its stamp";
const PAST_COST: &str =
    "graph.range index sidecar of an older set refused: more was written after it than a catch-up re-reads in a build's time";
const WALKED: &str = "graph.nodes written past an older set walked";
const PARTS_NOT_THE_SETS: &str = "store.index sidecar whose parts are not its set's not adopted";
const UNDER_ANOTHER_NAME: &str = "store.index sidecar under another name not adopted";
const SEALED_UNOPENED: &str = "store.sealed index sidecar not adopted";

/// The two declared indexes, `:Pallet(weight)` and `:Pallet(code)`.
const DECLARED: [&str; 2] = ["weight", "code"];

/// The pallets the fixture holds, whose members a build of either index
/// reads.
const PALLETS: usize = 400;

/// A temp dir that removes itself; unique by pid + a process-local counter.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-idx-older-{tag}-{}-{}",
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

fn on(store: &Store, (r, n): (Realm, Namespace)) -> Graph {
    Graph::new(store.clone(), r, n)
}

fn run(g: &Graph, q: &str) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}"));
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// The paged directory opened with its WAL, as a server opens it.
fn open(dir: &Path) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("open the paged directory")
}

/// [`open`] for a directory sealed at rest under `ar`'s keys.
fn open_sealed(dir: &Path, ar: &Arc<AtRest>) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal_with(dir, 1 << 20, &dir.join("engram.wal"), Some(Arc::clone(ar)))
        .expect("open the sealed paged directory")
}

/// A key ring whose table outlives any one store over it, as a keystore's
/// does across a restart.
fn ring() -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [3; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

/// What a checkpoint does: the tail sealed, spilled to a file, and the log
/// checkpointed behind it.
fn settle(store: &Store, dir: &Path, cache: &Arc<BlockCache>) {
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    if let Some(upto) = upto {
        match store.checkpoint_wal(upto) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {}
            Err(e) => panic!("checkpoint the log: {e}"),
        }
    }
}

/// The two declared indexes of `coord`'s graph on `store` over 400 pallets
/// in two segments, beside 50 crates, both persisted over that set.
fn persisted(store: &Store, dir: &Path, cache: &Arc<BlockCache>, coord: (Realm, Namespace)) -> Graph {
    let g = on(store, coord);
    run(&g, "CREATE INDEX pallet_weight FOR (p:Pallet) ON (p.weight)");
    run(&g, "CREATE INDEX pallet_code FOR (p:Pallet) ON (p.code)");
    run(&g, "UNWIND range(1, 200) AS i CREATE (:Pallet {n: i, weight: i, code: 'p-' + toString(i)})");
    settle(store, dir, cache);
    run(&g, "UNWIND range(201, 400) AS i CREATE (:Pallet {n: i, weight: i, code: 'p-' + toString(i)})");
    run(&g, "UNWIND range(1, 50) AS i CREATE (:Crate {n: i, weight: i * 3})");
    settle(store, dir, cache);
    assert_eq!(g.persist_indexes_behind(dir).expect("persist"), 2, "the premise: both declared indexes persisted");
    g
}

/// A directory whose graph persisted its declared indexes, then ran `after`
/// and checkpointed it, sealing what it wrote into a segment the files do
/// not name, and stopped.
fn written_after_the_files(dir: &Path, after: &[&str]) {
    let (store, cache) = open(dir);
    let g = persisted(&store, dir, &cache, MINE);
    for q in after {
        run(&g, q);
    }
    settle(&store, dir, &cache);
    store.sync_pending().expect("the commits are durable");
}

/// The sets `coord`'s range-index files in `dir` name.
fn named_sets(dir: &Path, (r, n): (Realm, Namespace)) -> Vec<u64> {
    engram_store::scoped_index_sidecars(dir, r, n)
        .into_iter()
        .filter_map(|(label, token)| engram_store::scoped_index_sidecar_set(dir, r, n, label, token))
        .collect()
}

/// Both declared indexes of `g` looked up, as a seek takes them, beside a
/// fresh build of each from the store, and the counters of the looks.
fn looked(g: &Graph) -> (Vec<RangeRowsForTest>, BTreeMap<String, u64>) {
    let (rows, t) = engram_observe::with_trace(|| {
        DECLARED
            .iter()
            .map(|p| g.range_index_rows_and_a_build_for_test(p, Some("Pallet")).expect("the declared index"))
            .collect::<Vec<_>>()
    });
    (rows, t.counters().clone())
}

/// Each index answers as a fresh build of the store's rows does.
fn answers_as_built(what: &str, rows: &[RangeRowsForTest]) {
    for (p, (looked, fresh)) in DECLARED.iter().zip(rows) {
        assert_eq!(looked, fresh, "{what}: the index over `{p}` answers otherwise than a fresh build");
    }
}

/// THE CASE: A CHECKPOINT AFTER WRITES OF RELATIONSHIPS ALONE. The writes
/// change no value either index holds, and the checkpoint seals them into a
/// segment, which moves the graph's sealed set past the one the files name.
/// The next start's warm adopts both declared indexes over the set the files
/// record, caught up, with none built, and its report says so; both answer
/// as a fresh build does.
#[test]
fn a_start_after_relationship_writes_and_a_checkpoint_adopts_every_declared_range_index_over_the_older_set() {
    let dir = TmpDir::new("relationships");
    written_after_the_files(dir.path(), &["MATCH (p:Pallet), (c:Crate) WHERE p.n = c.n CREATE (p)-[:HOLDS]->(c)"]);
    let (store, _cache) = open(dir.path());
    let g = on(&store, MINE);
    let named = named_sets(dir.path(), MINE);
    assert_eq!(named.len(), 2, "the premise: two files, each naming a set");
    assert!(
        named.iter().all(|set| *set != g.derived_set_id()),
        "the premise: the checkpoint moved the graph's set past the one its files name"
    );
    let (warmed, t) = engram_observe::with_trace(|| g.warm());
    let c = t.counters();
    assert_eq!(
        (count(c, OLDER), count(c, BUILT)),
        (2, 0),
        "a start after a checkpoint of relationship writes did not adopt its range indexes over the set their files \
         record: {c:?}"
    );
    let phases = warmed.phases;
    assert_eq!(
        (phases.range_adopted, phases.range_adopted_older, phases.range_built),
        (2, 2, 0),
        "the warm's report says otherwise: {phases:?}"
    );
    let (rows, c) = looked(&g);
    assert_eq!(count(&c, BUILT), 0, "a look after the warm built an index: {c:?}");
    answers_as_built("relationship writes", &rows);
}

/// WRITES TO OTHER PROPERTIES OF THE LABEL'S NODES are caught up as exactly
/// the nodes written: twelve pallets given a colour, each read again once
/// for each of the two adoptions.
#[test]
fn writes_to_other_properties_are_caught_up_as_exactly_the_nodes_written() {
    let dir = TmpDir::new("other-props");
    written_after_the_files(dir.path(), &["MATCH (p:Pallet) WHERE p.n <= 12 SET p.colour = 'red'"]);
    let (store, _cache) = open(dir.path());
    let g = on(&store, MINE);
    let (rows, c) = looked(&g);
    assert_eq!((count(&c, SERVED), count(&c, OLDER), count(&c, BUILT)), (2, 2, 0), "{c:?}");
    assert_eq!(count(&c, IDS), 24, "the ids caught up are not the twelve nodes written, once for each index: {c:?}");
    answers_as_built("other properties", &rows);
}

/// WRITES TO THE INDEXED PROPERTIES — pallets created, values moved, one
/// deleted, one taken out of the label, one with each property removed, and
/// a crate brought into the label — are caught up: every index's entries
/// equal a fresh build's.
#[test]
fn writes_to_the_indexed_properties_deletes_and_label_changes_are_caught_up() {
    let dir = TmpDir::new("indexed-props");
    written_after_the_files(
        dir.path(),
        &[
            "UNWIND range(401, 420) AS i CREATE (:Pallet {n: i, weight: i, code: 'p-' + toString(i)})",
            "MATCH (p:Pallet) WHERE p.n <= 20 SET p.weight = p.weight + 1000, p.code = p.code + '-moved'",
            "MATCH (p:Pallet {n: 351}) DETACH DELETE p",
            "MATCH (p:Pallet {n: 352}) REMOVE p:Pallet",
            "MATCH (p:Pallet {n: 353}) REMOVE p.code",
            "MATCH (p:Pallet {n: 354}) REMOVE p.weight",
            "MATCH (c:Crate {n: 7}) SET c:Pallet, c.code = 'c-7'",
        ],
    );
    let (store, _cache) = open(dir.path());
    let g = on(&store, MINE);
    let (rows, c) = looked(&g);
    assert_eq!((count(&c, SERVED), count(&c, OLDER), count(&c, BUILT)), (2, 2, 0), "{c:?}");
    answers_as_built("indexed properties", &rows);
    let (weights, _) = &rows[0];
    assert_eq!(weights.len(), PALLETS + 20 - 3 + 1, "the premise: created, deleted, relabelled, cleared and joined");
}

/// A YOUNG MERGE SWALLOWED SEGMENTS THE FILES NAME, with the segment sealed
/// after them: the files are adopted, those segments standing inside the
/// merge's output, and the catch-up reads only what is above the stamp in
/// it — the five nodes written, once for each index.
#[test]
fn a_young_merge_of_the_segments_the_files_name_is_read_above_their_stamp_alone() {
    let dir = TmpDir::new("young");
    {
        let (store, cache) = open(dir.path());
        let g = on(&store, MINE);
        run(&g, "CREATE INDEX pallet_weight FOR (p:Pallet) ON (p.weight)");
        run(&g, "CREATE INDEX pallet_code FOR (p:Pallet) ON (p.code)");
        run(&g, "UNWIND range(1, 100) AS i CREATE (:Pallet {n: i, weight: i, code: 'p-' + toString(i)})");
        settle(&store, dir.path(), &cache);
        run(&g, "UNWIND range(101, 200) AS i CREATE (:Pallet {n: i, weight: i, code: 'p-' + toString(i)})");
        settle(&store, dir.path(), &cache);
        store.compact_paged_to_dir(dir.path(), &cache).expect("the base");
        run(&g, "UNWIND range(201, 300) AS i CREATE (:Pallet {n: i, weight: i, code: 'p-' + toString(i)})");
        settle(&store, dir.path(), &cache);
        run(&g, "UNWIND range(301, 400) AS i CREATE (:Pallet {n: i, weight: i, code: 'p-' + toString(i)})");
        settle(&store, dir.path(), &cache);
        assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 2, "the premise: both persisted");
        run(&g, "MATCH (p:Pallet) WHERE p.n <= 5 SET p.colour = 'blue'");
        settle(&store, dir.path(), &cache);
        store.compact_paged_young(dir.path(), &cache).expect("the young merge").expect("merged");
        store.sync_pending().expect("the commits are durable");
    }
    let (store, _cache) = open(dir.path());
    let g = on(&store, MINE);
    let (rows, c) = looked(&g);
    assert_eq!(
        (count(&c, SERVED), count(&c, OLDER), count(&c, BUILT)),
        (2, 2, 0),
        "the files were not adopted over a young merge of their segments: {c:?}"
    );
    assert_eq!(count(&c, IDS), 10, "the catch-up read more than the nodes written above the stamp: {c:?}");
    answers_as_built("a young merge", &rows);
}

/// A FULL COMPACTION GIVEN WRITES ABOVE THE STAMP merged the segments the
/// files name: its merge may have dropped a delete with the row it deleted,
/// so nothing says what of the graph's is above the stamp. Both files are
/// refused as their set gone, and both indexes built.
#[test]
fn a_full_compaction_past_the_stamp_refuses_the_files_as_their_set_gone() {
    let dir = TmpDir::new("full");
    {
        let (store, cache) = open(dir.path());
        let g = persisted(&store, dir.path(), &cache, MINE);
        run(&g, "MATCH (p:Pallet) WHERE p.n <= 5 SET p.colour = 'green'");
        run(&g, "MATCH (p:Pallet {n: 9}) DETACH DELETE p");
        settle(&store, dir.path(), &cache);
        store.compact_paged_to_dir(dir.path(), &cache).expect("the full compaction");
        store.sync_pending().expect("the commits are durable");
    }
    let (store, _cache) = open(dir.path());
    let g = on(&store, MINE);
    let (rows, c) = looked(&g);
    assert_eq!(
        (count(&c, GONE), count(&c, OLDER), count(&c, BUILT)),
        (2, 0, 2),
        "files whose segments a full compaction given writes above their stamp merged were not refused: {c:?}"
    );
    answers_as_built("a full compaction", &rows);
}

/// The lines the log is handed while one is installed, for the removal's.
struct Lines(std::sync::Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

const REMOVED: &str = "store.index sidecar stamped above the store's clock removed";

/// A directory whose paged store, without a log, sealed rows of the graph's
/// into a segment it never spilled, and persisted its indexes over the set
/// holding it, stamped above every commit the directory keeps; beside the
/// two files, a copy of one under another name, and one in a directory of
/// its own under the same name.
fn persisted_ahead_of_its_directory(dir: &Path) -> (PathBuf, PathBuf) {
    {
        let store = Store::new();
        let g = on(&store, MINE);
        run(&g, "CREATE INDEX pallet_weight FOR (p:Pallet) ON (p.weight)");
        run(&g, "CREATE INDEX pallet_code FOR (p:Pallet) ON (p.code)");
        run(&g, "UNWIND range(1, 400) AS i CREATE (:Pallet {n: i, weight: i, code: 'p-' + toString(i)})");
        let _cache = store.into_paged(dir, 1 << 20).expect("into paged");
        run(&g, "UNWIND range(401, 420) AS i CREATE (:Pallet {n: i, weight: i, code: 'p-' + toString(i)})");
        // Sealed and never spilled: a segment in memory alone.
        store.seal();
        assert_eq!(g.persist_indexes_behind(dir).expect("persist"), 2, "the premise: both persisted");
    }
    let (label, token) = engram_store::scoped_index_sidecars(dir, MINE.0, MINE.1)[0];
    let name = engram_store::scoped_index_sidecar_name(MINE.0, MINE.1, label, token);
    let (renamed, apart) = (dir.join(format!("{name}.kept")), dir.join("apart").join(&name));
    std::fs::create_dir_all(dir.join("apart")).expect("mkdir");
    std::fs::copy(dir.join(&name), &renamed).expect("a copy under another name");
    std::fs::copy(dir.join(&name), &apart).expect("a copy in a directory of its own");
    (renamed, apart)
}

/// THE STORE BEHIND THE STAMP, AND WHO REMOVES ITS FILES. A store opened
/// without its log — a tool's, a check's — counts both files as stamped
/// above its clock, with how far, removes neither, and its graph refuses
/// each as the store behind its stamp and builds both, which answer
/// without the rows lost. The writable open, with its log, removes neither
/// at the open itself; its removal, once the replay is done, takes exactly
/// the two files under the names the store writes, in its own directory,
/// counts each and logs how many and how far the furthest was stamped above
/// the clock, and leaves the copy under another name and the one in another
/// directory where they are.
#[test]
fn a_file_stamped_above_the_stores_clock_is_refused_and_removed_by_the_writable_open_alone() {
    let dir = TmpDir::new("behind");
    let (renamed, apart) = persisted_ahead_of_its_directory(dir.path());
    let files = || engram_store::scoped_index_sidecars(dir.path(), MINE.0, MINE.1).len();

    // An open that inspects.
    let ahead_by = {
        let (store, _cache) = Store::open_paged_dir(dir.path(), 1 << 20).expect("an open without its log");
        let said = store.index_sidecars_at_open();
        assert_eq!((said.loaded, said.ahead_of_the_store, said.ahead_removed), (2, 2, 0), "{said}");
        assert!(said.ahead_by > 0, "{said}");
        assert_eq!(store.remove_index_files_ahead_of_its_clock(), 0, "an open without its log removed a file");
        assert_eq!(files(), 2, "an open without its log removed a file stamped above its clock");
        let g = on(&store, MINE);
        let (rows, c) = looked(&g);
        assert_eq!(
            (count(&c, BEHIND), count(&c, OLDER), count(&c, BUILT)),
            (2, 0, 2),
            "files stamped above the store's clock were not refused as the store behind them: {c:?}"
        );
        answers_as_built("the store behind the stamp", &rows);
        assert_eq!(rows[0].0.len(), PALLETS, "the rows lost with the segment are answered");
        said.ahead_by
    };

    // The writable open.
    let (store, _cache) = open(dir.path());
    assert_eq!(files(), 2, "the open removed a file before its caller asked");
    let lines = Arc::new(Lines(std::sync::Mutex::new(Vec::new())));
    let was = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
    let (removed, t) = engram_observe::with_trace(|| store.remove_index_files_ahead_of_its_clock());
    engram_observe::log::set_sink(was);
    assert_eq!((removed, count(t.counters(), REMOVED)), (2, 2), "{:?}", t.counters());
    let said = store.index_sidecars_at_open();
    assert_eq!((said.ahead_of_the_store, said.ahead_by, said.ahead_removed), (2, ahead_by, 2), "{said}");
    assert_eq!(files(), 0, "a file stamped above the clock the replay recovered was left in the directory");
    assert!(renamed.exists() && apart.exists(), "a file under another name, or in another directory, was removed");
    let shown = dir.path().display().to_string();
    let said_so: Vec<String> = lines
        .0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|l| l.contains(&shown))
        .cloned()
        .collect();
    assert!(
        said_so.len() == 1
            && said_so[0].contains("removed 2 range-index sidecar(s)")
            && said_so[0].contains(&format!("the furthest by {ahead_by}")),
        "the removal was not logged once with its count and its furthest stamp: {said_so:?}"
    );
    assert_eq!(store.remove_index_files_ahead_of_its_clock(), 0, "a second removal found a file");
    let g = on(&store, MINE);
    let (rows, c) = looked(&g);
    assert_eq!((count(&c, BEHIND), count(&c, BUILT)), (2, 2), "kept in memory and refused: {c:?}");
    answers_as_built("after the removal", &rows);
}

/// THE REMOVAL JUDGES BY THE CLOCK THE LOG'S REPLAY RECOVERED. Another
/// tenant's commit, in the log alone, puts the clock past every commit the
/// segments hold, and this graph's files are stamped at it: above the
/// segments' newest commit, at the clock the replay recovers. The open
/// judges them there, never mid-replay: none is counted ahead of the
/// store, none is removed, and both are adopted, none built.
#[test]
fn the_removal_judges_by_the_clock_the_replay_recovered() {
    let dir = TmpDir::new("replayed");
    let sealed_through = {
        let (store, cache) = open(dir.path());
        let g = on(&store, MINE);
        run(&g, "CREATE INDEX pallet_weight FOR (p:Pallet) ON (p.weight)");
        run(&g, "CREATE INDEX pallet_code FOR (p:Pallet) ON (p.code)");
        run(&g, "UNWIND range(1, 400) AS i CREATE (:Pallet {n: i, weight: i, code: 'p-' + toString(i)})");
        settle(&store, dir.path(), &cache);
        let sealed_through = store.now_ts();
        run(&on(&store, THEIRS), "CREATE (:Crate {n: 1})");
        assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 2, "the premise: both persisted");
        store.sync_pending().expect("the log is durable");
        sealed_through
    };
    let (store, _cache) = open(dir.path());
    let g = on(&store, MINE);
    let stamp = {
        let (label, token) = (g.label_token_peek("Pallet").expect("minted"), g.prop_token_peek("weight").expect("minted"));
        store.persisted_scoped_index_with_set(MINE.0, MINE.1, label, token).expect("loaded").0.as_of()
    };
    assert!(stamp > sealed_through, "the premise: stamped above the segments' newest commit, {sealed_through}: {stamp}");
    assert!(store.clock_at_open().is_some_and(|c| c >= stamp), "the premise: the replay recovered the clock");
    let said = store.index_sidecars_at_open();
    assert_eq!((said.loaded, said.ahead_of_the_store), (2, 0), "{said}");
    assert_eq!(store.remove_index_files_ahead_of_its_clock(), 0, "a file at the recovered clock was removed");
    assert_eq!(engram_store::scoped_index_sidecars(dir.path(), MINE.0, MINE.1).len(), 2);
    let (rows, c) = looked(&g);
    assert_eq!((count(&c, SERVED), count(&c, BUILT)), (2, 0), "{c:?}");
    answers_as_built("the recovered clock", &rows);
}

/// PAST THE WALK'S BOUND: three thousand crates written after the files, in
/// a graph of some 3,450 nodes, are more than a catch-up re-reads in the time
/// a build over every node takes. No file of the set is worth the walk: both
/// are refused as past their cost, and both indexes built.
#[test]
fn a_catch_up_past_its_bound_is_refused_and_built() {
    let dir = TmpDir::new("past-bound");
    written_after_the_files(dir.path(), &["UNWIND range(1001, 4000) AS i CREATE (:Crate {n: i, weight: i})"]);
    let (store, _cache) = open(dir.path());
    let g = on(&store, MINE);
    let (rows, c) = looked(&g);
    assert_eq!(
        (count(&c, PAST_COST), count(&c, OLDER), count(&c, BUILT)),
        (2, 0, 2),
        "a catch-up past its bound was not refused: {c:?}"
    );
    answers_as_built("past the bound", &rows);
}

/// THE DERIVED BOUND AT ITS EDGE: as many pallets written after the files as
/// [`range_sidecar_catch_up_bound`] gives for the label's members and both
/// are adopted, each catch-up reading exactly the nodes written; a node more
/// than it and both are refused as past their cost, and built.
#[test]
fn the_derived_bound_adopts_at_it_and_refuses_one_past_it() {
    let bound = range_sidecar_catch_up_bound(PALLETS);
    assert!(bound > 2, "the premise: a bound of more than two ids for {PALLETS} members: {bound}");
    for (written, adopted) in [(bound, true), (bound + 1, false)] {
        let dir = TmpDir::new(if adopted { "at" } else { "past" });
        let pallets = format!("MATCH (p:Pallet) WHERE p.n <= {written} SET p.colour = 'red'");
        written_after_the_files(dir.path(), &[pallets.as_str()]);
        let (store, _cache) = open(dir.path());
        let g = on(&store, MINE);
        let (rows, c) = looked(&g);
        if adopted {
            assert_eq!((count(&c, OLDER), count(&c, BUILT)), (2, 0), "{written} written at a bound of {bound}: {c:?}");
            assert_eq!(count(&c, IDS), 2 * written as u64, "{written} written: {c:?}");
        } else {
            assert_eq!(
                (count(&c, PAST_COST), count(&c, OLDER), count(&c, BUILT)),
                (2, 0, 2),
                "{written} written past a bound of {bound}: {c:?}"
            );
        }
        answers_as_built(&format!("{written} written"), &rows);
    }
}

/// A directory of 400 pallets among 5,000 crates, its files persisted, then
/// 1,000 crates and twenty pallets written and checkpointed.
fn a_small_label_beside_many_writes(dir: &Path) {
    let (store, cache) = open(dir);
    run(&on(&store, MINE), "UNWIND range(1001, 6000) AS i CREATE (:Crate {n: i, weight: i})");
    let g = persisted(&store, dir, &cache, MINE);
    run(&g, "MATCH (c:Crate) WHERE c.n > 5000 SET c.weight = 0");
    run(&g, "MATCH (p:Pallet) WHERE p.n <= 20 SET p.weight = p.weight + 1000");
    settle(&store, dir, &cache);
    store.sync_pending().expect("the commits are durable");
}

/// A SMALL LABEL KEEPS ITS FILES BESIDE ANOTHER LABEL'S WRITES (ledger
/// L-2707). A thousand crates written after the files are far past what 400
/// pallets' build costs, and no catch-up of a pallet index reads one: the
/// next start's warm adopts both files, reading the twenty pallets written
/// for each, builds none, and walks what was written once for both.
#[test]
fn a_small_labels_files_are_adopted_beside_many_writes_of_another_and_share_one_walk() {
    let dir = TmpDir::new("small-label");
    a_small_label_beside_many_writes(dir.path());
    assert!(range_sidecar_catch_up_bound(PALLETS) < 1_000, "the premise: more written than the label's own bound");
    let (store, _cache) = open(dir.path());
    let g = on(&store, MINE);
    let (warmed, t) = engram_observe::with_trace(|| g.warm());
    let (c, phases) = (t.counters(), warmed.phases);
    assert_eq!(
        (phases.range_adopted_older, phases.range_built, count(c, PAST_COST)),
        (2, 0, 0),
        "a small label's files were refused for the writes of another: {c:?}"
    );
    assert_eq!(count(c, IDS), 40, "the catch-up read other than the twenty pallets written, for each index: {c:?}");
    assert_eq!(count(c, WALKED), 1, "the files of one set did not share one walk: {c:?}");
    let (rows, c) = looked(&g);
    assert_eq!(count(&c, BUILT), 0, "a look after the warm built an index: {c:?}");
    answers_as_built("a small label beside many writes", &rows);
}

/// A COMMIT BETWEEN TWO ADOPTIONS THAT SHARE A WALK reaches the second. The
/// first index is adopted; as it is published a pallet's weight and code
/// move, before the second property's change log exists, so nothing but the
/// walk says so. The second adoption reads what was committed since the walk
/// it shares.
#[test]
fn a_commit_after_a_shared_walk_reaches_the_adoptions_after_it() {
    let dir = TmpDir::new("shared-then-write");
    a_small_label_beside_many_writes(dir.path());
    let (store, _cache) = open(dir.path());
    let g = on(&store, MINE);
    engram_graph::set_range_sidecar_race_hook_for_test(
        RangeSidecarRace::AfterTheOlderSetPublish,
        Some(Box::new(|g: &Graph| {
            std::thread::scope(|s| {
                s.spawn(|| run(g, "MATCH (p:Pallet {n: 300}) SET p.weight = 9300, p.code = 'moved'"));
            });
        })),
    );
    let (warmed, t) = engram_observe::with_trace(|| g.warm());
    engram_graph::set_range_sidecar_race_hook_for_test(RangeSidecarRace::AfterTheOlderSetPublish, None);
    assert_eq!((warmed.phases.range_adopted_older, warmed.phases.range_built), (2, 0), "{:?}", t.counters());
    let (rows, _) = looked(&g);
    answers_as_built("a commit after a shared walk", &rows);
    assert!(
        rows[1].0.iter().any(|(k, _)| *k == engram_store::IndexKey::Str("moved".into())),
        "the code moved after the first adoption is not answered"
    );
}

/// Give the file of `(label, token)` in `dir` the modification time `secs`
/// after the Unix epoch.
fn dated(dir: &Path, (label, token): (u32, u32), secs: u64) {
    let path = dir.join(engram_store::scoped_index_sidecar_name(MINE.0, MINE.1, label, token));
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
    let file = std::fs::OpenOptions::new().write(true).open(path).expect("the file");
    file.set_modified(at).expect("its time");
}

/// THE FILES ADOPTED SAY WHEN THE OLDEST AND THE NEWEST OF THEM WAS WRITTEN,
/// by their own modification times; before one is adopted, nothing does.
#[test]
fn the_files_adopted_say_when_the_oldest_and_the_newest_was_written() {
    let dir = TmpDir::new("dated");
    written_after_the_files(dir.path(), &["MATCH (p:Pallet) WHERE p.n <= 5 SET p.colour = 'red'"]);
    let files = engram_store::scoped_index_sidecars(dir.path(), MINE.0, MINE.1);
    assert_eq!(files.len(), 2, "the premise: two files");
    dated(dir.path(), files[0], 5_000_000);
    dated(dir.path(), files[1], 2_000_000);
    let (store, _cache) = open(dir.path());
    let g = on(&store, MINE);
    assert_eq!(g.persisted_range_files().adopted_written, None, "a file no look has adopted gave its time");
    assert_eq!(g.warm().phases.range_adopted, 2, "the premise: both adopted");
    assert_eq!(
        g.persisted_range_files().adopted_written,
        Some((2_000_000_000, 5_000_000_000)),
        "the oldest and the newest file adopted are told otherwise than by their own times"
    );
}

/// EVERY FILE AN OPEN LOADED IS TOLD BY WHAT BECAME OF IT. Of three, one's
/// segments were merged by a full compaction given later writes, one's label
/// was written past its bound, and one is good. The maintenance tick, which
/// runs beside a start's warm, lets go of the first before the warm asks for
/// it: its index is built with no refusal counted. The three figures add up
/// to what was loaded, and the builds say which had no file.
#[test]
fn every_file_an_open_loaded_is_adopted_refused_or_told_as_let_go() {
    let dir = TmpDir::new("ends");
    {
        let (store, cache) = open(dir.path());
        let g = persisted(&store, dir.path(), &cache, MINE);
        let (label, token) = engram_store::scoped_index_sidecars(dir.path(), MINE.0, MINE.1)[0];
        let first = dir.path().join(engram_store::scoped_index_sidecar_name(MINE.0, MINE.1, label, token));
        let of_the_first_set = std::fs::read(&first).expect("the first file");
        run(&g, "MATCH (p:Pallet) WHERE p.n <= 5 SET p.colour = 'green'");
        settle(&store, dir.path(), &cache);
        store.compact_paged_to_dir(dir.path(), &cache).expect("the full compaction");
        run(&g, "CREATE INDEX crate_weight FOR (c:Crate) ON (c.weight)");
        settle(&store, dir.path(), &cache);
        assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 3, "the premise: three files");
        // One is of the set the compaction merged, as a pass that a write cut
        // short for that index alone leaves it.
        std::fs::write(&first, of_the_first_set).expect("the first file again");
        assert!(range_sidecar_catch_up_bound(50) < 40, "the premise: more crates written than their label's bound");
        run(&g, "MATCH (c:Crate) WHERE c.n <= 40 SET c.weight = c.weight + 1000");
        run(&g, "MATCH (p:Pallet) WHERE p.n <= 5 SET p.colour = 'blue'");
        settle(&store, dir.path(), &cache);
        store.sync_pending().expect("the commits are durable");
    }
    let (store, _cache) = open(dir.path());
    let g = on(&store, MINE);
    let files = g.persisted_range_files();
    assert_eq!((files.loaded, files.left, files.unaccounted()), (3, 3, 0), "before any look: {files}");
    assert_eq!(g.let_go_of_persisted_indexes_past_adoption(), 1, "the premise: the tick lets go of one file");
    let warmed = g.warm().phases;
    let files = g.persisted_range_files();
    assert_eq!(files.unaccounted(), 0, "a file let go of before a look asked for it went unaccounted for: {files}");
    assert_eq!(
        (files.loaded, files.adopted, files.refused.values().sum::<usize>(), files.let_go.values().sum::<usize>(), files.left),
        (3, 1, 1, 1, 0),
        "{files}"
    );
    assert_eq!(
        (warmed.range_adopted, warmed.range_built, warmed.range_built_no_file),
        (1, 2, 1),
        "the warm's report says otherwise: {warmed:?}"
    );
    let said = files.to_string();
    assert!(said.contains("1 let go of before a look asked for them (1 whose segments no longer stand)"), "{said}");
    assert!(said.contains("1 refused (1 with more written since than a build reads)"), "{said}");
    let (rows, _) = looked(&g);
    answers_as_built("a file let go of", &rows);
}

/// Write pallets of `g` as a server under load does, sealing nothing: the
/// rows stay in the tail and the log.
fn write_on(g: &Graph, from: u32) {
    run(g, &format!("MATCH (p:Pallet) WHERE p.n >= {from} AND p.n < {from} + 5 SET p.weight = p.weight + 1000"));
    run(g, &format!("MATCH (p:Pallet {{n: {}}}) DETACH DELETE p", from + 5));
    run(g, &format!("MATCH (p:Pallet {{n: {}}}) REMOVE p:Pallet", from + 6));
    run(g, &format!("CREATE (:Pallet {{n: {0}, weight: {0}, code: 'new-{0}'}})", from + 10_000));
}

/// A KILL OF A SERVER NEVER AT REST. Its files are the ones a quiet moment
/// left; a full compaction given later writes merged the segments they name,
/// so no start adopts them, and with rows in the tail none is written at
/// rest. Written beside the writes, both are, at once though their hour is
/// not up, and once until it is, but where the set they name is the graph's
/// still; and after more writes, in the log alone or
/// sealed past the files, a start after the kill adopts both, builds none
/// and answers as a build does.
#[test]
fn a_file_written_beside_writes_is_adopted_by_the_start_after_a_kill() {
    for sealed_after in [false, true] {
        let dir = TmpDir::new("beside");
        {
            let (store, cache) = open(dir.path());
            let g = persisted(&store, dir.path(), &cache, MINE);
            write_on(&g, 20);
            assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 0, "the premise: not at rest");
            let beside = |secs| g.persist_range_indexes_beside_writes(dir.path(), secs, 3_600, &|| true).expect("beside");
            assert_eq!(beside(0), 0, "files that name the graph's set as it stands were written again");
            settle(&store, dir.path(), &cache);
            write_on(&g, 30);
            assert_eq!(beside(5), 2, "files of a set the graph left were not written beside its writes");
            assert_eq!(beside(10), 0, "files that stand were written again before their time");
            write_on(&g, 40);
            settle(&store, dir.path(), &cache);
            store.compact_paged_to_dir(dir.path(), &cache).expect("the full compaction");
            write_on(&g, 60);
            assert_eq!(beside(20), 2, "files whose segments a compaction merged were left for their hour to pass");
            write_on(&g, 70);
            settle(&store, dir.path(), &cache);
            assert_eq!(beside(3_000), 0, "files that stand were written again before their time");
            assert_eq!(beside(3_700), 2, "files past their hour were not written again");
            write_on(&g, 80);
            if sealed_after {
                settle(&store, dir.path(), &cache);
                write_on(&g, 100);
            }
            store.sync_pending().expect("the commits are durable");
        }
        let (store, _cache) = open(dir.path());
        store.seal();
        let g = on(&store, MINE);
        let (rows, c) = looked(&g);
        assert_eq!(
            (count(&c, SERVED), count(&c, BUILT)),
            (2, 0),
            "sealed after {sealed_after}: a start after a kill built indexes whose files were written beside the \
             writes: {c:?}"
        );
        answers_as_built("written beside writes", &rows);
    }
}

/// The declared indexes of a store opened after a kill, beside those of a copy
/// of its directory with no index file: each answers as the other, and as a
/// fresh build. The looks' counters, of the first.
fn after_a_kill(what: &str, dir: &Path) -> BTreeMap<String, u64> {
    let bare = TmpDir::new("bare");
    for entry in std::fs::read_dir(dir).expect("the directory").flatten() {
        let name = entry.file_name();
        if entry.path().is_file() && !name.to_string_lossy().starts_with("idx-") {
            std::fs::copy(entry.path(), bare.path().join(name)).expect("a copy");
        }
    }
    let (store, _cache) = open(dir);
    let (rows, c) = looked(&on(&store, MINE));
    answers_as_built(what, &rows);
    let (store, _cache) = open(bare.path());
    let (without, _) = looked(&on(&store, MINE));
    for ((with, _), (without, _)) in rows.iter().zip(&without) {
        assert_eq!(with, without, "{what}: a start with the files answers otherwise than one with none");
    }
    c
}

/// Both files of [`persisted`] past their set, so that both are due.
fn due(store: &Store, dir: &Path, cache: &Arc<BlockCache>) -> Graph {
    let g = persisted(store, dir, cache, MINE);
    write_on(&g, 20);
    settle(store, dir, cache);
    write_on(&g, 30);
    g
}

/// A WRITER HELD BETWEEN ITS ROWS AND ITS RECORD OF THEM. Its commit is visible,
/// so the clock is at it, and no change log names it, so no index holds it: a
/// file stamped there would hide it from every start. None is written until the
/// writer has recorded; the ones written then hold it, and a start after a kill
/// answers as one with no file.
#[test]
fn no_file_is_stamped_over_a_commit_that_has_not_recorded_what_it_changed() {
    let dir = TmpDir::new("held-writer");
    {
        let (store, cache) = open(dir.path());
        let g = due(&store, dir.path(), &cache);
        let beside = |g: &Graph| g.persist_range_indexes_beside_writes(dir.path(), 5, 3_600, &|| true).expect("beside");
        let wrote = Arc::new(std::sync::Mutex::new(None));
        let hook: engram_graph::MergeRaceHook = {
            let (wrote, at) = (Arc::clone(&wrote), dir.path().to_path_buf());
            Arc::new(move |g: &Graph| {
                // As the maintenance thread does, while the writer stands here.
                let n = std::thread::scope(|s| {
                    s.spawn(|| g.persist_range_indexes_beside_writes(&at, 5, 3_600, &|| true).expect("beside"))
                        .join()
                        .expect("the maintenance")
                });
                *wrote.lock().unwrap_or_else(|e| e.into_inner()) = Some(n);
            })
        };
        g.set_commit_record_hook_for_test(Some(hook));
        run_in_a_transaction(&g, "MATCH (p:Pallet {n: 77}) SET p.weight = 777777, p.code = 'held'");
        assert_eq!(
            *wrote.lock().unwrap_or_else(|e| e.into_inner()),
            Some(0),
            "a file was written over a commit whose changes no index holds yet"
        );
        assert_eq!(beside(&g), 2, "the premise: both files are written once the writer has recorded");
    }
    let c = after_a_kill("a held writer", dir.path());
    assert_eq!((count(&c, SERVED), count(&c, BUILT)), (2, 0), "{c:?}");
}

/// `q` in a transaction of its own, whose commit runs the record hook.
fn run_in_a_transaction(g: &Graph, q: &str) {
    g.begin_txn().expect("begins");
    run(g, q);
    g.commit_txn().expect("commits");
}

/// A KILL WITH NOTHING COMMITTED SINCE THE FILES, the log holding all they do:
/// adopted, with no file's answer other than the store's.
#[test]
fn a_kill_right_after_the_files_beside_writes_leaves_them_adopted() {
    let dir = TmpDir::new("kill-at-once");
    {
        let (store, cache) = open(dir.path());
        let g = due(&store, dir.path(), &cache);
        let wrote = g.persist_range_indexes_beside_writes(dir.path(), 5, 3_600, &|| true).expect("beside");
        assert_eq!(wrote, 2, "the premise: both written");
    }
    let c = after_a_kill("a kill right after the files", dir.path());
    assert_eq!((count(&c, SERVED), count(&c, BUILT)), (2, 0), "{c:?}");
}

/// THE SAME AFTER A COMPACTION MERGED THE SEGMENTS THEY NAME, given what was
/// written since: neither is adopted, and the indexes built answer the same.
#[test]
fn a_kill_after_a_compaction_merged_what_the_files_beside_writes_name_adopts_none() {
    let dir = TmpDir::new("kill-after-compaction");
    {
        let (store, cache) = open(dir.path());
        let g = due(&store, dir.path(), &cache);
        let wrote = g.persist_range_indexes_beside_writes(dir.path(), 5, 3_600, &|| true).expect("beside");
        assert_eq!(wrote, 2, "the premise: both written");
        write_on(&g, 60);
        settle(&store, dir.path(), &cache);
        store.compact_paged_to_dir(dir.path(), &cache).expect("the full compaction");
        write_on(&g, 80);
        store.sync_pending().expect("the commits are durable");
    }
    let c = after_a_kill("a compaction after the files", dir.path());
    assert_eq!((count(&c, SERVED), count(&c, GONE), count(&c, BUILT)), (0, 2, 2), "{c:?}");
}

/// Every file a stop writes, `(written, left)`.
fn at_stop(g: &Graph, dir: &Path) -> (usize, usize) {
    let done = g.persist_range_indexes_at_stop(dir, 5, 3_600, &|| true, &|_| true).expect("the stop's files");
    (done.written, done.left)
}

/// A DELETE THE LAST COMMIT BEFORE A STOP, in the tail and the log alone: the
/// files' stamp is that commit's, a tombstone, and the start after it answers
/// without the node, as one with no file does. And a label taken away last.
#[test]
fn a_delete_as_the_last_commit_before_a_stop_is_in_its_files() {
    for (tag, last) in [
        ("delete", "MATCH (p:Pallet {n: 88}) DETACH DELETE p"),
        ("label", "MATCH (p:Pallet {n: 88}) REMOVE p:Pallet"),
        ("property", "MATCH (p:Pallet {n: 88}) REMOVE p.weight, p.code"),
    ] {
        let dir = TmpDir::new(tag);
        {
            let (store, cache) = open(dir.path());
            let g = due(&store, dir.path(), &cache);
            run(&g, last);
            assert_eq!(at_stop(&g, dir.path()), (2, 0), "{tag}: the premise: both written");
        }
        let c = after_a_kill(tag, dir.path());
        assert_eq!((count(&c, SERVED), count(&c, BUILT)), (2, 0), "{tag}: {c:?}");
    }
}

/// THE CLOCK ABOVE THE LAST LOGGED COMMIT, as a load that skips the log leaves
/// it: a restart never sees those timestamps again, and nothing commits after a
/// stop to lift its clock past them. Stamped at the clock, every file of the
/// stop was refused as ahead of its store.
#[test]
fn a_stop_whose_clock_passed_what_the_log_records_leaves_its_files_adopted() {
    let dir = TmpDir::new("past-the-log");
    let clock = {
        let (store, cache) = open(dir.path());
        let g = due(&store, dir.path(), &cache);
        let theirs = on(&store, THEIRS);
        theirs.set_bulk_ingest(true).expect("a load that skips the log");
        run(&theirs, "UNWIND range(1, 50) AS i CREATE (:Crate {n: i})");
        theirs.set_bulk_ingest(false).expect("its end");
        assert_eq!(at_stop(&g, dir.path()), (2, 0), "the premise: both written");
        store.now_ts()
    };
    {
        let (store, _cache) = open(dir.path());
        assert!(store.clock_at_open().expect("a directory's open") < clock, "the premise: the log records none of the load");
    }
    let c = after_a_kill("a clock past the log", dir.path());
    assert_eq!((count(&c, BEHIND), count(&c, SERVED), count(&c, BUILT)), (0, 2, 0), "a start refused the files of a clean stop: {c:?}");
}

/// A GRAPH WITH NOTHING COMMITTED SINCE ITS OPEN stamps its files at what its
/// segments hold; one with no row at all has none written.
#[test]
fn a_graph_at_rest_since_its_open_and_one_with_no_row_at_a_stop() {
    let dir = TmpDir::new("at-rest");
    {
        let (store, cache) = open(dir.path());
        let _ = due(&store, dir.path(), &cache);
        settle(&store, dir.path(), &cache);
        store.compact_paged_to_dir(dir.path(), &cache).expect("the full compaction");
    }
    {
        let (store, _cache) = open(dir.path());
        let g = on(&store, MINE);
        let _ = looked(&g);
        assert_eq!(at_stop(&g, dir.path()), (2, 0), "a graph with no commit since its open");
        assert_eq!(at_stop(&on(&store, THEIRS), dir.path()), (0, 0), "a graph with no row");
    }
    let c = after_a_kill("at rest since its open", dir.path());
    assert_eq!((count(&c, SERVED), count(&c, BUILT)), (2, 0), "{c:?}");
}

/// FILES THAT NAME THE GRAPH'S SET AS IT STANDS are opened once for their
/// headers, and not at every call while the set stands.
#[test]
fn files_of_the_set_as_it_stands_are_looked_at_once() {
    const HEADER: &str = "graph.range index sidecar's header read beside writes";
    let dir = TmpDir::new("looked-at-once");
    let (store, cache) = open(dir.path());
    let g = persisted(&store, dir.path(), &cache, MINE);
    write_on(&g, 20);
    let headers = || {
        let (wrote, t) = engram_observe::with_trace(|| {
            g.persist_range_indexes_beside_writes(dir.path(), 5, 3_600, &|| true).expect("beside")
        });
        (wrote, t.counters().get(HEADER).copied().unwrap_or(0))
    };
    assert_eq!((headers(), headers()), ((0, 2), (0, 0)), "files of the set as it stands were read again");
    settle(&store, dir.path(), &cache);
    write_on(&g, 30);
    assert_eq!(headers().0, 2, "files were passed over once their set had moved");
}

/// A FILE WRITTEN BESIDE WRITES HOLDS COMMITS THE LOG ALONE HOLDS. A store
/// opened without the log has the very set the file names, and not those
/// commits: it is behind the file's stamp, refuses both and builds both.
#[test]
fn a_store_that_lost_its_log_refuses_a_file_written_beside_writes() {
    let dir = TmpDir::new("beside-lost-log");
    {
        let (store, cache) = open(dir.path());
        let g = declared_pallets(&store, dir.path(), &cache);
        let _ = looked(&g);
        write_on(&g, 20);
        let wrote = g.persist_range_indexes_beside_writes(dir.path(), 0, 3_600, &|| true).expect("beside");
        assert_eq!(wrote, 2, "the premise: both written beside the writes");
    }
    let (store, _cache) = Store::open_paged_dir(dir.path(), 1 << 20).expect("an open without its log");
    let g = on(&store, MINE);
    let (rows, c) = looked(&g);
    assert_eq!(
        (count(&c, BEHIND), count(&c, BUILT)),
        (2, 2),
        "a store without the commits a file holds adopted it: {c:?}"
    );
    answers_as_built("without the log", &rows);
}

/// TWO TENANTS: another tenant's writes and checkpoint after both persisted
/// leave this graph's set where its files name it, and they are adopted as
/// files of that set; the other tenant's own files are adopted over the set
/// they record, caught up over its writes. Neither builds.
#[test]
fn another_tenants_checkpoint_leaves_this_graphs_files_adopted_and_its_own_caught_up() {
    let dir = TmpDir::new("tenants");
    {
        let (store, cache) = open(dir.path());
        let _mine = persisted(&store, dir.path(), &cache, MINE);
        let theirs = persisted(&store, dir.path(), &cache, THEIRS);
        run(&theirs, "MATCH (p:Pallet) WHERE p.n <= 3 SET p.colour = 'grey'");
        settle(&store, dir.path(), &cache);
        store.sync_pending().expect("the commits are durable");
    }
    let (store, _cache) = open(dir.path());
    let (mine_rows, mine) = looked(&on(&store, MINE));
    let (theirs_rows, theirs) = looked(&on(&store, THEIRS));
    assert_eq!(
        (count(&mine, SERVED), count(&mine, OLDER), count(&mine, BUILT)),
        (2, 0, 0),
        "another tenant's checkpoint moved this graph's files off its set: {mine:?}"
    );
    assert_eq!(
        (count(&theirs, SERVED), count(&theirs, OLDER), count(&theirs, BUILT)),
        (2, 2, 0),
        "the tenant that wrote after its files did not adopt them over the set they record: {theirs:?}"
    );
    assert_eq!(count(&theirs, IDS), 6, "{theirs:?}");
    answers_as_built("this tenant", &mine_rows);
    answers_as_built("the other tenant", &theirs_rows);
}

/// The weight index's file of `MINE`'s graph in `dir`, its first segment's
/// greatest commit timestamp changed, and with `set_too` the set it records
/// made the identity of the parts as changed, as a writer without the keys
/// can compute it.
fn tamper_with_a_part(dir: &Path, label: u32, token: u32, set_too: bool) {
    let path = dir.join(engram_store::scoped_index_sidecar_name(MINE.0, MINE.1, label, token));
    let mut bytes = std::fs::read(&path).expect("the file");
    // The magic, the set, the count, then each part's sequence and
    // greatest commit timestamp.
    let count = u32::from_le_bytes(bytes[16..20].try_into().expect("the count")) as usize;
    assert!(count >= 1, "the premise: the file records its parts");
    let mut parts: Vec<(u64, u64)> = (0..count)
        .map(|i| {
            let at = 20 + 16 * i;
            let seq = u64::from_le_bytes(bytes[at..at + 8].try_into().expect("a sequence"));
            let ts = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().expect("a timestamp"));
            (seq, ts)
        })
        .collect();
    parts[0].1 ^= 1;
    bytes[28..36].copy_from_slice(&parts[0].1.to_le_bytes());
    if set_too {
        bytes[8..16].copy_from_slice(&Store::sealed_set_id_of(&parts).to_le_bytes());
    }
    std::fs::write(&path, &bytes).expect("write the tampered file");
}

/// A TAMPERED PART LIST, in the clear and in a store sealed at rest: the
/// weight index's file with a part's timestamp changed, its set left or made
/// the new parts' identity. In the clear the first is refused as parts not
/// its set's and the second by its binding, which covers the parts; sealed,
/// the first is refused as parts not its set's and the second by its
/// envelope, bound to the name, the set and the parts. Each is refused at
/// the open, never adopted, and its index built, while the code index's file
/// beside it is adopted over the set it records.
#[test]
fn a_tampered_part_list_is_refused_at_the_open_and_its_index_built() {
    for sealed in [false, true] {
        for set_too in [false, true] {
            let tag = format!("tampered-{sealed}-{set_too}");
            let dir = TmpDir::new(&tag);
            let ar = sealed.then(|| AtRest::new(ring(), Arc::new(|| 1)));
            let opened = |dir: &Path| match &ar {
                Some(ar) => open_sealed(dir, ar),
                None => open(dir),
            };
            let (label, token) = {
                let (store, cache) = opened(dir.path());
                let g = persisted(&store, dir.path(), &cache, MINE);
                run(&g, "MATCH (p:Pallet) WHERE p.n <= 4 SET p.colour = 'amber'");
                settle(&store, dir.path(), &cache);
                store.sync_pending().expect("the commits are durable");
                (g.label_token_peek("Pallet").expect("minted"), g.prop_token_peek("weight").expect("minted"))
            };
            tamper_with_a_part(dir.path(), label, token, set_too);
            let ((store, _cache), t) = engram_observe::with_trace(|| opened(dir.path()));
            let refusal = match (sealed, set_too) {
                (_, false) => PARTS_NOT_THE_SETS,
                (false, true) => UNDER_ANOTHER_NAME,
                (true, true) => SEALED_UNOPENED,
            };
            assert_eq!(count(t.counters(), refusal), 1, "{tag}: not refused at the open as it should be: {:?}", t.counters());
            assert_eq!(store.index_sidecars_at_open().loaded, 1, "{tag}: {}", store.index_sidecars_at_open());
            let g = on(&store, MINE);
            let (rows, c) = looked(&g);
            assert_eq!(
                (count(&c, OLDER), count(&c, BUILT)),
                (1, 1),
                "{tag}: the tampered file was adopted, or the other was not: {c:?}"
            );
            answers_as_built(&tag, &rows);
        }
    }
}

/// The writes a writer of its own thread makes, as a session's are, to
/// `g`: a weight moved, a pallet taken out of the label, one deleted, and a
/// crate brought into it, each picked by its `n`, which no index covers,
/// from `first` on; and with `rounds`, every pallet's weight moved that many
/// times, more changes than the property's log holds.
fn writes(g: &Graph, first: u32, rounds: u32) {
    std::thread::scope(|s| {
        s.spawn(|| {
            run(g, &format!("MATCH (p:Pallet {{n: {first}}}) SET p.weight = p.weight + 5000"));
            run(g, &format!("MATCH (p:Pallet {{n: {}}}) REMOVE p:Pallet", first + 1));
            run(g, &format!("MATCH (p:Pallet {{n: {}}}) DETACH DELETE p", first + 2));
            run(g, &format!("MATCH (c:Crate {{n: {}}}) SET c:Pallet, c.code = 'joined'", first % 50 + 1));
            for _ in 0..rounds {
                run(g, "MATCH (p:Pallet) SET p.weight = p.weight + 1");
            }
        });
    });
}

/// WRITES THROUGHOUT THE ADOPTION: a writer moves the indexed property, adds
/// and removes the label, and deletes nodes before the adoption's look,
/// between its walk and its publish, and between its publish and the next
/// look. The look after them catches the adopted index up from the
/// property's log, and its entries equal a fresh build's; and again with the
/// writes after the publish more than the log holds, which the next look
/// takes up again from the store.
#[test]
fn writes_before_during_and_after_an_older_set_adoption_reach_the_index() {
    for overflow in [false, true] {
        let tag = if overflow { "writes-overflow" } else { "writes" };
        let dir = TmpDir::new(tag);
        written_after_the_files(dir.path(), &["MATCH (p:Pallet {n: 10}) SET p.weight = 1010"]);
        let (store, _cache) = open(dir.path());
        let g = on(&store, MINE);
        writes(&g, 20, 0);
        engram_graph::set_range_sidecar_race_hook_for_test(
            RangeSidecarRace::AfterTheOlderSetWalk,
            Some(Box::new(|g: &Graph| writes(g, 30, 0))),
        );
        engram_graph::set_range_sidecar_race_hook_for_test(
            RangeSidecarRace::AfterTheOlderSetPublish,
            Some(Box::new(move |g: &Graph| writes(g, 40, if overflow { 50 } else { 0 }))),
        );
        let (_, t) = engram_observe::with_trace(|| g.range_index_rows_and_a_build_for_test("weight", Some("Pallet")));
        engram_graph::set_range_sidecar_race_hook_for_test(RangeSidecarRace::AfterTheOlderSetWalk, None);
        engram_graph::set_range_sidecar_race_hook_for_test(RangeSidecarRace::AfterTheOlderSetPublish, None);
        assert_eq!(count(t.counters(), OLDER), 1, "{tag}: the premise: adopted over the set it records: {:?}", t.counters());
        let (rows, t) = engram_observe::with_trace(|| {
            g.range_index_rows_and_a_build_for_test("weight", Some("Pallet")).expect("the declared index")
        });
        assert_eq!(rows.0, rows.1, "{tag}: the adopted index after the writes answers otherwise than a fresh build");
        if overflow {
            let c = t.counters();
            assert!(
                count(c, SERVED) + count(c, BUILT) >= 1,
                "{tag}: the look after more changes than the log holds did not take the index up again: {c:?}"
            );
        }
    }
}

/// A LABEL JOIN BETWEEN THE ADOPTION'S POINT AND THE LABEL LOG'S BIRTH. A
/// start's first look at the index takes its point, then reads the graph's
/// set — where a crate joins the label — and only then the label's members,
/// which make the label's log: the join is in no label log. The adoption
/// reads the crate again at its point, where it is no pallet, so the index
/// it publishes lacks it; the next look takes the join from the property's
/// log, which recorded it, and its entries equal a fresh build's (the path
/// ledger L-2084's adoption takes as well).
#[test]
fn a_label_join_between_the_adoptions_point_and_the_label_logs_birth_reaches_the_index() {
    let dir = TmpDir::new("join-window");
    written_after_the_files(dir.path(), &["MATCH (p:Pallet {n: 10}) SET p.colour = 'red'"]);
    let (store, _cache) = open(dir.path());
    let g = on(&store, MINE);
    engram_graph::set_range_sidecar_race_hook_for_test(
        RangeSidecarRace::BetweenItsChecks,
        Some(Box::new(|g: &Graph| {
            std::thread::scope(|s| {
                s.spawn(|| run(g, "MATCH (c:Crate {n: 7}) SET c:Pallet, c.code = 'joined'"));
            });
        })),
    );
    let (first, t) = engram_observe::with_trace(|| {
        g.range_index_rows_and_a_build_for_test("code", Some("Pallet")).expect("the declared index")
    });
    engram_graph::set_range_sidecar_race_hook_for_test(RangeSidecarRace::BetweenItsChecks, None);
    let c = t.counters();
    assert_eq!((count(c, OLDER), count(c, BUILT)), (1, 0), "the premise: adopted over the set it records: {c:?}");
    assert_eq!(
        count(c, IDS),
        2,
        "the premise: the walk met the pallet written after the file and the crate that joined: {c:?}"
    );
    assert_eq!(
        (first.0.len(), first.1.len()),
        (PALLETS, PALLETS + 1),
        "the premise: the join landed after the adoption's point"
    );
    let (rows, t) = engram_observe::with_trace(|| {
        g.range_index_rows_and_a_build_for_test("code", Some("Pallet")).expect("the declared index")
    });
    assert_eq!(count(t.counters(), BUILT), 0, "the look after the join built the index: {:?}", t.counters());
    assert_eq!(rows.0, rows.1, "a label join between the adoption's point and the label log's birth is missing");
    assert_eq!(rows.0.len(), PALLETS + 1, "the crate that joined is not indexed");
}

/// A HISTORY PURGE AFTER DELETES AND MOVED VALUES. Ten pallets deleted and
/// ten moved to other values after the files, and a purge: its rewrite
/// takes every segment, those the files name too, and the versions the
/// deletes and moves superseded with them. A start refuses both files as
/// their set gone, builds both indexes, and neither answers a deleted
/// pallet or a value moved away. A purge takes only what a write
/// superseded: what the files hold of a write after them is never adopted
/// over it (ledger L-2225).
#[test]
fn a_history_purge_after_deletes_adopts_no_file_and_answers_no_value_it_erased() {
    let dir = TmpDir::new("purge");
    {
        let (store, cache) = open(dir.path());
        let g = persisted(&store, dir.path(), &cache, MINE);
        run(&g, "MATCH (p:Pallet) WHERE p.n <= 10 DETACH DELETE p");
        run(&g, "MATCH (p:Pallet) WHERE p.n > 10 AND p.n <= 20 SET p.weight = p.weight + 5000, p.code = 'moved'");
        settle(&store, dir.path(), &cache);
        store.compact_paged_purging(dir.path(), &cache, None).expect("the purge's rewrite");
        store.sync_pending().expect("the commits are durable");
    }
    let (store, _cache) = open(dir.path());
    let g = on(&store, MINE);
    let (rows, c) = looked(&g);
    assert_eq!(
        (count(&c, GONE), count(&c, SERVED), count(&c, BUILT)),
        (2, 0, 2),
        "a file written before a purge's deletes was not refused: {c:?}"
    );
    answers_as_built("after a purge", &rows);
    let (weights, codes) = (&rows[0].0, &rows[1].0);
    assert_eq!((weights.len(), codes.len()), (PALLETS - 10, PALLETS - 10), "the deleted pallets are answered");
    assert!(
        weights.iter().any(|(k, _)| *k == engram_store::IndexKey::Int(21))
            && codes.iter().any(|(k, _)| *k == engram_store::IndexKey::Str(b"p-21".to_vec())),
        "the control: a pallet neither deleted nor moved is not answered under its values"
    );
    for n in 1..=20i64 {
        assert!(
            !weights.iter().any(|(k, _)| *k == engram_store::IndexKey::Int(n)),
            "the weight {n}, deleted or moved away, is answered"
        );
        let code = engram_store::IndexKey::Str(format!("p-{n}").into_bytes());
        assert!(!codes.iter().any(|(k, _)| *k == code), "the code p-{n}, deleted or moved away, is answered");
    }
}

/// A GRAPH'S ERASURE. `DROP NAMESPACE`'s completion, in a life whose open
/// loaded the graph's range-index files, lets go of the copies the store
/// holds of them and removes each from the directory, and the purge after
/// it drops the graph's rows. A restart,
/// which completes the drop again as every start does, holds no copy of the
/// graph's files and answers none of its values from any index; another
/// tenant's indexes answer as built (ledger L-2225).
#[test]
fn a_graphs_erasure_leaves_no_file_of_it_and_answers_none_of_its_values_after_a_restart() {
    let dir = TmpDir::new("erasure");
    let files = |coord: (Realm, Namespace)| engram_store::scoped_index_sidecars(dir.path(), coord.0, coord.1).len();
    {
        let (store, cache) = open(dir.path());
        let _mine = persisted(&store, dir.path(), &cache, MINE);
        let _theirs = persisted(&store, dir.path(), &cache, THEIRS);
        assert_eq!((files(MINE), files(THEIRS)), (2, 2), "the premise: each graph's two files");
    }
    {
        let (store, cache) = open(dir.path());
        assert_eq!(store.persisted_unheld(MINE.0, MINE.1).len(), 2, "the premise: the open loaded the two copies");
        let mine = Arc::new(on(&store, MINE));
        let done = engram_graph::complete_namespace_drop(&store, Some(dir.path()), MINE.0, MINE.1, &[mine]);
        assert_eq!(done.indexes_forgotten, 2, "{done:?}");
        assert!(done.files_removed >= 2, "{done:?}");
        assert_eq!((files(MINE), files(THEIRS)), (0, 2), "an erased graph's file was left, or another's removed");
        store.compact_paged_purging(dir.path(), &cache, None).expect("the purge's rewrite");
        store.sync_pending().expect("the commits are durable");
    }
    let (store, _cache) = open(dir.path());
    assert!(store.persisted_unheld(MINE.0, MINE.1).is_empty(), "the open loaded a copy of an erased graph's index");
    let mine = Arc::new(on(&store, MINE));
    engram_graph::complete_namespace_drop(&store, Some(dir.path()), MINE.0, MINE.1, &[Arc::clone(&mine)]);
    for p in DECLARED {
        let rows = mine.range_index_rows_and_a_build_for_test(p, Some("Pallet"));
        assert!(
            rows.as_ref().is_none_or(|(looked, fresh)| looked.is_empty() && fresh.is_empty()),
            "an index over `{p}` answers a value of the erased graph: {rows:?}"
        );
    }
    assert_eq!(files(MINE), 0, "a file of the erased graph is in the directory after the restart");
    let (rows, _) = looked(&on(&store, THEIRS));
    answers_as_built("another tenant's", &rows);
    assert_eq!(rows[0].0.len(), PALLETS, "another tenant's index lost rows");
}

const MID_WRITE: &str = "graph.range index sidecar deferred: a write of this graph landed mid-write";

/// The two declared indexes of this graph on `store` over 400 pallets,
/// checkpointed, and nothing persisted.
fn declared_pallets(store: &Store, dir: &Path, cache: &Arc<BlockCache>) -> Graph {
    let g = on(store, MINE);
    run(&g, "CREATE INDEX pallet_weight FOR (p:Pallet) ON (p.weight)");
    run(&g, "CREATE INDEX pallet_code FOR (p:Pallet) ON (p.code)");
    run(&g, "UNWIND range(1, 400) AS i CREATE (:Pallet {n: i, weight: i, code: 'p-' + toString(i)})");
    settle(store, dir, cache);
    g
}

/// A NAMED SEGMENT HOLDS ROWS ABOVE THE INDEX'S OWN POINT. Both indexes are
/// built, then thirty pallets are given a colour, which neither covers, and
/// checkpointed: the persist finds both current, and writes each stamped at
/// its own point, under a set one of whose segments holds commits above it.
/// An adoption's catch-up reads nothing in a named segment, so the file is
/// right only if its index holds every row there, those above its point
/// included. After a restart, writes that move and delete pallets, and
/// another restart, both files are adopted over the set they record, the
/// catch-up reads again exactly the nodes written after the persist — not
/// the thirty in the named segment — and both answer as a fresh build does
/// (ledger L-2225).
#[test]
fn a_named_segment_holding_commits_above_the_index_point_is_held_by_the_file_and_not_read_again() {
    let dir = TmpDir::new("named-above");
    {
        let (store, cache) = open(dir.path());
        let g = declared_pallets(&store, dir.path(), &cache);
        let (rows, _) = looked(&g);
        answers_as_built("before the other property's writes", &rows);
        run(&g, "MATCH (p:Pallet) WHERE p.n <= 30 SET p.colour = 'red'");
        settle(&store, dir.path(), &cache);
        assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 2, "the premise: both persisted");
        store.sync_pending().expect("the commits are durable");
    }
    {
        let (store, cache) = open(dir.path());
        let g = on(&store, MINE);
        let (label, token) = (g.label_token_peek("Pallet").expect("minted"), g.prop_token_peek("weight").expect("minted"));
        let stamp = store.persisted_scoped_index_with_set(MINE.0, MINE.1, label, token).expect("loaded").0.as_of();
        let parts = store.persisted_index_parts(MINE.0, MINE.1, label, token).expect("the file records its parts");
        assert!(
            parts.iter().any(|&(_, newest)| newest > stamp),
            "the premise: a segment the file names holds commits above its stamp {stamp}: {parts:?}"
        );
        run(&g, "MATCH (p:Pallet) WHERE p.n > 380 SET p.weight = p.weight + 1000, p.code = p.code + '-moved'");
        run(&g, "MATCH (p:Pallet {n: 379}) DETACH DELETE p");
        settle(&store, dir.path(), &cache);
        store.sync_pending().expect("the commits are durable");
    }
    let (store, _cache) = open(dir.path());
    let g = on(&store, MINE);
    let (rows, c) = looked(&g);
    assert_eq!((count(&c, OLDER), count(&c, BUILT)), (2, 0), "not adopted over the set the files record: {c:?}");
    assert_eq!(
        count(&c, IDS),
        2 * 21,
        "the catch-up read again other than the 21 nodes written after the persist, once for each index: {c:?}"
    );
    answers_as_built("a named segment above the index's point", &rows);
    assert_eq!(rows[0].0.len(), PALLETS - 1, "the deleted pallet is answered, or another is missing");
}

/// A WRITE BETWEEN THE PERSIST'S LOOK AND ITS READ OF THE SET. The persist
/// takes the first index, and a writer moves a pallet's weight and
/// checkpoints it before the persist reads the graph's segments: the set
/// it reads names a segment holding a commit of the graph's that the index
/// it took may not hold, and that file is deferred, never written; the
/// second index, taken after the write, is written. The next persist writes
/// the first; a restart adopts both, with nothing built, and each answers as
/// a fresh build does (ledger L-2225).
#[test]
fn a_write_between_the_persists_look_and_its_read_of_the_set_defers_the_file() {
    let dir = TmpDir::new("look-then-write");
    {
        let (store, cache) = open(dir.path());
        let g = declared_pallets(&store, dir.path(), &cache);
        let (writer_store, writer_dir, writer_cache) = (store.clone(), dir.path().to_path_buf(), Arc::clone(&cache));
        engram_graph::set_persist_race_hook_for_test(Some(Box::new(move |g: &Graph| {
            std::thread::scope(|s| {
                s.spawn(|| {
                    run(g, "MATCH (p:Pallet {n: 5}) SET p.weight = 9005");
                    settle(&writer_store, &writer_dir, &writer_cache);
                });
            });
        })));
        let (written, t) = engram_observe::with_trace(|| g.persist_indexes_behind(dir.path()).expect("persist"));
        engram_graph::set_persist_race_hook_for_test(None);
        assert_eq!(
            (written, count(t.counters(), MID_WRITE)),
            (1, 1),
            "a file whose index was taken before a write the set it records holds was not deferred: {:?}",
            t.counters()
        );
        assert_eq!(
            engram_store::scoped_index_sidecars(dir.path(), MINE.0, MINE.1).len(),
            1,
            "the deferred file was written"
        );
        assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 1, "the deferred file was not written next");
        store.sync_pending().expect("the commits are durable");
    }
    let (store, _cache) = open(dir.path());
    let g = on(&store, MINE);
    let (rows, c) = looked(&g);
    assert_eq!((count(&c, SERVED), count(&c, BUILT)), (2, 0), "{c:?}");
    answers_as_built("a write between the look and the set's read", &rows);
    assert!(
        rows[0].0.iter().any(|(k, _)| *k == engram_store::IndexKey::Int(9005)),
        "the weight written between the look and the set's read is not answered"
    );
}

/// A FILE OF AN INDEX THAT HOLDS A VALUE IT LEAVES OUT, and nodes given such a value since it
/// was written: written at rest and beside writes, adopted by the next start with none built,
/// and answering as a build does. A list with a NaN and a long one are under no key, a boolean
/// under one of its own.
#[test]
fn a_file_beside_values_the_index_cannot_order_is_adopted_and_caught_up() {
    let others = |g: &Graph, from: u32| {
        run(g, &format!("MATCH (p:Pallet) WHERE p.n >= {from} AND p.n < {from} + 3 SET p.weight = [0.0 / 0.0], p.code = range(1, 300)"));
        run(g, &format!("MATCH (p:Pallet) WHERE p.n >= {from} + 6 AND p.n < {from} + 9 SET p.weight = true, p.code = [p.n]"));
        run(g, &format!("MATCH (p:Pallet {{n: {}}}) SET p.weight = 5000, p.code = 'back'", from + 1));
        run(g, &format!("MATCH (p:Pallet {{n: {}}}) SET p.weight = 6000, p.code = 'moved'", from + 5));
    };
    for beside in [false, true] {
        let dir = TmpDir::new("unordered");
        {
            let (store, cache) = open(dir.path());
            let g = persisted(&store, dir.path(), &cache, MINE);
            others(&g, 20);
            settle(&store, dir.path(), &cache);
            drop(g);
            drop((store, cache));
            // Opened again with no file and built: the files written now are of a build that
            // met them.
            for entry in std::fs::read_dir(dir.path()).expect("the directory").flatten() {
                if entry.file_name().to_string_lossy().starts_with("idx-") {
                    std::fs::remove_file(entry.path()).expect("removed");
                }
            }
            let (store, cache) = open(dir.path());
            let g = on(&store, MINE);
            let written = if beside {
                looked(&g);
                others(&g, 40);
                g.persist_range_indexes_beside_writes(dir.path(), 5, 3_600, &|| true).expect("beside")
            } else {
                g.persist_indexes_behind(dir.path()).expect("persist")
            };
            assert_eq!(written, 2, "beside writes {beside}: an index that holds such a value was not written");
            others(&g, 60);
            settle(&store, dir.path(), &cache);
            store.sync_pending().expect("the commits are durable");
        }
        let (store, _cache) = open(dir.path());
        let (rows, c) = looked(&on(&store, MINE));
        assert_eq!((count(&c, SERVED), count(&c, BUILT)), (2, 0), "beside writes {beside}: a start built what it had a file of: {c:?}");
        answers_as_built("values it cannot order", &rows);
    }
}

/// A FILE OF AN INDEX THAT HELD EVERY VALUE, and nodes given since a value it cannot order: the
/// next start adopts it and it says that it does not hold every value.
#[test]
fn a_file_caught_up_over_a_value_the_index_cannot_order_says_so() {
    for (given, told) in [
        ("SET p.weight = [0.0 / 0.0], p.code = range(1, 300)", true),
        ("SET p.weight = [p.n], p.code = true", false),
        ("SET p.colour = true", false),
    ] {
        let dir = TmpDir::new("told");
        written_after_the_files(dir.path(), &[&format!("MATCH (p:Pallet) WHERE p.n <= 3 {given}")]);
        let (store, _cache) = open(dir.path());
        let g = on(&store, MINE);
        let (rows, c) = looked(&g);
        assert_eq!((count(&c, SERVED), count(&c, BUILT)), (2, 0), "{c:?}");
        answers_as_built(given, &rows);
        for p in DECLARED {
            let left_out = g.range_index_values_left_out_for_test(p, Some("Pallet")).expect("the declared index");
            assert_eq!(left_out > 0, told, "`{given}`: what the adopted index over `{p}` says of the values it left out");
        }
    }
}
