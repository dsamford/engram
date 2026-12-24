#![allow(clippy::disallowed_methods)]
//! A start after an unclean stop adopts every persisted range index, and
//! catches each up over what its graph wrote since its file (ledger L-2084).
//!
//! A range-index sidecar names the sealed set of its graph it was written
//! over, and was adopted only while that was the graph's set still, with
//! none of the graph's rows in the tail and nothing committed since the
//! open. A start after an unclean stop replays what its log alone held, and
//! a server's boot seals and spills it before the warm: that moved the set
//! of every graph written since the last persist, and every index was
//! refused. Under a shadow's writes the graph's first commit refused every
//! index the warm had not yet adopted, and the maintenance tick let go of
//! every one the store had loaded. On a loaded server each start rebuilt all 810 of
//! its range indexes and 97 composites. Now a file named for the graph's set
//! as the store's open found it, or as it stands, is adopted, and caught up
//! over the graph's node records outside those segments: every index is
//! adopted with none rebuilt, and answers as a fresh build does.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::paged::BlockCache;

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));

const SERVED: &str = "graph.range index served from disk, scoped to its label";
const CAUGHT_UP: &str = "graph.range index served from disk, caught up over its graph's writes since its file";
const BUILT: &str = "graph.range index builds";
const OLDER: &str = "graph.range index adopted over an older sealed set, caught up over what followed it";

/// A temp dir that removes itself; unique by pid + a process-local counter.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-idx-unclean-{tag}-{}-{}",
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

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// The paged directory opened with its WAL, as a server opens it.
fn open(dir: &Path) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("open the paged directory")
}

/// What a server's tick does before it persists, and its boot does with what
/// its store's open replayed before it warms: the tail sealed, spilled to a
/// file, and the log checkpointed behind it.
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

/// The two declared indexes, `:Item(code)` and `:Item(rank)`.
const DECLARED: [&str; 2] = ["code", "rank"];

/// A directory whose graph persisted its two declared indexes over 600
/// items in two segments, then wrote what only its log holds — items
/// created, ranks moved, one deleted, one taken out of the label, one code
/// removed — and was killed: nothing sealed, spilled or checkpointed since.
fn killed_after_writes_its_log_alone_holds(dir: &Path) {
    let (store, cache) = open(dir);
    let g = Graph::new(store.clone(), MINE.0, MINE.1);
    run(&g, "CREATE INDEX item_code FOR (n:Item) ON (n.code)");
    run(&g, "CREATE INDEX item_rank FOR (n:Item) ON (n.rank)");
    run(&g, "UNWIND range(1, 300) AS i CREATE (:Item {code: 'c-' + toString(i), rank: i})");
    settle(&store, dir, &cache);
    run(&g, "UNWIND range(301, 600) AS i CREATE (:Item {code: 'c-' + toString(i), rank: i})");
    settle(&store, dir, &cache);
    assert_eq!(g.persist_indexes_behind(dir).expect("persist"), 2, "the premise: both declared indexes persisted");
    run(&g, "UNWIND range(601, 640) AS i CREATE (:Item {code: 'c-' + toString(i), rank: i})");
    run(&g, "MATCH (n:Item) WHERE n.rank <= 20 SET n.rank = n.rank + 1000");
    run(&g, "MATCH (n:Item {rank: 451}) DETACH DELETE n");
    run(&g, "MATCH (n:Item {rank: 452}) REMOVE n:Item");
    run(&g, "MATCH (n:Item {rank: 453}) REMOVE n.code");
    store.sync_pending().expect("the commits are durable in the log");
}

/// A START AFTER AN UNCLEAN STOP ADOPTS EVERY PERSISTED RANGE INDEX WITH NONE
/// REBUILT. The store reopens and replays what its log alone held; in one
/// arm the boot seals and spills it before the warm, as a server's does,
/// which moves the graph's sealed set, and in the other it is left in the
/// tail. Then the graph writes before its warm adopts anything, as a
/// shadow's first statements do, and the maintenance tick asks what to let
/// go of. The warm's looks then serve both declared indexes from their
/// files, caught up, with none built, and each answers as a fresh build of
/// the store's rows does: the replayed and the new rows in it, the deleted,
/// relabelled and cleared ones out.
#[test]
fn a_start_after_an_unclean_stop_adopts_every_persisted_range_index_with_none_rebuilt() {
    for boot_seals in [true, false] {
        let arm = if boot_seals {
            "its boot sealed what it replayed"
        } else {
            "what it replayed left in the tail"
        };
        let dir = TmpDir::new(if boot_seals { "sealed" } else { "tail" });
        killed_after_writes_its_log_alone_holds(dir.path());
        let (store, cache) = open(dir.path());
        assert!(store.records_replayed_at_open() > 0, "{arm}: the premise: the start replays what its log alone held");
        if boot_seals {
            settle(&store, dir.path(), &cache);
        }
        let g = Graph::new(store.clone(), MINE.0, MINE.1);
        let named: Vec<u64> = engram_store::scoped_index_sidecars(dir.path(), MINE.0, MINE.1)
            .into_iter()
            .filter_map(|(label, token)| engram_store::scoped_index_sidecar_set(dir.path(), MINE.0, MINE.1, label, token))
            .collect();
        assert_eq!(named.len(), 2, "{arm}: the premise: two sidecars, each naming a set");
        if boot_seals {
            assert!(
                named.iter().all(|set| *set != g.derived_set_id()),
                "{arm}: the premise: the boot's seal moved the graph's set past the one its files name"
            );
        }
        let (rows, t) = engram_observe::with_trace(|| {
            // The shadow's first writes, before the warm: the second seeks
            // the rank index as it matches.
            run(&g, "CREATE (:Item {code: 'c-new', rank: 5000})");
            run(&g, "MATCH (n:Item {rank: 300}) SET n.code = 'c-moved'");
            // A maintenance tick, which runs beside the warm.
            g.let_go_of_persisted_indexes_past_adoption();
            DECLARED
                .iter()
                .map(|p| g.range_index_rows_and_a_build_for_test(p, Some("Item")).expect("the declared index"))
                .collect::<Vec<_>>()
        });
        let c = t.counters();
        assert_eq!(
            (count(c, SERVED), count(c, BUILT)),
            (2, 0),
            "{arm}: a start after an unclean stop, its graph written before the warm, refused its persisted range \
             indexes and rebuilt them: {c:?}"
        );
        assert_eq!(count(c, CAUGHT_UP), 2, "{arm}: the adopted indexes were not caught up: {c:?}");
        for (p, (adopted, fresh)) in DECLARED.iter().zip(&rows) {
            assert_eq!(adopted, fresh, "{arm}: the adopted index over `{p}` answers otherwise than a fresh build");
        }
        // And they are caught up from the log beside it after that, as after
        // a build.
        run(&g, "MATCH (n:Item {rank: 5000}) SET n.rank = 5001, n.code = 'c-newer'");
        let (later, t) = engram_observe::with_trace(|| {
            DECLARED
                .iter()
                .map(|p| g.range_index_rows_and_a_build_for_test(p, Some("Item")).expect("the declared index"))
                .collect::<Vec<_>>()
        });
        assert_eq!(count(t.counters(), BUILT), 0, "{arm}: a write after the adoption rebuilt an index: {:?}", t.counters());
        for (p, (adopted, fresh)) in DECLARED.iter().zip(&later) {
            assert_eq!(adopted, fresh, "{arm}: after a write the index over `{p}` answers otherwise than a fresh build");
        }
    }
}

/// A FILE OVER A SET THE GRAPH HAS LEFT BEFORE THE STOP IS ADOPTED OVER THAT
/// SET (ledger L-2225). A write of the graph's sealed into a segment before
/// the stop is one of the files the open finds: neither the set as it
/// stands nor the one the open found is the file's. The segment the file
/// names stands, so the index is adopted over it, caught up over the node
/// the later segment holds, with none rebuilt; and the tick lets go of what
/// the store loaded of it once its slot holds the index.
#[test]
fn a_range_index_sidecar_over_a_set_its_graph_left_before_the_stop_is_adopted_over_that_set() {
    let dir = TmpDir::new("left");
    {
        let (store, cache) = open(dir.path());
        let g = Graph::new(store.clone(), MINE.0, MINE.1);
        run(&g, "CREATE INDEX item_code FOR (n:Item) ON (n.code)");
        run(&g, "UNWIND range(1, 300) AS i CREATE (:Item {code: 'c-' + toString(i)})");
        settle(&store, dir.path(), &cache);
        assert_eq!(g.persist_indexes_behind(dir.path()).expect("persist"), 1, "the premise: the index persisted");
        run(&g, "CREATE (:Item {code: 'c-sealed'})");
        settle(&store, dir.path(), &cache);
    }
    let (store, _cache) = open(dir.path());
    let g = Graph::new(store.clone(), MINE.0, MINE.1);
    let loaded = |g: &Graph| {
        let (Some(label), Some(prop)) = (g.label_token_peek("Item"), g.prop_token_peek("code")) else {
            return false;
        };
        store.persisted_scoped_index_with_set(MINE.0, MINE.1, label, prop).is_some()
    };
    assert!(loaded(&g), "the premise: the open loaded the file");
    let (rows, t) = engram_observe::with_trace(|| g.range_index_rows_and_a_build_for_test("code", Some("Item")).expect("the index"));
    assert_eq!(
        (count(t.counters(), SERVED), count(t.counters(), OLDER), count(t.counters(), BUILT)),
        (1, 1, 0),
        "a range-index sidecar over a set whose segment stands was not adopted over it: {:?}",
        t.counters()
    );
    assert_eq!(rows.0, rows.1, "the adopted index answers otherwise than a fresh build");
    assert_eq!(rows.0.len(), 301, "the premise: the index holds the item the later segment holds");
    g.let_go_of_persisted_indexes_past_adoption();
    assert!(!loaded(&g), "a sidecar whose slot holds its index was held in memory");
}

const SEGMENTS_WALKED: &str = "graph.segments sealed since the store's open walked for a range index's adoption";

/// AN ADOPTION'S CATCH-UP WALKS EACH SEGMENT SEALED SINCE THE OPEN ONCE, AND
/// THROUGH THE SCAN POLICY (the review of ledger L-2084). The catch-up read
/// the node records the segments sealed since the open hold at every
/// adoption the graph had committed before — nearly every one of the warm's
/// 900 under the replay's writes — through the block cache's promoting
/// policy, while the warm's cache evicted about every block it read. Here
/// the boot seals what its open replayed into a segment, the first adoption
/// walks it through the scan policy, the graph writes, and the second
/// adoption walks no segment again: its catch-up reads the tail alone, and
/// both answer as a fresh build does.
#[test]
fn an_adoptions_catch_up_walks_each_segment_sealed_since_the_open_once_through_the_scan_policy() {
    let dir = TmpDir::new("walked");
    killed_after_writes_its_log_alone_holds(dir.path());
    let (store, cache) = open(dir.path());
    settle(&store, dir.path(), &cache);
    let g = Graph::new(store.clone(), MINE.0, MINE.1);
    run(&g, "CREATE (:Item {code: 'c-new', rank: 5000})");
    let (first, t) = engram_observe::with_trace(|| g.range_index_rows_and_a_build_for_test("code", Some("Item")));
    let c = t.counters();
    let (adopted, fresh) = first.expect("the index over `code`");
    assert_eq!((count(c, SERVED), count(c, BUILT)), (1, 0), "the premise: the first index was adopted: {c:?}");
    assert_eq!(adopted, fresh, "the index over `code` answers otherwise than a fresh build");
    assert!(count(c, SEGMENTS_WALKED) >= 1, "the premise: the first adoption walked the segment the boot sealed: {c:?}");
    assert!(
        count(c, "paged.block cache scan hit") + count(c, "paged.block cache scan miss") > 0,
        "the catch-up read the segments sealed since the open through the promoting policy: {c:?}"
    );
    // A write that seeks no index, so the second is adopted below.
    run(&g, "CREATE (:Item {code: 'c-later', rank: 6000})");
    let (second, t) = engram_observe::with_trace(|| g.range_index_rows_and_a_build_for_test("rank", Some("Item")));
    let c = t.counters();
    let (adopted, fresh) = second.expect("the index over `rank`");
    assert_eq!((count(c, SERVED), count(c, BUILT)), (1, 0), "the premise: the second index was adopted: {c:?}");
    assert_eq!(adopted, fresh, "the index over `rank` answers otherwise than a fresh build");
    assert_eq!(
        count(c, SEGMENTS_WALKED),
        0,
        "an adoption after the graph wrote walked the segments sealed since the open again: {c:?}"
    );
}

/// AN ADOPTION'S CATCH-UP IS RESERVED AS A BUILD IS (the review of ledger
/// L-2084). The ids it walked, the flags it tested and the changes it made
/// were held outside the build budget and the memory ceiling, O(the rows the
/// graph wrote since the open), on the warm's path and on a query's, where
/// the partition-wide arm reserves its restriction. Here the graph's share of
/// the derived-index bytes holds no catch-up's room, nor the build the slot
/// goes on to: neither is caught up or built outside it.
#[test]
fn an_adoptions_catch_up_is_held_to_its_graphs_share_as_a_build_is() {
    let dir = TmpDir::new("share");
    killed_after_writes_its_log_alone_holds(dir.path());
    let (store, cache) = open(dir.path());
    settle(&store, dir.path(), &cache);
    let g = Graph::new(store.clone(), MINE.0, MINE.1);
    run(&g, "CREATE (:Item {code: 'c-new', rank: 5000})");
    g.set_derived_index_budget(4 << 10);
    let (looked, t) = engram_observe::with_trace(|| g.range_index_rows_and_a_build_for_test("code", Some("Item")));
    let c = t.counters();
    assert_eq!(
        (count(c, SERVED), count(c, BUILT)),
        (0, 0),
        "an adoption whose catch-up its graph's share has no room for was caught up outside it: {c:?}"
    );
    assert!(looked.is_none(), "the declined index answered");
}

/// A directory whose graph persisted its declared `:Item(code)` index over
/// 600 items, beside `tags` `:Tag` nodes no index is declared over, then
/// created `more` items that only its log holds, and was killed: nothing
/// sealed, spilled or checkpointed since.
fn killed_after_many_creates_its_log_alone_holds(dir: &Path, more: u64, tags: u64) {
    let (store, cache) = open(dir);
    let g = Graph::new(store.clone(), MINE.0, MINE.1);
    run(&g, "CREATE INDEX item_code FOR (n:Item) ON (n.code)");
    run(&g, "UNWIND range(1, 600) AS i CREATE (:Item {code: 'c-' + toString(i)})");
    if tags > 0 {
        run(&g, &format!("UNWIND range(1, {tags}) AS i CREATE (:Tag {{t: i}})"));
    }
    settle(&store, dir, &cache);
    assert_eq!(g.persist_indexes_behind(dir).expect("persist"), 1, "the premise: the declared index persisted");
    run(
        &g,
        &format!("UNWIND range(601, {}) AS i CREATE (:Item {{code: 'c-' + toString(i)}})", 600 + more),
    );
    store.sync_pending().expect("the commits are durable in the log");
}

/// The directory of [`killed_after_many_creates_its_log_alone_holds`]
/// opened again, its boot's seal settled, and its graph: what it replayed
/// in a segment sealed since the open.
fn reopened(dir: &Path) -> Graph {
    let (store, cache) = open(dir);
    settle(&store, dir, &cache);
    Graph::new(store, MINE.0, MINE.1)
}

/// Its catch-up given up for want of room, the slot went on to its build.
const NOT_ADOPTED: &str =
    "graph.range index sidecar not adopted: its catch-up had no room, so the slot goes on to its build";
/// What a build's room let go of to fit its graph's share.
const LET_GO: &str = "graph.derived build fitted its graph's share once undeclared indexes were let go of";

/// EVERY STEP OF AN ADOPTION'S CATCH-UP IS HELD TO ITS GRAPH'S SHARE (the
/// re-review of ledger L-2084). Only the catch-up's first step, a small
/// build's megabyte, was charged to the share: each step it grew by after
/// that was held to the memory ceiling alone, and with no ceiling set to
/// nothing, so a catch-up of many megabytes went ahead over a graph whose
/// share is a few, and the graph's other builds were judged as if it held
/// one. Here the graph created 12,000 items since its file, a catch-up of
/// about 4 MB, under a share of 2 MB: the adoption is given up, and the slot
/// goes on to its build, about 1.8 MB, which the share holds (the second
/// re-review of ledger L-2084): the index answers as a fresh build does. The
/// control, over a directory of its own: under a share that holds the
/// catch-up, the same adoption is served, caught up, as a fresh build
/// answers.
#[test]
fn every_step_of_an_adoptions_catch_up_is_held_to_its_graphs_share() {
    let dir = TmpDir::new("steps");
    killed_after_many_creates_its_log_alone_holds(dir.path(), 12_000, 0);
    let g = reopened(dir.path());
    g.set_derived_index_budget(2 << 20);
    let (looked, t) = engram_observe::with_trace(|| g.range_index_rows_and_a_build_for_test("code", Some("Item")));
    let c = t.counters();
    assert_eq!(
        (count(c, SERVED), count(c, NOT_ADOPTED), count(c, BUILT)),
        (0, 1, 1),
        "an adoption whose catch-up passed its graph's share after its first step was caught up outside it, or its \
         slot built nothing: {c:?}"
    );
    let (built, fresh) = looked.expect("the index over `code`, built within its share");
    assert_eq!(built, fresh, "the index built in place of the adoption answers otherwise than a fresh build");
    let control = TmpDir::new("steps-control");
    killed_after_many_creates_its_log_alone_holds(control.path(), 12_000, 0);
    let g = reopened(control.path());
    g.set_derived_index_budget(64 << 20);
    let (looked, t) = engram_observe::with_trace(|| g.range_index_rows_and_a_build_for_test("code", Some("Item")));
    let c = t.counters();
    assert_eq!(
        (count(c, SERVED), count(c, CAUGHT_UP), count(c, BUILT)),
        (1, 1, 0),
        "the premise: under a share that holds its catch-up the index is adopted, caught up: {c:?}"
    );
    let (adopted, fresh) = looked.expect("the index over `code`");
    assert_eq!(adopted.len(), 12_600, "the premise: the adopted index holds every item");
    assert_eq!(adopted, fresh, "the adopted index answers otherwise than a fresh build");
}

/// The undeclared scoped index over `:Tag(t)`, built by a seek, and what the
/// graph's range indexes hold once it is.
fn an_undeclared_index(g: &Graph) -> u64 {
    let seek = g.index_probe_eq_scoped("t", &Value::Int(3), None, Some("Tag")).expect("a seek");
    assert_eq!(seek.map(|ids| ids.len()), Some(1), "the premise: the undeclared index serves its seek");
    g.memory_report().range_index_bytes as u64
}

/// AN ADOPTION ITS SHARE HAS NO ROOM FOR IS BUILT, AND LETS GO OF NOTHING
/// (the second re-review of ledger L-2084). A catch-up that did not fit its
/// graph's share declined the slot, so a declared index whose build fits
/// was served neither adopted nor built, and its label was scanned at every
/// look; and the catch-up's first step had already let go of the graph's
/// undeclared indexes to make a megabyte of room. Here 5,000 items were
/// created since the file, a catch-up of about 1.5 MB, under a share that
/// holds the undeclared index and less than a megabyte more: the adoption is
/// given up, the slot builds the index, about 0.8 MB, within its share, and
/// the undeclared index stays in the cache.
#[test]
fn an_adoption_its_share_has_no_room_for_is_built_and_lets_go_of_nothing() {
    let dir = TmpDir::new("built");
    killed_after_many_creates_its_log_alone_holds(dir.path(), 5_000, 3_000);
    let g = reopened(dir.path());
    let undeclared = an_undeclared_index(&g);
    assert!(
        (64 << 10..1 << 20).contains(&undeclared),
        "the premise: the undeclared index holds between 64 KiB and a megabyte: {undeclared}"
    );
    g.set_derived_index_budget((undeclared + (960 << 10)) as usize);
    let (looked, t) = engram_observe::with_trace(|| g.range_index_rows_and_a_build_for_test("code", Some("Item")));
    let c = t.counters();
    assert_eq!(
        (count(c, SERVED), count(c, NOT_ADOPTED), count(c, BUILT)),
        (0, 1, 1),
        "a declared index whose build fits its graph's share was served neither adopted nor built: {c:?}"
    );
    assert_eq!(count(c, LET_GO), 0, "an adoption given up let go of the graph's undeclared index: {c:?}");
    let (built, fresh) = looked.expect("the index over `code`, built within its share");
    assert_eq!(built.len(), 5_600, "the premise: the built index holds every item");
    assert_eq!(built, fresh, "the built index answers otherwise than a fresh build");
    assert_eq!(
        g.memory_report().range_indexes,
        2,
        "the undeclared index was let go of for an adoption given up, or the built one was not kept"
    );
}

/// AN ADOPTION THAT FITS ONCE AN UNDECLARED INDEX IS LET GO OF IS ADOPTED
/// (the second re-review of ledger L-2084). A catch-up step past the share
/// made no room, under the store's tail latch, and the adoption was declined
/// though letting go of the graph's undeclared indexes would have held all
/// of it. Here the catch-up, about 1.7 MB, passes the room free beside a
/// large undeclared index, and fits once that is let go of: room is made for
/// the whole of it, and the index is adopted, caught up, with nothing built.
#[test]
fn an_adoption_that_fits_once_an_undeclared_index_is_let_go_of_is_adopted() {
    let dir = TmpDir::new("made");
    killed_after_many_creates_its_log_alone_holds(dir.path(), 5_000, 20_000);
    let g = reopened(dir.path());
    let undeclared = an_undeclared_index(&g);
    assert!(undeclared > 512 << 10, "the premise: the undeclared index holds more than half a megabyte: {undeclared}");
    g.set_derived_index_budget((undeclared + (1_280 << 10)) as usize);
    let (looked, t) = engram_observe::with_trace(|| g.range_index_rows_and_a_build_for_test("code", Some("Item")));
    let c = t.counters();
    assert_eq!(
        (count(c, SERVED), count(c, CAUGHT_UP), count(c, BUILT)),
        (1, 1, 0),
        "an adoption that fits its graph's share once an undeclared index is let go of was not adopted: {c:?}"
    );
    assert_eq!(count(c, LET_GO), 1, "the premise: the catch-up fitted once the undeclared index was let go of: {c:?}");
    let (adopted, fresh) = looked.expect("the index over `code`");
    assert_eq!(adopted, fresh, "the adopted index answers otherwise than a fresh build");
}

/// AN ADOPTION'S CATCH-UP BETWEEN TWO OF ITS ROOM'S STEPS IS HELD TO WHAT IT
/// NEEDS (the second re-review of ledger L-2084). The room grew by doubling
/// and each step was held to the share whole, so a catch-up needing a little
/// more than its room's megabyte asked for two, and was declined under a
/// share that held what it needed. Here the catch-up, about 1.7 MB, runs
/// under a share of 1.9 MiB: it is adopted, caught up.
#[test]
fn an_adoptions_catch_up_between_two_of_its_rooms_steps_is_held_to_what_it_needs() {
    let dir = TmpDir::new("edge");
    killed_after_many_creates_its_log_alone_holds(dir.path(), 5_000, 0);
    let g = reopened(dir.path());
    g.set_derived_index_budget((19 << 20) / 10);
    let (looked, t) = engram_observe::with_trace(|| g.range_index_rows_and_a_build_for_test("code", Some("Item")));
    let c = t.counters();
    assert_eq!(
        (count(c, SERVED), count(c, CAUGHT_UP), count(c, BUILT)),
        (1, 1, 0),
        "an adoption whose catch-up its share holds was refused at its room's next doubling: {c:?}"
    );
    let (adopted, fresh) = looked.expect("the index over `code`");
    assert_eq!(adopted, fresh, "the adopted index answers otherwise than a fresh build");
}
