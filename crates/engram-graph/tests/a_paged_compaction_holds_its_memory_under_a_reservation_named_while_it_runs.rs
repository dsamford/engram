#![allow(clippy::disallowed_methods)]
//! A full paged compaction holds its memory under a reservation, named while
//! it runs, and declines what would not fit (ledger L-2130).
//!
//! On a loaded server's full store (2026-11-04) a paged compaction held about 10 GB
//! that no figure named: 11,141 MB unattributed falling to 1,314 MB at its
//! end. The merge emits the derived bases it walks past — a second copy of
//! every adjacency table and membership published, built beside them, each
//! table's rows grown by doubling — and neither that copy nor the merge's own
//! rows were reserved under the build budget, so the memory line's
//! `building` clause read nothing while it ran and the reclaim weighed none
//! of it.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::parse_statement;
use engram_graph::{BuildsInFlight, Dir, Graph, builds_in_flight, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The memory ceiling and the build budget are the process's: one test at a
/// time.
static PROCESS: Mutex<()> = Mutex::new(());

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let p = std::env::temp_dir().join(format!("engram-compaction-reserved-{tag}-{}", std::process::id()));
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

/// One statement in its own transaction, as the Bolt loop runs it.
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

/// A paged store whose graph has published adjacency tables and
/// memberships, with writes past them sealed into several segments, so a
/// compaction merges and emits.
fn fixture(dir: &std::path::Path) -> (Store, std::sync::Arc<Graph>, std::sync::Arc<engram_store::paged::BlockCache>) {
    let store = Store::new();
    let g = std::sync::Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    stmt(&g, "UNWIND range(0, 199) AS i CREATE (:P {id: i})");
    store.seal();
    stmt(&g, "MATCH (a:P), (b:P) WHERE b.id = (a.id + 1) % 200 OR b.id = (a.id + 7) % 200 CREATE (a)-[:R]->(b)");
    store.seal();
    g.set_degree_table_after(0);
    let _ = g.members(Some("P")).expect("members P");
    let ids = g.members(Some("P")).expect("members P").to_arc_vec();
    for &id in ids.iter() {
        let _ = g.adjacent_slim(id, Dir::Out, &None);
        let _ = g.adjacent_slim(id, Dir::In, &None);
    }
    stmt(&g, "UNWIND range(200, 219) AS i CREATE (:P {id: i})");
    store.seal();
    let cache = store.into_paged(dir, 8 << 20).expect("into_paged");
    assert!(store.segment_count() >= 2, "the fixture: segments for the merge");
    assert!(g.memory_report().adjacency_bytes > 0, "the fixture: published adjacency tables to emit");
    (store, g, cache)
}

/// What the builds in flight held at the merge's end, read inside the
/// compaction through the store's phase hook.
fn compact_seen(store: &Store, g: &std::sync::Arc<Graph>, dir: &std::path::Path, cache: &std::sync::Arc<engram_store::paged::BlockCache>) -> BuildsInFlight {
    let seen = std::sync::Arc::new(Mutex::new(BuildsInFlight::default()));
    let at = std::sync::Arc::clone(&seen);
    store.set_phase_hook(Some(std::sync::Arc::new(move |phase: &'static str| {
        if phase == "compaction merged" {
            *at.lock().unwrap_or_else(|e| e.into_inner()) = builds_in_flight();
        }
    })));
    engram_graph::compact_paged_emitting(&[std::sync::Arc::clone(g)], store, dir, cache).expect("compaction");
    store.set_phase_hook(None);
    *seen.lock().unwrap_or_else(|e| e.into_inner())
}

/// A PAGED COMPACTION'S EMISSION AND MERGE ARE RESERVED, AND NAMED WHILE IT
/// RUNS. Inside the compaction, at the merge's end, the builds in flight —
/// the figure the memory line's `building` clause reads — hold a build that
/// reserved at least what the adjacency tables it rebuilds hold published,
/// and measured what it holds; once it ends, nothing.
#[test]
fn a_paged_compactions_emission_is_reserved_and_named_while_it_runs() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("named");
    let (store, g, cache) = fixture(&dir.0);
    let published = g.memory_report().adjacency_bytes as u64;
    let before = builds_in_flight();
    let seen = compact_seen(&store, &g, &dir.0, &cache);
    assert!(
        seen.builds > before.builds && seen.bytes >= before.bytes + published,
        "while it merged, the builds in flight named {} build(s) reserving {} bytes, against {} before: the \
         compaction's emission of {published} bytes of adjacency was reserved nowhere",
        seen.builds,
        seen.bytes,
        before.bytes
    );
    assert!(seen.measured > before.measured, "the compaction measured nothing it held while it merged");
    let after = builds_in_flight();
    assert_eq!(
        (after.builds, after.bytes, after.measured),
        (before.builds, before.bytes, before.measured),
        "the compaction's reservation was not given back"
    );
    assert_eq!(store.segment_count(), 1, "the compaction merged nothing");
}

/// A PAGED COMPACTION WHOSE EMISSION WOULD NOT FIT EMITS NOTHING, COMPACTS,
/// AND LEAVES THE STRUCTURES PUBLISHED ANSWERING. Under a governed ceiling of
/// a megabyte, whose low-water mark no emission fits under, the compaction
/// declines its bases with a count, merges the segments all the same, and
/// the graph's adjacency answers what a fresh graph's built from the
/// compacted store answers.
#[test]
fn a_paged_compaction_whose_emission_would_not_fit_compacts_without_it() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("declined");
    let (store, g, cache) = fixture(&dir.0);
    let was = engram_graph::interp::MEMORY_MAX_MB.swap(1, Relaxed);
    let (r, trace) = engram_observe::with_trace(|| {
        engram_graph::compact_paged_emitting(&[std::sync::Arc::clone(&g)], &store, &dir.0, &cache)
    });
    engram_graph::interp::MEMORY_MAX_MB.store(was, Relaxed);
    r.expect("compaction");
    assert_eq!(store.segment_count(), 1, "a compaction that declined its emission merged nothing");
    let declined = trace
        .counters()
        .get("graph.a paged compaction's derived bases were declined: they did not fit under the memory ceiling")
        .copied()
        .unwrap_or(0);
    assert_eq!(declined, 1, "the emission that would not fit was not declined");
    let fresh = Graph::new(store.clone(), Realm(1), Namespace(1));
    let ids = g.members(Some("P")).expect("members").to_arc_vec();
    for &id in ids.iter() {
        let mut ours: Vec<u64> = g.adjacent_slim(id, Dir::Out, &None).iter().map(|e| e.peer).collect();
        let mut theirs: Vec<u64> = fresh.adjacent_slim(id, Dir::Out, &None).iter().map(|e| e.peer).collect();
        ours.sort_unstable();
        theirs.sort_unstable();
        assert_eq!(ours, theirs, "node {id}: the adjacency published before the compaction answered otherwise");
    }
}
