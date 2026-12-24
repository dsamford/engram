#![allow(clippy::disallowed_methods)]
//! A point-in-time view adopts a persisted range-index sidecar only when the
//! index is of a point at or below the view's (ledger L-1747).
//!
//! A sidecar written over this graph's sealed set, with none of its rows in
//! the tail, is served while that is the graph's set still, the tail holds
//! none of its rows, and the graph has committed nothing since it opened
//! (remediation plan M39). A view never commits, so the last held of every
//! view, and after a restart a view at a point from before the restart,
//! older than the sidecar, adopted it over the same sealed set and answered
//! with the graph's later state: a value the graph carried at the view's
//! point went missing, and one written after it was found.
//!
//! The control: the graph itself, and a view at a point at or after the
//! sidecar's, still adopt it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::paged::BlockCache;

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));

const SERVED: &str = "graph.range index served from disk";

/// A temp dir that removes itself; unique by pid + a process-local counter.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-view-sidecar-{tag}-{}-{}",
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

/// What a server's quiescent tick does before it persists: the tail sealed,
/// spilled to a file, and the log checkpointed behind it.
fn settle(store: &Store, dir: &Path, cache: &Arc<BlockCache>) {
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint");
    }
}

fn probe(g: &Graph, code: &str) -> (Vec<u64>, BTreeMap<String, u64>) {
    let v = Value::Str(code.to_string());
    let (ids, t) = engram_observe::with_trace(|| g.index_probe_eq("code", &v, None).expect("probe").expect("servable"));
    (ids, t.counters().clone())
}

/// Our 200 `:Item {code}`, then `c-7` moved to `c-moved`, settled, and our
/// index on `code` persisted beside the segments, over the moved state: the
/// state a server's quiescent maintenance tick leaves. Returns the point
/// between the two writes, the graph's commit point after the first.
fn persisted_after_a_move(dir: &Path) -> u64 {
    let (store, cache) = open(dir);
    let g = Graph::new(store.clone(), MINE.0, MINE.1);
    run(&g, "UNWIND range(0, 199) AS i CREATE (:Item {code: 'c-' + toString(i)})");
    let before = g.commit_point();
    run(&g, "MATCH (n:Item {code: 'c-7'}) SET n.code = 'c-moved'");
    assert!(g.commit_point() > before, "the premise: the move is a commit after the point");
    settle(&store, dir, &cache);
    assert_eq!(g.persist_indexes(dir, &["code"]).expect("persist"), 1, "the premise: our sidecar was written");
    before
}

/// After a restart, a view at a point before the sidecar's builds its own
/// range index, and answers as the graph stood there.
#[test]
fn a_view_at_a_point_before_a_persisted_range_index_answers_as_the_graph_stood_there() {
    let dir = TmpDir::new("before");
    let before = persisted_after_a_move(dir.path());

    let (reopened, _cache) = open(dir.path());
    assert_eq!(reopened.tail_versions(), 0, "the premise: the tail holds none of the graph's rows");
    let g = Graph::new(reopened.clone(), MINE.0, MINE.1);
    let view = g.as_of(before).expect("a view at the point before the move");
    let (ids, c) = probe(&view, "c-7");
    assert_eq!(
        (ids.len(), count(&c, SERVED)),
        (1, 0),
        "a view at a point before the sidecar adopted it, and answered with the graph's later state: {c:?}"
    );
    let (ids, _) = probe(&view, "c-moved");
    assert!(ids.is_empty(), "a view at a point before the move found what the move wrote: {ids:?}");

    // The control: the graph itself adopts the sidecar, and answers now.
    let (ids, c) = probe(&g, "c-moved");
    assert_eq!((ids.len(), count(&c, SERVED)), (1, 1), "the graph did not adopt its own sidecar: {c:?}");
    let (ids, _) = probe(&g, "c-7");
    assert!(ids.is_empty(), "{ids:?}");
}

/// A view at the graph's current point — at or after the sidecar's — adopts
/// it as the graph does.
#[test]
fn a_view_at_or_after_a_persisted_range_indexs_point_still_adopts_it() {
    let dir = TmpDir::new("after");
    let _ = persisted_after_a_move(dir.path());

    let (reopened, _cache) = open(dir.path());
    let g = Graph::new(reopened.clone(), MINE.0, MINE.1);
    let view = g.as_of(reopened.now_ts()).expect("a view at the current point");
    let (ids, c) = probe(&view, "c-moved");
    assert_eq!((ids.len(), count(&c, SERVED)), (1, 1), "a view at the current point did not adopt the sidecar: {c:?}");
}
