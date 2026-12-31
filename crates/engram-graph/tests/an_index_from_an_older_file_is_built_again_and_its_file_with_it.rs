#![allow(clippy::disallowed_methods)]
//! A range index adopted from a file of version 3, which did not count the
//! values it left out, serves as it did and is built again behind it: a boolean
//! is found by it then, its file is written again though its set stands, and
//! the start after that has nothing to build again.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{BuiltAgain, Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::paged::BlockCache;

#[path = "support/older_range_file.rs"]
mod older_range_file;
use older_range_file::{as_version_3, version_and_left_out};

const LEFT_OUT: &str = "graph.index equality probe of a value with no order declined: the index left a value out";
const TOOK: &str = "graph.index equality probe took a value with no order";
const SERVED: &str = "graph.range index served from disk, scoped to its label";

struct TmpDir(PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> TmpDir {
    let p = std::env::temp_dir().join(format!("engram-older-range-file-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    TmpDir(p)
}

fn open(dir: &Path) -> (Store, Arc<BlockCache>, Graph) {
    Graph::give_the_store_its_keys();
    let (store, cache) = Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("open");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    (store, cache, g)
}

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}")).rows
}

/// The nodes with a boolean, by the statement, and its counters.
fn flagged(g: &Graph) -> (i64, BTreeMap<String, u64>) {
    let (rows, t) = engram_observe::with_trace(|| run(g, "MATCH (n:Crate {k: true}) RETURN n.id AS id"));
    (rows.len() as i64, t.counters().iter().map(|(k, v)| (k.to_string(), *v)).collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn the_file(dir: &Path) -> PathBuf {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("the directory")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "idx"))
        .collect();
    assert_eq!(files.len(), 1, "one declared index has one file: {files:?}");
    files.remove(0)
}

/// A thousand crates in `dir`, `k` as `holds` says, the index over it with a
/// file, written over all the graph has.
fn crates_with_a_file(dir: &Path, holds: &str) -> PathBuf {
    let (store, cache, g) = open(dir);
    run(&g, "CREATE INDEX crate_k FOR (n:Crate) ON (n.k)");
    run(&g, &format!("UNWIND range(1, 1000) AS i CREATE (:Crate {{id: i, k: {holds}}})"));
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, &cache).expect("spill");
    match store.checkpoint_wal(upto.expect("a spill")) {
        Err(e) if e.kind() != std::io::ErrorKind::InvalidInput => panic!("checkpoint the log: {e}"),
        _ => {}
    }
    assert_eq!(g.persist_indexes_behind(dir).expect("persist"), 1, "the premise: its file is written");
    the_file(dir)
}

/// A FILE THE OPEN REFUSED IS WRITTEN AGAIN, though its head names the graph's
/// set and nothing was written since: once, and the next start takes it.
#[test]
fn a_file_the_open_refused_is_written_again_over_an_unmoved_graph() {
    let dir = tmp("refused");
    let zoned = "datetime('2030-01-01T00:00:00[Europe/Paris]') + duration({minutes: i})";
    let file = crates_with_a_file(&dir.0, zoned);
    as_version_3(&file);
    {
        let (store, _cache, g) = open(&dir.0);
        let said = store.index_sidecars_at_open();
        assert_eq!((said.found, said.loaded, said.unreadable), (1, 0, 1), "the premise: it is refused: {said}");
        assert_eq!(g.persist_indexes_behind(&dir.0).expect("persist"), 1, "the refused file stays, and every start builds its index");
        assert_eq!(version_and_left_out(&file), ('5', 0));
        assert_eq!(g.persist_indexes_behind(&dir.0).expect("persist"), 0, "it is written at every ask");
    }
    let (store, _cache, _g) = open(&dir.0);
    assert_eq!(store.index_sidecars_at_open().loaded, 1, "the next start refuses it again");
}

#[test]
fn an_index_from_an_older_file_is_built_again_and_its_file_with_it() {
    let dir = tmp("older");
    let file = crates_with_a_file(&dir.0, "CASE WHEN i <= 3 THEN true ELSE i END");
    assert_eq!(version_and_left_out(&file), ('5', 0), "the premise: this build's file");
    as_version_3(&file);
    assert_eq!(version_and_left_out(&file), ('3', 0), "the premise: the older file");

    {
        let (_store, _cache, g) = open(&dir.0);
        let (n, c) = flagged(&g);
        assert_eq!((n, count(&c, SERVED)), (3, 1), "the older file is not adopted, or a node is lost: {c:?}");
        assert!(count(&c, LEFT_OUT) > 0 && count(&c, TOOK) == 0, "the premise: it may lack a boolean: {c:?}");

        let begun = g.build_again_one_not_counted(&|| true);
        assert_eq!(begun, BuiltAgain { begun: Some(1), built: true, ..BuiltAgain::default() });
        let (n, c) = flagged(&g);
        assert_eq!((n, count(&c, LEFT_OUT), count(&c, TOOK) > 0), (3, 0, true), "a boolean is not sought by the new index: {c:?}");
        assert_eq!(run(&g, "MATCH (n:Crate {k: 7}) RETURN n.id AS id"), vec![vec![Value::Int(7)]]);
        assert_eq!(g.build_again_one_not_counted(&|| true).ended, Some(1));

        // The graph has not moved, so its file is named for its very set.
        assert_eq!(g.persist_indexes_behind(&dir.0).expect("persist"), 1, "the older file stays in the new one's place");
        assert_eq!(version_and_left_out(&file), ('5', 0));
        assert_eq!(g.persist_indexes_behind(&dir.0).expect("persist"), 0, "it is written at every ask");
    }

    let (_store, _cache, g) = open(&dir.0);
    let (n, c) = flagged(&g);
    assert_eq!((n, count(&c, SERVED), count(&c, TOOK) > 0), (3, 1, true), "the next start does not have it from its file: {c:?}");
    assert_eq!(g.build_again_one_not_counted(&|| true), BuiltAgain::default(), "it is built again at every start");
}
