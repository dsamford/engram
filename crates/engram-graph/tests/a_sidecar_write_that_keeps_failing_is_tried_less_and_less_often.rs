#![allow(clippy::disallowed_methods)]
//! A range-index sidecar write that keeps failing is tried less and less
//! often (ledger L-1986).
//!
//! A pass of the settled tick's persist that ends on a failed write records
//! no look, so that the next tick tries again. On a directory that cannot be
//! written (read-only, no permission, full) that was every tick of every
//! graph: the headers of every declared pair read, the first index with no
//! file serialised, and `index sidecar write failed` logged, about 17,000
//! lines a day a graph. A write that failed once is still tried at the next
//! ask; a second failure in a row leaves one ask alone, a third three,
//! doubling; and a pass that runs whole starts the count again.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::paged::BlockCache;

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));
const LEFT_ALONE: &str = "graph.range index sidecars not looked at: a write that keeps failing is tried again later";
const FAILED: &str = "graph.range index sidecar writes failed";

/// A temp dir that removes itself.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let p = std::env::temp_dir().join(format!("engram-sidecar-backoff-{tag}-{}", std::process::id()));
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

/// A graph with one declared index over 500 `:Item`s, built, and settled as
/// a server's tick settles it: the tail sealed, spilled and checkpointed.
fn declared(dir: &Path) -> (Store, Arc<BlockCache>, Graph) {
    let (store, cache) =
        Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("open the paged directory");
    let g = Graph::new(store.clone(), MINE.0, MINE.1);
    run(&g, "CREATE INDEX item_code FOR (n:Item) ON (n.code)");
    run(&g, "UNWIND range(1, 500) AS i CREATE (:Item {code: i})");
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(dir, &cache).expect("spill");
    if let Some(upto) = upto {
        store.checkpoint_wal(upto).expect("checkpoint");
    }
    assert!(
        g.index_probe_eq_scoped("code", &Value::Int(7), None, Some("Item")).expect("a seek").is_some(),
        "the premise: the declared index is built"
    );
    (store, cache, g)
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

#[test]
fn a_write_that_keeps_failing_is_tried_at_asks_one_two_four_and_eight() {
    let dir = TmpDir::new("row");
    let (_store, _cache, g) = declared(dir.path());
    // A file where the directory should be: every write fails.
    let target = dir.path().join("sidecars");
    std::fs::write(&target, b"not a directory").expect("a file in the way");
    let mut tried: Vec<u32> = Vec::new();
    let mut said: Vec<String> = Vec::new();
    for ask in 1..=12u32 {
        let (r, trace) = engram_observe::with_trace(|| g.persist_indexes_behind(&target));
        let c = trace.counters();
        match r {
            Err(e) => {
                tried.push(ask);
                said.push(e.to_string());
                assert_eq!(count(c, FAILED), 1, "ask {ask}: {c:#?}");
            }
            Ok(written) => {
                assert_eq!(written, 0, "ask {ask}");
                assert_eq!(count(c, LEFT_ALONE), 1, "ask {ask} neither tried nor was left alone: {c:#?}");
                assert_eq!(count(c, "store.gets"), 0, "ask {ask}, left alone, read the store: {c:#?}");
            }
        }
    }
    assert_eq!(tried, [1, 2, 4, 8], "a failing write was tried at other asks than these");
    assert!(said[0].contains("failure 1 in a row") && said[0].contains("after 0 more ask"), "{}", said[0]);
    assert!(said[1].contains("failure 2 in a row") && said[1].contains("after 1 more ask"), "{}", said[1]);
    assert!(said[3].contains("failure 4 in a row") && said[3].contains("after 7 more ask"), "{}", said[3]);

    // The directory there at last: written when the fourth failure's seven
    // asks have passed, and not before.
    std::fs::remove_file(&target).expect("out of the way");
    std::fs::create_dir_all(&target).expect("the directory");
    let mut written_at = None;
    for ask in 13..=16u32 {
        if g.persist_indexes_behind(&target).expect("nothing fails with the directory there") == 1 {
            written_at = Some(ask);
            break;
        }
    }
    assert_eq!(written_at, Some(16), "asks 9 to 15 are left alone after the fourth failure in a row");
    // A pass that ran whole starts the count again: the next ask is looked
    // at as any is, and finds its look unmoved.
    let (r, trace) = engram_observe::with_trace(|| g.persist_indexes_behind(&target));
    assert_eq!(r.expect("persist"), 0);
    assert_eq!(count(trace.counters(), LEFT_ALONE), 0, "the count was not started again");
}

/// A WRITE THAT FAILED ONCE IS TRIED AT THE NEXT ASK, as before.
#[test]
fn a_write_that_failed_once_is_tried_at_the_next_ask() {
    let dir = TmpDir::new("once");
    let (_store, _cache, g) = declared(dir.path());
    let target = dir.path().join("sidecars");
    std::fs::write(&target, b"not a directory").expect("a file in the way");
    assert!(g.persist_indexes_behind(&target).is_err(), "the premise: the write fails");
    std::fs::remove_file(&target).expect("out of the way");
    std::fs::create_dir_all(&target).expect("the directory");
    assert_eq!(g.persist_indexes_behind(&target).expect("persist"), 1, "the next ask did not try");
}
