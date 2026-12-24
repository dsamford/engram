// The held commit's bounded waits read the wall clock; nothing here runs in
// the simulation.
#![allow(clippy::disallowed_methods)]
//! AN INDEX OF A LABEL BUILT BESIDE A COMMIT THAT HAS NOT RECORDED YET HOLDS
//! THE COMMIT'S NODE ONCE IT HAS (ledger L-2565).
//!
//! Every index of a label's nodes is built over the label's membership, and
//! that is judged current by the label's epoch, which a commit moves as it
//! records what it changed. A commit visible and not recorded that made a
//! node, or gave one the label, is not in it, though the store's clock covers
//! the commit. An index published at that clock, once the commit has recorded
//! and left the write fence, is judged current without the node: a seek or a
//! search misses it, and a `MERGE` of its key makes a second one, until the
//! node is written again.
//!
//! One test for each kind of index. The commit is held at its record, the
//! index is built, and the commit is let go and waited for inside the build,
//! the members read and nothing published
//! (`set_build_members_read_hook_for_test`). A build that never reached that
//! point fails its test as set-up.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt, set_build_members_read_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::paged::BlockCache;

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));
const MEMBERS_BUILT: &str = "graph.membership snapshots built";
const RANGE_BUILT: &str = "graph.range index builds";
const WAIT: Duration = Duration::from_secs(120);

/// The node's properties, one for each index; no other node holds them.
const NEW: &str = "{n: 9999, hue: 'opal', berth: 'b3', note: 'zebra', e: [1.0, 0.0, 0.0, 0.0], \
                   s: engram.sparse({`900`: 5.0})}";
/// What the commit does: makes the node, or gives one that stands the label.
const COMMITS: [&str; 2] = ["a create", "a label"];

const BY_KEY: &str = "MATCH (c:Crate {hue: 'opal'}) RETURN count(c) AS k";
/// The nodes that hold the key, from the records: no index serves a call
/// over a key.
const BY_RECORDS: &str = "MATCH (c:Crate) WHERE toUpper(c.hue) = 'OPAL' RETURN count(c) AS k";

type Counters = BTreeMap<String, u64>;

fn run(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

fn commit(g: &Graph, src: &str) {
    g.begin_txn().expect("begin");
    run(g, src);
    g.commit_txn().expect("commit");
}

/// `src` run as an autocommitted statement is: a transaction of its own,
/// which its server opens and commits.
fn autocommit(g: &Graph, src: &str) {
    let (txn, ()) = g.with_autocommit_txn(g.open_txn(), || run(g, src));
    g.commit_owned(txn).expect("autocommit");
}

/// The one integer `src` answers, and what the run counted.
fn count(g: &Graph, src: &str) -> (i64, Counters) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (rows, trace) = engram_observe::with_trace(|| {
        run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
    });
    match rows.as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => (*n, trace.counters().clone()),
            other => panic!("`{src}`: not a count: {other:?}"),
        },
        other => panic!("`{src}`: not one row: {other:?}"),
    }
}

/// `ask` counted, its index built by it, while the commit of `set` is
/// visible and not recorded; the commit recorded inside the build. What the
/// count's run counted.
fn build_beside(g: &Graph, set: &str, ask: &str) -> Counters {
    let (visible_tx, visible_rx) = channel::<()>();
    let (release_tx, release_rx) = channel::<()>();
    let (done_tx, done_rx) = channel::<()>();
    let (recorded_tx, recorded_rx) = channel::<()>();
    let (visible_tx, release_rx) = (Mutex::new(visible_tx), Mutex::new(release_rx));
    g.set_commit_record_hook_for_test(Some(Arc::new(move |_: &Graph| {
        let _ = visible_tx.lock().expect("the hook's sender").send(());
        let _ = release_rx.lock().expect("the hook's receiver").recv_timeout(WAIT);
    })));
    let counters = std::thread::scope(|s| {
        s.spawn(|| {
            commit(g, set);
            let _ = done_tx.send(());
        });
        visible_rx.recv_timeout(WAIT).expect("set-up: the commit never became visible");
        set_build_members_read_hook_for_test(Some(Box::new(move |_: &Graph| {
            let _ = release_tx.send(());
            if done_rx.recv_timeout(WAIT).is_ok() {
                let _ = recorded_tx.send(());
            }
        })));
        let (n, c) = count(g, ask);
        // Dropped unfired, it lets the commit go.
        set_build_members_read_hook_for_test(None);
        // The commit is not acknowledged: this answer may hold its node or
        // not.
        assert!(n == 0 || n == 1, "{n} nodes of one");
        assert_eq!(c.get(MEMBERS_BUILT), None, "set-up: the membership was not the one kept: {c:#?}");
        assert!(recorded_rx.try_recv().is_ok(), "set-up: `{ask}` built no index beside the commit: {c:#?}");
        c
    });
    g.set_commit_record_hook_for_test(None);
    counters
}

/// 1,500 `:Crate` nodes, an index of each kind declared and none built but
/// `berth`'s, whose count reads and keeps the label's membership; and one
/// `:Loose` node that holds what `NEW` does.
fn yard() -> Graph {
    let g = Graph::new(Store::new(), MINE.0, MINE.1);
    g.set_label_scoped_indexes(true);
    for ddl in [
        "CREATE INDEX crate_hue FOR (c:Crate) ON (c.hue)",
        "CREATE INDEX crate_berth FOR (c:Crate) ON (c.berth)",
        "CREATE TEXT INDEX crate_note FOR (c:Crate) ON (c.note)",
        "CREATE FULLTEXT INDEX crate_words FOR (c:Crate) ON EACH [c.note]",
        "CREATE VECTOR INDEX crate_e FOR (c:Crate) ON c.e",
        "CREATE SPARSE INDEX crate_s FOR (c:Crate) ON (c.s)",
    ] {
        run(&g, ddl);
    }
    commit(
        &g,
        "UNWIND range(0, 1499) AS i CREATE (:Crate {n: i, hue: 'h' + toString(i % 9), berth: 'b' + toString(i % 7), \
         note: 'plain ' + toString(i), e: [0.0, 1.0, 0.5, toFloat(i % 5)], s: engram.sparse({`1`: 1.0})})",
    );
    commit(&g, &format!("CREATE (:Loose {NEW})"));
    count(&g, "MATCH (c:Crate {berth: 'b3'}) RETURN count(c) AS k");
    g
}

fn write_of(kind: &str) -> String {
    match kind {
        "a create" => format!("CREATE (:Crate {NEW})"),
        _ => "MATCH (l:Loose) SET l:Crate".to_string(),
    }
}

/// For each commit, `ask`'s index built beside it finds the node after it.
fn found_after(what: &str, ask: &str) {
    let mut wrong = Vec::new();
    for kind in COMMITS {
        let g = yard();
        build_beside(&g, &write_of(kind), ask);
        assert_eq!(count(&g, BY_RECORDS).0, 1, "set-up: the records hold the node");
        let n = count(&g, ask).0;
        if n != 1 {
            wrong.push(format!("{n} for 1 after {kind}"));
        }
    }
    assert!(wrong.is_empty(), "{what} was kept without a node a commit had made: {}", wrong.join("; "));
}

#[test]
fn a_range_index_finds_the_node_made_while_it_was_built() {
    found_after("a range index", BY_KEY);
}

#[test]
fn a_merge_of_one_key_makes_no_second_node_after_its_index_was_built() {
    type Way = (&'static str, fn(&Graph, &str));
    let ways: [Way; 3] =
        [("an explicit transaction", commit), ("autocommit", autocommit), ("a direct write", run)];
    let mut wrong = Vec::new();
    for kind in COMMITS {
        for (way, merge) in ways {
            let g = yard();
            build_beside(&g, &write_of(kind), BY_KEY);
            // Begun after the commit was acknowledged.
            merge(&g, "MERGE (c:Crate {hue: 'opal'})");
            let n = count(&g, BY_RECORDS).0;
            if n != 1 {
                wrong.push(format!("{n} nodes for 1 in {way}, after {kind}"));
            }
        }
    }
    assert!(wrong.is_empty(), "a MERGE made a second node: {}", wrong.join("; "));
}

#[test]
fn a_text_index_finds_the_node_made_while_it_was_built() {
    found_after("a text index", "MATCH (c:Crate) WHERE c.note CONTAINS 'zebra' RETURN count(c) AS k");
}

#[test]
fn a_fulltext_index_finds_the_node_made_while_it_was_built() {
    found_after(
        "a fulltext index",
        "CALL db.index.fulltext.queryNodes('crate_words', 'zebra') YIELD node RETURN count(node) AS k",
    );
}

#[test]
fn a_vector_index_finds_the_node_made_while_it_was_built() {
    found_after(
        "a vector index",
        "CALL db.index.vector.queryNodes('crate_e', 5, [1.0, 0.0, 0.0, 0.0]) YIELD node, score \
         WITH node, score WHERE score > 0.99 RETURN count(node) AS k",
    );
}

#[test]
fn a_sparse_index_finds_the_node_made_while_it_was_built() {
    found_after(
        "a sparse index",
        "CALL engram.sparse.search('crate_s', {`900`: 1.0}, 3) YIELD node RETURN count(node) AS k",
    );
}

// ─── A range index's file, caught up at its adoption ────────────────────────

/// A directory of its own, removed after the test.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new() -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-idx-beside-a-create-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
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

fn open(dir: &Path) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("open the paged directory")
}

/// The file is caught up over the nodes written outside the segments it
/// names, each held to the label's members: a node made by a commit still to
/// record is written, and is no member yet.
#[test]
fn a_range_index_taken_from_its_file_finds_the_node_made_while_it_was_caught_up() {
    let dir = TmpDir::new();
    {
        let (store, cache) = open(&dir.0);
        let g = Graph::new(store.clone(), MINE.0, MINE.1);
        run(&g, "CREATE INDEX crate_hue FOR (c:Crate) ON (c.hue)");
        run(&g, "CREATE INDEX crate_berth FOR (c:Crate) ON (c.berth)");
        commit(
            &g,
            "UNWIND range(0, 1499) AS i CREATE (:Crate {n: i, hue: 'h' + toString(i % 9), \
             berth: 'b' + toString(i % 7)})",
        );
        store.seal();
        store.spill_sealed_into_reporting(&dir.0, &cache).expect("spill");
        assert_eq!(g.persist_indexes_behind(&dir.0).expect("persist"), 2, "set-up: both indexes persisted");
        // Another member, which only the log holds.
        commit(&g, "CREATE (:Crate {n: 5000, hue: 'jade', berth: 'b3'})");
        store.sync_pending().expect("the commits are durable in the log");
    }
    let (store, _cache) = open(&dir.0);
    let g = Graph::new(store, MINE.0, MINE.1);
    // The other key's file adopted, the membership read and kept.
    count(&g, "MATCH (c:Crate {berth: 'b3'}) RETURN count(c) AS k");
    let c = build_beside(&g, "CREATE (:Crate {n: 9999, hue: 'opal', berth: 'b3'})", BY_KEY);
    assert_eq!(c.get(RANGE_BUILT), None, "set-up: the index was built, not taken from its file: {c:#?}");
    assert_eq!(count(&g, BY_RECORDS).0, 1, "set-up: the records hold the node");
    assert_eq!(count(&g, "MATCH (c:Crate {hue: 'jade'}) RETURN count(c) AS k").0, 1, "the member the log held");
    assert_eq!(count(&g, BY_KEY).0, 1, "a range index taken from its file was kept without a node a commit had made");
}
