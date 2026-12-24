#![allow(clippy::disallowed_methods)]
//! An adoption's catch-up holds the room it made, and the ids it keeps are
//! counted (ledgers L-2152, L-2151).
//!
//! A range index adopted at a start is caught up over the node records its
//! graph wrote outside the segments its file names (ledger L-2084). Two
//! gaps were left. The catch-up let go of undeclared indexes to make room
//! for the whole of what it had left and only then charged its graph's
//! share, so a build reserving between the two took that room, and the
//! adoption was given up after the let-go (L-2152). And the ids of the node
//! records the segments sealed since the open hold, kept after the catch-up
//! for the graph and its views, were charged to no share and counted in no
//! memory figure: O(the node records written since the open), 8 bytes an id
//! (L-2151).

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

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-idx-room-held-{tag}-{}-{}",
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

fn open(dir: &Path) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("open the paged directory")
}

/// The tail sealed, spilled, and the log checkpointed behind it.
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

/// A directory whose graph persisted its declared `:Item(code)` index over
/// 600 items, beside `tags` `:Tag` nodes no index is declared over, then
/// created `more` items that only its log holds, and was killed.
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
    run(&g, &format!("UNWIND range(601, {}) AS i CREATE (:Item {{code: 'c-' + toString(i)}})", 600 + more));
    store.sync_pending().expect("the commits are durable in the log");
}

/// The directory opened again, its boot's seal settled, and its graph: what
/// it replayed in a segment sealed since the open.
fn reopened(dir: &Path) -> Graph {
    let (store, cache) = open(dir);
    settle(&store, dir, &cache);
    Graph::new(store, MINE.0, MINE.1)
}

/// The undeclared index over `:Tag(t)`, built by a seek: what it holds.
fn an_undeclared_index(g: &Graph) -> u64 {
    let seek = g.index_probe_eq_scoped("t", &Value::Int(3), None, Some("Tag")).expect("a seek");
    assert_eq!(seek.map(|ids| ids.len()), Some(1), "the premise: the undeclared index serves its seek");
    g.memory_report().range_index_bytes as u64
}

/// THE ROOM A CATCH-UP MADE IS ITS OWN (ledger L-2152). A catch-up of about
/// 1.7 MB fits its graph's share only once the undeclared index beside it is
/// let go of; between the let-go and the catch-up's hold on the room, a seek
/// of the undeclared index builds it again. The catch-up is adopted, its
/// share charged before the room was made, and the build that asked in
/// between is the one declined; charged after, the build took the room and
/// the adoption was given up after its let-go.
#[test]
fn a_build_between_a_catch_ups_let_go_and_its_hold_does_not_take_the_room_it_made() {
    let dir = TmpDir::new("race");
    killed_after_many_creates_its_log_alone_holds(dir.path(), 5_000, 20_000);
    let g = reopened(dir.path());
    let undeclared = an_undeclared_index(&g);
    assert!(undeclared > 512 << 10, "the premise: the undeclared index holds more than half a megabyte: {undeclared}");
    g.set_derived_index_budget((undeclared + (1_280 << 10)) as usize);
    let rebuilt = Arc::new(std::sync::Mutex::new(None));
    let seen = Arc::clone(&rebuilt);
    engram_graph::set_made_room_hook_for_test(Some(Box::new(move |g: &Graph| {
        let seek = g.index_probe_eq_scoped("t", &Value::Int(3), None, Some("Tag")).expect("a seek");
        *seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(g.memory_report().range_indexes);
        drop(seek);
    })));
    let (looked, t) = engram_observe::with_trace(|| g.range_index_rows_and_a_build_for_test("code", Some("Item")));
    engram_graph::set_made_room_hook_for_test(None);
    let c = t.counters();
    assert!(
        rebuilt.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
        "the premise: the catch-up made room, and the hook ran between its let-go and its hold: {c:?}"
    );
    assert_eq!(
        (count(c, SERVED), count(c, CAUGHT_UP)),
        (1, 1),
        "a build between the catch-up's let-go and its hold on the room took the room, and the adoption was given \
         up after the let-go: {c:?}"
    );
    let (adopted, fresh) = looked.expect("the index over `code`");
    assert_eq!(adopted, fresh, "the adopted index answers otherwise than a fresh build");
}

/// THE IDS A CATCH-UP KEEPS ARE COUNTED (ledger L-2151). After an adoption
/// caught up over 5,000 items sealed since the open, the graph says what the
/// ids it kept for the next adoption hold, 8 bytes each, and counts them with
/// its range indexes, as the memory line and its share read them.
#[test]
fn the_ids_an_adoptions_catch_up_keeps_are_counted_with_the_graphs_indexes() {
    let dir = TmpDir::new("ids");
    killed_after_many_creates_its_log_alone_holds(dir.path(), 5_000, 0);
    let g = reopened(dir.path());
    let before = g.memory_report().range_index_bytes as u64;
    let (looked, t) = engram_observe::with_trace(|| g.range_index_rows_and_a_build_for_test("code", Some("Item")));
    let c = t.counters();
    assert_eq!((count(c, SERVED), count(c, CAUGHT_UP)), (1, 1), "the premise: adopted, caught up: {c:?}");
    drop(looked);
    let kept = g.kept_ids_since_open_bytes();
    let indexes = g.memory_report().range_index_bytes as u64;
    assert!(
        kept >= 5_000 * 8,
        "the catch-up kept the ids of the 5,000 items sealed since the open, and the graph counts {kept} bytes of them"
    );
    assert!(
        indexes >= before + kept,
        "the graph's range indexes, as the memory line reads them, hold {indexes} bytes, not the {kept} bytes of ids the catch-up kept beside its index"
    );
    // THE SHARE AND THE MEMORY LINE BOTH COUNT THEM (the review of ledger
    // L-2151): the figure above passes on the adopted index's own bytes alone.
    // Two undeclared builds of a node each, far smaller than half the kept
    // ids, judged against a share set from the memory line's figure: under
    // it less half the kept ids, a build fits only if the share leaves the
    // ids out; over it by half of them, a build is short only if the memory
    // line leaves them out.
    run(&g, "CREATE (:LoneA {za: 1}), (:LoneB {zb: 1})");
    let held = g.memory_report().range_index_bytes as u64;
    g.set_derived_index_budget((held - kept / 2) as usize);
    let short = g.index_probe_eq_scoped("za", &Value::Int(1), None, Some("LoneA")).expect("a seek");
    let held = g.memory_report().range_index_bytes as u64;
    g.set_derived_index_budget((held + kept / 2) as usize);
    let fits = g.index_probe_eq_scoped("zb", &Value::Int(1), None, Some("LoneB")).expect("a seek");
    assert!(
        short.is_none(),
        "a build that fits the graph's share only with the {kept} bytes of kept ids left out was built: the share \
         does not count them"
    );
    assert_eq!(
        fits.map(|ids| ids.len()),
        Some(1),
        "a build within a share set past the memory line's figure by half the kept ids was declined: the memory line \
         does not count them"
    );
}
