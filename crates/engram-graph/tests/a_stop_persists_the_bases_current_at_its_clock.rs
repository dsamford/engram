#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A stop's persist of the derived bases writes those current at its clock,
//! whatever the graph's writes do while it writes and whatever is stale
//! (ledger L-2208).
//!
//! A server's preStop takes its checkpoint while the traffic still runs. The
//! persist at its end declined the whole file for one base stale, and gave it
//! up when a write of the graph's landed while it wrote: on a loaded server, at
//! about a write a second, 220 of the 222 persists build 1040 began in two
//! hours were given up, and every restart rebuilt every adjacency table and
//! label membership. A stop now writes a cut: the clock read
//! with no commit of the graph's publishing, and every base published at or
//! below it and current for its epoch. A write after the clock is in the
//! tail, which the log holds, and the next start catches the adopted bases up
//! over it; a stale base, or one the memory has no room to write, is left out
//! and built at the next start.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use engram_cypher::parse_statement;
use engram_graph::{Dir, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::AtomicU64;
        static N: AtomicU64 = AtomicU64::new(0);
        let mut p = std::env::temp_dir();
        p.push(format!("engram-stopcut-{}-{}-{}", tag, std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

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

/// The one integer `src` answers, read by `g`.
fn int(g: &Graph, src: &str) -> i64 {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let rows = run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows;
    match rows.first().and_then(|r| r.first()) {
        Some(engram_cypher::Value::Int(n)) => *n,
        other => panic!("{src}: {other:?}"),
    }
}

fn graph_on(store: &Store) -> Arc<Graph> {
    Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)))
}

/// Twenty-four `:P` nodes, an `R` from the first to each other one and eleven
/// `S` between others, sealed in several segments.
fn build(g: &Graph, s: &Store) {
    g.set_degree_table_after(0);
    for i in 0..24i64 {
        stmt(g, &format!("CREATE (:P {{id: {i}}})"));
        if i % 8 == 7 {
            s.seal();
        }
    }
    for i in 1..24i64 {
        stmt(g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
        if i % 8 == 0 {
            s.seal();
        }
    }
    for i in 1..12i64 {
        stmt(g, &format!("MATCH (a:P {{id: {i}}}), (b:P {{id: {}}}) CREATE (a)-[:S]->(b)", (i + 5) % 24));
    }
    s.seal();
}

/// The label's membership and the adjacency tables, both directions and the
/// `R` type's, built as readers build them.
fn warm(g: &Graph) {
    g.set_degree_table_after(0);
    let _ = g.members(Some("P")).expect("members P");
    for i in 0..40u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &None);
        let _ = g.adjacent_slim(i, Dir::In, &None);
    }
    let r = g.type_tokens_peek(&["R".to_string()]);
    for i in 0..40u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &r);
    }
}

/// Every out- and in-neighbourhood, as the answer a restart must still give.
fn answers(g: &Graph) -> Vec<(u64, Dir, Vec<u64>)> {
    let mut out = Vec::new();
    for dir in [Dir::Out, Dir::In] {
        for i in 0..40u64 {
            let mut peers: Vec<u64> = g.adjacent_slim(i, dir, &None).iter().map(|e| e.peer).collect();
            peers.sort_unstable();
            if !peers.is_empty() {
                out.push((i, dir, peers));
            }
        }
    }
    out
}

/// What a graph that adopted nothing answers over `store`'s rows.
fn rebuilt(store: &Store) -> Vec<(u64, Dir, Vec<u64>)> {
    let g = graph_on(store);
    warm(&g);
    answers(&g)
}

/// A server's checkpoint before its persist: the tail sealed and spilled, and
/// the log checkpointed behind the spill.
fn seal_and_spill(store: &Store, dir: &std::path::Path, cache: &Arc<engram_store::paged::BlockCache>) {
    store.seal();
    let (_, below) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    if let Some(below) = below {
        match store.checkpoint_wal(below) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {}
            Err(e) => panic!("checkpoint the log: {e}"),
        }
    }
}

/// A start of `dir`, whose log is `wal`: what it adopted, the counters its
/// adoption moved, its store and the graph that adopted.
fn restart(dir: &std::path::Path, wal: &std::path::Path) -> (usize, BTreeMap<String, u64>, Store, Arc<Graph>) {
    let (store, _cache) = Store::open_paged_dir_with_wal(dir, 8 << 20, wal).expect("reopen");
    let g = graph_on(&store);
    let (adopted, tr) = engram_observe::with_trace(|| g.adopt_derived_sidecar(dir));
    (adopted, tr.counters().clone(), store, g)
}

fn count(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

/// A WRITE OF THE GRAPH'S LANDING WHILE A STOP PERSISTS leaves a file the next
/// start adopts and catches up over the write. The write lands as the first
/// chunk of the file is paced: an `R` between two nodes whose rows the
/// out-tables, the in-tables and the `R` table hold, so every base it changes
/// was in the stop's cut. The start replays it from the log, and the adopted
/// bases answer with it.
#[test]
fn a_write_of_its_graphs_landing_while_a_stop_persists_leaves_a_file_the_next_start_adopts() {
    let dir = TmpDir::new("midwrite");
    let wal = dir.path().join("engram.wal");
    let (truth, counters) = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store);
        warm(&g);
        seal_and_spill(&store, dir.path(), &cache);
        // Chunks of 64 bytes, so the file is many of them.
        store.set_background_sync_bytes(64);
        let landed = Arc::new(AtomicBool::new(false));
        let (l, writer) = (Arc::clone(&landed), Arc::clone(&g));
        store.set_write_pacer(Some(Arc::new(move |_: u64| {
            if !l.swap(true, Ordering::Relaxed) {
                stmt(&writer, "MATCH (a:P {id: 3}), (b:P {id: 4}) CREATE (a)-[:R]->(b)");
            }
        })));
        let (persisted, tr) = engram_observe::with_trace(|| g.persist_derived_at_stop(dir.path(), 0));
        store.set_write_pacer(None);
        assert!(landed.load(Ordering::Relaxed), "the premise: the write landed during the stop's persist");
        assert!(
            persisted,
            "a write of the graph's landing while a stop persisted left no file: {:?}",
            tr.counters()
        );
        // The clean stop: the log synced, and nothing sealed after the checkpoint.
        store.sync_pending().expect("the closing sync");
        warm(&g);
        (answers(&g), tr.counters().clone())
    };
    let (adopted, at_start, store, r) = restart(dir.path(), &wal);
    assert!(adopted > 0, "the next start adopted nothing: {at_start:?} (the stop's: {counters:?})");
    assert_eq!(
        int(&r, "MATCH (:P {id: 3})-[:R]->(:P {id: 4}) RETURN count(*)"),
        1,
        "the premise: the start's store holds the write"
    );
    assert_eq!(answers(&r), truth, "the adopted bases answer otherwise than the process that wrote them");
    assert_eq!(answers(&r), rebuilt(&store), "and otherwise than the rows the store holds");
}

/// A BASE STALE AT A STOP'S CLOCK IS LEFT OUT, and the others are written: a
/// node of the label created after its membership was built leaves the
/// membership stale and every adjacency table current. The next start builds
/// the membership and adopts the tables.
#[test]
fn a_base_stale_at_a_stops_clock_is_left_out_and_the_others_are_adopted() {
    let dir = TmpDir::new("stale");
    let wal = dir.path().join("engram.wal");
    let (truth, stop, counters) = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store);
        warm(&g);
        stmt(&g, "CREATE (:P {id: 500})");
        seal_and_spill(&store, dir.path(), &cache);
        let (stop, tr) = engram_observe::with_trace(|| g.persist_derived_at_stop_within(dir.path(), 0, u64::MAX));
        store.sync_pending().expect("the closing sync");
        (answers(&g), stop, tr.counters().clone())
    };
    assert!(stop.written, "a base stale at the stop's clock left no file: {counters:?}");
    assert!(stop.left_out >= 1, "the stale membership was written: {stop:?}");
    assert!(
        count(&counters, "graph.derived sidecar at a stop left out a stale base") >= 1,
        "the stale membership was not counted as left out: {counters:?}"
    );
    let (adopted, at_start, store, r) = restart(dir.path(), &wal);
    assert!(adopted > 0, "the next start adopted none of the current bases: {at_start:?}");
    assert_eq!(int(&r, "MATCH (n:P) RETURN count(n)"), 25, "the membership left out is built at the start, whole");
    assert_eq!(answers(&r), truth, "the adopted bases answer otherwise than the process that wrote them");
    assert_eq!(answers(&r), rebuilt(&store), "and otherwise than the rows the store holds");
}

/// A BASE A STOP HAS NO ROOM TO WRITE IS LEFT OUT. A record is built whole
/// before it is written; given room for the four ids of `:Q`'s membership
/// alone, the stop writes that membership and leaves out `:P`'s and every
/// adjacency table, each of which holds more, and the next start adopts the
/// one and builds the others.
#[test]
fn a_base_a_stop_has_no_room_to_write_is_left_out() {
    let dir = TmpDir::new("room");
    let wal = dir.path().join("engram.wal");
    let stop = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store);
        for i in 0..4i64 {
            stmt(&g, &format!("CREATE (:Q {{id: {i}}})"));
        }
        warm(&g);
        let q = g.members(Some("Q")).expect("members Q");
        assert_eq!(q.len(), 4, "the premise: `:Q`'s membership");
        seal_and_spill(&store, dir.path(), &cache);
        let stop = g.persist_derived_at_stop_within(dir.path(), 0, 4 * 8);
        store.sync_pending().expect("the closing sync");
        stop
    };
    assert!(stop.written, "the stop wrote nothing it had room for: {stop:?}");
    assert!(stop.left_out >= 2, "`:P`'s membership and the adjacency tables were written past the room: {stop:?}");
    let (adopted, at_start, store, r) = restart(dir.path(), &wal);
    assert_eq!(adopted, 1, "the start adopted otherwise than `:Q`'s membership alone: {at_start:?}");
    assert_eq!(int(&r, "MATCH (n:Q) RETURN count(n)"), 4);
    assert_eq!(answers(&r), rebuilt(&store), "the start answers otherwise than the rows the store holds");
}
