#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A derived sidecar written over an older sealed set is adopted while every
//! segment it names still stands, and its bases are caught up over what was
//! sealed or merged after it (ledger L-2208).
//!
//! The sidecar named its sealed set by one identity, and a start refused it
//! once the set had moved at all. On a loaded server a segment is sealed every four
//! to five minutes, so every restart refused the file and rebuilt every
//! adjacency table and label membership. The file now
//! records its set's segments: a start adopts it while each one stands, as
//! itself or inside a young merge's output, and records what the segments it
//! does not name hold above its stamp, as each row's write would have. A full
//! compaction since replaced the base it names: where it was given nothing
//! above the file's stamp its output stands in for the segments it merged
//! (ledger L-2257), and where it was given what followed the file, a delete
//! among it, the file is refused.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use engram_cypher::parse_statement;
use engram_graph::{Dir, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const OLDER: &str = "graph.derived sidecar of an older set adopted, caught up over what followed it";
const REFUSED: &str = "graph.derived sidecar refused: vintage";

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::AtomicU64;
        static N: AtomicU64 = AtomicU64::new(0);
        let mut p = std::env::temp_dir();
        p.push(format!("engram-olderset-{}-{}-{}", tag, std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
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

type Cache = Arc<engram_store::paged::BlockCache>;

/// The tail sealed and spilled, and the log checkpointed behind it, as a
/// server's tick leaves it.
fn seal_and_spill(store: &Store, dir: &std::path::Path, cache: &Cache) {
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

/// Twenty-four `:P` nodes, an `R` from the first to each other one and eleven
/// `S` between others, in three segments.
fn build(g: &Graph, s: &Store, dir: &std::path::Path, cache: &Cache) {
    g.set_degree_table_after(0);
    for i in 0..24i64 {
        stmt(g, &format!("CREATE (:P {{id: {i}}})"));
    }
    seal_and_spill(s, dir, cache);
    for i in 1..24i64 {
        stmt(g, &format!("MATCH (a:P {{id: 0}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
    seal_and_spill(s, dir, cache);
    for i in 1..12i64 {
        stmt(g, &format!("MATCH (a:P {{id: {i}}}), (b:P {{id: {}}}) CREATE (a)-[:S]->(b)", (i + 5) % 24));
    }
    seal_and_spill(s, dir, cache);
}

/// The label's membership and the adjacency tables, both directions and the
/// `R` type's, built as readers build them.
fn warm(g: &Graph) {
    g.set_degree_table_after(0);
    let _ = g.members(Some("P")).expect("members P");
    for i in 0..60u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &None);
        let _ = g.adjacent_slim(i, Dir::In, &None);
    }
    let r = g.type_tokens_peek(&["R".to_string()]);
    for i in 0..60u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &r);
    }
}

/// Every out- and in-neighbourhood, as the answer a restart must still give.
fn answers(g: &Graph) -> Vec<(u64, Dir, Vec<u64>)> {
    let mut out = Vec::new();
    for dir in [Dir::Out, Dir::In] {
        for i in 0..60u64 {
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

/// Writes of the graph's after its sidecar: a node, an edge to it, an edge
/// deleted, and a node deleted with its edges, each into a segment of its own.
fn what_follows(g: &Graph, s: &Store, dir: &std::path::Path, cache: &Cache) {
    stmt(g, "CREATE (:P {id: 700})");
    stmt(g, "MATCH (a:P {id: 0}), (b:P {id: 700}) CREATE (a)-[:R]->(b)");
    seal_and_spill(s, dir, cache);
    stmt(g, "MATCH (:P {id: 0})-[r:R]->(:P {id: 3}) DELETE r");
    stmt(g, "MATCH (n:P {id: 9}) DETACH DELETE n");
    seal_and_spill(s, dir, cache);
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

/// What a start after `what_follows` must answer.
fn holds_what_followed(r: &Graph) {
    assert_eq!(int(r, "MATCH (n:P) RETURN count(n)"), 24, "24 nodes: one created, one deleted");
    assert_eq!(int(r, "MATCH (:P {id: 0})-[:R]->(:P {id: 700}) RETURN count(*)"), 1, "the edge created after");
    assert_eq!(int(r, "MATCH (:P {id: 0})-[:R]->(:P {id: 3}) RETURN count(*)"), 0, "the edge deleted after");
}

/// A SIDECAR IS ADOPTED OVER THE SEGMENTS SEALED SINCE IT WAS WRITTEN. Its
/// set of three segments, then two more holding a node and an edge created
/// and an edge and a node deleted: the start adopts the file, catches its
/// bases up over the two, and answers as the process that wrote it and as a
/// rebuild does.
#[test]
fn a_sidecar_is_adopted_over_the_segments_sealed_since_it_was_written() {
    let dir = TmpDir::new("sealed");
    let wal = dir.path().join("engram.wal");
    let truth = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store, dir.path(), &cache);
        warm(&g);
        assert!(g.persist_derived_at_stop(dir.path(), 0), "the fixture: the bases persisted");
        what_follows(&g, &store, dir.path(), &cache);
        store.sync_pending().expect("the closing sync");
        warm(&g);
        answers(&g)
    };
    let (adopted, counters, store, r) = restart(dir.path(), &wal);
    assert!(adopted > 0, "the start adopted nothing of a file the segments sealed after it moved: {counters:?}");
    assert_eq!(count(&counters, OLDER), 1, "not adopted as an older set's: {counters:?}");
    // The warm keeps the adopted tables, caught up over what the adoption
    // recorded of the two newer segments, and walks no span of theirs again.
    let kept = r.warm();
    assert!(
        kept.adopted_tables > 0,
        "the warm after the adoption kept none of the adopted tables and built {}",
        kept.tables
    );
    holds_what_followed(&r);
    assert_eq!(answers(&r), truth, "the adopted bases answer otherwise than the process that wrote them");
    assert_eq!(answers(&r), rebuilt(&store), "and otherwise than the rows the store holds");
}

/// A SIDECAR IS ADOPTED OVER A YOUNG MERGE OF ITS SEGMENTS AND OF WHAT
/// FOLLOWED. A base and two young segments named by the file; after it, a
/// young segment, then a young merge of the three young segments into one,
/// then another: the start adopts the file, its young segments standing
/// inside the merge's output, and answers as a rebuild does.
#[test]
fn a_sidecar_is_adopted_over_a_young_merge_of_its_segments_and_what_followed() {
    let dir = TmpDir::new("young");
    let wal = dir.path().join("engram.wal");
    let truth = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store, dir.path(), &cache);
        store.compact_paged_to_dir(dir.path(), &cache).expect("the base");
        assert!(store.tiers().base_bytes.is_some(), "the premise: a base");
        for i in 30..34i64 {
            stmt(&g, &format!("CREATE (:P {{id: {i}}})"));
            stmt(&g, &format!("MATCH (a:P {{id: 1}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
            seal_and_spill(&store, dir.path(), &cache);
        }
        warm(&g);
        assert!(g.persist_derived_at_stop(dir.path(), 0), "the fixture: the bases persisted");
        stmt(&g, "CREATE (:P {id: 700})");
        stmt(&g, "MATCH (a:P {id: 0}), (b:P {id: 700}) CREATE (a)-[:R]->(b)");
        seal_and_spill(&store, dir.path(), &cache);
        store.compact_paged_young(dir.path(), &cache).expect("the young merge").expect("merged");
        stmt(&g, "MATCH (:P {id: 0})-[r:R]->(:P {id: 3}) DELETE r");
        stmt(&g, "MATCH (n:P {id: 9}) DETACH DELETE n");
        seal_and_spill(&store, dir.path(), &cache);
        store.sync_pending().expect("the closing sync");
        warm(&g);
        answers(&g)
    };
    let (adopted, counters, store, r) = restart(dir.path(), &wal);
    assert!(adopted > 0, "the start adopted nothing over a young merge of the file's segments: {counters:?}");
    assert_eq!(count(&counters, OLDER), 1, "not adopted as an older set's: {counters:?}");
    assert_eq!(int(&r, "MATCH (n:P) RETURN count(n)"), 28, "28 nodes: four and one created, one deleted");
    assert_eq!(int(&r, "MATCH (:P {id: 0})-[:R]->(:P {id: 3}) RETURN count(*)"), 0, "the edge deleted after");
    assert_eq!(answers(&r), truth, "the adopted bases answer otherwise than the process that wrote them");
    assert_eq!(answers(&r), rebuilt(&store), "and otherwise than the rows the store holds");
}

/// A SIDECAR IS ADOPTED OVER A FOLD OF THE SEGMENTS IT NAMES (ledger L-2257).
/// The fold is given the file's three segments and nothing else: what was
/// written after the file is in the log's tail when it runs, as on a server
/// whose cadence compaction falls due between two seals, and a delete among
/// it. The output's newest commit is the file's stamp, so every row it holds
/// is one the bases were built over; the start adopts the file as an older
/// set's, replays the tail and catches up over it, and answers as the
/// process that wrote it and as a rebuild does. The file was refused for its
/// name alone, and every structure built again.
#[test]
fn a_sidecar_is_adopted_over_a_fold_of_the_segments_it_names() {
    let dir = TmpDir::new("foldnamed");
    let wal = dir.path().join("engram.wal");
    let truth = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store, dir.path(), &cache);
        warm(&g);
        assert!(g.persist_derived_at_stop(dir.path(), 0), "the fixture: the bases persisted");
        stmt(&g, "CREATE (:P {id: 700})");
        stmt(&g, "MATCH (a:P {id: 0}), (b:P {id: 700}) CREATE (a)-[:R]->(b)");
        stmt(&g, "MATCH (:P {id: 0})-[r:R]->(:P {id: 3}) DELETE r");
        stmt(&g, "MATCH (n:P {id: 9}) DETACH DELETE n");
        store.compact_paged_to_dir(dir.path(), &cache).expect("the fold");
        assert!(store.tiers().base_bytes.is_some(), "the premise: the fold left a base");
        store.sync_pending().expect("the closing sync");
        warm(&g);
        answers(&g)
    };
    let (adopted, counters, store, r) = restart(dir.path(), &wal);
    assert!(adopted > 0, "the start adopted nothing of a file whose segments a fold merged: {counters:?}");
    assert_eq!(count(&counters, OLDER), 1, "not adopted as an older set's: {counters:?}");
    assert_eq!(count(&counters, REFUSED), 0, "{counters:?}");
    let kept = r.warm();
    assert!(kept.adopted_tables > 0, "the warm after the adoption kept none of the adopted tables and built {}", kept.tables);
    holds_what_followed(&r);
    assert_eq!(answers(&r), truth, "the adopted bases answer otherwise than the process that wrote them");
    assert_eq!(answers(&r), rebuilt(&store), "and otherwise than the rows the store holds");
}

/// AND OVER WHAT WAS SEALED AFTER THE FOLD: two more segments, a delete in
/// one, which the catch-up reads as it reads any segment the file does not
/// name. The fold's output it does not read: nothing in it is above the
/// stamp.
#[test]
fn a_sidecar_is_adopted_over_a_fold_of_its_segments_and_what_was_sealed_after_it() {
    let dir = TmpDir::new("foldthen");
    let wal = dir.path().join("engram.wal");
    let truth = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store, dir.path(), &cache);
        warm(&g);
        assert!(g.persist_derived_at_stop(dir.path(), 0), "the fixture: the bases persisted");
        store.compact_paged_to_dir(dir.path(), &cache).expect("the fold");
        what_follows(&g, &store, dir.path(), &cache);
        store.sync_pending().expect("the closing sync");
        warm(&g);
        answers(&g)
    };
    let (adopted, counters, store, r) = restart(dir.path(), &wal);
    assert!(adopted > 0, "the start adopted nothing over a fold of the file's segments: {counters:?}");
    assert_eq!(count(&counters, OLDER), 1, "not adopted as an older set's: {counters:?}");
    holds_what_followed(&r);
    assert_eq!(answers(&r), truth, "the adopted bases answer otherwise than the process that wrote them");
    assert_eq!(answers(&r), rebuilt(&store), "and otherwise than the rows the store holds");
}

/// A SIDECAR NAMED FOR A BASE A FOLD REPLACED TOGETHER WITH WHAT FOLLOWED IT
/// IS REFUSED, and the start rebuilds. The fold was given two segments sealed
/// after the file, an edge and a node deleted in them: a full compaction's
/// merge may drop a delete with the row it deleted, so nothing says what of
/// the graph's is above the file's stamp, and its output stands in for none
/// of the segments the file names.
#[test]
fn a_sidecar_named_for_a_base_a_fold_replaced_is_refused() {
    let dir = TmpDir::new("fold");
    let wal = dir.path().join("engram.wal");
    {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store, dir.path(), &cache);
        warm(&g);
        assert!(g.persist_derived_at_stop(dir.path(), 0), "the fixture: the bases persisted");
        what_follows(&g, &store, dir.path(), &cache);
        store.compact_paged_to_dir(dir.path(), &cache).expect("the fold");
        store.sync_pending().expect("the closing sync");
    }
    let (adopted, counters, store, r) = restart(dir.path(), &wal);
    assert_eq!(adopted, 0, "the start adopted a file whose base a fold replaced: {counters:?}");
    assert_eq!(count(&counters, OLDER), 0);
    assert!(count(&counters, REFUSED) >= 1, "not refused by its vintage: {counters:?}");
    holds_what_followed(&r);
    assert_eq!(answers(&r), rebuilt(&store), "the start answers otherwise than the rows the store holds");
}
