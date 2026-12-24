#![allow(clippy::disallowed_methods)]
//! The count store is taken from the structures a start holds (ledger
//! L-2654).
//!
//! A graph opened over data it did not write built its count store by three
//! walks of the store: every node key, every membership row and every
//! outgoing adjacency row. On a live store of 13.3 million nodes and 60.3
//! million relationships that was 221 s of a 302 s warm. Every figure the
//! walks count is held already once the warm has adopted or built its
//! bases: a label's membership, the membership of every node, and the
//! outgoing table of every type. The warm now keeps its adjacency before it
//! takes the counts, and takes each part from its structure where that
//! structure is current, walking only the parts it cannot.
//!
//! Held here against the walk, figure for figure: several labels a node,
//! deleted nodes and relationships, a label moved, self-loops, a
//! relationship type with none left, every row deleted, nodes minted past
//! the tables' id bound, a store sealed at rest, structures built and
//! structures adopted from a file, and a file adopted after an unclean stop
//! whose tail the start replays. And at one point in time: a commit landing
//! between the structures' reads and the install is counted once.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::parse_any;
use engram_graph::{CountsHow, CountsReport, Graph, Stats, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let mut p = std::env::temp_dir();
        p.push(format!("engram-counts-{}-{}-{}", tag, std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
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

fn run(g: &Graph, q: &str) {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
}

/// A graph over `store`, which it did not write: its count store unbuilt.
fn opened_over(store: &Store) -> Graph {
    Graph::new(store.clone(), Realm(1), Namespace(1))
}

/// Nodes of two labels at once and of one, a label moved, relationships of
/// three types, self-loops, a type whose every relationship is deleted, a
/// node and a relationship deleted.
fn grow(g: &Graph) {
    for q in [
        "UNWIND range(1, 40) AS i CREATE (:A:B {i: i})",
        "UNWIND range(1, 20) AS i CREATE (:A {j: i})",
        "UNWIND range(1, 10) AS i CREATE (:C {k: i})",
        "MATCH (a:A:B), (c:C) WHERE a.i = c.k CREATE (a)-[:R]->(c)",
        "MATCH (a:A:B) WHERE a.i <= 5 CREATE (a)-[:LOOP]->(a)",
        "MATCH (a:A:B), (b:A:B) WHERE b.i = a.i + 1 CREATE (a)-[:NEXT]->(b)",
        "MATCH (c:C) WHERE c.k <= 3 CREATE (c)-[:GONE]->(c)",
        "MATCH ()-[g:GONE]->() DELETE g",
        "MATCH (n:A {j: 1}) DETACH DELETE n",
        "MATCH (a:A:B {i: 1})-[r:R]->() DELETE r",
        "MATCH (n:A {j: 2}) REMOVE n:A SET n:D",
    ] {
        run(g, q);
    }
}

/// `g` warmed as a start warms it, its count store installed by the warm and
/// held to the walk figure for figure: how the count store was had.
fn warmed_and_held_to_the_walk(g: &Graph, what: &str) -> CountsReport {
    assert_eq!(g.count_store_for_test(), None, "{what}: the premise: the count store is not built yet");
    let report = g.warm_timed(&|| 0).phases.counts;
    let installed = g.count_store_for_test().unwrap_or_else(|| panic!("{what}: the warm built no count store"));
    let (walked, _) = g.counts_walked_and_from_structures_for_test();
    assert_eq!(installed, walked, "{what}: the count store differs from the walk ({report:?})");
    report
}

fn from_every_structure(r: &CountsReport) -> bool {
    r.how == CountsHow::Structures && !r.nodes_walked && r.labels_walked == 0 && !r.rels_walked
}

/// STRUCTURES BUILT BY THE WARM: every part is taken from them, and the
/// counts are the walk's.
#[test]
fn counts_taken_from_structures_the_warm_built_are_the_walks() {
    let store = Store::new();
    grow(&Graph::new(store.clone(), Realm(1), Namespace(1)));
    let g = opened_over(&store);
    let report = warmed_and_held_to_the_walk(&g, "built");
    assert!(from_every_structure(&report), "a part was walked where its structure was built: {report:?}");
    let counted = g.count_store_for_test().expect("installed");
    assert_eq!(counted.nodes, 69, "the premise: 40 + 20 + 10 nodes, one deleted");
    assert_eq!(counted.self_loops_by_type.values().sum::<u64>(), 5, "the premise: five self-loops: {counted:?}");
}

/// EVERY ROW DELETED: a store that has written and deleted everything counts
/// nothing, from its structures as by the walk.
#[test]
fn a_store_whose_every_row_is_deleted_counts_nothing() {
    let store = Store::new();
    let writer = Graph::new(store.clone(), Realm(1), Namespace(1));
    grow(&writer);
    run(&writer, "MATCH (n) DETACH DELETE n");
    let g = opened_over(&store);
    warmed_and_held_to_the_walk(&g, "every row deleted");
    assert_eq!(g.count_store_for_test(), Some(Stats::default()), "a store with no live row counted something");
}

/// NODES MINTED PAST THE TABLES' ID BOUND: the table holds none of their
/// rows, so the relationships are walked, and the counts are the walk's.
#[test]
fn relationships_of_nodes_past_the_tables_bound_are_walked() {
    let store = Store::new();
    grow(&Graph::new(store.clone(), Realm(1), Namespace(1)));
    // One node takes a reservation of 2^29 ids, its graph's first, so the
    // id counter's end passes the tables' bound; the nodes a graph opened
    // after it mints, one id at a time, are numbered from that end.
    let reserving = Graph::new(store.clone(), Realm(1), Namespace(1));
    reserving.set_id_reservation(1 << 29);
    run(&reserving, "CREATE (:Far {n: 0})");
    let far = Graph::new(store.clone(), Realm(1), Namespace(1));
    far.set_id_reservation(1);
    run(&far, "UNWIND range(1, 6) AS i CREATE (:Far {n: i})");
    run(&far, "MATCH (a:Far), (b:Far) WHERE b.n = a.n + 1 CREATE (a)-[:R]->(b)");
    run(&far, "MATCH (a:Far {n: 3}) CREATE (a)-[:LOOP]->(a)");
    let g = opened_over(&store);
    let report = warmed_and_held_to_the_walk(&g, "past the bound");
    assert!(report.rels_walked, "relationships counted off a table that holds no row past its bound: {report:?}");
}

/// A STORE SEALED AT REST: the same, its structures read under its keys.
#[test]
fn counts_of_a_store_sealed_at_rest_are_the_walks() {
    use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
    use engram_store::AtRest;
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(ring, Arc::new(|| 1)));
    grow(&Graph::new(store.clone(), Realm(1), Namespace(1)));
    let g = opened_over(&store);
    let report = warmed_and_held_to_the_walk(&g, "sealed at rest");
    assert!(from_every_structure(&report), "a part was walked in a store sealed at rest: {report:?}");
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

/// STRUCTURES ADOPTED FROM A FILE, AND A TAIL REPLAYED AFTER AN UNCLEAN
/// STOP: a process writes, warms and persists its bases, writes more that
/// the log holds, and stops with no checkpoint. The next start replays the
/// tail, adopts the file and catches it up, and its counts, taken from the
/// adopted structures, are the walk's, the tail's rows among them.
#[test]
fn counts_taken_from_adopted_structures_after_an_unclean_stop_are_the_walks() {
    let dir = TmpDir::new("adopted");
    let wal = dir.path().join("engram.wal");
    {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = opened_over(&store);
        grow(&g);
        let _ = g.warm();
        seal_and_spill(&store, dir.path(), &cache);
        assert!(g.persist_derived_at_stop(dir.path(), 0), "the premise: the bases are persisted");
        // The tail: written, and made durable by the log alone.
        run(&g, "UNWIND range(1, 7) AS i CREATE (:E {e: i})");
        run(&g, "MATCH (e:E), (c:C {k: 2}) CREATE (e)-[:R]->(c)");
        run(&g, "MATCH (a:A:B {i: 2}) DETACH DELETE a");
        store.sync_pending().expect("the log made durable");
        // Dropped with no checkpoint: an unclean stop.
    }
    let (store, _cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("reopen");
    let g = opened_over(&store);
    let adopted = g.adopt_derived_sidecar(dir.path());
    assert!(adopted > 0, "the premise: the start adopted the file");
    let report = warmed_and_held_to_the_walk(&g, "adopted after an unclean stop");
    assert_eq!(report.how, CountsHow::Structures, "the counts were not taken from the structures: {report:?}");
    let counted = g.count_store_for_test().expect("installed");
    assert_eq!(counted.nodes, 69 + 7 - 1, "the tail's nodes are not counted once");
}

/// ONE POINT IN TIME: a commit landing after the structures are read and
/// before the counts are installed is counted once. Its rows are in no
/// structure read, and its change to the counts was dropped while the store
/// was unbuilt; the commit word moved between the two looks, so the counts
/// are read again, with the commit's rows in them.
#[test]
fn a_commit_between_the_structures_and_the_install_is_counted_once() {
    let store = Store::new();
    grow(&Graph::new(store.clone(), Realm(1), Namespace(1)));
    let g = opened_over(&store);
    // A first writer's commit, on its own thread, as a client's lands
    // beside the warm.
    engram_graph::set_counts_read_hook_for_test(Some(Box::new(|g: &Graph| {
        std::thread::scope(|s| {
            s.spawn(|| g.create_node(&["Late".to_string()], &BTreeMap::new()).expect("the late node"))
                .join()
                .expect("the late writer");
        });
    })));
    let report = g.warm_timed(&|| 0).phases.counts;
    engram_graph::set_counts_read_hook_for_test(None);
    let installed = g.count_store_for_test().expect("the warm built no count store");
    let (walked, _) = g.counts_walked_and_from_structures_for_test();
    assert_eq!(walked.nodes, 70, "the premise: the late node was committed");
    assert_eq!(
        installed, walked,
        "a commit landing between the structures' reads and the install was not counted once ({report:?})"
    );
    assert_eq!(report.tries, 2, "the counts were not read again after the commit: {report:?}");
}

/// The figures read off the structures `g` holds now, held to the walk's,
/// and how each part was had.
fn read_and_held_to_the_walk(g: &Graph, what: &str) -> CountsReport {
    let (walked, read) = g.counts_walked_and_from_structures_for_test();
    let (counted, report) = read.unwrap_or_else(|| panic!("{what}: the structures' read was stopped"));
    assert_eq!(counted, walked, "{what}: relationships counted off a table behind its epoch ({report:?})");
    report
}

/// `g` opened over the grown store and warmed, both tables of every type
/// current.
fn warmed_over_the_grown() -> Graph {
    let store = Store::new();
    grow(&Graph::new(store.clone(), Realm(1), Namespace(1)));
    let g = opened_over(&store);
    let _ = g.warm();
    for side in [b'O', b'I'] {
        assert_eq!(
            g.adj_table_current_for_test(side, &None),
            Some(true),
            "the premise: the warm left the {} table of every type current",
            side as char
        );
    }
    g
}

/// THE OUTGOING TABLE NOT CURRENT, THE INCOMING ONE IS ASKED: it holds each
/// relationship once as well, by its end node, with its type, a self-loop
/// an entry whose peer is its own node. The figures are the walk's, self-
/// loops, several types and the deletions the store holds among them, and
/// the warm's line says which side they came from.
#[test]
fn the_incoming_table_counts_the_relationships_where_the_outgoing_one_is_not_current() {
    let g = warmed_over_the_grown();
    assert!(g.let_go_of_adj_table_for_test(b'O', &[]), "the premise: the outgoing table of every type was let go of");
    let report = read_and_held_to_the_walk(&g, "the outgoing table let go of");
    assert!(
        !report.rels_walked && report.rels_from_incoming,
        "the relationships were not counted off the incoming table of every type: {report:?}"
    );
    assert!(
        report.to_string().contains("relationships from the incoming table of every type"),
        "the line does not say the relationships came from the incoming table: {report}"
    );
    let (walked, _) = g.counts_walked_and_from_structures_for_test();
    assert_eq!(walked.self_loops_by_type.values().sum::<u64>(), 5, "the premise: five self-loops");
    assert!(walked.by_type.len() >= 3, "the premise: several relationship types: {walked:?}");
}

/// THE OUTGOING TABLE CURRENT, IT IS THE ONE COUNTED, the incoming one not
/// current or not.
#[test]
fn the_outgoing_table_counts_the_relationships_where_it_is_current() {
    let g = warmed_over_the_grown();
    assert!(g.let_go_of_adj_table_for_test(b'I', &[]), "the premise: the incoming table of every type was let go of");
    let report = read_and_held_to_the_walk(&g, "the incoming table let go of");
    assert!(
        !report.rels_walked && !report.rels_from_incoming,
        "the relationships were not counted off the outgoing table of every type: {report:?}"
    );
}

/// BOTH TABLES BEHIND THEIR EPOCH, THE RELATIONSHIPS ARE WALKED: a
/// self-loop deleted after the warm leaves each table one self-loop and one
/// relationship over the graph, so a table taken without its currency check
/// counts them.
#[test]
fn both_tables_behind_their_epoch_have_the_relationships_walked() {
    let g = warmed_over_the_grown();
    run(&g, "MATCH (a:A:B {i: 2})-[r:LOOP]->(a) DELETE r");
    for side in [b'O', b'I'] {
        assert_eq!(
            g.adj_table_current_for_test(side, &None),
            Some(false),
            "the premise: the {} table of every type is behind the deletion",
            side as char
        );
    }
    let report = read_and_held_to_the_walk(&g, "both tables behind");
    assert!(report.rels_walked, "the relationships were not walked with both tables behind: {report:?}");
}
