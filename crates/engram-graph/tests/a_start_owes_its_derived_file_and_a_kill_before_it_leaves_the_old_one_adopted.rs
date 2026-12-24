#![allow(clippy::disallowed_methods)]
//! A start owes the file of its derived bases, and a kill before it is
//! written leaves the file it adopted to the next start (ledger L-2654, of
//! L-2006 and L-2208).
//!
//! A start that adopted a file named for a sealed set that no longer stands
//! — it sealed what it replayed — wrote the file for the set it stands on
//! before its server listened: 68.8 s of a live store's start. The server
//! writes it now once it answers, on its maintenance thread
//! (`Graph::persist_derived_owed_by_start`). Until then the file the start
//! adopted is on disk, and a start after a kill adopts it as this one did:
//! over the older set it names, caught up over the segment that followed.
//!
//! Held here: the start owes the file; killed before writing it, the next
//! start adopts the old file and answers as the rows do; the owed file
//! written, nothing is owed any more.
//!
//! The owed file is written on an idle tick, and a server's maintenance runs
//! its derived refresh on every tick before that (`Graph::refresh_stale_derived`,
//! by its realm's share): what the warm and the reads leave behind its epoch
//! is brought current there, as no statement asks it to be. So the scene runs
//! that pass before the write, and says what it found behind if the write
//! still waits.
//!
//! The start after the kill catches the tables it adopted up over the
//! relationships its open replayed, which direct writes put at two stamps,
//! the outgoing row first. Each side's table is current after the warm, the
//! outgoing one too (ledger L-2663), and the start's counts are taken off it,
//! as the walk counts them, with nothing walked.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::parse_any;
use engram_graph::{Dir, Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let mut p = std::env::temp_dir();
        p.push(format!("engram-start-owes-{}-{}-{}", tag, std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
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

fn graph_on(store: &Store) -> Graph {
    Graph::new(store.clone(), Realm(1), Namespace(1))
}

/// The tail sealed and spilled, and the log checkpointed behind the spill:
/// a server's checkpoint, and what a start does with what it replayed.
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

/// Every out- and in-neighbourhood of the first 64 ids, and the count of
/// every node: what a start must answer.
fn answers(g: &Graph) -> (Vec<(u64, Dir, Vec<u64>)>, u64) {
    let mut out = Vec::new();
    for dir in [Dir::Out, Dir::In] {
        for i in 0..64u64 {
            let mut peers: Vec<u64> = g.adjacent_slim(i, dir, &None).iter().map(|e| e.peer).collect();
            peers.sort_unstable();
            if !peers.is_empty() {
                out.push((i, dir, peers));
            }
        }
    }
    (out, g.count_all_nodes())
}

/// The published adjacency tables behind their epoch, as a persist judges
/// them, by side and type.
fn tables_behind(g: &Graph) -> Vec<String> {
    let mut out = Vec::new();
    for (tag, side) in [(b'O', "out"), (b'I', "in")] {
        let typed = |name: &str| g.type_token_peek(name).map(|t| vec![t]);
        for (name, tokens) in [("untyped", None), ("R", typed("R")), ("S", typed("S"))] {
            if name != "untyped" && tokens.is_none() {
                continue;
            }
            if g.adj_table_current_for_test(tag, &tokens) == Some(false) {
                out.push(format!("{side} {name}"));
            }
        }
    }
    out
}

/// What a graph that adopted nothing answers over `store`'s rows.
fn rebuilt(store: &Store) -> (Vec<(u64, Dir, Vec<u64>)>, u64) {
    let g = graph_on(store);
    let _ = g.warm();
    answers(&g)
}

/// A START OWES ITS FILE, AND A KILL BEFORE IT IS WRITTEN LEAVES THE FILE IT
/// ADOPTED TO THE NEXT START. A process writes, persists its bases at its
/// stop, writes more, and is killed; the next start replays and seals what
/// it replayed, adopts the file over the older set it names, warms, and owes
/// the file for the set it stands on. It is killed before writing it. The
/// start after adopts the old file again and answers as the rows do; it too
/// owes the file, and once that is written nothing is owed.
#[test]
fn a_start_owes_its_file_and_a_kill_before_it_is_written_leaves_the_one_it_adopted() {
    let dir = TmpDir::new("owed");
    let wal = dir.path().join("engram.wal");
    {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        run(&g, "UNWIND range(0, 23) AS i CREATE (:P {id: i})");
        run(&g, "MATCH (a:P {id: 0}), (b:P) WHERE b.id > 0 CREATE (a)-[:R]->(b)");
        let _ = g.warm();
        seal_and_spill(&store, dir.path(), &cache);
        assert!(g.persist_derived_at_stop(dir.path(), 0), "the premise: the stop persists the bases");
        run(&g, "UNWIND range(24, 31) AS i CREATE (:P {id: i})");
        run(&g, "MATCH (a:P {id: 1}), (b:P) WHERE b.id > 23 CREATE (a)-[:S]->(b)");
        store.sync_pending().expect("the log made durable");
        // Killed: no checkpoint.
    }
    // The next start: what it replayed sealed, so its set is another, and
    // the file it adopts names the older one.
    {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("reopen");
        seal_and_spill(&store, dir.path(), &cache);
        let g = graph_on(&store);
        assert!(g.adopt_derived_sidecar(dir.path()) > 0, "the premise: the start adopts the file over the older set");
        let _ = g.warm();
        assert!(g.owes_a_start_persist(), "a start that adopted a file named for an older set owes none");
        // Killed before the maintenance thread writes it.
    }
    let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("reopen again");
    seal_and_spill(&store, dir.path(), &cache);
    let g = graph_on(&store);
    let adopted = g.adopt_derived_sidecar(dir.path());
    assert!(adopted > 0, "a start after a kill before the owed file adopted nothing of the file left on disk");
    let warmed = g.warm();
    // Every table current after the warm, the outgoing one of every type too
    // (ledger L-2663), and the counts taken off it.
    assert_eq!(
        tables_behind(&g),
        Vec::<String>::new(),
        "a table stands behind its epoch after the warm (L-2663)"
    );
    let counts = warmed.phases.counts;
    assert!(
        !counts.rels_walked && !counts.rels_from_incoming,
        "the warm's relationships were not counted off the outgoing table of every type: {counts}"
    );
    let (walked, read) = g.counts_walked_and_from_structures_for_test();
    let (counted, report) = read.expect("the structures' read was not stopped");
    assert_eq!(counted, walked, "the counts off the structures are not the walk's ({report:?})");
    assert!(
        !report.rels_walked && !report.rels_from_incoming,
        "the relationships were not counted off the outgoing table of every type: {report:?}"
    );
    let truth = rebuilt(&store);
    assert_eq!(answers(&g), truth, "the start after the kill answers otherwise than the rows");
    assert_eq!(truth.1, 32, "the premise: every node is there");
    // Its own debt, paid: nothing owed after.
    assert!(g.owes_a_start_persist(), "the premise: this start owes the file too");
    // The refresh a server's maintenance runs on every tick, before the idle
    // tick the owed write waits for, and what was behind before and after it.
    let behind_before = tables_behind(&g);
    let p_before = g.members_snapshot_for_test("P").map(|(at, ids)| (at, ids.len()));
    let refreshed = g.refresh_stale_derived_timed(&|| 0);
    let behind_after = tables_behind(&g);
    let p_after = g.members_snapshot_for_test("P").map(|(at, ids)| (at, ids.len()));
    let found = format!(
        "tables behind after the warm {behind_before:?} and after the refresh {behind_after:?}; :P's membership \
         (stamp, ids) {p_before:?} then {p_after:?}; the refresh: {}",
        refreshed.describe()
    );
    eprintln!("[L-2654] {found}");
    // What the write did, by its counters: a `None` names its exit there.
    let begun = &engram_graph::counters::DERIVED_SIDECAR_WRITES_STARTED;
    let given_up = &engram_graph::counters::DERIVED_SIDECAR_WRITES_ABANDONED;
    let before = (begun.load(std::sync::atomic::Ordering::Relaxed), given_up.load(std::sync::atomic::Ordering::Relaxed));
    let (wrote, counted) = engram_observe::with_counters(|| g.persist_derived_owed_by_start(dir.path(), 0));
    let after = (begun.load(std::sync::atomic::Ordering::Relaxed), given_up.load(std::sync::atomic::Ordering::Relaxed));
    assert_eq!(
        wrote,
        Some(true),
        "the owed file was not written: {} write(s) begun and {} given up, paused for {} s; {found}; what it counted: \
         {counted:#?}",
        after.0 - before.0,
        after.1 - before.1,
        g.derived_write_paused_for(0)
    );
    assert!(!g.owes_a_start_persist(), "a file written for the set the graph stands on is still owed");
    assert_eq!(g.persist_derived_owed_by_start(dir.path(), 0), Some(false), "a written file was owed again");
}
