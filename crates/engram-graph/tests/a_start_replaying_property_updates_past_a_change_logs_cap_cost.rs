#![allow(clippy::disallowed_methods)]
//! What a start after an unclean stop pays when the commits it replays
//! rewrite more node records than a change log holds (ledger L-2007).
//!
//! A start that adopts its graph's derived sidecar catches the adopted bases
//! up over the rows above the sidecar's stamp (ledger L-1973):
//! `Graph::note_rows_above` records each node record above the stamp in the
//! change log of the membership of every node, as a node joining it, whether
//! the write changed whether the node lives or only rewrote its properties.
//! A replay of more such records than the log holds (`LABEL_LOG_CAP`,
//! 65,536) lifts the log's floor above the stamp, and the adopted membership
//! of every node is built again from the store: correct, as set inserts are,
//! and wasted where every replayed write left its node alive. The remedy —
//! recording only the nodes whose liveness changed, at a point read of each
//! touched node at the stamp — costs reads of its own, so the owner's rule
//! holds: measure first, and change `note_rows_above` only if the rebuild
//! shows.
//!
//! The graph: `ENGRAM_MEASURE_NODES` nodes (200,000 by default) in a paged
//! directory with its log, compacted, its sidecar written with the
//! membership of every node, as a server's stop writes it; then
//! `ENGRAM_MEASURE_UPDATES` property-only updates of distinct nodes (100,000
//! by default, past the cap) committed and synced, and the process killed:
//! nothing sealed, spilled or checkpointed after them. The start after it,
//! as a server's boot takes it: the store opened (its replay), what it
//! replayed sealed and spilled, the sidecar adopted. It reports:
//!
//! - the open's time and the records it replayed;
//! - the seal and spill's time;
//! - the adoption's time, the structures it adopted and the memberships among
//!   them, and the change-log counters it moved;
//! - the first read of the membership of every node: its time, and whether it
//!   was built (`graph.membership snapshots built`) or answered as adopted;
//! - the first read of the membership of `P`, the same.
//!
//! A measurement, not a gate, `#[ignore]`d: none runs on the development
//! machine (the owner's direction, 2026-10-19). On the benchmark machine, in release,
//! built for musl with the server's allocator (below) by
//! `measurements/pod/build-v12-pod.sh`, which lists it, checks its heap and
//! puts it at `t/a_start_replaying_property_updates_past_a_change_logs_cap_cost`:
//! run as `t/a_start_replaying_property_updates_past_a_change_logs_cap_cost
//! --ignored --nocapture --exact
//! what_a_replay_of_property_updates_past_a_change_logs_cap_costs_a_start`,
//! with `TMPDIR` a directory of the run's own under /work, and
//! `ENGRAM_MEASURE_NODES` at a loaded server's node count where the run should
//! speak for it.
//!
//! No figure has been taken yet: it is owed to the benchmark machine.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

// THE ALLOCATOR THE SERVER RUNS ON, for a run of this measurement built for
// musl, whose system allocator is a single arena (engram-server's
// Cargo.toml): a figure taken on it would not be the server's. musl-only, as
// in `engram-server`; `build-v12-pod.sh` refuses a measurement binary built
// without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use engram_cypher::parse_statement;
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::paged::BlockCache;

/// Nodes the graph holds.
fn nodes() -> u64 {
    std::env::var("ENGRAM_MEASURE_NODES").ok().and_then(|s| s.parse().ok()).unwrap_or(200_000)
}

/// Distinct nodes the replayed commits rewrite, their properties alone.
fn updates() -> u64 {
    std::env::var("ENGRAM_MEASURE_UPDATES").ok().and_then(|s| s.parse().ok()).unwrap_or(100_000)
}

/// The change log's cap the replay is to pass (engram-graph's `LABEL_LOG_CAP`).
const LABEL_LOG_CAP: u64 = 65_536;

/// Nodes a commit writes, at most.
const COMMIT: u64 = 10_000;

/// A directory of its own under the system's temporary directory, removed
/// when dropped.
struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let mut p = std::env::temp_dir();
        p.push(format!("engram-l2007-{tag}-{}", std::process::id()));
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

/// `src` run and committed as a statement of its own.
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

fn graph_on(store: &Store) -> Arc<Graph> {
    Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)))
}

/// The paged directory `dir` opened with its log `wal`, as a server opens it.
fn open_durable(dir: &std::path::Path, wal: &std::path::Path) -> (Store, Arc<BlockCache>) {
    Store::open_paged_dir_with_wal(dir, 64 << 20, wal).expect("open the paged directory")
}

/// What a server's boot does with what its store's open replayed, before it
/// adopts: the tail sealed, every resident segment spilled to a file, and the
/// log checkpointed behind the spill.
fn boot_seal_and_spill(store: &Store, dir: &std::path::Path, cache: &Arc<BlockCache>) {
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

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

fn counted(counters: &BTreeMap<String, u64>, name: &str) -> u64 {
    counters.get(name).copied().unwrap_or(0)
}

#[test]
#[ignore = "a measurement: run on the benchmark machine in release with --ignored --nocapture"]
fn what_a_replay_of_property_updates_past_a_change_logs_cap_costs_a_start() {
    let (nodes, updates) = (nodes(), updates());
    assert!(
        updates > LABEL_LOG_CAP && updates <= nodes,
        "the premise: the replay rewrites more distinct nodes ({updates}) than the change log holds ({LABEL_LOG_CAP}), \
         and no more than the graph holds ({nodes})"
    );
    let dir = TmpDir::new("replay");
    let wal = dir.path().join("engram.wal");
    {
        let (store, cache) = open_durable(dir.path(), &wal);
        let g = graph_on(&store);
        let mut at = 0;
        while at < nodes {
            let to = (at + COMMIT).min(nodes);
            stmt(&g, &format!("UNWIND range({at}, {}) AS i CREATE (:P {{id: i, v: 0}})", to - 1));
            at = to;
        }
        boot_seal_and_spill(&store, dir.path(), &cache);
        let _ = g.members(Some("P")).expect("the members of P");
        boot_seal_and_spill(&store, dir.path(), &cache);
        engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache).expect("compaction");
        let _ = g.members(None).expect("every node");
        assert!(
            g.persist_derived_at_stop(dir.path(), 0),
            "the premise: the stop's persist writes the sidecar with the membership of every node"
        );
        store.sync_pending().expect("the history is durable");
        // The replay: property-only updates of distinct nodes, each a node
        // record rewritten, its node alive before and after.
        let mut at = 0;
        while at < updates {
            let to = (at + COMMIT).min(updates);
            stmt(&g, &format!("MATCH (n:P) WHERE n.id >= {at} AND n.id < {to} SET n.v = 1"));
            at = to;
        }
        store.sync_pending().expect("the commits are durable in the log");
        // Killed: nothing sealed, spilled or checkpointed since.
    }

    let t = Instant::now();
    let (store, cache) = open_durable(dir.path(), &wal);
    let open_ms = ms(t);
    let replayed = store.records_replayed_at_open();
    assert!(replayed > 0, "the premise: the start replays the commits its log alone holds");
    let opened_at = store.now_ts();
    let t = Instant::now();
    boot_seal_and_spill(&store, dir.path(), &cache);
    let spill_ms = ms(t);
    let g = graph_on(&store);
    let t = Instant::now();
    let (adopted, tr) = engram_observe::with_trace(|| g.try_adopt_derived_sidecar(dir.path(), opened_at));
    let adopt_ms = ms(t);
    let adopted = adopted.unwrap_or_else(|e| panic!("the start refused to serve: {e}"));
    let c = tr.counters().clone();
    // What the figures below are of: a start that adopted the sidecar, the
    // membership of every node among what it adopted (ledger L-2007's
    // review). A start that refused the file would print the membership as
    // built, and read as the overflow this measures.
    assert!(adopted > 0, "the premise: the start adopted the sidecar's structures: {c:?}");
    assert_eq!(
        counted(&c, "graph.derived sidecar refused: vintage"),
        0,
        "the premise: the start took the sidecar for the set its open found, not refused it by its vintage: {c:?}"
    );
    // The membership of every node itself (the re-review of L-2007): P's
    // and every node's are counted alike, so one adopted is P's alone, and a
    // start whose every-node record was not adopted would print it built.
    assert!(
        counted(&c, "graph.membership snapshots adopted from disk") >= 2,
        "the premise: the start adopted both memberships the sidecar holds, P's and every node's: {c:?}"
    );
    for refused in [
        "graph.membership of every node not adopted: an earlier build wrote it",
        "graph.membership of every node not adopted: short of a node its file names",
    ] {
        assert_eq!(
            counted(&c, refused),
            0,
            "the premise: the start adopted the membership of every node, not refused it ({refused}): {c:?}"
        );
    }
    println!(
        "a start replaying {updates} property-only updates of {nodes} nodes (the change log holds {LABEL_LOG_CAP}):"
    );
    println!("  open: {open_ms:.1} ms, {replayed} records replayed; seal and spill: {spill_ms:.1} ms");
    println!(
        "  adoption: {adopt_ms:.1} ms, {adopted} structures adopted, {} memberships among them; rows above the stamp \
         carried {}, change logs overflowed {}, widened {}; refused by vintage {}",
        counted(&c, "graph.membership snapshots adopted from disk"),
        counted(&c, "graph.derived sidecar rows carried at adoption"),
        counted(&c, "derived.change log overflowed"),
        counted(&c, "derived.change log widened"),
        counted(&c, "graph.derived sidecar refused: vintage"),
    );
    for (what, label) in [("every node", None), ("P", Some("P"))] {
        let t = Instant::now();
        let (members, tr) = engram_observe::with_trace(|| g.members_ids(label).map(|m| m.len()));
        let read_ms = ms(t);
        let members = members.unwrap_or_else(|e| panic!("the membership of {what}: {e}"));
        println!(
            "  first read of the membership of {what}: {read_ms:.1} ms, {members} members; built {} (0: answered as \
             adopted)",
            counted(tr.counters(), "graph.membership snapshots built"),
        );
    }
}
