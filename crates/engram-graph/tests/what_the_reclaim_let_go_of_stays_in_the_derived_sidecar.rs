#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! What the memory reclaim let go of stays in the derived sidecar (ledger
//! L-2064).
//!
//! Under memory pressure the server's reclaim lets go of adjacency tables and
//! label memberships, and a reader builds one again only when it needs it. A
//! persist once the graph's sealed set had moved — the age seal moves it
//! every five minutes under a trickle of writes — wrote what was still
//! published, and every later start adopted that subset: on a loaded server the
//! adopted set fell from 693 structures to 640 for good, 414 adjacency tables
//! to 366, and the warm took three times as long. A persist now carries into
//! its file what the file it replaces holds of the bases let go of, when
//! nothing has been written to them since; a base written to since is built
//! on first use, as before.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::parse_statement;
use engram_graph::{Dir, Graph, RECLAIM_HOT_EPOCHS, RECLAIM_SMALL_FLOOR, ReclaimRung, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The tests here move the reclaim's process-wide floor: one at a time.
static PROCESS: Mutex<()> = Mutex::new(());

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let mut p = std::env::temp_dir();
        p.push(format!("engram-let-go-carried-{tag}-{}", std::process::id()));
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

/// The reclaim's floor at nothing and no structure hot, so every table and
/// membership a fixture this small holds can be let go of; put back when
/// dropped.
struct Pressed {
    _one: std::sync::MutexGuard<'static, ()>,
    was: (u64, u32),
}

impl Pressed {
    fn on() -> Pressed {
        let one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
        let was = (RECLAIM_SMALL_FLOOR.swap(0, Relaxed), RECLAIM_HOT_EPOCHS.swap(0, Relaxed));
        Pressed { _one: one, was }
    }
}

impl Drop for Pressed {
    fn drop(&mut self) {
        RECLAIM_SMALL_FLOOR.store(self.was.0, Relaxed);
        RECLAIM_HOT_EPOCHS.store(self.was.1, Relaxed);
    }
}

fn stmt(g: &Graph, src: &str) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}"));
}

fn graph_on(store: &Store) -> std::sync::Arc<Graph> {
    std::sync::Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)))
}

/// Twenty-four `:P` nodes, `:R` from node 0 to each other, and `:S` between
/// some, across several sealed segments.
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

/// Build the membership of `:P` and the adjacency tables a traversal reads,
/// untyped both ways and of `:R` out.
fn warm(g: &Graph) {
    g.set_degree_table_after(0);
    let _ = g.members(Some("P")).expect("members P");
    for i in 0..32u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &None);
        let _ = g.adjacent_slim(i, Dir::In, &None);
    }
    let r = g.type_tokens_peek(&["R".to_string()]);
    for i in 0..32u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &r);
    }
}

/// Every neighbourhood of `dir`, over the types `types` names (`None`: all).
fn neighbourhoods(g: &Graph, dir: Dir, types: &Option<Vec<u32>>) -> Vec<(u64, Vec<u64>)> {
    let mut out = Vec::new();
    for i in 0..40u64 {
        let mut peers: Vec<u64> = g.adjacent_slim(i, dir, types).iter().map(|e| e.peer).collect();
        peers.sort_unstable();
        if !peers.is_empty() {
            out.push((i, peers));
        }
    }
    out
}

/// Neighbourhoods by direction and type: what a traversal answers.
type Answers = Vec<Vec<(u64, Vec<u64>)>>;

/// What [`persisted`] hands back: the store, the block cache its segments are
/// read through, and what the graph answered.
type Persisted = (Store, std::sync::Arc<engram_store::paged::BlockCache>, Answers);

/// What a traversal answers: every neighbourhood out and in, and out over `:R`.
fn answers(g: &Graph) -> Answers {
    let r = g.type_tokens_peek(&["R".to_string()]);
    vec![neighbourhoods(g, Dir::Out, &None), neighbourhoods(g, Dir::In, &None), neighbourhoods(g, Dir::Out, &r)]
}

/// A paged store whose graph persisted its derived sidecar, warmed.
fn persisted(dir: &std::path::Path) -> Persisted {
    let store = Store::new();
    let g = graph_on(&store);
    build(&g, &store);
    let cache = store.into_paged(dir, 8 << 20).expect("into_paged");
    warm(&g);
    assert!(g.persist_derived_now(dir, 1), "the fixture: the warmed graph persists its sidecar");
    let truth = answers(&g);
    (store, cache, truth)
}

/// A start over `store` that adopts the sidecar in `dir`, the reclaim then
/// letting go of every adjacency table and membership it can: the graph, how
/// many structures it adopted, and how many the reclaim let go of.
fn adopted_and_let_go(store: &Store, dir: &std::path::Path) -> (std::sync::Arc<Graph>, usize, u64) {
    let g = graph_on(store);
    let adopted = g.adopt_derived_sidecar(dir);
    let let_go = g.reclaim(ReclaimRung::Adjacency, u64::MAX).structures
        + g.reclaim(ReclaimRung::Memberships, u64::MAX).structures;
    (g, adopted, let_go)
}

/// A GRAPH WHOSE STRUCTURES ARE LET GO OF UNDER PRESSURE, THEN PERSISTED ON
/// A MOVED SEALED SET, THEN REOPENED, ADOPTS EVERY STRUCTURE IT ADOPTED
/// BEFORE. The start adopts the file; the reclaim lets go of every adjacency
/// table and membership; a reader builds the membership of `:P` again; a
/// write that touches none of them is sealed, which moves the graph's sealed
/// set; the settled persist writes the file for it; and the next start adopts
/// as many structures as the first, and answers as the writer did.
#[test]
fn structures_let_go_of_under_pressure_are_adopted_again_after_a_persist_on_a_moved_set() {
    let pressed = Pressed::on();
    let dir = TmpDir::new("moved");
    let (store, _cache, truth) = persisted(dir.path());
    let (g, before, let_go) = adopted_and_let_go(&store, dir.path());
    assert!(before >= 4, "the premise: the start adopts the membership and three tables, adopted {before}");
    assert!(let_go as usize >= before, "the premise: the reclaim let go of every adopted structure, {let_go} of {before}");
    // A reader needs the membership again, and builds it: the persist below
    // has something published, as a loaded server's had.
    assert_eq!(g.members(Some("P")).expect("members P").len(), 24, "the membership of `:P`, built again");
    // A write that touches no table and no membership, sealed: the graph's
    // sealed set moves, as the age seal moves it under a trickle of writes.
    let set = g.derived_set_id();
    stmt(&g, "MATCH (n:P {id: 3}) SET n.x = 1");
    store.seal();
    assert_ne!(g.derived_set_id(), set, "the premise: the seal moved the graph's sealed set");
    let wrote = g.persist_derived_now(dir.path(), 2);
    drop(pressed);

    let next = graph_on(&store);
    let after = next.adopt_derived_sidecar(dir.path());
    assert_eq!(
        after, before,
        "a start after the persist on the moved set adopted {after} structure(s) where the one before it adopted \
         {before}: the persist wrote only what the reclaim had left published (written: {wrote})"
    );
    assert_eq!(answers(&next), truth, "and the adopted structures answer as the writer's did");
}

/// A BASE WRITTEN TO SINCE IT WAS LET GO OF IS NOT CARRIED. The reclaim lets
/// go of every table; a relationship of `:R` is created and sealed; the
/// persist carries the `:S` tables, which nothing wrote to, and not the
/// untyped or `:R` ones, whose records are short of the new relationship; the
/// next start adopts fewer, builds the rest, and answers with the new
/// relationship, as a start that adopts nothing does.
#[test]
fn a_base_written_to_since_it_was_let_go_of_is_not_carried() {
    let pressed = Pressed::on();
    let dir = TmpDir::new("written");
    let (store, _cache, truth) = persisted(dir.path());
    let (g, before, let_go) = adopted_and_let_go(&store, dir.path());
    assert!(let_go as usize >= before, "the premise: the reclaim let go of every adopted structure, {let_go} of {before}");
    stmt(&g, "MATCH (a:P {id: 1}), (b:P {id: 2}) CREATE (a)-[:R]->(b)");
    store.seal();
    let _ = g.persist_derived_now(dir.path(), 2);
    drop(pressed);

    let next = graph_on(&store);
    let after = next.adopt_derived_sidecar(dir.path());
    let rows = graph_on(&store);
    rows.set_persist_derived(false);
    assert_eq!(rows.adopt_derived_sidecar(dir.path()), 0, "the reference adopts nothing");
    let (served, held) = (answers(&next), answers(&rows));
    assert_ne!(held[2], truth[2], "the premise: the store's rows hold the new relationship of `:R`");
    assert!(after < before, "every table was carried though `:R` was written to since: {after} of {before}");
    assert_eq!(
        served, held,
        "the next start answers otherwise than the store's rows: a table short of the new relationship was carried"
    );
}

/// THE REWRITE A START OWES WRITES WHAT WAS PUBLISHED SINCE ITS FILE, ONCE,
/// AND LEAVES A MOVED SET TO THE SETTLED PERSIST (the review of ledger
/// L-2064). A start under memory pressure writes its file at once, holding
/// what it then holds, and owes a rewrite once the pressure is over
/// (`Graph::persist_derived_owed`). A base published since — here an
/// adjacency table over `:S` a reader built — is written by it, unpaced,
/// where a settled tick defers growth on the same sealed set for its
/// interval; a second call, with nothing published past the file, writes
/// nothing and holds the rewrite to wait for a base that is (the post-RC 3o
/// pass); a start after it adopts the base; and once the graph's sealed set
/// moves, nothing is owed, the settled persist writing the file for the new
/// set.
#[test]
fn the_rewrite_a_start_owes_writes_what_was_published_since_once_and_leaves_a_moved_set_alone() {
    let dir = TmpDir::new("owed");
    let (store, _cache, _) = persisted(dir.path());
    let g = graph_on(&store);
    let before = g.adopt_derived_sidecar(dir.path());
    g.set_degree_table_after(0);
    let s = g.type_tokens_peek(&["S".to_string()]);
    for i in 0..32u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &s);
    }
    assert!(g.adj_table_parts_for_test(b'O', &s).is_some(), "the premise: a reader built the table over `:S`");
    assert!(
        !g.persist_derived_now(dir.path(), 2),
        "the premise: a settled tick defers growth on the same sealed set within its interval"
    );
    assert_eq!(
        g.persist_derived_owed(dir.path(), 2),
        Some(true),
        "the rewrite a start owes did not write the base published since its file"
    );
    assert_eq!(
        g.persist_derived_owed(dir.path(), 3),
        None,
        "with nothing published past the file it wrote, the rewrite wrote again or was dropped"
    );
    let next = graph_on(&store);
    assert_eq!(next.adopt_derived_sidecar(dir.path()), before + 1, "a start after the rewrite adopts the base");
    stmt(&g, "MATCH (n:P {id: 3}) SET n.x = 1");
    store.seal();
    assert_eq!(
        g.persist_derived_owed(dir.path(), 4),
        Some(false),
        "a rewrite was owed on a moved sealed set, whose file the settled persist writes"
    );
}
