#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A compaction's fold rebuilds what is published, and leaves let go what
//! the memory reclaim let go of (ledger L-2434).
//!
//! A paged compaction emits the derived bases from its merge: a second copy
//! of each adjacency table and label membership the graph has published,
//! reserved under the build budget at what they hold (ledger L-2130), and
//! published in place of the first. It took the structures to rebuild from
//! the slots in the graph's maps, and a slot the reclaim has let go of stays
//! in its map, empty, until the map's bound lets go of the slot itself. So
//! each compaction rebuilt every structure the reclaim had let go of, at its
//! full size, past what it had reserved, by a growth no budget declines, and
//! published it again: what the reclaim gave back under pressure was taken
//! back at the next compaction.
//!
//! Here the reclaim lets go of every table and membership, and a reader
//! builds some of them again. The fold rebuilds those and leaves the others
//! let go, whether they went before it began or while it merged; it measures
//! no more than twice what was published when it began, and its reservation
//! covers that; a table a reader builds while it merges is the reader's
//! after it, whether the fold left it alone or built one of its own, and
//! one it built because a reader asked for it with the degree gate shut
//! stays let go if a reader builds it and the reclaim lets go of it while
//! it merges; and the
//! next start adopts the file the compaction left, short of what was let go
//! of, and answers as the store's rows do.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_cypher::parse_statement;
use engram_graph::{Dir, Graph, RECLAIM_HOT_EPOCHS, RECLAIM_SMALL_FLOOR, ReclaimRung, builds_in_flight, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::paged::BlockCache;

/// The tests here move the reclaim's process-wide floor and read the build
/// budget's process-wide gauges: one at a time.
static PROCESS: Mutex<()> = Mutex::new(());

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let p = std::env::temp_dir().join(format!("engram-fold-let-go-{tag}-{}", std::process::id()));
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

/// One statement in its own transaction, as the Bolt loop runs it.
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

/// The relationship types and the labels of the fixture.
const TYPES: [&str; 5] = ["R", "S", "T", "U", "BIG"];
const LABELS: [&str; 2] = ["P", "Q"];

/// Node ids a neighbourhood is read for: every node of the fixture.
const NODES: u64 = 256;

/// Eighty `:P` and twenty `:Q` in one sealed segment, the relationships in
/// another: `:R` from `:P` 0 to each other `:P`, `:S`, `:T` and `:U` a ring
/// each, and `:BIG` between every two `:P` of one parity, 3,120 of them, the
/// table the fold's measure is read against.
fn build(g: &Graph, s: &Store) {
    stmt(g, "UNWIND range(0, 79) AS i CREATE (:P {id: i})");
    stmt(g, "UNWIND range(0, 19) AS i CREATE (:Q {id: i})");
    s.seal();
    stmt(g, "MATCH (a:P {id: 0}), (b:P) WHERE b.id > 0 CREATE (a)-[:R]->(b)");
    stmt(g, "MATCH (a:P), (b:P) WHERE b.id = (a.id + 7) % 80 CREATE (a)-[:S]->(b)");
    stmt(g, "MATCH (a:P), (b:P) WHERE b.id = (a.id + 3) % 80 CREATE (a)-[:T]->(b)");
    stmt(g, "MATCH (a:P), (b:P) WHERE b.id = (a.id + 5) % 80 CREATE (a)-[:U]->(b)");
    stmt(g, "MATCH (a:P), (b:P) WHERE a.id <> b.id AND (a.id + b.id) % 2 = 0 CREATE (a)-[:BIG]->(b)");
    s.seal();
}

fn tokens(g: &Graph, t: &str) -> Option<Vec<u32>> {
    g.type_tokens_peek(&[t.to_string()])
}

/// Every node's neighbourhood out over `t`, read: what builds its table when
/// the degree gate admits a build, and asks for it when it does not.
fn read(g: &Graph, t: &str) {
    let tok = tokens(g, t);
    for i in 0..NODES {
        let _ = g.adjacent_slim(i, Dir::Out, &tok);
    }
}

/// The stamp the table out over `t` is published at; `None` when none is.
/// Never builds.
fn table_at(g: &Graph, t: &str) -> Option<u64> {
    g.adj_table_parts_for_test(b'O', &tokens(g, t)).map(|p| p.at)
}

/// The stamp the membership of `l` is published at; `None` when none is.
/// Never builds.
fn members_at(g: &Graph, l: &str) -> Option<u64> {
    g.members_snapshot_for_test(l).map(|(at, _)| at)
}

/// Every neighbourhood out over each type, and each label's members.
type Answers = Vec<Vec<(u64, Vec<u64>)>>;

fn answers(g: &Graph) -> Answers {
    let mut out = Vec::new();
    for t in TYPES {
        let tok = tokens(g, t);
        let mut rows = Vec::new();
        for i in 0..NODES {
            let mut peers: Vec<u64> = g.adjacent_slim(i, Dir::Out, &tok).iter().map(|e| e.peer).collect();
            peers.sort_unstable();
            if !peers.is_empty() {
                rows.push((i, peers));
            }
        }
        out.push(rows);
    }
    for l in LABELS {
        let mut ids = g.members(Some(l)).unwrap_or_else(|e| panic!("members {l}: {e:?}")).to_arc_vec().to_vec();
        ids.sort_unstable();
        out.push(vec![(0, ids)]);
    }
    out
}

/// What the store's rows answer: a graph over `store` that adopts nothing.
fn rows(store: &Store) -> Answers {
    let g = graph_on(store);
    g.set_persist_derived(false);
    answers(&g)
}

/// The fixture on a paged store with a log, spilled to files; every table
/// but `:U`'s and both memberships built, then let go of by the reclaim;
/// the tables over `again` and the memberships of `members` built again by
/// a reader. The reading thread stands idle before the reclaim and after the
/// reader, as an engine worker does, so its memo of the tables it read last
/// holds none of them: the reclaim lets go of no table a memo holds.
fn let_go_then(dir: &std::path::Path, again: &[&str], members: &[&str]) -> (Store, Arc<BlockCache>, Arc<Graph>) {
    let wal = dir.join("engram.wal");
    let (store, cache) = Store::open_paged_dir_with_wal(dir, 8 << 20, &wal).expect("open");
    let g = graph_on(&store);
    g.set_degree_table_after(0);
    build(&g, &store);
    store.spill_sealed_into(dir, &cache).expect("spill");
    assert!(store.segment_count() >= 2, "the fixture: segments for the merge");
    for t in TYPES.iter().filter(|t| **t != "U") {
        read(&g, t);
        assert!(table_at(&g, t).is_some(), "the fixture: the table over `:{t}`, built");
    }
    for l in LABELS {
        let _ = g.members(Some(l)).unwrap_or_else(|e| panic!("members {l}: {e:?}"));
        assert!(members_at(&g, l).is_some(), "the fixture: the membership of `:{l}`, built");
    }
    engram_graph::let_go_of_this_threads_adjacency_tables();
    let tables = g.reclaim(ReclaimRung::Adjacency, u64::MAX).structures;
    let memberships = g.reclaim(ReclaimRung::Memberships, u64::MAX).structures;
    for t in TYPES {
        assert!(table_at(&g, t).is_none(), "the premise: no table over `:{t}` ({tables} let go of)");
    }
    for l in LABELS {
        assert!(members_at(&g, l).is_none(), "the premise: no membership of `:{l}` ({memberships} let go of)");
    }
    for t in again {
        read(&g, t);
        assert!(table_at(&g, t).is_some(), "the fixture: the table over `:{t}`, built again");
    }
    for l in members {
        let _ = g.members(Some(l)).unwrap_or_else(|e| panic!("members {l}: {e:?}"));
        assert!(members_at(&g, l).is_some(), "the fixture: the membership of `:{l}`, built again");
    }
    engram_graph::let_go_of_this_threads_adjacency_tables();
    (store, cache, g)
}

/// WHAT THE RECLAIM LET GO OF BEFORE A COMPACTION STAYS LET GO, AND WHAT IS
/// PUBLISHED IS REBUILT. The reclaim lets go of every structure, a reader
/// builds `:R`'s table and `:P`'s membership again, and a write that touches
/// neither is sealed after it, so the merge's stamp is newer than the
/// reader's. The compaction publishes those two again, at that stamp, and
/// none of the others; at its publish
/// it has measured no more than twice what was published when it began, each
/// vector it fills holding at most twice what fills it, and its reservation
/// covers that; and a start after it adopts its file, short of what was let
/// go of, builds those on first use, and answers as the store's rows do.
#[test]
fn what_the_reclaim_let_go_of_before_a_compaction_stays_let_go_and_what_is_published_is_rebuilt() {
    let pressed = Pressed::on();
    let dir = TmpDir::new("before");
    let truth = {
        let (store, cache, g) = let_go_then(dir.path(), &["R"], &["P"]);
        stmt(&g, "CREATE (:Z {id: 0})");
        store.seal();
        store.spill_sealed_into(dir.path(), &cache).expect("spill");
        let (r_was, p_was) = (table_at(&g, "R"), members_at(&g, "P"));
        let report = g.memory_report();
        let emits = (report.adjacency_bytes + report.membership_bytes) as u64;
        let before = builds_in_flight();
        let seen = Arc::new(Mutex::new(None));
        let at = Arc::clone(&seen);
        store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
            if phase == "compaction bases published" {
                at.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert(builds_in_flight());
            }
        })));
        let r = engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache);
        store.set_phase_hook(None);
        r.expect("compaction");
        for t in ["S", "T", "U", "BIG"] {
            assert_eq!(
                table_at(&g, t),
                None,
                "the compaction published a table over `:{t}`, which the reclaim had let go of (or no reader ever \
                 asked for): its fold rebuilt it"
            );
        }
        assert_eq!(
            members_at(&g, "Q"),
            None,
            "the compaction published the membership of `:Q`, which the reclaim had let go of"
        );
        assert!(
            table_at(&g, "R") > r_was,
            "the table over `:R`, published when the compaction began, was not published again by it: {:?} then {:?}",
            r_was,
            table_at(&g, "R")
        );
        assert!(
            members_at(&g, "P") > p_was,
            "the membership of `:P`, published when the compaction began, was not published again by it: {:?} then {:?}",
            p_was,
            members_at(&g, "P")
        );
        let end = seen.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the compaction published: the hook ran");
        let reserved = end.bytes.saturating_sub(before.bytes);
        let measured = end.measured.saturating_sub(before.measured);
        eprintln!(
            "[fold] published when it began {emits} bytes; at its publish it measured {measured} and reserved {reserved}"
        );
        assert!(
            measured <= 2 * emits,
            "the fold measured {measured} bytes at its end against {emits} published when it began: it rebuilt what was \
             not published"
        );
        assert!(measured <= reserved, "the fold measured {measured} bytes past its reservation of {reserved}");
        let truth = rows(&store);
        assert_eq!(answers(&g), truth, "after the compaction the graph answers otherwise than the store's rows");
        store.sync_pending().expect("the closing sync");
        truth
    };
    drop(pressed);

    let wal = dir.path().join("engram.wal");
    let (store, _cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("reopen");
    let g = graph_on(&store);
    let (adopted, tr) = engram_observe::with_trace(|| g.adopt_derived_sidecar(dir.path()));
    let counters = tr.counters().clone();
    let refused: Vec<(&String, &u64)> =
        counters.iter().filter(|(k, n)| k.starts_with("graph.derived sidecar refused") && **n > 0).collect();
    assert!(refused.is_empty(), "the next start refused the compaction's file: {refused:?}");
    assert!(adopted >= 2, "the next start adopted {adopted} structure(s) of the compaction's file: {counters:?}");
    assert!(table_at(&g, "R").is_some(), "the next start did not adopt the table over `:R`: {counters:?}");
    assert!(members_at(&g, "P").is_some(), "the next start did not adopt the membership of `:P`: {counters:?}");
    assert_eq!(table_at(&g, "BIG"), None, "the premise: the file holds no table over `:BIG`, which was let go of");
    assert_eq!(answers(&g), truth, "the next start answers otherwise than the store's rows before it");
    assert_eq!(answers(&g), rows(&store), "and otherwise than the rows the store it opened holds");
}

/// WHAT THE RECLAIM LETS GO OF WHILE A COMPACTION MERGES STAYS LET GO. The
/// tables over `:R` and `:T` and the membership of `:P` are published when
/// the compaction begins, and the reclaim lets go of them once its merge is
/// done, before it publishes: it publishes none of them again, and the graph
/// answers as the store's rows do.
#[test]
fn what_the_reclaim_lets_go_of_while_a_compaction_merges_stays_let_go() {
    let _pressed = Pressed::on();
    let dir = TmpDir::new("while");
    let (store, cache, g) = let_go_then(dir.path(), &["R", "T"], &["P"]);
    let seen = Arc::new(Mutex::new(None));
    let (at, reclaimed) = (Arc::clone(&seen), Arc::clone(&g));
    store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
        let mut seen = at.lock().unwrap_or_else(|e| e.into_inner());
        if phase == "compaction merged" && seen.is_none() {
            // On a thread of its own, as the server's reclaim runs, outside
            // the compaction's key views.
            let g = Arc::clone(&reclaimed);
            *seen = Some(
                std::thread::spawn(move || {
                    let tables = g.reclaim(ReclaimRung::Adjacency, u64::MAX).structures;
                    let memberships = g.reclaim(ReclaimRung::Memberships, u64::MAX).structures;
                    (tables, memberships, table_at(&g, "R"), table_at(&g, "T"), members_at(&g, "P"))
                })
                .join()
                .expect("the reclaim's thread"),
            );
        }
    })));
    let r = engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache);
    store.set_phase_hook(None);
    r.expect("compaction");
    let (tables, memberships, r_then, t_then, p_then) =
        seen.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the merge ended: the hook ran");
    assert_eq!(
        (r_then, t_then, p_then),
        (None, None, None),
        "the premise: the reclaim let go of the tables over `:R` and `:T` and the membership of `:P` while the \
         compaction merged ({tables} table(s), {memberships} membership(s))"
    );
    for t in TYPES {
        assert_eq!(
            table_at(&g, t),
            None,
            "the compaction published a table over `:{t}`, which the reclaim let go of while it merged"
        );
    }
    for l in LABELS {
        assert_eq!(
            members_at(&g, l),
            None,
            "the compaction published the membership of `:{l}`, which the reclaim let go of while it merged"
        );
    }
    assert_eq!(answers(&g), rows(&store), "after the compaction the graph answers otherwise than the store's rows");
}

/// A TABLE A READER BUILDS WHILE A COMPACTION MERGES IS THE READER'S AFTER
/// IT. Two tables are empty when the compaction begins: `:S`'s, which the
/// reclaim let go of and the fold leaves alone, and `:U`'s, which a reader
/// asked for with the degree gate shut and was never built, and which the
/// fold builds (`compaction_emits_csr`). Once the merge is done a
/// relationship of each type is created, and a reader, the gate open, builds
/// both tables. After the compaction each is published at the stamp the
/// reader built it at, holding the new relationship: the fold's own table of
/// `:U`, at the merge's older stamp, lost to the reader's, and the fold put
/// nothing in `:S`'s slot.
#[test]
fn a_table_a_reader_builds_while_a_compaction_merges_is_the_readers_after_it() {
    let _pressed = Pressed::on();
    let dir = TmpDir::new("reader");
    let (store, cache, g) = let_go_then(dir.path(), &["R"], &["P"]);
    g.set_degree_table_after(u64::MAX);
    read(&g, "U");
    g.set_degree_table_after(0);
    assert_eq!(table_at(&g, "U"), None, "the premise: the table over `:U` was asked for and not built");
    let seen = Arc::new(Mutex::new(None));
    let (at, reader) = (Arc::clone(&seen), Arc::clone(&g));
    store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
        let mut seen = at.lock().unwrap_or_else(|e| e.into_inner());
        if phase == "compaction merged" && seen.is_none() {
            let g = Arc::clone(&reader);
            *seen = Some(
                std::thread::spawn(move || {
                    stmt(&g, "MATCH (a:P {id: 1}), (b:P {id: 2}) CREATE (a)-[:S]->(b)");
                    stmt(&g, "MATCH (a:P {id: 1}), (b:P {id: 2}) CREATE (a)-[:U]->(b)");
                    read(&g, "S");
                    read(&g, "U");
                    (table_at(&g, "S"), table_at(&g, "U"))
                })
                .join()
                .expect("the reader's thread"),
            );
        }
    })));
    let r = engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache);
    store.set_phase_hook(None);
    r.expect("compaction");
    let (s_then, u_then) = seen.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the merge ended: the hook ran");
    assert!(s_then.is_some() && u_then.is_some(), "the premise: the reader built both tables while the merge ran");
    assert_eq!(
        table_at(&g, "S"),
        s_then,
        "the table over `:S` a reader built while the compaction merged is not the one published after it"
    );
    assert_eq!(
        table_at(&g, "U"),
        u_then,
        "the table over `:U` a reader built while the compaction merged is not the one published after it: the \
         fold's, at the merge's stamp, replaced it, or it was left at an older one"
    );
    let truth = rows(&store);
    assert!(
        truth[1].iter().any(|(_, peers)| peers.len() == 2) && truth[3].iter().any(|(_, peers)| peers.len() == 2),
        "the premise: the store's rows hold the relationships of `:S` and `:U` created while the merge ran"
    );
    assert_eq!(answers(&g), truth, "after the compaction the graph answers otherwise than the store's rows");
}

/// A TABLE THE FOLD BUILDS FOR A SHUT GATE, WHICH A READER BUILDS AND THE
/// RECLAIM LETS GO OF WHILE IT MERGES, STAYS LET GO. `:U`'s table was asked
/// for with the degree gate shut and never built, so the fold builds it
/// (`compaction_emits_csr`). Once the merge is done a reader builds it, the
/// gate open, and the reclaim lets go of it; the compaction then publishes
/// no table over `:U`, and its next reader builds one.
#[test]
fn a_table_the_fold_builds_for_a_shut_gate_stays_let_go_if_the_reclaim_lets_go_of_it_while_it_merges() {
    let _pressed = Pressed::on();
    let dir = TmpDir::new("gate");
    let (store, cache, g) = let_go_then(dir.path(), &["R"], &["P"]);
    g.set_degree_table_after(u64::MAX);
    read(&g, "U");
    g.set_degree_table_after(0);
    assert_eq!(table_at(&g, "U"), None, "the premise: the table over `:U` was asked for and not built");
    let seen = Arc::new(Mutex::new(None));
    let (at, reader) = (Arc::clone(&seen), Arc::clone(&g));
    store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
        let mut seen = at.lock().unwrap_or_else(|e| e.into_inner());
        if phase == "compaction merged" && seen.is_none() {
            let g = Arc::clone(&reader);
            *seen = Some(
                std::thread::spawn(move || {
                    read(&g, "U");
                    let built = table_at(&g, "U");
                    engram_graph::let_go_of_this_threads_adjacency_tables();
                    let tables = g.reclaim(ReclaimRung::Adjacency, u64::MAX).structures;
                    (built, tables, table_at(&g, "U"))
                })
                .join()
                .expect("the reader's thread"),
            );
        }
    })));
    let r = engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, dir.path(), &cache);
    store.set_phase_hook(None);
    r.expect("compaction");
    let (built, tables, after) = seen.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the merge ended: the hook ran");
    assert!(
        built.is_some() && after.is_none(),
        "the premise: a reader built the table over `:U` while the merge ran ({built:?}) and the reclaim let go \
         of it ({tables} let go of, {after:?} after)"
    );
    assert_eq!(
        table_at(&g, "U"),
        None,
        "the compaction published a table over `:U`, which a reader built and the reclaim let go of while it \
         merged: its fold filled the slot again"
    );
    assert_eq!(answers(&g), rows(&store), "after the compaction the graph answers otherwise than the store's rows");
}
