//! The derived file a start owes is written by one growth interval after the
//! server began answering, beside writes that never let the graph rest (the
//! bound of ledger L-2654).
//!
//! The start's owed file was written only on a calm tick that found the
//! graph idle, a tick with no commit of the graph's since the one before,
//! and only where no write landed under it: a graph written to every second
//! almost never gives that, and the file the start adopted, named for an
//! older set, stood until it did. Past the bound, the graph's own growth
//! interval, the file is written on any calm tick as a stop writes its own:
//! a cut of the bases current at its clock, which a write after it does not
//! give up.
//!
//! On the test's own clock, one second a step: a commit every second from
//! answering on, the file not written while the bound stands (the graph is
//! never idle) and written as a cut once it has passed; and a cut taken
//! beside a write made while it is written and writes after it, then a
//! kill: the next start adopts the cut, catches up over what followed, and
//! answers as the rows do, counts included.

#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use engram_cypher::parse_any;
use engram_graph::{Dir, Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The bound on the test's clock: the graph's growth interval, set short.
const BOUND: u64 = 10;

const CUT: &str = "graph.derived sidecar owed by a start written as a cut past its bound";

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::AtomicU64;
        static N: AtomicU64 = AtomicU64::new(0);
        let mut p = std::env::temp_dir();
        p.push(format!("engram-owed-bound-{}-{}-{}", tag, std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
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

/// The tail sealed and spilled, and the log checkpointed behind the spill.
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

/// Every node's out- and in-neighbourhood, and the count of every node:
/// what a start must answer.
fn answers(g: &Graph) -> (Vec<(u64, Dir, Vec<u64>)>, u64) {
    let ids: Vec<u64> = g.members(None).expect("every node").iter().collect();
    let mut out = Vec::new();
    for dir in [Dir::Out, Dir::In] {
        for &i in &ids {
            let mut peers: Vec<u64> = g.adjacent_slim(i, dir, &None).iter().map(|e| e.peer).collect();
            peers.sort_unstable();
            if !peers.is_empty() {
                out.push((i, dir, peers));
            }
        }
    }
    (out, g.count_all_nodes())
}

/// What a graph that adopted nothing answers over `store`'s rows.
fn rebuilt(store: &Store) -> (Vec<(u64, Dir, Vec<u64>)>, u64) {
    let g = graph_on(store);
    let _ = g.warm();
    answers(&g)
}

/// A start that owes its file: a process wrote, persisted its bases at its
/// stop, wrote more and was killed; this start replayed and sealed what
/// followed, adopted the file over the older set it names, and warmed. Its
/// growth interval is the bound on the test's clock.
fn an_owing_start(dir: &TmpDir) -> (Store, Arc<engram_store::paged::BlockCache>, Arc<Graph>) {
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
        run(&g, "MATCH (a:P {id: 1}), (b:P) WHERE b.id > 23 CREATE (a)-[:R]->(b)");
        store.sync_pending().expect("the log made durable");
    }
    let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("reopen");
    seal_and_spill(&store, dir.path(), &cache);
    let g = Arc::new(graph_on(&store));
    assert!(g.adopt_derived_sidecar(dir.path()) > 0, "the premise: the start adopts the file over the older set");
    let _ = g.warm();
    assert!(g.owes_a_start_persist(), "the premise: the start owes the file for the set it stands on");
    g.set_persist_growth_interval(BOUND);
    (store, cache, g)
}

/// A COMMIT EVERY SECOND FROM ANSWERING ON, AND THE FILE IS WRITTEN BY THE
/// BOUND: never idle, so not before it; a cut once it has passed.
#[test]
fn a_file_owed_beside_a_commit_every_second_is_written_by_its_bound() {
    let dir = TmpDir::new("every-second");
    let (_store, _cache, g) = an_owing_start(&dir);
    let mut written_at = None;
    let mut counted = BTreeMap::new();
    for t in 0..=BOUND + 2 {
        run(&g, &format!("CREATE (:Q {{t: {t}}})"));
        let (wrote, c) =
            engram_observe::with_counters(|| g.persist_derived_owed_by_start_within(dir.path(), t, 0, false, u64::MAX));
        counted = c;
        match wrote {
            Some(true) => {
                written_at = Some(t);
                break;
            }
            Some(false) => panic!("at {t} s nothing was owed any more, and no file was written for it"),
            None => {}
        }
    }
    assert_eq!(
        written_at,
        Some(BOUND),
        "the owed file was not written by its bound beside a commit every second (written at {written_at:?}); \
         the last call counted {counted:#?}"
    );
    assert_eq!(counted.get(CUT).copied(), Some(1), "the file past the bound was not a cut: {counted:#?}");
    assert!(!g.owes_a_start_persist(), "the start still owes its file once the cut is written");
}

/// THE CUT IS AT AN OLDER POINT THAN WHAT FOLLOWS IT: a write made while
/// the cut is written and writes after it, then a kill. The next start
/// adopts the cut over the set that followed it, catches up, and answers as
/// the rows do, counts included.
#[test]
fn a_kill_after_the_cut_adopts_it_and_catches_up_over_what_followed() {
    let dir = TmpDir::new("cut-then-kill");
    let wal = dir.path().join("engram.wal");
    {
        let (store, _cache, g) = an_owing_start(&dir);
        for t in 0..BOUND {
            run(&g, &format!("CREATE (:Q {{t: {t}}})"));
            assert_eq!(
                g.persist_derived_owed_by_start_within(dir.path(), t, 0, false, u64::MAX),
                None,
                "at {t} s, within the bound and never idle, the owed file was written"
            );
        }
        // A write made while the cut is written: the store's pacer, which
        // the sidecar's writer calls as it writes, asks another thread to
        // commit and waits for it.
        let (go, ask) = mpsc::channel::<()>();
        let (done, finished) = mpsc::channel::<()>();
        let writer = {
            let g = Arc::clone(&g);
            std::thread::spawn(move || {
                if ask.recv_timeout(Duration::from_secs(60)).is_ok() {
                    run(&g, "MATCH (a:P {id: 2}) CREATE (a)-[:R]->(:P {id: 90})");
                    let _ = done.send(());
                }
            })
        };
        let fired = Arc::new(AtomicBool::new(false));
        let during = Arc::new(AtomicBool::new(false));
        {
            let (fired, during) = (Arc::clone(&fired), Arc::clone(&during));
            let go = Mutex::new(Some(go));
            let finished = Mutex::new(finished);
            store.set_write_pacer(Some(Arc::new(move |_bytes: u64| {
                if fired.swap(true, Ordering::AcqRel) {
                    return;
                }
                if let Some(go) = go.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    let _ = go.send(());
                }
                let waited = finished.lock().unwrap_or_else(|e| e.into_inner()).recv_timeout(Duration::from_secs(60));
                during.store(waited.is_ok(), Ordering::Release);
            })));
        }
        run(&g, &format!("CREATE (:Q {{t: {BOUND}}})"));
        assert_eq!(
            g.persist_derived_owed_by_start_within(dir.path(), BOUND, 0, false, u64::MAX),
            Some(true),
            "past the bound the owed file was not written"
        );
        store.set_write_pacer(None);
        writer.join().expect("the writer");
        assert!(during.load(Ordering::Acquire), "the premise: a commit landed while the cut was written");
        // And after it.
        run(&g, "UNWIND range(91, 95) AS i CREATE (:P {id: i})");
        run(&g, "MATCH (a:P {id: 3}), (b:P) WHERE b.id > 90 CREATE (a)-[:R]->(b)");
        run(&g, "CREATE (:Q {t: 99})");
        store.sync_pending().expect("the log made durable");
        // Killed: no checkpoint.
    }
    let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("reopen after the kill");
    seal_and_spill(&store, dir.path(), &cache);
    let g = graph_on(&store);
    assert!(g.adopt_derived_sidecar(dir.path()) > 0, "the start after the kill adopted nothing of the cut");
    let _ = g.warm();
    let truth = rebuilt(&store);
    assert_eq!(answers(&g), truth, "the start after the kill answers otherwise than the rows");
    assert_eq!(truth.1, 32 + 1 + 5 + BOUND + 2, "the premise: every node is there");
}
