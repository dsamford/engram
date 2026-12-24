//! Each adjacency table the build thread builds is counted by why it was
//! built rather than repaired or kept (ledger L-2653): a table never built
//! since the start, one the memory reclaim's cold pass let go of, one a
//! lowered entry budget retired, and one behind its epoch whose repair was
//! refused because no change log reaches it. Each turn of the thread counts
//! one reason for the one table it builds, and the table answers the rows
//! the store does.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_graph::{Dir, Graph, RECLAIM_HOT_EPOCHS, RECLAIM_SMALL_FLOOR, ReclaimRung};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// What every reason's trace begins with.
const WHY: &str = "graph.adjacency table built on the thread: ";
const NEVER: &str = "graph.adjacency table built on the thread: never built";
const COLD: &str = "graph.adjacency table built on the thread: let go of by the reclaim's cold pass";
const RETIRED: &str = "graph.adjacency table built on the thread: retired by a lowered entry budget";
const LOG_FLOOR: &str = "graph.adjacency table built on the thread: repair refused, the log no longer reaches it";
const ASKED: &str = "graph.adjacency table asked of the build thread";

/// The test that moves the reclaim's process-wide floor and hot window
/// holds this while it does.
static PROCESS: Mutex<()> = Mutex::new(());

/// The reclaim's floor at nothing and no structure hot, so a table this
/// small can be let go of; put back when dropped.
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

/// A graph of `nodes` nodes, each with three `U` relationships to others,
/// chosen the same way every time, with a build thread; the table is
/// admitted on the first probe.
fn fixture(nodes: u64) -> (Graph, Vec<u64>, u32) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_degree_table_after(0);
    g.set_adj_build_on_thread(true);
    let label = vec!["N".to_string()];
    let none = BTreeMap::new();
    let ids: Vec<u64> = (0..nodes).map(|_| g.create_node(&label, &none).expect("node")).collect();
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for &src in &ids {
        for _ in 0..3 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            g.create_rel(src, "U", ids[(x % nodes) as usize], &none).expect("U");
        }
    }
    g.shared_store().seal();
    let u = g.type_tokens_peek(&["U".to_string()]).expect("U")[0];
    (g, ids, u)
}

/// Every node's `U` neighbours, sorted, and how many tables the reads
/// asked of the build thread.
fn read_all(g: &Graph, ids: &[u64], u: u32) -> (Vec<Vec<u64>>, u64) {
    let (rows, trace) = engram_observe::with_trace(|| {
        ids.iter()
            .map(|&n| {
                let mut peers: Vec<u64> = g.adjacent_slim(n, Dir::Out, &Some(vec![u])).iter().map(|a| a.peer).collect();
                peers.sort_unstable();
                peers
            })
            .collect::<Vec<_>>()
    });
    let asked = trace.counters().iter().find(|(k, _)| k.as_str() == ASKED).map_or(0, |(_, v)| *v);
    (rows, asked)
}

/// The build thread's turn: how many tables it built, and the reasons it
/// counted for them, by trace.
fn turn(g: &Graph) -> (usize, BTreeMap<String, u64>) {
    let ((_, built), trace) = engram_observe::with_trace(|| g.bring_asked_adj_tables_current(&|| false));
    let whys = trace
        .counters()
        .iter()
        .filter(|(k, _)| k.starts_with(WHY))
        .map(|(k, v)| (k.to_string(), *v))
        .collect();
    (built, whys)
}

/// The one reason `why`, counted once.
fn one(why: &str) -> BTreeMap<String, u64> {
    BTreeMap::from([(why.to_string(), 1)])
}

/// The fixture's table, asked for and built by the thread: never built.
fn built_once(g: &Graph, ids: &[u64], u: u32) -> Vec<Vec<u64>> {
    let (rows, asked) = read_all(g, ids, u);
    assert_eq!(asked, 1, "the premise: the first reader asked the thread for the table");
    let (built, whys) = turn(g);
    assert_eq!(built, 1, "the thread built no table");
    assert_eq!(whys, one(NEVER), "a table never built was built for another reason");
    let (served, asked) = read_all(g, ids, u);
    assert_eq!(asked, 0, "the premise: the table the thread built is not current");
    assert_eq!(served, rows, "the table the thread built answers other rows than the store");
    rows
}

#[test]
fn a_table_never_built_is_built_for_that() {
    let (g, ids, u) = fixture(300);
    let _ = built_once(&g, &ids, u);
}

#[test]
fn a_table_the_reclaim_let_go_of_is_built_for_the_pass_that_let_it_go() {
    let _pressed = Pressed::on();
    let (g, ids, u) = fixture(300);
    let rows = built_once(&g, &ids, u);
    engram_graph::let_go_of_this_threads_adjacency_tables();
    let _ = g.reclaim(ReclaimRung::Adjacency, u64::MAX);
    let (answered, asked) = read_all(&g, &ids, u);
    assert_eq!(asked, 1, "the premise: the reclaim's cold pass let the table go, and its reader asked again");
    assert_eq!(answered, rows, "the store answered other rows with the table let go of");
    let (built, whys) = turn(&g);
    assert_eq!(built, 1, "the thread did not build the table again");
    assert_eq!(whys, one(COLD), "a table the cold pass let go of was built for another reason");
}

#[test]
fn a_table_a_lowered_budget_retired_is_built_for_that() {
    let (g, ids, u) = fixture(300);
    let rows = built_once(&g, &ids, u);
    let budget = g.adj_table_max_entries();
    // Lowered, the budget retires the table from its slot at once; this
    // thread's memo of the tables it read last still holds it, and serves it
    // while it is current, until the thread lets its memo go, as a worker
    // standing idle does. The next statement on another thread finds the
    // slot empty, as this one does once its memo is let go of.
    g.set_adj_table_max_entries(10);
    g.set_adj_table_max_entries(budget);
    engram_graph::let_go_of_this_threads_adjacency_tables();
    let (answered, asked) = read_all(&g, &ids, u);
    assert_eq!(asked, 1, "the premise: the lowered budget retired the table, and its reader asked again");
    assert_eq!(answered, rows, "the store answered other rows with the table retired");
    let (built, whys) = turn(&g);
    assert_eq!(built, 1, "the thread did not build the table again");
    assert_eq!(whys, one(RETIRED), "a table a lowered budget retired was built for another reason");
}

#[test]
fn a_table_whose_repair_no_log_reaches_is_built_for_that() {
    let (g, ids, u) = fixture(300);
    let _ = built_once(&g, &ids, u);
    // With the change logs off no log reaches any table's stamp: the
    // repair is refused as one past the log's floor is.
    g.set_incremental_caches(false);
    g.create_rel(ids[0], "U", ids[1], &BTreeMap::new()).expect("U");
    let (rows, asked) = read_all(&g, &ids, u);
    assert_eq!(asked, 1, "the premise: the table behind its epoch, unrepaired, was asked of the thread");
    assert!(rows[0].contains(&ids[1]), "the premise: the store answers the relationship written after the build");
    let (built, whys) = turn(&g);
    assert_eq!(built, 1, "the thread did not build the table again");
    assert_eq!(whys, one(LOG_FLOOR), "a table whose repair no log reaches was built for another reason");
    let (served, _) = read_all(&g, &ids, u);
    assert_eq!(served, rows, "the table the thread built again answers other rows than the store");
}
