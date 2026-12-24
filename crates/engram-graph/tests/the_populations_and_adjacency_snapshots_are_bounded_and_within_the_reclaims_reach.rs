//! The relationship populations and the per-node adjacency snapshots a
//! graph keeps are bounded by what they hold, and the memory reclaim
//! reaches them (ledger L-2286, with L-2281's step 2).
//!
//! A population (`Graph::rel_members`: the relationships of named types,
//! behind an aggregate over `MATCH ()-[r:T]->()`) is 28 bytes a
//! relationship, and a graph kept up to 32 of them, each up to the
//! adjacency entry budget. A per-node adjacency snapshot (what a probe
//! between two bound nodes reads where no table answers) is one node's rows
//! of a side, and a graph kept up to 65,536 of them, of whatever length.
//! Bounded by their number alone, and on no rung of the reclaim: under
//! memory pressure a server let go of adjacency tables and indexes its
//! statements would seek again, and kept these.
//!
//! Held here: each cache holds together no more than one adjacency table
//! may hold entries; past that the others go and the one just asked for is
//! kept; and each is one structure of the reclaim's adjacency rung, let go
//! of where no statement has read one within the hot window, with every
//! answer the same after.
//!
//! The ceiling (which installs a statement's meter, and with it the use
//! stamps) and the reclaim's thresholds are the process's, so every test
//! here sets them under one lock and puts them back.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::{MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_graph::{Dir, Graph, RECLAIM_HOT_EPOCHS, RECLAIM_SMALL_FLOOR, ReclaimRung, advance_use_epoch, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

static PROCESS: Mutex<()> = Mutex::new(());

const MADE_ROOM: &str = "graph.relationship populations let go of for the room of another";
const POPULATIONS_LET_GO: &str = "graph.relationship populations let go of under memory pressure";
const SNAPSHOTS_LET_GO: &str = "graph.adjacency snapshots let go of under memory pressure";
const NOT_KEPT: &str = "graph.adjacency snapshot past the entry budget was served and not kept";
const SNAPSHOTS_BUILT: &str = "graph.adjacency snapshots built";

/// What a population holds of one relationship: its id, its type token and
/// its two ends.
const POPULATION_BYTES: usize = 8 + 4 + 16;

/// A governed ceiling with room for everything, and the reclaim's floor and
/// hot window as a test sets them, put back when dropped. Taken before a
/// test's graph is made, so the graph is dropped first, under the lock.
struct Governed {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, u64, u64, u32),
}

impl Governed {
    fn new() -> Governed {
        let held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.swap(100_000, Relaxed),
            MEMORY_RSS_MB.swap(0, Relaxed),
            MEMORY_PUBLISHED_SINCE_SAMPLE.swap(0, Relaxed),
            RECLAIM_SMALL_FLOOR.load(Relaxed),
            RECLAIM_HOT_EPOCHS.load(Relaxed),
        );
        Governed { _held: held, was }
    }
}

impl Drop for Governed {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        MEMORY_RSS_MB.store(self.was.1, Relaxed);
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(self.was.2, Relaxed);
        RECLAIM_SMALL_FLOOR.store(self.was.3, Relaxed);
        RECLAIM_HOT_EPOCHS.store(self.was.4, Relaxed);
    }
}

type Counters = BTreeMap<String, u64>;

/// Run as a session's statement is (`run_stmt`): under the statement's
/// meter, which is what stamps a structure it reads with the use epoch.
fn counted(g: &Graph, src: &str) -> (Vec<Vec<Value>>, Counters) {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    counted(g, src).0
}

fn count(c: &Counters, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// The population's road for type `t`: an aggregate beside the count, so
/// the count store does not answer it.
fn of_type(t: &str) -> String {
    format!("MATCH (a)-[r:{t}]->(b) RETURN sum(a.id) AS s, count(r) AS n")
}

/// 401 nodes in a ring, and from each of the first 400 one relationship of
/// each of `A`, `B` and `C` to the next: three types of 400. And a hub
/// with 300 relationships of type `K` out of it, and three small nodes with
/// 300 each of `K` too, for the snapshots: no statement reads `K`, so no
/// table of it is held and a probe reads its node's rows.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, "UNWIND range(0, 400) AS i CREATE (:N {id: i})");
    for t in ["A", "B", "C"] {
        rows(
            &g,
            &format!("UNWIND range(0, 399) AS i MATCH (a:N {{id: i}}), (b:N {{id: i + 1}}) CREATE (a)-[:{t}]->(b)"),
        );
    }
    rows(&g, "UNWIND range(0, 3) AS h CREATE (:H {id: h})");
    rows(&g, "MATCH (h:H), (n:N) WHERE n.id < 300 CREATE (h)-[:K]->(n)");
    g
}

fn id_of(g: &Graph, label: &str, k: i64) -> u64 {
    match rows(g, &format!("MATCH (x:{label} {{id: {k}}}) RETURN id(x)"))[0][0] {
        Value::Int(n) => n as u64,
        ref other => panic!("an id: {other:?}"),
    }
}

/// What the three types answer: the sum of 0..=399 and 400.
fn the_ring() -> Vec<Vec<Value>> {
    vec![vec![Value::Int(399 * 400 / 2), Value::Int(400)]]
}

/// THE POPULATIONS KEPT HOLD TOGETHER NO MORE THAN ONE TABLE MAY HOLD
/// ENTRIES. With a budget of a thousand, two populations of 400 are kept;
/// the third would make 1,200, so the two go and it is kept; and one read
/// again is kept beside it. FAILING FIRST: three were kept, 1,200
/// relationships under a budget of 1,000, and thirty-two of any size.
#[test]
fn the_populations_kept_hold_together_no_more_than_the_entry_budget() {
    let _governed = Governed::new();
    let g = estate();
    g.set_adj_table_max_entries(1_000);
    let held = |g: &Graph| {
        let r = g.memory_report();
        (r.rel_populations, r.rel_population_bytes)
    };
    assert_eq!(held(&g), (0, 0), "the premise: nothing was read");
    assert_eq!(rows(&g, &of_type("A")), the_ring());
    assert_eq!(held(&g), (1, 400 * POPULATION_BYTES));
    let (answer, c) = counted(&g, &of_type("B"));
    assert_eq!(answer, the_ring());
    assert_eq!(held(&g), (2, 800 * POPULATION_BYTES));
    assert_eq!(count(&c, MADE_ROOM), 0, "{c:#?}");
    let (answer, c) = counted(&g, &of_type("C"));
    assert_eq!(answer, the_ring());
    assert_eq!(held(&g), (1, 400 * POPULATION_BYTES), "the two before it went, and it is kept");
    assert_eq!(count(&c, MADE_ROOM), 1, "{c:#?}");
    assert_eq!(rows(&g, &of_type("A")), the_ring(), "one that went is read again, the same");
    assert_eq!(held(&g), (2, 800 * POPULATION_BYTES));
    // The two types together are one population of 800: beside the 800
    // held it would make 1,600, so it is kept alone.
    assert_eq!(
        rows(&g, "MATCH (a)-[r:A|B]->(b) RETURN sum(a.id) AS s, count(r) AS n"),
        [[Value::Int(2 * (399 * 400 / 2)), Value::Int(800)]]
    );
    assert_eq!(held(&g), (1, 800 * POPULATION_BYTES));
    // A population read again where it is held is no new one.
    assert_eq!(rows(&g, &of_type("B")), the_ring());
    let before = held(&g);
    assert_eq!(rows(&g, &of_type("B")), the_ring());
    assert_eq!(held(&g), before);
}

/// THE PER-NODE SNAPSHOTS KEPT HOLD TOGETHER NO MORE ROWS THAN ONE TABLE
/// MAY HOLD ENTRIES. Four hubs of 300 rows each, a budget of a thousand:
/// three are kept, 900 rows; the fourth would make 1,200, so the three go
/// and it is kept. And one node's rows past the whole budget are served to
/// its probe and not kept. FAILING FIRST: four were kept, and 65,536 of
/// any length.
#[test]
fn the_snapshots_kept_hold_together_no_more_rows_than_the_entry_budget() {
    let _governed = Governed::new();
    let g = estate();
    g.set_adj_table_max_entries(1_000);
    let k = ["K".to_string()];
    let hubs: Vec<u64> = (0..4).map(|h| id_of(&g, "H", h)).collect();
    let (near, far) = (id_of(&g, "N", 7), id_of(&g, "N", 350));
    let held = |g: &Graph| g.memory_report().adjacency_snapshots;
    assert_eq!(held(&g), 0, "the premise: nothing was probed");
    for (n, hub) in hubs.iter().enumerate().take(3) {
        assert!(g.adjacency_probe(*hub, Dir::Out, &k, near).expect("a probe"), "hub {n} has a K to node 7");
        assert!(!g.adjacency_probe(*hub, Dir::Out, &k, far).expect("a probe"), "hub {n} has none to node 350");
        assert_eq!(held(&g), n + 1, "hub {n}'s rows are kept");
    }
    let (answer, c) = engram_observe::with_counters(|| g.adjacency_probe(hubs[3], Dir::Out, &k, near));
    assert!(answer.expect("a probe"));
    assert_eq!(count(&c, SNAPSHOTS_BUILT), 1, "the premise: the fourth hub's rows were read: {c:#?}");
    assert_eq!(held(&g), 1, "the three before it went, and it is kept");
    // Read again, each answers the same.
    for hub in &hubs {
        assert!(g.adjacency_probe(*hub, Dir::Out, &k, near).expect("a probe"));
    }
    assert!(held(&g) <= 3);

    // A budget one node's rows pass: the probe is answered, and nothing of
    // it is kept.
    g.set_adj_table_max_entries(200);
    let (answer, c) = engram_observe::with_counters(|| {
        (
            g.adjacency_probe(hubs[0], Dir::Out, &k, near).expect("a probe"),
            g.adjacency_probe(hubs[0], Dir::Out, &k, far).expect("a probe"),
        )
    });
    assert_eq!(answer, (true, false));
    assert_eq!(count(&c, NOT_KEPT), 2, "{c:#?}");
    assert_eq!(count(&c, SNAPSHOTS_BUILT), 2, "served by a read of the node's rows each time: {c:#?}");
}

/// THE RECLAIM'S ADJACENCY RUNG TAKES BOTH, AND EVERY ANSWER IS THE SAME
/// AFTER. With the small floor at a byte and no hot window, what a graph
/// may let go of at the rung counts both caches, and a reclaim of the rung
/// lets go of them. FAILING FIRST: the rung reported and took tables alone,
/// and both caches stood after it.
#[test]
fn the_reclaims_adjacency_rung_lets_go_of_both_and_answers_do_not_change() {
    let _governed = Governed::new();
    RECLAIM_SMALL_FLOOR.store(1, Relaxed);
    RECLAIM_HOT_EPOCHS.store(0, Relaxed);
    let g = estate();
    let k = ["K".to_string()];
    let (hub, near) = (id_of(&g, "H", 0), id_of(&g, "N", 7));
    assert_eq!(rows(&g, &of_type("A")), the_ring());
    assert!(g.adjacency_probe(hub, Dir::Out, &k, near).expect("a probe"));
    let r = g.memory_report();
    assert_eq!((r.rel_populations, r.adjacency_snapshots), (1, 1), "the premise: one of each is held: {r:?}");
    let both = (r.rel_population_bytes + r.adjacency_snapshot_bytes) as u64;
    let may = g.reclaimable();
    assert!(may.adjacency >= both, "the rung counts {} bytes, and the two caches hold {both}", may.adjacency);

    let (let_go, c) = engram_observe::with_counters(|| g.reclaim(ReclaimRung::Adjacency, u64::MAX));
    assert!(let_go.alone >= both, "{let_go:?} of {both}");
    assert_eq!((count(&c, POPULATIONS_LET_GO), count(&c, SNAPSHOTS_LET_GO)), (1, 1), "{c:#?}");
    let r = g.memory_report();
    assert_eq!((r.rel_populations, r.adjacency_snapshots), (0, 0), "{r:?}");
    assert_eq!((r.rel_population_bytes, r.adjacency_snapshot_bytes), (0, 0), "{r:?}");

    // Read again, the same; and held again.
    assert_eq!(rows(&g, &of_type("A")), the_ring());
    assert!(g.adjacency_probe(hub, Dir::Out, &k, near).expect("a probe"));
    let r = g.memory_report();
    assert_eq!((r.rel_populations, r.adjacency_snapshots), (1, 1), "{r:?}");
    // A second reclaim with nothing new of either lets go of them again,
    // and a third finds none.
    g.reclaim(ReclaimRung::Adjacency, u64::MAX);
    let (_, c) = engram_observe::with_counters(|| g.reclaim(ReclaimRung::Adjacency, u64::MAX));
    assert_eq!(count(&c, POPULATIONS_LET_GO) + count(&c, SNAPSHOTS_LET_GO), 0, "{c:#?}");
}

/// A POPULATION A STATEMENT READ WITHIN THE HOT WINDOW IS KEPT, and let go
/// of once the window has passed: the reclaim's first pass takes what is
/// cold, as it does of every structure.
#[test]
fn a_population_read_within_the_hot_window_is_kept_and_a_cold_one_goes() {
    let _governed = Governed::new();
    RECLAIM_SMALL_FLOOR.store(1, Relaxed);
    RECLAIM_HOT_EPOCHS.store(5, Relaxed);
    let g = estate();
    assert_eq!(rows(&g, &of_type("A")), the_ring());
    let (_, c) = engram_observe::with_counters(|| g.reclaim(ReclaimRung::Adjacency, u64::MAX));
    assert_eq!(count(&c, POPULATIONS_LET_GO), 0, "a population read this epoch went: {c:#?}");
    assert_eq!(g.memory_report().rel_populations, 1);
    // Four epochs on a statement reads it again: hot again.
    for _ in 0..4 {
        advance_use_epoch();
    }
    assert_eq!(rows(&g, &of_type("A")), the_ring());
    for _ in 0..4 {
        advance_use_epoch();
    }
    let (_, c) = engram_observe::with_counters(|| g.reclaim(ReclaimRung::Adjacency, u64::MAX));
    assert_eq!(count(&c, POPULATIONS_LET_GO), 0, "read four epochs ago, within a window of five: {c:#?}");
    // Past the window with no reader, it goes.
    for _ in 0..5 {
        advance_use_epoch();
    }
    let (_, c) = engram_observe::with_counters(|| g.reclaim(ReclaimRung::Adjacency, u64::MAX));
    assert_eq!(count(&c, POPULATIONS_LET_GO), 1, "{c:#?}");
    assert_eq!(g.memory_report().rel_populations, 0);
    assert_eq!(rows(&g, &of_type("A")), the_ring());
}
