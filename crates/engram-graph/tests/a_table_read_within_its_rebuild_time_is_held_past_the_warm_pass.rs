#![allow(clippy::disallowed_methods)]
//! An adjacency table read again within its rebuild time is HELD, and the
//! reclaim takes it after the warm pass (unit B).
//!
//! Each adjacency table records what its last build took, in thousandths of
//! a use epoch: the whole of the build thread's walk that built it, whatever
//! other tables rode it, or a reader's own build. A warm table whose period is
//! under five times that is passed over by the cold and the warm passes,
//! counted, and `Graph::reclaim_held` takes it after them, the largest period
//! over rebuild time first, then the largest. Every answer is the same.
//!
//! The build thread's walk is timed by the use epoch, the reclaim's count of
//! its wakes: here its stop moves the epoch on `STEP` times at each look,
//! every 1,024 rows of the walk, as wakes of the server's reclaim would while
//! it walked. The ceiling (which installs a statement's meter, and with it
//! the stamps) and the reclaim's thresholds are the process's, so every test
//! here sets them under one lock and puts them back; at this scale the hot
//! window is 10 epochs, the least gap 5 and the cap 400.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::counters::{RECLAIM_HELD_LET_GO, RECLAIM_KEPT_HELD};
use engram_graph::interp::{MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_graph::{
    Graph, RECLAIM_HOT_EPOCHS, RECLAIM_PERIOD_MAX, RECLAIM_PERIOD_MIN, RECLAIM_SMALL_FLOOR, ReclaimRung,
    advance_use_epoch, let_go_of_this_threads_adjacency_tables, run_stmt,
};
use engram_key::{Namespace, Realm};
use engram_store::Store;

static PROCESS: Mutex<()> = Mutex::new(());

/// The hot window at this scale, in epochs.
const HOT: u32 = 10;
/// The least gap that makes a period, in epochs.
const MIN: u32 = 5;
/// The longest gap that makes a period, in epochs.
const MAX: u32 = 400;
/// Epochs the build thread's stop moves the use epoch on at each look, every
/// 1,024 rows of its walk.
const STEP: u32 = 20;
/// The period the tables are read on, in epochs.
const PERIOD: u32 = 40;
/// The nodes of the fixture's ring.
const NODES: u64 = 300;

/// A governed ceiling with room for every build, and the reclaim's floor,
/// hot window and period bounds at this file's scale, put back when
/// dropped. Taken before a test's graph is made, so the graph is dropped
/// first, under the lock.
struct Governed {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, u64, u64, u32, u32, u32),
}

impl Governed {
    fn new() -> Governed {
        let held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.swap(100_000, Relaxed),
            MEMORY_RSS_MB.swap(0, Relaxed),
            MEMORY_PUBLISHED_SINCE_SAMPLE.swap(0, Relaxed),
            RECLAIM_SMALL_FLOOR.swap(1024, Relaxed),
            RECLAIM_HOT_EPOCHS.swap(HOT, Relaxed),
            RECLAIM_PERIOD_MIN.swap(MIN, Relaxed),
            RECLAIM_PERIOD_MAX.swap(MAX, Relaxed),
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
        RECLAIM_PERIOD_MIN.store(self.was.5, Relaxed);
        RECLAIM_PERIOD_MAX.store(self.was.6, Relaxed);
    }
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

/// Move the use epoch on `n` times, as `n` wakes of the server's reclaim.
fn epochs(n: u32) {
    for _ in 0..n {
        advance_use_epoch();
    }
}

/// `NODES` `:N` nodes in a ring, each with a `k` of its place, and for each
/// `(type, per)` of `types`, `per` relationships of that type out of each
/// node to the next `per` round the ring: `per` × `NODES` entries in its
/// table. Sealed; a reader asks the build thread for a table, and a table is
/// admitted at its first probe.
fn fixture(types: &[(&str, u64)]) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_degree_table_after(0);
    let label = vec!["N".to_string()];
    let none = BTreeMap::new();
    let ids: Vec<u64> = (0..NODES)
        .map(|k| {
            let props = BTreeMap::from([("k".to_string(), Value::Int(k as i64))]);
            g.create_node(&label, &props).expect("node")
        })
        .collect();
    for &(t, per) in types {
        for (i, &src) in ids.iter().enumerate() {
            for j in 1..=per {
                let dst = ids[(i + j as usize) % ids.len()];
                g.create_rel(src, t, dst, &none).expect("relationship");
            }
        }
    }
    g.shared_store().seal();
    g.set_adj_build_on_thread(true);
    g
}

/// A statement's read of the node at `k` 1's `t` neighbours, `per` of them,
/// its answer checked: the same whether the table was kept, let go of, or
/// not built yet. The thread then lets go of the tables its memo holds, as
/// an engine worker standing idle does, so the reclaim finds each table
/// held by its slot alone.
fn read(g: &Graph, t: &str, per: u64) {
    let mut expected: Vec<i64> = (1..=per).map(|j| ((1 + j) % NODES) as i64).collect();
    expected.sort_unstable();
    let rows = run(g, &format!("MATCH (a:N {{k: 1}})-[:{t}]->(b) RETURN b.k ORDER BY b.k"));
    let got: Vec<i64> = rows
        .iter()
        .map(|r| match r.as_slice() {
            [Value::Int(k)] => *k,
            other => panic!("a row of `{t}` neighbours was {other:?}"),
        })
        .collect();
    assert_eq!(got, expected, "the `{t}` neighbours moved");
    let_go_of_this_threads_adjacency_tables();
}

/// The build thread's turn at the tables asked of it, each look at its stop
/// moving the use epoch on [`STEP`] times: how many tables it built.
fn build_on_thread(g: &Graph) -> usize {
    g.bring_asked_adj_tables_current(&|| {
        epochs(STEP);
        false
    })
    .1
}

/// How many statements asked the build thread for a table while `f` ran.
fn asks(f: impl FnOnce()) -> u64 {
    let ((), trace) = engram_observe::with_trace(f);
    trace.counters().get("graph.adjacency table asked of the build thread").copied().unwrap_or(0)
}

/// A TABLE READ ON A PERIOD UNDER FIVE TIMES ITS REBUILD TIME IS HELD PAST THE
/// COLD AND WARM PASSES, OVER A RUN OF STEPS, AND THE HELD RUNG TAKES IT; A
/// TABLE A WALK BUILT WITH OTHERS RECORDS THE WALK'S WHOLE LENGTH. One walk of
/// 6,300 rows builds a `:Y` table of 6,000 entries and an `:X` table of 300,
/// its stop looking six times, so 120 epochs: each table's rebuild time, as
/// either let go of alone is built again by a walk of the same side. Both read
/// every 40 epochs are held, and the cold and warm passes each pass over
/// exactly the two, step after step. Shared by entries, the `:X` table's
/// rebuild would be about 6 epochs, its period past five times that, and the
/// warm pass would take it. The held rung asked for one byte takes the `:Y`
/// table, the larger of two at the same period over rebuild time, counted;
/// the `:X` table is still served, and the `:Y` table's next read answers the
/// same.
#[test]
fn a_table_read_within_five_times_its_rebuild_time_is_held_past_the_cold_and_warm_passes() {
    assert_eq!(engram_graph::HELD_WITHIN_REBUILDS, 5, "the rule this file pins");
    let _governed = Governed::new();
    let g = fixture(&[("X", 1), ("Y", 20)]);
    read(&g, "X", 1);
    read(&g, "Y", 20);
    assert_eq!(build_on_thread(&g), 2, "the fixture: one turn of the build thread built both tables");
    for _ in 0..3 {
        epochs(PERIOD);
        read(&g, "X", 1);
        read(&g, "Y", 20);
    }
    epochs(HOT + 10);
    let r = g.reclaimable();
    assert!(r.held_adjacency >= 2 * 1024, "the two tables, read every 40 epochs, rebuilt in 120, are not held: {r:?}");
    assert_eq!(
        r.warm.adjacency, 0,
        "a table of the walk was warm and not held: the :X table's rebuild is the walk's, not its share by entries: {r:?}"
    );
    assert_eq!(r.held_at(ReclaimRung::Adjacency), r.held_adjacency);
    assert_eq!(r.held_at(ReclaimRung::Columns), 0, "a rung other than adjacency held something");

    let kept = RECLAIM_KEPT_HELD.load(Relaxed);
    let _ = g.reclaim(ReclaimRung::Adjacency, u64::MAX);
    assert_eq!(RECLAIM_KEPT_HELD.load(Relaxed) - kept, 2, "the cold pass did not pass over exactly the two tables");
    assert_eq!(g.reclaimable().held_adjacency, r.held_adjacency, "the cold pass took a held table");

    let kept = RECLAIM_KEPT_HELD.load(Relaxed);
    let _ = g.reclaim_warm(ReclaimRung::Adjacency, u64::MAX);
    assert_eq!(RECLAIM_KEPT_HELD.load(Relaxed) - kept, 2, "the warm pass did not pass over exactly the two tables");
    let after = g.reclaimable();
    assert_eq!(after.held_adjacency, r.held_adjacency, "the warm pass took a held table: {after:?}");

    for step in 0..3 {
        epochs(PERIOD - (HOT + 10));
        read(&g, "X", 1);
        read(&g, "Y", 20);
        epochs(HOT + 10);
        let _ = g.reclaim(ReclaimRung::Adjacency, u64::MAX);
        let _ = g.reclaim_warm(ReclaimRung::Adjacency, u64::MAX);
        let held = g.reclaimable().held_adjacency;
        assert_eq!(held, r.held_adjacency, "step {step}: a cold or warm pass took a held table");
    }

    let let_go = RECLAIM_HELD_LET_GO.load(Relaxed);
    let taken = g.reclaim_held(ReclaimRung::Adjacency, 1);
    assert_eq!(taken.structures, 1, "the held rung asked for one byte took other than one table: {taken:?}");
    assert!(
        taken.alone > r.held_adjacency - taken.alone,
        "of two tables at the same period over rebuild time, the held rung took the smaller, the :X table, \
         first: {taken:?} of {} bytes held",
        r.held_adjacency
    );
    assert_eq!(RECLAIM_HELD_LET_GO.load(Relaxed) - let_go, 1, "the held table's let-go was not counted");
    assert!(g.reclaimable().held_adjacency > 0, "the held rung asked for one byte took both tables");
    assert_eq!(g.reclaim_held(ReclaimRung::Columns, u64::MAX).structures, 0, "the held rung took from another rung");
    assert_eq!(asks(|| read(&g, "X", 1)), 0, "the :X table, the smaller, was let go of");
    assert_eq!(asks(|| read(&g, "Y", 20)), 1, "the :Y table, the larger, was kept");
}

/// A TABLE READ ON A PERIOD PAST FIVE TIMES ITS REBUILD TIME GOES IN THE WARM
/// PASS, AS BEFORE. One walk of 3,000 rows builds the `:Y` table alone, its
/// stop looking twice, so 40 epochs; read every 300 epochs, past five times
/// that and under the period's cap of 400, it is warm and not held, and the
/// warm pass takes it.
#[test]
fn a_table_read_on_a_period_past_five_times_its_rebuild_time_goes_in_the_warm_pass() {
    let _governed = Governed::new();
    let g = fixture(&[("Y", 10)]);
    read(&g, "Y", 10);
    assert_eq!(build_on_thread(&g), 1, "the fixture: the build thread built the table");
    for _ in 0..3 {
        epochs(300);
        read(&g, "Y", 10);
    }
    epochs(HOT + 10);
    let r = g.reclaimable();
    assert_eq!(r.held_adjacency, 0, "a table read every 300 epochs and rebuilt in about 40 was held: {r:?}");
    assert!(r.warm.adjacency >= 1024, "a table read every 300 epochs is not warm 20 epochs on: {r:?}");
    let kept = RECLAIM_KEPT_HELD.load(Relaxed);
    let warm = g.reclaim_warm(ReclaimRung::Adjacency, u64::MAX);
    assert!(warm.structures >= 1, "the warm pass kept the table: {warm:?}");
    assert_eq!(RECLAIM_KEPT_HELD.load(Relaxed), kept, "a pass counted a table not held as held");
    assert_eq!(g.reclaimable().warm.adjacency, 0, "the warm table is still held");
    read(&g, "Y", 10);
}

/// OF TWO HELD TABLES, THE LARGER PERIOD OVER REBUILD TIME GOES FIRST. One
/// walk of 9,000 rows builds a `:Y` table of 6,000 entries and a `:Z` table of
/// 3,000, its stop looking eight times, so 160 epochs: the rebuild time of
/// each. The `:Y` table is read every 40 epochs and the `:Z` table every 80,
/// both under five times 160, so both are held. The held rung asked for one
/// byte takes one table: the `:Z` table, whose period is the larger part of
/// its rebuild, though the `:Y` table holds twice its entries and would go
/// first by bytes. The `:Y` table is still served; the `:Z` table is asked of
/// the build thread again.
#[test]
fn of_two_held_tables_the_larger_period_over_rebuild_time_goes_first() {
    let _governed = Governed::new();
    let g = fixture(&[("Y", 20), ("Z", 10)]);
    read(&g, "Y", 20);
    read(&g, "Z", 10);
    assert_eq!(build_on_thread(&g), 2, "the fixture: one turn of the build thread built both tables");
    for i in 0..6 {
        epochs(PERIOD);
        read(&g, "Y", 20);
        if i % 2 == 1 {
            read(&g, "Z", 10);
        }
    }
    epochs(HOT + 10);
    let kept = RECLAIM_KEPT_HELD.load(Relaxed);
    let _ = g.reclaim(ReclaimRung::Adjacency, u64::MAX);
    assert_eq!(RECLAIM_KEPT_HELD.load(Relaxed) - kept, 2, "the fixture: both tables are held");
    let before = g.reclaimable().held_adjacency;
    let taken = g.reclaim_held(ReclaimRung::Adjacency, 1);
    assert_eq!(taken.structures, 1, "the held rung asked for one byte took other than one table: {taken:?}");
    assert!(
        taken.alone < before - taken.alone,
        "the held rung took the larger table, the :Y table, first: {taken:?} of {before} bytes held"
    );
    assert!(g.reclaimable().held_adjacency > 0, "the held rung took both tables");
    assert_eq!(asks(|| read(&g, "Y", 20)), 0, "the :Y table, the smaller period over rebuild time, was let go of");
    assert_eq!(asks(|| read(&g, "Z", 10)), 1, "the :Z table, the larger period over rebuild time, was kept");
}
