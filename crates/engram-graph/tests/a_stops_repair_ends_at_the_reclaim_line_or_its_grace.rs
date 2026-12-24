//! A stop's repair of its stale derived bases is bounded (ledger L-2523): it
//! looks before each base at the memory reclaim's line, the low-water mark of
//! the ceiling by the governor's figures, and at its grace, and ends at the
//! first it reaches. The bases it did not reach are left behind, counted, and
//! the line it says names where it stopped.
//!
//! The governor's figures are process-wide, so every test here holds them
//! under one lock and puts them back as they were.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Arc, Mutex, MutexGuard};

use engram_cypher::Value;
use engram_graph::interp::{MEMORY_CACHE_ROOM_MB, MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_graph::{Graph, StopRepairEnd, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const REPAIRED: &str = "graph.derived stop repair brought an adjacency table current";
const AT_THE_LINE: &str = "graph.derived stop repair stopped at the reclaim line";
const AT_THE_GRACE: &str = "graph.derived stop repair stopped at the stop's grace";

static CEILING: Mutex<()> = Mutex::new(());

/// The ceiling the tests run under, in MiB.
const CEILING_MB: u64 = 1024;

/// The governor's figures held for one test: over half the ceiling, as a
/// stop that repairs rather than refreshes finds them, and well under its
/// reclaim line. Put back as they were when dropped.
struct Governed {
    _held: MutexGuard<'static, ()>,
    was: (u64, u64, u64, u64),
}

impl Governed {
    fn new() -> Governed {
        let held = CEILING.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.load(Relaxed),
            MEMORY_RSS_MB.load(Relaxed),
            MEMORY_CACHE_ROOM_MB.load(Relaxed),
            MEMORY_PUBLISHED_SINCE_SAMPLE.load(Relaxed),
        );
        MEMORY_MAX_MB.store(CEILING_MB, Relaxed);
        MEMORY_RSS_MB.store(CEILING_MB / 2 + 1, Relaxed);
        MEMORY_CACHE_ROOM_MB.store(0, Relaxed);
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(0, Relaxed);
        Governed { _held: held, was }
    }
}

impl Drop for Governed {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        MEMORY_RSS_MB.store(self.was.1, Relaxed);
        MEMORY_CACHE_ROOM_MB.store(self.was.2, Relaxed);
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(self.was.3, Relaxed);
    }
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// A graph whose eight adjacency tables — the untyped one and one for each
/// of three types, each direction — are all behind their epoch and each
/// repairable: built by a warm, then one relationship of each type written.
fn eight_tables_behind() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_degree_table_after(0);
    let none: BTreeMap<String, Value> = BTreeMap::new();
    let nodes: Vec<u64> = (0..60).map(|_| g.create_node(&["Item".to_string()], &none).expect("an item")).collect();
    let types = ["HOLDS", "LINK", "NEXT"];
    for (i, w) in nodes.windows(2).enumerate() {
        g.create_rel(w[0], types[i % types.len()], w[1], &none).expect("a relationship");
    }
    let first = g.warm();
    assert_eq!(first.tables, 8, "the premise: eight tables built: {first:?}");
    for (i, t) in types.iter().enumerate() {
        g.create_rel(nodes[i], t, nodes[59 - i], &none).expect("a relationship");
    }
    for tag in [b'O', b'I'] {
        assert_eq!(g.adj_table_current_for_test(tag, &None), Some(false), "the premise: the untyped table is behind");
        for t in types {
            let tokens = g.type_tokens_peek(&[t.to_string()]);
            assert_eq!(g.adj_table_current_for_test(tag, &tokens), Some(false), "the premise: {t}'s table is behind");
        }
    }
    g
}

/// THE RECLAIM LINE, REACHED MID-REPAIR: the process held past the
/// low-water mark of its ceiling once two tables are repaired. The repair
/// ends at the next look, the untyped tables done first, the six typed ones
/// not reached and left behind, and says it stopped at the reclaim line.
#[test]
fn a_reclaim_line_reached_mid_repair_ends_it_and_the_rest_are_left_behind() {
    let _governed = Governed::new();
    let g = eight_tables_behind();
    let looks = AtomicUsize::new(0);
    let grace = || {
        // At the second look, after the first table: past the line.
        if looks.fetch_add(1, Relaxed) == 1 {
            MEMORY_RSS_MB.store(CEILING_MB * 9 / 10, Relaxed);
        }
        false
    };
    let (repair, trace) = engram_observe::with_trace(|| g.repair_derived_for_stop(&grace));
    let trace = trace.counters().clone();
    assert_eq!(repair.stopped, Some(StopRepairEnd::ReclaimLine), "{repair}");
    assert_eq!(repair.adjacency_repaired, 2, "{repair}");
    assert_eq!(repair.not_reached, 6, "{repair}");
    assert_eq!(count(&trace, REPAIRED), 2, "{trace:?}");
    assert_eq!(count(&trace, AT_THE_LINE), 1, "the stop at the reclaim line was not counted: {trace:?}");
    for tag in [b'O', b'I'] {
        assert_eq!(g.adj_table_current_for_test(tag, &None), Some(true), "the untyped tables were not repaired first");
    }
    assert_eq!(
        repair.to_string(),
        "2 adjacency table(s) repaired and 0 membership(s) caught up; left behind: 0 past their log's floor, \
         0 past the node ceiling, 0 by cost, 0 otherwise, 6 not reached, stopped at the reclaim line"
    );
}

/// THE STOP'S GRACE: it answers that the stop is out of time after the first
/// table, and the repair ends at the next look; the statement running the
/// stop stopped ends it before the first.
#[test]
fn the_stops_grace_or_its_statements_stop_ends_the_repair() {
    let _governed = Governed::new();
    let g = eight_tables_behind();
    let looks = AtomicUsize::new(0);
    let (repair, trace) =
        engram_observe::with_trace(|| g.repair_derived_for_stop(&|| looks.fetch_add(1, Relaxed) >= 1));
    let trace = trace.counters().clone();
    assert_eq!(repair.stopped, Some(StopRepairEnd::Grace), "{repair}");
    assert_eq!((repair.adjacency_repaired, repair.not_reached), (1, 7), "{repair}");
    assert_eq!(count(&trace, AT_THE_GRACE), 1, "{trace:?}");
    assert!(repair.to_string().ends_with("7 not reached, stopped at the stop's grace"), "{repair}");

    let g = eight_tables_behind();
    let stopped = Arc::new(AtomicBool::new(true));
    let repair = with_cancel(Some(stopped), || g.repair_derived_for_stop(&|| false));
    assert_eq!(repair.stopped, Some(StopRepairEnd::Grace), "{repair}");
    assert_eq!((repair.adjacency_repaired, repair.not_reached), (0, 8), "{repair}");
}

/// Under the line, with time to spare, the repair reaches every base.
#[test]
fn a_repair_under_the_line_with_time_to_spare_reaches_every_base() {
    let _governed = Governed::new();
    let g = eight_tables_behind();
    let repair = g.repair_derived_for_stop(&|| false);
    assert_eq!(repair.stopped, None, "{repair}");
    assert_eq!((repair.adjacency_repaired, repair.not_reached), (8, 0), "{repair}");
}
