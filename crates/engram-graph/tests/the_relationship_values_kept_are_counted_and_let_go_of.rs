//! What statements read of relationships' properties is kept for the next one
//! (`RelPropMemo`), and what it holds is counted and can be let go of (ledger
//! L-2778).
//!
//! It is held to the property columns' budget beside them, so to as much memory
//! again, and the memory report did not count it and the memory reclaim did not
//! know it. It went at the graph's next commit, and even then lay there until a
//! statement asked for such a value again.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Mutex, MutexGuard};

use engram_cypher::{Value, parse_any};
use engram_graph::interp::{MEMORY_MAX_MB, MEMORY_RSS_MB};
use engram_graph::{Graph, RECLAIM_HOT_EPOCHS, RECLAIM_SMALL_FLOOR, ReclaimRung, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SERVED: &str = "graph.relationship property served from values already read";

/// The reclaim's floor and hot window are the process's: one test at a time.
static ONE: Mutex<()> = Mutex::new(());

/// A governed ceiling with room for all, so that a statement is metered and
/// its reads leave their stamp; every structure of any size may go, and one read
/// just now is hot.
struct Governed {
    was: (u64, u64, u64, u32),
    _turn: MutexGuard<'static, ()>,
}

impl Governed {
    fn new() -> Governed {
        let turn = ONE.lock().unwrap_or_else(|e| e.into_inner());
        engram_graph::advance_use_epoch();
        Governed { 
            was: (
                MEMORY_MAX_MB.swap(100_000, Relaxed),
                MEMORY_RSS_MB.swap(0, Relaxed),
                RECLAIM_SMALL_FLOOR.swap(0, Relaxed),
                RECLAIM_HOT_EPOCHS.swap(10, Relaxed),
            ),
            _turn: turn,
        }
    }
}

impl Drop for Governed {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        MEMORY_RSS_MB.store(self.was.1, Relaxed);
        RECLAIM_SMALL_FLOOR.store(self.was.2, Relaxed);
        RECLAIM_HOT_EPOCHS.store(self.was.3, Relaxed);
    }
}

/// `src` as a server runs it, a statement: only a statement's reads leave the stamp
/// that keeps a structure hot (ledger L-2055).
fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    engram_observe::with_counters(|| run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows)
}

const RELS: usize = 500;
const READ: &str = "MATCH (i:Tonic)<-[m:ABOUT]-(a:Article) WHERE m.weight >= 100 RETURN count(m) AS n";

fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    traced(&g, &format!("CREATE (i:Tonic {{id: 0}}) WITH i UNWIND range(0, {}) AS e CREATE (:Article {{id: e}})-[:ABOUT {{weight: e}}]->(i)", RELS - 1));
    g
}

fn read(g: &Graph) -> BTreeMap<String, u64> {
    let (rows, c) = traced(g, READ);
    assert_eq!(rows, vec![vec![Value::Int(RELS as i64 - 100)]]);
    c
}

/// Counted by its size, in the figure the memory line attributes, and apart.
#[test]
fn the_report_counts_the_relationship_values_kept() {
    let _governed = Governed::new();
    let g = corpus();
    assert_eq!(g.memory_report().rel_prop_bytes, 0, "nothing is read yet");
    let before = g.memory_report().prop_column_bytes;
    read(&g);
    let r = g.memory_report();
    assert_eq!(r.rel_prop_bytes, RELS * std::mem::size_of::<(u64, Value)>(), "the values kept are not counted by their size");
    assert!(r.prop_column_bytes >= before + r.rel_prop_bytes, "the line's figure leaves them out: {r:?}");
}

/// The rung of the property columns takes them: not while hot, but for values
/// a commit has passed, which nobody is served, hot or not. A statement after
/// reads them again.
#[test]
fn the_reclaim_lets_go_of_the_relationship_values() {
    let _governed = Governed::new();
    let g = corpus();
    read(&g);
    assert!(read(&g).get(SERVED).copied().unwrap_or(0) > 0, "the premise: the values are kept");
    let kept = g.memory_report().rel_prop_bytes;
    // Read just now, and small of the hot tier: no pass takes them.
    assert_eq!(g.reclaim(ReclaimRung::Columns, u64::MAX).structures, 0, "values just read were taken as cold");
    assert_eq!(g.memory_report().rel_prop_bytes, kept);
    // Idle past the hot window, they are cold.
    for _ in 0..100 {
        engram_graph::advance_use_epoch();
    }
    assert!(g.reclaimable().columns >= kept as u64, "cold values are not said to be reclaimable: {:?}", g.reclaimable());
    let took = g.reclaim(ReclaimRung::Columns, u64::MAX);
    assert!(took.alone >= kept as u64, "the relationship values were passed over: {took:?}");
    assert_eq!(g.memory_report().rel_prop_bytes, 0);
    assert_eq!(read(&g).get(SERVED).copied().unwrap_or(0), 0, "values let go of were served");

    // A commit passes them by: hot by their last read, and of no use to anyone.
    let kept = g.memory_report().rel_prop_bytes;
    assert!(kept > 0, "the premise: read again, kept again");
    traced(&g, "CREATE (:Other {id: 1})");
    let took = g.reclaim(ReclaimRung::Columns, u64::MAX);
    assert!(took.alone >= kept as u64, "values a commit has passed were kept as hot: {took:?}");
    assert_eq!(g.memory_report().rel_prop_bytes, 0);
    read(&g);
}

/// A budget lowered takes back what no longer fits it.
#[test]
fn a_lowered_budget_lets_go_of_what_no_longer_fits() {
    let _governed = Governed::new();
    let g = corpus();
    read(&g);
    let kept = g.memory_report().rel_prop_bytes;
    g.set_prop_column_budget(kept);
    assert_eq!(g.memory_report().rel_prop_bytes, kept, "what fits stays");
    g.set_prop_column_budget(kept - 1);
    assert_eq!(g.memory_report().rel_prop_bytes, 0);
    read(&g);
    assert_eq!(g.memory_report().rel_prop_bytes, 0, "what does not fit was kept");
}
