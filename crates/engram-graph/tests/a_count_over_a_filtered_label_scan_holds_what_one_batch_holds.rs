#![allow(clippy::disallowed_methods)]
//! A count over a filtered label scan holds what one batch of the label
//! holds, whatever the label's size, while the server's memory reclaim is
//! active (ledger L-2056, from a loaded server's second OOM cycle).
//!
//! On a loaded server (rc.327), with every structure the engine held for speed let
//! go of, `MATCH (a:Basin) WHERE (a.cinderBud IS NULL OR
//! coalesce(a.cinderDrift, ?) <> ?) AND coalesce(a.cinderSeed,
//! ?) < ? RETURN COUNT(a) AS n` — an aggregate that needs no memory for its
//! answer — ran while the process grew by 3,404 MB. Its columnar scan reads
//! a label whose columns are not cached WHOLE, every member's value of every
//! property it reads at once and a second copy kept for the property-column
//! cache, so the next statement reads none of it. Under memory pressure the
//! reclaim lets that cache go again, and each run read the label whole once
//! more: memory in proportion to the label, for a count.
//!
//! Now, while the reclaim is active, the scan reads the label a batch at a
//! time, as it does a label too large for the cache: the statement's meter
//! peaks at one batch's columns, whatever the label holds, and the answer is
//! the same.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::build_budget::RECLAIM_ACTIVE;
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, last_statement_peak};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

static PROCESS: Mutex<()> = Mutex::new(());

/// A governed ceiling, no statement pool, and the reclaim active or not,
/// put back when dropped.
struct Pressure {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, bool),
}

impl Pressure {
    fn reclaiming(active: bool) -> Pressure {
        let held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.swap(1000, Relaxed),
            STATEMENT_POOL.swap(0, Relaxed),
            RECLAIM_ACTIVE.swap(active, Relaxed),
        );
        Pressure { _held: held, was }
    }
}

impl Drop for Pressure {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        STATEMENT_POOL.store(self.was.1, Relaxed);
        RECLAIM_ACTIVE.store(self.was.2, Relaxed);
    }
}

/// Members read a batch at a time: small, so a small label spans batches.
const BATCH: usize = 500;

const COUNT: &str = "MATCH (a:Basin) WHERE (a.cinderBud IS NULL OR \
                     coalesce(a.cinderDrift, 0) <> $v) AND coalesce(a.cinderSeed, 0) < $m \
                     RETURN count(a) AS n";

/// `n` articles with the shape of a loaded server's, each with a body the scan
/// never reads, and the count the statement must answer.
fn articles(n: i64) -> (Graph, i64) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_agg_batch_size(BATCH);
    let mut expected = 0;
    for i in 0..n {
        let mut m = BTreeMap::new();
        m.insert("body".to_string(), Value::Str(format!("article {i} {}", "x".repeat(200))));
        let categorised = i % 2 == 0;
        if categorised {
            m.insert("cinderBud".to_string(), Value::Str("markets".into()));
        }
        m.insert("cinderDrift".to_string(), Value::Int(i % 3));
        m.insert("cinderSeed".to_string(), Value::Int(i % 5));
        if (!categorised || i % 3 != 1) && i % 5 < 3 {
            expected += 1;
        }
        g.create_node(&["Basin".into()], &m).expect("an article");
    }
    (g, expected)
}

/// The count over `g`, and what the statement's meter peaked at.
fn count(g: &Graph) -> (i64, u64) {
    let mut p = BTreeMap::new();
    p.insert("v".to_string(), Value::Int(1));
    p.insert("m".to_string(), Value::Int(3));
    let stmt = parse_any(COUNT).expect("parse");
    let r = run_stmt(g, &stmt, p).expect("the count is answered");
    let n = match r.rows.as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("a count of {other:?}"),
        },
        other => panic!("a count of {other:?}"),
    };
    (n, last_statement_peak())
}

/// A COUNT OVER A FILTERED LABEL SCAN HOLDS WHAT ONE BATCH HOLDS. Over a
/// label of 1,500 articles and one of 12,000, eight times larger, the
/// statement's meter peaks at about one batch's columns for both while the
/// reclaim is active, and each count is the one the filter answers.
#[test]
fn a_count_over_a_filtered_label_scan_holds_memory_independent_of_the_labels_size() {
    let (small, small_expected) = articles(1_500);
    let (large, large_expected) = articles(12_000);
    let _pressure = Pressure::reclaiming(true);
    let (small_n, small_peak) = count(&small);
    let (large_n, large_peak) = count(&large);
    assert_eq!(small_n, small_expected, "the small label's count");
    assert_eq!(large_n, large_expected, "the large label's count");
    assert!(small_peak > 0, "the fixture: the scan's columns are metered");
    assert!(
        large_peak <= small_peak + small_peak / 2,
        "a count over 12,000 articles peaked at {large_peak} bytes against {small_peak} over 1,500: it held \
         memory in proportion to its label"
    );
}

/// OUT OF PRESSURE THE COLUMNS ARE KEPT, as before: the scan that reads a
/// label whole keeps its columns, and the next count reads none of them.
#[test]
fn out_of_pressure_a_count_still_keeps_its_labels_columns() {
    let (g, expected) = articles(1_500);
    let _pressure = Pressure::reclaiming(false);
    let (n, _) = count(&g);
    assert_eq!(n, expected);
    let (again, trace) = engram_observe::with_trace(|| count(&g));
    assert_eq!(again.0, expected);
    assert!(
        trace.counters().get("store.column scans").copied().unwrap_or(0) == 0,
        "the second count read its columns again: {:?}",
        trace.counters()
    );
}
