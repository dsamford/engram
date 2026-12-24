//! A gather whose statement was stopped reads on for those who want its column, but not where the process stands at
//! the line statements are refused at (ledger L-2708); and a gather that held far more than it was estimated at is
//! noted, as the bound on the gathers in flight counts estimates.
//!
//! A file of its own: the memory figures it sets are the process's.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use engram_cypher::{Value, parse_any};
use engram_graph::interp::{MEMORY_MAX_MB, MEMORY_RSS_MB};
use engram_graph::{Graph, MergeRaceHook, on_a_servers_worker, run_stmt, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The memory figures are the process's: one test at a time.
static LOCK: Mutex<()> = Mutex::new(());

const KEPT: &str = "graph.property column kept";
const PAST: &str = "graph.a whole-label gather held more than one and a half times its estimate";
const CEILING_MB: u64 = 4_000;

/// A ceiling, put back as it drops.
struct Ceiling<'l>(#[allow(dead_code)] MutexGuard<'l, ()>);

impl Ceiling<'_> {
    fn set() -> Ceiling<'static> {
        let held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        MEMORY_MAX_MB.store(CEILING_MB, Ordering::Relaxed);
        MEMORY_RSS_MB.store(CEILING_MB / 2, Ordering::Relaxed);
        Ceiling(held)
    }
}

impl Drop for Ceiling<'_> {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(0, Ordering::Relaxed);
        MEMORY_RSS_MB.store(0, Ordering::Relaxed);
    }
}

fn run(g: &Graph, q: &str, params: BTreeMap<String, Value>) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, params).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
}

/// How often `counter` moved as `q` ran on this thread, its statement stopped by `flag`.
fn moved(g: &Graph, q: &str, flag: &Arc<AtomicBool>, counter: &str) -> u64 {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let (_, t) = engram_observe::with_trace(|| with_cancel(Some(Arc::clone(flag)), || run_stmt(g, &s, BTreeMap::new())));
    t.counters().get(counter).copied().unwrap_or(0)
}

/// The columns kept by a statement stopped just before it gathers, the process under a ceiling and its memory at
/// `rss_mb` from then on. Not before: a metered statement stopped before its first read ends there.
fn kept_with_memory_at(rss_mb: u64) -> u64 {
    MEMORY_MAX_MB.store(0, Ordering::Relaxed);
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_gathers_in_turn(true);
    // Ten nodes of another label after each: past the scan's budget, so the column is gathered record by record.
    run(&g, &format!("UNWIND range(1, 3000) AS i CREATE (:Item {{p: i}}){}", ", (:Filler)".repeat(10)), BTreeMap::new());
    g.set_columnar_scans(true);
    g.set_columnar_column_budget_factor(1);
    let flag = Arc::new(AtomicBool::new(false));
    let stops = Arc::clone(&flag);
    let hook: MergeRaceHook = Arc::new(move |_: &Graph| {
        MEMORY_MAX_MB.store(CEILING_MB, Ordering::Release);
        MEMORY_RSS_MB.store(rss_mb, Ordering::Release);
        stops.store(true, Ordering::Release);
    });
    g.set_column_gather_hook_for_test(false, Some(hook));
    on_a_servers_worker(Arc::new(AtomicBool::new(false)));
    let kept = moved(&g, "MATCH (n:Item) RETURN max(n.p) AS m", &flag, KEPT);
    assert!(flag.load(Ordering::Acquire), "the fixture: no gather began");
    kept
}

#[test]
fn an_orphan_ends_where_statements_are_refused_and_not_at_the_reclaims_line() {
    let _ceiling = Ceiling::set();
    // Past the reclaim's line, 80%, and under the refusals', 90%.
    assert_eq!(kept_with_memory_at(CEILING_MB * 85 / 100), 1, "an orphan ended under the line statements are refused at");
    assert_eq!(kept_with_memory_at(CEILING_MB * 90 / 100), 0, "an orphan read on at the line statements are refused at");
}

/// 2,000 nodes with 12 KiB of text, but for the sixteen the estimate reads, every 125th: estimated at a tenth of what
/// they hold.
#[test]
fn a_gather_far_past_its_estimate_is_noted() {
    let _ceiling = Ceiling::set();
    let text = |n: usize| BTreeMap::from([("t".to_string(), Value::Str("n".repeat(n)))]);
    let quiet = Arc::new(AtomicBool::new(false));
    for (narrow, noted) in [(true, 1), (false, 0)] {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        g.set_gathers_in_turn(true);
        run(&g, "UNWIND range(0, 1999) AS i CREATE (:Crate {k: i, fill: $t})", text(12 * 1024));
        if narrow {
            run(&g, "MATCH (c:Crate) WHERE c.k % 125 = 0 SET c.fill = $t", text(16));
        }
        g.set_columnar_scans(true);
        let n = moved(&g, "MATCH (c:Crate) RETURN max(size(c.fill)) AS m", &quiet, PAST);
        assert_eq!(n, noted, "a gather past its estimate ({narrow}) was not told from one within it");
    }
}
