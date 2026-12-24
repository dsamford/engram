#![allow(clippy::disallowed_methods)]
//! A label scan over large records is charged what its workers buffer
//! (ledger L-2158).
//!
//! A parallel seed scan splits its label's ids across the executor's
//! workers, window by window: each worker materialises its share's nodes
//! and buffers the rows they make until the merge hands them to the rest of
//! the statement in order. A window grows while its rows are cheap by their
//! count, to a thousand rows a worker, and a row of `RETURN w` holds the
//! whole decoded record. Those buffers were charged to nothing: under
//! a loaded server (build 1034) memory nothing named swung between 3.5
//! and 6.8 GB in 30 s samples while the statements running were metered at
//! 0 to 46 MB — label scans over large records (`Osprey`,
//! `Anvil`, `AnvilCobble`) — and those peaks crossed the
//! reclaim line and set off each of its steps. Now each worker's buffer is
//! charged to its statement as it grows, until the merge, and a window that
//! buffered past 32 MiB does not grow.
//!
//! The ceiling and the statement pool are the process's, so the tests set
//! them under one lock and put them back.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::scoped_exec::ScopedExec;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak};
use engram_graph::{Graph, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MIB: u64 = 1024 * 1024;

/// The records: two thousand work items, each with a 32 KiB body — about
/// 64 MB of decoded records over the label.
const ITEMS: i64 = 2_000;
const BODY: usize = 32 << 10;

static PROCESS: Mutex<()> = Mutex::new(());

/// A governed ceiling with a statement pool and share floor, put back when
/// dropped.
struct Pool {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, u64),
}

impl Pool {
    fn of(pool: u64, floor: u64) -> Pool {
        let held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.swap(4096, Relaxed),
            STATEMENT_POOL.swap(pool, Relaxed),
            STATEMENT_SHARE_FLOOR.swap(floor, Relaxed),
        );
        Pool { _held: held, was }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        STATEMENT_POOL.store(self.was.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.was.2, Relaxed);
    }
}

/// Four workers on scoped threads, taking morsels from a shared cursor.
struct Threads(usize);

impl ScopedExec for Threads {
    fn width(&self) -> usize {
        self.0
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let cursor = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..self.0.min(n).max(1) {
                s.spawn(|| {
                    loop {
                        let i = cursor.fetch_add(1, Relaxed);
                        if i >= n {
                            break;
                        }
                        f(i);
                    }
                });
            }
        });
    }
}

fn run_with(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params)
}

/// The label `Osprey`: [`ITEMS`] waits with a [`BODY`]-byte payload
/// each, every one pending, each claimed by a bramble.
fn waits() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut params = BTreeMap::new();
    params.insert("body".to_string(), Value::Str("b".repeat(BODY)));
    run_with(
        &g,
        &format!(
            "UNWIND range(1, {ITEMS}) AS i CREATE (w:Osprey {{id: i, status: 'pending', payload: $body, \
             deadline: i}})-[:WAITS_ON]->(:Bramble {{chestnut_crest: i, status: 'running'}})"
        ),
        params,
    )
    .expect("the waits");
    // The server's posture: a morsel executor four workers wide, expanding
    // across it.
    g.set_exec(Some(Arc::new(Threads(4))));
    g.set_parallel_expand(true);
    g
}

/// An application's shape: every wait with its bramble, the whole wait
/// carried, and the five due first returned. Its hop is written as a
/// variable-length one of a single step, which the vectorised pipeline
/// declines (its own anchored seed scan does not split,
/// `a_seed_scan_splits_across_morsels.rs`), and its filter reads both ends,
/// so none of it is pushed into the seeds' columns, whose filtered seeds are
/// driven serially: the statement takes the executor's seed split, whose
/// workers buffer the rows. The stage after it keeps five, so what the
/// statement holds past the merge is five rows.
const SCAN: &str = "MATCH (w:Osprey)-[:WAITS_ON*1..1]->(e:Bramble) WITH w, w.deadline + \
                    e.chestnut_crest AS due WHERE due <= 10 RETURN w";

/// THE SCAN'S BUFFERED RECORDS ARE ON ITS METER. Run on four workers, the
/// scan's peak is at least a window of its whole records — 256 of them, the
/// first window's, about 8 MB — where its rows past the merge, five of them
/// kept, hold well under one.
#[test]
fn a_parallel_label_scan_is_charged_the_records_its_workers_buffer() {
    let g = waits();
    let _pool = Pool::of(1 << 30, 1 << 30);
    let (r, trace) = engram_observe::with_trace(|| run_with(&g, SCAN, BTreeMap::new()));
    let peak = last_statement_peak();
    let rows = r.expect("the scan answers under a gigabyte's share");
    assert_eq!(rows.rows.len(), 5, "the five earliest");
    let parallel = trace.counters().get("interp.seed scan driven in parallel").copied().unwrap_or(0);
    assert!(parallel > 0, "the fixture: the seed scan was not driven across the workers: {:?}", trace.counters());
    assert!(
        peak >= 8 * MIB,
        "the scan's workers buffered windows of whole 32 KiB records and its meter's peak was {} KB",
        peak >> 10
    );
}

/// UNDER A SMALL SHARE THE SCAN IS REFUSED BY NAME, rather than holding
/// windows of records its meter does not see: a share of 4 MiB is less than
/// one window of whole records holds.
#[test]
fn a_parallel_label_scan_past_its_share_is_refused_by_name() {
    let g = waits();
    let _pool = Pool::of(4 * MIB, 4 * MIB);
    let r = run_with(&g, SCAN, BTreeMap::new());
    let peak = last_statement_peak();
    match r {
        Err(RunError::StatementMemory { .. }) => {}
        other => panic!(
            "a scan whose workers buffer about 8 MB a window was not refused under a 4 MiB share: {:?} (its \
             meter's peak {} KB)",
            other.map(|q| q.rows.len()),
            peak >> 10
        ),
    }
}
