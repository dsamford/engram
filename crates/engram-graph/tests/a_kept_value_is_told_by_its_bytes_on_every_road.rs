//! A kept value is told to the statement's meter by its bytes, not only by
//! its count (ledger L-2622): every 1,024 values or every mebibyte, whichever
//! comes first. Told every 1,024 values alone, a thousand texts of a megabyte
//! stood as a gigabyte before the meter heard of one.
//!
//! A thousand Docs, each with a text of 64 KiB; one `collect` of every text,
//! 64 MiB kept, under a pool of 16 MiB: on the row road and on the batch
//! walk's fold over cached columns, the statement is refused, and its meter's
//! peak is within a few mebibytes of the pool. Told by count alone, nothing
//! was told before the thousandth value, and it was answered. Each road is
//! shown by its trace counters on a run without the pool just before, as a
//! refused fold may not reach the counter at its end.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, take_last_statement_peak};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The ceiling and the pool are process-wide: the tests here set them one at
/// a time.
static LOCK: Mutex<()> = Mutex::new(());

const MIB: u64 = 1 << 20;
const POOL: u64 = 16 * MIB;

const SCANS: &str = "interp.columnar aggregate scans";
const CACHED: &str = "interp.columnar aggregate folded over cached columns";

const COLLECT: &str = "MATCH (d:Doc) RETURN collect(d.t) AS ts";

fn world() -> Graph {
    let g = Graph::new(Store::new(), Realm(2_622), Namespace(1));
    let s = parse_any("UNWIND range(1, 1000) AS i CREATE (:Doc {i: i, t: $t})").expect("parse");
    let mut params = BTreeMap::new();
    params.insert("t".to_string(), Value::Str("x".repeat(64 * 1024)));
    run_stmt(&g, &s, params).expect("the Docs");
    g
}

/// A ceiling and a pool (0: none) for a test, put back as it drops.
struct Governed(u64, u64, u64);

impl Governed {
    /// A pool of 0 bounds nothing, and leaves the share's floor as it was.
    fn with_pool(pool: u64) -> Governed {
        let floor = STATEMENT_SHARE_FLOOR.load(Relaxed);
        Governed(
            MEMORY_MAX_MB.swap(4_000, Relaxed),
            STATEMENT_POOL.swap(pool, Relaxed),
            STATEMENT_SHARE_FLOOR.swap(if pool > 0 { pool } else { floor }, Relaxed),
        )
    }
}

impl Drop for Governed {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.0, Relaxed);
        STATEMENT_POOL.store(self.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.2, Relaxed);
    }
}

/// One run of the collect under a ceiling and `pool` (0: none): whether it
/// was refused, its trace counters, and its meter's peak.
struct Ran {
    refused: bool,
    counters: BTreeMap<String, u64>,
    peak: u64,
}

fn once(g: &Graph, pool: u64) -> Ran {
    let s = parse_any(COLLECT).expect("parse");
    let _ = take_last_statement_peak();
    let (answer, t) = {
        let _ceiling = Governed::with_pool(pool);
        engram_observe::with_trace(|| run_stmt(g, &s, BTreeMap::new()).map(|r| r.rows.len()))
    };
    Ran {
        refused: answer.is_err_and(|e| format!("{e:?}").contains("StatementMemory")),
        counters: t.counters().clone(),
        peak: take_last_statement_peak(),
    }
}

fn moved(r: &Ran, counter: &str) -> bool {
    r.counters.get(counter).copied().unwrap_or(0) > 0
}

fn refused_within_a_few_mib(road: &str, ran: &Ran) {
    assert!(ran.refused, "64 MiB of texts kept on the {road} was not refused under a pool of 16 MiB");
    assert!(
        ran.peak <= POOL + 4 * MIB,
        "the {road}'s meter reached {} MiB before its refusal, more than a few past the pool's 16",
        ran.peak / MIB
    );
}

/// THE ROW ROAD: refused within a few mebibytes of its pool.
#[test]
fn the_row_roads_kept_texts_are_refused_within_a_few_mib() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    g.set_columnar_scans(false);
    let road = once(&g, 0);
    assert!(!moved(&road, SCANS) && !moved(&road, CACHED), "the fixture: the row road took a columnar aggregate: {:?}", road.counters);
    let ran = once(&g, POOL);
    refused_within_a_few_mib("row road", &ran);
}

/// THE BATCH WALK'S FOLD OVER CACHED COLUMNS: the same. Its first run,
/// without the pool, caches the column; the second, without it too, shows the
/// road; the third, under the pool, is refused.
#[test]
fn the_batch_walks_kept_texts_are_refused_within_a_few_mib() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    g.set_columnar_scans(true);
    let _ = once(&g, 0);
    let road = once(&g, 0);
    assert!(moved(&road, CACHED), "the fixture: `{COLLECT}` did not fold over cached columns: {:?}", road.counters);
    let ran = once(&g, POOL);
    refused_within_a_few_mib("batch walk", &ran);
}
