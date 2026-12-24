//! What the batch walk's fold and the vectorized pipeline's keep is counted by
//! road (ledger L-2622, b0) and charged to the statement, once (b1). Before
//! b1 a statement kept 65 MB of texts there with 544 bytes charged. The count
//! is told at each statement's end, by its drop: so a statement refused in
//! the middle of its fold is counted too. The meter's peak is held on both
//! sides: at least what was kept less a step, never twice it.
//!
//! Every run here is under a ceiling, as a server's statements are: without
//! one no statement has a meter, and nothing is counted. Each run asserts the
//! road it takes by its trace counters, as the roads were seen to be taken.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, UNCHARGED_KEPT, take_last_statement_peak};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The counts, the ceiling and the pool are process-wide: the tests here move
/// them one at a time.
static LOCK: Mutex<()> = Mutex::new(());

const HUBS: i64 = 12;
const PER_HUB: i64 = 5_000;
const DOCS: u64 = 1_000;
const TEXT: usize = 64 * 1024;
const VALUE: u64 = 72;
const MIB: u64 = 1 << 20;

/// The batch walk's fold, a computed key over one label: the walk's own scan,
/// never the fold over cached columns. Kept: every text.
const ON_BATCH: &str = "MATCH (d:Doc) WHERE d.i >= 0 WITH d.i % 3 AS g, collect(d.t) AS ts RETURN g, size(ts) AS n";
/// The vectorized pipeline's fold. Kept: every leaf's value.
const ON_PIPELINE: &str = "MATCH (hub:Hub)-[:R]->(l:Leaf) RETURN hub.id AS h, collect(l.v) AS vs";

const SCANS: &str = "interp.columnar aggregate scans";
const CACHED: &str = "interp.columnar aggregate folded over cached columns";
const PIPELINE: &str = "interp.pipeline aggregate native-key group-by";

fn ddl(g: &Graph, q: &str, params: BTreeMap<String, Value>) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, params).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
}

/// Twelve hubs in a ring, 5,000 leaves each; a thousand Docs of a 64 KiB text.
fn world() -> Graph {
    let g = Graph::new(Store::new(), Realm(2_622), Namespace(2));
    ddl(&g, &format!("UNWIND range(0, {}) AS h CREATE (:Hub {{id: h}})", HUBS - 1), BTreeMap::new());
    ddl(&g, &format!("MATCH (a:Hub), (b:Hub) WHERE b.id = (a.id + 1) % {HUBS} CREATE (a)-[:LINK]->(b)"), BTreeMap::new());
    ddl(
        &g,
        &format!(
            "MATCH (hub:Hub) UNWIND range(0, {}) AS k \
             CREATE (hub)-[:R]->(:Leaf {{id: hub.id * {PER_HUB} + k, h: hub.id, k: k, v: hub.id * {PER_HUB} + k}})",
            PER_HUB - 1
        ),
        BTreeMap::new(),
    );
    let mut params = BTreeMap::new();
    params.insert("t".to_string(), Value::Str("x".repeat(TEXT)));
    ddl(&g, &format!("UNWIND range(1, {DOCS}) AS i CREATE (:Doc {{i: i, t: $t}})"), params);
    g
}

/// A ceiling, and a pool (0: none), for a test, put back as it drops.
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

/// A run's rows, or why it was refused.
type Rows = Result<Vec<Vec<Value>>, String>;

/// One run: its rows or its error, its trace counters, its meter's peak, and
/// what the road `road` counted for it.
struct Ran {
    rows: Rows,
    counters: BTreeMap<String, u64>,
    peak: u64,
    counted: u64,
}

fn run(g: &Graph, q: &str, road: usize, pool: u64) -> Ran {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let before = UNCHARGED_KEPT.bytes[road].load(Relaxed);
    let _ = take_last_statement_peak();
    let (rows, t) = {
        let _ceiling = Governed::with_pool(pool);
        engram_observe::with_trace(|| run_stmt(g, &s, BTreeMap::new()).map(|r| r.rows).map_err(|e| format!("{e:?}")))
    };
    Ran {
        rows,
        counters: t.counters().clone(),
        peak: take_last_statement_peak(),
        counted: UNCHARGED_KEPT.bytes[road].load(Relaxed) - before,
    }
}

fn moved(r: &Ran, counter: &str) -> bool {
    r.counters.get(counter).copied().unwrap_or(0) > 0
}

/// The rows as numbers, sorted: the batch walk's (group, count), the
/// pipeline's (hub, count of values).
fn numbers(rows: &[Vec<Value>]) -> Vec<(i64, i64)> {
    let mut out: Vec<(i64, i64)> = rows
        .iter()
        .map(|r| match (&r[0], &r[1]) {
            (Value::Int(a), Value::Int(b)) => (*a, *b),
            (Value::Int(a), Value::List(vs)) => (*a, vs.len() as i64),
            other => panic!("the fixture: two columns of numbers, got {other:?}"),
        })
        .collect();
    out.sort_unstable();
    out
}

/// THE BATCH WALK'S FOLD: a thousand texts kept, counted by their bytes and
/// charged once; answered as the row road answers it. Run a second time: the
/// first also gathers the column to keep it, which is charged as well.
#[test]
fn the_batch_walks_kept_values_are_counted_and_charged_once() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    g.set_columnar_scans(false);
    let row_road = run(&g, ON_BATCH, 0, 0);
    g.set_columnar_scans(true);
    run(&g, ON_BATCH, 0, 0).rows.expect("the run that gathers the column");
    let ran = run(&g, ON_BATCH, 0, 0);
    assert!(moved(&ran, SCANS) && !moved(&ran, CACHED), "the fixture: not the batch walk's own scan: {:?}", ran.counters);
    let kept = DOCS * TEXT as u64;
    assert!(ran.counted >= kept, "the batch walk's count of what it kept was {} bytes, short of the {kept} of its texts", ran.counted);
    charged_once("batch walk", ran.peak, kept);
    let (got, want) = (ran.rows.expect("answered"), row_road.rows.expect("answered"));
    assert_eq!(numbers(&got), numbers(&want), "the batch walk answered otherwise than the row road");
}

/// THE VECTORIZED PIPELINE'S FOLD: 60,000 values kept, counted but for the
/// last told step under 64 KiB on a thread, and charged once; answered as the
/// row road answers it.
#[test]
fn the_pipelines_kept_values_are_counted_and_charged_once() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    g.set_columnar_scans(false);
    let row_road = run(&g, ON_PIPELINE, 1, 0);
    g.set_columnar_scans(true);
    run(&g, ON_PIPELINE, 1, 0).rows.expect("the run that gathers the columns");
    let ran = run(&g, ON_PIPELINE, 1, 0);
    assert!(moved(&ran, PIPELINE), "the fixture: not the pipeline's fold: {:?}", ran.counters);
    let kept = (HUBS * PER_HUB) as u64 * VALUE;
    assert!(
        ran.counted + 64 * 1024 >= kept,
        "the pipeline's count of what it kept was {} bytes, short of the {kept} of its values by more than a step",
        ran.counted
    );
    charged_once("pipeline", ran.peak, kept);
    let (got, want) = (ran.rows.expect("answered"), row_road.rows.expect("answered"));
    assert_eq!(numbers(&got), numbers(&want), "the pipeline answered otherwise than the row road");
}

/// What `road` kept, `kept` bytes, stood in the statement's meter once: less a
/// step not yet told, and never twice.
fn charged_once(road: &str, peak: u64, kept: u64) {
    assert!(peak + MIB >= kept, "what the {road} kept was not charged: {peak} bytes at the meter's peak for {kept} kept");
    assert!(peak <= kept + MIB, "what the {road} kept was charged twice: {peak} bytes at the meter's peak for {kept} kept");
}

/// A STATEMENT REFUSED IN THE MIDDLE OF ITS FOLD IS COUNTED FOR WHAT IT KEPT
/// UNTIL THEN, by its drop: 65 MB of texts under a pool of 32 MiB, refused
/// within a step of the pool, and its count is what it had kept by then.
#[test]
fn a_statement_refused_in_the_middle_of_its_fold_is_counted_for_what_it_kept_until_then() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    g.set_columnar_scans(true);
    run(&g, ON_BATCH, 0, 0).rows.expect("the run that gathers the column");
    let ran = run(&g, ON_BATCH, 0, 32 * MIB);
    assert!(moved(&ran, SCANS) && !moved(&ran, CACHED), "the fixture: not the batch walk's own scan: {:?}", ran.counters);
    assert!(
        ran.rows.as_ref().is_err_and(|e| e.contains("StatementMemory")),
        "the fixture: 65 MB of texts was not refused under a pool of 32 MiB: {:?}",
        ran.rows.as_ref().map(Vec::len)
    );
    assert!(ran.counted > 0, "a statement refused in the middle of its fold was counted nothing for what it had kept");
    assert!(
        ran.counted.abs_diff(ran.peak) <= 2 * MIB,
        "refused in its fold, it was counted {} bytes and its meter stood at {}",
        ran.counted,
        ran.peak
    );
}
