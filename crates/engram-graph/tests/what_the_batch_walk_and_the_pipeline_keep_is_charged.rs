//! What the batch walk's and the vectorized pipeline's folds keep is charged
//! as they keep it (ledger L-2622b1): before, nothing charged it and no row
//! budget bounded those roads' rows, and only the memory reclaim's stops at
//! 90% and 95% of the ceiling stood between such a statement and the limit.
//! Now a statement that fits is answered on every road, charged what b0 counts
//! it keeps; one past its share is refused within a few mebibytes of it.
//!
//! On the batch walk, a thousand texts of 64 KiB collected by a computed key
//! over one label: the statement that kept 65,608,000 bytes with 544 charged
//! before this. On the pipeline, 60,000 values collected by hub. Every run is
//! under a ceiling; each road is shown by its trace counters, a refused one by
//! a run without the pool just before and by b0's count of its road.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, UNCHARGED_KEPT, take_last_statement_peak};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The ceiling, the pool and the counts are process-wide: the tests here run
/// one at a time.
static LOCK: Mutex<()> = Mutex::new(());

const HUBS: i64 = 12;
const PER_HUB: i64 = 5_000;
const DOCS: u64 = 1_000;
const TEXT: usize = 64 * 1024;
const VALUE: u64 = 72;
const MIB: u64 = 1 << 20;

const ON_BATCH: &str = "MATCH (d:Doc) WHERE d.i >= 0 WITH d.i % 3 AS g, collect(d.t) AS ts RETURN g, size(ts) AS n";
const ON_PIPELINE: &str = "MATCH (a:Hub)-[:LINK]->(hub:Hub)-[:R]->(l:Leaf) RETURN hub.id AS h, collect(l.v) AS vs";

const SCANS: &str = "interp.columnar aggregate scans";
const CACHED: &str = "interp.columnar aggregate folded over cached columns";
const PIPELINE: &str = "interp.pipeline aggregate native-key group-by";

fn ddl(g: &Graph, q: &str, params: BTreeMap<String, Value>) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, params).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
}

/// Twelve hubs in a ring, 5,000 leaves each; a thousand Docs of a 64 KiB text.
fn world() -> Graph {
    let g = Graph::new(Store::new(), Realm(2_623), Namespace(1));
    ddl(&g, &format!("UNWIND range(0, {}) AS h CREATE (:Hub {{id: h}})", HUBS - 1), BTreeMap::new());
    ddl(&g, &format!("MATCH (a:Hub), (b:Hub) WHERE b.id = (a.id + 1) % {HUBS} CREATE (a)-[:LINK]->(b)"), BTreeMap::new());
    ddl(
        &g,
        &format!("MATCH (hub:Hub) UNWIND range(0, {}) AS k CREATE (hub)-[:R]->(:Leaf {{v: hub.id * {PER_HUB} + k}})", PER_HUB - 1),
        BTreeMap::new(),
    );
    let mut params = BTreeMap::new();
    params.insert("t".to_string(), Value::Str("x".repeat(TEXT)));
    ddl(&g, &format!("UNWIND range(1, {DOCS}) AS i CREATE (:Doc {{i: i, t: $t}})"), params);
    g.set_columnar_scans(true);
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

/// One run under a ceiling and `pool` (0: none): its rows' count if answered,
/// whether it was refused, its trace counters, its meter's peak, and what b0
/// counted it kept on `road`.
struct Ran {
    answered: Option<usize>,
    refused: bool,
    counters: BTreeMap<String, u64>,
    peak: u64,
    counted: u64,
}

fn once(g: &Graph, q: &str, road: usize, pool: u64) -> Ran {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let before = UNCHARGED_KEPT.bytes[road].load(Relaxed);
    let _ = take_last_statement_peak();
    let (answer, t) = {
        let _ceiling = Governed::with_pool(pool);
        engram_observe::with_trace(|| run_stmt(g, &s, BTreeMap::new()).map(|r| r.rows.len()))
    };
    let peak = take_last_statement_peak();
    let refused = answer.as_ref().is_err_and(|e| format!("{e:?}").contains("StatementMemory"));
    Ran {
        answered: answer.ok(),
        refused,
        counters: t.counters().clone(),
        peak,
        counted: UNCHARGED_KEPT.bytes[road].load(Relaxed) - before,
    }
}

fn moved(r: &Ran, counter: &str) -> bool {
    r.counters.get(counter).copied().unwrap_or(0) > 0
}

fn on_batch(r: &Ran) -> bool {
    moved(r, SCANS) && !moved(r, CACHED)
}

fn on_pipeline(r: &Ran) -> bool {
    moved(r, PIPELINE)
}

/// A STATEMENT THAT FITS IS ANSWERED ON EVERY ROAD, CHARGED WHAT IT KEEPS:
/// under a pool of 256 MiB, the thousand texts on the batch walk and the
/// 60,000 values on the pipeline are answered, and each meter reached what b0
/// counted it kept, less one step's telling.
#[test]
fn a_statement_that_fits_is_answered_on_every_road_and_charged_what_it_keeps() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    let batch = once(&g, ON_BATCH, 0, 256 * MIB);
    assert!(on_batch(&batch), "the fixture: not the batch walk's own fold: {:?}", batch.counters);
    assert_eq!(batch.answered, Some(3), "a statement that fits was not answered on the batch walk");
    assert!(batch.counted >= DOCS * TEXT as u64, "the fixture: the batch walk kept {} bytes, short of its texts", batch.counted);
    assert!(
        batch.peak + MIB >= batch.counted,
        "the batch walk kept {} bytes and its meter reached {}: what it keeps was not charged",
        batch.counted,
        batch.peak
    );
    let pipeline = once(&g, ON_PIPELINE, 1, 256 * MIB);
    assert!(on_pipeline(&pipeline), "the fixture: not the pipeline's fold: {:?}", pipeline.counters);
    assert_eq!(pipeline.answered, Some(HUBS as usize), "a statement that fits was not answered on the pipeline");
    let kept = (HUBS * PER_HUB) as u64 * VALUE;
    assert!(pipeline.counted + 64 * 1024 >= kept, "the fixture: the pipeline kept {} bytes, short of its values", pipeline.counted);
    assert!(
        pipeline.peak + MIB >= pipeline.counted,
        "the pipeline kept {} bytes and its meter reached {}: what it keeps was not charged",
        pipeline.counted,
        pipeline.peak
    );
}

/// THE BATCH WALK REFUSES PAST ITS SHARE WHAT IT KEEPS: the thousand texts,
/// 64 MiB, under a pool of 16 MiB: refused, within a few mebibytes. Its road
/// shown on a run without the pool just before, and by b0's count of it.
#[test]
fn the_batch_walk_refuses_past_its_share_what_it_keeps() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    let road = once(&g, ON_BATCH, 0, 0);
    assert!(on_batch(&road), "the fixture: not the batch walk's own fold: {:?}", road.counters);
    let ran = once(&g, ON_BATCH, 0, 16 * MIB);
    assert!(ran.refused, "what the batch walk keeps past its share was not refused: answered {:?}", ran.answered);
    assert!(ran.counted > 0, "the fixture: the batch walk's road counted nothing for the refused statement");
    assert!(ran.peak <= 20 * MIB, "the batch walk's meter reached {} bytes before its refusal", ran.peak);
}

/// THE PIPELINE REFUSES PAST ITS SHARE WHAT IT KEEPS: the 60,000 values,
/// 4,263,480 bytes kept, under a pool of 3 MiB, which the 2,880,000 bytes of
/// its answer it was charged before fit: refused.
#[test]
fn the_pipeline_refuses_past_its_share_what_it_keeps() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    let road = once(&g, ON_PIPELINE, 1, 0);
    assert!(on_pipeline(&road), "the fixture: not the pipeline's fold: {:?}", road.counters);
    let ran = once(&g, ON_PIPELINE, 1, 3 * MIB);
    assert!(ran.refused, "what the pipeline keeps past its share was not refused: answered {:?}", ran.answered);
    assert!(ran.counted > 0, "the fixture: the pipeline's road counted nothing for the refused statement");
    assert!(ran.peak <= 6 * MIB, "the pipeline's meter reached {} bytes before its refusal", ran.peak);
}
