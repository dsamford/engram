//! A collect of most of its statement's share is charged once on its way to
//! its answer (ledger L-2622b1, the reviewer's question). Its fold's charge
//! stands until the rows are built, and the lists move from the groups into
//! the rows: charged again there, a list of 0.6 of the share would stand at
//! 1.2 of it, past the share and, the pool being no larger, past the pool,
//! and be refused though it fits.
//!
//! On the pipeline, one hub's 70,000 values collected by hub; on the batch
//! walk, 154 texts of 64 KiB collected by a computed key over one label, one
//! group. Each statement runs first under a ceiling and no pool, which warms
//! the columns it reads (a column read cold is charged as it is read) and
//! counts what its fold keeps; then under a pool and a share floor of 5/3 of
//! that, the list 0.6 of it: answered whole, its meter's peak what it keeps
//! and not half as much again. Each run asserts its road. The result as a
//! session holds it is `engram-bolt`'s test of the same name's twin
//! (`a_collect_of_most_of_its_share_is_answered_to_the_end`).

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

const LEAVES: i64 = 70_000;
const DOCS: i64 = 154;
const TEXT: usize = 64 * 1024;
const MIB: u64 = 1 << 20;

/// The pipeline's fold: one hub, one list of every leaf's value.
const ON_PIPELINE: &str = "MATCH (hub:Hub)-[:R]->(l:Leaf) RETURN hub.id AS h, collect(l.v) AS vs";
/// The batch walk's own fold, a computed key over one label: one group, one
/// list of every text.
const ON_BATCH: &str = "MATCH (d:Doc) WHERE d.i >= 0 WITH d.i % 1 AS g, collect(d.t) AS ts RETURN g, ts";

/// Counted as the pipeline's fold begins, so a run refused in it shows it.
const PIPELINE: &str = "interp.pipeline aggregate native-key group-by";
/// Counted as the batch walk's scan begins, before its fold.
const SCANS: &str = "interp.columnar aggregate scans";
const CACHED: &str = "interp.columnar aggregate folded over cached columns";

/// b0's roads: what each counts its fold kept (`UNCHARGED_KEPT`).
const BATCH_ROAD: usize = 0;
const PIPELINE_ROAD: usize = 1;

fn ddl(g: &Graph, q: &str, params: BTreeMap<String, Value>) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, params).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
}

/// One hub with 70,000 leaves; 154 Docs of a 64 KiB text.
fn world() -> Graph {
    let g = Graph::new(Store::new(), Realm(2_627), Namespace(1));
    ddl(&g, "CREATE (:Hub {id: 0})", BTreeMap::new());
    ddl(
        &g,
        &format!("MATCH (hub:Hub) UNWIND range(0, {}) AS k CREATE (hub)-[:R]->(:Leaf {{v: k}})", LEAVES - 1),
        BTreeMap::new(),
    );
    let mut params = BTreeMap::new();
    params.insert("t".to_string(), Value::Str("x".repeat(TEXT)));
    ddl(&g, &format!("UNWIND range(1, {DOCS}) AS i CREATE (:Doc {{i: i, t: $t}})"), params);
    g.set_columnar_scans(true);
    g
}

/// A ceiling, and a pool with a share floor of its size, for a run, put back
/// as it drops. A pool of 0 bounds nothing, and leaves the floor as it was.
struct Governed(u64, u64, u64);

impl Governed {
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

/// One run under a ceiling and `pool` (0: none): its rows or its error, its
/// trace counters, its meter's peak, and what b0 counted its fold kept on
/// `road`.
struct Ran {
    rows: Rows,
    counters: BTreeMap<String, u64>,
    peak: u64,
    counted: u64,
}

fn once(g: &Graph, q: &str, road: usize, pool: u64) -> Ran {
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

/// The one row's list, by its length.
fn listed(rows: &[Vec<Value>]) -> usize {
    match rows {
        [row] => match row.as_slice() {
            [_, Value::List(vs)] => vs.len(),
            other => panic!("a row of a key and a list, got {other:?}"),
        },
        other => panic!("one row, got {}", other.len()),
    }
}

/// Run `q` warm, then under a pool of 5/3 of what its fold keeps: answered
/// whole, `n` values, charged once.
fn charged_once(g: &Graph, q: &str, road: usize, on_road: impl Fn(&Ran) -> bool, n: usize) {
    let warm = once(g, q, road, 0);
    assert!(on_road(&warm), "the fixture: `{q}` did not take its road: {:?}", warm.counters);
    assert!(warm.rows.is_ok(), "the fixture: `{q}` was not answered with no pool: {:?}", warm.rows);
    assert!(warm.counted > MIB, "the fixture: `{q}`'s fold kept {} bytes, by b0's count", warm.counted);
    let pool = warm.counted * 5 / 3;
    let ran = once(g, q, road, pool);
    assert!(on_road(&ran), "the fixture: `{q}` under its pool did not take its road: {:?}", ran.counters);
    let rows = ran.rows.unwrap_or_else(|e| {
        panic!(
            "a collect of 0.6 of its share was refused under a pool of {pool} bytes, the size of its share: its \
             {} bytes were charged more than once on their way to its answer ({e})",
            ran.counted
        )
    });
    assert_eq!(listed(&rows), n, "`{q}` was answered with less than its list");
    assert!(
        ran.peak + MIB >= ran.counted,
        "the fixture: `{q}`'s fold kept {} bytes and its meter reached {}: the list did not stand on it",
        ran.counted,
        ran.peak
    );
    assert!(
        ran.peak <= ran.counted + ran.counted / 2,
        "`{q}`'s fold kept {} bytes and its meter reached {}: its values were charged again on their way to its \
         answer",
        ran.counted,
        ran.peak
    );
}

/// THE PIPELINE: one hub's 70,000 values, charged once on their way to the
/// answer.
#[test]
fn the_pipelines_collect_of_most_of_its_share_is_charged_once_on_its_way_to_its_answer() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    charged_once(&g, ON_PIPELINE, PIPELINE_ROAD, |r| moved(r, PIPELINE), LEAVES as usize);
}

/// THE BATCH WALK: 154 texts of 64 KiB, charged once on their way to the
/// answer.
#[test]
fn the_batch_walks_collect_of_most_of_its_share_is_charged_once_on_its_way_to_its_answer() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    charged_once(&g, ON_BATCH, BATCH_ROAD, |r| moved(r, SCANS) && !moved(r, CACHED), DOCS as usize);
}
