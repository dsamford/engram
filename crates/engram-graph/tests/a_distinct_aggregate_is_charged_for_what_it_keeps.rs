//! An aggregate with DISTINCT is charged to its statement's memory for what
//! it keeps, as it keeps it (ledger L-2624).
//!
//! It was charged a whole value for every value it was given, though its set
//! keeps a value only the first time, and a node or a relationship as its id:
//! `count(DISTINCT x)` over ten million rows of ten values was charged about
//! 720 MB and held almost nothing, and a statement past its share could be
//! refused for memory it never held. A value new to the set is now charged at
//! the size the set keeps it, and a `collect(DISTINCT ...)`'s new value whole
//! as well, since its list keeps a copy.
//!
//! Each statement is measured against the same statement with a `min` or a
//! `max` in place of each DISTINCT aggregate, which keeps one value and
//! nothing of the rest: what the meter peaks at past that is what the
//! DISTINCT sets were charged. On each road an aggregate is folded on: a row
//! at a time on the statement's thread, on the workers in seed shares, and
//! over a label's cached columns. A few distinct values over 60,000 rows are
//! charged for the few, and the statement is answered inside a pool a value a
//! row would have filled; 60,000 different values are charged for all of
//! them. The answers are the hand-computed ones on every road.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, OnceLock};

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, take_last_statement_peak};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

/// The tests here set the process's memory ceiling and pool; one at a time.
static PROCESS: Mutex<()> = Mutex::new(());

const MIB: u64 = 1 << 20;
const HUBS: i64 = 12;
const PER_HUB: i64 = 5_000;
const ROWS: u64 = (HUBS * PER_HUB) as u64;

/// A fold tells the meter what its kept values hold every 1,024 values: of
/// a fold of all 60,000 rows on one thread, 58 steps of them at least.
const TOLD: u64 = 58 * 1_024;

/// What the DISTINCT sets of a few values each may be charged past the
/// `min` and `max` of the same statement: twelve hubs' sets of ten values,
/// at a kilobyte a value, and room besides. A value a row was 4.3 MB a site.
const FEW: u64 = 256 << 10;

const ON_WORKERS: &str = "interp.stage aggregated its seed shares on the workers";
const ROW_FOLD: &str = "interp.agg groups memoised by their one key node";
const FOLDED: &str = "interp.columnar aggregate folded over cached columns";

/// Where a statement's aggregate is folded.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Road {
    /// A row at a time, on the statement's thread.
    Row,
    /// On four workers, each over its share of the seed label.
    Workers,
    /// Over the label's cached property columns.
    Columns,
}

fn ddl(g: &Graph, q: &str) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}"));
}

/// Twelve hubs in a ring of `LINK`s, each with 5,000 leaves by `R`. A leaf
/// holds its own id and uid, its hub's id `h`, its place `k` under its hub,
/// and of that place: `v`, `k % 10`; `s`, a string of it; `lst`, a list of
/// it; `maybe`, `v` where `v` is even and nothing where it is odd; and
/// `note`, `'a'` on every seventh. Built before any test sets a ceiling, so
/// nothing of it is metered.
fn world() -> &'static Graph {
    static WORLD: OnceLock<Graph> = OnceLock::new();
    WORLD.get_or_init(|| {
        let g = Graph::new(Store::new(), Realm(2_624), Namespace(1));
        ddl(&g, &format!("UNWIND range(0, {}) AS h CREATE (:Hub {{id: h}})", HUBS - 1));
        ddl(&g, &format!("MATCH (a:Hub), (b:Hub) WHERE b.id = (a.id + 1) % {HUBS} CREATE (a)-[:LINK]->(b)"));
        ddl(
            &g,
            &format!(
                "MATCH (hub:Hub) UNWIND range(0, {}) AS k \
                 CREATE (hub)-[:R]->(:Leaf {{id: hub.id * {PER_HUB} + k, uid: 'u' + toString(hub.id * {PER_HUB} + k), \
                 h: hub.id, k: k, v: k % 10, s: 'tag' + toString(k % 10), lst: [k % 10, 1]}})",
                PER_HUB - 1
            ),
        );
        ddl(&g, "MATCH (l:Leaf) WHERE l.v % 2 = 0 SET l.maybe = l.v");
        ddl(&g, "MATCH (l:Leaf) WHERE l.k % 7 = 0 SET l.note = 'a'");
        g
    })
}

/// The process governed as a server governs it, put back when dropped: a
/// ceiling, so each statement is metered, and a pool of `pool` bytes with a
/// share floor of the same, so one statement is refused only past the whole
/// pool (`0`: no pool).
struct Governed(u64, u64, u64);

impl Governed {
    fn with_pool(pool: u64) -> Governed {
        Governed(
            MEMORY_MAX_MB.swap(4_000, Relaxed),
            STATEMENT_POOL.swap(pool, Relaxed),
            STATEMENT_SHARE_FLOOR.swap(pool.max(MIB), Relaxed),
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

fn on(g: &Graph, road: Road) {
    g.set_columnar_scans(road == Road::Columns);
    if road == Road::Workers {
        g.set_exec(Some(Arc::new(TestExec(4))));
        g.set_parallel_min_rows(2);
    } else {
        g.set_exec(None);
    }
}

fn counter(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn took(road: Road, c: &BTreeMap<String, u64>) -> bool {
    match road {
        Road::Row => counter(c, ROW_FOLD) > 0 && counter(c, ON_WORKERS) == 0 && counter(c, FOLDED) == 0,
        Road::Workers => counter(c, ON_WORKERS) > 0,
        Road::Columns => counter(c, FOLDED) == 1,
    }
}

/// What a statement answered, the counters it moved, and the most it was
/// charged.
type Ran = (Result<Vec<Vec<Value>>, String>, BTreeMap<String, u64>, u64);

/// One run of `q`: its rows or its error, its trace counters, and the peak
/// its statement's meter reached.
fn once(g: &Graph, q: &str) -> Ran {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let mut params = BTreeMap::new();
    params.insert("from".to_string(), Value::Int(0));
    let _ = take_last_statement_peak();
    let (rows, t) = engram_observe::with_trace(|| run_stmt(g, &s, params.clone()).map(|r| r.rows).map_err(|e| e.to_string()));
    let peak = take_last_statement_peak();
    (rows, t.counters().clone(), peak)
}

/// `q` on `road`, answered, and its peak: run first unmeasured, so whatever
/// the first read builds or caches is there for the next, then again (up to
/// three times) until it takes its road, as the property-column cache,
/// shared by every graph of the process, may let a column go between runs.
fn measured(g: &Graph, road: Road, q: &str) -> (Vec<Vec<Value>>, u64) {
    on(g, road);
    let _ = once(g, q);
    for _ in 0..3 {
        let (rows, c, peak) = once(g, q);
        let rows = rows.unwrap_or_else(|e| panic!("`{q}` on {road:?}: {e}"));
        if took(road, &c) {
            return (rows, peak);
        }
    }
    panic!("the fixture: `{q}` never took the {road:?} road")
}

/// The statement `q` with `distinct` for its aggregates, and with `plain`:
/// the DISTINCT form's rows on `road`, and what its meter peaked at past the
/// plain form's.
fn charged_past_plain(g: &Graph, road: Road, q: &str, distinct: &str, plain: &str) -> (Vec<Vec<Value>>, u64) {
    let (_, plain_peak) = measured(g, road, &q.replace("{aggs}", plain));
    let (rows, peak) = measured(g, road, &q.replace("{aggs}", distinct));
    (rows, peak.saturating_sub(plain_peak))
}

fn int(n: i64) -> Value {
    Value::Int(n)
}

/// The hubs' rows: each hub's id, then `each`.
fn per_hub(each: &[Value]) -> Vec<Vec<Value>> {
    (0..HUBS).map(|h| std::iter::once(int(h)).chain(each.iter().cloned()).collect()).collect()
}

const BY_HUB: &str = "MATCH (hub:Hub)-[:R]->(l:Leaf) WITH hub, {aggs} RETURN hub.id AS id, a, b, c, d, e ORDER BY id";
const FEW_DISTINCT: &str = "count(DISTINCT l.v) AS a, count(DISTINCT l.s) AS b, count(DISTINCT l.lst) AS c, \
                            count(DISTINCT l.maybe) AS d, size(collect(DISTINCT l.v)) AS e";
const FEW_PLAIN: &str = "min(l.v) AS a, max(l.s) AS b, min(l.k) AS c, max(l.maybe) AS d, max(l.v) AS e";
const OVER_COLUMNS: &str = "MATCH (l:Leaf) WHERE l.id >= $from AND (l.note IS NULL OR l.note IN ['a', 'b']) \
                            RETURN l.h AS id, {aggs} ORDER BY id";

/// A FEW DISTINCT VALUES OVER MANY ROWS ARE CHARGED FOR THE FEW, a row at a
/// time and on the workers: integers, strings, lists, a property NULL on
/// half the rows, and a collect's list, ten values a hub (five not NULL),
/// over 5,000 rows a hub. Charged a value a row, the five sites were 4.3 MB
/// each past the plain folds.
#[test]
fn a_few_distinct_values_over_many_rows_are_charged_for_the_few_a_row_at_a_time_and_on_the_workers() {
    let _held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    let _governed = Governed::with_pool(0);
    let want = per_hub(&[int(10), int(10), int(10), int(5), int(10)]);
    for road in [Road::Row, Road::Workers] {
        let (rows, past) = charged_past_plain(g, road, BY_HUB, FEW_DISTINCT, FEW_PLAIN);
        assert_eq!(rows, want, "{road:?}: the answers");
        assert!(
            past <= FEW,
            "{road:?}: a few distinct values a hub were charged past what its DISTINCT sets keep: {past} bytes past \
             the plain folds"
        );
    }
    on(g, Road::Row);
}

/// THE SAME OVER A LABEL'S CACHED COLUMNS: integers, strings, a property
/// NULL on half the rows, and a collect's list, grouped by the hub each leaf
/// names, folded column-at-a-time.
#[test]
fn a_few_distinct_values_over_many_rows_are_charged_for_the_few_over_cached_columns() {
    let _held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    let _governed = Governed::with_pool(0);
    let distinct = "count(DISTINCT l.v) AS a, count(DISTINCT l.s) AS b, count(DISTINCT l.maybe) AS d, \
                    collect(DISTINCT l.v) AS e";
    let plain = "min(l.v) AS a, max(l.s) AS b, max(l.maybe) AS d, max(l.v) AS e";
    let (rows, past) = charged_past_plain(g, Road::Columns, OVER_COLUMNS, distinct, plain);
    assert_eq!(rows.len(), HUBS as usize, "the answers: {rows:?}");
    for (h, row) in rows.iter().enumerate() {
        let Value::List(collected) = &row[4] else {
            panic!("hub {h}: its collect is not a list: {row:?}");
        };
        let mut collected: Vec<Value> = collected.iter().cloned().collect();
        collected.sort_by_key(|v| match v {
            Value::Int(n) => *n,
            _ => i64::MAX,
        });
        assert_eq!(row[..4], [int(h as i64), int(10), int(10), int(5)], "hub {h}: the answers");
        assert_eq!(collected, (0..10).map(int).collect::<Vec<_>>(), "hub {h}: its collect");
    }
    assert!(
        past <= FEW,
        "Columns: a few distinct values a hub were charged past what its DISTINCT sets keep: {past} bytes past the \
         plain folds"
    );
    on(g, Road::Row);
}

/// A FEW DISTINCT NODES AND RELATIONSHIPS OVER MANY ROWS ARE CHARGED FOR THE
/// FEW: the twelve hubs, and the twelve links, each of ten groups reads,
/// over 6,000 rows a group. A node or a relationship was charged as its
/// whole value a row; the set keeps its id.
#[test]
fn a_few_distinct_nodes_and_relationships_over_many_rows_are_charged_for_the_few() {
    let _held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    let _governed = Governed::with_pool(0);
    let want: Vec<Vec<Value>> = (0..10).map(|v| vec![int(v), int(HUBS)]).collect();
    for (q, distinct, plain) in [
        (
            "MATCH (hub:Hub)-[:R]->(l:Leaf) WITH l.v AS v, {aggs} RETURN v, n ORDER BY v",
            "count(DISTINCT hub) AS n",
            "min(hub.id) AS n",
        ),
        (
            "MATCH (hub:Hub)-[:R]->(l:Leaf), (hub)-[link:LINK]->(:Hub) WITH l.v AS v, {aggs} RETURN v, n ORDER BY v",
            "count(DISTINCT link) AS n",
            "min(id(link)) AS n",
        ),
    ] {
        let (rows, past) = charged_past_plain(g, Road::Row, q, distinct, plain);
        assert_eq!(rows, want, "`{q}`: the answers");
        assert!(
            past <= FEW,
            "`{distinct}`: a few distinct values a group were charged past what its DISTINCT sets keep: {past} bytes \
             past the plain fold"
        );
    }
}

/// A FEW DISTINCT VALUES OVER MANY ROWS ARE ANSWERED INSIDE A POOL A VALUE A
/// ROW WOULD HAVE FILLED, on each road: a pool 2 MiB past what the plain
/// folds of the same statement peaked at, where a value a row was 4.3 MB a
/// site.
#[test]
fn a_few_distinct_values_over_many_rows_are_answered_inside_a_small_pool_on_each_road() {
    let _held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    for (road, q, distinct, plain) in [
        (Road::Row, BY_HUB, FEW_DISTINCT, FEW_PLAIN),
        (Road::Workers, BY_HUB, FEW_DISTINCT, FEW_PLAIN),
        (
            Road::Columns,
            OVER_COLUMNS,
            "count(DISTINCT l.v) AS a, count(DISTINCT l.s) AS b, count(DISTINCT l.maybe) AS d",
            "min(l.v) AS a, max(l.s) AS b, max(l.maybe) AS d",
        ),
    ] {
        let plain_peak = {
            let _governed = Governed::with_pool(0);
            measured(g, road, &q.replace("{aggs}", plain)).1
        };
        let pool = plain_peak + 2 * MIB;
        let _governed = Governed::with_pool(pool);
        on(g, road);
        let (rows, _, peak) = once(g, &q.replace("{aggs}", distinct));
        assert!(
            rows.is_ok(),
            "{road:?}: a few distinct values were refused inside a pool of {pool} bytes, the plain folds peaking at \
             {plain_peak} and the DISTINCT ones at {peak}: {rows:?}"
        );
    }
    on(g, Road::Row);
}

/// ALL VALUES DIFFERENT, THE CHARGE IS NOT UNDER WHAT THE SET KEEPS, a row
/// at a time: 60,000 integers, strings, nodes and relationships, each kept
/// as at least its key's vector or its id, and a collect's values whole as
/// well.
#[test]
fn all_values_different_are_charged_for_all_they_keep_a_row_at_a_time() {
    let _held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    let _governed = Governed::with_pool(0);
    let key = std::mem::size_of::<Vec<u8>>() as u64;
    let id = std::mem::size_of::<u64>() as u64;
    let value = std::mem::size_of::<Value>() as u64;
    let want = per_hub(&[int(PER_HUB)]);
    let by_hub = "MATCH (hub:Hub)-[:R]->(l:Leaf) WITH hub, {aggs} RETURN hub.id AS id, n ORDER BY id";
    for (q, distinct, plain, each) in [
        (by_hub, "count(DISTINCT l.id) AS n", "max(l.id) AS n", key),
        (by_hub, "count(DISTINCT l.uid) AS n", "max(l.uid) AS n", key),
        (by_hub, "count(DISTINCT l) AS n", "max(id(l)) AS n", id),
        (
            "MATCH (hub:Hub)-[r:R]->(:Leaf) WITH hub, {aggs} RETURN hub.id AS id, n ORDER BY id",
            "count(DISTINCT r) AS n",
            "max(id(r)) AS n",
            id,
        ),
        (by_hub, "size(collect(DISTINCT l.id)) AS n", "max(l.id) AS n", key + value),
    ] {
        let (rows, past) = charged_past_plain(g, Road::Row, q, distinct, plain);
        assert_eq!(rows, want, "`{distinct}`: the answers");
        assert!(
            past >= TOLD * each,
            "`{distinct}`: {ROWS} different values were charged under what its DISTINCT set keeps: {past} bytes past \
             the plain fold, under {} for {TOLD} values told",
            TOLD * each
        );
    }
}

/// ALL VALUES DIFFERENT, THE CHARGE IS NOT UNDER WHAT THE SETS KEEP, on the
/// workers and over cached columns: 60,000 integers, each kept as at least
/// its key's vector.
#[test]
fn all_values_different_are_charged_for_all_they_keep_on_the_workers_and_over_cached_columns() {
    let _held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    let _governed = Governed::with_pool(0);
    let key = std::mem::size_of::<Vec<u8>>() as u64;
    // A share a hub, each of its own partial, each telling its meter every
    // 1,024 values: all of them are held until the merge, each short by at
    // most 1,023 values of its share.
    let workers_told = (ROWS - HUBS as u64 * 1_023) * key;
    let (rows, past) = charged_past_plain(
        g,
        Road::Workers,
        "MATCH (hub:Hub)-[:R]->(l:Leaf) WITH hub, {aggs} RETURN hub.id AS id, n ORDER BY id",
        "count(DISTINCT l.id) AS n",
        "max(l.id) AS n",
    );
    assert_eq!(rows, per_hub(&[int(PER_HUB)]), "Workers: the answers");
    assert!(
        past >= workers_told,
        "Workers: {ROWS} different values were charged under what their DISTINCT sets keep: {past} bytes past the \
         plain fold, under {workers_told}"
    );
    let (rows, past) = charged_past_plain(g, Road::Columns, OVER_COLUMNS, "count(DISTINCT l.id) AS n", "max(l.id) AS n");
    assert_eq!(rows, per_hub(&[int(PER_HUB)]), "Columns: the answers");
    assert!(
        past >= TOLD * key,
        "Columns: {ROWS} different values were charged under what its DISTINCT set keeps: {past} bytes past the \
         plain fold, under {}",
        TOLD * key
    );
    on(g, Road::Row);
}
