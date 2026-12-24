//! A declared index left stale past its log's reach is rebuilt on its own
//! bytes near the low-water mark (ledger L-1987). Once a write moved more of
//! its property than its change log keeps, no catch-up could reach the
//! snapshot its slot held: the rebuild was judged at the ceiling with the
//! stale copy still counted in the process's memory, so near the mark it was
//! declined at every look, the stale copy stayed published and attributed
//! serving nothing, and every seek over it scanned its label. The stale copy
//! no statement holds is retracted before the build reserves, its bytes
//! counted as room.

#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::interp::{
    MEMORY_CACHE_ROOM_MB, MEMORY_LOW_WATER_PCT, MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB,
};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Rows of the label: a build over them reserves about fifteen mebibytes,
/// far past a small build's mebibyte under a 4 GiB ceiling.
const ROWS: i64 = 100_000;
/// What a range build reserves a row (`build_budget::RANGE_BUILD_BYTES_PER_ROW`):
/// an entry of 56 bytes twice, and 48 more.
const BYTES_PER_ROW: u64 = 2 * 56 + 48;
const MIB: u64 = 1 << 20;

const RETRACTED: &str = "graph.a stale range index alone in its slot was retracted before its rebuild";

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

#[test]
fn a_declared_index_stale_past_its_logs_reach_is_rebuilt_near_the_mark_and_not_held_stale() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let ddl = parse_any("CREATE INDEX l_k FOR (n:L) ON (n.k)").expect("parse");
    run_stmt(&g, &ddl, BTreeMap::new()).expect("declare the index");
    rows(&g, &format!("UNWIND range(1, {ROWS}) AS i CREATE (:L {{k: i}})"));
    let seek = "MATCH (n:L {k: 70000}) RETURN n.k";
    assert_eq!(rows(&g, seek), vec![vec![Value::Int(70_000)]]);
    let report = g.memory_report();
    assert_eq!(report.range_indexes, 1, "the fixture: the declared index is built");
    let stale = report.range_index_bytes as u64;
    let bytes = ROWS as u64 * BYTES_PER_ROW;
    assert!(stale >= 4 * MIB, "the fixture: an index of {stale} bytes is too small to place the line by");
    // More writes of `k` than its log keeps (16,384): no catch-up reaches
    // the index any more.
    rows(&g, "MATCH (n:L) WHERE n.k <= 20000 SET n.k = n.k + 1000000");
    // Memory half the stale index short of the build's room at the low-water
    // mark of a 4 GiB ceiling (less a mebibyte's rounding): declined while
    // the stale copy is counted as held, admitted once its bytes are room.
    let ceiling_mb = 4 * 1024;
    let limit = ceiling_mb * MIB * MEMORY_LOW_WATER_PCT / 100;
    let held_mb = (limit - bytes + stale / 2) / MIB;
    let was = (
        MEMORY_MAX_MB.load(Relaxed),
        MEMORY_RSS_MB.load(Relaxed),
        MEMORY_CACHE_ROOM_MB.load(Relaxed),
        MEMORY_PUBLISHED_SINCE_SAMPLE.load(Relaxed),
    );
    MEMORY_MAX_MB.store(ceiling_mb, Relaxed);
    MEMORY_RSS_MB.store(held_mb, Relaxed);
    MEMORY_CACHE_ROOM_MB.store(0, Relaxed);
    MEMORY_PUBLISHED_SINCE_SAMPLE.store(0, Relaxed);
    let (got, trace) = engram_observe::with_trace(|| rows(&g, seek));
    MEMORY_MAX_MB.store(was.0, Relaxed);
    MEMORY_RSS_MB.store(was.1, Relaxed);
    MEMORY_CACHE_ROOM_MB.store(was.2, Relaxed);
    MEMORY_PUBLISHED_SINCE_SAMPLE.store(was.3, Relaxed);
    assert_eq!(got, vec![vec![Value::Int(70_000)]], "the answer");
    let c = trace.counters();
    let count = |k: &str| c.get(k).copied().unwrap_or(0);
    assert_eq!(count(RETRACTED), 1, "the stale index was not retracted: {c:#?}");
    assert_eq!(count("graph.range index builds"), 1, "the stale index was not rebuilt: {c:#?}");
    let report = g.memory_report();
    assert_eq!(report.range_indexes, 1, "one index held after the rebuild, not the stale and the new");
}
