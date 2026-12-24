#![allow(clippy::disallowed_methods)]
//! An index the memory reclaim let go of that a statement seeks again is
//! built with room the block cache gives up past the low-water mark too
//! (ledger L-2156, the review of its test).
//!
//! The server's test of L-2156 settles memory just under the low-water mark,
//! where the reclaim takes no step of its own. A loaded server's follower met the
//! case past the mark, after a reclaim step had let go of the indexes its
//! lookups seek: there the rebuild's shortfall holds the overage past the
//! mark as well as the index, and the cache has more to give. A server past
//! the mark steps on its own reclaim, which cuts the cache itself, so the
//! case is held here, in the engine, with no reclaim at work: the process's
//! memory sampled past the mark, the paged store's block cache full and
//! registered as the server registers it, and a statement seeking an
//! undeclared index the reclaim let go of.
//!
//! The ceiling, the sampled memory and the registered cache are the
//! process's, so the test sets them and puts them back.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::{MEMORY_CACHE_ROOM_MB, MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_graph::{Graph, RECLAIM_HOT_EPOCHS, RECLAIM_SMALL_FLOOR, ReclaimRung, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MIB: u64 = 1024 * 1024;

/// The ceiling: 64 MiB, its low-water mark 51.2 MiB and its high-water mark
/// 57.6 MiB.
const CEILING_MB: u64 = 64;

/// What the process is sampled at: past the low-water mark, under the
/// high-water mark.
const PAST_THE_MARK_MB: u64 = 52;

/// The block cache's budget, and the floor a cut never goes under.
const CACHE_BYTES: usize = 16 << 20;
const CACHE_FLOOR: usize = 1 << 20;

fn run(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// A SOUGHT INDEX LET GO OF PAST THE LOW-WATER MARK IS BUILT WITH THE BLOCK
/// CACHE'S ROOM. Past the low-water mark, the cache full, a partition-wide
/// index the reclaim let go of does not fit to be built again, by the
/// overage and its own bytes; a statement's seek of it builds it all the
/// same, its room taken from the cache's target, never under the cache's
/// floor, and counted. Without the cache's room each seek scanned its
/// label.
#[test]
fn a_seek_of_an_index_let_go_of_past_the_low_water_mark_builds_it_with_the_cache_cut() {
    let dir = std::env::temp_dir().join(format!("engram-sought-past-the-mark-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the paged directory");
    let (store, cache) = Store::open_paged_dir(&dir, CACHE_BYTES).expect("open paged");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let mut params = BTreeMap::new();
    params.insert("s".to_string(), Value::Str("d".repeat(4 << 10)));
    run(&g, "UNWIND range(1, 5000) AS i CREATE (:Doc {k: i, s: $s})", params);
    run(&g, "UNWIND range(1, 5000) AS i CREATE (:Hop {u: 'user-' + toString(i)})", BTreeMap::new());
    store.seal();
    store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
    cache.set_floor_bytes_for_test(CACHE_FLOOR);

    // The undeclared index a seek builds, then the cache filled by a read.
    let seek = "MATCH (h:Hop) WHERE h.u = 'user-77' RETURN count(h)";
    assert_eq!(run(&g, seek, BTreeMap::new()), vec![vec![Value::Int(1)]], "the fixture: the seek finds its node");
    assert!(g.memory_report().range_indexes > 0, "the fixture: the seek built its index");
    let index = g.memory_report().range_index_bytes as u64;
    run(&g, "MATCH (d:Doc) RETURN sum(size(d.s))", BTreeMap::new());
    let filled = cache.resident_bytes() as u64;
    // More than the rebuild needs of it, above its floor: the overage past
    // the mark, under a mebibyte, and the index's estimate over the graph's
    // 10,000 nodes, about 1.6 MB.
    assert!(filled >= 3 * MIB, "the fixture: the block cache holds {filled} bytes");

    // Let go of as the reclaim lets go of one under pressure: cold, of any
    // size.
    let (small, hot) = (RECLAIM_SMALL_FLOOR.swap(0, Relaxed), RECLAIM_HOT_EPOCHS.swap(0, Relaxed));
    let gone = g.reclaim(ReclaimRung::UndeclaredIndexes, index);
    assert!(gone.structures > 0 && g.memory_report().range_indexes == 0, "the fixture: the index let go of");

    // Past the low-water mark, the cache full and registered as a governed
    // server registers its paged store's.
    let was = (
        MEMORY_MAX_MB.swap(CEILING_MB, Relaxed),
        MEMORY_RSS_MB.swap(PAST_THE_MARK_MB, Relaxed),
        MEMORY_CACHE_ROOM_MB.swap(0, Relaxed),
        MEMORY_PUBLISHED_SINCE_SAMPLE.swap(0, Relaxed),
    );
    engram_graph::build_budget::set_block_cache(Some(&cache));
    let target = cache.target_bytes() as u64;
    let given = engram_graph::counters::BUILDS_GIVEN_ROOM_BY_THE_BLOCK_CACHE.load(Relaxed);
    let answer = run(&g, seek, BTreeMap::new());
    let rebuilt = g.memory_report().range_indexes > 0;
    let cut_to = cache.target_bytes() as u64;
    let given = engram_graph::counters::BUILDS_GIVEN_ROOM_BY_THE_BLOCK_CACHE.load(Relaxed) - given;
    engram_graph::build_budget::set_block_cache(None);
    MEMORY_MAX_MB.store(was.0, Relaxed);
    MEMORY_RSS_MB.store(was.1, Relaxed);
    MEMORY_CACHE_ROOM_MB.store(was.2, Relaxed);
    MEMORY_PUBLISHED_SINCE_SAMPLE.store(was.3, Relaxed);
    RECLAIM_SMALL_FLOOR.store(small, Relaxed);
    RECLAIM_HOT_EPOCHS.store(hot, Relaxed);
    drop(g);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(answer, vec![vec![Value::Int(1)]], "the seek's answer");
    assert!(
        rebuilt,
        "a statement's seek of an index the reclaim let go of was answered by a scan past the low-water mark: its \
         rebuild, {index} bytes, was declined beside a full block cache of {filled} bytes"
    );
    assert!(cut_to < target, "the block cache's target stayed at {target} bytes: the rebuild's room came from elsewhere");
    assert!(cut_to >= CACHE_FLOOR as u64, "the block cache's target was cut under its floor, to {cut_to} bytes");
    assert_eq!(given, 1, "the rebuild given the block cache's room was not counted");
}
