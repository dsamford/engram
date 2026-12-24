#![allow(clippy::disallowed_methods)]
//! An index the memory reclaim let go of that a statement seeks again is
//! built with room the block cache gives up, rather than scanned around at
//! every seek (ledger L-2156).
//!
//! On a loaded server (build 1034) the serial follower — `UNWIND ...
//! MATCH (n:Alder {nodeId, userId}) SET ...` — drained its backlog at
//! 15 to 25 writes a second, then fell to about 0.1 from 17:15:48Z, 50 s
//! after reclaim step #2 let go of the indexes its lookups seek. Builds are
//! held under the low-water mark and declined past it, so each seek scanned,
//! on a network volume at about 1.6 ms a read, while the block cache kept
//! the blocks the index would have spared. A sought index outranks cache
//! blocks: its rebuild, declined for memory alone, now takes its room from
//! the cache, toward the cache's floor, and says so.
//!
//! Here the process's memory is read through the governor's seam as a base
//! the test sets, the block cache's resident bytes and the served graph's
//! range indexes. A partition-wide index a seek built is let go of as the
//! reclaim lets go of one under pressure; memory settles just under the
//! low-water mark, the cache full, where the index's rebuild does not fit;
//! a writer over TLS seeks it. The server is configured as production is.

use std::net::TcpListener;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_cypher::Value;
use engram_graph::{Graph, ReclaimRung};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::counters::MEMORY_RECLAIM_STEPS;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_store::paged::BlockCache;
use engram_test_tls::pki;

const MIB: u64 = 1024 * 1024;
/// The ceiling: 64 MiB, its low-water mark, where builds are held and the
/// reclaim starts, 51.2 MiB.
const CEILING_MB: u64 = 64;
/// The block cache's budget, and the floor a cut never goes under.
const CACHE_BYTES: usize = 16 << 20;
const CACHE_FLOOR: usize = 1 << 20;

static BASE: AtomicU64 = AtomicU64::new(0);
static CACHE: Mutex<Option<Arc<BlockCache>>> = Mutex::new(None);
static GRAPH: Mutex<Option<Arc<Graph>>> = Mutex::new(None);

fn read() -> Option<usize> {
    let cache = CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map_or(0, |c| c.resident_bytes() as u64);
    let indexes = GRAPH
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map_or(0, |g| g.memory_report().range_index_bytes as u64);
    usize::try_from(BASE.load(Relaxed) + cache + indexes).ok()
}

fn reading() -> u64 {
    read().map_or(0, |b| b as u64)
}

fn settle_at(mb: u64) {
    let others = reading().saturating_sub(BASE.load(Relaxed));
    // Half a mebibyte inside the figure: the governor samples whole
    // mebibytes, and a reading set on the boundary crossed it when the block
    // cache gave back a few kilobytes after the settle (6 KB, a block, on
    // the cache that keeps a ghost queue, ledger L-2173), so a step 4 MiB
    // under the reclaim target was sampled 5 MiB under it.
    BASE.store((mb * MIB + MIB / 2).saturating_sub(others), Relaxed);
    within("the governor's sample to read the settled figure", Duration::from_secs(10), || {
        engram_graph::interp::MEMORY_RSS_MB.load(Relaxed) == mb
    });
}

/// The block cache's and the statement pool's figures, said where the
/// fixture finds the cache not filled: what statements' sizings cut of it,
/// and against which pool (ledger L-2534, the image's pre-gate).
fn cut_figures(cache: &BlockCache) -> String {
    use engram_graph::stmt_memory as pool;
    format!(
        "the block cache holds {} bytes of a target of {}; {} cuts at statements' sizings, {} bytes evicted for them; \
         {} bytes granted since the governor's sample, {} bytes borrowed from the cache; the pool {} bytes, the \
         cache's room in it {} bytes, the pool a refusal is ranked by {} bytes; the cut step {} bytes",
        cache.resident_bytes(),
        cache.target_bytes(),
        pool::CACHE_CUTS.load(Relaxed),
        pool::CACHE_CUT_EVICTED_BYTES.load(Relaxed),
        pool::granted_since_sample(),
        pool::BORROWED_FROM_CACHE.load(Relaxed),
        pool::STATEMENT_POOL.load(Relaxed),
        pool::STATEMENT_POOL_CACHE_ROOM.load(Relaxed),
        pool::REFUSAL_POOL.load(Relaxed),
        pool::CACHE_CUT_STEP.load(Relaxed)
    )
}

fn within(what: &str, limit: Duration, done: impl Fn() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < limit, "{what}: not within {limit:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A SOUGHT INDEX LET GO OF IS BUILT AGAIN WITH THE BLOCK CACHE'S ROOM. Just
/// under the low-water mark, the cache full, a partition-wide index the
/// reclaim let go of does not fit to be built again; a writer's seek of it
/// builds it all the same, its room taken from the block cache's target, and
/// counted; its next seek is served by the index. Without the cache's room,
/// each seek scanned the label.
#[test]
fn a_writers_seek_of_an_index_let_go_of_builds_it_with_the_cache_cut_rather_than_scanning() {
    let dir = std::env::temp_dir().join(format!("engram-sought-cache-room-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the paged directory");
    let (store, cache) = Store::open_paged_dir(&dir, CACHE_BYTES).expect("open paged");
    {
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        let mut params = std::collections::BTreeMap::new();
        params.insert("s".to_string(), Value::Str("d".repeat(4 << 10)));
        for (src, params) in [
            ("UNWIND range(1, 5000) AS i CREATE (:Doc {k: i, s: $s})", params.clone()),
            ("UNWIND range(1, 60000) AS i CREATE (:Hop {u: 'user-' + toString(i)})", Default::default()),
        ] {
            let stmt = engram_cypher::parse_any(src).expect("parse");
            engram_graph::run_stmt(&g, &stmt, params).unwrap_or_else(|e| panic!("{src}: {e}"));
        }
    }
    store.seal();
    store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
    cache.set_floor_bytes_for_test(CACHE_FLOOR);
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&cache));
    BASE.store(10 * MIB, Relaxed);
    let mut cfg = ServerConfig {
        security: Some(Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        workers: 2,
        maintenance_tick: Duration::from_millis(250),
        paged_dir: Some(dir.clone()),
        paged_spill_cache: Some(Arc::clone(&cache)),
        warm_caches: false,
        ..ServerConfig::default()
    };
    engram_server::govern_memory_reading(&mut cfg, Some(CEILING_MB * MIB), read);
    assert!(!cfg.memory_ceiling_unenforced && !cfg.memory_ceiling_off, "the ceiling is governed");
    let served = store.clone();
    let host = Host::start(
        move || (served, Realm(1), Namespace(1)),
        cfg,
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    let g = host
        .graphs()
        .into_iter()
        .find(|g| g.coordinate() == (Realm(1), Namespace(1)))
        .expect("the served graph");
    *GRAPH.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&g));
    let mut c = engram_test_tls::connect(addr).expect("connect");
    // The follower's shape: a node found by its key in the pattern's map,
    // which a seek takes to the property's index.
    let seek = "MATCH (h:Hop {u: 'user-77'}) SET h.seen = true RETURN count(h)";
    assert_eq!(c.run(seek).expect("the first seek"), 1, "the fixture: the writer's seek finds its node");
    within("the partition-wide index the seek built", Duration::from_secs(30), || {
        g.memory_report().range_indexes > 0
    });
    let index = g.memory_report().range_index_bytes as u64;
    c.query("MATCH (d:Doc) RETURN sum(size(d.s))").expect("a read that fills the block cache");
    let filled = cache.resident_bytes() as u64;
    assert!(filled >= 12 * MIB, "the fixture: the block cache holds {filled} bytes: {}", cut_figures(&cache));

    // Let go of as the reclaim lets go of one under pressure: cold and of
    // any size.
    let (small, hot) = (
        engram_graph::RECLAIM_SMALL_FLOOR.swap(0, Relaxed),
        engram_graph::RECLAIM_HOT_EPOCHS.swap(0, Relaxed),
    );
    // The reclaim leaves an index a build holds or a reader has in hand, as
    // it must, and a served graph's own passes hold one for a moment: asked
    // again, for a bounded time, until it has gone, as the server's own
    // reclaim asks again at its next step (ledger L-2277, as L-2267).
    let asked = Instant::now();
    let mut gone = g.reclaim(ReclaimRung::UndeclaredIndexes, index).structures;
    while (gone == 0 || g.memory_report().range_indexes > 0) && asked.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(2));
        gone += g.reclaim(ReclaimRung::UndeclaredIndexes, index).structures;
    }
    assert!(
        gone > 0 && g.memory_report().range_indexes == 0,
        "the fixture: the index let go of ({gone} structure(s) let go of over {:?})",
        asked.elapsed()
    );
    // Just under the low-water mark, the cache full and no step taken: the
    // rebuild does not fit beside what the process holds.
    settle_at(50);
    let steps = MEMORY_RECLAIM_STEPS.load(Relaxed);
    let target = cache.target_bytes() as u64;
    let given = engram_graph::counters::BUILDS_GIVEN_ROOM_BY_THE_BLOCK_CACHE.load(Relaxed);
    assert_eq!(c.run(seek).expect("the seek of the index let go of"), 1, "the writer's seek answers");
    let rebuilt = g.memory_report().range_indexes > 0;
    let cut_to = cache.target_bytes() as u64;
    let given = engram_graph::counters::BUILDS_GIVEN_ROOM_BY_THE_BLOCK_CACHE.load(Relaxed) - given;
    let stepped = MEMORY_RECLAIM_STEPS.load(Relaxed) - steps;

    engram_graph::RECLAIM_SMALL_FLOOR.store(small, Relaxed);
    engram_graph::RECLAIM_HOT_EPOCHS.store(hot, Relaxed);
    BASE.store(0, Relaxed);
    *GRAPH.lock().unwrap_or_else(|e| e.into_inner()) = None;
    drop(c);
    drop(g);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(stepped, 0, "the fixture: a reclaim step was taken, which would have cut the cache itself");
    assert!(
        rebuilt,
        "the writer's seek of an index the reclaim let go of was answered by a scan: its rebuild, {index} bytes, was \
         declined just under the low-water mark beside a full block cache of {filled} bytes"
    );
    assert!(cut_to < target, "the block cache's target stayed at {target} bytes: the rebuild's room came from elsewhere");
    assert!(cut_to >= CACHE_FLOOR as u64, "the block cache's target was cut under its floor, to {cut_to} bytes");
    assert_eq!(given, 1, "the rebuild given the block cache's room was not counted");
}
