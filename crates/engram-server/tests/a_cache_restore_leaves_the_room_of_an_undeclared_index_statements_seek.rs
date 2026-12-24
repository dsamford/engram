#![allow(clippy::disallowed_methods)]
//! The block cache's restore leaves the room of an undeclared index the
//! reclaim let go of that statements still seek (ledger L-2155).
//!
//! On a loaded server (build 1034, 17:14:58Z) reclaim step #2 let go of
//! 511 MB of undeclared indexes — the partition-wide range indexes over
//! `.name`, `.startedAt`, `.createdAt`, `.type`, `.userId` and others — that
//! the replay's writer went on seeking; the restore then raised the cache's
//! target from 5,299 to 8,191 MB within about four minutes, and steps #3 and
//! #4 shed adjacency tables again. The restore left out the room of the
//! declared indexes and adjacency tables let go of and sought (batch 3p, E1;
//! ledger L-2133), not that of undeclared ones.
//!
//! Here the process's memory is read through the governor's seam as a base
//! the test sets, the block cache's resident bytes and the served graph's
//! range indexes. A step past the reclaim line cuts the cache to its floor
//! and lets go of a partition-wide index; a statement over TLS seeks it past
//! the low-water mark, where it is not built again; then memory settles
//! under the restore line with less room under the reclaim target than the
//! index held. The restore must leave that room. The server is configured
//! as production is: TLS, a ceiling governed, no development profile.

use std::net::TcpListener;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::counters::MEMORY_RECLAIM_STEPS;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_store::paged::BlockCache;
use engram_test_tls::pki;

const MIB: u64 = 1024 * 1024;
/// The ceiling: 64 MiB. Its restore line is 44.8 MiB, its reclaim target
/// 48 MiB, its reclaim line (the low-water mark) 51.2 MiB and its high-water
/// mark 57.6 MiB.
const CEILING_MB: u64 = 64;
/// The block cache's budget, and the floor a step cuts its target to.
const CACHE_BYTES: usize = 8 << 20;
const CACHE_FLOOR: usize = 1 << 20;

/// The process's memory as the governor's reader sums it: a base the test
/// sets, the block cache's resident bytes, and the served graph's range
/// indexes.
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

/// Set the base so the reader reads `mb` MiB now, and wait until the
/// governor's sample reads it.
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

/// A RESTORE OF THE BLOCK CACHE LEAVES THE ROOM OF AN UNDECLARED INDEX
/// STATEMENTS STILL SEEK. A step cuts the cache to its floor and lets go of
/// a partition-wide index; a statement seeks it past the low-water mark, so
/// it is not built and counts as sought; memory settles under the restore
/// line with less room under the reclaim target than the index held. Over
/// ten seconds of restores the cache's target stays at its floor: it climbed
/// into that room before.
#[test]
fn a_cache_restore_leaves_the_room_of_an_undeclared_index_statements_seek() {
    let dir = std::env::temp_dir().join(format!("engram-undeclared-room-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the paged directory");
    let (store, cache) = Store::open_paged_dir(&dir, CACHE_BYTES).expect("open paged");
    {
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        let mut params = std::collections::BTreeMap::new();
        params.insert("s".to_string(), Value::Str("d".repeat(4 << 10)));
        for (src, params) in [
            ("UNWIND range(1, 3000) AS i CREATE (:Doc {k: i, s: $s})", params.clone()),
            // 68,000: the index over `u` holds about 4.28 MB (63 bytes an entry, the
            // body in it: ledger L-2392), more than the 4 MiB left under the
            // reclaim target below.
            ("UNWIND range(1, 68000) AS i CREATE (:Hop {u: 'user-' + toString(i)})", Default::default()),
        ] {
            let stmt = engram_cypher::parse_any(src).expect("parse");
            engram_graph::run_stmt(&g, &stmt, params).unwrap_or_else(|e| panic!("{src}: {e}"));
        }
    }
    store.seal();
    store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
    cache.set_floor_bytes_for_test(CACHE_FLOOR);
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&cache));
    BASE.store(20 * MIB, Relaxed);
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
    // The undeclared seek builds the partition-wide index over `u`.
    let seek = "MATCH (h:Hop) WHERE h.u = 'user-77' RETURN count(h)";
    assert_eq!(c.run(seek).expect("the first seek"), 1, "the fixture: the seek answers one row");
    within("the partition-wide index the seek built", Duration::from_secs(30), || {
        g.memory_report().range_indexes > 0
    });
    let index = g.memory_report().range_index_bytes as u64;
    assert!(
        (2 * MIB..=10 * MIB).contains(&index),
        "the fixture: the partition-wide index holds {index} bytes, not 2 to 10 MiB"
    );
    c.query("MATCH (d:Doc) RETURN sum(size(d.s))").expect("a read that fills the block cache");
    let filled = cache.resident_bytes() as u64;
    assert!(filled > 4 * MIB, "the fixture: the block cache holds {filled} bytes: {}", cut_figures(&cache));

    let (small, hot) = (
        engram_graph::RECLAIM_SMALL_FLOOR.swap(0, Relaxed),
        engram_graph::RECLAIM_HOT_EPOCHS.swap(0, Relaxed),
    );
    // A step that needs more than the cache can give back above its floor:
    // the cache cut to it, and the index let go of.
    let cuttable = filled.saturating_sub(CACHE_FLOOR as u64);
    let before = MEMORY_RECLAIM_STEPS.load(Relaxed);
    settle_at((48 * MIB + cuttable + MIB).div_ceil(MIB).min(57));
    // A step leaves an index a build holds or a reader has in hand, as it must,
    // and a served graph's own passes hold one for a moment: such a step covers
    // its need from the next structures, and none follows it. Asked again past
    // a step that left it, for the same bounded time, until it has gone, as
    // the server's own reclaim asks again at its next step (ledger L-2277).
    within("the step to let go of the undeclared index", Duration::from_secs(20), || {
        if MEMORY_RECLAIM_STEPS.load(Relaxed) > before && g.memory_report().range_indexes > 0 {
            g.reclaim(engram_graph::ReclaimRung::UndeclaredIndexes, index);
        }
        g.memory_report().range_indexes == 0
    });
    within("the step to cut the block cache to its floor", Duration::from_secs(20), || {
        cache.target_bytes() <= CACHE_FLOOR
    });
    // Past the low-water mark, the statement's seek scans: the index is not
    // built, and what it held is counted as sought.
    settle_at(53);
    let sought_before = engram_graph::undeclared_sought_let_go_bytes();
    assert_eq!(c.run(seek).expect("the seek past the low-water mark"), 1, "the seek past the low-water mark");
    std::thread::sleep(Duration::from_secs(2));
    let sought = engram_graph::undeclared_sought_let_go_bytes().saturating_sub(sought_before);
    let rebuilt_past = g.memory_report().range_indexes > 0;

    // Under the restore line, with 4 MiB under the reclaim target: less than
    // the index the statements still seek. The restore waits thirty seconds
    // after the last step, and five more at the line.
    settle_at(44);
    let steps = MEMORY_RECLAIM_STEPS.load(Relaxed);
    within("the steps to stop under the restore line", Duration::from_secs(10), || {
        std::thread::sleep(Duration::from_millis(1500));
        MEMORY_RECLAIM_STEPS.load(Relaxed) == steps
    });
    std::thread::sleep(Duration::from_secs(36));
    let mut highest = cache.target_bytes() as u64;
    let watched = Instant::now();
    while watched.elapsed() < Duration::from_secs(10) {
        highest = highest.max(cache.target_bytes() as u64);
        std::thread::sleep(Duration::from_millis(100));
    }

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

    assert!(!rebuilt_past, "the fixture: the index was built again past the low-water mark");
    assert!(
        highest <= CACHE_FLOOR as u64,
        "the block cache's restore raised its target to {highest} bytes from its floor of {CACHE_FLOOR}, into the room of \
         an undeclared index statements still seek ({index} bytes when it was let go of), with 4 MiB under the reclaim \
         target"
    );
    assert!(sought >= 2 * MIB, "the index the statement sought counted {sought} bytes as sought");
}
