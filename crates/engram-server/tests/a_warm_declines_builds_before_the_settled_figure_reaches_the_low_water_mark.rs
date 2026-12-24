#![allow(clippy::disallowed_methods)]
//! A warm's builds decline before the figure the process settles at, the
//! block cache counted at its cap, reaches the memory ceiling's low-water
//! mark (ledger L-1975).
//!
//! The build budget judged each build against the governor's last sample
//! and the reservations in flight. The block cache went on filling, after
//! the builds were admitted, with the records the builds read: on the bench
//! pod, at a loaded server's shape, it grew from 5,409 to 8,191 MB over the warm,
//! and the warm settled at 89% of the ceiling, past the 80% mark, with not
//! one build declined. Counted only up to the cache's floor, a cache already
//! past its floor was counted by nothing, and the settled figure was left to
//! the memory reclaim to bring down.
//!
//! Here the same shape is made at small scale, through the governor's own
//! seam: the process's memory is a base the test sets, the block cache's
//! resident bytes and what the graph's range indexes hold. The ceiling holds
//! the cache at its cap and only some of the declared indexes. The warm,
//! whose builds' reads fill the cache, must leave the process under the
//! low-water mark at every sample, with no memory reclaim needed, the
//! indexes that do not fit declined and each named once, and every seek
//! answering alike. The server is configured as production is: TLS, a
//! ceiling governed, no development profile.

use std::net::TcpListener;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_store::paged::BlockCache;
use engram_test_tls::pki;

const MIB: u64 = 1024 * 1024;
/// The ceiling: 400 MiB. Its low-water mark, the line builds are held to,
/// is 320 MiB.
const CEILING_MB: u64 = 400;
const LOW_WATER: u64 = CEILING_MB * MIB * 80 / 100;
/// The block cache's budget, and the floor the memory reclaim would lower
/// it to. The store's records are more than the budget, so the warm's scans
/// pass through the cache's probation queue and leave it nearly empty, and
/// the builds' reads, each block read again while it is held, fill it: the
/// pod's warm, where the cache grew as the builds read records.
const CACHE_BYTES: usize = 24 << 20;
const CACHE_FLOOR: usize = 6 << 20;
/// The labels, each with a declared index over `k`, and the nodes of each: an
/// index holds 1,152,000 bytes (48 an entry, its body in it: ledger L-2392),
/// over the reclaim's 1 MiB small floor.
const LABELS: usize = 12;
const ROWS: i64 = 24_000;
/// Each node's padding, a property no index covers, so the store's records
/// are more than the cache's budget. A block is cached as it lies on disk
/// (ledger L-2391), and unpadded, the three indexes' reads filled the cache
/// to 5,496,786 bytes, under its floor.
const PAD: usize = 160;
/// The room the ceiling leaves for indexes above the base and the cache at
/// its cap.
const INDEX_ROOM: u64 = 5 * MIB;

/// The process's memory, as the governor's reader sums it: a base the test
/// sets, the block cache's resident bytes, and what the watched graphs'
/// range indexes hold.
static BASE: AtomicU64 = AtomicU64::new(0);
static CACHE: Mutex<Option<Arc<BlockCache>>> = Mutex::new(None);
static WATCHED: Mutex<Vec<Weak<Graph>>> = Mutex::new(Vec::new());
/// The most the reader has read since the test last set it to 0, and the
/// most the block cache held at a reading.
static PEAK: AtomicU64 = AtomicU64::new(0);
static PEAK_CACHE: AtomicU64 = AtomicU64::new(0);

/// The governor's reader.
fn read() -> Option<usize> {
    let cache = CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map_or(0, |c| c.resident_bytes() as u64);
    let indexes: u64 = WATCHED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter_map(Weak::upgrade)
        .map(|g| g.memory_report().range_index_bytes as u64)
        .sum();
    let held = BASE.load(Relaxed) + cache + indexes;
    PEAK.fetch_max(held, Ordering::SeqCst);
    PEAK_CACHE.fetch_max(cache, Ordering::SeqCst);
    usize::try_from(held).ok()
}

/// The governor, started through the boot's own seam with this test's
/// reader: the configuration it leaves behind says the ceiling is governed.
fn governed() {
    let mut first = ServerConfig::default();
    engram_server::govern_memory_reading(&mut first, Some(CEILING_MB * MIB), read);
    assert!(!first.memory_ceiling_unenforced && !first.memory_ceiling_off, "the ceiling is governed");
}

/// The paged directory, removed when the test ends, failed or not.
struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new() -> TmpDir {
        let dir = std::env::temp_dir().join(format!("engram-warm-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the paged directory");
        TmpDir(dir)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Every line the log is handed while it is installed.
struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _level: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// THE POD'S WARM, SMALL. Twelve declared indexes, whose builds read the
/// records that fill the block cache to its cap as they go, under a ceiling
/// whose low-water mark holds the base, the cache at its cap and only some
/// of the indexes. Counted to its floor, the cache was counted by nothing
/// once it passed it, and the builds admitted while it was still filling
/// left the process past the low-water mark, for the memory reclaim to
/// bring down. Now each build counts the room the cache will take to its
/// cap: the process stays under the mark at every sample, the reclaim takes
/// no step, the rest are declined, each named once, and their seeks scan
/// and answer alike.
#[test]
fn a_warm_declines_its_builds_before_the_settled_figure_with_the_cache_at_its_cap_reaches_the_low_water_mark() {
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let was = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
    let held_dir = TmpDir::new();
    let dir = held_dir.0.clone();
    let (store, cache) = Store::open_paged_dir(&dir, CACHE_BYTES).expect("open paged");
    cache.set_floor_bytes_for_test(CACHE_FLOOR);
    {
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        let pad = "p".repeat(PAD);
        for l in 0..LABELS {
            for src in [
                format!("UNWIND range(1, {ROWS}) AS i CREATE (:L{l} {{k: i, p: '{pad}'}})"),
                format!("CREATE INDEX l{l}_k FOR (n:L{l}) ON (n.k)"),
            ] {
                let stmt = engram_cypher::parse_any(&src).expect("parse");
                engram_graph::run_stmt(&g, &stmt, Default::default()).unwrap_or_else(|e| panic!("{src}: {e}"));
            }
        }
        store.seal();
        store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
    }
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&cache));
    governed();
    let cfg = ServerConfig {
        security: Some(Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        workers: 2,
        maintenance_tick: Duration::from_millis(250),
        paged_dir: Some(dir.clone()),
        paged_spill_cache: Some(Arc::clone(&cache)),
        // The warm is the test's, on its thread, once the reader watches
        // the graph it builds into.
        warm_caches: false,
        memory_ceiling_off: false,
        memory_ceiling_unenforced: false,
        ..ServerConfig::default()
    };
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
    let g = host
        .graphs()
        .into_iter()
        .find(|g| g.coordinate() == (Realm(1), Namespace(1)))
        .expect("the served graph");
    *WATCHED.lock().unwrap_or_else(|e| e.into_inner()) = vec![Arc::downgrade(&g)];
    // What the pod's warm adopted from its derived sidecar rather than read
    // — adjacency, label memberships, the counts every plan reads — held
    // before the warm: a first warm with room builds everything, and the
    // reclaim's last rung lets go of the declared indexes. Then a cold
    // cache: the second warm's builds' reads are what fill it, as they
    // filled the pod's from 5,409 to 8,191 MB.
    BASE.store(0, Relaxed);
    std::thread::sleep(Duration::from_millis(250));
    let _ = g.warm();
    assert_eq!(g.memory_report().range_indexes, LABELS, "the premise: with room, every declared index is built");
    // One the maintenance thread holds a moment, writing its sidecar, is
    // let go of at the next ask.
    let asked = std::time::Instant::now();
    while g.memory_report().range_indexes > 0 {
        assert!(asked.elapsed() < Duration::from_secs(10), "the premise: every declared index let go of");
        let _ = g.reclaim(engram_graph::ReclaimRung::DeclaredIndexes, u64::MAX);
        std::thread::sleep(Duration::from_millis(20));
    }
    cache.set_floor_bytes_for_test(0);
    let _ = cache.set_target_bytes(0);
    cache.set_floor_bytes_for_test(CACHE_FLOOR);
    let _ = cache.set_target_bytes(CACHE_BYTES);
    assert_eq!(cache.resident_bytes(), 0, "the premise: the cache starts empty");
    // The base: what leaves the low-water mark the cache at its cap and
    // INDEX_ROOM for indexes.
    BASE.store(LOW_WATER - CACHE_BYTES as u64 - INDEX_ROOM, Relaxed);
    // Two samples: the governor and the reclaim have seen the base.
    std::thread::sleep(Duration::from_millis(250));
    let steps = engram_server::counters::MEMORY_RECLAIM_STEPS.load(Relaxed);
    let declined = engram_graph::builds_in_flight().declined;
    PEAK.store(0, Ordering::SeqCst);
    PEAK_CACHE.store(0, Ordering::SeqCst);
    let _ = g.warm();
    // A second for the governor, and the reclaim, to see where it settled.
    std::thread::sleep(Duration::from_secs(1));
    let (peak, peak_cache) = (PEAK.load(Ordering::SeqCst), PEAK_CACHE.load(Ordering::SeqCst));
    let held = g.memory_report();
    let resident = cache.resident_bytes() as u64;
    let said = |held: &engram_graph::MemoryReport| {
        format!(
            "{} of {LABELS} declared indexes held ({} bytes), the cache at {resident} of {CACHE_BYTES} bytes (at most \
             {peak_cache} at a reading), the reading's peak {} MiB against the low-water mark of {} MiB",
            held.range_indexes,
            held.range_index_bytes,
            peak / MIB,
            LOW_WATER / MIB
        )
    };
    assert!(
        peak_cache > CACHE_FLOOR as u64,
        "the premise: the warm's builds filled the cache past its floor: {}",
        said(&held)
    );
    assert!(
        peak < LOW_WATER,
        "the warm took the process to the low-water mark: its builds were judged without the cache they went on \
         filling: {}",
        said(&held)
    );
    assert_eq!(
        engram_server::counters::MEMORY_RECLAIM_STEPS.load(Relaxed),
        steps,
        "the memory reclaim had to bring down what the warm left: {}",
        said(&held)
    );
    // The ledger's figure: what the process settles at once the cache has
    // filled to its cap, beside the indexes the warm built.
    let settled = BASE.load(Relaxed) + CACHE_BYTES as u64 + held.range_index_bytes as u64;
    assert!(
        settled < LOW_WATER,
        "the warm built past what the low-water mark holds beside the cache at its cap ({} MiB settled): {}",
        settled / MIB,
        said(&held)
    );
    assert!(
        held.range_indexes > 0 && held.range_indexes < LABELS,
        "the premise: the ceiling holds some of the declared indexes, not all or none: {}",
        said(&held)
    );
    let not_built = (LABELS - held.range_indexes) as u64;
    assert!(
        engram_graph::builds_in_flight().declined - declined >= not_built,
        "an index the warm did not build was not declined: {}",
        said(&held)
    );
    // Each declined index is named once, and its seeks scan and answer alike.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    let mut c = engram_test_tls::connect(addr).expect("connect");
    for l in 0..LABELS {
        let rows = c.query(&format!("MATCH (n:L{l} {{k: 777}}) RETURN n.k")).expect("a seek");
        assert_eq!(
            rows,
            vec![engram_cypher::Value::List(Arc::new(vec![engram_cypher::Value::Int(777)]))],
            "the seek over :L{l} answered otherwise"
        );
    }
    drop(c);
    engram_observe::log::set_sink(was);
    let said_lines = std::mem::take(&mut *lines.0.lock().unwrap_or_else(|e| e.into_inner()));
    // Named by its tokens or its names, as the view it was declined under
    // could read them: each index at most once, and every one declined.
    let mut named: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for line in &said_lines {
        if let Some(rest) = line.split("did not build the range index over ").nth(1) {
            let index = rest.split(" (decline").next().unwrap_or(rest);
            *named.entry(index).or_default() += 1;
        }
    }
    assert!(named.values().all(|n| *n == 1), "a declined index was named more than once: {named:?}");
    assert_eq!(named.len() as u64, not_built, "each declined declared index is named once: {named:?}, {}", said(&held));
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    WATCHED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    drop(g);
}
