#![allow(clippy::disallowed_methods)]
//! The block cache's restore leaves the room of an adjacency table the
//! reclaim let go of that statements still seek, so the table, rebuilt, is
//! not shed again (ledger L-2133).
//!
//! On a loaded server (2026-11-04, about 05:00 to 05:10Z) each reclaim
//! step shed 500 to 1,100 MB of adjacency tables and declared indexes, the
//! cache's target cut to 2,048 MB was back near 8 GB within three minutes,
//! the next statements rebuilt the tables, and the next step shed them
//! again: the restore raised the cache into the room the reclaim had taken
//! from structures statements went on seeking. The declared indexes' room
//! was left out of the restore first; an adjacency table's was not.
//!
//! Here the process's memory is read through the governor's seam as a base
//! the test sets, the block cache's resident bytes and the served graph's
//! adjacency tables. A step past the reclaim line cuts the cache to its floor
//! and lets go of the table; a traversal seeks it past the low-water mark,
//! where it is not built again and the traversal walks its node's rows; then
//! memory settles under the restore line. The restore must leave the table's
//! room, and the next traversal's rebuild must then fit under the reclaim
//! line, with no step to shed it again. The traversals read the served
//! graph's table under a statement's view of it, as a hop does; the block
//! cache is filled by a statement over the TLS connection. The server is
//! configured as production is: TLS, a ceiling governed, no development
//! profile.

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
/// The block cache's budget, and the floor a step cuts its target to: a
/// restore raises the target by a 64th of the budget a second, 128 KiB.
const CACHE_BYTES: usize = 8 << 20;
const CACHE_FLOOR: usize = 1 << 20;

/// The process's memory as the governor's reader sums it: a base the test
/// sets, the block cache's resident bytes, and the served graph's adjacency
/// tables.
static BASE: AtomicU64 = AtomicU64::new(0);
static CACHE: Mutex<Option<Arc<BlockCache>>> = Mutex::new(None);
static GRAPH: Mutex<Option<Arc<Graph>>> = Mutex::new(None);

fn read() -> Option<usize> {
    let cache = CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map_or(0, |c| c.resident_bytes() as u64);
    let adjacency = GRAPH
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map_or(0, |g| g.memory_report().adjacency_bytes as u64);
    usize::try_from(BASE.load(Relaxed) + cache + adjacency).ok()
}

/// What the reader reads now, in bytes.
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

/// The derived sidecars in the paged directory `dir`: a persist renames its
/// file into place once it is written.
fn sidecars(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir).map_or(0, |rd| {
        rd.filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "dsc"))
            .count()
    })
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

/// Wait up to `limit` for `done`, failing the test by `what` if it never
/// comes.
fn within(what: &str, limit: Duration, done: impl Fn() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < limit, "{what}: not within {limit:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A RESTORE OF THE BLOCK CACHE LEAVES THE ROOM OF AN ADJACENCY TABLE
/// STATEMENTS STILL SEEK, AND THE TABLE, REBUILT, IS NOT SHED AGAIN. A step
/// cuts the cache to its floor and lets go of the table; a traversal seeks
/// it past the low-water mark, so it is not built and counts as sought;
/// memory settles under the restore line with less room under the reclaim
/// target than the table held. Over ten seconds of restores the cache's
/// target stays at its floor — it climbed into that room before — and the
/// next seek builds the table again under the reclaim line, with no step
/// after it.
#[test]
fn a_cache_restore_leaves_the_room_of_an_adjacency_table_statements_seek() {
    let dir = std::env::temp_dir().join(format!("engram-adjacency-room-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the paged directory");
    let (store, cache) = Store::open_paged_dir(&dir, CACHE_BYTES).expect("open paged");
    {
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        let mut params = std::collections::BTreeMap::new();
        params.insert("s".to_string(), Value::Str("d".repeat(4 << 10)));
        for (src, params) in [
            ("UNWIND range(1, 3000) AS i CREATE (:Doc {k: i, s: $s})", params.clone()),
            ("UNWIND range(1, 200000) AS i CREATE (:Hop {k: i})-[:R]->(:End {k: i})", Default::default()),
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
    // A hop builds the table at once, and no property column is kept, so the
    // reclaim's adjacency rung is the one that takes it.
    g.set_degree_table_after(0);
    g.set_prop_column_budget(0);
    *GRAPH.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&g));
    let mut c = engram_test_tls::connect(addr).expect("connect");
    // A hop out of one `:Hop` over every type, read through the graph's
    // adjacency table as a traversal reads it, under a statement's view of
    // the graph: the table is built for it, or, past the low-water mark, not
    // built and the node's row walked, which counts the table as sought.
    let view = || engram_store::KeyView::statement((Realm(1), Namespace(1)), &[]);
    let start = engram_store::with_key_view(view(), || {
        g.members(Some("Hop")).expect("the members").to_arc_vec().first().copied()
    })
    .expect("the fixture: a `:Hop`");
    let hop = || {
        engram_store::with_key_view(view(), || g.adjacent_slim(start, engram_graph::Dir::Out, &None).len())
    };
    let first = hop();
    assert_eq!(first, 1, "the fixture: one edge out of the `:Hop`");
    // The hop asks the graph's build thread for the table.
    within("the adjacency table the hop asked for", Duration::from_secs(30), || {
        g.memory_report().adjacency_tables > 0
    });
    let table = g.memory_report().adjacency_bytes as u64;
    assert!(
        (4 * MIB..=7 * MIB).contains(&table),
        "the fixture: the adjacency table the hop built holds {table} bytes, not 4 to 7 MiB"
    );
    c.query("MATCH (d:Doc) RETURN sum(size(d.s))").expect("a read that fills the block cache");
    // The table and the `:Hop` membership read by a statement, as a loaded server's
    // statements read theirs: what a read outside any statement builds is
    // built for no statement, and the reclaim's unread pass takes it before
    // the block cache (ledger L-2437), so the step would not reach the cut
    // this test watches.
    c.query("MATCH (h:Hop {k: 1})-->(e) RETURN e.k").expect("a statement's read of the table");
    let unread = g.unread_reclaimable();
    assert_eq!(
        (unread.adjacency, unread.memberships, unread.in_grace),
        (0, 0, 0),
        "the fixture: a structure no statement has read"
    );
    let filled = cache.resident_bytes() as u64;
    assert!(filled > 4 * MIB, "the fixture: the block cache holds {filled} bytes: {}", cut_figures(&cache));

    // Every structure cold and none too small, as the reclaim lets one go.
    let (small, hot) = (
        engram_graph::RECLAIM_SMALL_FLOOR.swap(0, Relaxed),
        engram_graph::RECLAIM_HOT_EPOCHS.swap(0, Relaxed),
    );
    // The derived bases persisted, and the table left to the reclaim alone: a
    // persist holds each table's snapshot while it writes it, and a step lets
    // go of no table another holds. Past the reclaim line no persist starts
    // (the background pauses), but one begun before goes on: on Windows the
    // write the table's build set off was still running at the first step,
    // which took the room from the label memberships instead, and none came
    // after it to take the table (ledger L-2133).
    let alone_since = std::cell::Cell::new(None::<Instant>);
    within("the derived bases persisted and the table left alone", Duration::from_secs(30), || {
        if !(sidecars(&dir) > 0 && g.reclaimable().adjacency >= table) {
            alone_since.set(None);
            return false;
        }
        let since = alone_since.get().unwrap_or_else(Instant::now);
        alone_since.set(Some(since));
        since.elapsed() >= Duration::from_secs(1)
    });
    // A step that needs more than the cache can give back above its floor:
    // the cache cut to it, and the table let go of.
    let cuttable = filled.saturating_sub(CACHE_FLOOR as u64);
    settle_at((48 * MIB + cuttable + MIB).div_ceil(MIB).min(57));
    within("the step to let go of the adjacency table", Duration::from_secs(20), || {
        g.memory_report().adjacency_tables == 0
    });
    within("the step to cut the block cache to its floor", Duration::from_secs(20), || {
        cache.target_bytes() <= CACHE_FLOOR
    });
    // Past the low-water mark, the hop walks its node's row: the table is not
    // built, and what it held is counted as sought.
    settle_at(53);
    let sought_before = engram_graph::adjacency_sought_let_go_bytes();
    assert_eq!(hop(), first, "the hop past the low-water mark");
    std::thread::sleep(Duration::from_secs(2));
    let sought = engram_graph::adjacency_sought_let_go_bytes().saturating_sub(sought_before);
    assert!(g.memory_report().adjacency_tables == 0, "the fixture: the table was built past the low-water mark");
    assert!(sought >= 4 * MIB, "the fixture: the table the hop sought counted {sought} bytes as sought");

    // Under the restore line, with 4 MiB under the reclaim target: less than
    // the table the statements still seek. The restore waits thirty seconds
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
    // The next seek, under the reclaim line, builds the table again, and no
    // step follows to shed it.
    let steps = MEMORY_RECLAIM_STEPS.load(Relaxed);
    assert_eq!(hop(), first, "the hop under the restore line");
    let began = Instant::now();
    while g.memory_report().adjacency_tables == 0 && began.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let rebuilt = g.memory_report().adjacency_tables > 0;
    std::thread::sleep(Duration::from_secs(3));
    let shed_again = MEMORY_RECLAIM_STEPS.load(Relaxed) - steps;
    let kept = g.memory_report().adjacency_tables > 0;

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

    assert!(
        highest <= CACHE_FLOOR as u64,
        "the block cache's restore raised its target to {highest} bytes from its floor of {CACHE_FLOOR}, into the room of \
         an adjacency table statements still seek ({sought} bytes), with 4 MiB under the reclaim target"
    );
    assert!(rebuilt, "the seek under the restore line did not build the adjacency table again");
    assert_eq!(shed_again, 0, "{shed_again} reclaim step(s) followed the table's rebuild under the restore line");
    assert!(kept, "the adjacency table built again was let go of again");
}
