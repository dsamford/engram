// Real threads and a real clock: the governor samples on its own thread every
// 100 ms, and the statement is judged against the pool it last published.
#![allow(clippy::disallowed_methods)]
//! The block cache's room is not lent to statements (ledger L-2534). The
//! blocks a cut frees reach the system only some time after, as the
//! allocator gives their pages back, so the pool counts none of the cache's
//! room and no sizing cuts it: a statement past the pool is refused at its
//! own sizing, as before the cache could be lent, and the cache stays as it
//! was.
//!
//! A server is booted with a ceiling of 1 GiB governed and a block cache of
//! its own, warmed. The governor reads the process's memory through the
//! boot's seam as a base the test sets, what the cache holds, and what
//! statements, held results and open transactions hold by their meters. A
//! statement grows a mebibyte a sizing past the pool. The server is
//! configured as a served one is: TLS, a ceiling governed, no development
//! profile, and nothing lending the room.

use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_graph::stmt_memory::{
    CACHE_CUTS, POOL_FULL_REFUSALS, STATEMENT_POOL, STATEMENT_POOL_CACHE_ROOM, with_statement_charge_for_test,
};
use engram_graph::{Graph, RunError};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_store::paged::BlockCache;
use engram_test_tls::pki;

const MIB: u64 = 1024 * 1024;

/// The ceiling governed: its high-water mark at 921.6 MiB.
const CEILING: u64 = 1024 * MIB;

/// The cache's budget and floor, and what it holds when warm: 384 MiB of
/// blocks of 64 KiB, 320 MiB of them above its floor.
const BUDGET: usize = 512 << 20;
const FLOOR: usize = 64 << 20;
const WARM: u64 = 384 * MIB;
const BLOCK: u64 = 64 << 10;

/// What the process holds besides the cache and statements: the pool some
/// 281 MiB, past the share floor, so the statement alone has a share of it.
const BASE: u64 = 256 * MIB;

/// How far past the pool the statement would grow.
const PAST: u64 = 64 * MIB;

static CACHE: Mutex<Option<Arc<BlockCache>>> = Mutex::new(None);

/// The process's memory, as the governor's reader sums it: the base, what
/// the cache holds, and what statements, held results and open transactions
/// hold by their meters.
fn read() -> Option<usize> {
    let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or(0, |c| c.resident_bytes() as u64);
    let held = BASE
        + cache
        + engram_graph::stmt_memory::statement_bytes()
        + engram_graph::stmt_memory::result_bytes()
        + engram_graph::stmt_memory::transaction_bytes();
    usize::try_from(held).ok()
}

/// Wait up to `limit` for `done`, sampling every 20 ms.
fn within(limit: Duration, done: impl Fn() -> bool) -> bool {
    let began = Instant::now();
    while !done() {
        if began.elapsed() > limit {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// A STATEMENT PAST THE POOL IS REFUSED AT ITS SIZING BEFORE THE CACHE IS
/// CUT. Beside a warm cache with 320 MiB above its floor, the governor
/// publishes the pool with none of that room in it, and a statement growing
/// a mebibyte a sizing past the pool is refused at its own sizing, the
/// pool's largest excess, within a mebibyte of the pool: no sizing cuts the
/// cache, which holds what it held.
#[test]
fn a_statement_past_the_pool_is_refused_at_its_sizing_before_the_cache_is_cut() {
    let cache = BlockCache::new(BUDGET);
    cache.set_floor_bytes_for_test(FLOOR);
    for i in 0..WARM / BLOCK {
        let _ = cache.admit_for_test(17, i * 4096, BLOCK as usize);
    }
    assert_eq!(cache.resident_bytes() as u64, WARM, "the fixture: the cache holds what it admitted");
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&cache));
    let mut first = ServerConfig::default();
    engram_server::govern_memory_reading(&mut first, Some(CEILING), read);
    assert!(!first.memory_ceiling_unenforced && !first.memory_ceiling_off, "the ceiling is governed");
    let cfg = ServerConfig {
        security: Some(Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        workers: 1,
        paged_spill_cache: Some(Arc::clone(&cache)),
        memory_ceiling_off: false,
        memory_ceiling_unenforced: false,
        ..ServerConfig::default()
    };
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        cfg,
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    // The governor has published a pool, and the cache is warm beside it.
    let published = within(Duration::from_secs(10), || STATEMENT_POOL.load(Relaxed) > 0);
    std::thread::sleep(Duration::from_millis(300));
    let (pool, room) = (STATEMENT_POOL.load(Relaxed), STATEMENT_POOL_CACHE_ROOM.load(Relaxed));
    let (cuts, full) = (CACHE_CUTS.load(Relaxed), POOL_FULL_REFUSALS.load(Relaxed));
    let g = Graph::new(Store::new(), Realm(9_400), Namespace(1));
    let (answer, at) = with_statement_charge_for_test(&g, |size| {
        let mut held = 0;
        loop {
            held += MIB;
            if let Err(e) = size(held) {
                return (Err(e), held);
            }
            if held >= pool + PAST {
                return (Ok(()), held);
            }
        }
    });
    let made = CACHE_CUTS.load(Relaxed) - cuts;
    let refused = POOL_FULL_REFUSALS.load(Relaxed) - full;
    let held_after = cache.resident_bytes() as u64;
    let _ = host.shutdown(Duration::from_secs(10));
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    println!(
        "the pool {} MiB, the cache's room in it {room} bytes; the statement {} at {} MiB; {made} cuts; the cache held \
         {held_after} bytes of {WARM}",
        pool / MIB,
        if answer.is_ok() { "answered" } else { "refused" },
        at / MIB
    );
    assert!(published, "the fixture: the governor never published a pool");
    assert_eq!(
        made, 0,
        "a statement past the pool cut the block cache {made} times: the cache's room was lent, which nothing lends"
    );
    assert_eq!(room, 0, "the governor published {room} bytes of the cache's room in the pool");
    assert!(
        matches!(answer, Err(RunError::StatementMemory { .. })),
        "a statement past the pool was not refused at its own sizing: {answer:?} at {} MiB",
        at / MIB
    );
    assert!(at <= pool + MIB, "the statement was refused at {} MiB, past the pool of {} MiB by more than a sizing", at / MIB, pool / MIB);
    assert_eq!(refused, 1, "the full pool refused {refused} statements, not its largest excess alone");
    assert_eq!(held_after, WARM, "the block cache gave way to a statement past the pool");
}
