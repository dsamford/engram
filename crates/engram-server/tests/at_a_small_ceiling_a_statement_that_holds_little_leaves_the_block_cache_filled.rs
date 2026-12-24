// Real threads and a real clock: the governor samples on its own thread every
// 100 ms, and a sizing's cut is judged against the pool it last published.
#![allow(clippy::disallowed_methods)]
//! The block cache's cut step at a small ceiling (ledger L-2534, the image's
//! pre-gate). A statement's sizing cuts the cache where what statements hold
//! comes within a step of the pool without the cache's room, by a step at
//! least. At a ceiling of 64 MiB that pool is some 30 MiB here, under the 64
//! MiB step a ceiling of gigabytes takes: with that step, every statement's
//! first sizing after a sample would cut the cache's whole room, whatever it
//! held. The governor sets the step to a 64th of its ceiling as it starts.
//!
//! A server is booted with a ceiling of 64 MiB governed and a block cache of
//! its own, warmed. The governor reads the process's memory through the
//! boot's seam as a base the test sets, what the cache holds, and what
//! statements, held results and open transactions hold by their meters.
//! Statements that hold a few mebibytes, one after another, samples between
//! their sizings, leave the cache as it is; one that grows past the pool
//! without the cache's room gets that room from the cache, cut at its
//! sizings, and is answered. The server is configured as a served one is:
//! TLS, a ceiling governed, no development profile.

use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_graph::Graph;
use engram_graph::stmt_memory::{
    CACHE_CUT_STEP, CACHE_CUTS, STATEMENT_BOUND_REFUSALS, STATEMENT_POOL, STATEMENT_POOL_CACHE_ROOM,
    granted_since_sample, with_statement_charge_for_test,
};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_store::paged::BlockCache;
use engram_test_tls::pki;

const MIB: u64 = 1024 * 1024;

/// The ceiling governed: its reclaim target at 48 MiB, its line at 51.2 and
/// its high-water mark at 57.6; its cut step a 64th of it, 1 MiB.
const CEILING: u64 = 64 * MIB;

/// The cache's budget and floor, and what it holds when warm: 16 MiB of
/// blocks of 64 KiB, 14 MiB of them above its floor.
const BUDGET: usize = 24 << 20;
const FLOOR: usize = 2 << 20;
const WARM: u64 = 16 * MIB;
const BLOCK: u64 = 64 << 10;

/// What the process holds besides the cache and statements: the pool without
/// the cache's room some 29 MiB, under a step of 64 MiB.
const BASE: u64 = 12 * MIB;

/// What a statement that holds little grows to, a mebibyte a sizing, and
/// how many of them run, one after another.
const LITTLE: u64 = 4 * MIB;
const LITTLE_ONES: u32 = 8;

/// How far past the pool without the cache's room the statement that needs
/// the room grows.
const PAST: u64 = 6 * MIB;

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

/// AT A SMALL CEILING, A STATEMENT THAT HOLDS LITTLE LEAVES THE BLOCK CACHE
/// FILLED, AND ONE THAT NEEDS THE CACHE'S ROOM GETS IT. Eight statements,
/// one after another, each grow a mebibyte a sizing to 4 MiB, 30 ms between
/// two sizings, so the governor samples between them: no sizing of theirs
/// cuts the cache, which holds what it held. Then one statement grows a
/// mebibyte a sizing to 6 MiB past the pool without the cache's room: its
/// sizings cut the cache, which gives it at least those 6 MiB, and it is
/// answered; no statement is refused.
#[test]
fn at_a_small_ceiling_a_statement_that_holds_little_leaves_the_block_cache_filled() {
    let cache = BlockCache::new(BUDGET);
    cache.set_floor_bytes_for_test(FLOOR);
    for i in 0..WARM / BLOCK {
        let _ = cache.admit_for_test(13, i * 4096, BLOCK as usize);
    }
    assert_eq!(cache.resident_bytes() as u64, WARM, "the fixture: the cache holds what it admitted");
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&cache));
    // The room lent, as this test proves its mechanism (off by default).
    engram_graph::stmt_memory::LEND_CACHE_ROOM.store(true, Relaxed);
    let mut first = ServerConfig::default();
    engram_server::govern_memory_reading(&mut first, Some(CEILING), read);
    assert!(!first.memory_ceiling_unenforced && !first.memory_ceiling_off, "the ceiling is governed");
    let step = CACHE_CUT_STEP.load(Relaxed);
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
    // The governor has counted the cache's room in the pool.
    let counted = within(Duration::from_secs(10), || STATEMENT_POOL_CACHE_ROOM.load(Relaxed) >= 12 * MIB);
    let pool = STATEMENT_POOL.load(Relaxed);
    let without = pool.saturating_sub(STATEMENT_POOL_CACHE_ROOM.load(Relaxed));
    let (cuts, refusals) = (CACHE_CUTS.load(Relaxed), STATEMENT_BOUND_REFUSALS.load(Relaxed));

    // Statements that hold little, one after another.
    let mut little = Vec::new();
    for n in 0..LITTLE_ONES {
        let g = Graph::new(Store::new(), Realm(9_200 + n), Namespace(1));
        little.push(with_statement_charge_for_test(&g, |size| {
            let mut held = 0;
            let mut answered = Ok(());
            while held < LITTLE && answered.is_ok() {
                held += MIB;
                answered = size(held);
                std::thread::sleep(Duration::from_millis(30));
            }
            answered
        }));
    }
    let little_cuts = CACHE_CUTS.load(Relaxed) - cuts;
    let after_little = cache.resident_bytes() as u64;

    // One that needs the cache's room.
    let cuts_before = CACHE_CUTS.load(Relaxed);
    let g = Graph::new(Store::new(), Realm(9_300), Namespace(1));
    let (needed, granted) = with_statement_charge_for_test(&g, |size| {
        let mut held = 0;
        let mut answered = Ok(());
        while held < without + PAST && answered.is_ok() {
            held += MIB;
            answered = size(held);
        }
        (answered, granted_since_sample())
    });
    let needed_cuts = CACHE_CUTS.load(Relaxed) - cuts_before;
    let after_needed = cache.resident_bytes() as u64;
    let refused = STATEMENT_BOUND_REFUSALS.load(Relaxed) - refusals;
    let _ = host.shutdown(Duration::from_secs(10));
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    println!(
        "the cut step {step} bytes; pool {} MiB, without the cache's room {} MiB; after {LITTLE_ONES} statements of {} \
         MiB the cache held {after_little} bytes, {little_cuts} cuts; after one {} MiB past the pool without the room \
         it held {after_needed} bytes, {needed_cuts} cuts, {granted} bytes granted since the sample; {refused} refused",
        pool / MIB,
        without / MIB,
        LITTLE / MIB,
        PAST / MIB
    );
    assert!(counted, "the fixture: the governor never counted the cache's room in the pool");
    assert_eq!(
        little_cuts, 0,
        "statements that hold little cut the block cache {little_cuts} times, at a cut step of {step} bytes: the cache \
         held {after_little} bytes of {WARM} after them"
    );
    assert_eq!(after_little, WARM, "the block cache gave way to statements that hold little");
    assert_eq!(step, MIB, "the governor set a cut step of {step} bytes at a ceiling of 64 MiB, not a 64th of it");
    assert!(little.iter().all(Result::is_ok), "a statement that holds little was refused: {little:?}");
    assert!(needed.is_ok(), "the statement past the pool without the cache's room was refused: {needed:?}");
    assert!(needed_cuts > 0, "the statement past the pool without the cache's room never cut the cache");
    assert!(
        WARM - after_needed.min(WARM) >= PAST,
        "the block cache gave {} bytes to a statement {PAST} bytes past the pool without its room",
        WARM - after_needed.min(WARM)
    );
    assert_eq!(refused, 0, "a statement was refused");
}
