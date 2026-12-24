// Real threads and a real clock: the governor samples on its own thread every
// 100 ms, and what it credits is read from its published gauge after it has
// sampled.
#![allow(clippy::disallowed_methods)]
//! The governor's credit for a grant the process's memory has yet to show,
//! driven through the governor itself (ledger L-2534's review). A server is
//! booted with a block cache of its own, warmed, a reader holding one block
//! in four, so the governor counts the cache's room in the statement pool. A
//! statement then grows into that room, and its sizings cut the cache: a cut
//! grants what its own evictions freed, and the reader's blocks it evicted
//! leave the cache and not the process. The governor reads the process's
//! memory through the boot's seam as a base the test sets, what the cache
//! holds, the reader's blocks the cache let go of, and what statements hold
//! by their meters: memory as it is, every freed page given back at once.
//!
//! So every grant shows at the next sample, and what is credited as not yet
//! shown is at most what a sample landing in the growth's midst leaves, never
//! the reader's evicted blocks, which rise beside the pool and are no
//! grant's. Before the review, that rise was credited to the grants as their
//! unshown part. The server is configured as a served one is: TLS, a
//! ceiling governed, no development profile.

use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_graph::Graph;
use engram_graph::stmt_memory::{
    CACHE_CUT_EVICTED_BYTES, CACHE_CUTS, STATEMENT_BOUND_REFUSALS, STATEMENT_POOL, STATEMENT_POOL_CACHE_ROOM,
    with_statement_charge_for_test,
};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_store::paged::BlockCache;
use engram_test_tls::pki;

const MIB: u64 = 1024 * 1024;

/// The ceiling governed: its reclaim target at 1,536 MiB, its line at
/// 1,638.4 and its high-water mark at 1,843.2.
const CEILING: u64 = 2048 * MIB;

/// The cache's budget and what it holds when warm: 1,024 MiB of blocks of
/// 64 KiB, 960 MiB of them above its floor of 64 MiB.
const BUDGET: usize = 1536 << 20;
const WARM: u64 = 1024 * MIB;
const BLOCK: u64 = 64 << 10;

/// One block in this many a reader holds.
const HELD_EVERY: u64 = 4;

/// What the process holds besides the cache and statements.
const BASE: u64 = 300 * MIB;

/// A block a reader holds, as the cache handed it out.
type Handle = Arc<dyn std::any::Any + Send + Sync>;

static CACHE: Mutex<Option<Arc<BlockCache>>> = Mutex::new(None);
static HANDLES: Mutex<Vec<Handle>> = Mutex::new(Vec::new());

/// The blocks the reader holds that the cache let go of: the reader's handle
/// is the block's last.
fn let_go() -> u64 {
    let handles = HANDLES.lock().unwrap_or_else(|e| e.into_inner());
    handles.iter().filter(|h| Arc::strong_count(h) == 1).count() as u64 * BLOCK
}

/// The process's memory, as the governor's reader sums it: the base, what
/// the cache holds, the reader's blocks the cache let go of, and what
/// statements, held results and open transactions hold by their meters.
fn read() -> Option<usize> {
    let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or(0, |c| c.resident_bytes() as u64);
    let held = BASE
        + cache
        + let_go()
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

/// A GRANT IS CREDITED THROUGH THE GOVERNOR, AND A READER'S BLOCKS NEVER
/// ARE. A statement alone in its realm grows a mebibyte a sizing to 256 MiB
/// past the pool without the cache's room; its sizings cut the cache, each
/// granting what it freed, the reader's blocks among what they evicted.
/// With the process's memory read as it is, the governor credits less than
/// a step as not yet shown once it has sampled — a sample landing in the
/// growth's midst may leave a cut's grant counting — and less than the
/// reader's evicted blocks, which stand beside the pool; the statement,
/// within its share, is answered.
#[test]
fn a_grant_is_credited_through_the_governor_and_a_readers_blocks_never_are() {
    let cache = BlockCache::new(BUDGET);
    cache.set_floor_bytes_for_test(64 << 20);
    {
        let mut handles = HANDLES.lock().unwrap_or_else(|e| e.into_inner());
        for i in 0..WARM / BLOCK {
            let handle = cache.admit_for_test(11, i * 4096, BLOCK as usize);
            if i % HELD_EVERY == 0 {
                handles.push(handle);
            }
        }
    }
    assert_eq!(cache.resident_bytes() as u64, WARM, "the fixture: the cache holds what it admitted");
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&cache));
    // The room lent, as this test proves its mechanism (off by default).
    engram_graph::stmt_memory::LEND_CACHE_ROOM.store(true, Relaxed);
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
    // The governor has counted the cache's room in the pool.
    let counted = within(Duration::from_secs(10), || STATEMENT_POOL_CACHE_ROOM.load(Relaxed) > 900 * MIB);
    let pool = STATEMENT_POOL.load(Relaxed);
    let without = pool.saturating_sub(STATEMENT_POOL_CACHE_ROOM.load(Relaxed));
    let (cuts, evicted, refusals) = (
        CACHE_CUTS.load(Relaxed),
        CACHE_CUT_EVICTED_BYTES.load(Relaxed),
        STATEMENT_BOUND_REFUSALS.load(Relaxed),
    );
    let g = Graph::new(Store::new(), Realm(9_100), Namespace(1));
    let (answered, unshown, let_go_then) = with_statement_charge_for_test(&g, |size| {
        let mut held = 0;
        let mut answered = Ok(());
        while held < without + 256 * MIB && answered.is_ok() {
            held += MIB;
            answered = size(held);
        }
        // Holding it, the governor samples ten times.
        std::thread::sleep(Duration::from_millis(1_000));
        (
            answered,
            engram_server::counters::MEMORY_STATEMENT_UNSHOWN_GRANTS.load(Relaxed),
            let_go(),
        )
    });
    let made = CACHE_CUTS.load(Relaxed) - cuts;
    let evicted = CACHE_CUT_EVICTED_BYTES.load(Relaxed) - evicted;
    let refused = STATEMENT_BOUND_REFUSALS.load(Relaxed) - refusals;
    let _ = host.shutdown(Duration::from_secs(10));
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    HANDLES.lock().unwrap_or_else(|e| e.into_inner()).clear();
    println!(
        "pool {} MiB, without the cache's room {} MiB; {made} cuts evicted {} MiB; the reader's evicted blocks {} MiB; \
         credited unshown {} MiB",
        pool / MIB,
        without / MIB,
        evicted / MIB,
        let_go_then / MIB,
        unshown / MIB
    );
    assert!(counted, "the fixture: the governor never counted the cache's room in the pool");
    assert!(answered.is_ok(), "the statement within its share was refused: {answered:?}");
    assert_eq!(refused, 0, "a statement was refused");
    assert!(made > 0 && evicted > 0, "the fixture: the statement's sizings never cut the cache");
    assert!(let_go_then > 0, "the fixture: no cut evicted a block the reader held");
    let step = engram_graph::stmt_memory::CACHE_CUT_STEP.load(Relaxed);
    assert!(let_go_then > step, "the fixture: the reader's evicted blocks are no more than a step");
    assert!(
        unshown <= step && unshown < let_go_then,
        "the governor credited {} MiB as not yet shown, the reader's {} MiB of evicted blocks among it",
        unshown / MIB,
        let_go_then / MIB
    );
}
