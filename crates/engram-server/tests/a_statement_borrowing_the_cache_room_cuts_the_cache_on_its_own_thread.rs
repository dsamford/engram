// Real threads and a real clock: what a statement's threads take from the
// block cache as they grow by hundreds of megabytes in under a second,
// sampled every 5 ms, is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! The block cache gives way to statements (ledger L-2534): the statement
//! pool counts the cache's room, and lends it only as the cache gives it
//! back. A statement's sizing that comes within a step of the pool without
//! the room cuts the cache on its own thread, and is granted what the cut
//! freed and no more; a cut a reader's blocks leave short grants none of
//! them; a second borrower, the room lent, is judged against the pool
//! without it.
//!
//! The process's memory is the test's model of it, as no test can read the
//! server's allocator: what the process holds besides the cache and
//! statements (a constant), what the cache holds — or, of blocks a reader
//! holds, what the reader holds, which leaves memory only when the reader
//! ends — and what statements, held results and open transactions hold by
//! their meters. The governor is played as the server's: the pool, its cache
//! room and the borrow ledger published every 100 ms, read in the server's
//! order, and its admission (`GovernorState`) stepped every 5 ms. The
//! statements are metered through the engine's seam, which sizes what a
//! test gives it, so a statement grows by 200 MiB in a few milliseconds
//! with no memory behind it.
//!
//! The tests share the process's figures, so they run one at a time.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

use engram_graph::interp::{
    MEMORY_CEILING_REACHED, MEMORY_MAX_MB, MEMORY_NARROWED, MEMORY_NARROWED_ENTRIES, MEMORY_NARROWED_REFUSALS,
    MEMORY_REFUSALS,
};
use engram_graph::stmt_memory::{
    BORROWED_FROM_CACHE, CACHE_CUT_SHORTFALL_BYTES, CACHE_CUT_STEP, CACHE_CUTS, POOL_FULL_REFUSALS,
    STATEMENT_BOUND_REFUSALS, STATEMENT_POOL, STATEMENT_POOL_CACHE_ROOM, STATEMENT_SHARE_FLOOR, STORM_REFUSALS,
    granted_since_sample, publish_pool, result_bytes, statement_bytes, transaction_bytes,
    with_statement_charge_for_test,
};
use engram_graph::{Graph, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::{Admission, GovernorState, statement_pool};
use engram_store::Store;
use engram_store::paged::BlockCache;

const MIB: u64 = 1024 * 1024;

/// The ceiling the tests govern.
const CEILING: u64 = 2048 * MIB;

/// What the process holds besides the block cache and statements, in the
/// model.
const BESIDES: u64 = 560 * MIB;

/// The cache's budget, floor and what it holds when warm: 1,024 MiB of
/// blocks of 64 KiB, 960 MiB of them above its floor. With what is besides
/// it, the process starts at 1,584 MiB of 2,048, near the 80% reclaim line.
const BUDGET: usize = 1536 << 20;
const FLOOR: usize = 64 << 20;
const WARM: u64 = 1024 * MIB;
const BLOCK: u64 = 64 << 10;

/// The threads that grow, each a statement of its own realm.
const WORKERS: u64 = 4;

/// What each worker's statement grows to, a mebibyte a sizing: 800 MiB in
/// all.
const GROWS_TO: u64 = 200 * MIB;

/// The high-water mark, as the server reckons it: 90% of the ceiling.
fn high_water() -> u64 {
    u64::try_from(u128::from(CEILING) * 9000 / 10_000).expect("fits")
}

static SERIAL: Mutex<()> = Mutex::new(());

/// The process's figures as a test sets them, put back however it ends.
struct Figures {
    max_mb: u64,
    pool: u64,
    room: u64,
    floor: u64,
}

impl Figures {
    /// Statements metered against a governed ceiling, with no pool yet, a
    /// share floor of 64 MiB, and no cache registered.
    fn governed() -> Figures {
        let f = Figures {
            max_mb: MEMORY_MAX_MB.swap(CEILING / MIB, Relaxed),
            pool: STATEMENT_POOL.load(Relaxed),
            room: STATEMENT_POOL_CACHE_ROOM.load(Relaxed),
            floor: STATEMENT_SHARE_FLOOR.swap(64 * MIB, Relaxed),
        };
        publish_pool(0, 0, granted_since_sample());
        f
    }
}

impl Drop for Figures {
    fn drop(&mut self) {
        engram_graph::build_budget::set_block_cache(None);
        publish_pool(self.pool, self.room, granted_since_sample());
        STATEMENT_SHARE_FLOOR.store(self.floor, Relaxed);
        MEMORY_MAX_MB.store(self.max_mb, Relaxed);
        MEMORY_CEILING_REACHED.store(false, Relaxed);
        MEMORY_NARROWED.store(false, Relaxed);
    }
}

/// A warm cache registered as the server registers its own, and the
/// handles of its blocks when a reader is to hold them all.
fn warm_cache(held_by_a_reader: bool) -> (Arc<BlockCache>, Vec<Arc<dyn std::any::Any + Send + Sync>>) {
    let cache = BlockCache::new(BUDGET);
    cache.set_floor_bytes_for_test(FLOOR);
    let mut handles = Vec::new();
    for i in 0..WARM / BLOCK {
        let handle = cache.admit_for_test(7, i * 4096, BLOCK as usize);
        if held_by_a_reader {
            handles.push(handle);
        }
    }
    assert_eq!(cache.resident_bytes() as u64, WARM, "the fixture: the cache holds what it admitted");
    engram_graph::build_budget::set_block_cache(Some(&cache));
    (cache, handles)
}

/// What statements, held results and open transactions hold by their meters.
fn statements() -> u64 {
    statement_bytes().saturating_add(result_bytes()).saturating_add(transaction_bytes())
}

/// The process's memory in the model: besides, the cache's memory, and the
/// statements'. The cache's memory is what it holds, or, while a reader holds
/// its blocks, what the reader holds.
fn rss(cache: &BlockCache, reader: u64) -> u64 {
    snapshot(cache, reader).0
}

/// The process's memory in the model and the statements' part of it, read
/// at one instant, as a read of the process's memory is: the cache's
/// figure read on both sides of the statements', again until it is the same
/// on both, so a cut between the two reads is not counted against growth
/// it paid for. Nothing here fills the cache, so a figure unchanged across
/// the read is the figure at it.
fn snapshot(cache: &BlockCache, reader: u64) -> (u64, u64) {
    let mut tries = 0;
    loop {
        let before = cache.resident_bytes() as u64;
        let held = statements();
        let after = cache.resident_bytes() as u64;
        tries += 1;
        if before == after || tries >= 1_000 {
            return (BESIDES + after.max(reader) + held, held);
        }
    }
}

/// One governor sample, in the server's order: the cache's room, then the
/// process's memory and the statements', then the borrow ledger under the
/// cut's lock; then the pool, its room and the ledger read, published.
fn publish(cache: &BlockCache, reader: u64) -> (u64, u64) {
    let room = (cache.resident_bytes() as u64).saturating_sub(cache.floor_bytes() as u64);
    let (rss, held) = snapshot(cache, reader);
    let granted = granted_since_sample();
    let pool = statement_pool(rss, CEILING, held, room);
    let without = statement_pool(rss, CEILING, held, 0);
    publish_pool(pool, pool - without, granted);
    (pool, without)
}

/// The governor's admission, stepped every 5 ms on the model's memory, its
/// verdicts set as the server sets them, the pool published every 100 ms;
/// the highest memory it read, and whether admission ever left Open.
struct Governor {
    stop: Arc<AtomicBool>,
    peak: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
    taken: Arc<AtomicU64>,
    thread: std::thread::JoinHandle<u64>,
}

impl Governor {
    fn start(cache: &Arc<BlockCache>, reader: u64) -> Governor {
        let (stop, peak, closed) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)));
        let taken = Arc::new(AtomicU64::new(0));
        let thread = {
            let (stop, peak, closed, cache) = (Arc::clone(&stop), Arc::clone(&peak), Arc::clone(&closed), Arc::clone(cache));
            let taken = Arc::clone(&taken);
            std::thread::spawn(move || {
                let mut state = GovernorState::default();
                let mut samples = 0u64;
                while !stop.load(Relaxed) {
                    if samples.is_multiple_of(20) {
                        let _ = publish(&cache, reader);
                    }
                    let now = rss(&cache, reader);
                    peak.fetch_max(now, Relaxed);
                    let admission = state.step(now, CEILING);
                    MEMORY_CEILING_REACHED.store(admission == Admission::Refusing, Relaxed);
                    MEMORY_NARROWED.store(admission == Admission::Narrowed, Relaxed);
                    if admission != Admission::Open {
                        closed.store(true, Relaxed);
                    }
                    samples += 1;
                    taken.store(samples, Relaxed);
                    std::thread::sleep(Duration::from_millis(5));
                }
                samples
            })
        };
        Governor {
            stop,
            peak,
            closed,
            taken,
            thread,
        }
    }

    /// Wait, ten seconds at most, until it has taken `more` samples past
    /// those it has taken now, and `least` in all.
    fn await_samples(&self, more: u64, least: u64) {
        let until = self.taken.load(Relaxed).saturating_add(more).max(least);
        let began = Instant::now();
        while self.taken.load(Relaxed) < until && began.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Stopped: its samples, its peak, and whether admission ever closed.
    fn stop(self) -> (u64, u64, bool) {
        self.stop.store(true, Relaxed);
        let samples = self.thread.join().expect("the governor's thread");
        (samples, self.peak.load(Relaxed), self.closed.load(Relaxed))
    }
}

/// The admission counters: refusals at the ceiling and narrowed, the moves
/// to narrowed, and the storm rule's refusals.
fn admission_counters() -> [u64; 4] {
    [
        MEMORY_REFUSALS.load(Relaxed),
        MEMORY_NARROWED_REFUSALS.load(Relaxed),
        MEMORY_NARROWED_ENTRIES.load(Relaxed),
        STORM_REFUSALS.load(Relaxed),
    ]
}

fn run(g: &Graph, src: &str) -> Result<usize, RunError> {
    let stmt = engram_cypher::parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows.len())
}

/// THE OVERSHOOT BOUND, AND ADMISSION UNMOVED (ledger L-2534, security's
/// conditions 1 and 2). Four statements grow by 200 MiB each, a mebibyte a
/// sizing, 800 MiB in all in well under the reclaim's second, against a warm
/// cache, the process starting at 1,584 MiB of a 2,048 MiB ceiling, near the
/// reclaim line, beside a steady stream of small statements. The pool
/// without the cache's room is 259 MiB: the rest of what they hold is the
/// cache's, cut on their own threads as they grow. The memory the governor
/// samples every 5 ms never passes the high-water mark by more than a step
/// a worker (and, the cut a step ahead, never reaches it); no statement is
/// refused, admission stays open, and its counters, the storm rule's among
/// them, do not move; the cache gave back what the statements borrowed,
/// with no shortfall.
#[test]
fn statements_growing_into_the_cache_room_cut_it_on_their_own_threads_within_a_step_a_worker() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, _) = warm_cache(false);
    let store = Store::new();
    let (pool, base) = publish(&cache, 0);
    let start = rss(&cache, 0);
    let (cuts, shortfall, refusals, admission) =
        (CACHE_CUTS.load(Relaxed), CACHE_CUT_SHORTFALL_BYTES.load(Relaxed), STATEMENT_BOUND_REFUSALS.load(Relaxed), admission_counters());
    let governor = Governor::start(&cache, 0);
    // The steady stream of small statements, through admission.
    let streaming = Arc::new(AtomicBool::new(true));
    let small = {
        let (streaming, g) = (Arc::clone(&streaming), Graph::new(store.clone(), Realm(7_100), Namespace(1)));
        std::thread::spawn(move || {
            let (mut ran, mut failed) = (0u64, Vec::new());
            while streaming.load(Relaxed) {
                match run(&g, "UNWIND range(1, 50) AS i RETURN sum(i) AS n") {
                    Ok(_) => ran += 1,
                    Err(e) => failed.push(format!("{e:?}")),
                }
            }
            (ran, failed)
        })
    };
    // The growers: each sizes a mebibyte more at a time, the highest memory
    // at any return of a sizing kept beside the governor's samples.
    let barrier = Arc::new(Barrier::new(WORKERS as usize + 1));
    let at_sizings = Arc::new(AtomicU64::new(0));
    let began = Instant::now();
    let growers: Vec<_> = (0..WORKERS)
        .map(|w| {
            let (barrier, at_sizings, cache) = (Arc::clone(&barrier), Arc::clone(&at_sizings), Arc::clone(&cache));
            let g = Graph::new(store.clone(), Realm(7_000 + w as u32), Namespace(1));
            std::thread::spawn(move || {
                with_statement_charge_for_test(&g, |size| {
                    let mut held = 0;
                    let mut grew = Ok(());
                    while held < GROWS_TO && grew.is_ok() {
                        held += MIB;
                        grew = size(held);
                        at_sizings.fetch_max(rss(&cache, 0), Relaxed);
                    }
                    // All grown, or refused, before any lets go.
                    barrier.wait();
                    barrier.wait();
                    grew
                })
            })
        })
        .collect();
    barrier.wait();
    let grew_in = began.elapsed();
    let borrowed = BORROWED_FROM_CACHE.load(Relaxed);
    let resident_grown = cache.resident_bytes() as u64;
    // Samples at the top before they end: four at least, and ten in all.
    governor.await_samples(4, 10);
    barrier.wait();
    let ended: Vec<_> = growers.into_iter().map(|t| t.join().expect("a grower's thread")).collect();
    streaming.store(false, Relaxed);
    let (ran, failed) = small.join().expect("the small statements' thread");
    let (samples, peak, closed) = governor.stop();
    let bound = high_water() + WORKERS * CACHE_CUT_STEP.load(Relaxed);
    let made = CACHE_CUTS.load(Relaxed) - cuts;
    let short = CACHE_CUT_SHORTFALL_BYTES.load(Relaxed) - shortfall;
    let after = BORROWED_FROM_CACHE.load(Relaxed);
    let moved: Vec<u64> = admission_counters().iter().zip(admission).map(|(now, was)| now - was).collect();
    drop(figures);
    println!(
        "start {} MiB, pool {} MiB, of it without the cache's room {} MiB; grew {} MiB in {grew_in:?}; governor \
         samples {samples}, peak {} MiB, highest at a sizing {} MiB; high-water mark {} MiB, bound {} MiB; cuts \
         {made}, borrowed {} MiB, cache {} MiB after growing; small statements run {ran}",
        start / MIB,
        pool / MIB,
        base / MIB,
        WORKERS * GROWS_TO / MIB,
        peak / MIB,
        at_sizings.load(Relaxed) / MIB,
        high_water() / MIB,
        bound / MIB,
        borrowed / MIB,
        resident_grown / MIB
    );
    assert!(start < high_water() && base < WORKERS * GROWS_TO, "the fixture: the growth does not reach into the cache's room");
    assert!(ended.iter().all(Result::is_ok), "a statement growing into the cache's room was refused: {ended:?}");
    assert_eq!(STATEMENT_BOUND_REFUSALS.load(Relaxed), refusals, "a statement was refused past its share");
    assert!(samples >= 10, "the fixture: the governor sampled {samples} times");
    assert!(peak <= bound, "the memory sampled reached {} MiB, past the mark plus a step a worker, {} MiB", peak / MIB, bound / MIB);
    assert!(at_sizings.load(Relaxed) <= bound, "the memory at a sizing's return passed the bound");
    assert!(peak < high_water(), "the memory sampled reached the high-water mark, {} MiB", peak / MIB);
    assert!(!closed, "admission left Open while statements grew into the cache's room");
    assert_eq!(moved, vec![0, 0, 0, 0], "the admission counters moved: refusals, narrowed refusals, narrowings, storms");
    assert!(failed.is_empty() && ran > 0, "the small statements were not all answered: {ran} ran, {failed:?}");
    assert!(made >= 8, "the statements' sizings made {made} cuts of the cache, not one a step of what they borrowed");
    assert_eq!(short, 0, "a cut of a cache no reader held fell short by {short} bytes");
    assert!(borrowed >= WORKERS * GROWS_TO - base, "the statements borrowed {} MiB of the cache", borrowed / MIB);
    assert!(
        resident_grown <= WARM - (WORKERS * GROWS_TO - base),
        "the cache held {} MiB once they had grown: it did not give back what they borrowed",
        resident_grown / MIB
    );
    assert_eq!(after, 0, "what the statements borrowed was still counted once they ended");
}

/// THE SHORTFALL: BLOCKS A READER HOLDS ARE NO PART OF A GRANT (ledger
/// L-2534, security's condition 1). A reader holds every block of the warm
/// cache, so a cut evicts them and frees nothing until it ends. A statement
/// growing past the pool without the cache's room cuts the cache, is granted
/// none of it, and the shortfall is counted; judged then by the work-
/// conserving share against the pool without the room, it is refused once
/// what it holds passes that pool, the pool full, and the memory never
/// passes the high-water mark by more than its last sizing. No sizing cuts
/// again until the next sample.
#[test]
fn a_cut_a_reader_leaves_short_grants_nothing_and_the_statement_is_judged_without_the_room() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, handles) = warm_cache(true);
    let reader = WARM;
    let store = Store::new();
    let (pool, base) = publish(&cache, reader);
    let (cuts, shortfall, full) =
        (CACHE_CUTS.load(Relaxed), CACHE_CUT_SHORTFALL_BYTES.load(Relaxed), POOL_FULL_REFUSALS.load(Relaxed));
    let g = Graph::new(store.clone(), Realm(7_200), Namespace(1));
    let mut highest = 0;
    let (answer, reached) = with_statement_charge_for_test(&g, |size| {
        let mut held = 0;
        while held < pool {
            held += MIB;
            if let Err(e) = size(held) {
                return (Err(e), held);
            }
            highest = highest.max(rss(&cache, reader));
        }
        (Ok(()), held)
    });
    let made = CACHE_CUTS.load(Relaxed) - cuts;
    let short = CACHE_CUT_SHORTFALL_BYTES.load(Relaxed) - shortfall;
    let borrowed = BORROWED_FROM_CACHE.load(Relaxed);
    let refused = POOL_FULL_REFUSALS.load(Relaxed) - full;
    drop(handles);
    drop(figures);
    println!(
        "pool {} MiB, without the cache's room {} MiB; refused at {} MiB; cuts {made}, shortfall {} MiB; highest {} MiB \
         of a high-water mark of {} MiB",
        pool / MIB,
        base / MIB,
        reached / MIB,
        short / MIB,
        highest / MIB,
        high_water() / MIB
    );
    assert!(pool > base, "the fixture: the pool counted no cache room");
    assert!(
        matches!(answer, Err(RunError::StatementMemory { .. })),
        "a statement past the pool without the room, the cut short, was not refused by its share: {answer:?}"
    );
    assert!(reached > base && reached <= base + MIB, "it was refused at {} MiB, not once past the pool without the room", reached / MIB);
    assert_eq!(refused, 1, "it was not refused as the full pool's largest excess");
    assert_eq!(made, 1, "a sizing cut again after a cut fell short, before the next sample");
    assert!(short > 0, "a cut whose blocks a reader held counted no shortfall");
    assert_eq!(borrowed, 0, "blocks a reader held were lent to the statement");
    assert!(highest <= high_water() + MIB, "the memory passed the high-water mark by more than a sizing: {} MiB", highest / MIB);
}

/// A SECOND BORROWER, THE ROOM LENT, IS JUDGED AGAINST THE POOL WITHOUT IT
/// (ledger L-2534, security's condition 2b). A first statement grows until
/// the cache has given all the room it can — the ledger full, or a cut short
/// at the cache's floor — and holds it, sizing again every millisecond as a
/// statement that computes does. A second then grows past its equal share.
/// The room is not promised twice: no cut is made for it. The pool it is
/// judged against is the pool without the cache's room and with what the
/// cache gave: while what the pool holds is within it, admission stays open
/// and no one is refused; once past it, the work-conserving share refuses
/// the largest excess, the first, as the pool's refusal, and the second goes
/// on, borrowing what the first left — never refused by admission.
#[test]
fn a_second_borrower_while_the_room_is_lent_is_judged_by_the_share_against_the_pool_without_it() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, _) = warm_cache(false);
    let store = Store::new();
    let (pool, base) = publish(&cache, 0);
    let room = pool - base;
    let (full, shortfall) = (POOL_FULL_REFUSALS.load(Relaxed), CACHE_CUT_SHORTFALL_BYTES.load(Relaxed));
    let (lent_tx, lent) = std::sync::mpsc::channel::<u64>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let first = {
        let g = Graph::new(store.clone(), Realm(7_300), Namespace(1));
        std::thread::spawn(move || {
            with_statement_charge_for_test(&g, |size| {
                let mut held = 0;
                let mut grew = Ok(());
                while grew.is_ok()
                    && held < pool
                    && granted_since_sample() < room
                    && CACHE_CUT_SHORTFALL_BYTES.load(Relaxed) == shortfall
                {
                    held += MIB;
                    grew = size(held);
                }
                let _ = lent_tx.send(held);
                grew?;
                // Holding it, sizing again as a statement that computes does,
                // until released; refused, it holds what it held until then,
                // as a statement unwinding does, so the second's figures
                // count it.
                let held_on = loop {
                    match released.recv_timeout(Duration::from_millis(1)) {
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                            if let Err(e) = size(held) {
                                break Err(e);
                            }
                        }
                        _ => break Ok(()),
                    }
                };
                if held_on.is_err() {
                    let _ = released.recv_timeout(Duration::from_secs(60));
                }
                held_on
            })
        })
    };
    let first_held = lent.recv_timeout(Duration::from_secs(20)).expect("the fixture: the first borrower never took the room");
    let (granted, cuts) = (granted_since_sample().min(room), CACHE_CUTS.load(Relaxed));
    let given = base + granted;
    // The second grows a mebibyte a sizing, its admission stepped while what
    // the pool holds is within the pool given; it notes the holding at which
    // the share's refusal is first seen.
    let mut state = GovernorState::default();
    let mut open_within = true;
    let mut seen = None;
    let g = Graph::new(store.clone(), Realm(7_301), Namespace(1));
    let grows_to = given / 2 + 128 * MIB;
    let second = with_statement_charge_for_test(&g, |size| {
        let mut held = 0;
        while held < grows_to {
            held += MIB;
            let holding = statements() + MIB;
            // Noted before its own refusal is answered: one of the second
            // is told with the pool it was seen at.
            let sized = size(held);
            if seen.is_none() && POOL_FULL_REFUSALS.load(Relaxed) != full {
                seen = Some(holding);
            }
            sized?;
            if holding < given {
                open_within &= state.step(rss(&cache, 0), CEILING) == Admission::Open;
            }
            if held.is_multiple_of(4 * MIB) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        Ok::<(), RunError>(())
    });
    let cuts_after = CACHE_CUTS.load(Relaxed);
    drop(release);
    let first = first.join().expect("the first borrower's thread");
    let refused = POOL_FULL_REFUSALS.load(Relaxed) - full;
    drop(figures);
    println!(
        "pool {} MiB, its cache room {} MiB; the first held {} MiB, lent {} MiB in {} cuts; the pool given {} MiB; the \
         share's refusal seen with the pool holding {:?} MiB; the second grew to {} MiB: {second:?}; the first ended \
         {first:?}",
        pool / MIB,
        room / MIB,
        first_held / MIB,
        granted / MIB,
        cuts,
        given / MIB,
        seen.map(|s| s / MIB),
        grows_to / MIB
    );
    assert!(first_held > base, "the fixture: the first borrower held {} MiB, within the pool without the room", first_held / MIB);
    assert!(granted > 0, "the fixture: the cache lent the first borrower nothing");
    assert_eq!(cuts_after, cuts, "the cache was cut for the second borrower, the room it could give lent already");
    assert!(open_within, "admission left Open while the second borrower grew within the pool given");
    let seen = seen.unwrap_or_else(|| {
        panic!("the pool past the pool given refused no one as the second grew: the first ended {first:?}, the second {second:?}")
    });
    assert!(seen > given, "a statement was refused with the pool holding {} MiB of the {} MiB given", seen / MIB, given / MIB);
    assert_eq!(
        refused, 1,
        "the full pool refused {refused} statements, not its largest excess alone: the first ended {first:?}, the second \
         {second:?}"
    );
    // Refused at its own sizing, it is answered the share's refusal; from the
    // second's, its flag is set, and its next sizing stops at the checkpoint.
    assert!(
        matches!(first, Err(RunError::StatementMemory { .. } | RunError::Cancelled)),
        "the largest excess, the first borrower, was not refused by the share: {first:?}"
    );
    assert!(second.is_ok(), "the second borrower was refused: {second:?}");
}
