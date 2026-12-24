// Real threads, and no clock: a statement's meter is its thread's, so each of
// the statements in flight beside the one under test needs a thread of its
// own. They size once and wait on a channel; the test drives every step from
// its own thread.
#![allow(clippy::disallowed_methods)]
//! A statement's sizing cuts the block cache a step at most, and a reader's
//! blocks do not stop the cuts (ledger L-2534's review). A cut is granted
//! what its own evictions freed: the blocks a reader holds leave the cache
//! but not the process's memory, so they are granted to no one, and the cut
//! asks again for what they left, within its step. Only a cut that freed
//! nothing, or whose lowering evicted nothing, stops the cuts until the
//! governor's next sample.
//!
//! The process's memory is the neighbouring tests' model of it: what the
//! process holds besides the cache and statements (a constant), what the
//! cache holds, the blocks a reader holds that the cache let go of — still
//! in memory while the reader holds them — and what statements hold by their
//! meters, sampled in the server's order. Every step is the test's, on one
//! thread; the statements beside the one under test wait.
//!
//! A sizing that jumps past the pool given by more than a step finishes its
//! cuts inside it, a step at a time, before it is judged (ledger L-2534's
//! second review): judged with one step given, it was refused, though within
//! its share of the whole pool and the cache had the room to give. No single
//! cut passes a step, the cut lock is let go between steps, and the
//! statement's stop is asked between them; it is answered once the pool
//! given covers what the pool holds, and refused only past what the cuts
//! that could be made gave.
//!
//! The tests share the process's figures, so they run one at a time.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Barrier, Mutex};
use std::thread::JoinHandle;

use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{
    CACHE_CUT_EVICTED_BYTES, CACHE_CUT_LATCHES, CACHE_CUT_SHORTFALL_BYTES, CACHE_CUT_STEP, CACHE_CUTS, POOL_FULL_REFUSALS,
    SIZINGS_CUT_MORE_THAN_ONCE, STATEMENT_BOUND_REFUSALS, STATEMENT_POOL, STATEMENT_POOL_CACHE_ROOM,
    STATEMENT_SHARE_FLOOR, granted_since_sample, leaving_bytes, publish_pool, result_bytes, sample_borrowed_bytes,
    set_cut_step_hook_for_test, statement_bytes, transaction_bytes, with_statement_charge_for_test,
};
use engram_graph::{Graph, RunError};
use engram_key::{Namespace, Realm};
use engram_server::statement_pool;
use engram_store::Store;
use engram_store::paged::BlockCache;

const MIB: u64 = 1024 * 1024;

/// The ceiling governed.
const CEILING: u64 = 2048 * MIB;

/// What the process holds besides the block cache and statements, in the
/// model.
const BESIDES: u64 = 560 * MIB;

/// The cache's budget, floor and what it holds when warm: 1,024 MiB of
/// blocks of 64 KiB, 960 MiB of them above its floor.
const BUDGET: usize = 1536 << 20;
const FLOOR: usize = 64 << 20;
const WARM: u64 = 1024 * MIB;
const BLOCK: u64 = 64 << 10;

/// The block cache's shards: a lowering of its target evicts each shard to
/// its part of the target, so it may evict up to a block a shard past what
/// it was asked.
const SHARDS: u64 = 8;

/// One block in this many a reader holds, in the test of a reader's blocks.
const HELD_EVERY: u64 = 16;

/// The sizings between two of the governor's samples: a statement growing a
/// mebibyte a sizing, 4 MiB a millisecond, against a sample every 100 ms.
const SIZINGS_A_SAMPLE: u64 = 400;

static SERIAL: Mutex<()> = Mutex::new(());

/// A block a reader holds, as the cache handed it out.
type Handle = Arc<dyn std::any::Any + Send + Sync>;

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
    }
}

/// A warm cache registered as the server registers its own, and the handles
/// of the blocks a reader holds: one in `held_every`, or none.
fn warm_cache(held_every: Option<u64>) -> (Arc<BlockCache>, Vec<Handle>) {
    let cache = BlockCache::new(BUDGET);
    cache.set_floor_bytes_for_test(FLOOR);
    let mut handles = Vec::new();
    for i in 0..WARM / BLOCK {
        let handle = cache.admit_for_test(7, i * 4096, BLOCK as usize);
        if held_every.is_some_and(|n| i % n == 0) {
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

/// What the pool holds as the share judges it full: what statements, held
/// results and open transactions hold, less what refused statements hold
/// until they unwind.
fn pool_held() -> u64 {
    statements().saturating_sub(leaving_bytes())
}

/// The pool a sizing is judged against now: the pool the governor published
/// without the cache's room, and with what the cache has given since.
fn pool_given() -> u64 {
    let (pool, room) = (STATEMENT_POOL.load(Relaxed), STATEMENT_POOL_CACHE_ROOM.load(Relaxed));
    let room = room.min(pool);
    pool - room + granted_since_sample().min(room)
}

/// The blocks a reader holds that the cache let go of: the reader's handle
/// is the block's last.
fn let_go(handles: &[Handle]) -> u64 {
    handles.iter().filter(|h| Arc::strong_count(h) == 1).count() as u64 * BLOCK
}

/// One governor sample, in the server's order: the cache's room, then the
/// process's memory and the statements', then the borrow ledger; then the
/// pool, its cache room and the ledger read, published, and what statements
/// borrow past their shares taken. The pool, and the pool without the
/// cache's room.
fn sample(cache: &BlockCache, handles: &[Handle]) -> (u64, u64) {
    let room = (cache.resident_bytes() as u64).saturating_sub(cache.floor_bytes() as u64);
    let held = statements();
    let rss = BESIDES + cache.resident_bytes() as u64 + let_go(handles) + held;
    let granted = granted_since_sample();
    let pool = statement_pool(rss, CEILING, held, room);
    let without = statement_pool(rss, CEILING, held, 0);
    publish_pool(pool, pool - without, granted);
    let _ = sample_borrowed_bytes();
    (pool, without)
}

/// A statement in `realm` on a thread of its own that holds `bytes` once it
/// has sized and waits until its sender drops; how it ended.
fn waiting(store: &Store, realm: u32, bytes: u64) -> (Sender<()>, JoinHandle<Result<(), RunError>>) {
    let (sized_tx, sized) = channel::<()>();
    let (release, released) = channel::<()>();
    let g = Graph::new(store.clone(), Realm(realm), Namespace(1));
    let thread = std::thread::spawn(move || {
        with_statement_charge_for_test(&g, |size| {
            let answer = size(bytes);
            let _ = sized_tx.send(());
            let _ = released.recv();
            answer
        })
    });
    sized.recv().expect("the fixture: a waiting statement's thread ended before it sized");
    (release, thread)
}

/// The share's refusals: for every reason, and a full pool's.
fn refusals() -> (u64, u64) {
    (STATEMENT_BOUND_REFUSALS.load(Relaxed), POOL_FULL_REFUSALS.load(Relaxed))
}

/// A READER'S BLOCKS LEAVE A CUT SHORT AND DO NOT STOP THE CUTS (ledger
/// L-2534's review). A cut counted the blocks a reader held as progress, and
/// any of them left its grant short of its ask, which stopped every sizing
/// cutting until the next sample: a statement growing 4 MiB a millisecond
/// was refused as the full pool's largest excess after two cuts. A reader
/// holds one block in sixteen of a warm cache. Beside three statements in
/// realms of their own, a statement grows a mebibyte a sizing, 400 sizings
/// to a sample, to 384 MiB past the pool without the cache's room and past
/// its equal share. No cut frees nothing, so none stops the cuts: the
/// statement is answered and never judged past the pool the cache has given.
/// The reader's blocks are granted to no one, counted short, and the cuts
/// evicted more than they granted.
#[test]
fn a_readers_blocks_leave_a_cut_short_and_do_not_stop_the_cuts() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, handles) = warm_cache(Some(HELD_EVERY));
    let store = Store::new();
    let others: Vec<_> = (1..=3).map(|i| waiting(&store, 7_400 + i, MIB)).collect();
    let (pool, base) = sample(&cache, &handles);
    let share = pool / 4;
    let grows_to = base + 384 * MIB;
    let (cuts, shortfall, evicted, refused) = (
        CACHE_CUTS.load(Relaxed),
        CACHE_CUT_SHORTFALL_BYTES.load(Relaxed),
        CACHE_CUT_EVICTED_BYTES.load(Relaxed),
        refusals(),
    );
    let g = Graph::new(store.clone(), Realm(7_400), Namespace(1));
    let (answer, past_given, granted) = with_statement_charge_for_test(&g, |size| {
        let (mut held, mut sizings, mut past_given, mut granted) = (0, 0u64, Vec::new(), 0u64);
        while held < grows_to {
            held += MIB;
            if let Err(e) = size(held) {
                return (Err(e), past_given, granted);
            }
            sizings += 1;
            let (holding, given) = (pool_held(), pool_given());
            if holding > given {
                past_given.push((held / MIB, holding / MIB, given / MIB));
            }
            if sizings.is_multiple_of(SIZINGS_A_SAMPLE) {
                granted += granted_since_sample();
                let _ = sample(&cache, &handles);
            }
        }
        (Ok(()), past_given, granted + granted_since_sample())
    });
    let ended: Vec<Result<(), RunError>> = others
        .into_iter()
        .map(|(release, thread)| {
            drop(release);
            thread.join().expect("a waiting statement's thread")
        })
        .collect();
    let made = CACHE_CUTS.load(Relaxed) - cuts;
    let short = CACHE_CUT_SHORTFALL_BYTES.load(Relaxed) - shortfall;
    let evicted = CACHE_CUT_EVICTED_BYTES.load(Relaxed) - evicted;
    let moved = (refusals().0 - refused.0, refusals().1 - refused.1);
    let reader_let_go = let_go(&handles);
    drop(handles);
    drop(figures);
    println!(
        "pool {} MiB, without the cache's room {} MiB, share {} MiB; grew to {} MiB; cuts {made}, evicted {} MiB, \
         granted {} MiB, short {} MiB; the reader's blocks let go {} MiB",
        pool / MIB,
        base / MIB,
        share / MIB,
        grows_to / MIB,
        evicted / MIB,
        granted / MIB,
        short / MIB,
        reader_let_go / MIB
    );
    assert!(grows_to > share, "the fixture: the statement does not grow past its equal share");
    assert!(reader_let_go > 0, "the fixture: no cut let go of a block the reader held");
    assert!(answer.is_ok(), "a statement whose cuts a reader's blocks left short was refused: {answer:?}");
    assert!(ended.iter().all(Result::is_ok), "a waiting statement within its share was refused: {ended:?}");
    assert_eq!(moved, (0, 0), "a statement was refused past its share, or as a full pool's largest excess");
    assert!(past_given.is_empty(), "the statement was judged past the pool the cache had given (held, holding, given): {past_given:?}");
    assert!(made >= 384 / 64, "the sizings made {made} cuts, fewer than a step of what the statement grew by");
    assert!(short > 0, "a cut a reader's blocks left short counted no shortfall");
    assert!(evicted > granted, "the cuts granted {granted} bytes of the {evicted} they evicted, a reader's blocks among them");
}

/// What the cuts of the sizings `f` makes on this thread evicted, cut by
/// cut: read before it, after its first cut and after each further one
/// (`set_cut_step_hook_for_test`), and at its end.
fn cut_by_cut<R>(f: impl FnOnce() -> R) -> (R, Vec<u64>) {
    let seen = Rc::new(RefCell::new(vec![CACHE_CUT_EVICTED_BYTES.load(Relaxed)]));
    let into = Rc::clone(&seen);
    set_cut_step_hook_for_test(Some(Box::new(move |_| into.borrow_mut().push(CACHE_CUT_EVICTED_BYTES.load(Relaxed)))));
    let out = f();
    set_cut_step_hook_for_test(None);
    seen.borrow_mut().push(CACHE_CUT_EVICTED_BYTES.load(Relaxed));
    let per = seen.borrow().windows(2).map(|w| w[1] - w[0]).filter(|&e| e > 0).collect();
    (out, per)
}

/// The most one cut may evict: a lowering evicts each shard to its part of
/// the target, a block a shard past a step at most.
fn bound() -> u64 {
    CACHE_CUT_STEP.load(Relaxed) + SHARDS * BLOCK
}

fn mib(v: &[u64]) -> Vec<u64> {
    v.iter().map(|b| b.div_ceil(MIB)).collect()
}

/// A SIZING THAT JUMPS PAST THE POOL GIVEN IS CUT A STEP AT A TIME, INSIDE
/// IT, AND ANSWERED (ledger L-2534's second review). A statement alone in
/// flight sizes 600 MiB past the pool without the cache's room at once,
/// within its share of the whole pool. Its first cut evicted a step, and
/// judged against the pool given with that step it was refused as the full
/// pool's largest excess, the cache holding 896 MiB more of room. Its cuts
/// are finished inside the sizing, a step each: answered, the pool given
/// covering what the pool holds, no cut past a step.
#[test]
fn a_sizing_that_jumps_past_the_pool_given_is_cut_a_step_at_a_time_and_answered() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, _) = warm_cache(None);
    let (pool, base) = sample(&cache, &[]);
    let jump = base + 600 * MIB;
    let g = Graph::new(Store::new(), Realm(7_500), Namespace(1));
    let (cuts, more, refused) = (CACHE_CUTS.load(Relaxed), SIZINGS_CUT_MORE_THAN_ONCE.load(Relaxed), refusals());
    let ((first, (holding, given)), per) = cut_by_cut(|| {
        with_statement_charge_for_test(&g, |size| {
            let first = size(jump);
            (first, (pool_held(), pool_given()))
        })
    });
    let made = CACHE_CUTS.load(Relaxed) - cuts;
    let more = SIZINGS_CUT_MORE_THAN_ONCE.load(Relaxed) - more;
    let moved = (refusals().0 - refused.0, refusals().1 - refused.1);
    drop(figures);
    println!(
        "pool {} MiB, without the cache's room {} MiB; jumped to {} MiB: {made} cuts, each evicting {:?} MiB; the \
         pool held {} MiB of the {} MiB given; sizings cut more than once {more}; refused {moved:?}; {first:?}",
        pool / MIB,
        base / MIB,
        jump / MIB,
        mib(&per),
        holding / MIB,
        given / MIB
    );
    assert!(jump < pool, "the fixture: the jump is past the whole pool");
    assert!(first.is_ok(), "a sizing within its share that jumped past the pool given was refused: {first:?}");
    assert!(per.iter().all(|&e| e <= bound()), "a cut evicted past a step: {:?} MiB", mib(&per));
    assert!(holding <= given, "answered with the pool given short of what the pool holds");
    assert_eq!(more, 1, "the sizing was not counted as cut more than once");
    assert!((2..=600 / 64 + 2).contains(&made), "the jump's sizing made {made} cuts for 600 MiB in steps of 64");
    assert_eq!(moved, (0, 0), "a statement was refused past its share, or as a full pool's largest excess");
}

/// TWO STATEMENTS JUMPING TOGETHER, each in a realm of its own and within its
/// share of the whole pool, 600 MiB between them past the pool without the
/// cache's room: their cuts are taken in turn, the lock let go between
/// steps, and both are answered, the pool given covering what both hold.
#[test]
fn two_statements_jumping_together_are_both_cut_for_and_answered() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, _) = warm_cache(None);
    let (pool, base) = sample(&cache, &[]);
    let each = base / 2 + 300 * MIB;
    let store = Store::new();
    let (cuts, evicted, refused) = (CACHE_CUTS.load(Relaxed), CACHE_CUT_EVICTED_BYTES.load(Relaxed), refusals());
    let together = Arc::new(Barrier::new(2));
    let threads: Vec<_> = [7_601u32, 7_602]
        .into_iter()
        .map(|realm| {
            let (g, together) = (Graph::new(store.clone(), Realm(realm), Namespace(1)), Arc::clone(&together));
            std::thread::spawn(move || {
                with_statement_charge_for_test(&g, |size| {
                    together.wait();
                    let answer = size(each);
                    // Both sized: what the pool holds and is given, read
                    // before either ends.
                    together.wait();
                    let seen = (pool_held(), pool_given());
                    together.wait();
                    (answer, seen)
                })
            })
        })
        .collect();
    let ended: Vec<_> = threads.into_iter().map(|t| t.join().expect("a jumping statement's thread")).collect();
    let made = CACHE_CUTS.load(Relaxed) - cuts;
    let evicted = CACHE_CUT_EVICTED_BYTES.load(Relaxed) - evicted;
    let moved = (refusals().0 - refused.0, refusals().1 - refused.1);
    drop(figures);
    println!(
        "pool {} MiB, without the cache's room {} MiB; two jumped to {} MiB each: {made} cuts evicted {} MiB; {ended:?}",
        pool / MIB,
        base / MIB,
        each / MIB,
        evicted / MIB
    );
    assert!(2 * each < pool && each <= pool / 2, "the fixture: each within its share of the whole pool");
    assert!(ended.iter().all(|(a, _)| a.is_ok()), "a statement jumping beside another was refused: {ended:?}");
    assert!(
        ended.iter().all(|(_, (holding, given))| holding <= given),
        "answered with the pool given short of what the pool holds: {ended:?}"
    );
    assert!(evicted <= made * bound(), "{made} cuts evicted {} MiB, past a step each", evicted / MIB);
    assert!(made >= 2, "the two jumps were cut for in {made} cuts");
    assert_eq!(moved, (0, 0), "a statement was refused past its share, or as a full pool's largest excess");
}

/// A JUMP WITH HALF THE CACHE PINNED. A reader holds every other block: each
/// step's cut evicts a step and gives what it freed, half of it, the rest
/// granted to no one and counted short. The cuts go on, a step each, until
/// the pool given covers the jump: answered, no cut past a step.
#[test]
fn a_jump_with_half_the_cache_pinned_is_cut_for_until_covered() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, handles) = warm_cache(Some(2));
    let (pool, base) = sample(&cache, &handles);
    let jump = base + 300 * MIB;
    let g = Graph::new(Store::new(), Realm(7_700), Namespace(1));
    let (short, refused) = (CACHE_CUT_SHORTFALL_BYTES.load(Relaxed), refusals());
    let ((first, (holding, given)), per) = cut_by_cut(|| {
        with_statement_charge_for_test(&g, |size| {
            let first = size(jump);
            (first, (pool_held(), pool_given()))
        })
    });
    let short = CACHE_CUT_SHORTFALL_BYTES.load(Relaxed) - short;
    let moved = (refusals().0 - refused.0, refusals().1 - refused.1);
    let pinned_let_go = let_go(&handles);
    drop(handles);
    drop(figures);
    println!(
        "pool {} MiB, without the cache's room {} MiB; jumped to {} MiB with half the cache pinned: cuts evicting {:?} \
         MiB, short {} MiB, the pinned blocks let go {} MiB; the pool held {} MiB of the {} MiB given; {first:?}",
        pool / MIB,
        base / MIB,
        jump / MIB,
        mib(&per),
        short / MIB,
        pinned_let_go / MIB,
        holding / MIB,
        given / MIB
    );
    assert!(first.is_ok(), "a jump the cache's unpinned blocks could cover was refused: {first:?}");
    assert!(per.iter().all(|&e| e <= bound()), "a cut evicted past a step: {:?} MiB", mib(&per));
    assert!(holding <= given, "answered with the pool given short of what the pool holds");
    assert!(short > 0 && pinned_let_go > 0, "no cut was left short by the pinned blocks");
    assert!(per.len() > 300 / 64, "the pinned half took no more cuts than an unpinned cache would");
    assert_eq!(moved, (0, 0), "a statement was refused past its share, or as a full pool's largest excess");
}

/// A JUMP PAST THE WHOLE POOL is still refused, once the cuts that could be
/// made have been: every step the cache had to give, none past a step, and
/// the pool given still short of what it holds.
#[test]
fn a_jump_past_the_whole_pool_is_refused_after_the_cuts_that_could_be_made() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, _) = warm_cache(None);
    let (pool, base) = sample(&cache, &[]);
    let jump = pool + 64 * MIB;
    let g = Graph::new(Store::new(), Realm(7_800), Namespace(1));
    let (cuts, refused) = (CACHE_CUTS.load(Relaxed), refusals());
    let (first, per) = cut_by_cut(|| with_statement_charge_for_test(&g, |size| size(jump)));
    let made = CACHE_CUTS.load(Relaxed) - cuts;
    let moved = (refusals().0 - refused.0, refusals().1 - refused.1);
    let left = cache.resident_bytes() as u64;
    drop(figures);
    println!(
        "pool {} MiB, without the cache's room {} MiB; jumped to {} MiB: {made} cuts evicting {:?} MiB, the cache left \
         {} MiB; refused {moved:?}; {first:?}",
        pool / MIB,
        base / MIB,
        jump / MIB,
        mib(&per),
        left / MIB
    );
    assert!(
        matches!(first, Err(RunError::StatementMemory { .. })),
        "a jump past the whole pool was not refused: {first:?}"
    );
    assert!(per.iter().all(|&e| e <= bound()), "a cut evicted past a step: {:?} MiB", mib(&per));
    assert!(made > 1 && left <= FLOOR as u64 + SHARDS * BLOCK, "refused before the cuts that could be made: {made}, the cache left {} MiB", left / MIB);
    assert_eq!(moved, (1, 1), "the jump was not refused once, as a full pool's largest excess");
}

/// A SAMPLE BETWEEN TWO STEPS (ledger L-2534's second review). The server's
/// sample republishes the pool and takes the ledger of what was granted down
/// by what it read; where the process's memory has not yet shown what the
/// cuts freed, the pool given after it is less than before, and the next
/// step, given a step, leaves it no more than it was. Ended there, the
/// statement within its share was refused after all. The sample lands after
/// the second cut, read as though the cache had not fallen: the steps go on
/// from the pool it published, and the statement is answered.
#[test]
fn a_sample_between_two_steps_does_not_end_the_cuts() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, _) = warm_cache(None);
    let (pool, base) = sample(&cache, &[]);
    let jump = base + 600 * MIB;
    let g = Graph::new(Store::new(), Realm(7_950), Namespace(1));
    let refused = refusals();
    let sampled = Rc::new(RefCell::new(None));
    let into = Rc::clone(&sampled);
    let shown = cache.resident_bytes() as u64;
    let room_cache = Arc::clone(&cache);
    set_cut_step_hook_for_test(Some(Box::new(move |more| {
        if more == 1 && into.borrow().is_none() {
            // The memory as read: the cache still holding what it held
            // before the cuts, the statement what it holds now.
            let held = statements();
            let rss = BESIDES + shown + held;
            let room = (room_cache.resident_bytes() as u64).saturating_sub(room_cache.floor_bytes() as u64);
            let granted = granted_since_sample();
            let (now, without) = (statement_pool(rss, CEILING, held, room), statement_pool(rss, CEILING, held, 0));
            let given_before = pool_given();
            publish_pool(now, now - without, granted);
            *into.borrow_mut() = Some((given_before, pool_given()));
        }
    })));
    let (first, (holding, given)) = with_statement_charge_for_test(&g, |size| {
        let first = size(jump);
        (first, (pool_held(), pool_given()))
    });
    set_cut_step_hook_for_test(None);
    let moved = (refusals().0 - refused.0, refusals().1 - refused.1);
    let at_sample = *sampled.borrow();
    drop(figures);
    println!(
        "pool {} MiB, without the cache's room {} MiB; jumped to {} MiB; the sample between two steps took the pool \
         given from and to {:?} MiB; the pool held {} MiB of the {} MiB given; refused {moved:?}; {first:?}",
        pool / MIB,
        base / MIB,
        jump / MIB,
        at_sample.map(|(a, b)| (a / MIB, b / MIB)),
        holding / MIB,
        given / MIB
    );
    let Some((before, after)) = at_sample else {
        panic!("the set-up: no sample landed between two steps");
    };
    assert!(after < before, "the set-up: the sample left the pool given where it was");
    assert!(first.is_ok(), "a sample between two steps ended the cuts and the statement was refused: {first:?}");
    assert!(holding <= given, "answered with the pool given short of what the pool holds");
    assert_eq!(moved, (0, 0), "a statement was refused past its share, or as a full pool's largest excess");
}

/// A SAMPLE BETWEEN THE FIRST CUT AND THE REST (ledger L-2534's second
/// review). The pool given that the further cuts start from was given by the
/// sizing's first cut; a sample landing after it and before them, read as
/// though the cache had not fallen, leaves the pool given less than that,
/// and the next step, given a step, no more than it was. Counted from where
/// the further cuts begin, that sample was taken for none, and the steps
/// ended there: the statement within its share was refused. The count is
/// read before the first cut: the steps go on, and it is answered.
#[test]
fn a_sample_between_the_first_cut_and_the_rest_does_not_end_the_cuts() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, _) = warm_cache(None);
    let (pool, base) = sample(&cache, &[]);
    let jump = base + 600 * MIB;
    let g = Graph::new(Store::new(), Realm(7_960), Namespace(1));
    let refused = refusals();
    let sampled = Rc::new(RefCell::new(None));
    let into = Rc::clone(&sampled);
    let shown = cache.resident_bytes() as u64;
    let room_cache = Arc::clone(&cache);
    // Run as the further cuts begin, the first made: the sample lands
    // between the two.
    set_cut_step_hook_for_test(Some(Box::new(move |more| {
        if more == 0 && into.borrow().is_none() {
            let held = statements();
            let rss = BESIDES + shown + held;
            let room = (room_cache.resident_bytes() as u64).saturating_sub(room_cache.floor_bytes() as u64);
            let granted = granted_since_sample();
            let (now, without) = (statement_pool(rss, CEILING, held, room), statement_pool(rss, CEILING, held, 0));
            let given_before = pool_given();
            publish_pool(now, now - without, granted);
            *into.borrow_mut() = Some((given_before, pool_given()));
        }
    })));
    let (first, (holding, given)) = with_statement_charge_for_test(&g, |size| {
        let first = size(jump);
        (first, (pool_held(), pool_given()))
    });
    set_cut_step_hook_for_test(None);
    let moved = (refusals().0 - refused.0, refusals().1 - refused.1);
    let at_sample = *sampled.borrow();
    drop(figures);
    println!(
        "pool {} MiB, without the cache's room {} MiB; jumped to {} MiB; the sample after the first cut took the pool \
         given from and to {:?} MiB; the pool held {} MiB of the {} MiB given; refused {moved:?}; {first:?}",
        pool / MIB,
        base / MIB,
        jump / MIB,
        at_sample.map(|(a, b)| (a / MIB, b / MIB)),
        holding / MIB,
        given / MIB
    );
    let Some((before, after)) = at_sample else {
        panic!("the set-up: no sample landed after the first cut");
    };
    assert!(after < before, "the set-up: the sample left the pool given where it was");
    assert!(first.is_ok(), "a sample after the first cut ended the cuts and the statement was refused: {first:?}");
    assert!(holding <= given, "answered with the pool given short of what the pool holds");
    assert_eq!(moved, (0, 0), "a statement was refused past its share, or as a full pool's largest excess");
}

/// A STOP BETWEEN STEPS: the statement's stop, set after its second cut, is
/// read before the third, and the sizing ends as stopped, neither cut for
/// further nor refused.
#[test]
fn a_stop_between_two_steps_ends_the_sizing_as_stopped() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, _) = warm_cache(None);
    let (_, base) = sample(&cache, &[]);
    let jump = base + 600 * MIB;
    let g = Graph::new(Store::new(), Realm(7_900), Namespace(1));
    let stop = Arc::new(AtomicBool::new(false));
    let (cuts, refused) = (CACHE_CUTS.load(Relaxed), refusals());
    let set = Arc::clone(&stop);
    set_cut_step_hook_for_test(Some(Box::new(move |more| {
        if more == 1 {
            set.store(true, Relaxed);
        }
    })));
    let first = engram_graph::with_cancel(Some(Arc::clone(&stop)), || {
        with_statement_charge_for_test(&g, |size| size(jump))
    });
    set_cut_step_hook_for_test(None);
    let made = CACHE_CUTS.load(Relaxed) - cuts;
    let moved = (refusals().0 - refused.0, refusals().1 - refused.1);
    drop(figures);
    println!("jumped to {} MiB, stopped after the second cut: {made} cuts; refused {moved:?}; {first:?}", jump / MIB);
    assert!(matches!(first, Err(RunError::Cancelled)), "the sizing did not end as stopped: {first:?}");
    assert_eq!(made, 2, "the stop between steps was not read before the next cut");
    assert_eq!(moved, (0, 0), "a stopped sizing was refused");
}

// Ledger L-2534's third review: what a lowering gives is counted by the
// target, whoever evicted for it, and the cuts give up only at the floor.

/// Readers evicting for every lowering on this thread: between a lowering's
/// store of its target and its loop over the shards, blocks of a segment the
/// cache holds none of are admitted, each evicting its shard down to its part
/// of the lowered target as a reader's admission does from another thread,
/// until the cache holds no more than the target (`None`: every shard brought
/// down, the loop left nothing to evict) or until the readers have evicted
/// the fall's `n`th part (`Some(n)`). Until set again.
fn readers_evict_for_each_lowering(cache: &Arc<BlockCache>, part: Option<u64>) {
    let (cache, next) = (Arc::clone(cache), Rc::new(std::cell::Cell::new(0u64)));
    engram_store::paged::set_after_target_stored_hook_for_test(Some(Box::new(move || {
        let target = cache.target_bytes() as u64;
        let held = cache.resident_bytes() as u64;
        let down_to = match part {
            None => target,
            Some(n) => held - held.saturating_sub(target) / n,
        };
        for _ in 0..16 * 1024 {
            if cache.resident_bytes() as u64 <= down_to {
                break;
            }
            let k = next.get();
            next.set(k + 1);
            let _ = cache.admit_for_test(8, k * 4096, BLOCK as usize);
        }
    })));
}

/// Readers on threads of their own, admitting again, at random, the blocks
/// the warm cache held — each taking its shard's lock as a hit does, and
/// faulting back in what a cut let go of — each keeping the last `pin` of
/// its blocks, which a cut then evicts and memory keeps.
struct Readers {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<u64>>,
}

impl Readers {
    fn start(cache: &Arc<BlockCache>, pin: usize) -> Readers {
        let stop = Arc::new(AtomicBool::new(false));
        let threads = (0..4u64)
            .map(|r| {
                let (cache, stop) = (Arc::clone(cache), Arc::clone(&stop));
                std::thread::spawn(move || {
                    let (mut i, mut reads, mut kept) = (r * 7_919 + 1, 0u64, std::collections::VecDeque::new());
                    while !stop.load(Relaxed) {
                        i = i.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                        let handle = cache.admit_for_test(7, (i >> 17) % (WARM / BLOCK) * 4096, BLOCK as usize);
                        if pin > 0 {
                            kept.push_back(handle);
                            if kept.len() > pin {
                                kept.pop_front();
                            }
                        }
                        reads += 1;
                    }
                    reads
                })
            })
            .collect();
        Readers { stop, threads }
    }

    /// Stop them: the reads they made.
    fn end(self) -> u64 {
        self.stop.store(true, Relaxed);
        self.threads.into_iter().map(|t| t.join().expect("a reader")).sum()
    }
}

/// A LOWERING THE READERS EVICTED FOR GIVES WHAT THE TARGET FELL (ledger
/// L-2534's third review). Once a lowering stores its target, a read's
/// admission into a shard its loop has not reached evicts that shard down to
/// it; where the readers reach every shard first, the loop evicts nothing.
/// Taken for a cache with nothing left, that latched the cuts and published
/// the pool without the room: a 600 MiB jump within its share was refused,
/// the cache holding 786 MiB. Here the readers evict for every lowering, all
/// of it: the jump is answered, nothing latches, and the cache's target and
/// the grants add up to no more than it held at the sample.
#[test]
fn a_lowering_the_readers_evicted_for_is_given_its_fall_and_latches_nothing() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, _) = warm_cache(None);
    let (pool, base) = sample(&cache, &[]);
    let jump = base + 600 * MIB;
    readers_evict_for_each_lowering(&cache, None);
    let g = Graph::new(Store::new(), Realm(8_100), Namespace(1));
    let (latches, refused) = (CACHE_CUT_LATCHES.load(Relaxed), refusals());
    let (first, (holding, given)) = with_statement_charge_for_test(&g, |size| {
        let first = size(jump);
        (first, (pool_held(), pool_given()))
    });
    engram_store::paged::set_after_target_stored_hook_for_test(None);
    let latched = CACHE_CUT_LATCHES.load(Relaxed) - latches;
    let moved = (refusals().0 - refused.0, refusals().1 - refused.1);
    let (target, granted, left) = (cache.target_bytes() as u64, granted_since_sample(), cache.resident_bytes() as u64);
    drop(figures);
    println!(
        "pool {} MiB, without the cache's room {} MiB; jumped to {} MiB, the readers evicting for every lowering: \
         latches {latched}, target {} MiB, granted {} MiB, the cache left {} MiB; refused {moved:?}; {first:?}",
        pool / MIB,
        base / MIB,
        jump / MIB,
        target / MIB,
        granted / MIB,
        left / MIB
    );
    assert!(first.is_ok(), "a sizing whose lowerings the readers evicted for was refused: {first:?}");
    assert_eq!(latched, 0, "a lowering the readers evicted for latched the cuts");
    assert!(holding <= given, "answered with the pool given short of what the pool holds");
    assert!(target + granted <= WARM, "the target and the grants add up past what the cache held at the sample");
    assert_eq!(moved, (0, 0), "a statement was refused past its share, or as a full pool's largest excess");
}

/// A LOWERING THE READERS EVICTED HALF FOR IS GIVEN ITS WHOLE FALL (ledger
/// L-2534's third review). Credited only what its own loop evicted, each
/// lowering was given half of what left the cache: the cuts lowered the
/// target twice as far as they gave, reached the floor short of the jump, and
/// the statement within its share was refused. Credited by the target, the
/// jump is answered, the cache's target and the grants adding up to no more
/// than it held at the sample.
#[test]
fn a_lowering_the_readers_evicted_half_for_is_given_its_whole_fall() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, _) = warm_cache(None);
    let (pool, base) = sample(&cache, &[]);
    let jump = base + 600 * MIB;
    readers_evict_for_each_lowering(&cache, Some(2));
    let g = Graph::new(Store::new(), Realm(8_200), Namespace(1));
    let refused = refusals();
    let (first, (holding, given)) = with_statement_charge_for_test(&g, |size| {
        let first = size(jump);
        (first, (pool_held(), pool_given()))
    });
    engram_store::paged::set_after_target_stored_hook_for_test(None);
    let moved = (refusals().0 - refused.0, refusals().1 - refused.1);
    let (target, granted) = (cache.target_bytes() as u64, granted_since_sample());
    drop(figures);
    println!(
        "pool {} MiB, without the cache's room {} MiB; jumped to {} MiB, the readers evicting half of every lowering: \
         target {} MiB, granted {} MiB; refused {moved:?}; {first:?}",
        pool / MIB,
        base / MIB,
        jump / MIB,
        target / MIB,
        granted / MIB
    );
    assert!(first.is_ok(), "a sizing credited only what its lowerings' own loops evicted was refused: {first:?}");
    assert!(holding <= given, "answered with the pool given short of what the pool holds");
    assert!(target + granted <= WARM, "the target and the grants add up past what the cache held at the sample");
    // A cut keeps a step under the pool given as it asks (`cut_ask`), and
    // evicts up to a block a shard past it: two steps past the jump at most.
    assert!(
        target >= WARM - 600 * MIB - 2 * CACHE_CUT_STEP.load(Relaxed),
        "the cuts lowered the target {} MiB for a 600 MiB jump",
        (WARM - target) / MIB
    );
    assert_eq!(moved, (0, 0), "a statement was refused past its share, or as a full pool's largest excess");
}

/// THE PROBE'S SCENE (ledger L-2534's third review): a statement alone in
/// flight jumps 600 MiB past the pool without the cache's room, beside four
/// readers admitting steadily, fifteen rounds of a cache warmed again. Today's
/// text refused it in 15 of 15 on the pod, latching with hundreds of
/// megabytes left. Answered in every round, the target and the grants adding
/// up to no more than the cache held at the sample.
#[test]
fn a_jump_beside_readers_that_admit_steadily_is_answered_fifteen_times_in_fifteen() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let mut rounds = Vec::new();
    for round in 0..15u32 {
        publish_pool(0, 0, granted_since_sample());
        let (cache, _) = warm_cache(None);
        let (_, base) = sample(&cache, &[]);
        let readers = Readers::start(&cache, 0);
        let g = Graph::new(Store::new(), Realm(8_300 + round), Namespace(1));
        let latches = CACHE_CUT_LATCHES.load(Relaxed);
        let answer = with_statement_charge_for_test(&g, |size| size(base + 600 * MIB));
        let reads = readers.end();
        let (target, granted) = (cache.target_bytes() as u64, granted_since_sample());
        rounds.push((answer.is_ok(), CACHE_CUT_LATCHES.load(Relaxed) - latches, target / MIB, granted / MIB, reads));
    }
    drop(figures);
    println!("(answered, latches, target MiB, granted MiB, reads) a round: {rounds:?}");
    let refused = rounds.iter().filter(|r| !r.0).count();
    assert!(rounds.iter().all(|r| r.4 > 0), "the fixture: a round's readers read nothing");
    assert_eq!(refused, 0, "a jump beside readers that admit steadily was refused in {refused} of 15 rounds");
    assert!(rounds.iter().all(|r| r.2 + r.3 <= WARM / MIB), "the target and the grants add up past what the cache held");
}

/// A JUMP BESIDE READERS THAT PIN their blocks: a quarter of the warm cache
/// held by one reader, and four more admitting and keeping their last 64
/// blocks each. What readers hold has left the cache and not memory: no
/// grant gives it, so the cuts lower the target further than they give, and
/// go on past a step that gave little; the jump within the unpinned room is
/// answered, and nothing latches while the cache holds unpinned blocks above
/// its floor.
#[test]
fn a_jump_beside_readers_that_pin_their_blocks_is_answered_and_given_no_pinned_byte() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, handles) = warm_cache(Some(4));
    let (pool, base) = sample(&cache, &handles);
    let readers = Readers::start(&cache, 64);
    let g = Graph::new(Store::new(), Realm(8_400), Namespace(1));
    let (latches, refused) = (CACHE_CUT_LATCHES.load(Relaxed), refusals());
    let answer = with_statement_charge_for_test(&g, |size| size(base + 300 * MIB));
    let reads = readers.end();
    let latched = CACHE_CUT_LATCHES.load(Relaxed) - latches;
    let moved = (refusals().0 - refused.0, refusals().1 - refused.1);
    let (target, granted) = (cache.target_bytes() as u64, granted_since_sample());
    drop(handles);
    drop(figures);
    println!(
        "pool {} MiB, without the cache's room {} MiB; jumped 300 MiB past it beside pinning readers ({reads} reads): \
         latches {latched}, target {} MiB, granted {} MiB; refused {moved:?}; {answer:?}",
        pool / MIB,
        base / MIB,
        target / MIB,
        granted / MIB
    );
    assert!(reads > 0, "the fixture: the readers read nothing");
    assert!(answer.is_ok(), "a jump within the cache's unpinned room, beside pinning readers, was refused: {answer:?}");
    assert_eq!(latched, 0, "the cuts latched with unpinned blocks above the floor");
    assert!(granted < WARM - target, "the cuts gave all the target fell, pinned blocks among it: {} MiB of {} MiB", granted / MIB, (WARM - target) / MIB);
    assert_eq!(moved, (0, 0), "a statement was refused past its share, or as a full pool's largest excess");
}

/// THE TARGET AND EVERY GRANT NEVER ADD UP PAST WHAT THE CACHE HELD at the
/// sample (ledger L-2534's third review): else the same bytes are given
/// twice, and a refusal becomes an out-of-memory. Three statements in realms
/// of their own size together, each in four steps, 600 MiB between them past
/// the pool without the cache's room, beside four readers admitting; a
/// watcher reads the grants and then the target — what the cache held, while
/// its target is above that — again and again, the whole while. All three are answered, and the sum never passes what the cache
/// held.
#[test]
fn the_caches_target_and_every_grant_never_add_up_past_what_it_held_at_the_sample() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, _) = warm_cache(None);
    let (pool, base) = sample(&cache, &[]);
    let readers = Readers::start(&cache, 0);
    let (watching, worst) = (Arc::new(AtomicBool::new(true)), Arc::new(std::sync::atomic::AtomicU64::new(0)));
    let watcher = {
        let (cache, watching, worst) = (Arc::clone(&cache), Arc::clone(&watching), Arc::clone(&worst));
        std::thread::spawn(move || {
            while watching.load(Relaxed) {
                // The grants first: a lowering stores its target before it
                // grants, so read in this order the sum is never one a
                // lowering between the two reads made too large. The cache
                // starts under its target, which is its budget: until the
                // first lowering what it can hold is what it held, and a
                // grant beside that alone is one too many.
                let granted = granted_since_sample();
                worst.fetch_max(granted + (cache.target_bytes() as u64).min(WARM), Relaxed);
            }
        })
    };
    let each = base / 3 + 200 * MIB;
    let store = Store::new();
    let refused = refusals();
    let together = Arc::new(Barrier::new(3));
    let threads: Vec<_> = [8_501u32, 8_502, 8_503]
        .into_iter()
        .map(|realm| {
            let (g, together) = (Graph::new(store.clone(), Realm(realm), Namespace(1)), Arc::clone(&together));
            std::thread::spawn(move || {
                with_statement_charge_for_test(&g, |size| {
                    together.wait();
                    let mut answer = Ok(());
                    for part in 1..=4u64 {
                        answer = answer.and_then(|()| size(each * part / 4));
                    }
                    together.wait();
                    answer
                })
            })
        })
        .collect();
    let ended: Vec<_> = threads.into_iter().map(|t| t.join().expect("a sizing statement's thread")).collect();
    let reads = readers.end();
    watching.store(false, Relaxed);
    watcher.join().expect("the watcher");
    let worst = worst.load(Relaxed);
    let moved = (refusals().0 - refused.0, refusals().1 - refused.1);
    drop(figures);
    println!(
        "pool {} MiB, without the cache's room {} MiB; three sized to {} MiB each beside readers ({reads} reads): \
         the target and the grants at most {} MiB of the {} MiB held; {ended:?}",
        pool / MIB,
        base / MIB,
        each / MIB,
        worst / MIB,
        WARM / MIB
    );
    assert!(3 * each < pool, "the fixture: the three fit the whole pool together");
    assert!(ended.iter().all(Result::is_ok), "a statement sizing beside others and readers was refused: {ended:?}");
    assert!(worst <= WARM, "the target and the grants added up to {} MiB, past the {} MiB the cache held", worst / MIB, WARM / MIB);
    assert_eq!(moved, (0, 0), "a statement was refused past its share, or as a full pool's largest excess");
}

/// TWO JUMPS THAT DO NOT FIT TOGETHER: each 600 MiB past half the pool
/// without the cache's room, in realms of their own, 1,200 MiB between them
/// against 960 MiB of room. The cuts give what the cache has; exactly one
/// statement is refused, as the full pool's largest excess, and not two.
#[test]
fn two_jumps_that_do_not_fit_together_have_exactly_one_refused() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, _) = warm_cache(None);
    let (pool, base) = sample(&cache, &[]);
    let each = base / 2 + 600 * MIB;
    let store = Store::new();
    let refused = refusals();
    let together = Arc::new(Barrier::new(2));
    let threads: Vec<_> = [8_601u32, 8_602]
        .into_iter()
        .map(|realm| {
            let (g, together) = (Graph::new(store.clone(), Realm(realm), Namespace(1)), Arc::clone(&together));
            std::thread::spawn(move || {
                with_statement_charge_for_test(&g, |size| {
                    together.wait();
                    let answer = size(each);
                    together.wait();
                    answer
                })
            })
        })
        .collect();
    let ended: Vec<_> = threads.into_iter().map(|t| t.join().expect("a jumping statement's thread")).collect();
    let moved = (refusals().0 - refused.0, refusals().1 - refused.1);
    let left = cache.resident_bytes() as u64;
    drop(figures);
    println!(
        "pool {} MiB, without the cache's room {} MiB; two jumped to {} MiB each: the cache left {} MiB; refused \
         {moved:?}; {ended:?}",
        pool / MIB,
        base / MIB,
        each / MIB,
        left / MIB
    );
    assert!(each < pool && 2 * each > pool, "the fixture: each fits the whole pool, and the two do not");
    assert!(ended.iter().filter(|a| a.is_err()).count() <= 1, "both jumps were refused: {ended:?}");
    assert_eq!(moved, (1, 1), "not exactly one statement was refused as the full pool's largest excess");
}

/// A CACHE AT A THIRD OF ITS TARGET (ledger L-2534's third review): 512 MiB
/// of a 1,536 MiB budget, as after a restart. A lowering gives only what the
/// cache holds above the lowered target; the room under the target it never
/// filled is memory the process does not hold, which the sample counts in the
/// pool without the cache's room. A statement alone sizing to the pool an
/// empty cache would leave, less the floor the cache keeps and an empty one
/// does not hold, is answered: a half-empty cache refuses nothing else an
/// empty one would give, and the cuts give no more than it held.
#[test]
fn a_cache_at_a_third_of_its_target_gives_a_sizing_what_an_empty_cache_would() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let cache = BlockCache::new(BUDGET);
    cache.set_floor_bytes_for_test(FLOOR);
    for i in 0..(512 * MIB) / BLOCK {
        let _ = cache.admit_for_test(7, i * 4096, BLOCK as usize);
    }
    engram_graph::build_budget::set_block_cache(Some(&cache));
    let (pool, base) = sample(&cache, &[]);
    let empty = statement_pool(BESIDES + statements(), CEILING, statements(), 0);
    let g = Graph::new(Store::new(), Realm(8_700), Namespace(1));
    let refused = refusals();
    let answer = with_statement_charge_for_test(&g, |size| size(empty - FLOOR as u64));
    let moved = (refusals().0 - refused.0, refusals().1 - refused.1);
    let (target, granted) = (cache.target_bytes() as u64, granted_since_sample());
    drop(figures);
    println!(
        "a cache of 512 MiB under a 1,536 MiB target: pool {} MiB, without its room {} MiB; an empty cache's pool {} \
         MiB, sized to: target {} MiB, granted {} MiB; refused {moved:?}; {answer:?}",
        pool / MIB,
        base / MIB,
        empty / MIB,
        target / MIB,
        granted / MIB
    );
    assert_eq!(cache.budget_bytes() as u64, 3 * 512 * MIB, "the fixture: the cache holds a third of its target");
    assert!(empty - FLOOR as u64 > base, "the fixture: the statement sizes past the pool without the cache's room");
    assert!(answer.is_ok(), "a half-empty cache refused what an empty cache's pool gives, but for its floor: {answer:?}");
    assert!(target <= 512 * MIB, "a lowering started from the target, not from what the cache held");
    assert!(granted <= (512 * MIB).saturating_sub(target), "the cuts gave more than the cache held above its target");
    assert_eq!(moved, (0, 0), "a statement was refused past its share, or as a full pool's largest excess");
}

/// A SIZING STOPPED BETWEEN ITS CUTS LEAVES WHAT IT WAS GIVEN (ledger
/// L-2534's third review): its statement ends, its meter lets go of what it
/// held, and the room the cuts gave stays in the pool given until the next
/// sample, so the next statement's sizing within it is answered with no cut.
#[test]
fn a_sizing_stopped_between_its_cuts_leaves_what_it_was_given_to_the_next() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, _) = warm_cache(None);
    let (_, base) = sample(&cache, &[]);
    let g = Graph::new(Store::new(), Realm(8_800), Namespace(1));
    let stop = Arc::new(AtomicBool::new(false));
    let set = Arc::clone(&stop);
    set_cut_step_hook_for_test(Some(Box::new(move |more| {
        if more == 1 {
            set.store(true, Relaxed);
        }
    })));
    let first = engram_graph::with_cancel(Some(Arc::clone(&stop)), || {
        with_statement_charge_for_test(&g, |size| size(base + 600 * MIB))
    });
    set_cut_step_hook_for_test(None);
    let (given, held) = (granted_since_sample(), pool_held());
    let next = base + given.saturating_sub(CACHE_CUT_STEP.load(Relaxed));
    let cuts = CACHE_CUTS.load(Relaxed);
    let h = Graph::new(Store::new(), Realm(8_801), Namespace(1));
    let second = with_statement_charge_for_test(&h, |size| size(next));
    let made = CACHE_CUTS.load(Relaxed) - cuts;
    drop(figures);
    println!(
        "stopped after its second cut, given {} MiB, holding {} MiB after; the next sized to {} MiB: {made} cuts; \
         {first:?}, {second:?}",
        given / MIB,
        held / MIB,
        next / MIB
    );
    assert!(matches!(first, Err(RunError::Cancelled)), "the fixture: the sizing did not end as stopped: {first:?}");
    assert_eq!(held, 0, "a stopped statement's meter still held what it had sized to");
    assert!(given > CACHE_CUT_STEP.load(Relaxed), "the fixture: the stopped sizing's cuts gave no more than a step");
    assert!(second.is_ok(), "the next statement within what the stopped one was given was refused: {second:?}");
    assert_eq!(made, 0, "the next statement cut the cache again for room it had already given");
}

/// A STATEMENT THAT PANICS AFTER ITS GRANT leaves the room to the next: its
/// meter is dropped as its thread unwinds, and what its cuts gave stays in
/// the pool given until the next sample.
#[test]
fn a_statement_that_panics_after_its_grant_leaves_the_room_to_the_next() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::governed();
    let (cache, _) = warm_cache(None);
    let (_, base) = sample(&cache, &[]);
    let g = Graph::new(Store::new(), Realm(8_900), Namespace(1));
    let unwound = std::thread::spawn(move || {
        with_statement_charge_for_test(&g, |size| {
            size(base + 600 * MIB).expect("the fixture: the jump is answered");
            panic!("a statement panics after its grant");
        })
    })
    .join();
    let (given, held) = (granted_since_sample(), pool_held());
    let next = base + given.saturating_sub(CACHE_CUT_STEP.load(Relaxed));
    let cuts = CACHE_CUTS.load(Relaxed);
    let h = Graph::new(Store::new(), Realm(8_901), Namespace(1));
    let second = with_statement_charge_for_test(&h, |size| size(next));
    let made = CACHE_CUTS.load(Relaxed) - cuts;
    drop(figures);
    println!("given {} MiB, holding {} MiB after the panic; the next sized to {} MiB: {made} cuts; {second:?}", given / MIB, held / MIB, next / MIB);
    assert!(unwound.is_err(), "the fixture: the statement's thread did not panic");
    assert_eq!(held, 0, "a panicked statement's meter still held what it had sized to");
    assert!(given >= 600 * MIB, "the fixture: the jump was given less than it sized past the pool");
    assert!(second.is_ok(), "the next statement within what the panicked one was given was refused: {second:?}");
    assert_eq!(made, 0, "the next statement cut the cache again for room it had already given");
}
