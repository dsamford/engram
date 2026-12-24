// Real threads, and no clock: a statement's meter is its thread's, so each of
// the statements in flight beside the one under test needs a thread of its
// own. They size once and wait on a channel; the test drives every step from
// its own thread.
#![allow(clippy::disallowed_methods)]
//! A statement past its equal share while the block cache's target rises in
//! steps (ledger L-2534). Thirty-two realms each run a statement, so each
//! statement's equal share is the statement pool over 32. Thirty-one hold
//! half their share and wait. The thirty-second grows from half its share to
//! twice it, a mebibyte a sizing, while the cache's target is raised a step
//! at a time — a 64th of its budget, the step the server's restore raises it
//! by, from its floor toward its budget, never so far that the fill takes the
//! process's memory past a step under the high-water mark, as the restore's
//! room bounds its own — and reads fill the cache to each target. Each fill
//! takes the pool without the cache's room down by what the cache filled,
//! until what statements hold comes within a step of it. The pool counts the
//! cache's room and lends it as the cache gives it back, so such a sizing
//! cuts the cache on the statement's own thread. The statement is answered
//! at every sizing, and what statements hold stays a step under the pool the
//! cache has given. What statements hold of the room the cache lent them
//! counts each byte once: each raise takes the lent room back before the next
//! cut lends it again, so at every sample it is no more than what the
//! statements hold past their equal shares, and it is 0 once the statement
//! ends.
//!
//! Every step is the test's, in order on one thread: a raise, a governor's
//! sample, a fill, a sample, the statement's sizings, a sample; the model's
//! memory is checked at each sample and each sizing. The other statements wait
//! while it runs, and a block falls to the cache's shard by its key, so every
//! run is the same. The process's memory is the neighbouring tests' model of
//! it: what the process holds besides the cache and statements (a constant),
//! what the cache holds, and what statements hold by their meters, sampled in
//! the server's order. What each statement holds, and the steps, are derived
//! from the pool the first sample publishes and from the cache's budget.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::mpsc::{Sender, channel};
use std::thread::JoinHandle;

use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{
    BORROWED_FROM_CACHE, CACHE_CUT_SHORTFALL_BYTES, CACHE_CUT_STEP, CACHE_CUTS, HolderKind, POOL_FULL_REFUSALS,
    STATEMENT_BOUND_REFUSALS, STATEMENT_POOL, STATEMENT_POOL_CACHE_ROOM, STATEMENT_SHARE_FLOOR, granted_since_sample,
    holders, leaving_bytes, publish_pool, result_bytes, sample_borrowed_bytes, statement_bytes, transaction_bytes,
    with_statement_charge_for_test,
};
use engram_graph::{Graph, RunError};
use engram_key::{Namespace, Realm};
use engram_server::statement_pool;
use engram_store::Store;
use engram_store::paged::BlockCache;

const MIB: u64 = 1024 * 1024;

/// The ceiling governed.
const CEILING: u64 = 48 * 1024 * MIB;

/// What the process holds besides the block cache and statements, in the
/// model.
const BESIDES: u64 = 28 * 1024 * MIB;

/// The block cache's budget. Its floor is its own rule's, a quarter of it,
/// where a reclaim leaves the cache lowered.
const BUDGET: usize = 12 << 30;

/// What the cache counts each block it admits at.
const BLOCK: u64 = MIB;

/// The realms with a statement in flight, one statement each: a statement's
/// equal share is the pool over this.
const REALMS: u32 = 32;

/// The realm of the statement that grows; the waiting statements' follow it.
const FIRST_REALM: u32 = 9_000;

/// The process's figures as the test sets them, put back however it ends.
struct Figures {
    max_mb: u64,
    pool: u64,
    room: u64,
}

impl Figures {
    /// Statements metered against a governed ceiling, with no pool yet and
    /// no cache registered.
    fn governed() -> Figures {
        let f = Figures {
            max_mb: MEMORY_MAX_MB.swap(CEILING / MIB, Relaxed),
            pool: STATEMENT_POOL.load(Relaxed),
            room: STATEMENT_POOL_CACHE_ROOM.load(Relaxed),
        };
        publish_pool(0, 0, granted_since_sample());
        f
    }
}

impl Drop for Figures {
    fn drop(&mut self) {
        engram_graph::build_budget::set_block_cache(None);
        publish_pool(self.pool, self.room, granted_since_sample());
        MEMORY_MAX_MB.store(self.max_mb, Relaxed);
    }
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

/// The process's memory in the model: besides, what the cache holds, and
/// what statements hold.
fn rss(cache: &BlockCache) -> u64 {
    BESIDES + cache.resident_bytes() as u64 + statements()
}

/// One governor sample, in the server's order: the cache's room, then the
/// process's memory and the statements', then the borrow ledger; then the
/// pool, its cache room and the ledger read, published, and what statements
/// borrow past their shares taken. The pool, and the pool without the
/// cache's room.
fn sample(cache: &BlockCache) -> (u64, u64) {
    let room = (cache.resident_bytes() as u64).saturating_sub(cache.floor_bytes() as u64);
    let held = statements();
    let rss = BESIDES + cache.resident_bytes() as u64 + held;
    let granted = granted_since_sample();
    let pool = statement_pool(rss, CEILING, held, room);
    let without = statement_pool(rss, CEILING, held, 0);
    publish_pool(pool, pool - without, granted);
    let _ = sample_borrowed_bytes();
    (pool, without)
}

/// What the statements in flight hold past their equal shares of a pool of
/// `pool` bytes, summed, read from their meters: each share the pool over
/// the realms with a statement in flight and its realm's statements, never
/// under the share floor, and nothing within it.
fn past_their_shares(pool: u64) -> u64 {
    let running: Vec<_> = holders().into_iter().filter(|h| h.kind == HolderKind::Statement && !h.stopped).collect();
    let mut in_realm: BTreeMap<u32, u64> = BTreeMap::new();
    for h in &running {
        *in_realm.entry(h.realm).or_default() += 1;
    }
    let realms = (in_realm.len() as u64).max(1);
    let floor = STATEMENT_SHARE_FLOOR.load(Relaxed);
    running.iter().map(|h| h.held.saturating_sub((pool / realms / in_realm[&h.realm]).max(floor))).sum()
}

/// Reads fill `cache` to its target: a block at a time, each at a key of its
/// own from `next`, until less than a block of room is left, or no shard the
/// next blocks fall to has a block's room. A block falls to a shard by its
/// key, so the fill is the same on every run.
fn fill(cache: &BlockCache, next: &mut u64) {
    let mut idle = 0;
    while idle < 256 && cache.resident_bytes() as u64 + BLOCK <= cache.target_bytes() as u64 {
        let before = cache.resident_bytes();
        drop(cache.admit_for_test(1, *next * 4096, BLOCK as usize));
        *next += 1;
        idle = if cache.resident_bytes() > before { 0 } else { idle + 1 };
    }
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

/// What the growing statement's run showed, read on its own thread.
#[derive(Debug, Default)]
struct Seen {
    /// The realms with a statement in flight as it began.
    realms: usize,
    /// The raises that lifted the cache's target.
    raised: u64,
    /// The raises the room under a step below the high-water mark held to
    /// less than a step of the restore's.
    bounded: u64,
    /// Whether a sample's pool without the cache's room stood at the pool's
    /// floor of a tenth of the ceiling, where the model's bound on memory is
    /// not the room's.
    floored: bool,
    /// Its sizings refused: what it held, and the answer.
    refused: Vec<(u64, RunError)>,
    /// Its sizings during which a cut of the cache was counted.
    cut_sizings: u64,
    /// The cuts counted during its sizings.
    cuts_in_sizings: u64,
    /// Of its cutting sizings, those during which the cache's target fell.
    target_fell: u64,
    /// Of its cutting sizings, those at which it held no more than its
    /// equal share.
    cut_within_share: u64,
    /// Its sizings after which what the pool held was not a step under the
    /// pool the cache had given: what it held, what the pool held, and that
    /// pool.
    past_given: Vec<(u64, u64, u64)>,
    /// The model's memory at the highest of its sizings' returns.
    peak: u64,
    /// The model's memory at the highest of the samples.
    sample_peak: u64,
    /// The samples at which what statements were counted as holding of the
    /// room the cache lent them was more than they held past their equal
    /// shares: the step, the one, and the other.
    over_shares: Vec<(u64, u64, u64)>,
    /// The most statements were counted as holding of the room the cache
    /// lent them, at a sample or a sizing's return.
    borrowed_peak: u64,
    /// What it held at the end.
    held: u64,
    /// What statements were counted as holding of the room the cache lent
    /// them at its last sizing's return.
    borrowed: u64,
    /// The cache's target, and what it held, at the end.
    target: u64,
    resident: u64,
}

impl Seen {
    /// A governor's sample at step `k` of the raises, and what it shows
    /// checked: the pool without the cache's room at its floor of a tenth,
    /// `tenth`; what statements are counted as holding of the room the cache
    /// lent them, against what they hold past their equal shares of the pool;
    /// and the model's memory.
    fn look(&mut self, k: u64, cache: &BlockCache, tenth: u64) {
        let (pool, without) = sample(cache);
        self.floored |= without <= tenth;
        let (lent, past) = (BORROWED_FROM_CACHE.load(Relaxed), past_their_shares(pool));
        if lent > past {
            self.over_shares.push((k, lent, past));
        }
        self.borrowed_peak = self.borrowed_peak.max(lent);
        self.sample_peak = self.sample_peak.max(rss(cache));
    }
}

/// A STATEMENT PAST ITS EQUAL SHARE WHILE THE CACHE RISES IN STEPS CUTS IT
/// BACK ON ITS OWN THREAD AND IS ANSWERED (ledger L-2534). Thirty-two realms
/// each run a statement; thirty-one hold half their share of the pool, the
/// pool over 32. The cache, lowered to its floor, is raised by a 64th of its
/// budget 48 times, filling each time — each raise no further than the room
/// a step under the high-water mark — while the thirty-second statement
/// grows from half its share to twice it. Every sizing is answered, and no
/// statement is refused; the statement's sizings, past its share of the
/// whole pool, cut the cache on its own thread — every cut counted is one of
/// them, and the target falls in each. After each sizing what the pool holds
/// is a step under the pool the cache has given, and the model's memory a
/// step under the high-water mark, at each sizing and at each sample. No cut
/// falls short, none stops the cuts, and the cache keeps room above its
/// floor. What statements are counted as holding of the room the cache lent
/// them is more than nothing as the statement grows, at every sample — after
/// each raise, each fill and each step's sizings — no more than what they
/// hold past their equal shares, a raise taking the lent room back before
/// the next cut lends it again, and nothing once the statement ends, the
/// others still in flight.
#[test]
fn a_statement_past_its_share_while_the_cache_rises_in_steps_cuts_it_back_and_is_answered() {
    let figures = Figures::governed();
    let step = CACHE_CUT_STEP.load(Relaxed);
    // The high-water mark, as the server reckons it: the pool of a process
    // that holds nothing; and the pool's floor: the pool of one that holds
    // everything.
    let (high, tenth) = (statement_pool(0, CEILING, 0, 0), statement_pool(u64::MAX, CEILING, 0, 0));
    // A cache a reclaim left at its floor, full to it, registered as the
    // server registers its own.
    let cache = BlockCache::new(BUDGET);
    let _ = cache.set_target_bytes(0);
    let (floor, budget) = (cache.floor_bytes() as u64, cache.budget_bytes() as u64);
    let mut next = 0;
    fill(&cache, &mut next);
    engram_graph::build_budget::set_block_cache(Some(&cache));
    // The first sample: the pool, and from it each statement's equal share.
    let (pool, _) = sample(&cache);
    let share = pool / u64::from(REALMS);
    // The raises: a 64th of the budget each, the restore's step, from the
    // floor to the budget. Over them the statement grows from half its share
    // to twice it, as much at each.
    let raise = budget / 64;
    let raises = (budget - floor) / raise;
    let growth = 3 * share / 2 / raises;
    let before = (
        STATEMENT_BOUND_REFUSALS.load(Relaxed),
        POOL_FULL_REFUSALS.load(Relaxed),
        CACHE_CUTS.load(Relaxed),
        CACHE_CUT_SHORTFALL_BYTES.load(Relaxed),
    );
    let store = Store::new();
    let others: Vec<_> = (1..REALMS).map(|i| waiting(&store, FIRST_REALM + i, share / 2)).collect();
    let g = Graph::new(store.clone(), Realm(FIRST_REALM), Namespace(1));
    let seen = with_statement_charge_for_test(&g, |size| {
        let realms: BTreeSet<u32> =
            holders().iter().filter(|h| h.kind == HolderKind::Statement && !h.stopped).map(|h| h.realm).collect();
        let mut seen = Seen {
            realms: realms.len(),
            ..Seen::default()
        };
        let mut held = share / 2;
        if let Err(e) = size(held) {
            seen.refused.push((held, e));
        }
        for k in 1..=raises {
            // The raise, by the restore's step and no further than what the
            // fill would take a step under the high-water mark; then the
            // fill, with a sample after each.
            let target = cache.target_bytes();
            let under = (high - step).saturating_sub(rss(&cache));
            let at_most = cache.resident_bytes().saturating_add(usize::try_from(under).unwrap_or(usize::MAX));
            let now = cache.raise_target_bytes(raise as usize, at_most);
            seen.raised += u64::from(now > target);
            seen.bounded += u64::from(now < target + raise as usize);
            seen.look(k, &cache, tenth);
            fill(&cache, &mut next);
            seen.look(k, &cache, tenth);
            let until = held + growth;
            while held < until {
                held = (held + MIB).min(until);
                let (cuts, target) = (CACHE_CUTS.load(Relaxed), cache.target_bytes());
                let answer = size(held);
                let cut = CACHE_CUTS.load(Relaxed) - cuts;
                if let Err(e) = answer {
                    seen.refused.push((held, e));
                }
                if cut > 0 {
                    seen.cut_sizings += 1;
                    seen.cuts_in_sizings += cut;
                    seen.target_fell += u64::from(cache.target_bytes() < target);
                    seen.cut_within_share += u64::from(held <= share);
                }
                let (holding, given) = (pool_held(), pool_given());
                if holding + step > given {
                    seen.past_given.push((held, holding, given));
                }
                seen.peak = seen.peak.max(rss(&cache));
                seen.borrowed_peak = seen.borrowed_peak.max(BORROWED_FROM_CACHE.load(Relaxed));
            }
            seen.look(k, &cache, tenth);
        }
        seen.held = held;
        seen.borrowed = BORROWED_FROM_CACHE.load(Relaxed);
        seen.target = cache.target_bytes() as u64;
        seen.resident = cache.resident_bytes() as u64;
        seen
    });
    // The statement has ended; the others are still in flight.
    let borrowed_once_ended = BORROWED_FROM_CACHE.load(Relaxed);
    let ended: Vec<Result<(), RunError>> = others
        .into_iter()
        .map(|(release, thread)| {
            drop(release);
            thread.join().expect("a waiting statement's thread")
        })
        .collect();
    let moved = (
        STATEMENT_BOUND_REFUSALS.load(Relaxed) - before.0,
        POOL_FULL_REFUSALS.load(Relaxed) - before.1,
        CACHE_CUTS.load(Relaxed) - before.2,
        CACHE_CUT_SHORTFALL_BYTES.load(Relaxed) - before.3,
    );
    let share_floor = STATEMENT_SHARE_FLOOR.load(Relaxed);
    drop(figures);
    println!(
        "pool {} MiB, share {} MiB over {} realms; {} raises of {} MiB from a floor of {} MiB, {} of them bounded; grew \
         to {} MiB; cuts {} in {} sizings; target {} MiB, cache {} MiB at the end; peak {} MiB at a sizing and {} MiB at \
         a sample of a high-water mark of {} MiB; held of the lent room {} MiB at most, {} MiB at the end, {} once it \
         ended",
        pool / MIB,
        share / MIB,
        seen.realms,
        seen.raised,
        raise / MIB,
        floor / MIB,
        seen.bounded,
        seen.held / MIB,
        moved.2,
        seen.cut_sizings,
        seen.target / MIB,
        seen.resident / MIB,
        seen.peak / MIB,
        seen.sample_peak / MIB,
        high / MIB,
        seen.borrowed_peak / MIB,
        seen.borrowed / MIB,
        borrowed_once_ended
    );
    assert_eq!(seen.realms, REALMS as usize, "the fixture: the share is not the pool over {REALMS}");
    assert!(share > share_floor, "the fixture: the share is the share floor's, not the pool's over {REALMS}");
    assert!(seen.raised > 0 && seen.raised <= raises, "the fixture: no raise lifted the cache's target");
    assert!(seen.bounded > 0, "the fixture: no raise was held to the room under the high-water mark");
    assert!(!seen.floored, "the fixture: the pool without the cache's room stood at its floor of a tenth");
    assert!(seen.refused.is_empty(), "a statement past its share was refused as the cache rose: {:?}", seen.refused);
    assert_eq!((moved.0, moved.1), (0, 0), "a statement was refused past its share, or as a full pool's largest excess");
    assert!(ended.iter().all(Result::is_ok), "a waiting statement within its share was refused: {ended:?}");
    assert!(seen.held > share, "the statement did not grow past its equal share");
    assert!(seen.cut_sizings > 0, "the statement's sizings never cut the cache as it rose");
    assert_eq!(moved.2, seen.cuts_in_sizings, "a cut of the cache was made other than at the statement's own sizings");
    assert_eq!(seen.cuts_in_sizings, seen.cut_sizings, "a sizing cut the cache more than once");
    assert_eq!(seen.target_fell, seen.cut_sizings, "the cache's target did not fall within a sizing that cut it");
    assert_eq!(seen.cut_within_share, 0, "the fixture: the statement cut the cache before it was past its share");
    assert!(
        seen.past_given.is_empty(),
        "what the pool held was not a step under the pool the cache had given (held, holding, given): {:?}",
        seen.past_given
    );
    assert!(
        seen.peak + step <= high,
        "the model's memory at a sizing's return was {} MiB, not a step under the high-water mark of {} MiB",
        seen.peak / MIB,
        high / MIB
    );
    assert!(
        seen.sample_peak + step <= high,
        "the model's memory at a sample, after a raise or a fill, was {} MiB, not a step under the high-water mark of \
         {} MiB",
        seen.sample_peak / MIB,
        high / MIB
    );
    assert_eq!(moved.3, 0, "a cut of a cache no reader held fell short by {} bytes", moved.3);
    assert!(seen.resident > floor, "the fixture: the cache was left no room to give back");
    assert!(seen.borrowed > 0, "the statement was counted as holding none of the room the cache lent it");
    assert!(
        seen.over_shares.is_empty(),
        "what statements were counted as holding of the lent room was more than they held past their equal shares \
         at a sample, a byte counted again after a raise (step, counted, past their shares): {:?}",
        seen.over_shares
    );
    assert_eq!(
        borrowed_once_ended, 0,
        "what the statement held of the room the cache lent it was still counted once it ended"
    );
}
