//! What running statements hold in memory, counted and bounded (ledger
//! L-2056).
//!
//! # The defect this closes
//!
//! The memory governor bounded the structures the engine holds for speed
//! and the admission of new statements, and nothing else. A statement
//! already running was never looked at: what it materialised — rows,
//! groups, sorts, collected lists, the results held for its client — was
//! counted by no figure, and the memory line called it "unattributed". On
//! A loaded server (rc.327, 2026-10-28) memory rose from 22,177 MiB, where new
//! statements were refused, past the 24,576 MiB limit in 14 s, and the
//! kernel killed the process; in the second cycle, when the statements
//! running ended, memory fell from 21,986 to 10,329 MiB in 3 s with 14 MB
//! let go of. The row budget bounds none of it: it is a 96-bytes-a-row
//! proxy, shared per realm, and a collect inside one group grows past it
//! uncounted.
//!
//! # What is counted
//!
//! Each statement a governed server runs carries a [`Holder`], its meter,
//! installed on its thread beside its cancel flag (`enter`) and carried to
//! every morsel worker running part of it (`CarryMeter`). Each place that
//! materialises holds a `Charge` for what it holds and moves it as it
//! grows: every row-budget checkpoint (`interp::held_check`), each one that
//! adds rows sizing the newest row — walking every value it binds, and
//! noting each shared value it meets (`Counted`) — and summing it, the rows
//! between two checkpoints counted at the mean of those sized, while the
//! meter itself is moved only at each doubling of the rows, every 4,096
//! rows, or each mebibyte the rows grow by; the groups, buffered rows and collected values of a
//! projection; a whole-label column walk; a hash join's two sides and the
//! table it hashes one of them into; an algorithm's projection and its
//! per-node state; a vector search's candidates and a fulltext search's
//! documents; and the lists an expression builds as it evaluates, told by
//! the evaluator at every 4,096 values (`list_meter`). A
//! charge gives its bytes back when it is dropped, with what it held. A
//! derived build a statement's thread runs — a membership rebuild, an
//! index it builds to seek — stays the build budget's, counted as
//! "building", and is added to that statement's figure only when the
//! reclaim chooses whom to stop ([`HolderLook::building`]): a membership
//! rebuild has no fallback, and counted against the statement's share it
//! would refuse the statement for what it needs to read at all. A result
//! held for its client is a holder of its own, counted until its stream
//! ends, and given back as its client pulls it ([`hold_result`]); so is an
//! explicit transaction between its statements, by what its buffered writes
//! and read set hold ([`hold_transaction`]). The sums are process-wide
//! ([`statement_bytes`], [`result_bytes`], [`transaction_bytes`]) and per
//! realm, and the memory line names them apart from what it calls
//! unattributed.
//!
//! The meter is an estimate: a row is sized from its bindings' layout, and
//! what a place hands to the next is counted again only at the next place's
//! checkpoint. Its gaps pick the wrong victim, or none; the server's last
//! steps act on the process's own memory, not on the meter.
//!
//! # The bound
//!
//! The server publishes, with each sample, the pool statements may hold
//! ([`STATEMENT_POOL`]): the room under the high-water mark that what the
//! process holds besides statements and results leaves, and never under a
//! tenth of the ceiling, so the structures give way to statements and not
//! the other way about. A realm's part of it is the pool over the realms
//! with a statement in flight, and a statement's equal share its realm's
//! part over the realm's statements, never under [`STATEMENT_SHARE_FLOOR`].
//!
//! The pool does not count the block cache's room, and no sizing cuts the
//! cache: the blocks a cut frees reach the system only some time after, as
//! the allocator gives their pages back, so room lent at the eviction is not
//! yet memory the process has (ledger L-2534). The room's figures are
//! published and read 0, the cut step its value. What follows is the
//! mechanism a test proves where it lends the room ([`lends_cache_room`],
//! never in a build without the test hooks): there the pool counts what the
//! cache holds above its floor ([`STATEMENT_POOL_CACHE_ROOM`]), a share is
//! of the pool with the room in it, and the room is lent only as the cache
//! gives it back. Whether the pool is full is judged against the pool without
//! the room, and with what the cache has given back to sizings since the
//! server's last sample (the borrow ledger); a sizing whose holding comes
//! within a step of that first cuts the cache, on its own thread, by what it
//! is past the step under it, rounded up to [`CACHE_CUT_STEP`] and a step at
//! most, and is granted what the cut's own evictions freed and no more
//! (`Holder::pool_given`); one still past the pool given after it cuts
//! again, a step at a time, the cut's lock let go between two and its stop
//! asked, until the pool given covers what the pool holds, the cache can
//! give no more, or a step is given nothing, and only then is judged
//! (`Holder::cut_on`, ledger L-2534's second review). A block a reader holds leaves memory only when the
//! reader ends, so it is no part of the grant: the cut lowers the target
//! again within its step for what such blocks left, and the next sizing asks
//! again. A cut that frees nothing, or whose lowering evicts nothing, leaves
//! no sizing cutting until the next sample, and the pool published as far as
//! the cache gave. What statements hold past their equal shares is cut for
//! up to half the room the cache had to lend; past it the pool is full for
//! the borrowers. So what statements hold past the pool without the room is
//! matched by the cache's fall, within one step of a meter for each thread
//! sizing, and the process's memory stays a step under the high-water mark
//! while the cache has room to give.
//!
//! The share is work-conserving (ledger L-2525). At a sizing, a query
//! within its equal share goes on, whatever the pool holds. Past it, it
//! goes on while the pool is not full, borrowing what the others leave: the
//! pool is full when what statements, held results and open transactions
//! hold, less what the statements already refused and not yet unwound hold
//! ([`LEAVING_BYTES`]), is past it. Past its share with the pool full, ONE
//! statement is refused: the largest excess over its equal share among the
//! statements the share can still refuse — refusable, running, nothing of
//! them taken effect, not refused already — ties to the lower holder id.
//! The sizing statement itself is refused there, by name, while nothing it
//! wrote has taken effect ([`RunError::StatementMemory`]). Another that a
//! stop may take is refused from the sizing statement's thread, as the
//! reclaim line refuses one, and ends at its next checkpoint answered the
//! same; the sizing statement goes on. Another that a stop may not take —
//! one that publishes its writes as it runs — is refused at its own next
//! sizing, where it finds itself the largest, before its first publish and
//! never after; the sizing statement goes on. A statement within its equal
//! share of the pool a refusal is ranked by — the pool without the block
//! cache's room ([`REFUSAL_POOL`]) — has no excess, so it is never the one
//! refused; within its share of the published pool, the cache's room in it,
//! it is not refused while the pool the cache has given is not full: a realm
//! within its part is not refused for another realm's borrowing. A schema
//! statement is
//! counted and never refused. A pool of 0, the library's and an ungoverned
//! server's, bounds nothing.
//!
//! The meter moves after the memory exists, so no refusal keeps a step from
//! being allocated: past a full pool, the statements in flight may stand
//! one step each, and what the refused hold until they unwind. The largest
//! step seen of each kind — rows, a whole structure, a list — is kept
//! ([`LARGEST_STEP_BYTES`]).
//!
//! Past the reclaim line (the low-water mark), the server's memory reclaim
//! refuses statements before the block cache and what else costs a re-read
//! and no rebuild give way only where the statements past their share of the
//! pool together hold all that is past the target: first the statements a
//! full pool would refuse at a sizing, while what the pool holds is past the
//! whole pool, its cache room in it, the largest excess over its share
//! ([`refuse_pool_full_excess_if_they_cover`]); then the statements holding
//! more than their share, the largest excess first
//! ([`refuse_past_their_share_if_they_cover`]). Where they hold less, their
//! refusal could not spare the block cache and the rest, which would give
//! way all the same: those give way first, and then the statements holding
//! more than their share are refused for as much as is still past the target
//! ([`refuse_past_their_share`]); the structures statements read go only for
//! what is past it after them. A statement refused so is answered as the
//! share's refusal. One within its share of the pool without the cache's
//! room is not refused there: the block cache and the structures give way
//! to it first. Every refusal there is ranked as the pool without the room
//! would rank it at the same figures.
//!
//! # Stopped, never after an effect
//!
//! Past the high-water mark with nothing the engine holds for speed left to
//! give back, the server's memory reclaim stops the largest holder of the
//! realm holding most ([`stop`]): a statement is stopped at its next
//! checkpoint and answered [`RunError::StoppedForMemory`], nothing it
//! computed answered; a result held for its client is dropped and its next
//! read answered the same; an explicit transaction idle between its
//! statements is rolled back at once, its buffered writes let go of, and
//! its session's next message answered the same, nothing it wrote having
//! taken effect ([`TxnCharge`]). While a message of its session runs a
//! transaction is out of a stop's reach, and its statement running is the
//! holder a stop takes. A meter moves `Running → Committing` before
//! anything a statement wrote is handed to the store's commit
//! (`commit_gate`), and to `TookEffect` once the store allocated it: a
//! stop is a compare-and-swap from `Running` alone, so no statement is
//! stopped once a write of it can take effect, and a commit finds a meter
//! stopped first and commits nothing. A schema statement is never a
//! candidate (L-1950), and a result whose statement took effect is never
//! dropped — nor one an explicit transaction's statement left unread, once
//! the transaction's commit published what it wrote: the adapter keeps
//! every such result from a stop while the commit runs
//! ([`ResultCharge::hold_for_commit`]), and a transaction one of whose
//! unread results a stop dropped first commits nothing.
//!
//! The engine reads no clock and starts no thread: the pool, the floor and
//! the stops are the server's, published as atomics and flags the engine
//! reads at its existing checkpoints.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed, Release};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize};
use std::sync::{Arc, Mutex, Weak};

use engram_observe::{counted, sometimes};

use crate::RunError;

const MIB: u64 = 1024 * 1024;

/// The bytes the server allows the statements running and the results held
/// for their clients, together, at its last sample: the high-water mark less
/// what the process holds besides them, and never under a tenth of the
/// ceiling. 0 bounds nothing: the library's, and a server's with no ceiling.
/// Published by the server's governor with each sample ([`publish_pool`]).
/// Where a test lends the block cache's room ([`lends_cache_room`]), it
/// counts that room too ([`STATEMENT_POOL_CACHE_ROOM`]), and until the next
/// sample is as far as the block cache gave it once a sizing's cut finds it
/// can give nothing more.
pub static STATEMENT_POOL: AtomicU64 = AtomicU64::new(0);

/// A statement's share of the pool is never under this, in bytes (64 MiB):
/// a tenant whose statements are many is not refused work a few megabytes
/// deep. An atomic so that a test can lower it.
pub static STATEMENT_SHARE_FLOOR: AtomicU64 = AtomicU64::new(64 * MIB);

/// What the statements running hold, process-wide, in bytes. A gauge.
pub static STATEMENT_BYTES: AtomicU64 = AtomicU64::new(0);

/// What the results held for their clients hold, process-wide, in bytes. A
/// gauge.
pub static RESULT_BYTES: AtomicU64 = AtomicU64::new(0);

/// What the explicit transactions open hold between their statements,
/// process-wide, in bytes: their buffered writes and read sets. A gauge.
pub static TRANSACTION_BYTES: AtomicU64 = AtomicU64::new(0);

/// Explicit transactions rolled back to relieve the server's memory, idle
/// between their statements: counted in [`MEMORY_STOPS`] too.
pub static TXNS_FAILED_FOR_MEMORY: AtomicU64 = AtomicU64::new(0);

/// The realms with a statement in flight: what the pool is divided by.
static REALMS_WITH_STATEMENTS: AtomicU64 = AtomicU64::new(0);

/// Statements refused past their share of the pool, for every reason: the
/// sum of [`POOL_FULL_REFUSALS`], [`RECLAIM_LINE_REFUSALS`] and
/// [`OTHER_MEMORY_REFUSALS`].
pub static STATEMENT_BOUND_REFUSALS: AtomicU64 = AtomicU64::new(0);

/// Of [`STATEMENT_BOUND_REFUSALS`], the statements answered as refused for
/// memory that no share, reclaim line or stop refused (ledger L-2650): an
/// allocation the allocator could not give, a build told to stop, a read's
/// give-up at its share that reached its statement's end. Counted where the
/// statement ends (`Entered::answered`), so that every refusal for memory a
/// client is told is counted.
pub static OTHER_MEMORY_REFUSALS: AtomicU64 = AtomicU64::new(0);

/// Of [`STATEMENT_BOUND_REFUSALS`], the statements refused at a sizing that
/// found the pool full: the sizing statement itself, or
/// another statement with a larger excess over its share, refused from the
/// sizing statement's thread; and those the server's memory reclaim refused
/// at its reclaim line with the pool full ([`LINE_POOL_FULL_REFUSALS`]).
pub static POOL_FULL_REFUSALS: AtomicU64 = AtomicU64::new(0);

/// What the statements refused past their share and not yet unwound hold,
/// in bytes, process-wide: added when a statement is refused, taken off as
/// it lets go of what it held and at its end, or its meter's drop. What the
/// pool is judged full without, so a refusal on its way out is not counted
/// against the pool twice. A gauge.
pub static LEAVING_BYTES: AtomicU64 = AtomicU64::new(0);

/// What the statements in flight hold past their equal share of the pool,
/// summed, in bytes: borrowed from what the others leave. Each statement's
/// figure is what it holds less its share, and nothing within it. Taken by
/// the server at each of its governor's samples ([`sample_borrowed_bytes`]).
/// A gauge.
pub static BORROWED_BYTES: AtomicU64 = AtomicU64::new(0);

/// Of [`STATEMENT_POOL`], the part that is the block cache's room, in bytes
/// (ledger L-2534): 0, since the pool counts none of it, but where a test
/// lends the room ([`lends_cache_room`]): there, what the server's block
/// caches held above their floors at its last sample, as far as the pool
/// counts it over its floor of a tenth of the ceiling, lent to statements
/// only as the cache gives it back: a sizing is judged against the pool
/// without it, and with what the cache gave back to sizings since that
/// sample. Until the next sample, a cut that finds the cache can give nothing
/// more leaves of it only what the cache gave. Published by the server's
/// governor with each sample ([`publish_pool`]). A gauge.
pub static STATEMENT_POOL_CACHE_ROOM: AtomicU64 = AtomicU64::new(0);

/// Whether the server's governor lends statements the block cache's room
/// (ledger L-2534): never in a build without the test hooks, and in one with
/// them only once a test has turned [`LEND_CACHE_ROOM`] on. With none lent,
/// the pool the governor publishes is the pool without the room, and no
/// sizing cuts the cache. A cut frees blocks the allocator gives back to the
/// system only some time later, if at all, so room lent at the eviction is
/// not yet memory the process has; lent so, a statement past the pool
/// without the room can take the process past its ceiling.
#[must_use]
pub fn lends_cache_room() -> bool {
    #[cfg(any(test, feature = "race-hooks-for-test"))]
    {
        LEND_CACHE_ROOM.load(Relaxed)
    }
    #[cfg(not(any(test, feature = "race-hooks-for-test")))]
    {
        false
    }
}

/// The tests' switch for lending the block cache's room
/// ([`lends_cache_room`]): off, and only in a build with the test hooks, for
/// the tests that prove the mechanism.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub static LEND_CACHE_ROOM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The borrow ledger (ledger L-2534): what the block cache gave back to
/// statements' sizings since the server's last sample, in bytes. The pool a
/// sizing is judged against is the pool without the cache's room, and with
/// this; it is never more than that room, so room granted once is not
/// granted again. The server's next sample shows those cuts in the process's
/// memory, and takes back what it read of the ledger ([`publish_pool`]).
static GRANTED_SINCE_SAMPLE: AtomicU64 = AtomicU64::new(0);

/// The latch (ledger L-2534): 1 while a cut of the block cache at a sizing
/// has found the cache could not give since the server's last sample — its
/// target could not be lowered, the cache at its floor or no cache to cut,
/// or a step freed nothing, every block it took out a reader's, with what
/// readers do not hold at the floor — and 0 from the next sample. A
/// lowering whose own loop evicted nothing, readers' admissions having
/// evicted for its target, gave all the same and does not set it (ledger
/// L-2534's third review), nor does a cut a reader's blocks leave short of
/// its ask. While it is set no sizing cuts, so the sizings of a cache that
/// cannot give do not each take its locks. A gauge.
pub static CACHE_CUT_LATCHED: AtomicU64 = AtomicU64::new(0);

/// The times the latch was set ([`CACHE_CUT_LATCHED`]), each sample's once
/// at most. A counter.
pub static CACHE_CUT_LATCHES: AtomicU64 = AtomicU64::new(0);

/// The pool a refusal is ranked by, in bytes (ledger L-2534's review): the
/// pool without the block cache's room, from the process's memory as the
/// server's governor read it, no grant counted as not yet shown — the pool
/// the server published before the cache's room was counted. Within its
/// share of this one a statement is never refused. Within its share of the
/// published pool it is not refused while the pool the cache has given is
/// not full, and past it borrows; once that pool is full, which statement a
/// full pool or the reclaim line refuses, and whether it is past its share
/// there, is judged by its share of this one, so no statement is refused
/// that the pool without the room would not refuse at the same figures. 0 until a governor publishes it, and
/// then the published pool less its room stands for it (`refusal_pool`).
pub static REFUSAL_POOL: AtomicU64 = AtomicU64::new(0);

/// Held by a sizing's cut of the block cache, from its read of the ledger to
/// its grant: a sizing that waited reads what the cut before it granted, and
/// asks only for what is still past it.
static CUTTING: Mutex<()> = Mutex::new(());

/// What a cut of the block cache at a sizing asks for is rounded up to this,
/// in bytes, and is a step at most: 64 MiB at most, a 64th of the ceiling
/// below 4 GiB, and 1 MiB at least ([`cut_step_for_ceiling`]), set as the
/// server's memory governor starts; 64 MiB where none governs. A statement
/// growing by half a gigabyte or more makes a cut each step it grows past
/// the pool without the cache's room, not one large one, a sizing that
/// jumped further makes one step's cut and the sizings after it the rest,
/// and each holds a shard's lock for a sixty-fourth of what one shard holds
/// of a gigabyte at most. A sizing cuts where what statements hold comes
/// within a step of the pool without the cache's room, so the step stays
/// under what a ceiling leaves statements: a step past that pool would have
/// every statement's first sizing after a sample cut the cache's whole room,
/// whatever it held. One per process, as the ceiling is
/// (`interp::MEMORY_MAX_MB`): the last governor to start sets it. An atomic
/// so that the governor sets it, and a test can lower it.
pub static CACHE_CUT_STEP: AtomicU64 = AtomicU64::new(64 * MIB);

/// The cut step for a governed ceiling of `ceiling` bytes
/// ([`CACHE_CUT_STEP`]): a 64th of the ceiling, never under 1 MiB and never
/// over 64 MiB — 1 MiB at a ceiling of 64 MiB, 16 MiB at 1 GiB, and 64 MiB
/// from 4 GiB up.
#[must_use]
pub fn cut_step_for_ceiling(ceiling: u64) -> u64 {
    (ceiling / 64).clamp(MIB, 64 * MIB)
}

/// What statements hold of the room the block cache gave back at their
/// sizings, in bytes, process-wide (ledger L-2534): what statements, held
/// results and open transactions hold, less what refused statements hold
/// until they unwind, past the pool without the cache's room had the cache
/// all the room it lent back, and never more than that room. So
/// it falls as statements let go of what they hold, is 0 once what they hold
/// fits the pool without the lent room, and counts a byte the cache lent
/// once: a raise of the cache's target takes the lent room back first, and a
/// cut after it lends that room again. Published at each sizing's cut, at
/// the server's samples, and as statements' meters move while room is lent.
/// A gauge.
pub static BORROWED_FROM_CACHE: AtomicU64 = AtomicU64::new(0);

/// The room the block cache lent statements (ledger L-2534): what its cuts
/// at statements' sizings freed, less what raises of its target have taken
/// back since, seen at the next cut or sample ([`see_cache_target`]). 0 once
/// a cache is registered.
static LENT_BY_CACHE: AtomicU64 = AtomicU64::new(0);

/// The block cache's target as the lent room last saw it: a target above it
/// at the next look was raised by the difference.
static LENT_SEEN_TARGET: AtomicU64 = AtomicU64::new(0);

/// The pool without the block cache's room had the cache the room it lent
/// back, in bytes, as the server's last sample found it: the pool without
/// the room, less the lent room then. A cut lowers the cache as it lends,
/// so this stands between samples.
static POOL_WITHOUT_LENT: AtomicU64 = AtomicU64::new(0);

/// Cuts of the block cache statements' sizings asked for, each past the pool
/// without the cache's room (ledger L-2534).
pub static CACHE_CUTS: AtomicU64 = AtomicU64::new(0);

/// Sizings that needed more than one cut of the block cache, each given more
/// by a cut after its first (ledger L-2534's second review): a sizing that
/// jumped past the pool given by more than a step, its cuts finished inside
/// it, a step at a time.
pub static SIZINGS_CUT_MORE_THAN_ONCE: AtomicU64 = AtomicU64::new(0);

/// The pools published, one a sample ([`publish_pool_read`]): what a sizing's
/// cuts read to tell a step given nothing from one a sample landed before
/// (ledger L-2534's second review).
static POOL_SAMPLES: AtomicU64 = AtomicU64::new(0);

/// What statements were charged for in advance and have not made yet, in
/// bytes, process-wide (ledger L-2622): a builder whose size is known is
/// charged it before it makes it and tells, as it fills, how much is still to
/// make (`AdvanceTold`), and a growing buffer's copy is told so until it is
/// made (`reserve_growing`). Memory the process does not show yet, which the
/// server's governor counts as no part of what stands beside the pool
/// ([`advance_bytes`]). Signed: each builder moves it by its own differences,
/// and it is read never below nothing.
pub static ADVANCE_BYTES: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// Statements that ended with an advance a builder left told, taken off then
/// (ledger L-2622, [`Holder`]'s drop). Every builder takes back what it told
/// as it ends, so this reads 0; the image's smoke holds it to that.
pub static ADVANCE_CORRECTIONS: AtomicU64 = AtomicU64::new(0);

/// The bytes of the advances [`ADVANCE_CORRECTIONS`] counts.
pub static ADVANCE_CORRECTED_BYTES: AtomicU64 = AtomicU64::new(0);

/// What every meter grew by since it was last taken, in bytes, process-wide
/// (ledger L-2622). The server's governor takes it just before it reads the
/// process's memory and discards it, and again once it has read the
/// statements' bytes: what was charged WHILE it read, which the process's
/// memory may not show yet, it counts as no part of what stands beside the
/// pool ([`read_in_order`]). Gross: what a meter gives back is not taken off.
/// The governor's working state, taken and reset twice a reading: no counter
/// an operator could read, and so not exported.
static GROWN_SINCE_READING: AtomicU64 = AtomicU64::new(0);

/// Whether a governor reads the process's memory ([`set_governed`]): only
/// then are old buffers held on their owners ([`OldBuffers`]), which only its
/// readings give back. In this crate's own tests from the start, so that each
/// reads what a governed server charges, whichever runs first.
static GOVERNED: AtomicBool = AtomicBool::new(cfg!(test));

/// The governor's readings since it started, for its turns of the old
/// buffers ([`age_old_buffers`]).
static READINGS: AtomicU64 = AtomicU64::new(0);

/// The governor's readings an old buffer is held through on its owner, at
/// the least (`OldBuffers`, ledger L-2622): the allocator's purge delay —
/// mimalloc's, one second, which the server's container leaves as it is —
/// and one reading more, at a reading each tenth of a second. A buffer is
/// given back at the second turn after it was let go: held one to two holds.
pub const OLD_BUFFER_HOLD_READINGS: u64 = 11;

/// The bytes from which a buffer's growth is charged (ledger L-2622): a
/// smaller one grows as any vector does, too small for a meter's atomics.
const GROWTH_FROM_BYTES: u64 = 256 * 1024;

/// What a test runs after each further cut a sizing makes inside itself,
/// told how many it has made past the first — 0 as it begins, its first cut
/// made (ledger L-2534's second review): where a stop, or another
/// statement's sizing, lands between two steps.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type CutStepHook = Box<dyn FnMut(u64)>;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static CUT_STEP_HOOK: std::cell::RefCell<Option<CutStepHook>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook`, on this thread, after every further cut a sizing makes inside
/// itself, until it is set to `None`. Only in a build with the
/// `race-hooks-for-test` feature: a build that serves has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_cut_step_hook_for_test(hook: Option<CutStepHook>) {
    CUT_STEP_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// The hook a test set, told `cuts`: taken while it runs, and put back
/// after.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn run_cut_step_hook(cuts: u64) {
    let Some(mut hook) = CUT_STEP_HOOK.with(|h| h.borrow_mut().take()) else {
        return;
    };
    hook(cuts);
    CUT_STEP_HOOK.with(|h| {
        let mut h = h.borrow_mut();
        if h.is_none() {
            *h = Some(hook);
        }
    });
}

/// Nothing: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn run_cut_step_hook(_: u64) {}

/// Of what those cuts asked for, the bytes they did not free: the cache at
/// its floor, blocks a reader held, or no cache to cut. Not granted: the
/// sizing is judged without them.
pub static CACHE_CUT_SHORTFALL_BYTES: AtomicU64 = AtomicU64::new(0);

/// What those cuts' own evictions took from the block cache, in bytes, a
/// reader's blocks among them (ledger L-2534).
pub static CACHE_CUT_EVICTED_BYTES: AtomicU64 = AtomicU64::new(0);

/// The lowerings of the block cache's target those cuts made, each by a
/// step ([`CACHE_CUT_STEP`]) at most (ledger L-2534).
pub static CACHE_CUT_LOWERINGS: AtomicU64 = AtomicU64::new(0);

/// The borrow ledger as the server's sample reads it (ledger L-2534): read
/// after the process's memory and what statements hold, and handed back to
/// [`publish_pool`], which takes it off the ledger. Read under the lock a
/// sizing's cut holds from the cut to its grant, so a cut the memory read
/// may show is on the ledger read: one whose memory fell before the sample
/// read it is taken back with it, and one granted after the read stays on
/// the ledger, which a sample that did not show it must not take back.
#[must_use]
pub fn granted_since_sample() -> u64 {
    let _cutting = CUTTING.lock().unwrap_or_else(|e| e.into_inner());
    GRANTED_SINCE_SAMPLE.load(Acquire)
}

/// Publish the server's sample (ledger L-2534): the statement pool, `room`
/// of it the block cache's, and `granted`, what the ledger held when the
/// sample read it ([`granted_since_sample`]), which the sample shows and so
/// is taken off the ledger; a cut short since the last sample may be asked
/// again. The ledger is taken down before the pool and the room are stored,
/// so a sizing between the two judges with less given, never more. What
/// statements hold of the room the cache lent them is published with it
/// ([`BORROWED_FROM_CACHE`]), the lent room first taken down by a raise of
/// the cache's target since the last look.
pub fn publish_pool(pool: u64, room: u64, granted: u64) {
    publish_pool_read(pool, room, granted, 0);
}

/// [`publish_pool`], and the pool a refusal is ranked by ([`REFUSAL_POOL`]):
/// `refusal`, the pool without the cache's room from the process's memory
/// as read, or 0 for the published pool less its room.
pub fn publish_pool_read(pool: u64, room: u64, granted: u64, refusal: u64) {
    {
        // Under the lock a sizing's cut holds: a cut that found the cache
        // could not give publishes the pool without that room under it, and
        // never over this sample's.
        let _cutting = CUTTING.lock().unwrap_or_else(|e| e.into_inner());
        let _ = GRANTED_SINCE_SAMPLE.fetch_update(AcqRel, Acquire, |g| Some(g.saturating_sub(granted)));
        CACHE_CUT_LATCHED.store(0, Release);
        let room = room.min(pool);
        STATEMENT_POOL_CACHE_ROOM.store(room, Release);
        STATEMENT_POOL.store(pool, Release);
        REFUSAL_POOL.store(refusal, Release);
        POOL_SAMPLES.fetch_add(1, AcqRel);
        see_cache_target();
        POOL_WITHOUT_LENT.store((pool - room).saturating_sub(LENT_BY_CACHE.load(Acquire)), Release);
    }
    publish_borrowed_from_cache();
}

/// Take the room the block cache lent statements down by what its target
/// rose by since it was last seen, and see the target now (ledger L-2534): a
/// raise gives the cache room back, the lent room first. Under [`CUTTING`],
/// as each sizing's cut sees the target before and after it cuts.
fn see_cache_target() {
    let Some(target) = crate::build_budget::block_cache_target() else {
        return;
    };
    let raised = target.saturating_sub(LENT_SEEN_TARGET.swap(target, AcqRel));
    if raised > 0 {
        let _ = LENT_BY_CACHE.fetch_update(AcqRel, Acquire, |lent| Some(lent.saturating_sub(raised)));
    }
}

/// Publish what statements hold of the room the block cache lent them
/// ([`BORROWED_FROM_CACHE`]): what the pool holds past the pool without the
/// cache's room had the cache the lent room back, and no more than that
/// room. Called at each sizing's cut, at the server's samples, and as a
/// meter moves while room is lent. What it reckoned from is read again once
/// it is stored, and reckoned again if it moved: a meter that moves after
/// the read publishes after its move, so no reckoning from before the last
/// move stands after it.
fn publish_borrowed_from_cache() {
    let read = || (LENT_BY_CACHE.load(Acquire), pool_held(), POOL_WITHOUT_LENT.load(Acquire));
    for _ in 0..4 {
        let (lent, holding, without) = read();
        BORROWED_FROM_CACHE.store(holding.saturating_sub(without).min(lent), Release);
        if read() == (lent, holding, without) {
            return;
        }
    }
}

/// Forget the room a block cache lent statements, as a cache is registered
/// or let go of (ledger L-2534): the lent room is the registered cache's.
pub(crate) fn forget_lent_room() {
    let _cutting = CUTTING.lock().unwrap_or_else(|e| e.into_inner());
    LENT_BY_CACHE.store(0, Release);
    LENT_SEEN_TARGET.store(crate::build_budget::block_cache_target().unwrap_or(0), Release);
    BORROWED_FROM_CACHE.store(0, Release);
}

/// What the pool of `pool` bytes is judged as at a sizing, by its parts
/// (ledger L-2534): the pool without the block cache's room, the room, and
/// what the ledger has granted of it.
fn pool_parts(pool: u64) -> (u64, u64, u64) {
    let room = STATEMENT_POOL_CACHE_ROOM.load(Acquire).min(pool);
    (pool - room, room, GRANTED_SINCE_SAMPLE.load(Acquire).min(room))
}

/// The pool a refusal is ranked by ([`REFUSAL_POOL`]): the governor's
/// figure, or with none published the published pool less its room.
fn refusal_pool() -> u64 {
    match REFUSAL_POOL.load(Acquire) {
        0 => pool_parts(STATEMENT_POOL.load(Acquire)).0,
        read => read,
    }
}

/// What a cut at a sizing holding `holding` asks for, against a pool given
/// `given` bytes with `left` of the cache's room not granted: what the
/// holding is past a step under it, rounded up to [`CACHE_CUT_STEP`], never
/// more than `left`. 0 while the holding is a step or more under it. The
/// step under it keeps what statements hold under the pool given as they
/// grow into the cache's room, and so the process's memory under the
/// high-water mark, which a holding cut at the pool given would touch at
/// each cut: there the governor refuses every statement.
fn cut_ask(holding: u64, given: u64, left: u64) -> u64 {
    let step = CACHE_CUT_STEP.load(Relaxed).max(1);
    holding.saturating_add(step).saturating_sub(given).div_ceil(step).saturating_mul(step).min(left)
}

/// The lowerings a sizing's cut of the block cache takes past its first: a
/// shard under its share of the lowered target evicts nothing, and a
/// reader's blocks leave the cache but not memory, so a lowering can free
/// less than it asked; each further lowering asks for the rest, within the
/// step the cut evicts at most.
const CUT_ROUNDS: usize = 4;

/// Of [`POOL_FULL_REFUSALS`], the statements the server's memory reclaim
/// refused at its reclaim line with the pool full, before the block cache
/// gave way (ledger L-2534): the reclaim's own refusals, which a step does
/// not read as statements short of the pool.
pub static LINE_POOL_FULL_REFUSALS: AtomicU64 = AtomicU64::new(0);

/// Of [`POOL_FULL_REFUSALS`], the statements refused at a sizing that found
/// the pool full (ledger L-2534's review): the sizing statement itself, or
/// the largest excess refused from its thread. With
/// [`LINE_POOL_FULL_REFUSALS`] they add up to the pool's refusals.
pub static SIZING_POOL_FULL_REFUSALS: AtomicU64 = AtomicU64::new(0);

/// What the steps of a statement's meter are, by kind, as
/// [`LARGEST_STEP_BYTES`] keeps them: what one move of a meter may add.
pub const STEP_KINDS: [&str; 3] = ["rows", "structure", "list"];

/// The largest single step a statement's meter grew by since the process
/// started, in bytes, by kind ([`STEP_KINDS`]): rows, which move it each
/// mebibyte they grow or a batch at once; a whole structure
/// charged in one move — a hash join's sides and table, a whole-label column
/// walk, an algorithm's state, search candidates, a memo; and a list past
/// 4,096 values, at each doubling. The meter moves after the memory exists,
/// so a step is what may stand past a full pool before its statement is
/// refused.
///
/// The derived trigger for reserving before admitting: the pool is the room
/// under the high-water mark of 90% of the ceiling `C`, so the room above
/// it is `C x 10%`, less the rows' worst term of `n x 1 MiB` for `n`
/// statements in flight. A structure step past `C x 10% - n x 1 MiB` asks
/// for a structure to reserve before it builds; one past half of that is
/// the early warning. A gauge each.
pub static LARGEST_STEP_BYTES: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// The roads whose aggregates keep values no charge counts, as their counts
/// are exported (ledger L-2622, b0): the batch walk's fold, and the
/// vectorized pipeline's.
pub const UNCHARGED_ROADS: [&str; 2] = ["batch", "pipeline"];

/// The batch walk's road in [`UNCHARGED_ROADS`].
pub(crate) const BATCH_ROAD: usize = 0;

/// The vectorized pipeline's road in [`UNCHARGED_ROADS`].
pub(crate) const PIPELINE_ROAD: usize = 1;

/// What the roads that charge kept values nothing WOULD have charged
/// (ledger L-2622, b0), by road, each statement's count told once, at its
/// end: what those roads keep, which they charge too since L-2622b1, where
/// they count it (`KeptCharge`).
pub struct UnchargedKept {
    /// The most one statement would have been charged, in bytes.
    pub highest: [AtomicU64; 2],
    /// What every statement would have been charged, summed, in bytes.
    pub bytes: [AtomicU64; 2],
    /// Statements that would have been charged past 64 MiB.
    pub over_64_mib: [AtomicU64; 2],
    /// Statements that would have been charged past 512 MiB.
    pub over_512_mib: [AtomicU64; 2],
    /// Statements whose count, with what they held, passed their share of
    /// the pool as it stood when it did.
    pub past_share: [AtomicU64; 2],
}

/// The counts of [`UnchargedKept`].
pub static UNCHARGED_KEPT: UnchargedKept = UnchargedKept {
    highest: [const { AtomicU64::new(0) }; 2],
    bytes: [const { AtomicU64::new(0) }; 2],
    over_64_mib: [const { AtomicU64::new(0) }; 2],
    over_512_mib: [const { AtomicU64::new(0) }; 2],
    past_share: [const { AtomicU64::new(0) }; 2],
};

/// What a fold on a road that charges kept values nothing kept, COUNTED on
/// its thread and told to the statement running there every 1,024 values or
/// 64 KiB (ledger L-2622, b0); the rest as it drops. The charge is the
/// fold's own, at the same place ([`KeptCharge`], L-2622b1).
pub(crate) struct UnchargedCount {
    road: usize,
    bytes: u64,
    values: u32,
}

impl UnchargedCount {
    /// A count for `road` of [`UNCHARGED_ROADS`], nothing counted.
    pub(crate) const fn new(road: usize) -> UnchargedCount {
        UnchargedCount { road, bytes: 0, values: 0 }
    }

    /// Count `bytes` a push kept (`SiteAcc::kept_since`).
    pub(crate) fn add(&mut self, bytes: u64) {
        self.bytes = self.bytes.saturating_add(bytes);
        self.values += 1;
        if self.values >= 1_024 || self.bytes >= 64 * 1_024 {
            self.tell();
        }
    }

    /// Let go of what was counted since, untold: it was another
    /// statement's, which has ended.
    fn discard(&mut self) {
        self.bytes = 0;
        self.values = 0;
    }

    /// Tell the statement running on this thread what was counted since.
    pub(crate) fn tell(&mut self) {
        if self.bytes > 0
            && let Some(m) = current()
        {
            m.note_uncharged(self.road, self.bytes);
        }
        self.bytes = 0;
        self.values = 0;
    }
}

impl Drop for UnchargedCount {
    fn drop(&mut self) {
        self.tell();
    }
}

std::thread_local! {
    /// The vectorized pipeline's count on this thread (b0), and the
    /// statement it counts for: its folds are free functions, so the count
    /// lives here, told at its thresholds and when another statement's fold
    /// begins. What a statement's last fold leaves under the thresholds on
    /// a thread, under 64 KiB, goes untold.
    static PIPELINE_KEPT: std::cell::RefCell<(u64, UnchargedCount)> =
        const { std::cell::RefCell::new((0, UnchargedCount::new(PIPELINE_ROAD))) };
}

/// Count `bytes` the vectorized pipeline's fold kept on this thread for the
/// statement running here (ledger L-2622, b0); its fold charges it
/// (L-2622b1).
pub(crate) fn count_pipeline_kept(bytes: u64) {
    let id = current_holder_id().unwrap_or(0);
    PIPELINE_KEPT.with(|k| {
        let mut k = k.borrow_mut();
        if k.0 != id {
            k.1.discard();
            k.0 = id;
        }
        k.1.add(bytes);
    });
}

/// A step of a statement's meter, by kind ([`LARGEST_STEP_BYTES`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// Rows, a step of [`CHARGE_STEP_BYTES`] or a batch at once.
    Rows = 0,
    /// A whole structure charged in one move.
    Structure = 1,
    /// A list an expression builds, at a doubling past 4,096 values.
    List = 2,
}

/// Keep `bytes` as the largest step of `kind` if it is: one relaxed load a
/// move of a meter, and a write only for a new largest.
fn note_step(kind: Step, bytes: u64) {
    let largest = &LARGEST_STEP_BYTES[kind as usize];
    if bytes > largest.load(Relaxed) {
        largest.fetch_max(bytes, Relaxed);
    }
}

/// What the pool holds now, as it is judged full: what statements, held
/// results and open transactions hold, less what the statements refused and
/// not yet unwound hold ([`LEAVING_BYTES`]).
fn pool_held() -> u64 {
    STATEMENT_BYTES
        .load(Acquire)
        .saturating_add(RESULT_BYTES.load(Acquire))
        .saturating_add(TRANSACTION_BYTES.load(Acquire))
        .saturating_sub(LEAVING_BYTES.load(Acquire))
}

/// What the statements refused past their share and not yet unwound hold,
/// process-wide, in bytes ([`LEAVING_BYTES`]).
#[must_use]
pub fn leaving_bytes() -> u64 {
    LEAVING_BYTES.load(Acquire)
}

/// What statements were charged for in advance and have not made yet,
/// process-wide ([`ADVANCE_BYTES`]), never below nothing.
#[must_use]
pub fn advance_bytes() -> u64 {
    u64::try_from(ADVANCE_BYTES.load(Acquire)).unwrap_or(0)
}

/// What every meter grew by since the last call, and from now nothing: the
/// server's governor's, twice a reading ([`read_in_order`]).
pub fn take_grown_since_reading() -> u64 {
    GROWN_SINCE_READING.swap(0, AcqRel)
}

/// One reading of the process's memory and the statements' bytes, IN THE
/// ORDER that keeps what the process does not show yet out of what stands
/// beside the pool (ledger L-2622): the growth so far taken and discarded;
/// the advance; the process's memory; the statements' bytes; and the growth
/// again, last — what was charged while it read. A builder tells its advance
/// before its charge (`AdvanceTold`), so a charge the process may not show
/// is in the advance or in that growth, read after it. The process's memory,
/// the statements' bytes, the advance and that growth.
pub fn read_in_order<P>(process: impl FnOnce() -> P, statements: impl FnOnce() -> u64) -> (P, u64, u64, u64) {
    read_in_order_with(take_grown_since_reading, advance_bytes, process, statements)
}

/// [`read_in_order`], given its two counters' readers.
fn read_in_order_with<P>(
    mut take_grown: impl FnMut() -> u64,
    advance: impl FnOnce() -> u64,
    process: impl FnOnce() -> P,
    statements: impl FnOnce() -> u64,
) -> (P, u64, u64, u64) {
    let _ = take_grown();
    let advance = advance();
    let process = process();
    let statements = statements();
    let grown = take_grown();
    (process, statements, advance, grown)
}

/// A governor reads the process's memory from now (ledger L-2622): old
/// buffers are held on their owners (`OldBuffers`) and given back by its
/// readings ([`age_old_buffers`]). Without one nothing would give them back,
/// and none is held.
pub fn set_governed() {
    GOVERNED.store(true, Release);
}

/// One of the governor's readings, before it reads the process's memory
/// (ledger L-2622): at every [`OLD_BUFFER_HOLD_READINGS`]th, every holder's
/// old buffers held a whole hold are given back and the next hold begins.
/// O(holders) once a hold.
pub fn age_old_buffers() {
    let n = READINGS.fetch_add(1, AcqRel) + 1;
    if !n.is_multiple_of(OLD_BUFFER_HOLD_READINGS) {
        return;
    }
    for shard in &REGISTRY {
        // Upgraded under the shard's lock and let go of after it: a holder
        // whose last reference this is takes the same lock as it drops.
        let held: Vec<Arc<Holder>> = shard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        for h in held {
            h.turn_old_buffers();
        }
    }
}

/// One size class of a holder's old buffers: how many stand, and their bytes.
#[derive(Clone, Copy, Debug, Default)]
struct OldClass {
    count: u32,
    bytes: u64,
}

/// Size classes of old buffers, each a power of two of bytes, from
/// [`GROWTH_FROM_BYTES`] up; the last takes every larger one.
const OLD_BUFFER_CLASSES: usize = 32;

/// The old buffers a holder's growing buffers let go of, BY SIZE, in two
/// generations (ledger L-2622): `new` since the governor last turned them,
/// `aging` from the turn before, given back at the next
/// ([`age_old_buffers`]). Held by size, not summed: a statement that makes
/// list after list grows each through the same sizes, and the allocator
/// hands it back the buffers it let go of, so a growth to a size it let go
/// of before takes that one off. Summed, a statement making many lists was
/// charged gigabytes it never held, and refused for them.
#[derive(Debug)]
struct OldBuffers {
    new: [OldClass; OLD_BUFFER_CLASSES],
    aging: [OldClass; OLD_BUFFER_CLASSES],
}

impl Default for OldBuffers {
    fn default() -> Self {
        OldBuffers {
            new: [OldClass::default(); OLD_BUFFER_CLASSES],
            aging: [OldClass::default(); OLD_BUFFER_CLASSES],
        }
    }
}

impl OldBuffers {
    /// The size class of a buffer of `bytes`: none under
    /// [`GROWTH_FROM_BYTES`].
    fn class(bytes: u64) -> Option<usize> {
        if bytes < GROWTH_FROM_BYTES {
            return None;
        }
        let bits = u64::BITS - (bytes - 1).leading_zeros();
        let from = u64::BITS - (GROWTH_FROM_BYTES - 1).leading_zeros();
        Some(((bits - from) as usize).min(OLD_BUFFER_CLASSES - 1))
    }

    /// An old buffer of `bytes` let go of, come to stand: what it adds.
    fn stand(&mut self, bytes: u64) -> u64 {
        let Some(c) = Self::class(bytes) else {
            return 0;
        };
        let class = &mut self.new[c];
        class.count = class.count.saturating_add(1);
        class.bytes = class.bytes.saturating_add(bytes);
        bytes
    }

    /// One of the size class of `bytes` taken off, the newest first, as a
    /// new buffer of that size reuses it: what it takes.
    fn take(&mut self, bytes: u64) -> u64 {
        let Some(c) = Self::class(bytes) else {
            return 0;
        };
        for class in [&mut self.new[c], &mut self.aging[c]] {
            if class.count > 0 {
                let one = class.bytes / u64::from(class.count);
                class.count -= 1;
                class.bytes -= one;
                return one;
            }
        }
        0
    }

    /// The generation held a whole hold given back, and the next begun: what
    /// it gives back.
    fn turn(&mut self) -> u64 {
        let gone = self.aging.iter().map(|c| c.bytes).fold(0u64, u64::saturating_add);
        self.aging = self.new;
        self.new = [OldClass::default(); OLD_BUFFER_CLASSES];
        gone
    }
}

/// What a builder was charged for before it is made, told to its statement
/// as an advance until it is (ledger L-2622, [`ADVANCE_BYTES`]): each tell
/// moves the statement's count and the process's by its difference from the
/// last, so two builders of one statement never overwrite each other, and
/// the guard takes back what it told as it drops — made, refused or
/// cancelled. THE ADVANCE BEFORE THE CHARGE: told first, a reading between
/// the two finds the charge's memory not shown yet and counts it so.
pub(crate) struct AdvanceTold {
    meter: Option<Arc<Holder>>,
    told: u64,
}

impl AdvanceTold {
    /// A guard telling `meter`'s statement, nothing told yet.
    pub(crate) fn to(meter: Option<Arc<Holder>>) -> AdvanceTold {
        AdvanceTold { meter, told: 0 }
    }

    /// Of what its builder was charged for in advance, `bytes` are not made
    /// yet.
    pub(crate) fn tell(&mut self, bytes: u64) {
        if let Some(m) = &self.meter {
            let signed = |b: u64| i64::try_from(b).unwrap_or(i64::MAX);
            m.move_advance(signed(bytes) - signed(self.told));
            self.told = bytes;
        }
    }
}

impl Drop for AdvanceTold {
    fn drop(&mut self) {
        self.tell(0);
    }
}

/// Bytes that stand and are on no statement's meter ([`Holder::pass_on`]): in
/// what the pool holds and what the server's governor and its reclaim read,
/// until this is dropped.
#[derive(Debug)]
pub(crate) struct OnTheTotal {
    sum: &'static AtomicU64,
    sums: &'static RealmSums,
    bytes: u64,
}

impl Drop for OnTheTotal {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        let less = |s: u64| Some(s.saturating_sub(self.bytes));
        let _ = self.sum.fetch_update(AcqRel, Acquire, less);
        let _ = self.sums.bytes.fetch_update(AcqRel, Acquire, less);
        if LENT_BY_CACHE.load(Relaxed) > 0 {
            publish_borrowed_from_cache();
        }
    }
}

/// A vector's capacity at its first allocation, as `Vec` takes it: eight
/// items of a byte, four of up to a kibibyte, else one (ledger L-2622).
const fn first_capacity<T>() -> usize {
    match std::mem::size_of::<T>() {
        1 => 8,
        0 | 2..=1024 => 4,
        _ => 1,
    }
}

#[cfg(test)]
std::thread_local! {
    /// What a test runs as a growing buffer's copy is about to be made.
    static BEFORE_RESERVE: std::cell::RefCell<Option<Box<dyn FnMut()>>> = const { std::cell::RefCell::new(None) };
}

/// Make room in `v`, a buffer the statement running on this thread holds,
/// for `more` items past what it holds, its growth charged before it is made
/// (ledger L-2622). A vector that grows copies its items into a buffer of
/// twice its capacity and lets the old one go, which the allocator gives back
/// only some time later: the old buffer is held on the statement by size
/// until its hold has passed ([`OldBuffers`]), the copy told as an advance
/// until it is made — until then only the old buffer stands — and the
/// statement refused past its share before it grows. A new buffer the
/// allocator places on pages it has not given back yet stands whole at once,
/// its room past the length too: only the process's memory shows that, as
/// what stands beside the pool. A capacity the allocator cannot give is the
/// share's refusal, never an abort. What the items hold is charged as the
/// buffer's place charges it, as before. Its first capacity is `Vec`'s
/// ([`first_capacity`]). Under [`GROWTH_FROM_BYTES`] of new buffer, and with
/// no meter on the thread, it grows as any vector does.
pub(crate) fn reserve_growing<T>(v: &mut Vec<T>, more: usize) -> Result<(), RunError> {
    let need = v.len().saturating_add(more);
    let cap = v.capacity();
    if need <= cap {
        return Ok(());
    }
    let item = std::mem::size_of::<T>() as u64;
    let next = need.max(cap.saturating_mul(2)).max(first_capacity::<T>());
    let (old, new) = ((cap as u64).saturating_mul(item), (next as u64).saturating_mul(item));
    // Told until the copy is made: this guard's drop, after the reservation.
    let _copying = match current() {
        Some(m) if new >= GROWTH_FROM_BYTES => {
            let copying = m.grew(old, new);
            m.check()?;
            Some(copying)
        }
        _ => None,
    };
    #[cfg(test)]
    BEFORE_RESERVE.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook();
        }
    });
    v.try_reserve_exact(next - v.len())
        .map_err(|_| RunError::StatementMemory { held_mb: new.div_ceil(MIB) })
}

/// Push `x` onto `v`, its growth charged before it is made
/// ([`reserve_growing`]).
pub(crate) fn push_growing<T>(v: &mut Vec<T>, x: T) -> Result<(), RunError> {
    reserve_growing(v, 1)?;
    v.push(x);
    Ok(())
}

/// Why a statement was refused past its share, as its line and its counts
/// say ([`Holder::refuse_past_share_of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// At a sizing that found the pool full: counted in
    /// [`POOL_FULL_REFUSALS`].
    PoolFull,
    /// At the server's reclaim line with the pool full, before the block
    /// cache gives way (ledger L-2534): counted in [`POOL_FULL_REFUSALS`]
    /// and [`LINE_POOL_FULL_REFUSALS`].
    PoolFullAtTheLine,
    /// At the server's reclaim line: counted in [`RECLAIM_LINE_REFUSALS`].
    ReclaimLine,
}

/// The pace of the refusal lines ([`RefusalLines`]).
static REFUSAL_LINES: RefusalLines = RefusalLines::new();

/// The statements a paced refusal line names of those refused since the
/// last line ([`RefusalLines`]): the first this many distinct digests.
const REFUSALS_NAMED: usize = 4;

/// The statements a paced refusal line names ([`RefusalLines`]), by
/// digest, each with how many times it was refused since the last line.
type Named = Vec<([u8; 8], u32)>;

/// How the statement memory bound's refusals are written to the log (ledger
/// L-2410): each of the first five on a line, and after them at most one
/// line a minute, saying how many refusals there were since the last line
/// and naming the statements they refused by digest, each with its count.
/// A line went to the first five and then every thousandth: on a loaded server a
/// burst of refusals in the first two hours after a boot left four of nine
/// unwritten, and which statements they were could not be told.
struct RefusalLines {
    /// When the last line was written, in milliseconds by [`process_ms`].
    last_ms: AtomicU64,
    /// The refusals counted when the last line was written.
    at: AtomicU64,
    /// The named statements refused since the last line, by digest, each
    /// with how many times: the first [`REFUSALS_NAMED`] distinct, the rest
    /// counted in the line's figure alone.
    named: Mutex<Named>,
}

impl RefusalLines {
    const fn new() -> RefusalLines {
        RefusalLines {
            last_ms: AtomicU64::new(0),
            at: AtomicU64::new(0),
            named: Mutex::new(Vec::new()),
        }
    }

    /// Whether refusal `n`, at `now_ms`, of the statement of `digest` where
    /// one was named, is written: `Some` with the refusals since the last
    /// line, this one among them, and after the first five the statements
    /// they refused by digest, each with its count; or `None`. Of two
    /// refusals due at once, one is written and the other is counted in the
    /// next line.
    fn due(&self, n: u64, now_ms: u64, digest: Option<[u8; 8]>) -> Option<(u64, Named)> {
        if n <= 5 {
            self.last_ms.fetch_max(now_ms, Relaxed);
            let at = self.at.fetch_max(n, Relaxed);
            return Some((n.saturating_sub(at).max(1), Vec::new()));
        }
        let last = self.last_ms.load(Relaxed);
        let due = now_ms >= last.saturating_add(60_000)
            && self.last_ms.compare_exchange(last, now_ms, Relaxed, Relaxed).is_ok();
        let mut named = self.named.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(digest) = digest {
            if let Some(at) = named.iter().position(|(d, _)| *d == digest) {
                named[at].1 = named[at].1.saturating_add(1);
            } else if named.len() < REFUSALS_NAMED {
                named.push((digest, 1));
            }
        }
        if !due {
            return None;
        }
        let named = std::mem::take(&mut *named);
        let at = self.at.fetch_max(n, Relaxed);
        Some((n.saturating_sub(at).max(1), named))
    }
}

/// Milliseconds since this process first asked. A direct clock read, as
/// `algo::run::phase_clock` is: it decides only whether a refusal is
/// written to the log, and how long a batch is tried again where its
/// statement gives a time for it, never an input to an answer, which is all
/// the determinism lint guards.
#[allow(clippy::disallowed_methods)]
pub(crate) fn process_ms() -> u64 {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    u64::try_from(EPOCH.get_or_init(std::time::Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// How a refusal line names the statement refused (ledger L-2410): the
/// connection it ran on and its digest's first eight bytes, as the adapter's
/// slow-statement line writes them, where the adapter named it; nothing
/// where it did not.
fn refusal_named(name: Option<&StatementName>) -> String {
    match name {
        Some(name) => {
            let digest: String = name.digest.iter().map(|b| format!("{b:02x}")).collect();
            format!(" on conn {} (digest {digest})", name.conn)
        }
        None => String::new(),
    }
}

/// How a refusal line counts the refusals since the line before it, and
/// names the statements they refused by digest, each with its count: after
/// the first five, which are each written ([`RefusalLines`]).
fn refusals_since(n: u64, since: u64, named: &[([u8; 8], u32)]) -> String {
    if n <= 5 {
        return String::new();
    }
    let digests: Vec<String> = named
        .iter()
        .map(|(digest, times)| {
            let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            format!("{hex} x{times}")
        })
        .collect();
    if digests.is_empty() {
        format!(", {since} since the last line")
    } else {
        format!(", {since} since the last line: {}", digests.join(", "))
    }
}

/// Statements stopped, and results dropped, to relieve the server's memory.
pub static MEMORY_STOPS: AtomicU64 = AtomicU64::new(0);

/// The bytes the holders stopped for memory held when they were stopped.
pub static MEMORY_STOP_BYTES: AtomicU64 = AtomicU64::new(0);

/// Results held for their clients dropped to relieve the server's memory:
/// counted in [`MEMORY_STOPS`] too.
pub static RESULTS_DROPPED: AtomicU64 = AtomicU64::new(0);

/// Statements refused at their start because their kind was stopped for
/// memory three times in a minute in their realm ([`set_stormed`]).
pub static STORM_REFUSALS: AtomicU64 = AtomicU64::new(0);

/// Of [`STATEMENT_BOUND_REFUSALS`], the statements the server's memory
/// reclaim refused at its reclaim line, past their share of the pool, before
/// it let go of any structure statements read for the memory past its target
/// ([`refuse_past_their_share`], ledger L-2055).
pub static RECLAIM_LINE_REFUSALS: AtomicU64 = AtomicU64::new(0);

/// Column reads that went past their statement's share and gave up there
/// instead of being refused, each for a cheaper road (`give_up_at_share`,
/// ledger L-2404): a seed's filter walk, cut down to its narrow conjuncts; a
/// top-k's walk in the projection scan or the stage, handed to the general
/// path; a population's whole-label read, the population read as supplied.
/// Not counted in [`STATEMENT_BOUND_REFUSALS`]: no statement was refused.
pub static READS_GIVEN_UP: AtomicU64 = AtomicU64::new(0);

/// Seed filters whose label's columns were too wide to read whole, judged
/// from a first window, cut down to their conjuncts over narrow columns, the
/// others left to the WHERE (ledger L-2404).
pub static SEED_FILTERS_CUT: AtomicU64 = AtomicU64::new(0);

/// The roads a gathering of columns gives up on at its statement's share,
/// where the statement would have been refused for what it gathered (ledger
/// L-2636), as [`GATHERINGS_GIVEN_UP_AT_SHARE`] counts them: the aggregate
/// walk (`aggregate`), which takes its label in batches instead; and, each
/// left to the general path, the hop aggregate's end walks
/// (`hop_aggregate`), the columnar stage's walk (`stage`), a projection's
/// predicate walk (`projection`), a whole label's columns read for the
/// pipeline and the operators beside it (`label_columns`), and the
/// pipeline's columns of its distinct ids (`pipeline`).
pub const GATHER_ROADS: [&str; 6] = ["aggregate", "hop_aggregate", "stage", "projection", "label_columns", "pipeline"];

/// The aggregate walk's road in [`GATHER_ROADS`].
pub(crate) const GATHER_AGGREGATE: usize = 0;

/// The hop aggregate's end walks' road in [`GATHER_ROADS`].
pub(crate) const GATHER_HOP: usize = 1;

/// The columnar stage's road in [`GATHER_ROADS`].
pub(crate) const GATHER_STAGE: usize = 2;

/// A projection's predicate walk's road in [`GATHER_ROADS`].
pub(crate) const GATHER_PROJECTION: usize = 3;

/// A whole label's columns' road in [`GATHER_ROADS`].
pub(crate) const GATHER_LABEL_COLUMNS: usize = 4;

/// The pipeline's columns' road in [`GATHER_ROADS`].
pub(crate) const GATHER_PIPELINE: usize = 5;

/// Aggregate walks taken in batches their statement's room holds before they
/// began, their columns estimated past that room (`gathering_room`, ledger
/// L-2636). The batches are the walk's own road holding a batch at a time,
/// so a statement whose walk would have fitted is answered all the same. Not
/// refusals.
pub static AGGREGATE_WALKS_BATCHED_FOR_ROOM: AtomicU64 = AtomicU64::new(0);

/// Gatherings of columns that went past their statement's share with the
/// pool full as they read, where the statement would have been refused for
/// what they gathered, and gave up there (ledger L-2636); by road
/// ([`GATHER_ROADS`]). A batch of the aggregate walk that gave up and was
/// halved is counted too. Not refusals: each statement went on another way.
pub static GATHERINGS_GIVEN_UP_AT_SHARE: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];

/// Gatherings of columns declined before they read, a gathering of the same
/// columns over as many members having given up at its share earlier in the
/// statement (`gathering_gave_up_before`, ledger L-2636); by road
/// ([`GATHER_ROADS`]). Not refusals: each went its per-id road.
pub static GATHERINGS_DECLINED_BY_NOTE: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];

/// Column gathers refused with their statement, past its share with the pool
/// full, as a walk held its columns or a per-member read gathered them: a
/// gathering no road gave up, a walk of relationships among them (ledger
/// L-2636). Counted in [`STATEMENT_BOUND_REFUSALS`] too.
pub static COLUMN_GATHERS_REFUSED: AtomicU64 = AtomicU64::new(0);

/// What the gathers of columns that statements run hold now, in bytes: what
/// they have read and not yet handed to who asked for it, whatever meter it is
/// on. A gather of the warm's is not among them: it has no statement.
pub static GATHERS_HELD_BYTES: AtomicU64 = AtomicU64::new(0);

/// The most [`GATHERS_HELD_BYTES`] has stood at.
pub static GATHERS_HELD_HIGHEST_BYTES: AtomicU64 = AtomicU64::new(0);

/// WHAT A GATHER OF COLUMNS HOLDS, on its statement's meter from the first
/// value to where it is handed over, and in [`GATHERS_HELD_BYTES`]: given back
/// as this is dropped. A run of a split gather gave its charge back as it had
/// read its ids, while its values stood waiting for the other runs' and to be
/// joined and kept: a whole column of a label was then in the process and on
/// nobody's meter, so the pool had room for the next statement's.
#[derive(Debug, Default)]
pub(crate) struct GatherHeld {
    charge: Charge,
    bytes: u64,
}

impl GatherHeld {
    /// On the meter of the statement this thread runs, or carries.
    pub(crate) fn new() -> GatherHeld {
        GatherHeld::default()
    }

    /// Whether a meter counts it: what holds nothing for a statement is not
    /// sized.
    pub(crate) fn counting(&self) -> bool {
        self.charge.counting()
    }

    /// It holds `bytes` in all; an error as [`Charge::set`]'s.
    pub(crate) fn set(&mut self, bytes: u64) -> Result<(), RunError> {
        if bytes >= self.bytes {
            let more = bytes - self.bytes;
            let now = GATHERS_HELD_BYTES.fetch_add(more, Relaxed).saturating_add(more);
            GATHERS_HELD_HIGHEST_BYTES.fetch_max(now, Relaxed);
        } else {
            GATHERS_HELD_BYTES.fetch_sub(self.bytes - bytes, Relaxed);
        }
        self.bytes = bytes;
        self.charge.set(bytes)
    }
}

impl Drop for GatherHeld {
    fn drop(&mut self) {
        GATHERS_HELD_BYTES.fetch_sub(self.bytes, Relaxed);
    }
}

/// Count a gathering of columns given up at its share on `road`
/// ([`GATHER_ROADS`]).
pub(crate) fn note_gathering_given_up(road: usize) {
    if let Some(n) = GATHERINGS_GIVEN_UP_AT_SHARE.get(road) {
        n.fetch_add(1, Relaxed);
    }
}

/// Count a gathering of columns declined by its statement's note on `road`
/// ([`GATHER_ROADS`]).
pub(crate) fn note_gathering_declined(road: usize) {
    if let Some(n) = GATHERINGS_DECLINED_BY_NOTE.get(road) {
        n.fetch_add(1, Relaxed);
    }
}

/// A gathering of a label's columns that gave up at its statement's share
/// (ledger L-2636): its labels and properties, each sorted, the members it
/// was reading, and how far past what its statement held when it began it
/// reached.
#[derive(Debug)]
pub(crate) struct GatheringNote {
    labels: Vec<String>,
    props: Vec<String>,
    members: usize,
    reached: u64,
}

/// `xs` sorted, each once.
fn sorted_once(xs: &[String]) -> Vec<String> {
    let mut v = xs.to_vec();
    v.sort_unstable();
    v.dedup();
    v
}

/// Note on the statement this thread runs, or runs part of, that a gathering
/// of `labels`' columns of `props` over `members` gave up at its share having
/// reached `reached` (ledger L-2636), for its later gatherings to ask
/// ([`gathering_gave_up_before`]). The note is the statement's: its threads
/// share it through its meter, and it ends with the statement.
pub(crate) fn note_gathering_gave_up(labels: &[String], props: &[String], members: usize, reached: u64) {
    let Some(m) = current() else {
        return;
    };
    let note = GatheringNote { labels: sorted_once(labels), props: sorted_once(props), members, reached };
    m.gatherings_given_up.lock().unwrap_or_else(|e| e.into_inner()).push(note);
}

/// Whether a gathering of `labels`' columns of `props` over `members` would
/// reach past the room its statement has now, by a gathering noted as given
/// up earlier in the statement ([`note_gathering_gave_up`], ledger L-2636): of
/// the same labels, of these columns or fewer, so that this one reads as
/// much a member or more; that one reached `reached` over its members before
/// it gave up, so this one reaches `reached × members / its members` at
/// least. A gathering over fewer members that would fit by that measure is
/// not declined, nor one of other columns, nor any where no share bounds its
/// statement. Declined, its caller takes its per-id road.
pub(crate) fn gathering_gave_up_before(labels: &[String], props: &[String], members: usize) -> bool {
    let (Some(m), Some(room)) = (current(), gathering_room()) else {
        return false;
    };
    let (labels, props) = (sorted_once(labels), sorted_once(props));
    let notes = m.gatherings_given_up.lock().unwrap_or_else(|e| e.into_inner());
    notes.iter().any(|n| {
        n.labels == labels
            && n.props.iter().all(|p| props.binary_search(p).is_ok())
            && u128::from(n.reached) * members as u128 / (n.members.max(1) as u128) >= u128::from(room)
    })
}

/// Count a column gather refused with its statement ([`COLUMN_GATHERS_REFUSED`]):
/// `e`, where it is a refusal past the share, and not a read giving up there
/// ([`give_up_at_share`]).
pub(crate) fn note_gather_refused(e: &RunError) {
    if matches!(e, RunError::StatementMemory { .. }) && giving_up().is_none() {
        COLUMN_GATHERS_REFUSED.fetch_add(1, Relaxed);
    }
}

/// What the server's memory reclaim has let go of in all, in bytes, every
/// step's: the block cache's target cut and every structure. Raised by the
/// server's reclaim at each step; what a statement's report reads before and
/// after it, so a step during the statement does not hide what the statement
/// grew (ledger L-2056's build 1031 reading: four statements of 4.5 to 7 GB
/// printed no growth line, the reclaim's steps during them netting their
/// growth out).
pub static RECLAIMED_BYTES: AtomicU64 = AtomicU64::new(0);

/// What the server's memory reclaim has let go of in all, in bytes
/// ([`RECLAIMED_BYTES`]).
#[must_use]
pub fn reclaimed_bytes() -> u64 {
    RECLAIMED_BYTES.load(Relaxed)
}

/// What the statements running hold, process-wide, in bytes.
#[must_use]
pub fn statement_bytes() -> u64 {
    STATEMENT_BYTES.load(Acquire)
}

/// What the results held for their clients hold, process-wide, in bytes.
#[must_use]
pub fn result_bytes() -> u64 {
    RESULT_BYTES.load(Acquire)
}

/// What the explicit transactions open hold between their statements,
/// process-wide, in bytes.
#[must_use]
pub fn transaction_bytes() -> u64 {
    TRANSACTION_BYTES.load(Acquire)
}

/// What a holder is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HolderKind {
    /// A statement running.
    Statement,
    /// A result held for its client until its stream ends.
    Result,
    /// An explicit transaction, by what it holds between its statements.
    Transaction,
}

/// A holder's state: a stop is a compare-and-swap from `RUNNING` alone.
const RUNNING: u8 = 0;
/// Something it wrote is being handed to the store's commit.
const COMMITTING: u8 = 1;
/// Something it wrote took effect.
const TOOK_EFFECT: u8 = 2;
/// Stopped, or dropped, to relieve the server's memory ([`StoppedBy::Stop`]).
///
/// Each cause of a stop is a state of its own ([`StoppedBy::state`]), moved to
/// from `RUNNING` in the stop's one compare-and-swap
/// ([`Holder::move_to_stopped`]): what reads a holder stopped reads what
/// stopped it in the same load ([`StoppedBy::of_state`]). Whether a holder
/// is stopped, by any cause, is [`is_stopped`].
const STOPPED_BY_STOP: u8 = 3;
/// The statement ended.
const ENDED: u8 = 4;
/// Refused past its share by the reclaim at its reclaim line
/// ([`StoppedBy::ReclaimLine`]).
const STOPPED_BY_RECLAIM_LINE: u8 = 5;
/// Refused by its own share on a write it buffered ([`StoppedBy::OwnShare`]).
const STOPPED_BY_OWN_SHARE: u8 = 6;
/// Refused by a full pool at another statement's sizing, the largest excess
/// over its share ([`StoppedBy::PoolFull`]).
const STOPPED_BY_POOL_FULL: u8 = 7;

/// Whether a holder in `state` was stopped: any of the stopped states,
/// whatever stopped it — a stop for memory, or a refusal past its share that
/// moved its state ([`StoppedBy`]).
fn is_stopped(state: u8) -> bool {
    StoppedBy::of_state(state).is_some()
}

/// One statement's, or one held result's, meter: what it holds now, the
/// most it has held, and where it stands against a stop.
#[derive(Debug)]
pub struct Holder {
    id: u64,
    kind: HolderKind,
    realm: u32,
    /// What the adapter keys the statement by for the storm rule: its
    /// principal and its digest, hashed ([`with_storm_key`]); 0 for none.
    storm_key: u64,
    /// Whether a stop may take it at all: never a schema statement's, nor
    /// one that publishes its writes as it runs.
    stoppable: bool,
    /// Whether its share of the pool refuses it ([`Holder::check`]): every
    /// query's, stoppable or not, while nothing it wrote has taken effect;
    /// never a schema statement's (L-1950).
    refusable: bool,
    held: AtomicU64,
    peak: AtomicU64,
    /// What the derived builds its statement's threads run reserved: the
    /// build budget's, added to its figure only when the reclaim chooses
    /// whom to stop ([`BuildShare`]).
    building: AtomicU64,
    /// Where it stands against a stop: `RUNNING`, `COMMITTING`,
    /// `TOOK_EFFECT`, `ENDED`, or one of the stopped states, which names
    /// what stopped it ([`StoppedBy::of_state`]).
    state: AtomicU8,
    /// The statement's cancel flag, which a stop sets; a result's or a
    /// transaction's own.
    flag: Arc<AtomicBool>,
    /// What a stop runs once it has taken it: a result's rows, or an idle
    /// transaction's buffered writes, let go of at once, so the memory goes
    /// with the stop and not at its client's next message, and whether they
    /// went.
    on_stop: StopHook,
    /// What it held when it was stopped.
    stopped_held: AtomicU64,
    sums: &'static RealmSums,
    /// What its adapter names it by on the server's memory lines: a
    /// statement's ([`with_statement_name`]), a held result's — the
    /// statement that made it — and an open transaction's, by the
    /// connection it is open on ([`hold_result`], [`hold_transaction`]);
    /// none for one its adapter did not name.
    name: Option<Arc<StatementName>>,
    /// The labels whose walk gave up at its share in this statement, on any
    /// of its threads ([`note_walk_gave_up`], ledger L-2404): its later lanes
    /// decline that walk at once. It ends with the statement.
    gave_up_on: Mutex<Vec<String>>,
    /// The gatherings of columns that gave up at its share in this
    /// statement, on any of its threads ([`note_gathering_gave_up`], ledger
    /// L-2636): a later gathering of the same columns over as many members
    /// declines at once. It ends with the statement.
    gatherings_given_up: Mutex<Vec<GatheringNote>>,
    /// Whether its share has refused it ([`Holder::check`], ledger L-2438):
    /// the first refusal is counted and said; a later check past the share,
    /// another of its workers' sizing before the first refusal has ended the
    /// run, answers the refusal again, uncounted and unsaid. On a loaded server one
    /// run's workers wrote five refusal lines in 4 ms and counted five
    /// refusals. Set too by a refusal from another thread
    /// ([`Holder::refuse_past_share_of`]): whichever refusal sets it first is
    /// the one counted, and a refused statement is no longer a candidate for
    /// a full pool's refusal (ledger L-2525).
    refused: AtomicBool,
    /// Of [`LEAVING_BYTES`], this statement's: what it held when it was
    /// refused, less what it has let go of since; nothing once it ends.
    leaving: AtomicU64,
    /// What the roads that charge kept values nothing would have charged it,
    /// by road (ledger L-2622, b0): counted; its folds charge it (L-2622b1).
    uncharged_kept: [AtomicU64; 2],
    /// By road, whether that count with what it held passed its share as it
    /// stood then (b0).
    uncharged_past_share: [AtomicBool; 2],
    /// Of [`ADVANCE_BYTES`], this statement's: what its builders were charged
    /// for in advance and have not made yet, each telling its own difference
    /// ([`AdvanceTold`], ledger L-2622).
    advance: std::sync::atomic::AtomicI64,
    /// The old buffers its growing buffers let go of, held on it by size
    /// until their hold has passed ([`OldBuffers`], ledger L-2622); made at
    /// its first growth past [`GROWTH_FROM_BYTES`].
    old_buffers: Mutex<Option<Box<OldBuffers>>>,
    /// What [`Holder::old_buffers`] holds, in bytes, read without its lock.
    old_buffer_bytes: AtomicU64,
}

/// What the adapter names a holder by on the server's memory lines
/// (ledger L-2072): the connection its statement runs on, the statement's
/// text, and when it began. Set around a statement's run
/// ([`with_statement_name`]) and kept on its meter while it runs, on the
/// result it leaves held for its client ([`hold_result`]), and, with no
/// text, on an open transaction ([`hold_transaction`]), so the line the
/// server writes beside its memory line while memory is past the reclaim
/// line, and the line of a stop, say which client's statement, result or
/// transaction holds or held the memory. A line renders the text by its
/// shape, every literal a placeholder, never as it is.
#[derive(Debug)]
pub struct StatementName {
    /// The connection it runs on, as the adapter's other lines name it.
    pub conn: u64,
    /// Its text, as its client sent it: what a line renders by its shape.
    /// Empty for an open transaction, which names no statement.
    pub text: Arc<str>,
    /// When it began — a transaction, when it was opened — in unix
    /// milliseconds by the adapter's clock; 0 where the adapter reads none.
    pub began_ms: u64,
    /// The first eight bytes of its text's audit digest, as the adapter's
    /// lines render it beside its shape (ledger L-2157); zeros for an open
    /// transaction, which names no statement.
    pub digest: [u8; 8],
}

/// A holder's `on_stop`: run once, by the stop that takes it; whether what
/// it held went with it.
struct StopHook(Mutex<Option<Box<dyn FnOnce() -> bool + Send>>>);

impl std::fmt::Debug for StopHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StopHook")
    }
}

/// What one realm's holders hold, and how many of its statements run.
/// Written by every metered statement of the realm as it starts, sizes and
/// ends, so alone on its cache line — on two, as a processor may fetch lines
/// in pairs — as the realm's count of statements in flight is
/// (`interp::InFlightCount`).
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct RealmSums {
    statements: AtomicU64,
    bytes: AtomicU64,
}

/// Holders are looked up by id in one of these shards: a statement's start
/// and end take one shard's lock each, never one lock every worker shares.
const SHARDS: usize = 16;

static REGISTRY: [Mutex<BTreeMap<u64, Weak<Holder>>>; SHARDS] = [const { Mutex::new(BTreeMap::new()) }; SHARDS];

static REALMS: [Mutex<BTreeMap<u32, &'static RealmSums>>; SHARDS] = [const { Mutex::new(BTreeMap::new()) }; SHARDS];

/// The next block of holder ids a thread takes ([`next_id`]).
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Holder ids a thread takes from [`NEXT_ID`] at once: a statement's start
/// takes the next id of its thread's block, and only one start in this many
/// moves the line every worker would otherwise write at each.
const ID_BLOCK: u64 = 1024;

std::thread_local! {
    /// This thread's block of holder ids: the next, and the end.
    static IDS: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
}

/// A holder id no other holder has had: the next of this thread's block, a
/// new block once it is spent. Consecutive ids land in different registry
/// shards.
fn next_id() -> u64 {
    IDS.with(|ids| {
        let (mut next, mut end) = ids.get();
        if next == end {
            next = NEXT_ID.fetch_add(ID_BLOCK, Relaxed);
            end = next + ID_BLOCK;
        }
        ids.set((next + 1, end));
        next
    })
}

/// The realm's sums, made on its first ask. Kept for the life of the
/// process — one small entry a tenant, sized for thousands (owner item 48) —
/// and so handed out as a `'static` reference: asked once when a graph is
/// built (`interp::realm_statements`) and kept beside the realm's count of
/// statements in flight, so a statement's start takes no lock its realm's
/// workers share, and no reference count is moved for it.
pub(crate) fn realm_sums(realm: u32) -> &'static RealmSums {
    let mut shard = REALMS[realm as usize % SHARDS].lock().unwrap_or_else(|e| e.into_inner());
    shard.entry(realm).or_insert_with(|| Box::leak(Box::new(RealmSums::default())))
}

impl Holder {
    /// [`Holder::named`] with no name: the tests' own holders, which no
    /// adapter names.
    #[cfg(test)]
    #[track_caller]
    fn new(
        kind: HolderKind,
        sums: &'static RealmSums,
        realm: u32,
        storm_key: u64,
        (stoppable, refusable): (bool, bool),
        flag: Arc<AtomicBool>,
    ) -> Arc<Holder> {
        assert!(
            METERED_TEST_RUNS.load(Acquire),
            "a test makes a meter and did not take `stmt_memory::alone()` first: what its meter holds is in every \
             other test's pool"
        );
        Self::named(kind, sums, realm, storm_key, (stoppable, refusable), flag, None)
    }

    /// `Holder::new` (the tests' own holders), named by its adapter (`name`).
    #[cfg_attr(test, track_caller)]
    fn named(
        kind: HolderKind,
        sums: &'static RealmSums,
        realm: u32,
        storm_key: u64,
        (stoppable, refusable): (bool, bool),
        flag: Arc<AtomicBool>,
        name: Option<Arc<StatementName>>,
    ) -> Arc<Holder> {
        let h = Arc::new(Holder {
            id: next_id(),
            kind,
            realm,
            storm_key,
            stoppable,
            refusable,
            held: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            building: AtomicU64::new(0),
            state: AtomicU8::new(RUNNING),
            flag,
            on_stop: StopHook(Mutex::new(None)),
            stopped_held: AtomicU64::new(0),
            sums,
            name,
            gave_up_on: Mutex::new(Vec::new()),
            gatherings_given_up: Mutex::new(Vec::new()),
            refused: AtomicBool::new(false),
            leaving: AtomicU64::new(0),
            uncharged_kept: [const { AtomicU64::new(0) }; 2],
            uncharged_past_share: [const { AtomicBool::new(false) }; 2],
            advance: std::sync::atomic::AtomicI64::new(0),
            old_buffers: Mutex::new(None),
            old_buffer_bytes: AtomicU64::new(0),
        });
        if kind == HolderKind::Statement && h.sums.statements.fetch_add(1, AcqRel) == 0 {
            REALMS_WITH_STATEMENTS.fetch_add(1, AcqRel);
        }
        REGISTRY[h.id as usize % SHARDS]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(h.id, Arc::downgrade(&h));
        #[cfg(test)]
        who_holds::made(h.id, realm);
        h
    }

    /// What it holds now, in bytes.
    #[must_use]
    pub fn held(&self) -> u64 {
        self.held.load(Acquire)
    }

    /// The most it has held, in bytes.
    #[must_use]
    pub fn peak(&self) -> u64 {
        self.peak.load(Acquire)
    }

    /// Whether it was stopped, or dropped, to relieve the server's memory.
    #[must_use]
    pub fn stopped(&self) -> bool {
        is_stopped(self.state.load(Acquire))
    }

    /// What it held when it was stopped, in bytes.
    #[must_use]
    pub fn stopped_held(&self) -> u64 {
        self.stopped_held.load(Acquire)
    }

    fn sum(&self) -> &'static AtomicU64 {
        match self.kind {
            HolderKind::Statement => &STATEMENT_BYTES,
            HolderKind::Result => &RESULT_BYTES,
            HolderKind::Transaction => &TRANSACTION_BYTES,
        }
    }

    /// How the reclaim weighs it now ([`holders`]).
    fn look(&self) -> HolderLook {
        HolderLook {
            id: self.id,
            kind: self.kind,
            realm: self.realm,
            held: self.held(),
            building: self.building.load(Acquire),
            stoppable: self.stoppable && self.state.load(Acquire) == RUNNING,
            storm_key: self.storm_key,
            stopped: is_stopped(self.state.load(Acquire)),
        }
    }

    /// What it holds and what the builds its threads run reserved: what the
    /// reclaim weighs it by when it chooses whom to stop.
    fn weight(&self) -> u64 {
        self.held().saturating_add(self.building.load(Acquire))
    }

    /// One of its statement's buffers grew from `old` bytes to `new` (ledger
    /// L-2622): held on it by size ([`OldBuffers`]) — the old buffer put on,
    /// one of the new one's size it let go of before taken off, as the
    /// allocator hands that back first — and what that adds told first as an
    /// advance, which the guard it answers takes back once the copy is made:
    /// until then only the old buffer stands. Only where a governor reads the
    /// process's memory ([`set_governed`]), which alone gives them back.
    fn grew(self: &Arc<Self>, old: u64, new: u64) -> AdvanceTold {
        self.grew_where(old, new, GOVERNED.load(Acquire))
    }

    /// [`Holder::grew`], told whether a governor reads the process's memory.
    fn grew_where(self: &Arc<Self>, old: u64, new: u64, governed: bool) -> AdvanceTold {
        let mut copying = AdvanceTold::to(Some(Arc::clone(self)));
        if !governed {
            return copying;
        }
        let mut table = self.old_buffers.lock().unwrap_or_else(|e| e.into_inner());
        let buffers = table.get_or_insert_with(Box::default);
        let taken = buffers.take(new);
        let put = buffers.stand(old);
        // The advance before the charge.
        copying.tell(put.saturating_sub(taken));
        if put >= taken {
            self.old_buffer_bytes.fetch_add(put - taken, AcqRel);
            self.grow(put - taken);
        } else {
            self.old_buffer_bytes.fetch_sub(taken - put, AcqRel);
            self.give_back(taken - put, false);
        }
        copying
    }

    /// Give back the old buffers held a whole hold, and begin the next
    /// ([`age_old_buffers`]).
    fn turn_old_buffers(&self) {
        let mut table = self.old_buffers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(buffers) = table.as_mut() {
            let gone = buffers.turn();
            if gone > 0 {
                self.old_buffer_bytes.fetch_sub(gone, AcqRel);
                self.give_back(gone, false);
            }
        }
    }

    /// Of `held`, what it holds at a refusal, what leaves the pool's
    /// reckoning: all but its old buffers ([`OldBuffers`], ledger L-2622),
    /// which stand beside the pool until the allocator gives them back,
    /// however soon it unwinds, and stay counted until their hold has passed
    /// or it ends.
    fn leaves_at_refusal(&self, held: u64) -> u64 {
        held.saturating_sub(self.old_buffer_bytes.load(Acquire))
    }

    /// Move what its builders were charged for in advance and have not made
    /// yet by `delta` bytes, in its count and the process's ([`ADVANCE_BYTES`],
    /// ledger L-2622). Each builder moves it by its own differences
    /// ([`AdvanceTold`]); what one left told comes off as it ends.
    fn move_advance(&self, delta: i64) {
        if delta != 0 {
            self.advance.fetch_add(delta, AcqRel);
            ADVANCE_BYTES.fetch_add(delta, AcqRel);
        }
    }

    /// Hold `bytes` more.
    fn grow(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        // Charged, not yet shown, until the governor's next reading
        // (ledger L-2622).
        GROWN_SINCE_READING.fetch_add(bytes, AcqRel);
        let now = self.held.fetch_add(bytes, AcqRel).saturating_add(bytes);
        self.peak.fetch_max(now, AcqRel);
        self.sum().fetch_add(bytes, AcqRel);
        self.sums.bytes.fetch_add(bytes, AcqRel);
        // What statements hold of the room the block cache lent them moves
        // with what they hold, while it lends any (ledger L-2534).
        if LENT_BY_CACHE.load(Relaxed) > 0 {
            publish_borrowed_from_cache();
        }
    }

    /// Hold up to `bytes` less: never below nothing, and the sums moved by
    /// exactly what this holder gave back.
    fn shrink(&self, bytes: u64) {
        self.give_back(bytes, true);
    }

    /// [`Holder::shrink`]: what a refused statement gives back leaves the
    /// pool's reckoning with it where `unleave`; its old buffers never left
    /// it ([`Holder::leaves_at_refusal`]).
    fn give_back(&self, bytes: u64, unleave: bool) {
        if bytes == 0 {
            return;
        }
        let mut gone = 0;
        let _ = self.held.fetch_update(AcqRel, Acquire, |h| {
            gone = h.min(bytes);
            Some(h - gone)
        });
        if gone > 0 {
            let _ = self.sum().fetch_update(AcqRel, Acquire, |s| Some(s.saturating_sub(gone)));
            let _ = self.sums.bytes.fetch_update(AcqRel, Acquire, |s| Some(s.saturating_sub(gone)));
            // What a refused statement lets go of leaves the pool's
            // reckoning with it.
            if unleave && self.leaving.load(Relaxed) > 0 {
                self.unleave(gone);
            }
            // And what statements hold of the room the block cache lent
            // them with it, at a meter's drop too (ledger L-2534).
            if LENT_BY_CACHE.load(Relaxed) > 0 {
                publish_borrowed_from_cache();
            }
        }
    }

    /// `bytes` of what it holds are its own no longer and stand still: off
    /// what its share is judged by, and on its realm's sum and the process's
    /// until what it answers is dropped.
    fn pass_on(&self, bytes: u64) -> OnTheTotal {
        let mut gone = 0;
        let _ = self.held.fetch_update(AcqRel, Acquire, |h| {
            gone = h.min(bytes);
            Some(h - gone)
        });
        // It doesn't leave with a refused statement.
        self.unleave(gone);
        OnTheTotal { sum: self.sum(), sums: self.sums, bytes: gone }
    }

    /// Count `bytes` it holds as leaving ([`LEAVING_BYTES`]): the sum first,
    /// so it is never under what the holders count.
    fn leave(&self, bytes: u64) {
        LEAVING_BYTES.fetch_add(bytes, AcqRel);
        self.leaving.fetch_add(bytes, AcqRel);
    }

    /// Count up to `bytes` of what it counts as leaving as left: never
    /// below nothing, and the sum moved by exactly what this holder gave
    /// back, after it.
    fn unleave(&self, bytes: u64) {
        let mut taken = 0;
        let _ = self.leaving.fetch_update(AcqRel, Acquire, |l| {
            taken = l.min(bytes);
            Some(l - taken)
        });
        if taken > 0 {
            LEAVING_BYTES.fetch_sub(taken, AcqRel);
        }
    }

    /// It unwound: nothing of it is counted as leaving from here.
    fn unwound(&self) {
        let taken = self.leaving.swap(0, AcqRel);
        if taken > 0 {
            LEAVING_BYTES.fetch_sub(taken, AcqRel);
        }
    }

    /// Its statement ended, or unwound past its end: `ENDED` unless a stop
    /// or a refusal took it first, and nothing of it counted as leaving. The
    /// state it was in: a stopped one names what stopped it.
    fn end(&self) -> u8 {
        let (Ok(was) | Err(was)) = self.state.fetch_update(AcqRel, Acquire, |s| (!is_stopped(s)).then_some(ENDED));
        self.unwound();
        was
    }

    /// Its share of the pool, or `None` while no pool bounds it: of the pool
    /// as published, the block cache's room in it (ledger L-2534) — what a
    /// statement is not refused within while the pool the cache has given is
    /// not full, and borrows past. Which statement a full pool or the
    /// reclaim line refuses, and whether it is past its share there, is
    /// judged by its share of the pool a refusal is ranked by
    /// ([`REFUSAL_POOL`]), within which a statement is never refused.
    fn share(&self) -> Option<u64> {
        let pool = STATEMENT_POOL.load(Acquire);
        (pool != 0).then(|| self.share_of(pool))
    }

    /// Road `road` kept `bytes` more for its statement that nothing charges
    /// (ledger L-2622, b0): counted, and noted once whether the count with
    /// what it holds passed its share as it stands now. Its charge is the
    /// fold's own (L-2622b1).
    fn note_uncharged(&self, road: usize, bytes: u64) {
        let now = self.uncharged_kept[road].fetch_add(bytes, AcqRel).saturating_add(bytes);
        if !self.uncharged_past_share[road].load(Relaxed)
            && let Some(share) = self.share()
            && self.held().saturating_add(now) > share
        {
            self.uncharged_past_share[road].store(true, Relaxed);
        }
    }

    /// Its equal share of a pool of `pool` bytes: the pool over the realms
    /// with a statement in flight and its realm's statements, never under
    /// the floor.
    fn share_of(&self, pool: u64) -> u64 {
        let realms = REALMS_WITH_STATEMENTS.load(Acquire).max(1);
        let statements = self.sums.statements.load(Acquire).max(1);
        (pool / realms / statements).max(STATEMENT_SHARE_FLOOR.load(Relaxed))
    }

    /// Whether the share can refuse it now: a query, running, nothing of it
    /// taken effect, and not refused already. A candidate for a full pool's
    /// refusal ([`largest_excess`]).
    fn refusable_now(&self) -> bool {
        self.kind == HolderKind::Statement
            && self.refusable
            && self.state.load(Acquire) == RUNNING
            && !self.refused.load(Acquire)
    }

    /// Whether its share would refuse it now were it to hold `held` bytes
    /// and the pool `holding` ([`pool_held`]), asked with no effect: past
    /// its equal share, the pool full, and itself the largest excess over a
    /// share of the statements the share can still refuse; or refused
    /// already and past its share. What a read with a cheaper road asks
    /// before it grows, and on its return (ledger L-2404).
    fn refused_by_its_share_at(&self, held: u64, holding: u64) -> bool {
        if self.kind != HolderKind::Statement || !self.refusable || self.state.load(Acquire) != RUNNING {
            return false;
        }
        let pool = STATEMENT_POOL.load(Acquire);
        if pool == 0 {
            return false;
        }
        // As at a sizing: within its share of the pool a refusal is ranked
        // by it is never refused, and past it only with the pool full, judged
        // against what the block cache has given so far and no cut asked of
        // it (ledger L-2534): a cut may free less than it asks, and a read
        // that foresaw it and went on would be refused where its cheaper road
        // was there to take.
        let judged = refusal_pool();
        if held <= self.share_of(judged) {
            return false;
        }
        if self.refused.load(Acquire) {
            return true;
        }
        let (base, _, granted) = pool_parts(pool);
        holding > base + granted && matches!(largest_excess(self, held, judged), Largest::Itself)
    }

    /// The pool a sizing of this statement is judged against (ledger
    /// L-2534): the statement pool without the block cache's room
    /// ([`STATEMENT_POOL_CACHE_ROOM`]), and with what the cache gave back to
    /// sizings since the server's last sample, the borrow ledger. Where what
    /// the pool holds ([`pool_held`]) comes within a step of that, the cache
    /// is cut first, on this thread, before the sizing is judged: by what the
    /// holding is past a step under it, rounded up to [`CACHE_CUT_STEP`]
    /// (`cut_ask`), and never by more than the room the ledger has not
    /// granted, and never by more than a step; what statements hold past
    /// their equal shares is cut for only up to half the room the cache had
    /// to lend, its room and what it lent. A cut lowers the target a step at
    /// most, and again for what is still to free, a reader's blocks' worth
    /// too. What it freed is granted, and no more, counted by the target
    /// (ledger L-2534's third review): each lowering's fall, whoever evicted
    /// for it — its own loop, or a read's admission into a shard the loop had
    /// not reached — less what the cache still held past the lowered target
    /// and the blocks a reader held as they left, which leave memory only
    /// when the reader ends. So the cache's target and every grant since the
    /// sample add up to no more than the target it was sampled at. A cut that
    /// frees less than it asked leaves the sizing judged without the rest;
    /// one that found the cache at its floor — its target not to be lowered,
    /// or a step freeing nothing with what readers do not hold at the floor —
    /// stops sizings cutting until the server's next sample, and publishes
    /// the pool as far as the cache gave it, so every share is of the pool
    /// the cache can give. The pool whole where it holds no room.
    ///
    /// A cache holding less than its target — after a restart, or a closed
    /// segment's blocks let go — gives a lowering only what it holds above
    /// the lowered target: the room under its target it never filled is not
    /// memory the process holds, and the governor's sample already counts it
    /// free — the pool is the high-water mark less what stands beside it, and
    /// what the cache does not hold stands nowhere — so a sizing has it in
    /// the pool without the room, with no cut.
    ///
    /// So what statements hold past the pool without the room is matched by
    /// what the cache gave back, but for the step each thread's meter grew by
    /// before it sized. Asked of every statement's sizing, a schema
    /// statement's and one past its first effect too: the bound is on memory,
    /// not on whom the share may refuse.
    fn pool_given(&self, pool: u64) -> u64 {
        self.pool_given_cut(pool).0
    }

    /// [`Holder::pool_given`], and whether it cut the cache: a cut that freed
    /// nothing, every block it took out a reader's while the cache could
    /// still give, is one the next step lowers past (`Holder::cut_on`).
    fn pool_given_cut(&self, pool: u64) -> (u64, bool) {
        let (base, room, granted) = pool_parts(pool);
        let step = CACHE_CUT_STEP.load(Relaxed).max(1);
        if granted >= room || CACHE_CUT_LATCHED.load(Acquire) != 0 || pool_held().saturating_add(step) <= base + granted {
            return (base + granted, false);
        }
        // One cut at a time, the ledger read again under the lock: a sizing
        // that waited for another's cut asks only for what is still past it.
        let _cutting = CUTTING.lock().unwrap_or_else(|e| e.into_inner());
        // The pool too: a sample, or a cut that found the cache could not
        // give, may have published another while this waited.
        let pool = match STATEMENT_POOL.load(Acquire) {
            0 => pool,
            now => now,
        };
        let (base, room, granted) = pool_parts(pool);
        // What statements hold past their equal shares of the pool is cut
        // for only up to half the room the cache had to lend — its room at
        // the last sample, and what it had lent before — the rest kept for
        // the statements within their shares; past it the pool is full for
        // the borrowers, whose largest excess is refused. What they hold past
        // their shares at the last sample, or this one's own excess now.
        let past = BORROWED_BYTES.load(Acquire).max(self.held().saturating_sub(self.share_of(pool)));
        let over = past.saturating_sub(room.saturating_add(LENT_BY_CACHE.load(Acquire)) / 2);
        // A step at most a cut: what one sizing's thread evicts under this
        // lock and a shard's is bounded; a sizing that jumped further past
        // the pool given cuts again, a step at a time, the lock let go
        // between two (`Holder::cut_on`).
        let ask = cut_ask(pool_held().saturating_sub(over), base + granted, room - granted).min(step);
        if ask == 0 || CACHE_CUT_LATCHED.load(Acquire) != 0 {
            return (base + granted, false);
        }
        // A raise of the cache's target since the last look took the room it
        // lent back first; what this cut frees is lent again.
        see_cache_target();
        // What is still to free is asked again — what readers held of what
        // left too, and a rest smaller than a block of each shard, which
        // lowers the target all the same — until the ask is freed, the
        // target has been lowered by a step, or it cannot be lowered. What a
        // lowering frees is counted by the target (ledger L-2534's third
        // review): its fall, whoever evicted for it — the cut's own loop, or
        // a read's admission into a shard the loop had not reached yet — less
        // what the cache still held past it and what readers held of what
        // left, which leaves memory only when they let go.
        let (mut freed, mut lowered, mut evicted, mut floor) = (0u64, 0u64, 0u64, false);
        for _ in 0..=CUT_ROUNDS {
            let want = (ask - freed).min(step.saturating_sub(lowered));
            if want == 0 {
                break;
            }
            let (fell, low, _) = crate::build_budget::cut_block_cache(want);
            CACHE_CUT_LOWERINGS.fetch_add(1, Relaxed);
            if low.by == 0 {
                // The target cannot be lowered: the cache at its floor, or
                // no cache.
                floor = true;
                break;
            }
            lowered = lowered.saturating_add(low.by as u64);
            evicted = evicted.saturating_add(fell.bytes as u64);
            freed = freed.saturating_add(low.given() as u64);
            if freed >= ask {
                break;
            }
        }
        // The cache can give nothing more only at its floor: a target that
        // cannot be lowered, or a step that freed nothing because every
        // block it took out a reader holds, with what readers do not hold at
        // the floor. Nothing a lowering's own loop evicted — readers having
        // evicted for it — is no sign of either.
        let empty = floor
            || (freed == 0
                && crate::build_budget::block_cache_evictable_and_floor()
                    .is_none_or(|(evictable, at)| evictable <= at));
        let grant = freed.min(ask);
        GRANTED_SINCE_SAMPLE.fetch_add(grant, AcqRel);
        CACHE_CUTS.fetch_add(1, Relaxed);
        CACHE_CUT_EVICTED_BYTES.fetch_add(evicted, Relaxed);
        counted!("graph.a statement's sizing cut the block cache for the room its pool counted");
        // The room lent is what the cut freed, and the target it left is
        // seen, so only a raise after it takes that room back.
        LENT_BY_CACHE.fetch_add(freed, AcqRel);
        see_cache_target();
        publish_borrowed_from_cache();
        if grant < ask {
            CACHE_CUT_SHORTFALL_BYTES.fetch_add(ask - grant, Relaxed);
            counted!("graph.a cut of the block cache at a statement's sizing freed less than it asked");
        }
        let (base, _, granted) = pool_parts(pool);
        // Only a cut that found the cache at its floor — its target not to
        // be lowered, no cache, or a step freeing nothing with what readers
        // do not hold at the floor — stops sizings cutting until the server's
        // next sample, and the room it could not give leaves the pool until
        // then: every share, and the line, judge the pool as far as the cache
        // can give it.
        if empty {
            if CACHE_CUT_LATCHED.swap(1, AcqRel) == 0 {
                CACHE_CUT_LATCHES.fetch_add(1, Relaxed);
            }
            STATEMENT_POOL_CACHE_ROOM.store(granted, Release);
            STATEMENT_POOL.store(base + granted, Release);
        }
        (base + granted, true)
    }

    /// The cuts of a sizing still past the pool given after its first,
    /// finished here, a step at a time (ledger L-2534's second review):
    /// [`Holder::pool_given`] asked again, which cuts a step at most and lets
    /// go of the cut lock as it returns, so one hold of it lasts a step and
    /// another sizing's cut is taken between two of these; the statement's
    /// stop asked before each. They end at the first that the pool given
    /// covers what the pool holds, at the latch, or at a step that made no
    /// cut: what statements hold past their shares is cut for only up to half
    /// the room the cache had to lend, inside `pool_given`, so a borrower's
    /// steps end there. A step that cut and freed nothing, every block it took
    /// out a reader's while the cache could still give, ends nothing: the
    /// next lowers past them (ledger L-2534's third review); one that found
    /// the cache at its floor set the latch. A sample between two steps republishes the
    /// pool and takes the ledger down by what it read: where the process's
    /// memory has not shown what the cuts freed, the pool given after it is
    /// less than before, and a step that gives something can leave it no
    /// more than it was. Such a step ends nothing: the pool given is read
    /// anew from it, and the steps go on. `seen` is the count of samples read
    /// before the sizing's first cut, which gave `given`: a sample between
    /// that cut and these is one of them. Bounded by the jump, which ends them once it
    /// is covered, and by the room: each lowers the cache's target by up to a
    /// step, a reader's blocks among what leaves and not among what it gives,
    /// so the room's steps and one more reach the cache's floor, where the
    /// latch is set. The pool given after them, and what the pool holds.
    fn cut_on(&self, mut given: u64, mut holding: u64, mut seen: u64) -> Result<(u64, u64), RunError> {
        let step = CACHE_CUT_STEP.load(Relaxed).max(1);
        let (_, room, granted) = pool_parts(STATEMENT_POOL.load(Acquire));
        let rounds = room.saturating_sub(granted).div_ceil(step).saturating_add(1);
        let mut more = 0u64;
        run_cut_step_hook(0);
        for _ in 0..rounds {
            let whole = STATEMENT_POOL.load(Acquire);
            let (_, room, granted) = pool_parts(whole);
            if whole == 0 || granted >= room || CACHE_CUT_LATCHED.load(Acquire) != 0 {
                break;
            }
            crate::cancel::check()?;
            let (now, cut) = self.pool_given_cut(whole);
            holding = pool_held();
            let samples = POOL_SAMPLES.load(Acquire);
            // A step that made no cut ends them — a borrower's past half the
            // room, a pool given that covers what is held; one a sample landed
            // before is judged from the pool that sample published. A cut
            // that freed nothing, every block it took out a reader's while
            // the cache could still give, does not: the next lowers past
            // them (ledger L-2534's third review). One that found the cache
            // at its floor set the latch, which ends them above.
            if !cut && now <= given && samples == seen {
                break;
            }
            seen = samples;
            if now > given {
                more += 1;
            }
            given = now;
            run_cut_step_hook(more);
            if holding <= given {
                break;
            }
        }
        if more > 0 {
            SIZINGS_CUT_MORE_THAN_ONCE.fetch_add(1, Relaxed);
            counted!("graph.a statement's sizing cut the block cache more than once, a step at a time");
        }
        Ok((given, holding))
    }

    /// Refuse it past its share, while nothing it wrote has taken effect:
    /// any query, whether or not a stop may take it, within the rule of the
    /// work-conserving share (ledger L-2525). Within its equal share it goes
    /// on; past it while the pool is not full it goes on, borrowing; past it
    /// with the pool full, the largest excess over a share among the
    /// statements the share can still refuse is refused — this one, here, or
    /// another that a stop may take, from this thread, while this one goes
    /// on; another that a stop may not take is refused at its own next
    /// sizing, and this one goes on.
    ///
    /// Asked on the statement's own threads, at a sizing: a write published
    /// moves its meter out of `RUNNING` first (`took_effect`, at the store's
    /// allocation), and one being committed is `COMMITTING`, so a statement
    /// that publishes as it runs is refused before its first publish and
    /// never after — where a refusal would leave its writes standing, and a
    /// stop racing that first write could not be told apart from it. So one
    /// that publishes as it runs is never refused from another thread, and
    /// one that has published is no candidate at all.
    ///
    /// The pool it is judged against is the pool as the block cache has
    /// given it (`pool_given`, ledger L-2534): past the pool without the
    /// cache's room, the cache is cut first, on this thread, at any
    /// statement's sizing, one the share may not refuse too.
    fn check(&self) -> Result<(), RunError> {
        if self.kind != HolderKind::Statement {
            return Ok(());
        }
        let whole = STATEMENT_POOL.load(Acquire);
        if whole == 0 {
            return Ok(());
        }
        // The samples published before the first cut: one that lands after
        // this read, between that cut and the cuts finished below, is seen by
        // them, and ends none (ledger L-2534's second review). One counted
        // that did not matter costs a round at most, within their bound.
        let samples = POOL_SAMPLES.load(Acquire);
        let mut pool = self.pool_given(whole);
        if !self.refusable || self.state.load(Acquire) != RUNNING {
            return Ok(());
        }
        // A cut that could not give leaves the pool without that room.
        let whole = STATEMENT_POOL.load(Acquire).max(pool);
        // Within its share of the pool a refusal is ranked by — the pool
        // without the cache's room, as the server's governor read it — a
        // sizing is never refused (ledger L-2534's review).
        let judged = refusal_pool();
        let share = self.share_of(judged);
        if self.held() <= share {
            return Ok(());
        }
        // What this thread keeps for speed alone goes before anything is
        // refused for want of its room.
        crate::memo_held::give_up_where(|| self.refused_by_its_share_at(self.held(), pool_held()));
        let held = self.held();
        if held <= share {
            return Ok(());
        }
        let mut holding = pool_held();
        // Refused already, by another of its workers' sizing or from another
        // thread: answered again below, whatever the pool holds.
        if !self.refused.load(Acquire) {
            // Within the pool the block cache has given it goes on: within
            // its share of the whole pool, the cache's room in it, for which
            // the cache is cut, or borrowing what the others leave.
            if holding <= pool {
                return Ok(());
            }
            // Past the pool given after its cut: the cuts are finished here,
            // a step at a time, before the sizing is judged (ledger L-2534's
            // second review). A sizing that jumped further than a step past
            // the pool given was judged with one step given and refused,
            // though within its share of the whole pool and the cache had the
            // room to give; let go on, it held memory the cache had not freed.
            (pool, holding) = self.cut_on(pool, holding, samples)?;
            if holding <= pool {
                return Ok(());
            }
            // The pool given is full: the largest excess is the one refused,
            // each statement's excess over its share of the pool a refusal is
            // ranked by, as the pool without the cache's room would rank it
            // at the same figures — this one too, here at its own sizing,
            // though within its share of the whole pool, so a statement a
            // stop may not take, left by every other sizing to its own, is
            // not passed by its own (ledger L-2534's review).
            #[cfg(test)]
            if let Some(hook) = BEFORE_THE_RANKING.with(|h| h.borrow_mut().take()) {
                hook();
            }
            // Once the ranking is done, the pool is read once more (ledger
            // L-2534, the image's pre-gate): a statement refused since
            // `holding` was read is passed over by the ranking, and was
            // counted as leaving before it was marked, so what the pool holds
            // now is without it; one stopped since is passed over too, and
            // counted until it lets go or ends. Within the pool given, no one
            // is refused.
            match largest_excess(self, held, judged) {
                Largest::Itself => {
                    let now = pool_held();
                    if now <= pool {
                        return Ok(());
                    }
                    holding = now;
                }
                Largest::Other(other, other_share) => {
                    if pool_held() <= pool {
                        return Ok(());
                    }
                    // One a stop may take is refused from here; one a stop
                    // may not take, at its own next sizing.
                    if other.stoppable {
                        let _ = other.refuse_past_share_of(other_share, judged, Refusal::PoolFull);
                    } else {
                        counted!("graph.a full pool's largest excess was left to its own next sizing");
                    }
                    return Ok(());
                }
            }
        }
        // A read with a cheaper road gives up here instead (ledger L-2404):
        // it takes that road, and the statement is not refused, so neither
        // counted nor logged as refused. How far it reached is what the
        // statement holds past what it held when the read began.
        if let Some(read) = GIVING_UP.with(|g| g.borrow().clone()) {
            read.reached.fetch_max(held.saturating_sub(read.held_at_start), AcqRel);
            read.gave_up.store(true, Release);
            counted!("graph.a read giving up at its statement's share gave up");
            return Err(RunError::StatementMemory { held_mb: held.div_ceil(MIB) });
        }
        // On its way out: the pool is judged without it from here, counted as
        // leaving BEFORE it is marked refused (ledger L-2534, the image's
        // pre-gate). A sizing that finds it marked passes it over as refused
        // already (`Holder::refusable_now`), so it must read the pool without
        // it: marked first, a sizing between the mark and the count read the
        // pool with it, found itself the largest excess, and was refused in
        // its place. Two workers of one statement may each count it for a
        // moment, and the pool reads emptier until the second takes its count
        // back: that lets a sizing through, and refuses no one.
        let leaves = self.leaves_at_refusal(held);
        self.leave(leaves);
        // ONE REFUSED RUN, ONE REFUSAL (ledger L-2438): its other workers'
        // sizing, past the share before the first refusal has ended the run,
        // is answered the same and neither counted nor said again, and takes
        // back what it counted as leaving: the first counted it. A stop that
        // took it after this sizing read it running counted and marked
        // nothing: this sizing counts it as leaving and refused, and its end
        // is answered as the stop.
        if self.refused.swap(true, AcqRel) {
            self.unleave(leaves);
            counted!("graph.a statement already refused past its share was refused again by another of its workers");
            return Err(RunError::StatementMemory { held_mb: held.div_ceil(MIB) });
        }
        #[cfg(test)]
        if let Some(hook) = AFTER_OWN_MARK.with(|h| h.borrow_mut().take()) {
            hook();
        }
        let n = STATEMENT_BOUND_REFUSALS.fetch_add(1, Relaxed) + 1;
        POOL_FULL_REFUSALS.fetch_add(1, Relaxed);
        SIZING_POOL_FULL_REFUSALS.fetch_add(1, Relaxed);
        sometimes!("graph.a statement past its share of the statement pool was refused", true);
        // THE SHARE AND THE POOL ARE THE OPERATOR'S (M38): the pool is what
        // every tenant's statements share, and its division says how many
        // realms are running. The client is told its own figure alone.
        if let Some((since, named)) = REFUSAL_LINES.due(n, process_ms(), self.name.as_ref().map(|name| name.digest)) {
            if lends_cache_room() {
                engram_observe::log_warn!(
                    "[engram-graph] statement memory bound refused a statement (#{n}{}) in realm {}{}: it held {} \
                     MB, past its share of {} MB of a statement pool of {} MB without the block cache's room, of the \
                     {} MB published, which held {} MB of the {} MB the block cache had given of it (reason pool_full)",
                    refusals_since(n, since, &named),
                    self.realm,
                    refusal_named(self.name.as_deref()),
                    held / MIB,
                    share / MIB,
                    judged / MIB,
                    whole / MIB,
                    holding / MIB,
                    pool / MIB
                );
            } else {
                // One pool where nothing is lent: the pool published, the
                // pool a refusal is ranked by and the pool given are one.
                engram_observe::log_warn!(
                    "[engram-graph] statement memory bound refused a statement (#{n}{}) in realm {}{}: it held {} \
                     MB, past its share of {} MB of a statement pool of {} MB, which held {} MB (reason pool_full)",
                    refusals_since(n, since, &named),
                    self.realm,
                    refusal_named(self.name.as_deref()),
                    held / MIB,
                    share / MIB,
                    judged / MIB,
                    holding / MIB
                );
            }
        }
        Err(RunError::StatementMemory { held_mb: held.div_ceil(MIB) })
    }

    /// Move `RUNNING → STOPPED_BY_STOP` and set its flag: the bytes it held,
    /// or `None` when a stop cannot take it now.
    fn stop(&self) -> Option<u64> {
        if !self.stoppable || !self.move_to_stopped(StoppedBy::Stop) {
            return None;
        }
        let held = self.held();
        self.flag.store(true, Release);
        let hook = self.on_stop.0.lock().unwrap_or_else(|e| e.into_inner()).take();
        let released = hook.is_some_and(|hook| hook());
        MEMORY_STOPS.fetch_add(1, Relaxed);
        MEMORY_STOP_BYTES.fetch_add(held, Relaxed);
        match self.kind {
            HolderKind::Statement => {}
            HolderKind::Result => {
                RESULTS_DROPPED.fetch_add(1, Relaxed);
            }
            HolderKind::Transaction => {
                TXNS_FAILED_FOR_MEMORY.fetch_add(1, Relaxed);
                counted!("graph.an open transaction was rolled back to relieve the server's memory");
            }
        }
        // WHAT IT HELD WENT WITH THE STOP, AND SO DOES ITS CHARGE (ledger
        // L-2056's review). Given back at its stream's end, a dropped
        // result's waited on its client's next message, never sent by a
        // client that idles: the pool, the memory line and the choice of the
        // realm holding most counted it, and the stops went on for memory
        // already freed. Rows a read held as they were dropped are released
        // by that read as it ends (`OpenResult::release_for_memory`, which
        // gives the charge back then), and are counted until it does.
        if released && self.kind != HolderKind::Statement {
            self.shrink(u64::MAX);
            // Released, it holds nothing, and nothing of it is counted as
            // leaving: a pull that gave some back between this stop's reading
            // and its count left that much counted, which the shrink does not
            // take back, until its idle client's next message ended it.
            self.unwound();
        }
        Some(held)
    }

    /// Its own thread's refusal past its share where nothing can answer one
    /// at once — a write buffered into its transaction (ledger L-2069):
    /// `RUNNING → STOPPED_BY_OWN_SHARE`, so no commit of it is let through,
    /// its flag set, and its end answered as the share's refusal. Counted and
    /// said by the check that refused it.
    fn refuse_own(&self) {
        if self.move_to_stopped(StoppedBy::OwnShare) {
            self.flag.store(true, Release);
        }
    }

    /// Move `RUNNING →` the state of `by`, what stops it
    /// ([`StoppedBy::state`]), in one compare-and-swap: `true` when it moved,
    /// `false` when it was not running — committing, taken effect, ended, or
    /// stopped already, by whatever stopped it first, whose state it keeps.
    /// What stopped it moves with the state, so an end however close behind
    /// the move reads it from the state it ends on ([`Entered::finish`]).
    /// What it holds is stored just before the move, so that end reads it
    /// too. Each attempt stores its own reading, and the last attempt before
    /// the end is the one it reads: a move that lands after one lost to a
    /// commit replaces that one's reading, and a move lost to a stop of
    /// another kind leaves a reading of the same meter taken moments after
    /// the winner's.
    fn move_to_stopped(&self, by: StoppedBy) -> bool {
        #[cfg(test)]
        if let Some(hook) = BEFORE_THE_MOVE.with(|h| h.borrow_mut().take()) {
            hook();
        }
        self.stopped_held.store(self.held(), Release);
        let moved = self.state.compare_exchange(RUNNING, by.state(), AcqRel, Acquire).is_ok();
        #[cfg(test)]
        if moved && let Some(hook) = AFTER_THE_MOVE.with(|h| h.borrow_mut().take()) {
            hook();
        }
        moved
    }

    /// [`Holder::refuse_past_share_of`], `share` its share of the published
    /// pool: the tests' refusal of a statement by its reason.
    #[cfg(test)]
    fn refuse_past_share(&self, share: u64, why: Refusal) -> Option<u64> {
        self.refuse_past_share_of(share, STATEMENT_POOL.load(Relaxed), why)
    }

    /// The refusal of a running statement past `share`, its share of a pool
    /// of `of` bytes, which its line names, from another thread than its
    /// own: the reclaim's at its reclaim line ([`refuse_past_their_share`],
    /// [`refuse_pool_full_excess`]), or a sizing's that found the pool full
    /// with this the largest excess ([`Holder::check`]), each by its share of
    /// the pool a refusal is ranked by ([`REFUSAL_POOL`]). `RUNNING →` its
    /// reason's stopped state, as a stop moves it, so no commit of it is let
    /// through from here, its flag set, its end answered as the share's
    /// refusal is ([`RunError::StatementMemory`]), and what it holds counted
    /// as leaving ([`LEAVING_BYTES`]) until it ends. The bytes it held, or
    /// `None` when it is not a statement a stop may take, is not running, or
    /// was refused already.
    ///
    /// Counted as leaving before the move, so its own end, racing the move,
    /// takes it off whichever lands first: an end before the move leaves the
    /// move nothing to take, and the move, refused, nothing to give back.
    fn refuse_past_share_of(&self, share: u64, of: u64, why: Refusal) -> Option<u64> {
        if self.kind != HolderKind::Statement || !self.stoppable || !self.refusable || self.refused.load(Acquire) {
            return None;
        }
        let held = self.held();
        let leaves = self.leaves_at_refusal(held);
        self.leave(leaves);
        let by = match why {
            Refusal::PoolFull | Refusal::PoolFullAtTheLine => StoppedBy::PoolFull,
            Refusal::ReclaimLine => StoppedBy::ReclaimLine,
        };
        if !self.move_to_stopped(by) {
            self.unleave(leaves);
            return None;
        }
        self.flag.store(true, Release);
        // ONE REFUSED RUN, ONE REFUSAL: its own sizing refused it first, and
        // counted it as leaving itself. Its end is answered as the share's
        // refusal either way.
        if self.refused.swap(true, AcqRel) {
            self.unleave(leaves);
            counted!("graph.a statement refused past its share by its own sizing was refused again from another thread");
            return None;
        }
        let holding = pool_held().saturating_add(leaves);
        let n = STATEMENT_BOUND_REFUSALS.fetch_add(1, Relaxed) + 1;
        let (at, reason) = match why {
            Refusal::PoolFull => {
                POOL_FULL_REFUSALS.fetch_add(1, Relaxed);
                SIZING_POOL_FULL_REFUSALS.fetch_add(1, Relaxed);
                counted!("graph.a full pool refused another statement than the one sizing, the largest excess");
                (" at another statement's sizing", "pool_full")
            }
            Refusal::PoolFullAtTheLine => {
                POOL_FULL_REFUSALS.fetch_add(1, Relaxed);
                LINE_POOL_FULL_REFUSALS.fetch_add(1, Relaxed);
                counted!("graph.the memory reclaim refused a full pool's largest excess before the block cache gave way");
                (" at the reclaim line with the pool full", "pool_full")
            }
            Refusal::ReclaimLine => {
                RECLAIM_LINE_REFUSALS.fetch_add(1, Relaxed);
                counted!("graph.the memory reclaim refused a statement past its share of the statement pool");
                (" at the reclaim line", "reclaim_line")
            }
        };
        // The operator's line, as the share's own refusal writes it: the
        // share and the pool are every tenant's (M38).
        if let Some((since, named)) = REFUSAL_LINES.due(n, process_ms(), self.name.as_ref().map(|name| name.digest)) {
            let before = match why {
                Refusal::ReclaimLine => ", before any structure was let go of",
                Refusal::PoolFullAtTheLine => ", before the block cache gave way",
                Refusal::PoolFull => "",
            };
            if lends_cache_room() {
                engram_observe::log_warn!(
                    "[engram-graph] statement memory bound refused a statement (#{n}{}) in realm {}{}{at}: it held \
                     {} MB, past its share of {} MB of a statement pool of {} MB, of the {} MB published, which held \
                     {} MB (reason {reason}){before}",
                    refusals_since(n, since, &named),
                    self.realm,
                    refusal_named(self.name.as_deref()),
                    held / MIB,
                    share / MIB,
                    of / MIB,
                    STATEMENT_POOL.load(Relaxed) / MIB,
                    holding / MIB
                );
            } else {
                // One pool where nothing is lent.
                engram_observe::log_warn!(
                    "[engram-graph] statement memory bound refused a statement (#{n}{}) in realm {}{}{at}: it held \
                     {} MB, past its share of {} MB of a statement pool of {} MB, which held {} MB (reason \
                     {reason}){before}",
                    refusals_since(n, since, &named),
                    self.realm,
                    refusal_named(self.name.as_deref()),
                    held / MIB,
                    share / MIB,
                    of / MIB,
                    holding / MIB
                );
            }
        }
        Some(held)
    }
}

/// The statement a full pool refuses at a sizing ([`largest_excess`]).
enum Largest {
    /// The sizing statement itself.
    Itself,
    /// Another, with its share of the pool.
    Other(Arc<Holder>, u64),
}

/// The statement with the largest excess over its equal share of a pool of
/// `pool` bytes among those the share can still refuse ([`Holder::refusable_now`]),
/// ties to the lower holder id, `sizing` counted as holding `held`: the one
/// a full pool refuses (ledger L-2525). `sizing` is past its share, so it is
/// a candidate itself. O(holders), taken only when the pool is full and the
/// sizing statement past its share.
fn largest_excess(sizing: &Holder, held: u64, pool: u64) -> Largest {
    let mut best: (u64, u64) = (held.saturating_sub(sizing.share_of(pool)), sizing.id);
    let mut other: Option<(Arc<Holder>, u64)> = None;
    for shard in &REGISTRY {
        // Upgraded under the shard's lock and let go of after it: a holder
        // whose last reference this is takes the same lock as it drops.
        let held_here: Vec<Arc<Holder>> = shard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        for h in held_here {
            if h.id == sizing.id || !h.refusable_now() {
                continue;
            }
            let share = h.share_of(pool);
            let excess = h.held().saturating_sub(share);
            if excess > 0 && (excess > best.0 || (excess == best.0 && h.id < best.1)) {
                best = (excess, h.id);
                other = Some((h, share));
            }
        }
    }
    match other {
        Some((h, share)) => Largest::Other(h, share),
        None => Largest::Itself,
    }
}

#[cfg(test)]
std::thread_local! {
    /// What a test runs just before a stop or a refusal moves a holder's
    /// state ([`Holder::move_to_stopped`]) — for a refusal from another
    /// thread, after it counted the statement as leaving
    /// ([`Holder::refuse_past_share_of`]): a race of the move with the
    /// statement's own end, or with a stop of another kind, run in one order
    /// on one thread.
    static BEFORE_THE_MOVE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    /// What a test runs the moment a stop or a refusal has moved a holder's
    /// state, before anything else of it ([`Holder::move_to_stopped`]): a
    /// race of the move with the statement's own end, the end landing
    /// between the move and the rest of the stop, run in one order on one
    /// thread.
    static AFTER_THE_MOVE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    /// What a test runs the moment a sizing has marked its own statement
    /// refused past its share ([`Holder::check`]): another statement's
    /// sizing landing between the mark and what comes after it.
    static AFTER_OWN_MARK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    /// What a test runs after a sizing has read what the pool holds and
    /// found it full, and before it ranks the largest excess
    /// ([`Holder::check`]): a refusal or a stop of another statement landing
    /// between the reading and the ranking.
    static BEFORE_THE_RANKING: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

impl Drop for Holder {
    fn drop(&mut self) {
        #[cfg(test)]
        who_holds::ended(self.id, self.held(), self.peak());
        REGISTRY[self.id as usize % SHARDS]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
        // AN ADVANCE A BUILDER LEFT TOLD comes off with it, counted as a
        // correction (ledger L-2622, [`ADVANCE_CORRECTIONS`]): every
        // builder's guard takes back what it told, so this is nothing unless
        // one did not.
        let left = self.advance.swap(0, AcqRel);
        if left != 0 {
            ADVANCE_BYTES.fetch_sub(left, AcqRel);
            ADVANCE_CORRECTIONS.fetch_add(1, Relaxed);
            ADVANCE_CORRECTED_BYTES.fetch_add(left.unsigned_abs(), Relaxed);
        }
        self.shrink(u64::MAX);
        self.unwound();
        // What the roads that charge kept values nothing would have charged
        // it, told once, at its end (ledger L-2622, b0).
        for (road, kept) in self.uncharged_kept.iter().enumerate() {
            let bytes = kept.load(Acquire);
            if bytes > 0 {
                let u = &UNCHARGED_KEPT;
                u.highest[road].fetch_max(bytes, Relaxed);
                u.bytes[road].fetch_add(bytes, Relaxed);
                if bytes > 64 * MIB {
                    u.over_64_mib[road].fetch_add(1, Relaxed);
                }
                if bytes > 512 * MIB {
                    u.over_512_mib[road].fetch_add(1, Relaxed);
                }
                if self.uncharged_past_share[road].load(Relaxed) {
                    u.past_share[road].fetch_add(1, Relaxed);
                }
            }
        }
        if self.kind == HolderKind::Statement && self.sums.statements.fetch_sub(1, AcqRel) == 1 {
            REALMS_WITH_STATEMENTS.fetch_sub(1, AcqRel);
        }
    }
}

std::thread_local! {
    /// The meter of the statement this thread runs, or runs part of.
    static METER: std::cell::RefCell<Option<Arc<Holder>>> = const { std::cell::RefCell::new(None) };
    /// The most the last statement ended on this thread held.
    static LAST_PEAK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// What the adapter keys the next statement by for the storm rule.
    static STORM_KEY: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// What the adapter names the next statement by ([`with_statement_name`]).
    static NAME: std::cell::RefCell<Option<Arc<StatementName>>> = const { std::cell::RefCell::new(None) };
    /// The read this thread runs, or runs part of, that gives up at its
    /// statement's share ([`give_up_at_share`]).
    static GIVING_UP: std::cell::RefCell<Option<Arc<GivingUp>>> = const { std::cell::RefCell::new(None) };
}

/// A statement's share is this many times what its threads' memories of
/// comprehensions may hold together ([`remembered_bound`]): they are charged
/// to nobody, since a list in one is in a row as well and would count twice.
const REMEMBERED_SHARE_PART: u64 = 16;

/// The most one thread's memory of comprehensions holds, and the least it may:
/// where no share bounds its statement, the most.
const REMEMBERED_MOST: u64 = 64 * MIB;
const REMEMBERED_LEAST: u64 = MIB;

/// What one of `threads` threads of the statement running here may keep of the
/// answers its comprehensions gave, in bytes.
pub(crate) fn remembered_bound(threads: usize) -> u64 {
    current_share().map_or(REMEMBERED_MOST, |share| {
        (share / REMEMBERED_SHARE_PART / threads.max(1) as u64).clamp(REMEMBERED_LEAST, REMEMBERED_MOST)
    })
}

/// Note on the meter of the statement this thread runs, or runs part of,
/// that a walk of `labels` gave up at its share (ledger L-2404): its later
/// lanes decline that walk at once ([`walk_gave_up`]) instead of reading up
/// to the share again. The note is the statement's own: its threads share it
/// through its meter, and it ends with the statement. A give-up happens only
/// under a share, so only on a metered statement.
pub(crate) fn note_walk_gave_up(labels: &[String]) {
    let Some(m) = current() else {
        return;
    };
    let mut on = m.gave_up_on.lock().unwrap_or_else(|e| e.into_inner());
    for l in labels {
        if !on.contains(l) {
            on.push(l.clone());
        }
    }
}

/// Whether the statement this thread runs, or runs part of, holds past its
/// share now as its share would refuse it (ledger L-2525): past its equal
/// share, the pool full, and itself the largest excess among the statements
/// the share can still refuse; or refused already and past its share.
pub(crate) fn holds_past_its_share() -> bool {
    current().is_some_and(|m| m.refused_by_its_share_at(m.held(), pool_held()))
}

/// What a read run under [`give_up_at_share`] came to (ledger L-2404): `Some`
/// of what it returned where it finished, `None` where it gave up, and its
/// error otherwise, a refusal by its share among them where it was not
/// giving up. A FINISHED READ IS A READ: a read inside it that met the share
/// and took its own cheaper road set the flag while what it returned is
/// whole, so a read that returned is taken as given up only where its
/// statement holds past its share on its return (the review of r2e). Its
/// error is read lifted (ledger L-2650): a give-up the read's road wrapped
/// as a graph's or an expression's error is the give-up it is.
pub(crate) fn finished_or_gave_up<T>(r: Result<T, RunError>, gave_up: bool) -> Result<Option<T>, RunError> {
    match r {
        Ok(t) if !gave_up || !holds_past_its_share() => Ok(Some(t)),
        Ok(_) => Ok(None),
        Err(e) => match e.lifted() {
            RunError::StatementMemory { .. } if gave_up => Ok(None),
            e => Err(e),
        },
    }
}

/// Whether a walk of any of `labels` gave up at its share earlier in the
/// statement this thread runs, or runs part of ([`note_walk_gave_up`]).
pub(crate) fn walk_gave_up(labels: &[String]) -> bool {
    let Some(m) = current() else {
        return false;
    };
    let on = m.gave_up_on.lock().unwrap_or_else(|e| e.into_inner());
    labels.iter().any(|l| on.contains(l))
}

/// What the adapter names the statements this thread runs now by
/// ([`with_statement_name`]), if it names them.
pub(crate) fn current_statement_name() -> Option<Arc<StatementName>> {
    NAME.with(|n| n.borrow().clone())
}

/// The meter of the statement this thread runs, if one is installed.
pub(crate) fn current() -> Option<Arc<Holder>> {
    METER.with(|m| m.borrow().clone())
}

/// The share of the statement this thread runs, where one bounds it: a
/// statement its share may refuse, under a pool. What a parallel drive over
/// starts too wide to hold keeps a window's buffers to a quarter of (ledger
/// L-2404).
pub(crate) fn current_share() -> Option<u64> {
    let m = current()?;
    if m.kind != HolderKind::Statement || !m.refusable {
        return None;
    }
    m.share()
}

/// The room the statement this thread runs has under its share, where one
/// bounds it ([`current_share`]): its share less what it holds now. What a
/// walk that gave up in an earlier statement is judged against (ledger
/// L-2404).
pub(crate) fn current_room() -> Option<u64> {
    let m = current()?;
    if m.kind != HolderKind::Statement || !m.refusable {
        return None;
    }
    m.share().map(|share| share.saturating_sub(m.held()))
}

/// The room a gathering of columns has (ledger L-2636): what the statement
/// running on this thread may grow by before a sizing could refuse it — up
/// to its share of the pool a refusal is ranked by, or past it as far as the
/// pool holds room, a sizing refusing only a statement past its share with
/// the pool full. `None` where nothing refuses it: no meter, a statement
/// that is never refused, or no pool. Read as the gathering begins: other
/// statements may take the room as it reads, which its give-up at its share
/// answers ([`give_up_at_share`]).
pub(crate) fn gathering_room() -> Option<u64> {
    let m = current()?;
    if m.kind != HolderKind::Statement || !m.refusable {
        return None;
    }
    let pool = STATEMENT_POOL.load(Acquire);
    if pool == 0 {
        return None;
    }
    let held = m.held();
    let by_share = m.share_of(refusal_pool()).saturating_sub(held);
    let (base, _, granted) = pool_parts(pool);
    let by_pool = base.saturating_add(granted).saturating_sub(pool_held());
    Some(by_share.max(by_pool))
}

/// Whether a gathering of columns this thread begins gives up at its
/// statement's share rather than being refused there (ledger L-2636): a
/// share bounds the statement ([`gathering_room`]), and no read around the
/// gathering gives up there already ([`give_up_at_share`]). Inside one that
/// does, the gathering is as it was: its refusal is that read's give-up, and
/// that read's road the statement's.
pub(crate) fn gives_up_for_its_room() -> bool {
    giving_up().is_none() && gathering_room().is_some()
}

/// The id of the meter of the statement this thread runs, if one is
/// installed: what [`stop`] takes, for a test that stops its own statement
/// where it stands.
#[must_use]
pub fn current_holder_id() -> Option<u64> {
    METER.with(|m| m.borrow().as_ref().map(|h| h.id))
}

/// Whether this thread runs a metered statement, or part of one: what makes
/// a structure it seeks hot for the memory reclaim (ledger L-2055).
pub(crate) fn in_statement() -> bool {
    METER.with(|m| m.borrow().is_some())
}

/// Run `f` with `meter` installed as this thread's, the previous one
/// restored however `f` ends.
pub(crate) fn with_meter<R>(meter: Option<Arc<Holder>>, f: impl FnOnce() -> R) -> R {
    let _restore = install(meter);
    f()
}

/// Run `f`, a read with a cheaper road, so that where its statement would be
/// refused past its share it gives up instead (ledger L-2404): the check that
/// would refuse it answers [`RunError::StatementMemory`] with nothing counted
/// or logged, on this thread and on the workers it hands parts to
/// ([`CarryMeter`]); beside what `f` answered, how far the read reached where
/// one gave up, `None` where none did: the most its statement held past what
/// it held when `f` began. What else the statement grew on another thread as
/// `f` read is in that figure too, which cannot tell it apart. Asked of
/// [`Charge::would_pass_its_share`] before each growth instead, every place a
/// walk grows would need the question; this asks it where the answer is
/// given. A stop, or the reclaim's refusal at its line, is not a give-up: it
/// sets the statement's flag, which its next checkpoint answers.
pub(crate) fn give_up_at_share<R>(f: impl FnOnce() -> R) -> (R, Option<u64>) {
    let read = Arc::new(GivingUp {
        gave_up: AtomicBool::new(false),
        held_at_start: current().map_or(0, |m| m.held()),
        reached: AtomicU64::new(0),
    });
    let r = with_giving_up(Some(Arc::clone(&read)), f);
    let reached = read.gave_up.load(Acquire).then(|| read.reached.load(Acquire));
    (r, reached)
}

/// A read run under [`give_up_at_share`] (ledger L-2404): whether it gave up
/// at its statement's share, on its own thread or on a worker's, and how far
/// it reached when it did.
pub(crate) struct GivingUp {
    gave_up: AtomicBool,
    /// What its statement held when it began.
    held_at_start: u64,
    /// The most its statement held past `held_at_start` at a give-up.
    reached: AtomicU64,
}

/// The read this thread runs giving up at its share, if one is: what
/// [`CarryMeter`] hands each worker with the meter.
pub(crate) fn giving_up() -> Option<Arc<GivingUp>> {
    GIVING_UP.with(|g| g.borrow().clone())
}

/// Run `f` with `read` as this thread's give-up, the previous one restored
/// however `f` ends.
fn with_giving_up<R>(read: Option<Arc<GivingUp>>, f: impl FnOnce() -> R) -> R {
    /// Puts the thread's give-up back as it was.
    struct Restore(Option<Option<Arc<GivingUp>>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(prev) = self.0.take() {
                GIVING_UP.with(|g| *g.borrow_mut() = prev);
            }
        }
    }
    let _restore = Restore(Some(GIVING_UP.with(|g| g.replace(read))));
    f()
}

/// The meter installed until the guard is dropped.
pub(crate) struct Installed(Option<Option<Arc<Holder>>>);

impl Drop for Installed {
    fn drop(&mut self) {
        if let Some(prev) = self.0.take() {
            // A worker's part of a statement ended, and its memos are kept
            // for its next part of the same statement, on that statement's
            // meter (the re-review of ledger L-2068): let go of at each
            // part's end, a helper thread, whose meter before is none,
            // evaluated each distinct first-hop end's remainder again in
            // every morsel. They go when the worker's thread ends — the
            // server's helpers are scoped to the call that runs the parts —
            // or at their first use by another statement
            // ([`memos_of_another_statement_let_go`]).
            drop(METER.with(|m| m.replace(prev)));
        }
    }
}

fn install(meter: Option<Arc<Holder>>) -> Installed {
    Installed(Some(METER.with(|m| m.replace(meter))))
}

/// Run `f` with `key` as what the statements it runs on this thread are
/// keyed by for the storm rule: the adapter's hash of the session's
/// principal and the statement's digest. A statement stopped for memory
/// three times in a minute is refused for [`STORM_REFUSED_MS`] in its own realm alone
/// ([`set_stormed`]), so a driver's retry loop cannot drive a storm of stops.
pub fn with_storm_key<R>(key: u64, f: impl FnOnce() -> R) -> R {
    struct Restore(u64);
    impl Drop for Restore {
        fn drop(&mut self) {
            STORM_KEY.with(|k| k.set(self.0));
        }
    }
    let _restore = Restore(STORM_KEY.with(|k| k.replace(key)));
    f()
}

/// Run `f` with `name` as what the statements it runs on this thread are
/// named by on the server's memory lines ([`StatementName`], ledger L-2072):
/// kept on the meter of each, while it runs. `None` names none.
pub fn with_statement_name<R>(name: Option<Arc<StatementName>>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Arc<StatementName>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let prev = self.0.take();
            NAME.with(|n| *n.borrow_mut() = prev);
        }
    }
    let _restore = Restore(NAME.with(|n| n.replace(name)));
    f()
}

/// How long a kind of statement stopped for memory three times in a minute is
/// refused, and what its refusal says to wait: ten seconds.
///
/// LONG ENOUGH that nothing of its kind runs meanwhile, and a kind stopped
/// again within the minute is refused again at once: one stop in ten seconds
/// is what a client's loop can drive. SHORT ENOUGH that a driver's managed
/// transaction outlasts it. The drivers wait 1 s before the first retry and
/// twice as long before each next, a fifth more or less, and begin no retry
/// once 30 s have passed (neo4j-driver-core 6.2.0,
/// `lib/internal/transaction-executor.js`: `DEFAULT_INITIAL_RETRY_DELAY_MS`,
/// `DEFAULT_RETRY_DELAY_MULTIPLIER`, `DEFAULT_RETRY_DELAY_JITTER_FACTOR`,
/// `DEFAULT_MAX_RETRY_TIME_MS`). They try at about 0, 1, 3, 7, 15 and 31 s,
/// the fifth between 12 and 18: past the ten seconds, with one more behind it.
/// A minute outlasted all of them.
pub const STORM_REFUSED_MS: u64 = 10_000;

/// The (realm, storm key) pairs refused at their start for now, as the
/// server publishes them ([`set_stormed`]), and how many there are, read
/// first so a statement pays a load while none is.
static STORMED: Mutex<BTreeSet<(u32, u64)>> = Mutex::new(BTreeSet::new());
static STORMED_LEN: AtomicUsize = AtomicUsize::new(0);

/// Publish the (realm, storm key) pairs whose statements are refused at
/// their start until the server publishes them no longer: each stopped for
/// memory three times in a minute. The server's, which keeps the time.
pub fn set_stormed(pairs: BTreeSet<(u32, u64)>) {
    let mut s = STORMED.lock().unwrap_or_else(|e| e.into_inner());
    STORMED_LEN.store(pairs.len(), Release);
    *s = pairs;
}

fn stormed(realm: u32, key: u64) -> bool {
    key != 0
        && STORMED_LEN.load(Acquire) > 0
        && STORMED.lock().unwrap_or_else(|e| e.into_inner()).contains(&(realm, key))
}

/// The most the last statement that ended on this thread held, in bytes,
/// by its meter: 0 when none was metered (no ceiling governed). What a
/// test of what one statement holds reads.
#[must_use]
pub fn last_statement_peak() -> u64 {
    LAST_PEAK.with(std::cell::Cell::get)
}

/// [`last_statement_peak`], and none from here until the next metered
/// statement ends on this thread: what an adapter takes before a statement,
/// to leave no other statement's peak, and after it, to read its own — an
/// unmetered statement leaves none.
pub fn take_last_statement_peak() -> u64 {
    LAST_PEAK.with(|p| p.replace(0))
}

/// A statement's meter, installed for as long as it runs ([`enter`]).
pub(crate) struct Entered {
    meter: Option<Arc<Holder>>,
    _installed: Option<Installed>,
    _flag: Option<engram_cypher::cancel::Installed>,
}

impl Drop for Entered {
    fn drop(&mut self) {
        if let Some(m) = &self.meter {
            // Ended however it ends, a panic's unwinding among the ways: no
            // stop or refusal takes it from here, and nothing of it is
            // counted as leaving, though a worker's memo may keep its meter
            // a while ([`Installed`]).
            m.end();
            LAST_PEAK.with(|p| p.set(m.peak()));
            // The lists its evaluations left counted on this thread: an
            // evaluation tells the meter it ended, and one that unwound past
            // that leaves nothing charged to a statement that has ended.
            LISTS.with(|l| l.borrow_mut().take());
            COPIES.with(|c| c.borrow_mut().take());
            // And what it buffered in its transaction: the transaction's own
            // holder counts it from here (ledger L-2069).
            BUFFERED.with(|b| b.borrow_mut().take());
            // And what its memos were charged, with the memos themselves, so
            // their memory goes with their charge (the re-review of ledger
            // L-2068): cleared only at the next statement's start, they
            // outlived the statement charged to no one.
            crate::interp::let_go_of_statement_memos();
            MEMOS.with(|c| c.borrow_mut().take());
        }
    }
}

/// What stopped a statement for memory, which its end is answered and
/// counted by ([`Entered::finish`]): each a stopped state of its holder's own
/// ([`StoppedBy::state`]), moved to in the one compare-and-swap that stops
/// it, so what stopped it is never read apart from its being stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoppedBy {
    /// A stop for memory ([`stop`], [`stop_running`]): answered as one to run
    /// again.
    Stop,
    /// The reclaim's refusal at its reclaim line, past its share of the
    /// statement pool ([`refuse_past_their_share`]): answered as the share's
    /// refusal.
    ReclaimLine,
    /// Its own share's refusal of a write it buffered into its transaction
    /// ([`note_buffered`]), on its own thread, the reclaim not asked: answered
    /// as the share's refusal.
    OwnShare,
    /// A full pool's refusal at another statement's sizing, this the largest
    /// excess over its share (ledger L-2525), or at the reclaim line before
    /// the block cache gives way ([`refuse_pool_full_excess`], ledger
    /// L-2534): answered as the share's refusal.
    PoolFull,
}

impl StoppedBy {
    /// The state a holder this stops is moved to: one a cause.
    fn state(self) -> u8 {
        match self {
            StoppedBy::Stop => STOPPED_BY_STOP,
            StoppedBy::ReclaimLine => STOPPED_BY_RECLAIM_LINE,
            StoppedBy::OwnShare => STOPPED_BY_OWN_SHARE,
            StoppedBy::PoolFull => STOPPED_BY_POOL_FULL,
        }
    }

    /// What stopped a holder in `state`: `None` while no stop or refusal
    /// has taken it.
    fn of_state(state: u8) -> Option<StoppedBy> {
        match state {
            STOPPED_BY_STOP => Some(StoppedBy::Stop),
            STOPPED_BY_RECLAIM_LINE => Some(StoppedBy::ReclaimLine),
            STOPPED_BY_OWN_SHARE => Some(StoppedBy::OwnShare),
            STOPPED_BY_POOL_FULL => Some(StoppedBy::PoolFull),
            _ => None,
        }
    }
}

impl Entered {
    /// The statement ended: `Some` when it was stopped for memory, with what
    /// it held then and what stopped it — a stop, or a refusal past its
    /// share, a full pool's at another's sizing, the reclaim's at its line or
    /// its own on a write it buffered, which it is answered as the share's
    /// refusal for — read from the state it ended on; from here no stop can
    /// take it, and nothing of it is counted as leaving ([`LEAVING_BYTES`]).
    pub(crate) fn finish(&self) -> Option<(u64, StoppedBy)> {
        let m = self.meter.as_ref()?;
        StoppedBy::of_state(m.end()).map(|by| (m.stopped_held(), by))
    }

    /// The statement ended, not stopped, with `answer`: what it is answered
    /// with (ledger L-2650). Its error leaves as itself, lifted
    /// ([`RunError::lifted`]): a road that wrapped what a primitive answered
    /// wrapped a refusal past the statement's share as a graph's or an
    /// expression's error, which its client was told as an execution failure
    /// no driver runs again, and its lines as `error graph`; lifted, it is
    /// the share's refusal, one to run again. And a refusal for memory that
    /// neither its share's refusal nor the reclaim's counted — an allocation
    /// the allocator could not give, a build told to stop, a read's give-up
    /// that reached its end — is counted here as one, in
    /// [`STATEMENT_BOUND_REFUSALS`] and [`OTHER_MEMORY_REFUSALS`], so none
    /// reaches a client uncounted. One run inside another statement is that
    /// statement's to count; one with no meter, while no ceiling is
    /// governed, is counted all the same.
    pub(crate) fn answered<T>(&self, answer: Result<T, RunError>) -> Result<T, RunError> {
        answer.map_err(|e| {
            if matches!(
                e,
                RunError::Graph(crate::GraphError::StatementMemory { .. })
                    | RunError::Eval(engram_cypher::EvalError::StatementMemory { .. })
            ) {
                counted!("graph.a refusal for memory a road wrapped was answered as the refusal it is");
            }
            self.told(e.lifted())
        })
    }

    /// [`Entered::answered`]'s count of `e`, lifted: `e`.
    fn told(&self, e: RunError) -> RunError {
        let RunError::StatementMemory { held_mb } = e else {
            return e;
        };
        let counted = match &self.meter {
            Some(m) => m.refused.load(Acquire),
            // Inside another statement, whose meter is installed: its end
            // counts it.
            None => current().is_some(),
        };
        if !counted {
            // The reason's count before the total's: the memory reclaim reads
            // the total first, and the other after it, to tell a share's
            // refusals from these (`share_refusals`).
            OTHER_MEMORY_REFUSALS.fetch_add(1, Relaxed);
            let n = STATEMENT_BOUND_REFUSALS.fetch_add(1, AcqRel) + 1;
            counted!("graph.a refusal for memory no share or stop counted was counted at its statement's end");
            // Written as the share's refusals are, paced with them: the
            // statement's own figure, and the reason.
            let name = self.meter.as_ref().and_then(|m| m.name.clone()).or_else(current_statement_name);
            if let Some((since, named)) = REFUSAL_LINES.due(n, process_ms(), name.as_ref().map(|name| name.digest)) {
                engram_observe::log_warn!(
                    "[engram-graph] statement memory bound refused a statement (#{n}{}){}: it held {held_mb} MB, \
                     refused for memory by no share (reason other)",
                    refusals_since(n, since, &named),
                    refusal_named(name.as_deref())
                );
            }
        }
        e
    }
}

/// What the engine's statement end ([`Entered::answered`]) answers a
/// statement over `graph` that ended with `answer`, entered as a query is
/// (ledger L-2650): its error lifted, and a refusal for memory no share or
/// stop counted counted once. For a test of what answers a statement after
/// its end, a server's judge, given an error in a form no road of the
/// engine brings to that end on demand; a statement run brings the rest.
/// Only in a build with the `race-hooks-for-test` feature: a build that
/// serves ends its statements where they run.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn statement_end_for_test<T>(graph: &crate::Graph, answer: Result<T, RunError>) -> Result<T, RunError> {
    enter(graph, true, true)?.answered(answer)
}

/// Install a meter for the statement about to run on this thread over
/// `graph`, in its realm, unless one is installed (a statement run inside
/// another is part of it), and only while a ceiling is governed: with none,
/// nothing is bounded and nothing is stopped, and a statement pays nothing
/// for a meter. One that is not `stoppable` — a schema statement, or a
/// query that publishes its writes as it runs — is never stopped; one that
/// is not `refusable` — a schema statement — is counted and never refused.
/// A statement whose kind the server refuses for now ([`set_stormed`]) is
/// refused here, before it runs.
pub(crate) fn enter(graph: &crate::Graph, stoppable: bool, refusable: bool) -> Result<Entered, RunError> {
    let none = Entered {
        meter: None,
        _installed: None,
        _flag: None,
    };
    if METER.with(|m| m.borrow().is_some()) || crate::interp::MEMORY_MAX_MB.load(Relaxed) == 0 {
        return Ok(none);
    }
    let realm = graph.realm().0;
    let key = STORM_KEY.with(std::cell::Cell::get);
    if stormed(realm, key) {
        STORM_REFUSALS.fetch_add(1, Relaxed);
        counted!("graph.a statement stopped for memory three times in a minute was refused at its start");
        return Err(RunError::StoppedTooOften);
    }
    // A statement no flag can stop is given one, so a stop for memory can.
    let (flag, installed_flag) = match crate::cancel::current() {
        Some(f) => (f, None),
        None => {
            let f = Arc::new(AtomicBool::new(false));
            let g = engram_cypher::cancel::install(Some(Arc::clone(&f)));
            (f, Some(g))
        }
    };
    let sums = graph.realm_statements().sums();
    let name = NAME.with(|n| n.borrow().clone());
    let meter = Holder::named(HolderKind::Statement, sums, realm, key, (stoppable, refusable), flag, name);
    // The lists its expressions build are told to its meter as they grow,
    // their growth and their advances too (ledger L-2622).
    engram_cypher::set_list_meter(list_meter);
    engram_cypher::set_copy_meter(copy_meter);
    engram_cypher::set_list_growth(engram_cypher::ListGrowth {
        grew: list_grew,
        advance: list_advance,
    });
    let installed = install(Some(Arc::clone(&meter)));
    Ok(Entered {
        meter: Some(meter),
        _installed: Some(installed),
        _flag: installed_flag,
    })
}

/// The most a place's rows, or a column read's entries, grow between two
/// moves of its statement's meter, in bytes (1 MiB): a statement past its
/// share is refused within this of it, whatever its rows or values hold
/// (ledger L-2056). A move is a few atomic additions, so a step of rows of a
/// kilobyte moves it every thousand rows, and rows of a few dozen bytes
/// move it no more often than the 4,096-row cadence does.
pub(crate) const CHARGE_STEP_BYTES: u64 = 1 << 20;

/// What one kept item weighs past its bytes ([`KeptCharge`]): a 1,024th of a
/// step, so 1,024 items tell the meter whatever they hold.
const KEPT_ITEM_WEIGHT: u64 = CHARGE_STEP_BYTES / 1024;

/// What a place keeps, one item at a time — a collect's values, a buffered
/// fold's — charged to its meter, told at every 1,024 items or every
/// [`CHARGE_STEP_BYTES`], whichever comes first (ledger L-2622). Each item
/// weighs its bytes and [`KEPT_ITEM_WEIGHT`]; the meter is told once that
/// weight passes a step since it was last told: one compare a push. Counted
/// in items alone, a thousand texts of a megabyte stood as a gigabyte before
/// the meter was told.
pub(crate) struct KeptCharge {
    charge: Charge,
    bytes: u64,
    since: u64,
}

impl KeptCharge {
    /// A charge to the meter of the statement running on this thread,
    /// nothing kept.
    pub(crate) fn new() -> KeptCharge {
        KeptCharge { charge: Charge::new(), bytes: 0, since: 0 }
    }

    /// Whether a meter counts it.
    pub(crate) fn counting(&self) -> bool {
        self.charge.counting()
    }

    /// One item more kept, of `bytes`; the meter told when due.
    #[inline]
    pub(crate) fn add(&mut self, bytes: u64) -> Result<(), RunError> {
        self.bytes = self.bytes.saturating_add(bytes);
        self.since = self.since.saturating_add(bytes).saturating_add(KEPT_ITEM_WEIGHT);
        if self.since >= CHARGE_STEP_BYTES { self.tell() } else { Ok(()) }
    }

    /// `bytes` more kept at once — what a merged partial kept — told now.
    pub(crate) fn add_now(&mut self, bytes: u64) -> Result<(), RunError> {
        self.bytes = self.bytes.saturating_add(bytes);
        self.tell()
    }

    /// What it has kept, in bytes.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Take over what `other` kept, as one charge (ledger L-2622): a later
    /// partial's values, moved into this one's. On the same statement's meter
    /// what `other` told it becomes this one's and the meter does not move —
    /// not raised, nothing given back in between — so a merge never counts
    /// the values twice; what `other` kept and had not told yet is this one's
    /// to tell, and is told at once when it has passed a step: at a last
    /// merge nothing more is added that would tell it. Where this one has no
    /// meter and `other` has, `other`'s charge becomes this one's. On another
    /// meter, or where `other` told none, what it kept is charged here as new,
    /// and `other`'s own charge, if it has one, goes back as it drops.
    pub(crate) fn take_over(&mut self, mut other: KeptCharge) -> Result<(), RunError> {
        let untold = other.bytes.saturating_sub(other.charge.bytes);
        let same = match (&self.charge.meter, &other.charge.meter) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        };
        if same {
            self.charge.bytes = self.charge.bytes.saturating_add(std::mem::take(&mut other.charge.bytes));
            self.bytes = self.bytes.saturating_add(other.bytes);
            self.since = self.since.saturating_add(untold);
        } else if self.charge.meter.is_none() && other.charge.meter.is_some() {
            std::mem::swap(&mut self.charge, &mut other.charge);
            let mine = self.bytes;
            self.bytes = mine.saturating_add(other.bytes);
            self.since = untold.saturating_add(mine);
        } else {
            return self.add_now(other.bytes);
        }
        // What is untold since past a step is told now.
        if self.since >= CHARGE_STEP_BYTES { self.tell() } else { Ok(()) }
    }

    fn tell(&mut self) -> Result<(), RunError> {
        self.since = 0;
        self.charge.set(self.bytes)
    }
}

/// What one place that materialises holds, charged to its statement's meter
/// and given back when dropped. With no meter installed it costs a test of
/// an `Option`, and bounds nothing.
#[derive(Debug)]
pub(crate) struct Charge {
    meter: Option<Arc<Holder>>,
    bytes: u64,
    /// The bytes the rows held hold, summed as they came ([`Charge::rows`]).
    sum: u64,
    /// Of `sum`, what the rows hold besides the shared values this charge
    /// met first in them: what a row sized stands for in a row not sized.
    own_sum: u64,
    /// The rows that sum is of.
    seen: usize,
    /// The rows held when last charged.
    sized_at: usize,
    /// The shared values this charge has counted ([`Counted`]).
    counted: Counted,
    /// Of a charge whose rows come and go one at a time ([`Charge::keep`],
    /// [`Charge::let_go`]), what it keeps of them, made by its first metered
    /// keep: boxed, so a charge that keeps none is the size it was.
    keeping: Option<Box<Keeping>>,
}

/// A charge sits in frames the statement's stack budget weighs
/// (`engram_cypher`'s `stack` module, whose weights are measured frames of an
/// unoptimised build): a projector holds two, and a function that makes a
/// projector holds it in its frame (`interp`'s assertion on its projector).
/// What only a top-k's charge keeps is boxed ([`Keeping`]), and this holds a
/// charge to its size before that and the box's pointer (ledger L-2408): a
/// top-k's state inline in every charge made a projecting clause's frame
/// kilobytes larger, and a chain of `collect()` the parser accepts overflowed
/// its declared stack.
const _: () = assert!(std::mem::size_of::<Charge>() <= 88);

/// What a charge keeping rows one at a time keeps of them ([`Charge::keep`]).
#[derive(Debug, Default)]
struct Keeping {
    /// Each shared value its rows hold, by address, with how many of them
    /// hold it and what it was charged at.
    held_shared: BTreeMap<usize, (u32, u64)>,
    /// The rows it keeps.
    kept: usize,
    /// The shared values at a kept row's top level, as its sizing met them:
    /// one buffer for every row's sizing, which allocates once.
    top: Vec<(usize, u64)>,
}

/// What a row kept by [`Charge::keep`] was charged at, kept with the row and
/// handed to [`Charge::let_go`] as it leaves (ledger L-2408): what it holds
/// besides the shared values at its top level, and those values' addresses.
/// A row that holds its values alone, or one shared value, allocates nothing
/// here.
#[derive(Debug, Default)]
pub(crate) struct Kept {
    own: u64,
    shared: KeptShared,
}

/// The addresses of the shared values at a kept row's top level ([`Kept`]).
#[derive(Debug, Default)]
enum KeptShared {
    #[default]
    None,
    One(usize),
    Many(Box<[usize]>),
}

impl Kept {
    /// The addresses of the shared values at the row's top level.
    fn shared(&self) -> &[usize] {
        match &self.shared {
            KeptShared::None => &[],
            KeptShared::One(addr) => std::slice::from_ref(addr),
            KeptShared::Many(addrs) => addrs,
        }
    }
}

impl Default for Charge {
    fn default() -> Self {
        Charge::new()
    }
}

impl Charge {
    /// A charge to the meter of the statement this thread runs.
    pub(crate) fn new() -> Charge {
        Charge::to(current())
    }

    /// A charge to no meter: what it is told it counts nowhere.
    pub(crate) fn none() -> Charge {
        Charge::to(None)
    }

    /// A charge to `meter`.
    fn to(meter: Option<Arc<Holder>>) -> Charge {
        Charge {
            meter,
            bytes: 0,
            sum: 0,
            own_sum: 0,
            seen: 0,
            sized_at: 0,
            counted: Counted::default(),
            keeping: None,
        }
    }

    /// Whether a meter is counting: a place may skip sizing what it holds
    /// when none is.
    pub(crate) fn counting(&self) -> bool {
        self.meter.is_some()
    }

    /// Give back `by` of what it holds, never more than it holds: its meter
    /// moved down, and nothing asked (ledger L-2647). What its place let go
    /// of; never a refusal, and no checkpoint.
    pub(crate) fn lower_by(&mut self, by: u64) {
        let by = by.min(self.bytes);
        if by == 0 {
            return;
        }
        if let Some(m) = &self.meter {
            m.shrink(by);
        }
        self.bytes -= by;
    }

    /// What it holds is its statement's no longer, and on the process's sum
    /// until what this answers is dropped ([`Holder::pass_on`]).
    pub(crate) fn pass_on(&mut self) -> Option<OnTheTotal> {
        let bytes = std::mem::take(&mut self.bytes);
        self.meter.as_ref().map(|m| m.pass_on(bytes))
    }

    /// Hold `more` for a memo ([`crate::memo_held`]), and whether: not where
    /// the statement would hold more than three quarters of its share with
    /// it. Nothing is asked of the statement here, no refusal and no
    /// checkpoint, since it goes on as well without the memo.
    pub(crate) fn hold_for_a_memo(&mut self, more: u64) -> bool {
        let Some(m) = &self.meter else {
            return true;
        };
        if m.refusable && STATEMENT_POOL.load(Acquire) != 0 {
            let share = m.share_of(refusal_pool());
            if m.held().saturating_add(more) > share - share / 4 {
                return false;
            }
        }
        m.grow(more);
        note_step(Step::Structure, more);
        self.bytes = self.bytes.saturating_add(more);
        true
    }

    /// Hold `bytes` in all: the meter moved by the difference, and the
    /// statement refused past its share of the pool. A cancellation
    /// checkpoint too, as every row-budget check is: a place that grows
    /// with no checkpoint of its own — a collect inside one group — is
    /// stopped here within one sizing of its flag, which a stop for memory
    /// sets ([`stop`]).
    pub(crate) fn set(&mut self, bytes: u64) -> Result<(), RunError> {
        self.set_as(bytes, Step::Structure)
    }

    /// [`Charge::set`], its growth kept as a step of `kind`
    /// ([`LARGEST_STEP_BYTES`]): a direct `set` is a whole structure's.
    fn set_as(&mut self, bytes: u64, kind: Step) -> Result<(), RunError> {
        let Some(m) = &self.meter else {
            return Ok(());
        };
        crate::cancel::check()?;
        if bytes >= self.bytes {
            let step = bytes - self.bytes;
            m.grow(step);
            note_step(kind, step);
        } else {
            m.shrink(self.bytes - bytes);
        }
        self.bytes = bytes;
        m.check()
    }

    /// Whether holding `bytes` in all would have its statement refused by
    /// its share, as [`Charge::set`] would refuse it (ledger L-2525): past
    /// its equal share, the pool full with the difference, and its
    /// statement the largest excess among those the share can still refuse.
    /// Asked first by a read with a cheaper path, which declines to it
    /// instead (ledger L-2099's review). Asked of `set`, the refusal of a
    /// statement that went on answering was counted and logged as a refusal,
    /// and its count is one the reclaim reads as statements refused for want
    /// of the pool.
    pub(crate) fn would_pass_its_share(&self, bytes: u64) -> bool {
        let Some(m) = &self.meter else {
            return false;
        };
        let held = m.held().saturating_sub(self.bytes).saturating_add(bytes);
        let holding = pool_held().saturating_sub(self.bytes).saturating_add(bytes);
        m.refused_by_its_share_at(held, holding)
    }

    /// Hold `n` rows, `row` sizing the newest of them — the bytes it holds.
    /// A place that adds its rows one at a time has each sized as it comes
    /// and summed, so its rows are charged at what they hold; a place that
    /// adds several at once has the newest sized and the others counted at
    /// the mean of what was summed before; one whose rows fall has its sum
    /// scaled to the rows left. The meter is moved each time `n` has
    /// doubled, or grown by 4,096, since it was last moved, or fallen under
    /// that, or the rows' bytes have grown by [`CHARGE_STEP_BYTES`]: at each
    /// power of two and every 4,096th row after for a place that adds one
    /// small row at a time, each mebibyte for one whose rows are wide, and at
    /// once for one that adds a list's worth.
    ///
    /// It charged `n` times the largest row seen at a moving of the meter
    /// (ledger L-2094): one wide row — a story whose summary ran to
    /// megabytes — stood for every row after it, and on a loaded server a statement
    /// that grew the process by 278 MB was refused for holding 11,687 MB of
    /// a process that held 15,554 MB.
    ///
    /// A value the rows share — a list, a path, a vector, a matrix, a sparse
    /// vector behind its `Arc` — is charged in full in the first row this
    /// charge sizes it in, and not again ([`Counted`]): a list carried into
    /// every row is the rows' once, and lists only the statement's rows hold
    /// are the statement's, whatever else held a handle to them as they were
    /// sized. A row counted at the mean stands for what the rows sized held
    /// besides the shared values met first in them. Rows let go of forget
    /// what was met: an address they freed may be a new value's.
    pub(crate) fn rows(&mut self, n: usize, row: impl FnOnce() -> u64) -> Result<(), RunError> {
        if self.meter.is_none() {
            return Ok(());
        }
        debug_assert_eq!(
            self.keeping.as_ref().map_or(0, |k| k.kept),
            0,
            "a charge counting rows by `rows` keeps none one at a time"
        );
        if n > self.seen {
            let (newest, first) = self.counted.sizing(row);
            let own = newest.saturating_sub(first);
            let mean = if self.seen == 0 { own } else { self.own_sum / self.seen as u64 };
            let others = mean.saturating_mul((n - self.seen - 1) as u64);
            self.sum = self.sum.saturating_add(newest).saturating_add(others);
            self.own_sum = self.own_sum.saturating_add(own).saturating_add(others);
        } else if n < self.seen {
            let scale = |s: u64| u64::try_from(u128::from(s) * n as u128 / self.seen as u128).unwrap_or(u64::MAX);
            self.sum = scale(self.sum);
            self.own_sum = scale(self.own_sum);
            self.counted = Counted::default();
        } else {
            return Ok(());
        }
        self.seen = n;
        // And whenever what the rows hold has grown by a step since the meter
        // last moved (ledger L-2056, build 1032): counted in rows alone, a
        // place whose rows each held a megabyte of text moved the meter, and
        // so was refused, only every 4,096 rows — a sweep held 3,243 MB
        // against a share of 819 MB before its refusal.
        let due = n < self.sized_at
            || n >= self.sized_at.saturating_mul(2).max(1)
            || n >= self.sized_at + 4096
            || self.sum >= self.bytes.saturating_add(CHARGE_STEP_BYTES);
        if !due {
            return Ok(());
        }
        self.sized_at = n;
        self.set_as(self.sum, Step::Rows)
    }

    /// What the rows held hold, summed as [`Charge::rows`] sized them: `0`
    /// with no meter, which sizes nothing.
    pub(crate) fn sized_bytes(&self) -> u64 {
        self.sum
    }

    /// Hold one row more, of a place whose rows come and go one at a time: a
    /// top-k's heap (ledgers L-2404, L-2408). `row` sizes it once, as it
    /// comes in, and what it was charged at is returned for the place to
    /// keep with the row and hand to [`Charge::let_go`], or to
    /// [`Charge::replaced`], as it leaves. Nothing is sized where no meter
    /// counts. The meter moves as [`Charge::rows`] moves it: each time the
    /// rows kept have doubled, or grown by 4,096, since it last moved, or
    /// what they hold has moved by [`CHARGE_STEP_BYTES`].
    ///
    /// A shared value the row holds at its top level (a list, a path, a
    /// vector or a matrix behind an `Arc` another holder shares as it is
    /// sized) is charged with the first kept row holding it, whole, once, and
    /// given back with the last: a list carried into every row is the rows'
    /// once, whichever row met it first and whichever leaves first. An
    /// address is the charge's only while a kept row keeps its value alive,
    /// so no later value at a freed address is taken for one met, and the
    /// addresses are at most the kept rows' shared values. A value the row
    /// names twice counts once in it. Not exact, on the safe side of a meter:
    /// a value nested in two different shared values is counted in each, and
    /// a value a row held alone as it was sized is that row's own, charged
    /// again in full by a later row sharing it.
    ///
    /// A shared value a kept row holds already is not sized again: the row
    /// is charged nothing for it, and the figure it was charged at stands, as
    /// a value behind an `Arc` is not changed while a kept row holds it.
    /// Sized again for each row, a metered top-k whose every row displaced
    /// another and carried one list of a hundred entries was 401 ms slower
    /// in its p50 over a million rows than one sizing it once.
    ///
    /// An error refuses the statement, and the charge is not used after it:
    /// the row refused is counted in it already, its shared values held by
    /// address, so a place that went on with the charge would hold an
    /// address no kept row keeps alive. Every caller hands the error up and
    /// drops the charge.
    pub(crate) fn keep(&mut self, row: impl FnOnce() -> u64) -> Result<Kept, RunError> {
        if self.meter.is_none() {
            return Ok(Kept::default());
        }
        debug_assert_eq!(self.seen, 0, "a charge keeping rows one at a time counts none by `rows`");
        let k = self.keeping.get_or_insert_with(Box::default);
        let bytes = sizing_kept(&mut k.held_shared, &mut k.top, row);
        let mut shared = 0u64;
        for &(addr, b) in &k.top {
            shared = shared.saturating_add(b);
            let held = k.held_shared.entry(addr).or_insert((0, b));
            if held.0 == 0 {
                self.sum = self.sum.saturating_add(held.1);
            }
            held.0 = held.0.saturating_add(1);
        }
        let own = bytes.saturating_sub(shared);
        self.sum = self.sum.saturating_add(own);
        self.own_sum = self.own_sum.saturating_add(own);
        k.kept += 1;
        let kept = Kept {
            own,
            shared: match k.top.as_slice() {
                [] => KeptShared::None,
                [(addr, _)] => KeptShared::One(*addr),
                more => KeptShared::Many(more.iter().map(|&(addr, _)| addr).collect()),
            },
        };
        let n = k.kept;
        let due = n < self.sized_at
            || n >= self.sized_at.saturating_mul(2).max(1)
            || n >= self.sized_at + 4096
            || self.sum >= self.bytes.saturating_add(CHARGE_STEP_BYTES)
            || self.sum.saturating_add(CHARGE_STEP_BYTES) <= self.bytes;
        if due {
            self.sized_at = n;
            self.set_as(self.sum, Step::Rows)?;
        }
        Ok(kept)
    }

    /// One row [`Charge::keep`] kept let go of: what it was charged at given
    /// back, and each shared value it held with the last kept row holding
    /// it. The meter moves at the next keep.
    pub(crate) fn let_go(&mut self, gone: &Kept) {
        if self.meter.is_none() {
            return;
        }
        self.sum = self.sum.saturating_sub(gone.own);
        self.own_sum = self.own_sum.saturating_sub(gone.own);
        // A metered charge's kept rows came from its keep, which made this.
        let Some(k) = self.keeping.as_mut() else {
            return;
        };
        k.kept = k.kept.saturating_sub(1);
        for &addr in gone.shared() {
            if let std::collections::btree_map::Entry::Occupied(mut held) = k.held_shared.entry(addr) {
                let (n, b) = held.get_mut();
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.sum = self.sum.saturating_sub(*b);
                    held.remove();
                    counted!("graph.a top-k's shared value was let go with its last row");
                }
            }
        }
    }

    /// One of the rows kept let go of for another, their count unchanged: a
    /// top-k whose heap is full, where a row sorting before its last takes
    /// that row's place. `gone` is what the row let go of was charged at as
    /// it came in, which the heap keeps with it, so that a displacement gives
    /// back exactly what was charged; `row` sizes the one that took its
    /// place, as [`Charge::keep`] sizes it, and what that is charged at is
    /// returned for the heap to keep with it. The row let go of is not sized
    /// again: sizing it as well, a metered top-k whose every row displaced
    /// another was 35 to 138 ms slower in its p50 over a million rows than
    /// with no charge.
    pub(crate) fn replaced(&mut self, gone: &Kept, row: impl FnOnce() -> u64) -> Result<Kept, RunError> {
        if self.meter.is_none() {
            return Ok(Kept::default());
        }
        self.let_go(gone);
        self.keep(row)
    }

    /// The shared values a charge keeping rows one at a time holds, as
    /// [`Charge::keep`] counts them.
    #[cfg(test)]
    pub(crate) fn kept_shared_values(&self) -> usize {
        self.keeping.as_ref().map_or(0, |k| k.held_shared.len())
    }
}

std::thread_local! {
    /// The shared values the charge sizing a row on this thread has counted,
    /// while it sizes ([`Counted::sizing`]).
    static COUNTED: std::cell::RefCell<Option<Counted>> = const { std::cell::RefCell::new(None) };
    /// Whether the row sizing on this thread is of a row about to be copied
    /// ([`row_bytes_shared_by_its_copies`]): a value behind an `Arc` it holds
    /// alone is sized as one its copies will share.
    static COPIED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Bytes an address [`Counted`] remembers is charged at: its place in the
/// set.
const COUNTED_ENTRY_BYTES: u64 = 32;

/// The values behind a shared `Arc` one charge has counted, by address
/// (the review of ledger L-2094), and what the sizing in progress counted
/// for those it met first.
///
/// A shared value was charged at its handle alone, and a list whose every
/// holder was a row of the statement — two rows an UNWIND made of one, a row
/// naming it twice, a projected column — was charged nothing: a statement
/// held gigabytes of them past its share uncharged. Charged at its share of
/// its holders, a row sized while the stage before it still held a handle
/// to its values was charged half of them. Charged in full where a charge
/// first meets it and never again by that charge, the rows sharing a value
/// sum to it once, whoever else holds it as they are sized.
#[derive(Debug, Default)]
pub(crate) struct Counted {
    seen: BTreeSet<usize>,
    first: u64,
}

impl Counted {
    /// What `size` counts with this set as the thread's, and of that what it
    /// counted for shared values met here first.
    fn sizing(&mut self, size: impl FnOnce() -> u64) -> (u64, u64) {
        /// Puts the set back where it was taken from, and the thread's
        /// sizing as it was, however `size` ends.
        struct Back<'a> {
            into: &'a mut Counted,
            was: Option<Counted>,
        }
        impl Drop for Back<'_> {
            fn drop(&mut self) {
                if let Some(c) = COUNTED.with(|c| c.replace(self.was.take())) {
                    *self.into = c;
                }
            }
        }
        let mut mine = std::mem::take(self);
        mine.first = 0;
        let was = COUNTED.with(|c| c.replace(Some(mine)));
        let back = Back { into: self, was };
        let bytes = size();
        drop(back);
        (bytes, self.first)
    }
}

std::thread_local! {
    /// The sizing of a row a charge keeps one at a time, while it sizes
    /// ([`sizing_kept`]).
    static KEPT: std::cell::RefCell<Option<KeptSizing>> = const { std::cell::RefCell::new(None) };
}

/// What the sizing of one kept row has met of the shared values it holds
/// ([`Charge::keep`], ledger L-2408), and the charge's held values, lent to
/// it while it sizes. A row holding its values alone sizes as it did.
struct KeptSizing {
    /// How deep in a shared value the sizing is: 0 at the row's top level.
    depth: u32,
    /// The shared values at the row's top level, each with what it holds:
    /// the charge's buffer, emptied.
    top: Vec<(usize, u64)>,
    /// The shared values met so far inside the top-level one being sized.
    inside: BTreeSet<usize>,
    /// The shared values the charge's kept rows hold, by address
    /// ([`Charge::keep`]): one met here is not sized again.
    held: BTreeMap<usize, (u32, u64)>,
}

/// Where a shared value a kept row's sizing meets stands ([`shared_bytes`]).
enum KeptAt {
    /// At the row's top level, met first in it.
    Top,
    /// At the row's top level, met first in it and held by a kept row: what
    /// it was charged at.
    Held(u64),
    /// Inside a top-level shared value, met first in that.
    Inside,
    /// Met before, in the row's top level or in the value it is inside.
    Again,
}

/// What `size` counts as one kept row's sizing ([`Charge::keep`]), with the
/// charge's `held` values lent to it, and in `top` the shared values at the
/// row's top level, each with what it holds.
fn sizing_kept(held: &mut BTreeMap<usize, (u32, u64)>, top: &mut Vec<(usize, u64)>, size: impl FnOnce() -> u64) -> u64 {
    /// Puts the thread's kept sizing back as it was, and the held values and
    /// the buffer back in the charge, however `size` ends.
    struct Back<'a> {
        held: &'a mut BTreeMap<usize, (u32, u64)>,
        top: &'a mut Vec<(usize, u64)>,
        was: Option<KeptSizing>,
    }
    impl Drop for Back<'_> {
        fn drop(&mut self) {
            if let Some(mine) = KEPT.with(|k| k.replace(self.was.take())) {
                *self.held = mine.held;
                *self.top = mine.top;
            }
        }
    }
    top.clear();
    let mine = KeptSizing {
        depth: 0,
        top: std::mem::take(top),
        inside: BTreeSet::new(),
        held: std::mem::take(held),
    };
    let was = KEPT.with(|k| k.replace(Some(mine)));
    let back = Back { held, top, was };
    let bytes = size();
    drop(back);
    bytes
}

/// What a value behind a shared `Arc` at `addr`, of `bytes` held by
/// `holders`, counts for where it is sized: in full where the charge sizing
/// meets it first ([`Counted`]), nothing where it met it before, and its
/// share of its holders where no charge is sizing. In a kept row's sizing
/// ([`sizing_kept`]): at the row's top level in full with what it holds,
/// recorded for the charge to hold by address, and once however often the
/// row names it, at what it was charged at, unsized, where a kept row holds
/// it already; inside such a value in full, once in it.
///
/// The walk that sizes a value is in this frame once a shared level, and the
/// statement's stack budget (`engram_cypher`'s `stack` module) weighs a
/// value's levels by an unoptimised build's frames, in which every local is a
/// slot of its own for the whole call. So the frame holds what calls `bytes`
/// and nothing else: what a sizing records before and after it is in
/// functions of their own ([`kept_at`], [`kept_sized`], [`counted_first`],
/// [`counted_sized`]), whose slots leave with them (ledger L-2408).
fn shared_bytes(addr: usize, holders: usize, bytes: impl FnOnce() -> u64) -> u64 {
    if holders <= 1 && !COPIED.with(std::cell::Cell::get) {
        return bytes();
    }
    match kept_at(addr) {
        Some(KeptAt::Again) => 0,
        Some(KeptAt::Held(b)) => b,
        Some(at) => kept_sized(addr, at, bytes()),
        None => match counted_first(addr) {
            None => bytes() / holders as u64,
            Some(None) => 0,
            Some(Some(before)) => counted_sized(before, bytes()),
        },
    }
}

/// Where a kept row's sizing stands at the shared value at `addr` as it
/// meets it ([`KeptAt`]), its depth moved into the value where it is sized;
/// `None` where no kept row is being sized ([`shared_bytes`]).
fn kept_at(addr: usize) -> Option<KeptAt> {
    KEPT.with(|k| {
        k.borrow_mut().as_mut().map(|k| {
            if k.depth == 0 {
                if k.top.iter().any(|&(a, _)| a == addr) {
                    return KeptAt::Again;
                }
                // Alive while a kept row holds it, so the value this row
                // holds, and unchanged: an `Arc`'s value is not written.
                if let Some(&(_, b)) = k.held.get(&addr) {
                    k.top.push((addr, b));
                    return KeptAt::Held(b);
                }
                k.inside.clear();
                k.depth = 1;
                KeptAt::Top
            } else if k.inside.insert(addr) {
                k.depth += 1;
                KeptAt::Inside
            } else {
                KeptAt::Again
            }
        })
    })
}

/// What a shared value a kept row's sizing met first counts, `b` being what
/// it holds, its depth moved back out of it: at the row's top level with its
/// entry, and recorded for the charge to hold by address ([`shared_bytes`]).
fn kept_sized(addr: usize, at: KeptAt, b: u64) -> u64 {
    let top = matches!(at, KeptAt::Top);
    let b = if top { b.saturating_add(COUNTED_ENTRY_BYTES) } else { b };
    KEPT.with(|k| {
        if let Some(k) = k.borrow_mut().as_mut() {
            k.depth -= 1;
            if top {
                k.top.push((addr, b));
            }
        }
    });
    b
}

/// Whether the charge sizing on this thread meets the shared value at `addr`
/// first, and if so what it had counted for values met first until then;
/// `None` where no charge is sizing ([`shared_bytes`], [`Counted`]).
fn counted_first(addr: usize) -> Option<Option<u64>> {
    COUNTED.with(|c| c.borrow_mut().as_mut().map(|c| c.seen.insert(addr).then_some(c.first)))
}

/// What a shared value the charge sizing met first counts, `b` being what it
/// holds and `before` what was counted for values met first before it: its
/// entry added, and what it counts beyond the values inside it added to that
/// count ([`shared_bytes`]).
fn counted_sized(before: u64, b: u64) -> u64 {
    let b = b.saturating_add(COUNTED_ENTRY_BYTES);
    COUNTED.with(|c| {
        if let Some(c) = c.borrow_mut().as_mut() {
            // What the values inside it met first added already.
            let inside = c.first.saturating_sub(before);
            c.first = c.first.saturating_add(b.saturating_sub(inside));
        }
    });
    b
}

/// A charge's refusal, for a place whose errors are the graph's: past the
/// statement's share as [`crate::GraphError::StatementMemory`], which a run
/// answers as [`RunError::StatementMemory`]; stopped or cancelled as
/// [`crate::GraphError::Cancelled`].
pub(crate) fn graph_err(e: RunError) -> crate::GraphError {
    match e {
        RunError::StatementMemory { held_mb } => crate::GraphError::StatementMemory { held_mb },
        RunError::Graph(g) => g,
        _ => crate::GraphError::Cancelled,
    }
}

std::thread_local! {
    /// What the evaluation running on this thread holds in the lists it
    /// builds, charged to the statement's meter ([`list_meter`]).
    static LISTS: std::cell::RefCell<Option<Charge>> = const { std::cell::RefCell::new(None) };
    /// What it copied into the maps and lists it holds ([`copy_meter`]).
    static COPIES: std::cell::RefCell<Option<Charge>> = const { std::cell::RefCell::new(None) };
}

/// The bytes a list value is counted at: its place in its list. A string is
/// told as one value per 64 bytes of it, which this counts at about what it
/// holds.
const LIST_VALUE_BYTES: u64 = std::mem::size_of::<engram_cypher::Value>() as u64;

/// The bytes evaluations make between two tellings of the meter by what keeps
/// their values ([`Made`]): under it nothing is worth a meter's atomics.
const MADE_FROM: usize = 256 * 1024;

/// What the items of a projection made, on the statement's meter for as long
/// as this lives. An evaluation gives back what it was charged as it ends. A
/// row that streams through a WITH is sized nowhere else, so a value each WITH
/// made larger than the last was held uncounted; and a projection that makes
/// all its rows before a clause takes them had none of them sized until then,
/// so a list a row, each far under the share, stood past it many times over.
///
/// Only what an evaluation MADE: a value passed through is the rows' that
/// brought it, which are charged where they came from.
#[derive(Default)]
pub(crate) struct Made {
    bytes: u64,
    /// Of `bytes`, what the meter was told.
    told: u64,
    /// Boxed: the walk that holds this is on the stack once a clause.
    charge: Option<Box<Charge>>,
}

impl Made {
    /// `evaluate`, and what its value holds of its own kept charged: the meter
    /// told at every [`MADE_FROM`] bytes, so what is untold is under that.
    pub(crate) fn keep<T>(&mut self, evaluate: impl FnOnce() -> Result<T, RunError>) -> Result<T, RunError> {
        let _ = engram_cypher::take_evaluation_made();
        let out = evaluate()?;
        let made = engram_cypher::take_evaluation_made();
        self.bytes = self.bytes.saturating_add(made as u64);
        if self.bytes - self.told >= MADE_FROM as u64 {
            self.told = self.bytes;
            self.charge.get_or_insert_with(|| Box::new(Charge::new())).set(self.bytes)?;
        }
        Ok(out)
    }
}

/// What `engram_cypher` tells of the list values the evaluation running on
/// this thread holds — `range()`, comprehensions, concatenations, a list a
/// function returns new — at each doubling past 4,096 of them, and 0 once
/// it ends (`engram_cypher::set_list_meter`): charged to the statement's
/// meter, and refused past its share before `range()` builds what it was
/// told. A list one evaluation builds and drops is counted while it is
/// held, as the evaluator's own allowance counts it; one kept in a row is
/// counted again by that row's checkpoint. No meter on the thread, nothing.
fn list_meter(values: usize) -> Result<(), engram_cypher::EvalError> {
    let bytes = (values as u64).saturating_mul(LIST_VALUE_BYTES);
    evaluation_holds(&LISTS, bytes)
}

/// The bytes the evaluation running on this thread copied into the maps and
/// lists it holds (`engram_cypher::set_copy_meter`, ledger L-2762), charged
/// as its lists are ([`list_meter`]), beside them.
fn copy_meter(bytes: usize) -> Result<(), engram_cypher::EvalError> {
    evaluation_holds(&COPIES, bytes as u64)
}

/// `bytes` in all of the evaluation running on this thread, held in `on`.
fn evaluation_holds(
    on: &'static std::thread::LocalKey<std::cell::RefCell<Option<Charge>>>,
    bytes: u64,
) -> Result<(), engram_cypher::EvalError> {
    on.with(|l| {
        let mut l = l.borrow_mut();
        if bytes == 0 {
            *l = None;
            return Ok(());
        }
        let current = current();
        // A charge left from another statement's evaluation on this thread
        // is given back, and this one charged to its own statement.
        let stale = l
            .as_ref()
            .is_some_and(|c| !c.meter.as_ref().zip(current.as_ref()).is_some_and(|(a, b)| Arc::ptr_eq(a, b)));
        if stale {
            *l = None;
        }
        if current.is_none() {
            return Ok(());
        }
        let charge = l.get_or_insert_with(Charge::new);
        charge.set_as(bytes, Step::List).map_err(|e| match e {
            RunError::StatementMemory { held_mb } => {
                counted!("graph.a list an expression built past its statement's share was refused");
                engram_cypher::EvalError::StatementMemory { held_mb }
            }
            _ => engram_cypher::EvalError::Cancelled,
        })
    })
}

/// A list's growth from a capacity of `old` values to `new`, told by
/// `engram_cypher` (ledger L-2622): held on the statement running on this
/// thread by size ([`Holder::grew`]), and refused past its share before the
/// list grows. The evaluator tells the copy as an advance itself, first, so
/// the guard here is let go of at once. No meter on the thread, nothing.
fn list_grew(old: usize, new: usize) -> Result<(), engram_cypher::EvalError> {
    let Some(m) = current() else {
        return Ok(());
    };
    let bytes = |values: usize| (values as u64).saturating_mul(LIST_VALUE_BYTES);
    drop(m.grew(bytes(old), bytes(new)));
    m.check().map_err(|e| match e {
        RunError::StatementMemory { held_mb } => engram_cypher::EvalError::StatementMemory { held_mb },
        _ => engram_cypher::EvalError::Cancelled,
    })
}

/// What the statement running on this thread was charged for in advance and
/// has not made yet, moved by `delta` values by one of `engram_cypher`'s
/// builders, its own difference (ledger L-2622): whether it was counted. No
/// meter on the thread, nothing, and the builder holds nothing told.
fn list_advance(delta: isize) -> bool {
    let Some(m) = current() else {
        return false;
    };
    m.move_advance((delta as i64).saturating_mul(LIST_VALUE_BYTES as i64));
    true
}

/// A statement's buffered writes as its meter is charged with them
/// ([`note_buffered`]): its meter, the charge, what the transaction held at
/// the statement's first buffered write, and what was charged last.
type BufferedCharge = (Arc<Holder>, Charge, u64, u64);

std::thread_local! {
    /// What the statement running on this thread has buffered in its
    /// transaction since it began, charged to its meter ([`note_buffered`]).
    static BUFFERED: std::cell::RefCell<Option<BufferedCharge>> = const { std::cell::RefCell::new(None) };
}

/// The transaction installed on this thread holds `held` bytes of buffered
/// writes and read set now, after a write the statement running here
/// buffered (ledger L-2069): what it has grown by since the statement's first
/// buffered write is charged to the statement's meter, a mebibyte at a time,
/// and given back when the statement ends — the transaction's own holder
/// counts it from there. Its buffered writes were counted only once the
/// statement ended, so a long `UNWIND $rows AS r CREATE …` in a transaction,
/// or a serialisable autocommit write, buffered its whole write set
/// uncounted while it ran: neither its share nor the reclaim saw it.
///
/// Past the statement's share it is refused, as at a sizing — on its own
/// thread, before anything it buffered is committed — and ends at its next
/// checkpoint, answered with the share's refusal, its transaction's writes
/// never committed. No meter on the thread, nothing.
pub(crate) fn note_buffered(held: u64) {
    let Some(meter) = current() else {
        return;
    };
    BUFFERED.with(|b| {
        let mut b = b.borrow_mut();
        if !b.as_ref().is_some_and(|(m, ..)| Arc::ptr_eq(m, &meter)) {
            // The statement's first buffered write: what the transaction held
            // before it was its own, and its holder's.
            *b = Some((Arc::clone(&meter), Charge::to(Some(Arc::clone(&meter))), held, 0));
            return;
        }
        let Some((m, charge, base, charged)) = b.as_mut() else {
            return;
        };
        let grown = held.saturating_sub(*base);
        if grown < charged.saturating_add(CHARGE_STEP_BYTES) && grown >= *charged {
            return;
        }
        *charged = grown;
        if let Err(RunError::StatementMemory { .. }) = charge.set_as(grown, Step::Rows) {
            m.refuse_own();
        }
    });
}

std::thread_local! {
    /// What the per-statement memos this thread holds hold — an EXISTS
    /// body's first-hop memo ([`note_memo`]) — charged to the meter of the
    /// statement this thread runs, or runs part of.
    static MEMOS: std::cell::RefCell<Option<Charge>> = const { std::cell::RefCell::new(None) };
}

/// The bytes one entry of a per-statement memo is charged at: its key of a
/// body's address and a node's id, its answer, and its place in the map.
pub(crate) const MEMO_ENTRY_BYTES: u64 = 48;

/// A per-statement memo on this thread holds `entries` entries now (ledger
/// L-2068's review): an EXISTS body's first-hop memo, one answer per
/// distinct first-hop end the statement met, which grows with the rows the
/// statement drives and was charged to no meter. Charged to the meter of the
/// statement this thread runs at each power of two of its entries and each
/// mebibyte it grows by, and refused past the statement's share as any
/// charge; given back when the statement ends, or, on a worker running parts
/// of it, when the worker's thread ends or another statement first reads
/// its memo ([`memos_of_another_statement_let_go`]). No meter, nothing.
pub(crate) fn note_memo(entries: usize) -> Result<(), RunError> {
    let Some(meter) = current() else {
        return Ok(());
    };
    MEMOS.with(|m| {
        let mut m = m.borrow_mut();
        if !m.as_ref().is_some_and(|c| c.meter.as_ref().is_some_and(|h| Arc::ptr_eq(h, &meter))) {
            *m = Some(Charge::to(Some(meter)));
        }
        let Some(charge) = m.as_mut() else {
            return Ok(());
        };
        let bytes = (entries as u64).saturating_mul(MEMO_ENTRY_BYTES);
        if entries.is_power_of_two() || bytes >= charge.bytes.saturating_add(CHARGE_STEP_BYTES) || bytes < charge.bytes
        {
            charge.set(bytes)?;
        }
        Ok(())
    })
}

/// Let go of this thread's memos, and give back what they were charged, when
/// they were kept for another statement than the one this thread runs now,
/// or runs part of: asked before a memo is read (the re-review of ledger
/// L-2068). A worker runs no statement of its own whose start would clear
/// them, and keeps them across its parts of one statement; a memo keyed by a
/// statement's own addresses must never answer another's. With no meter on
/// either side, no statement is told apart, and the memos stay as the
/// statement's own thread keeps them, cleared at its statements' ends.
pub(crate) fn memos_of_another_statement_let_go() {
    let theirs = MEMOS.with(|m| {
        let mut m = m.borrow_mut();
        let Some(kept_for) = m.as_ref().and_then(|c| c.meter.as_ref()) else {
            return false;
        };
        let ours = METER.with(|cur| cur.borrow().as_ref().is_some_and(|h| Arc::ptr_eq(h, kept_for)));
        if ours {
            return false;
        }
        // Dropped, the charge gives its bytes back to the meter it was on.
        *m = None;
        true
    });
    if theirs {
        crate::interp::let_go_of_statement_memos();
    }
}

/// A derived build's reservation, added to the figure of the statement whose
/// thread runs it when the reclaim chooses whom to stop
/// ([`HolderLook::building`]), and given back with the reservation. Builds
/// stay the build budget's — the memory line names them as "building", and
/// a statement's share does not count them: a membership rebuild has no
/// fallback, and refused for the statement's share it would refuse the
/// statement for what it needs to read at all. A build on a thread running
/// no metered statement — the warm, the restore, maintenance — is no
/// statement's.
#[derive(Debug, Default)]
pub(crate) struct BuildShare(Option<(Arc<Holder>, u64)>);

impl BuildShare {
    /// `bytes` reserved by a build on this thread: the statement's, if it
    /// runs one.
    pub(crate) fn of_current(bytes: u64) -> BuildShare {
        match current() {
            Some(h) if h.kind == HolderKind::Statement => {
                h.building.fetch_add(bytes, AcqRel);
                BuildShare(Some((h, bytes)))
            }
            _ => BuildShare(None),
        }
    }

    /// The build reserved `bytes` more.
    pub(crate) fn grow(&mut self, bytes: u64) {
        if let Some((h, held)) = &mut self.0 {
            h.building.fetch_add(bytes, AcqRel);
            *held = held.saturating_add(bytes);
        }
    }
}

impl Drop for BuildShare {
    fn drop(&mut self) {
        if let Some((h, held)) = &self.0 {
            let _ = h.building.fetch_update(AcqRel, Acquire, |b| Some(b.saturating_sub(*held)));
        }
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        if let Some(m) = &self.meter {
            m.shrink(self.bytes);
        }
    }
}

/// The bytes one row holds: its bindings' layout and what their values hold
/// on the heap, a shared value as [`owned_heap_bytes`] counts it.
pub(crate) fn row_bytes(row: &crate::interp::Row) -> u64 {
    let entry = std::mem::size_of::<(String, engram_cypher::Value)>() as u64;
    row.iter().fold(std::mem::size_of::<crate::interp::Row>() as u64, |bytes, (k, v)| {
        bytes.saturating_add(entry).saturating_add(k.capacity() as u64).saturating_add(owned_heap_bytes(v))
    })
}

/// [`row_bytes`] for a row about to be copied into many, as an `UNWIND`
/// copies its row into one for each item (ledger L-2126): a value behind an
/// `Arc` the row holds alone is counted as shared, once for the charge sizing
/// it, since each copy holds the same value; a value the row owns is counted
/// as each copy's. Sized while the row held it alone, the list `WITH
/// collect(n) AS emails UNWIND range(0, size(emails) - 1) AS idx` unwinds
/// beside was charged once for every item: 223 MB for 600 rows sharing one
/// list of a third of a megabyte.
pub(crate) fn row_bytes_shared_by_its_copies(row: &crate::interp::Row) -> u64 {
    /// Puts the flag back however the sizing ends.
    struct Back(bool);
    impl Drop for Back {
        fn drop(&mut self) {
            COPIED.with(|c| c.set(self.0));
        }
    }
    let _back = Back(COPIED.with(|c| c.replace(true)));
    row_bytes(row)
}

/// The bytes the rows a clause leaves for the next hold, each row at what it
/// holds ([`row_bytes`]).
pub(crate) fn rows_bytes(rows: &[crate::interp::Row]) -> u64 {
    // A value the rows share counted once among them ([`Counted`]).
    Counted::default().sizing(|| rows.iter().map(row_bytes).fold(0u64, u64::saturating_add)).0
}

/// The bytes a value holds, inline and on the heap, a shared value as
/// [`owned_heap_bytes`] counts it.
pub(crate) fn value_bytes(v: &engram_cypher::Value) -> u64 {
    (std::mem::size_of::<engram_cypher::Value>() as u64).saturating_add(owned_heap_bytes(v))
}

/// Items of a list sized one by one; a longer list is sized by as many of
/// its items, evenly spaced, and counted at their mean.
const LIST_ITEMS_SIZED: usize = 256;

/// What `v` holds on the heap, a value behind an `Arc` it shares — a list,
/// a path, a vector, a matrix, a sparse vector — as [`shared_bytes`] counts
/// it: once in all for the charge sizing it, or its share of its holders
/// where none is (ledger L-2094 and its review).
///
/// Counted whole wherever it was met, the value a statement read from the
/// property-column cache was charged once a row, as if each row owned a
/// copy. Counted at its handle alone, a list whose every holder was a row of
/// the statement was charged nothing. A long list is sized by
/// [`LIST_ITEMS_SIZED`] of its items: a clause's rows are sized whenever it
/// leaves them, and a list carried through a statement's clauses is sized
/// at each.
pub(crate) fn owned_heap_bytes(v: &engram_cypher::Value) -> u64 {
    use engram_cypher::Value;
    let inline = std::mem::size_of::<Value>() as u64;
    let entry = std::mem::size_of::<(String, Value)>() as u64;
    let addr = |p: *const ()| p as usize;
    match v {
        Value::List(items) | Value::Path(items) => {
            shared_bytes(addr(Arc::as_ptr(items).cast()), Arc::strong_count(items), || list_bytes(items))
        }
        Value::Vector(x) => shared_bytes(addr(Arc::as_ptr(x).cast()), Arc::strong_count(x), || v.heap_bytes() as u64),
        Value::Matrix(x) => shared_bytes(addr(Arc::as_ptr(x).cast()), Arc::strong_count(x), || v.heap_bytes() as u64),
        Value::Sparse(x) => shared_bytes(addr(Arc::as_ptr(x).cast()), Arc::strong_count(x), || v.heap_bytes() as u64),
        Value::Map(m) => m
            .iter()
            .map(|(k, v)| (k.capacity() as u64).saturating_add(entry).saturating_add(owned_heap_bytes(v)))
            .sum(),
        Value::Node { labels, props, .. } => labels
            .iter()
            .map(|l| (l.capacity() + std::mem::size_of::<String>()) as u64)
            .sum::<u64>()
            .saturating_add(
                props
                    .iter()
                    .map(|(k, v)| (k.capacity() as u64).saturating_add(entry).saturating_add(owned_heap_bytes(v)))
                    .sum::<u64>(),
            ),
        Value::Rel { rel_type, props, .. } => (rel_type.capacity() as u64).saturating_add(
            props
                .iter()
                .map(|(k, v)| (k.capacity() as u64).saturating_add(entry).saturating_add(owned_heap_bytes(v)))
                .sum::<u64>(),
        ),
        Value::Peer { value, .. } => inline.saturating_add(owned_heap_bytes(value)),
        other => other.heap_bytes() as u64,
    }
}

/// What a list's items hold, inline and on the heap, whoever else holds the
/// list: a list of [`LIST_ITEMS_SIZED`] items or fewer sized item by item, a
/// longer one by as many of its items, evenly spaced, and counted at their
/// mean.
pub(crate) fn list_bytes(items: &[engram_cypher::Value]) -> u64 {
    let inline = std::mem::size_of::<engram_cypher::Value>() as u64;
    let n = items.len();
    let held = if n <= LIST_ITEMS_SIZED {
        items.iter().map(owned_heap_bytes).fold(0u64, u64::saturating_add)
    } else {
        let sized = (0..LIST_ITEMS_SIZED)
            .map(|i| owned_heap_bytes(&items[i * n / LIST_ITEMS_SIZED]))
            .fold(0u64, u64::saturating_add);
        u64::try_from(u128::from(sized) * n as u128 / LIST_ITEMS_SIZED as u128).unwrap_or(u64::MAX)
    };
    (n as u64).saturating_mul(inline).saturating_add(held)
}

/// The list an UNWIND iterates, charged to its statement's meter for as long
/// as the operator holds it, given back when the charge is dropped (ledger
/// L-2070): the evaluation that built it gave its lists back when it ended,
/// and the operator keeps the list for its whole life, so a large `range()`
/// was seen while it was built and counted nowhere while it was iterated.
/// Refused past the statement's share, as any charge. No meter, nothing; and
/// nothing for a list of fewer than [`HELD_LIST_ITEMS`] items, which an
/// UNWIND of each row's own short list meets once a row.
pub(crate) fn hold_list(items: &[engram_cypher::Value]) -> Result<Charge, RunError> {
    if items.len() < HELD_LIST_ITEMS {
        return Ok(Charge::none());
    }
    let mut held = Charge::new();
    if held.counting() {
        held.set(list_bytes(items))?;
    }
    Ok(held)
}

/// The fewest items of a list an UNWIND iterates that its statement's meter
/// is charged with while it iterates them ([`hold_list`]): 1,024, under which
/// a list holds a few dozen kilobytes but for its values' own heaps, which
/// the rows they are copied into are charged with.
const HELD_LIST_ITEMS: usize = 1024;

/// The bytes a projected row of values holds.
pub(crate) fn values_bytes(vs: &[engram_cypher::Value]) -> u64 {
    (std::mem::size_of::<Vec<engram_cypher::Value>>() as u64).saturating_add(vs.iter().map(value_bytes).sum::<u64>())
}

/// The morsel executor, handing each worker the statement's meter, as
/// [`crate::cancel::CarryCancel`] hands it the statement's flag: what a
/// worker materialises is the statement's.
pub(crate) struct CarryMeter {
    pub(crate) inner: Arc<dyn crate::ScopedExec>,
    pub(crate) meter: Arc<Holder>,
    /// The give-up of the read that handed the parts out, if it gives up at
    /// its share ([`give_up_at_share`]): a part a worker reads is that read's.
    pub(crate) giving_up: Option<Arc<GivingUp>>,
}

impl crate::ScopedExec for CarryMeter {
    fn width(&self) -> usize {
        self.inner.width()
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let (meter, giving_up) = (&self.meter, &self.giving_up);
        self.inner
            .for_each(n, &|i| with_meter(Some(Arc::clone(meter)), || with_giving_up(giving_up.clone(), || f(i))));
    }
}

/// A statement's write is about to be handed to the store's commit: its
/// meter moves `Running → Committing`, so no stop takes it from here, or
/// the statement is refused here, nothing committed, if a stop took it
/// first. Given back to `Running` when dropped, unless what it committed
/// took effect ([`took_effect`]): a refused commit, or a conflict's re-run,
/// can still be stopped.
pub(crate) fn commit_gate() -> Result<CommitGate, crate::GraphError> {
    let Some(m) = current() else {
        return Ok(CommitGate(None));
    };
    match m.state.compare_exchange(RUNNING, COMMITTING, AcqRel, Acquire) {
        Ok(_) => Ok(CommitGate(Some(m))),
        // An invariant's guard, reached by no path today and so neither
        // counted nor swept (ledger L-2073): a statement a stop can take —
        // or the reclaim line refuse — is one in a transaction, or one that
        // only reads, and neither commits inside its run; a serialisable
        // autocommit write commits once its run has ended, and its run ends
        // refused if a stop took it (`finish`). Kept, not removed: were a
        // statement that commits inside its run ever made stoppable, a stop
        // racing its commit must still commit nothing.
        Err(s) if is_stopped(s) => Err(crate::GraphError::Cancelled),
        // Committing already (a commit inside a commit), took effect, or
        // ended: nothing to move.
        Err(_) => Ok(CommitGate(None)),
    }
}

/// A statement's hold on `Committing` ([`commit_gate`]).
#[must_use]
pub(crate) struct CommitGate(Option<Arc<Holder>>);

impl Drop for CommitGate {
    fn drop(&mut self) {
        if let Some(m) = &self.0 {
            let _ = m.state.compare_exchange(COMMITTING, RUNNING, AcqRel, Acquire);
        }
    }
}

/// A write of the statement this thread runs took effect: its meter is
/// never stopped from here.
pub(crate) fn took_effect() {
    if let Some(m) = METER.with(|m| m.borrow().clone()) {
        let _ = m.state.fetch_update(AcqRel, Acquire, |s| (!is_stopped(s) && s != ENDED).then_some(TOOK_EFFECT));
    }
}

/// A result held for its client until its stream ends ([`hold_result`]):
/// counted while it is held, given back when dropped.
#[derive(Debug)]
pub struct ResultCharge(Option<Arc<Holder>>);

impl ResultCharge {
    /// A result counted nowhere: no ceiling is governed.
    #[must_use]
    pub fn none() -> ResultCharge {
        ResultCharge(None)
    }

    /// Whether it counts anything: a ceiling is governed. A result counted
    /// nowhere is never dropped, and needs no hook.
    #[must_use]
    pub fn counted(&self) -> bool {
        self.0.is_some()
    }

    /// Run `hook` once a stop drops it: what releases its rows at once, so
    /// the memory goes with the stop and not at its next read. `true` from
    /// it says nothing of them is held any more, and the bytes it was
    /// counted at are given back with the stop; `false` (a read holds them
    /// as it is dropped) keeps them counted until that read, as it ends,
    /// releases them and gives the charge back through the rows' own
    /// [`ResultRelease`]. Nothing is kept, nor boxed, for a result counted
    /// nowhere.
    pub fn on_drop(&self, hook: impl FnOnce() -> bool + Send + 'static) {
        if let Some(h) = &self.0 {
            *h.on_stop.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(hook));
        }
    }

    /// Keep it from being dropped while the transaction its statement ran
    /// in commits: a stop is a compare-and-swap from `RUNNING` alone, and
    /// this moves it to `COMMITTING`. `false` when a stop dropped it first:
    /// its next read would be told to run again, and so its transaction
    /// must not commit. Then [`ResultCharge::took_effect`] once the commit
    /// published, or [`ResultCharge::commit_refused`] if it did not.
    #[must_use]
    pub fn hold_for_commit(&self) -> bool {
        self.0.as_ref().is_none_or(|h| {
            !matches!(h.state.compare_exchange(RUNNING, COMMITTING, AcqRel, Acquire), Err(s) if is_stopped(s))
        })
    }

    /// What its transaction wrote took effect: never dropped from here, as
    /// a result whose own statement took effect is not ([`hold_result`]).
    pub fn took_effect(&self) {
        if let Some(h) = &self.0 {
            let _ = h.state.fetch_update(AcqRel, Acquire, |s| (s == RUNNING || s == COMMITTING).then_some(TOOK_EFFECT));
        }
    }

    /// Its transaction's commit was refused, and nothing it wrote took
    /// effect: droppable again.
    pub fn commit_refused(&self) {
        if let Some(h) = &self.0 {
            let _ = h.state.compare_exchange(COMMITTING, RUNNING, AcqRel, Acquire);
        }
    }

    /// Whether the server dropped it to relieve its memory: its next read
    /// is answered with [`RunError::StoppedForMemory`], and its rows go.
    #[must_use]
    pub fn dropped(&self) -> bool {
        self.0.as_ref().is_some_and(|h| h.stopped())
    }

    /// What it held when it was dropped, in bytes.
    #[must_use]
    pub fn dropped_held(&self) -> u64 {
        self.0.as_ref().map_or(0, |h| h.stopped_held())
    }

    /// Its client read rows that held `bytes` of what it was counted at, and
    /// they were freed: what is left is counted, and no more (ledger
    /// L-2056's review). Counted whole until its stream ended, a result a
    /// driver pulls a thousand records at a time stood in the pool, on the
    /// memory line and in the choice of the realm holding most at what it
    /// held before its first read, and could be dropped as the largest
    /// holder when little of it was left.
    pub fn give_back(&self, bytes: u64) {
        if let Some(h) = &self.0 {
            h.shrink(bytes);
        }
    }

    /// What the result's rows tell once they go for a reason of their own
    /// — its session's credential expired, its sessions were revoked
    /// ([`ResultRelease::released`]) — or for memory: kept beside the rows,
    /// so whatever releases them gives the charge back with them.
    #[must_use]
    pub fn release_handle(&self) -> ResultRelease {
        ResultRelease(self.0.as_ref().map(Arc::downgrade))
    }
}

/// A held result's charge, as its rows hold it ([`ResultCharge::release_handle`]).
#[derive(Debug, Clone, Default)]
pub struct ResultRelease(Option<Weak<Holder>>);

impl ResultRelease {
    /// The result's rows were released, whatever released them: the bytes
    /// it was counted at go with them, and no stop takes it from here
    /// (ledger L-2056's review). Released by the result ledger's sweep — an
    /// expired credential or certificate, revoked sessions — its rows went
    /// and its charge stayed until its client's next message, which an idle
    /// client never sends: the pool, the realm's sum and the holders the
    /// reclaim chooses from counted it, and a stop could "drop" it, counted
    /// and said as relieving memory nothing freed, and answer its next read
    /// with a memory error in place of the session's own refusal.
    pub fn released(&self) {
        if let Some(h) = self.0.as_ref().and_then(Weak::upgrade) {
            let _ = h.state.fetch_update(AcqRel, Acquire, |s| (!is_stopped(s) && s != ENDED).then_some(ENDED));
            h.shrink(u64::MAX);
            // Nothing of it counted as leaving either: a result is never
            // refused, and a stop counts nothing as leaving.
            h.unwound();
        }
    }
}

/// An explicit transaction counted against the server's memory between its
/// statements by what its buffered writes and read set hold
/// ([`hold_transaction`], ledger L-2056's review): a holder the server's
/// memory reclaim may stop while it is idle, rolling it back.
///
/// Before this, a transaction's meter was each of its statements' while it
/// ran, and nothing between them: a session that wrote gigabytes in a
/// transaction and sent nothing more held them counted by no figure, never
/// chosen to be stopped, until its timeout ended it.
#[derive(Debug, Default)]
pub struct TxnCharge(Option<Arc<Holder>>);

impl TxnCharge {
    /// A transaction counted nowhere: no ceiling is governed, or none is open.
    #[must_use]
    pub fn none() -> TxnCharge {
        TxnCharge(None)
    }

    /// Whether it counts anything: a ceiling is governed.
    #[must_use]
    pub fn counted(&self) -> bool {
        self.0.is_some()
    }

    /// Run `hook` once a stop takes it: what rolls the transaction back at
    /// once, its buffered writes let go of, so the memory goes with the stop
    /// and not at its session's next message. `true` from it says they went,
    /// and the bytes it was counted at go with them.
    pub fn on_stop(&self, hook: impl FnOnce() -> bool + Send + 'static) {
        if let Some(h) = &self.0 {
            *h.on_stop.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(hook));
        }
    }

    /// Hold `bytes` in all: what it holds once a statement of it ended.
    pub fn set(&self, bytes: u64) {
        if let Some(h) = &self.0 {
            let now = h.held();
            if bytes >= now {
                h.grow(bytes - now);
            } else {
                h.shrink(now - bytes);
            }
        }
    }

    /// Keep it from a stop while a message of its session runs: its
    /// statement, its commit, a read of its results. `Err` with what it held
    /// when a stop rolled it back first: its session's message is answered
    /// with that, and nothing it wrote took effect.
    pub fn busy(&self) -> Result<TxnBusy, u64> {
        let Some(h) = &self.0 else {
            return Ok(TxnBusy(None));
        };
        match h.state.compare_exchange(RUNNING, COMMITTING, AcqRel, Acquire) {
            Ok(_) => Ok(TxnBusy(Some(Arc::clone(h)))),
            Err(s) if is_stopped(s) => Err(h.stopped_held()),
            Err(_) => Ok(TxnBusy(None)),
        }
    }
}

/// An open transaction's hold out of a stop's reach while a message of its
/// session runs ([`TxnCharge::busy`]): stoppable again once dropped.
#[derive(Debug)]
#[must_use]
pub struct TxnBusy(Option<Arc<Holder>>);

impl Drop for TxnBusy {
    fn drop(&mut self) {
        if let Some(h) = &self.0 {
            let _ = h.state.compare_exchange(COMMITTING, RUNNING, AcqRel, Acquire);
        }
    }
}

/// Count an explicit transaction of `graph`'s realm against the server's
/// memory between its statements, as a holder of its own ([`TxnCharge`]):
/// one a stop may roll back while it is idle, named on the server's memory
/// lines as `name` says — the connection it is open on, and when it was
/// opened (ledger L-2072). Counts nothing while no ceiling is governed.
#[must_use]
pub fn hold_transaction(graph: &crate::Graph, name: Option<Arc<StatementName>>) -> TxnCharge {
    if crate::interp::MEMORY_MAX_MB.load(Relaxed) == 0 {
        return TxnCharge(None);
    }
    let sums = graph.realm_statements().sums();
    TxnCharge(Some(Holder::named(
        HolderKind::Transaction,
        sums,
        graph.realm().0,
        0,
        (true, false),
        Arc::new(AtomicBool::new(false)),
        name,
    )))
}

/// Count `bytes` of a result held for a client of `graph`'s realm until its
/// stream ends, as a holder of its own: one the server may drop to relieve
/// its memory unless the statement that made it took effect (`droppable`
/// false), whose writes stand and whose answer is never withheld — nor,
/// once its transaction committed what it wrote, a result read in that
/// transaction ([`ResultCharge::hold_for_commit`]). Named on the server's
/// memory lines as `name` says: the statement that made it, by its
/// connection (ledger L-2072). Counts nothing while no ceiling is governed.
#[must_use]
pub fn hold_result(
    graph: &crate::Graph,
    bytes: u64,
    droppable: bool,
    name: Option<Arc<StatementName>>,
) -> ResultCharge {
    if crate::interp::MEMORY_MAX_MB.load(Relaxed) == 0 {
        return ResultCharge(None);
    }
    let sums = graph.realm_statements().sums();
    let h = Holder::named(
        HolderKind::Result,
        sums,
        graph.realm().0,
        0,
        (droppable, false),
        Arc::new(AtomicBool::new(false)),
        name,
    );
    h.grow(bytes);
    ResultCharge(Some(h))
}

/// One holder as the server's memory reclaim weighs it ([`holders`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HolderLook {
    /// Its id, which [`stop`] takes.
    pub id: u64,
    /// A statement, or a result held for its client.
    pub kind: HolderKind,
    /// Its realm.
    pub realm: u32,
    /// What it holds, in bytes.
    pub held: u64,
    /// What the derived builds its statement's threads run reserved, in
    /// bytes: the build budget's, added to its figure only when the reclaim
    /// chooses whom to stop (`BuildShare`). 0 for a result or a
    /// transaction.
    pub building: u64,
    /// Whether a stop could take it now: running, a droppable result, or a
    /// transaction idle between its statements, with nothing of it taken
    /// effect, and not a schema statement.
    pub stoppable: bool,
    /// What the adapter keyed it by for the storm rule; 0 for none.
    pub storm_key: u64,
    /// Whether a stop took it, or the reclaim line refused it: unwinding,
    /// its meter full until its thread ends, and no longer in flight
    /// (ledger L-2117).
    pub stopped: bool,
}

/// Every holder now: O(holders), asked by the server's memory reclaim once
/// a second, and only past the high-water mark with nothing left to give
/// back.
#[must_use]
pub fn holders() -> Vec<HolderLook> {
    let mut out = Vec::new();
    for shard in &REGISTRY {
        let held: Vec<Arc<Holder>> = shard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        out.extend(held.iter().map(|h| h.look()));
    }
    out
}

/// A holder as the server's memory lines name it ([`named_holders`]): how
/// the reclaim weighs it, and what its adapter named it by.
#[derive(Debug, Clone)]
pub struct NamedHolder {
    /// How the reclaim weighs it.
    pub look: HolderLook,
    /// What its adapter named it by ([`StatementName`]): a statement's, a
    /// held result's or an open transaction's; none for one its adapter did
    /// not name.
    pub name: Option<Arc<StatementName>>,
}

/// Every holder now, with what its adapter named it by: what the server
/// writes beside its memory line while memory is past the reclaim line
/// (ledger L-2072). O(holders), at the memory line's cadence.
#[must_use]
pub fn named_holders() -> Vec<NamedHolder> {
    let mut out = Vec::new();
    for shard in &REGISTRY {
        let held: Vec<Arc<Holder>> = shard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        out.extend(held.iter().map(|h| NamedHolder {
            look: h.look(),
            name: h.name.clone(),
        }));
    }
    out
}

/// What holder `id`'s adapter named it by, while it is a holder.
#[must_use]
pub fn name_of(id: u64) -> Option<Arc<StatementName>> {
    let h = REGISTRY[id as usize % SHARDS]
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .and_then(Weak::upgrade);
    h.and_then(|h| h.name.clone())
}

/// Stop holder `id` to relieve the server's memory: a statement at its next
/// checkpoint; a result held for its client at once, its rows and the bytes
/// it was counted at, and its next read is told so; a transaction idle
/// between its statements at once, rolled back, and its session's next
/// message told so. The bytes it held, or `None` when it is gone or a stop
/// cannot take it — something of it took effect, it is committing, a
/// message of its session is running, or it is a schema statement.
#[must_use]
pub fn stop(id: u64) -> Option<u64> {
    let h = REGISTRY[id as usize % SHARDS]
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .and_then(Weak::upgrade)?;
    let held = h.stop()?;
    sometimes!("graph.a holder was stopped to relieve the server's memory", true);
    Some(held)
}

/// Whether holder `id` still holds memory, its own or what a build of its
/// statement reserved: a stop waits for its victim's memory to go before it
/// takes another. A result dropped with its rows holds none from its stop,
/// though it stays a holder until its client's next message ends its
/// stream: waited on until then, it held each next stop back the whole of
/// its wait.
#[must_use]
pub fn held_still(id: u64) -> bool {
    // Upgraded under the shard's lock and let go of after it: a holder whose
    // last reference this is takes the same lock as it drops.
    let h = REGISTRY[id as usize % SHARDS]
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .and_then(Weak::upgrade);
    h.is_some_and(|h| h.weight() > 0)
}

/// Stop every statement running that a stop can take, and drop every
/// droppable result and roll back every idle transaction that holds
/// anything: the server's last step before the kernel would stop them all.
/// Each holder it stopped, named as its adapter named it, with the bytes it
/// held: the stop's lines name each statement, result and transaction it
/// stopped, by its connection (ledger L-2072).
#[must_use]
pub fn stop_running() -> Vec<(NamedHolder, u64)> {
    let mut stopped = Vec::new();
    for h in named_holders() {
        // A statement however little its meter counts: its growth is what
        // the meter may miss. A result or a transaction holding nothing
        // relieves nothing.
        if h.look.stoppable && (h.look.kind == HolderKind::Statement || h.look.held > 0) {
            if let Some(b) = stop(h.look.id) {
                stopped.push((h, b));
            }
        }
    }
    stopped
}

/// The server's memory reclaim's move at its reclaim line after the block
/// cache has given way (ledger L-2055, its place ledger L-2534's): before it
/// lets go of any structure statements read for the memory still past its
/// target, refuse the running statements holding more than their share of
/// the statement pool, the largest excess over its share first (ties to the
/// lower holder id), as a full pool's refusal at a sizing chooses (ledger
/// L-2525), until what they hold covers `need`, the bytes past the target.
/// Before the block cache gives way the line asks it with a cover
/// ([`refuse_past_their_share_if_they_cover`]).
/// Only a statement a stop may take is
/// refused — a query of a transaction, or one that only reads, with nothing
/// of it taken effect — and it is answered as the share's refusal
/// ([`RunError::StatementMemory`]), named and retryable: the share's own
/// bound, enforced at the step rather than at the statement's next sizing,
/// which a statement holding what it has gathered while it computes may not
/// reach for a while. A statement within its share of the pool a refusal is
/// ranked by is not refused here, however little room the structures leave
/// under the target: the block
/// cache and the structures give way to it first, and the high-water mark's
/// stop is what ends it. Each refused, named as its adapter named it, with
/// the bytes it held.
///
/// On a loaded server (build 1032, 16:45Z) six steps let go of undeclared
/// indexes, adjacency and the block cache to its floor before a statement's
/// own bound refused the sweep that held 3,243 MB against a share of 819 MB:
/// the structures went first and the statement past its share last. A part
/// of the room under the target, refused in its place, was always smaller
/// than the share, and with the structures past the target nothing at all:
/// every statement over the share floor was refused at 80% of the ceiling
/// with the cache still above its floor, and a refusal inside an explicit
/// transaction ends it (the post-RC 3o review). O(holders log holders), once
/// a step.
#[must_use]
pub fn refuse_past_their_share(need: u64) -> Vec<(NamedHolder, u64)> {
    refuse_past_their_share_if_they_cover(need, 0).refused
}

/// What a move of the reclaim line made ([`refuse_past_their_share_if_they_cover`],
/// [`refuse_pool_full_excess_if_they_cover`], ledger L-2625).
#[derive(Debug, Default)]
pub struct LineMove {
    /// The statements it refused, each named as its adapter named it, with
    /// the bytes it held.
    pub refused: Vec<(NamedHolder, u64)>,
    /// Where it refused none because the statements past their share held
    /// less than it was asked to cover: how many they were, and what they
    /// held together.
    pub short: Option<(usize, u64)>,
}

/// What the statements in `past` hold together, and how many they are,
/// where it is less than `cover`; `None` where it covers it, or none is past
/// its share. Each read once, here: the statements summed are the ones the
/// move then refuses from (ledger L-2625).
fn short_of(past: &[(u64, u64, Arc<Holder>)], cover: u64) -> Option<(usize, u64)> {
    let together = past.iter().map(|(_, _, h)| h.held()).fold(0u64, u64::saturating_add);
    (!past.is_empty() && together < cover).then_some((past.len(), together))
}

/// [`refuse_past_their_share`] as the reclaim line asks it before the block
/// cache, the unread structures, the imported identities and the index
/// copies no seek holds give way (ledger L-2625): no statement is refused
/// unless the statements past their share hold `cover` bytes or more
/// together — the line's caller passes all that is past the reclaim's
/// target, never less what earlier steps have yet to show fall. A refusal
/// that cannot cover it spares none of what gives way after it, which has
/// to give the rest all the same, and the statement was refused however
/// little that freed; so what costs no rebuild gives way first, and the line
/// asks again, with no cover, for what it leaves. Where they cover it, they
/// are refused as [`refuse_past_their_share`] refuses them, for `need` at
/// most.
///
/// The sum and the refusals are judged over one reading of the registry:
/// the statements summed are the statements refused from, each at what it
/// held at the sum. One that ends between the two is passed over by the
/// refusals, its memory leaving with its end; one that starts between them
/// is neither summed nor refused, and is judged at the line's next step or
/// at its own next sizing. What it refused, or where it refused none for
/// want of the cover, how many were past their share and what they held.
#[must_use]
pub fn refuse_past_their_share_if_they_cover(need: u64, cover: u64) -> LineMove {
    // Each statement's share of the pool a refusal is ranked by, the pool
    // without the block cache's room (ledger L-2534's review): the line
    // refuses what the pool without the room would refuse at these figures,
    // in its order, and no other statement.
    let pool = refusal_pool();
    if pool == 0 {
        return LineMove::default();
    }
    let mut running: Vec<Arc<Holder>> = Vec::new();
    for shard in &REGISTRY {
        let held: Vec<Arc<Holder>> = shard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        running.extend(held.into_iter().filter(|h| h.stoppable && h.refusable_now()));
    }
    let mut past: Vec<(u64, u64, Arc<Holder>)> = running
        .into_iter()
        .filter_map(|h| {
            let share = h.share_of(pool);
            let excess = h.held().saturating_sub(share);
            (excess > 0).then_some((excess, share, h))
        })
        .collect();
    past.sort_by(|a, b| b.0.cmp(&a.0).then(a.2.id.cmp(&b.2.id)));
    if let Some(short) = short_of(&past, cover) {
        return LineMove { refused: Vec::new(), short: Some(short) };
    }
    let mut refused = Vec::new();
    let mut covered = 0u64;
    for (_, share, h) in past {
        if covered >= need {
            break;
        }
        if let Some(held) = h.refuse_past_share_of(share, pool, Refusal::ReclaimLine) {
            covered = covered.saturating_add(held);
            refused.push((
                NamedHolder {
                    look: h.look(),
                    name: h.name.clone(),
                },
                held,
            ));
        }
    }
    LineMove { refused, short: None }
}

/// The server's memory reclaim's first move at its reclaim line (ledger
/// L-2534): refuse the statements a full pool's rule would refuse at a
/// sizing (ledger L-2525), before the block cache gives way. While what the
/// pool holds (`pool_held`) is past the pool ([`STATEMENT_POOL`]; the cache's
/// room in it where a test lends it), and what this move refused covers less
/// than `need`,
/// the running statement with the largest excess over its equal share of
/// the pool a refusal is ranked by ([`REFUSAL_POOL`]) is refused, ties to
/// the lower holder id, as a full pool's refusal (`StoppedBy::PoolFull`);
/// what it holds leaves the pool's reckoning as it is refused, so the next
/// is judged without it. Ranked and bounded so, it refuses only what the
/// pool without the room would refuse at the line at these figures, in its
/// order (ledger L-2534's review). Only a statement a stop may take, as at a
/// sizing; one a stop may not take is refused at its own next sizing, which
/// finds the pool full. A statement past its share within the pool is not
/// refused here: the cache and what else costs a re-read give way to it
/// first. Each refused, named as its adapter named it, with the bytes it
/// held. Nothing while no pool bounds statements. O(holders log holders),
/// once a step.
#[must_use]
pub fn refuse_pool_full_excess(need: u64) -> Vec<(NamedHolder, u64)> {
    refuse_pool_full_excess_if_they_cover(need, 0).refused
}

/// [`refuse_pool_full_excess`] as the reclaim line asks it, before the block
/// cache gives way (ledger L-2625): no statement is refused unless the
/// statements past their share of the pool a refusal is ranked by hold
/// `cover` bytes or more together, all that is past the reclaim's target
/// never less what is pending, as
/// [`refuse_past_their_share_if_they_cover`] asks; judged as it is, over the
/// statements it would refuse from. With a `cover` of 0,
/// [`refuse_pool_full_excess`].
#[must_use]
pub fn refuse_pool_full_excess_if_they_cover(need: u64, cover: u64) -> LineMove {
    let pool = STATEMENT_POOL.load(Acquire);
    if pool == 0 || need == 0 || pool_held() <= pool {
        return LineMove::default();
    }
    let judged = refusal_pool();
    let mut running: Vec<Arc<Holder>> = Vec::new();
    for shard in &REGISTRY {
        let held: Vec<Arc<Holder>> = shard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        running.extend(held.into_iter().filter(|h| h.stoppable && h.refusable_now()));
    }
    let mut past: Vec<(u64, u64, Arc<Holder>)> = running
        .into_iter()
        .filter_map(|h| {
            let share = h.share_of(judged);
            let excess = h.held().saturating_sub(share);
            (excess > 0).then_some((excess, share, h))
        })
        .collect();
    past.sort_by(|a, b| b.0.cmp(&a.0).then(a.2.id.cmp(&b.2.id)));
    if let Some(short) = short_of(&past, cover) {
        return LineMove { refused: Vec::new(), short: Some(short) };
    }
    let mut refused = Vec::new();
    let mut covered = 0u64;
    for (_, share, h) in past {
        if pool_held() <= pool || covered >= need {
            break;
        }
        if let Some(held) = h.refuse_past_share_of(share, judged, Refusal::PoolFullAtTheLine) {
            covered = covered.saturating_add(held);
            refused.push((
                NamedHolder {
                    look: h.look(),
                    name: h.name.clone(),
                },
                held,
            ));
        }
    }
    LineMove { refused, short: None }
}

/// Take what the statements in flight hold past their equal share of the
/// pool, summed ([`BORROWED_BYTES`]), and publish it: each statement neither
/// ended nor refused, at what it holds less its share, and nothing within
/// it. 0 while no pool bounds them, or they hold nothing. The server's, at
/// each of its governor's samples; O(holders).
pub fn sample_borrowed_bytes() -> u64 {
    let pool = STATEMENT_POOL.load(Acquire);
    let mut borrowed = 0u64;
    if pool != 0 && STATEMENT_BYTES.load(Acquire) != 0 {
        for shard in &REGISTRY {
            // Upgraded under the shard's lock and let go of after it.
            let held: Vec<Arc<Holder>> = shard
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .filter_map(Weak::upgrade)
                .collect();
            for h in held {
                let state = h.state.load(Acquire);
                if h.kind != HolderKind::Statement || is_stopped(state) || state == ENDED || h.refused.load(Acquire) {
                    continue;
                }
                borrowed = borrowed.saturating_add(h.held().saturating_sub(h.share_of(pool)));
            }
        }
    }
    BORROWED_BYTES.store(borrowed, Release);
    borrowed
}

/// Run `f` as a statement over `graph` on this thread, metered as a query a
/// stop may take is, with a sizer that has one place of it hold the bytes it
/// is given — as a place that grows calls `Charge::set` — and answers as
/// that sizing does: the statement refused past its share, or stopped. For
/// the tests of what a statement's sizings take from the block cache and of
/// the bound on the process's memory (ledger L-2534), which a statement
/// growing by hundreds of megabytes in under a second could not be in an
/// unoptimised build. The meter is entered only while a ceiling is governed,
/// as a statement's is. Only in a build with the `race-hooks-for-test`
/// feature: a served statement sizes only what it holds.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn with_statement_charge_for_test<R>(
    graph: &crate::Graph,
    f: impl FnOnce(&mut dyn FnMut(u64) -> Result<(), RunError>) -> R,
) -> R {
    let entered = enter(graph, true, true).expect("a statement of a kind not stormed");
    let mut charge = Charge::to(entered.meter.clone());
    let answer = f(&mut |bytes| charge.set(bytes));
    drop(charge);
    let _ = entered.finish();
    answer
}

/// Held by the one test of this binary that has a meter, from before it makes
/// one until the last is gone ([`alone`]).
#[cfg(test)]
static METERED_TESTS: Mutex<()> = Mutex::new(());

/// Whether a test holds [`METERED_TESTS`]: a meter made while none does is
/// refused (`Holder::new`), so a test that forgets it fails when it runs by
/// itself, and not now and then in another test's place.
#[cfg(test)]
static METERED_TEST_RUNS: AtomicBool = AtomicBool::new(false);

/// A test's hold of the process's figures ([`alone`]).
#[cfg(test)]
pub(crate) struct Alone {
    _held: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl Drop for Alone {
    fn drop(&mut self) {
        // Before the lock goes: a field is dropped after this.
        METERED_TEST_RUNS.store(false, Release);
    }
}

/// THE FIGURES A METER MOVES ARE THE PROCESS'S: the pool, the share's floor,
/// and the sums every statement's bytes are in. A test that sets a pool of 8
/// MiB and one of another module that holds one under a meter of its own spoil
/// each other. So every test that makes a meter, in whatever module, takes this
/// first and holds it to its end, the meters it made dropped before it.
#[cfg(test)]
#[must_use]
pub(crate) fn alone() -> Alone {
    let held = METERED_TESTS.lock().unwrap_or_else(|e| e.into_inner());
    METERED_TEST_RUNS.store(true, Release);
    Alone { _held: held }
}

/// A statement's meter of `realm` for a test of a place that charges it,
/// run under [`with_meter`]: what its peak reads back. The test holds
/// [`alone`].
#[cfg(test)]
#[track_caller]
pub(crate) fn test_meter(realm: u32) -> Arc<Holder> {
    Holder::new(HolderKind::Statement, realm_sums(realm), realm, 0, (true, true), Arc::new(AtomicBool::new(false)))
}

/// WHO HOLDS WHAT, asked by name: each meter made in a test build is noted with
/// the test whose thread made it and the line that did; when a test of the
/// process-wide figures fails, every meter that stood then, or had ended within
/// two seconds before, is printed beside the totals.
#[cfg(test)]
#[allow(clippy::disallowed_methods)] // a test build's own notes, timed by the clock: nothing replays them
mod who_holds {
    use std::collections::{BTreeMap, VecDeque};
    use std::panic::Location;
    use std::sync::{Mutex, Once, PoisonError};
    use std::time::{Duration, Instant};

    #[derive(Clone)]
    struct Maker {
        test: String,
        at: &'static Location<'static>,
        realm: u32,
        since: Instant,
    }

    static STANDING: Mutex<BTreeMap<u64, Maker>> = Mutex::new(BTreeMap::new());
    /// A meter that ended: its number, its maker, when, what it held then and
    /// the most it had held.
    type Gone = (u64, Maker, Instant, u64, u64);
    static GONE: Mutex<VecDeque<Gone>> = Mutex::new(VecDeque::new());
    static HOOK: Once = Once::new();

    #[track_caller]
    pub(super) fn made(id: u64, realm: u32) {
        HOOK.call_once(|| {
            let before = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                before(info);
                if std::thread::current().name().is_some_and(|n| n.starts_with("stmt_memory::")) {
                    say();
                }
            }));
        });
        let test = std::thread::current().name().unwrap_or("<a thread without a name>").to_string();
        let maker = Maker { test, at: Location::caller(), realm, since: Instant::now() };
        STANDING.lock().unwrap_or_else(PoisonError::into_inner).insert(id, maker);
    }

    pub(super) fn ended(id: u64, held: u64, peak: u64) {
        let maker = STANDING.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
        let Some(maker) = maker else { return };
        let mut gone = GONE.lock().unwrap_or_else(PoisonError::into_inner);
        if gone.len() == 4_096 {
            gone.pop_front();
        }
        gone.push_back((id, maker, Instant::now(), held, peak));
    }

    fn say() {
        let me = std::thread::current().name().unwrap_or_default().to_string();
        let now = Instant::now();
        let standing = STANDING.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let gone = GONE.lock().unwrap_or_else(PoisonError::into_inner).clone();
        eprintln!(
            "WHO {me}: totals statements={} results={} transactions={} leaving={} advance={}",
            super::statement_bytes(),
            super::result_bytes(),
            super::transaction_bytes(),
            super::leaving_bytes(),
            super::advance_bytes()
        );
        for (id, m) in standing {
            let h = super::REGISTRY[id as usize % super::SHARDS]
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&id)
                .and_then(std::sync::Weak::upgrade);
            let (held, peak, leaving) = h.as_ref().map_or((0, 0, 0), |h| {
                (h.held(), h.peak(), h.leaving.load(std::sync::atomic::Ordering::Acquire))
            });
            let whose = if m.test == me { "own" } else { "FOREIGN" };
            eprintln!(
                "WHO   {whose} standing held={held} peak={peak} leaving={leaving} realm={} since={}ms test={} at={}:{}",
                m.realm,
                now.duration_since(m.since).as_millis(),
                m.test,
                m.at.file(),
                m.at.line()
            );
        }
        for (_, m, when, held, peak) in gone {
            if peak > 0 && m.test != me && now.duration_since(when) < Duration::from_secs(2) {
                eprintln!(
                    "WHO   FOREIGN ended {}ms ago held={held} peak={peak} realm={} test={} at={}:{}",
                    now.duration_since(when).as_millis(),
                    m.realm,
                    m.test,
                    m.at.file(),
                    m.at.line()
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_charge_moves_its_meter_and_gives_its_bytes_back_when_dropped() {
        let _held = alone();
        let h = Holder::new(HolderKind::Statement, realm_sums(7), 7, 0, (true, true), Arc::new(AtomicBool::new(false)));
        with_meter(Some(Arc::clone(&h)), || {
            let mut c = Charge::new();
            c.set(1000).expect("no pool bounds it");
            assert_eq!(h.held(), 1000);
            c.set(400).expect("no pool bounds it");
            assert_eq!(h.held(), 400);
            assert_eq!(h.peak(), 1000, "the peak stays");
            drop(c);
            assert_eq!(h.held(), 0, "a dropped charge gives back what it held");
        });
    }

    #[test]
    fn a_stop_takes_a_running_statement_and_never_one_committing() {
        let _held = alone();
        let flag = Arc::new(AtomicBool::new(false));
        let h = Holder::new(HolderKind::Statement, realm_sums(7), 7, 0, (true, true), Arc::clone(&flag));
        with_meter(Some(Arc::clone(&h)), || {
            let gate = commit_gate().expect("running: the gate is open");
            assert!(stop(h.id).is_none(), "a statement handing its write to the commit is never stopped");
            drop(gate);
            assert!(stop(h.id).is_some(), "back to running once the commit was refused: a stop takes it");
            assert!(flag.load(Acquire), "the stop set its flag");
            assert!(matches!(commit_gate(), Err(crate::GraphError::Cancelled)), "a stopped statement commits nothing");
        });
        let h2 = Holder::new(HolderKind::Statement, realm_sums(7), 7, 0, (true, true), Arc::new(AtomicBool::new(false)));
        with_meter(Some(Arc::clone(&h2)), took_effect);
        assert!(stop(h2.id).is_none(), "a statement whose write took effect is never stopped");
        let schema = Holder::new(HolderKind::Statement, realm_sums(7), 7, 0, (false, false), Arc::new(AtomicBool::new(false)));
        assert!(stop(schema.id).is_none(), "a schema statement is never stopped");
    }

    #[test]
    fn a_statement_past_its_share_is_refused_by_its_own_figure() {
        let _held = alone();
        let floor = STATEMENT_SHARE_FLOOR.swap(MIB, Relaxed);
        let pool = STATEMENT_POOL.swap(MIB, Relaxed);
        let h = Holder::new(HolderKind::Statement, realm_sums(9), 9, 0, (true, true), Arc::new(AtomicBool::new(false)));
        let refused = with_meter(Some(Arc::clone(&h)), || {
            let mut c = Charge::new();
            c.set(MIB / 2).expect("under its share");
            c.set(3 * MIB)
        });
        STATEMENT_POOL.store(pool, Relaxed);
        STATEMENT_SHARE_FLOOR.store(floor, Relaxed);
        assert!(matches!(refused, Err(RunError::StatementMemory { held_mb: 3 })), "{refused:?}");
    }

    /// ONE REFUSED RUN, ONE REFUSAL (ledger L-2438). A parallel statement's
    /// workers size against its one meter: on a loaded server one run past its
    /// share was refused, counted and said five times, once a worker. The
    /// first sizing past the share refuses it; every other worker's sizing
    /// past the share before the refusal has ended the run is refused the
    /// same, so it stops as the first does, and is counted as refused again,
    /// not as a refusal, and as leaving nothing more than the first counted.
    #[test]
    fn a_statement_past_its_share_is_refused_once_however_many_of_its_workers_meet_it() {
        let _held = alone();
        let floor = STATEMENT_SHARE_FLOOR.swap(MIB, Relaxed);
        let pool = STATEMENT_POOL.swap(MIB, Relaxed);
        let h = Holder::new(HolderKind::Statement, realm_sums(9), 9, 0, (true, true), Arc::new(AtomicBool::new(false)));
        let ((first, others, leaving), trace) = engram_observe::with_trace(|| {
            with_meter(Some(Arc::clone(&h)), || {
                let mut a = Charge::new();
                let first = a.set(3 * MIB);
                let mut leaving = Vec::new();
                let others: Vec<Result<(), RunError>> = (0..4)
                    .map(|_| {
                        let mut b = Charge::new();
                        let r = b.set(2 * MIB);
                        leaving.push(leaving_bytes());
                        r
                    })
                    .collect();
                (first, others, leaving)
            })
        });
        STATEMENT_POOL.store(pool, Relaxed);
        STATEMENT_SHARE_FLOOR.store(floor, Relaxed);
        assert!(matches!(first, Err(RunError::StatementMemory { held_mb: 3 })), "{first:?}");
        for r in &others {
            assert!(matches!(r, Err(RunError::StatementMemory { .. })), "a later worker past the share ran on: {r:?}");
        }
        assert!(h.refused.load(Acquire), "the refusal was not marked on the statement");
        assert_eq!(
            leaving.first().copied(),
            Some(3 * MIB),
            "a later worker's sizing counted the refused statement as leaving again: {leaving:?}"
        );
        let again = trace
            .counters()
            .get("graph.a statement already refused past its share was refused again by another of its workers")
            .copied()
            .unwrap_or(0);
        assert_eq!(again, 4, "each later worker's sizing past the share was not counted once as refused again");
    }

    /// A GATHERING GIVES UP FOR ITS ROOM ONLY WHERE NO READ AROUND IT DOES
    /// (ledger L-2636): under a statement a share bounds, a gathering gives
    /// up at its share; inside a read that gives up there already, it does
    /// not, so that its refusal is that read's give-up and that read's road
    /// the statement's, as before. With no meter, nothing bounds it.
    #[test]
    fn a_gathering_gives_up_for_its_room_only_where_no_read_around_it_does() {
        let _held = alone();
        let floor = STATEMENT_SHARE_FLOOR.swap(MIB, Relaxed);
        let pool = STATEMENT_POOL.swap(MIB, Relaxed);
        let h = Holder::new(HolderKind::Statement, realm_sums(9), 9, 0, (true, true), Arc::new(AtomicBool::new(false)));
        let (alone, inside) = with_meter(Some(Arc::clone(&h)), || {
            let alone = gives_up_for_its_room();
            let (inside, _) = give_up_at_share(gives_up_for_its_room);
            (alone, inside)
        });
        let unmetered = gives_up_for_its_room();
        STATEMENT_POOL.store(pool, Relaxed);
        STATEMENT_SHARE_FLOOR.store(floor, Relaxed);
        assert!(alone, "a gathering under a statement a share bounds does not give up for its room");
        assert!(!inside, "a gathering inside a read that gives up at its share gives up itself");
        assert!(!unmetered, "a gathering no share bounds gives up for its room");
    }

    /// A GATHERING NOTED AS GIVEN UP DECLINES ONE AS LARGE, NOT ONE THAT FITS
    /// (ledger L-2636): under a share of 1 MiB, a gathering of `A`'s `p`
    /// over 1,000 members noted as given up having reached 1 MiB declines
    /// another of `p`, or of `p` and `q`, over as many members or more; not
    /// one over 100, which by that measure reaches a tenth of the room, nor
    /// one of `q` alone, nor one of `B`'s; and a statement that noted
    /// nothing declines nothing.
    #[test]
    fn a_gathering_noted_as_given_up_declines_one_as_large_and_not_one_that_fits() {
        let _held = alone();
        let floor = STATEMENT_SHARE_FLOOR.swap(MIB, Relaxed);
        let pool = STATEMENT_POOL.swap(MIB, Relaxed);
        let v = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<String>>();
        let fresh = Holder::new(HolderKind::Statement, realm_sums(9), 9, 0, (true, true), Arc::new(AtomicBool::new(false)));
        let before = with_meter(Some(Arc::clone(&fresh)), || gathering_gave_up_before(&v(&["A"]), &v(&["p"]), 1_000));
        let h = Holder::new(HolderKind::Statement, realm_sums(9), 9, 0, (true, true), Arc::new(AtomicBool::new(false)));
        let answers = with_meter(Some(Arc::clone(&h)), || {
            note_gathering_gave_up(&v(&["A"]), &v(&["p"]), 1_000, MIB);
            [
                gathering_gave_up_before(&v(&["A"]), &v(&["p"]), 1_000),
                gathering_gave_up_before(&v(&["A"]), &v(&["q", "p"]), 2_000),
                gathering_gave_up_before(&v(&["A"]), &v(&["p"]), 100),
                gathering_gave_up_before(&v(&["A"]), &v(&["q"]), 1_000),
                gathering_gave_up_before(&v(&["B"]), &v(&["p"]), 1_000),
            ]
        });
        STATEMENT_POOL.store(pool, Relaxed);
        STATEMENT_SHARE_FLOOR.store(floor, Relaxed);
        assert!(!before, "a statement that noted nothing declined a gathering");
        assert!(answers[0] && answers[1], "a gathering as large as one noted as given up was not declined: {answers:?}");
        assert!(!answers[2], "a statement declined a gathering that fits by what its note reached: {answers:?}");
        assert!(!answers[3] && !answers[4], "a gathering of other columns or another label was declined: {answers:?}");
    }

    /// A GIVE-UP ITS ROAD WRAPPED IS A GIVE-UP (ledger L-2636, by L-2650's
    /// lift): a read giving up at its share whose road handed the share's
    /// refusal on as the graph's or an expression's error, as the pipeline's
    /// column read does (`load_side_columns`), is taken for the give-up it
    /// is; not giving up, it is the share's refusal, lifted; any other error
    /// is that error, giving up or not.
    #[test]
    fn a_give_up_its_road_wrapped_is_taken_for_one() {
        let by_graph = || Err::<(), RunError>(RunError::Graph(crate::GraphError::StatementMemory { held_mb: 3 }));
        let by_eval = || Err::<(), RunError>(RunError::Eval(engram_cypher::EvalError::StatementMemory { held_mb: 3 }));
        /// A read whose road handed its refusal on in a form of its own.
        type WrappedRead = fn() -> Result<(), RunError>;
        let roads: [(&str, WrappedRead); 2] = [("the graph", by_graph), ("an expression", by_eval)];
        for (road, read) in roads {
            assert!(
                matches!(finished_or_gave_up(read(), true), Ok(None)),
                "a give-up its road wrapped as {road}'s error was not taken for one"
            );
            assert!(
                matches!(finished_or_gave_up(read(), false), Err(RunError::StatementMemory { held_mb: 3 })),
                "a refusal its road wrapped as {road}'s error, not giving up, was not the share's refusal"
            );
        }
        for gave_up in [true, false] {
            let other = Err::<(), RunError>(RunError::Semantic("not memory".to_string()));
            assert!(
                matches!(finished_or_gave_up(other, gave_up), Err(RunError::Semantic(_))),
                "another error was taken for a give-up, or changed (giving up: {gave_up})"
            );
        }
    }

    /// A FINISHED READ IS A READ (ledger L-2404, the review of r2e). A read
    /// run under `give_up_at_share` whose inner read met the share and let go
    /// of what it held has its flag set while what it returned is whole: it
    /// is taken as finished. One that holds past its share on its return gave
    /// up; a refusal by the share is a give-up where it was giving up, and
    /// the refusal where it was not.
    #[test]
    fn a_finished_read_is_a_read_unless_it_holds_past_its_share() {
        let _held = alone();
        let floor = STATEMENT_SHARE_FLOOR.swap(MIB, Relaxed);
        let pool = STATEMENT_POOL.swap(MIB, Relaxed);
        let h = Holder::new(HolderKind::Statement, realm_sums(9), 9, 0, (true, true), Arc::new(AtomicBool::new(false)));
        let (flagged, finished, past, given_up, refused) = with_meter(Some(Arc::clone(&h)), || {
            let (r, flagged) = give_up_at_share(|| {
                let mut inner = Charge::new();
                let met = inner.set(3 * MIB).is_err();
                drop(inner);
                Ok::<bool, RunError>(met)
            });
            let finished = finished_or_gave_up(r, flagged.is_some());
            let mut kept = Charge::new();
            let (r, flagged_again) = give_up_at_share(|| Ok::<bool, RunError>(kept.set(3 * MIB).is_err()));
            let past = finished_or_gave_up(r, flagged_again.is_some());
            drop(kept);
            let given_up = finished_or_gave_up::<()>(Err(RunError::StatementMemory { held_mb: 3 }), true);
            let refused = finished_or_gave_up::<()>(Err(RunError::StatementMemory { held_mb: 3 }), false);
            (flagged, finished, past, given_up, refused)
        });
        STATEMENT_POOL.store(pool, Relaxed);
        STATEMENT_SHARE_FLOOR.store(floor, Relaxed);
        assert!(flagged.is_some(), "the inner read met the share: its flag is set");
        assert!(matches!(finished, Ok(Some(true))), "a read finished under its share is a read: {finished:?}");
        assert!(matches!(past, Ok(None)), "a read holding past its share on its return gave up: {past:?}");
        assert!(matches!(given_up, Ok(None)), "{given_up:?}");
        assert!(matches!(refused, Err(RunError::StatementMemory { .. })), "{refused:?}");
    }

    /// A GIVE-UP ITS ROAD WRAPPED IS THE GIVE-UP IT IS (ledger L-2650). A
    /// read's road that wraps what a primitive answered hands its give-up
    /// back as a graph's error, or an expression's: it is taken as the
    /// give-up where the read was giving up, and as the share's refusal,
    /// lifted, where it was not. Any other error is the read's error.
    #[test]
    fn a_give_up_its_road_wrapped_is_the_give_up_it_is() {
        let wraps: [fn(u64) -> RunError; 2] = [
            |held_mb| RunError::Graph(crate::GraphError::StatementMemory { held_mb }),
            |held_mb| RunError::Eval(engram_cypher::EvalError::StatementMemory { held_mb }),
        ];
        for wrap in wraps {
            let given_up = finished_or_gave_up::<()>(Err(wrap(3)), true);
            let refused = finished_or_gave_up::<()>(Err(wrap(3)), false);
            assert!(matches!(given_up, Ok(None)), "a give-up its road wrapped was not taken as one: {given_up:?}");
            assert!(
                matches!(refused, Err(RunError::StatementMemory { held_mb: 3 })),
                "a refusal its road wrapped was not the share's refusal: {refused:?}"
            );
        }
        let other = finished_or_gave_up::<()>(Err(RunError::Graph(crate::GraphError::TxnConflict)), true);
        assert!(
            matches!(other, Err(RunError::Graph(crate::GraphError::TxnConflict))),
            "another error was taken for a give-up: {other:?}"
        );
    }

    /// A STATEMENT'S ERROR LEAVES AS ITSELF, AND EVERY REFUSAL FOR MEMORY IT
    /// IS ANSWERED WITH IS COUNTED, ONCE (ledger L-2650). A refusal past its
    /// share that a road wrapped as a graph's or an expression's error is
    /// answered as the share's refusal, with what it held; a stop at its flag
    /// a road wrapped as the stop. Its end counts a refusal no share or stop
    /// counted — an allocation the allocator could not give, a give-up that
    /// reached it — as the reason `other`, and the total with it, and nothing
    /// of it under a share's reason; one its share refused, counted at the
    /// refusal, is not counted again; one run inside another statement is
    /// that statement's to count; one with no meter and no statement around
    /// it is counted; no other error is, and an answer is answered.
    #[test]
    fn a_statements_error_leaves_as_itself_and_every_refusal_for_memory_is_counted_once() {
        let _held = alone();
        let counts = || {
            [
                STATEMENT_BOUND_REFUSALS.load(Relaxed),
                OTHER_MEMORY_REFUSALS.load(Relaxed),
                POOL_FULL_REFUSALS.load(Relaxed),
                RECLAIM_LINE_REFUSALS.load(Relaxed),
            ]
        };
        let moved = |a: [u64; 4], b: [u64; 4]| [b[0] - a[0], b[1] - a[1], b[2] - a[2], b[3] - a[3]];
        let holder = || {
            Holder::new(HolderKind::Statement, realm_sums(31), 31, 0, (true, true), Arc::new(AtomicBool::new(false)))
        };
        let entered = |meter: Option<Arc<Holder>>| Entered {
            meter,
            _installed: None,
            _flag: None,
        };
        let by_graph = || Err::<(), RunError>(RunError::Graph(crate::GraphError::StatementMemory { held_mb: 3 }));
        let by_eval = || Err::<(), RunError>(RunError::Eval(engram_cypher::EvalError::StatementMemory { held_mb: 3 }));
        let refusal = || Err::<(), RunError>(RunError::StatementMemory { held_mb: 3 });
        let at_start = counts();
        // Refused by no share or stop, and wrapped by its road: counted at
        // its end.
        let uncounted = entered(Some(holder()));
        let wrapped = uncounted.answered(by_graph());
        let after_uncounted = counts();
        // Refused by its share already, counted there, and wrapped as an
        // expression's error.
        let refused = holder();
        refused.refused.store(true, Release);
        let counted_there = entered(Some(refused));
        let again = counted_there.answered(by_eval());
        let after_counted = counts();
        // Inside another statement, whose meter is installed.
        let nested = entered(None);
        let inside = with_meter(Some(holder()), || nested.answered(refusal()));
        let after_nested = counts();
        // A stop at its flag a road wrapped, another error, an answer.
        let stopped = uncounted.answered(Err::<(), RunError>(RunError::Graph(crate::GraphError::Cancelled)));
        let conflict = uncounted.answered(Err::<(), RunError>(RunError::Graph(crate::GraphError::TxnConflict)));
        let answer = uncounted.answered(Ok::<u8, RunError>(7));
        let after_others = counts();
        // No meter, no ceiling governed, and no statement around it.
        let bare = entered(None);
        let ungoverned = bare.answered(refusal());
        let after_bare = counts();
        drop((uncounted, counted_there, nested, bare));
        for told in [&wrapped, &again, &inside, &ungoverned] {
            assert!(
                matches!(told, Err(RunError::StatementMemory { held_mb: 3 })),
                "a refusal for memory was not answered as the share's refusal with what it held: {told:?}"
            );
        }
        assert!(matches!(stopped, Err(RunError::Cancelled)), "a stop a road wrapped was not answered as one: {stopped:?}");
        assert!(
            matches!(conflict, Err(RunError::Graph(crate::GraphError::TxnConflict))),
            "another error was answered as other than itself: {conflict:?}"
        );
        assert!(matches!(answer, Ok(7)), "an answer was not answered: {answer:?}");
        assert_eq!(
            moved(at_start, after_uncounted),
            [1, 1, 0, 0],
            "a refusal no share counted was not counted once, as the reason other and in the total"
        );
        assert_eq!(moved(after_uncounted, after_counted), [0; 4], "a refusal its share counted was counted again");
        assert_eq!(moved(after_counted, after_nested), [0; 4], "a statement inside another counted its refusal");
        assert_eq!(moved(after_nested, after_others), [0; 4], "an error that is no refusal for memory was counted");
        assert_eq!(moved(after_others, after_bare), [1, 1, 0, 0], "a refusal with no meter was not counted");
    }

    /// A WRAPPED DENIAL IS ANSWERED AS THE DENIAL IT IS (ledger L-2650). A
    /// road that wrapped the graph's denial (`GraphError::Forbidden`) as the
    /// graph's error, or an expression's (`EvalError::Forbidden`, a
    /// subquery's) as the expression's, hands the statement's end a kind its
    /// server answers as an execution failure, and puts on no record: the end
    /// answers it as the statement's denial, its words as they were, and
    /// counts nothing of it as a refusal for memory. Inside a statement or
    /// not, alike.
    #[test]
    fn a_wrapped_denial_is_answered_as_the_denial_it_is() {
        let _held = alone();
        let counted = || [STATEMENT_BOUND_REFUSALS.load(Relaxed), OTHER_MEMORY_REFUSALS.load(Relaxed)];
        let by_graph = || {
            Err::<(), RunError>(RunError::Graph(crate::GraphError::Forbidden(
                "this session may not WRITE nodes labelled `Payroll`".into(),
            )))
        };
        let by_eval =
            || Err::<(), RunError>(RunError::Eval(engram_cypher::EvalError::Forbidden("a subquery's denial".into())));
        let before = counted();
        let alone = Entered {
            meter: None,
            _installed: None,
            _flag: None,
        };
        let metered = Entered {
            meter: Some(Holder::new(
                HolderKind::Statement,
                realm_sums(33),
                33,
                0,
                (true, true),
                Arc::new(AtomicBool::new(false)),
            )),
            _installed: None,
            _flag: None,
        };
        let answers = [
            alone.answered(by_graph()),
            alone.answered(by_eval()),
            metered.answered(by_graph()),
            metered.answered(by_eval()),
        ];
        drop((alone, metered));
        for (i, answer) in answers.iter().enumerate() {
            let words =
                if i % 2 == 0 { "this session may not WRITE nodes labelled `Payroll`" } else { "a subquery's denial" };
            assert!(
                matches!(answer, Err(RunError::Forbidden(m)) if m == words),
                "a wrapped denial was not answered as the denial it is, in its words: {answer:?}"
            );
        }
        assert_eq!(counted(), before, "a denial was counted as a refusal for memory");
    }

    /// A READ THAT GAVE UP REACHED WHAT IT HELD, NOT WHAT ITS STATEMENT HELD
    /// BESIDE IT (ledger L-2404, the review of r3). Under a share of 1 MiB, a
    /// statement holding half a mebibyte beside its read gives up where the
    /// read holds 3 MiB: it reached 3 MiB, not the 3.5 MiB its statement
    /// held. A second read of the statement that gives up at 2 MiB reached 2
    /// MiB, its own figure, and a read under the share reached nothing. A
    /// later statement holding nothing beside its walk, under a share of 3.25
    /// MiB, has room past what the walk reached, short of what the first
    /// statement held: it walks.
    #[test]
    fn a_read_that_gave_up_reached_what_it_held_and_not_what_its_statement_held_beside_it() {
        let _held = alone();
        let floor = STATEMENT_SHARE_FLOOR.swap(MIB, Relaxed);
        let pool = STATEMENT_POOL.swap(MIB, Relaxed);
        let h = Holder::new(HolderKind::Statement, realm_sums(9), 9, 0, (true, true), Arc::new(AtomicBool::new(false)));
        let (room, first, second, under) = with_meter(Some(Arc::clone(&h)), || {
            let mut beside = Charge::new();
            beside.set(MIB / 2).expect("under its share");
            let room = current_room();
            let (_, first) = give_up_at_share(|| Charge::new().set(3 * MIB));
            let (_, second) = give_up_at_share(|| Charge::new().set(2 * MIB));
            let (_, under) = give_up_at_share(|| Charge::new().set(MIB / 4));
            (room, first, second, under)
        });
        let later_share = 13 * MIB / 4;
        STATEMENT_SHARE_FLOOR.store(later_share, Relaxed);
        STATEMENT_POOL.store(later_share, Relaxed);
        let later = Holder::new(HolderKind::Statement, realm_sums(9), 9, 0, (true, true), Arc::new(AtomicBool::new(false)));
        let later_room = with_meter(Some(Arc::clone(&later)), current_room);
        STATEMENT_POOL.store(pool, Relaxed);
        STATEMENT_SHARE_FLOOR.store(floor, Relaxed);
        assert_eq!(room, Some(MIB / 2), "its room: its share less what it holds");
        assert_eq!(first, Some(3 * MIB), "the first read reached what it held");
        assert_eq!(second, Some(2 * MIB), "the second read reached its own figure");
        assert_eq!(under, None, "a read under its share gave nothing up");
        assert_eq!(later_room, Some(later_share), "a statement holding nothing has its share for room");
        assert!(
            first.is_some_and(|reached| reached < later_share && later_share < reached + MIB / 2),
            "room past the reach, short of what the first statement held"
        );
    }

    /// A DISPLACEMENT GIVES BACK WHAT ITS ROW WAS CHARGED AND CHARGES THE ROW
    /// TAKING ITS PLACE (ledgers L-2404 r4, L-2408). A top-k's heap keeps
    /// each row's figure: a row of 100 bytes kept and then displaced by one
    /// of 5,000 leaves 5,000 charged, the figure returned for the heap to
    /// keep with the row; that row displaced by one of 300 leaves 300. The
    /// row let go of is not sized again. With no meter nothing is sized, and
    /// the figure is nothing.
    #[test]
    fn a_displacement_gives_back_what_its_row_was_charged_and_charges_the_row_taking_its_place() {
        let _held = alone();
        let h = Holder::new(HolderKind::Statement, realm_sums(9), 9, 0, (true, true), Arc::new(AtomicBool::new(false)));
        let (first, second, after) = with_meter(Some(Arc::clone(&h)), || {
            let mut heap = Charge::new();
            let kept = heap.keep(|| 100).expect("a row kept");
            let first = heap.replaced(&kept, || 5000).expect("a row displaced");
            let second = heap.replaced(&first, || 300).expect("that row displaced");
            (first.own, second.own, heap.sized_bytes())
        });
        assert_eq!((first, second, after), (5000, 300, 300));
        let mut unmetered = Charge::new();
        let none = unmetered.replaced(&Kept::default(), || panic!("a row sized with no meter")).expect("no meter");
        assert_eq!((none.own, none.shared().len(), unmetered.sized_bytes()), (0, 0, 0));
    }

    /// A SHARED VALUE IS CHARGED WITH THE FIRST KEPT ROW HOLDING IT AND GIVEN
    /// BACK WITH THE LAST (ledger L-2408). Two kept rows carry one list: the
    /// first is charged the list, the second only its own; the first let go,
    /// the list stays charged, the second still holding it; the second let
    /// go, nothing is held, and no address is kept. A row naming the list
    /// twice holds it once. A row holding its values alone records no
    /// address.
    #[test]
    fn a_shared_value_is_charged_with_the_first_kept_row_holding_it_and_given_back_with_the_last() {
        let _held = alone();
        let h = Holder::new(HolderKind::Statement, realm_sums(9), 9, 0, (true, true), Arc::new(AtomicBool::new(false)));
        let items: Arc<Vec<engram_cypher::Value>> = Arc::new((0..1000).map(engram_cypher::Value::Int).collect());
        let list = engram_cypher::Value::List(Arc::clone(&items));
        let row1 = vec![engram_cypher::Value::Int(1), list.clone()];
        let row2 = vec![engram_cypher::Value::Int(2), list.clone()];
        let twice = vec![list.clone(), list.clone()];
        let alone = vec![engram_cypher::Value::Int(3), engram_cypher::Value::Str("x".repeat(64))];
        with_meter(Some(Arc::clone(&h)), || {
            let mut heap = Charge::new();
            let k1 = heap.keep(|| values_bytes(&row1)).expect("row 1");
            let s1 = heap.sized_bytes();
            assert_eq!(k1.shared(), &[Arc::as_ptr(&items) as usize], "row 1 holds the list");
            assert!(s1 > k1.own + 8000, "row 1 is charged the list's thousand entries: {s1} against {}", k1.own);
            let k2 = heap.keep(|| values_bytes(&row2)).expect("row 2");
            let s2 = heap.sized_bytes();
            assert_eq!(s2 - s1, k2.own, "row 2 is charged its own alone");
            assert_eq!(heap.kept_shared_values(), 1);
            heap.let_go(&k1);
            assert_eq!(heap.sized_bytes(), s2 - k1.own, "row 2 still holds the list: it stays charged");
            assert_eq!(heap.kept_shared_values(), 1);
            heap.let_go(&k2);
            assert_eq!(heap.sized_bytes(), 0, "nothing held");
            assert_eq!(heap.kept_shared_values(), 0, "no address kept");
            let k3 = heap.keep(|| values_bytes(&twice)).expect("a row naming the list twice");
            assert_eq!(k3.shared().len(), 1, "the list held once");
            assert_eq!(heap.sized_bytes(), s1 - k1.own + k3.own, "charged the list once");
            heap.let_go(&k3);
            let k4 = heap.keep(|| values_bytes(&alone)).expect("a row holding its values alone");
            assert!(k4.shared().is_empty());
            assert_eq!(heap.sized_bytes(), k4.own);
            assert_eq!(heap.kept_shared_values(), 0);
        });
    }

    /// A SHARED VALUE INSIDE A SHARED VALUE IS CHARGED INSIDE IT, ONCE, AND
    /// HELD BY ITS OUTER VALUE'S ADDRESS ALONE (ledger L-2408). A row names an
    /// outer list twice, and the outer list holds twice an inner list of a
    /// thousand entries that is shared elsewhere: the row holds one address,
    /// the outer's, charged at the inner's figure once and the outer's own
    /// entries; let go, the row gives back everything with one shared value
    /// let go.
    #[test]
    fn a_shared_value_inside_a_shared_value_is_charged_inside_it_once_and_held_by_its_outer_value_alone() {
        let _held = alone();
        let h = Holder::new(HolderKind::Statement, realm_sums(9), 9, 0, (true, true), Arc::new(AtomicBool::new(false)));
        let items: Arc<Vec<engram_cypher::Value>> = Arc::new((0..1000).map(engram_cypher::Value::Int).collect());
        let inner = engram_cypher::Value::List(Arc::clone(&items));
        let outer_items: Arc<Vec<engram_cypher::Value>> = Arc::new(vec![inner.clone(), inner.clone()]);
        let outer = engram_cypher::Value::List(Arc::clone(&outer_items));
        let alone_inner = vec![engram_cypher::Value::Int(1), inner.clone()];
        let nested = vec![outer.clone(), outer.clone()];
        with_meter(Some(Arc::clone(&h)), || {
            let mut heap = Charge::new();
            let k1 = heap.keep(|| values_bytes(&alone_inner)).expect("a row holding the inner list");
            let inner_charged = heap.sized_bytes() - k1.own;
            heap.let_go(&k1);
            assert_eq!(heap.sized_bytes(), 0);
            let k = heap.keep(|| values_bytes(&nested)).expect("a row naming the outer list twice");
            assert_eq!(k.shared(), &[Arc::as_ptr(&outer_items) as usize], "one address, the outer list's");
            assert_eq!(heap.kept_shared_values(), 1);
            let outer_charged = heap.sized_bytes() - k.own;
            assert!(
                outer_charged >= inner_charged && outer_charged < 2 * inner_charged,
                "the inner list charged once inside the outer: {outer_charged} against the inner alone's {inner_charged}"
            );
            let ((), trace) = engram_observe::with_trace(|| heap.let_go(&k));
            let let_go = trace.counters().get("graph.a top-k's shared value was let go with its last row").copied();
            assert_eq!(let_go, Some(1), "one shared value let go with the row");
            assert_eq!(heap.sized_bytes(), 0, "nothing held");
            assert_eq!(heap.kept_shared_values(), 0, "no address kept");
        });
    }

    /// A SHARED VALUE A KEPT ROW HOLDS IS NOT SIZED AGAIN (ledger L-2408).
    /// Three rows carry one shared value: the first sizes it and is charged
    /// it, and the next two, met while a kept row holds it, are charged
    /// their own alone with it unsized. Let go with its last row, it is
    /// sized again by the next row holding it. A row whose sizing panics
    /// leaves the values held with the charge.
    #[test]
    fn a_shared_value_a_kept_row_holds_is_not_sized_again() {
        let _held = alone();
        let h = Holder::new(HolderKind::Statement, realm_sums(9), 9, 0, (true, true), Arc::new(AtomicBool::new(false)));
        let items: Arc<Vec<engram_cypher::Value>> = Arc::new((0..1000).map(engram_cypher::Value::Int).collect());
        let addr = Arc::as_ptr(&items) as usize;
        let sized = std::cell::Cell::new(0u32);
        // A row of 16 bytes of its own and the value, as two holders share it.
        let row = || {
            16 + shared_bytes(addr, 2, || {
                sized.set(sized.get() + 1);
                8000
            })
        };
        with_meter(Some(Arc::clone(&h)), || {
            let mut heap = Charge::new();
            let k1 = heap.keep(row).expect("row 1");
            assert_eq!((sized.get(), k1.own, k1.shared()), (1, 16, &[addr][..]));
            assert_eq!(heap.sized_bytes(), 16 + 8000 + COUNTED_ENTRY_BYTES, "row 1 is charged the value");
            let k2 = heap.keep(row).expect("row 2");
            let k3 = heap.replaced(&k1, row).expect("row 3 in row 1's place");
            assert_eq!(sized.get(), 1, "the value held is not sized again");
            assert_eq!((k2.own, k2.shared(), k3.own, k3.shared()), (16, &[addr][..], 16, &[addr][..]));
            assert_eq!(heap.sized_bytes(), 16 + 16 + 8000 + COUNTED_ENTRY_BYTES, "charged once, with two rows");
            let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| heap.keep(|| panic!("a sizing panics"))));
            assert!(panicked.is_err());
            assert_eq!(heap.kept_shared_values(), 1, "the values held stay with the charge");
            heap.let_go(&k2);
            heap.let_go(&k3);
            assert_eq!((heap.sized_bytes(), heap.kept_shared_values()), (0, 0));
            let k4 = heap.keep(row).expect("row 4");
            assert_eq!(sized.get(), 2, "let go with its last row, the value is sized again");
            assert_eq!(heap.sized_bytes(), 16 + 8000 + COUNTED_ENTRY_BYTES);
            heap.let_go(&k4);
        });
    }

    /// THE REFUSAL LINES ARE THE FIRST FIVE, THEN ONE A MINUTE, EACH SAYING
    /// HOW MANY SINCE THE LAST AND WHICH (ledger L-2410). Five refusals in
    /// five milliseconds are each written; the next three, within a minute
    /// of the fifth's line, are not; the first a minute after it is,
    /// counting four since the last line, itself among them, and naming the
    /// statements of the three named, by digest with their counts; one a
    /// millisecond later is not, and the next a minute on counts two and
    /// names those two. Six distinct statements in a minute are counted, and
    /// the first four named. A line names its own statement by its
    /// connection and its digest's first eight bytes, where it has a name.
    #[test]
    fn the_refusal_lines_are_the_first_five_then_one_a_minute_each_saying_how_many_since_the_last() {
        let (a, b, c, d) = ([0xa; 8], [0xb; 8], [0xc; 8], [0xd; 8]);
        let lines = RefusalLines::new();
        let written: Vec<_> = (1..=5).map(|n| lines.due(n, n, Some(a))).collect();
        assert_eq!(written, vec![Some((1, Vec::new())); 5], "each of the first five is written");
        let quiet = (lines.due(6, 10, Some(a)), lines.due(7, 30_000, Some(b)), lines.due(8, 60_004, None));
        assert_eq!(quiet, (None, None, None));
        assert_eq!(lines.due(9, 60_005, Some(a)), Some((4, vec![(a, 2), (b, 1)])), "a minute after the fifth's line");
        assert_eq!(lines.due(10, 60_006, Some(c)), None);
        assert_eq!(lines.due(11, 120_005, Some(d)), Some((2, vec![(c, 1), (d, 1)])), "a minute on: #10 and #11");
        for i in 12..=16u8 {
            assert_eq!(lines.due(u64::from(i), 120_000 + u64::from(i), Some([i; 8])), None);
        }
        let six = lines.due(17, 180_005, Some([17; 8]));
        assert_eq!(six, Some((6, (12..=15u8).map(|i| ([i; 8], 1)).collect())), "the first four of six named");
        assert_eq!(refusals_since(5, 1, &[]), "");
        assert_eq!(refusals_since(9, 4, &[]), ", 4 since the last line");
        let named = [([0xe4, 0xe7, 0xc6, 0x3a, 0x00, 0x01, 0x0a, 0xff], 2), ([0xdd, 0xdc, 0x97, 0x22, 0, 0, 0, 0], 1)];
        assert_eq!(
            refusals_since(9, 3, &named),
            ", 3 since the last line: e4e7c63a00010aff x2, dddc972200000000 x1"
        );
        let name = StatementName {
            conn: 7,
            text: Arc::from("RETURN 1"),
            began_ms: 0,
            digest: [0xe4, 0xe7, 0xc6, 0x3a, 0x00, 0x01, 0x0a, 0xff],
        };
        assert_eq!(refusal_named(Some(&name)), " on conn 7 (digest e4e7c63a00010aff)");
        assert_eq!(refusal_named(None), "");
    }

    /// A RESULT DROPPED FOR MEMORY GIVES ITS BYTES BACK WITH ITS ROWS (ledger
    /// L-2056's review). A stop drops a result held for its client, and the
    /// hook its server set releases its rows at once; its charge was given
    /// back only when its stream ended, at its client's next message, and
    /// never while its client idled. Meanwhile the statement pool, the
    /// memory line and the reclaim's choice of the realm holding most
    /// counted for it what had gone, and a server whose reader sums the
    /// meters stopped every statement beside it for memory already freed.
    /// Rows a read holds as they are dropped stay counted until that read,
    /// as it ends, releases them (the server's PULL).
    #[test]
    fn a_result_dropped_for_memory_gives_its_bytes_back_with_its_rows() {
        let _held = alone();
        let sums = realm_sums(11);
        let h = Holder::new(HolderKind::Result, sums, 11, 0, (true, false), Arc::new(AtomicBool::new(false)));
        h.grow(5 * MIB);
        let r = ResultCharge(Some(Arc::clone(&h)));
        r.on_drop(|| true);
        assert_eq!(stop(h.id), Some(5 * MIB), "a droppable result is dropped by a stop");
        assert!(r.dropped(), "its next read is told it was dropped");
        assert_eq!(r.dropped_held(), 5 * MIB, "its next read is told what it held");
        assert_eq!(h.held(), 0, "a result whose rows went with its stop still counted {} bytes", h.held());
        assert_eq!(sums.bytes.load(Acquire), 0, "its realm still counted what its dropped result held");
        assert!(
            !held_still(h.id),
            "a result whose rows went with its stop held the next stop back for its stream's end"
        );
        let read = Holder::new(HolderKind::Result, sums, 11, 0, (true, false), Arc::new(AtomicBool::new(false)));
        read.grow(3 * MIB);
        let r2 = ResultCharge(Some(Arc::clone(&read)));
        r2.on_drop(|| false);
        assert_eq!(stop(read.id), Some(3 * MIB), "a droppable result is dropped by a stop");
        assert_eq!(read.held(), 3 * MIB, "rows a read held as they were dropped were counted as gone");
        assert!(held_still(read.id), "rows a read still holds did not hold the next stop back");
        drop((r2, read));
        assert_eq!(sums.bytes.load(Acquire), 0, "a result's stream ended and its realm still counted it");
    }

    /// AN EXPLICIT TRANSACTION IS STOPPED ONLY WHILE IDLE, AND ITS STOP LETS
    /// GO OF WHAT IT HELD (ledger L-2056's review). While a message of its
    /// session runs it is out of a stop's reach; idle, a stop takes it,
    /// rolls it back through its hook, gives its charge back with it, and
    /// is counted; the session's next message is told what it held.
    #[test]
    fn a_transaction_is_stopped_only_while_idle_and_its_stop_lets_go_of_what_it_held() {
        let _held = alone();
        let sums = realm_sums(13);
        let h = Holder::new(HolderKind::Transaction, sums, 13, 0, (true, false), Arc::new(AtomicBool::new(false)));
        let txn = TxnCharge(Some(Arc::clone(&h)));
        txn.set(7 * MIB);
        assert!(transaction_bytes() >= 7 * MIB, "an open transaction is counted nowhere");
        let rolled_back = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&rolled_back);
        txn.on_stop(move || {
            seen.store(true, Release);
            true
        });
        let busy = txn.busy().expect("an idle transaction is not stopped");
        assert!(stop(h.id).is_none(), "a transaction was stopped while a message of its session ran");
        drop(busy);
        let failed = TXNS_FAILED_FOR_MEMORY.load(Relaxed);
        assert_eq!(stop(h.id), Some(7 * MIB), "an idle transaction was not stopped");
        assert!(rolled_back.load(Acquire), "the stop did not roll the transaction back");
        assert_eq!(h.held(), 0, "what the rolled-back transaction held outlived its stop");
        assert_eq!(sums.bytes.load(Acquire), 0, "its realm still counted what the transaction held");
        assert_eq!(TXNS_FAILED_FOR_MEMORY.load(Relaxed), failed + 1, "the transaction failed for memory was not counted");
        assert!(matches!(txn.busy(), Err(held) if held == 7 * MIB), "its session's next message is not told what it held");
    }

    /// A BUILD A STATEMENT'S THREAD RUNS IS ADDED TO ITS FIGURE FOR THE
    /// RECLAIM ALONE (ledger L-2056's review). A membership rebuild a
    /// statement triggers is reserved in the build budget, never declined:
    /// it was counted against no statement, so the reclaim's choice of whom
    /// to stop never saw it. The reservation is added to the statement's
    /// figure as the reclaim weighs it, and given back with it; it stays out
    /// of what the statement holds, its share and the statements' sum,
    /// which the memory line names apart from the builds.
    #[test]
    fn a_build_on_a_statements_thread_is_added_to_its_figure_for_the_reclaim_alone() {
        let _held = alone();
        let h = test_meter(14);
        let look = || holders().into_iter().find(|l| l.id == h.id).expect("the statement is a holder");
        with_meter(Some(Arc::clone(&h)), || {
            let reserved = crate::build_budget::reserve_always(9 * MIB);
            let during = look();
            assert_eq!(during.building, 9 * MIB, "a rebuild the statement triggered is not added to its figure");
            assert_eq!(during.held, 0, "a build was counted as what the statement itself holds");
            drop(reserved);
        });
        assert_eq!(look().building, 0, "a build's reservation outlived it on its statement's figure");
        let unmetered = crate::build_budget::reserve_always(MIB);
        assert_eq!(look().building, 0, "a build on a thread running no statement was added to one");
        drop(unmetered);
    }

    /// THE RECLAIM LINE REFUSES THE LARGEST PAST THEIR SHARE FIRST, ONLY AS
    /// FAR AS ITS NEED, AND NEVER ONE WITHIN ITS SHARE (ledger L-2055 and the
    /// post-RC 3o review). Five statements of one realm, each with a share of
    /// 12 MiB: two past it, two within it, and a schema statement, which no
    /// stop takes, holding most. Asked for less than the largest holds, the
    /// reclaim refuses the largest alone; it commits nothing from there, and
    /// its end is answered as the share's refusal, with what it held. Asked
    /// for more than every statement holds, it refuses the other past its
    /// share and neither within it: refused by their part of the room under
    /// the reclaim's target, which with the structures past the target is
    /// nothing, the statements within their share went too, at 80% of the
    /// ceiling with the block cache still above its floor.
    #[test]
    fn the_reclaim_line_refuses_the_largest_past_their_share_first_only_as_far_as_its_need_and_none_within_it() {
        let _held = alone();
        // A pool of a byte: every statement's share is the floor, 12 MiB,
        // however many realms other tests' statements run in.
        let floor = STATEMENT_SHARE_FLOOR.swap(12 * MIB, Relaxed);
        let pool = STATEMENT_POOL.swap(1, Relaxed);
        let sums = realm_sums(21);
        let statement = |held: u64| {
            let h = Holder::new(HolderKind::Statement, sums, 21, 0, (true, true), Arc::new(AtomicBool::new(false)));
            h.grow(held);
            h
        };
        let (largest, next, within, small) =
            (statement(30 * MIB), statement(20 * MIB), statement(11 * MIB), statement(MIB / 2));
        let schema = Holder::new(HolderKind::Statement, sums, 21, 0, (false, false), Arc::new(AtomicBool::new(false)));
        schema.grow(40 * MIB);
        let refusals = RECLAIM_LINE_REFUSALS.load(Relaxed);
        let refused = refuse_past_their_share(25 * MIB);
        let ids: Vec<u64> = refused.iter().map(|(h, _)| h.look.id).collect();
        let more = refuse_past_their_share(u64::MAX);
        STATEMENT_POOL.store(pool, Relaxed);
        STATEMENT_SHARE_FLOOR.store(floor, Relaxed);
        assert_eq!(ids, vec![largest.id], "the reclaim line refused other than the largest past its share alone");
        assert_eq!(refused[0].1, 30 * MIB, "the refusal named another figure than what the statement held");
        let more: Vec<u64> = more.iter().map(|(h, _)| h.look.id).collect();
        assert_eq!(more, vec![next.id], "asked for more, the reclaim line refused other than the rest past their share");
        assert!(
            !within.stopped() && !small.stopped(),
            "the reclaim line refused a statement within its share of the pool"
        );
        assert!(largest.stopped() && next.stopped() && !schema.stopped());
        assert!(RECLAIM_LINE_REFUSALS.load(Relaxed) > refusals, "the refusal was not counted");
        with_meter(Some(Arc::clone(&largest)), || {
            assert!(matches!(commit_gate(), Err(crate::GraphError::Cancelled)), "a refused statement committed");
        });
        let entered = Entered {
            meter: Some(Arc::clone(&largest)),
            _installed: None,
            _flag: None,
        };
        assert_eq!(
            entered.finish(),
            Some((30 * MIB, StoppedBy::ReclaimLine)),
            "its end is not answered as the reclaim's refusal past its share"
        );
        drop((entered, next, within, small, schema));
    }

    /// A RESULT WHOSE ROWS ITS SESSION'S END RELEASED COUNTS NOTHING, AND NO
    /// STOP TAKES IT (ledger L-2056's review): its rows' own handle on its
    /// charge gives it back whatever releases them.
    #[test]
    fn a_result_whose_rows_were_released_counts_nothing_and_no_stop_takes_it() {
        let _held = alone();
        let sums = realm_sums(15);
        let h = Holder::new(HolderKind::Result, sums, 15, 0, (true, false), Arc::new(AtomicBool::new(false)));
        h.grow(4 * MIB);
        let r = ResultCharge(Some(Arc::clone(&h)));
        r.release_handle().released();
        assert_eq!(h.held(), 0, "a released result still counted {} bytes", h.held());
        assert_eq!(sums.bytes.load(Acquire), 0, "its realm still counted it");
        assert!(stop(h.id).is_none(), "a stop took a result whose rows were gone");
        assert!(!r.dropped(), "a released result reads as dropped for memory");
    }

    // ─── The work-conserving share (ledger L-2525) ──────────────────────────
    //
    // Each test's statements are in a realm of its own, and the pool is never
    // more than the floor times the realm's statements: every share is the
    // floor, however many realms other tests' statements run in.

    /// The pool and the share floor as a test sets them, put back when
    /// dropped.
    struct Pool(u64, u64);

    impl Pool {
        fn of(pool: u64, floor: u64) -> Pool {
            Pool(STATEMENT_POOL.swap(pool, Relaxed), STATEMENT_SHARE_FLOOR.swap(floor, Relaxed))
        }
    }

    impl Drop for Pool {
        fn drop(&mut self) {
            STATEMENT_POOL.store(self.0, Relaxed);
            STATEMENT_SHARE_FLOOR.store(self.1, Relaxed);
        }
    }

    /// A query's meter in `realm`, `stoppable` or one that publishes as it
    /// runs, with its own flag.
    fn query(realm: u32, stoppable: bool) -> Arc<Holder> {
        Holder::new(HolderKind::Statement, realm_sums(realm), realm, 0, (stoppable, true), Arc::new(AtomicBool::new(false)))
    }

    /// A charge to `h`'s meter, as one of its places holds.
    fn place(h: &Arc<Holder>) -> Charge {
        Charge::to(Some(Arc::clone(h)))
    }

    /// `h`'s end as its run ends it: what stopped it, if anything did.
    fn ended(h: &Arc<Holder>) -> Option<(u64, StoppedBy)> {
        Entered {
            meter: Some(Arc::clone(h)),
            _installed: None,
            _flag: None,
        }
        .finish()
    }

    /// `h`'s next checkpoint, its own flag installed as its thread's: a stop
    /// or a refusal from another thread ends it there.
    fn checkpoint(h: &Arc<Holder>, at: &mut Charge, bytes: u64) -> Result<(), RunError> {
        let _flag = engram_cypher::cancel::install(Some(Arc::clone(&h.flag)));
        at.set(bytes)
    }

    /// The refusals counted: every reason's, and the full pool's.
    fn refusals() -> (u64, u64) {
        (STATEMENT_BOUND_REFUSALS.load(Relaxed), POOL_FULL_REFUSALS.load(Relaxed))
    }

    /// (1a) A FULL POOL REFUSES THE LARGER BORROWER, NOT THE SMALLER ONE THAT
    /// SIZED FIRST. Two queries of one realm, each with a share of 4 MiB of a
    /// pool of 8 MiB: the larger borrows to 7 MiB while the pool has room;
    /// the smaller then sizes past its share at 5 MiB and fills the pool. The
    /// smaller is answered; the larger, the largest excess, is refused from
    /// the smaller's thread, counted once as the full pool's, its bytes
    /// counted as leaving until it ends; at its own next checkpoint it ends,
    /// answered as the share's refusal, and nothing of it is left leaving.
    #[test]
    fn a_full_pool_refuses_the_larger_borrower_and_answers_the_smaller_that_sized_first() {
        let _held = alone();
        let _pool = Pool::of(8 * MIB, 4 * MIB);
        let (large, small) = (query(41, true), query(41, true));
        let (mut at_large, mut at_small) = (place(&large), place(&small));
        let before = refusals();
        at_large.set(7 * MIB).expect("borrowing while the pool has room");
        let smaller = at_small.set(5 * MIB);
        let counted = refusals();
        let leaving = leaving_bytes();
        let at_its_checkpoint = checkpoint(&large, &mut at_large, 7 * MIB + 1);
        drop(at_large);
        let end = ended(&large);
        let left = leaving_bytes();
        assert!(smaller.is_ok(), "the smaller borrower, which sized first, was refused: {smaller:?}");
        assert!(large.stopped() && !small.stopped(), "the larger borrower was not the one refused");
        assert_eq!((counted.0 - before.0, counted.1 - before.1), (1, 1), "one refusal, the full pool's");
        assert_eq!(leaving, 7 * MIB, "the refused borrower's bytes were not counted as leaving");
        assert!(matches!(at_its_checkpoint, Err(RunError::Cancelled)), "it ran on past its checkpoint");
        assert_eq!(end, Some((7 * MIB, StoppedBy::PoolFull)), "its end is not answered as the share's refusal");
        assert_eq!(left, 0, "its bytes were still counted as leaving once it ended");
        drop((at_small, ended(&small)));
    }

    /// (1b) THE LARGEST BORROWER A STOP MAY NOT TAKE IS REFUSED AT ITS OWN
    /// NEXT SIZING. As (1a), the larger borrower one that publishes as it
    /// runs: the smaller's sizing over the full pool refuses no one and is
    /// answered; the larger is refused at its next sizing, on its own thread,
    /// its bytes counted as leaving, and the smaller's next sizing, the pool
    /// judged without them, is answered.
    #[test]
    fn the_largest_borrower_a_stop_may_not_take_is_refused_at_its_own_next_sizing() {
        let _held = alone();
        let _pool = Pool::of(8 * MIB, 4 * MIB);
        let (large, small) = (query(43, false), query(43, true));
        let (mut at_large, mut at_small) = (place(&large), place(&small));
        let before = refusals();
        at_large.set(7 * MIB).expect("borrowing while the pool has room");
        let smaller = at_small.set(5 * MIB);
        let none_yet = refusals();
        let larger = at_large.set(7 * MIB + MIB / 2);
        let leaving = leaving_bytes();
        let smaller_again = at_small.set(5 * MIB + MIB / 2);
        let counted = refusals();
        drop(at_large);
        assert_eq!(ended(&large), None, "a statement refused on its own thread is not stopped");
        let left = leaving_bytes();
        assert!(smaller.is_ok(), "{smaller:?}");
        assert_eq!(none_yet, before, "a statement a stop may not take was refused from another thread");
        assert!(!large.stopped(), "a statement that publishes as it runs was stopped from another thread");
        assert!(matches!(larger, Err(RunError::StatementMemory { held_mb: 8 })), "{larger:?}");
        assert_eq!(leaving, 7 * MIB + MIB / 2);
        assert!(smaller_again.is_ok(), "the pool was judged with the refused statement's bytes: {smaller_again:?}");
        assert_eq!((counted.0 - before.0, counted.1 - before.1), (1, 1), "one refusal, the full pool's");
        assert_eq!(left, 0, "its bytes were still counted as leaving once it ended");
        drop((at_small, ended(&small)));
    }

    /// (1c) A BORROWER PAST ITS SHARE IS ANSWERED WHILE THE POOL IS NOT FULL,
    /// AND WHAT IT BORROWS IS SUMMED. Four queries of one realm, each with a
    /// share of 2 MiB of a pool of 8 MiB, three holding nothing: the fourth
    /// grows to 6 MiB, three times its share, and is answered, refused by
    /// no one; the statements in flight borrow its 4 MiB past its share.
    #[test]
    fn a_borrower_past_its_share_is_answered_while_the_pool_is_not_full() {
        let _held = alone();
        let _pool = Pool::of(8 * MIB, 2 * MIB);
        let idle = [query(44, true), query(44, true), query(44, true)];
        let borrower = query(44, true);
        let mut at = place(&borrower);
        let before = refusals();
        let grown = [MIB, 3 * MIB, 6 * MIB].map(|b| at.set(b));
        let borrowed = sample_borrowed_bytes();
        let counted = refusals();
        drop(at);
        let after = sample_borrowed_bytes();
        drop((ended(&borrower), idle));
        assert!(grown.iter().all(Result::is_ok), "a borrower was refused while the pool had room: {grown:?}");
        assert_eq!(counted, before, "a refusal was counted while the pool had room");
        assert!(!borrower.stopped() && !borrower.refused.load(Acquire));
        assert_eq!(borrowed, 4 * MIB, "the borrowed bytes are not what it holds past its share");
        assert_eq!(BORROWED_BYTES.load(Relaxed), after, "the sample was not published");
        assert_eq!(after, 0, "what it let go of was still borrowed");
    }

    /// (1d) A BORROWER REFUSED AND STILL UNWINDING SPARES A SECOND STATEMENT.
    /// Three queries of one realm, each with a share of 4 MiB of a pool of 12
    /// MiB: one borrows to 7 MiB and another to 4.5 MiB while the pool has
    /// room; a third sizes past its share at 5 MiB, fills the pool, and the
    /// first, the largest excess, is refused. Before the refused one unwinds,
    /// the second sizes past its share again: the pool, judged without what
    /// the refused one holds, is not full, and nobody else is refused.
    #[test]
    fn a_borrower_refused_and_still_unwinding_spares_a_second_statement() {
        let _held = alone();
        let _pool = Pool::of(12 * MIB, 4 * MIB);
        let (first, second, third) = (query(42, true), query(42, true), query(42, true));
        let (mut at_first, mut at_second, mut at_third) = (place(&first), place(&second), place(&third));
        let before = refusals();
        at_first.set(7 * MIB).expect("borrowing while the pool has room");
        at_second.set(4 * MIB + MIB / 2).expect("borrowing while the pool has room");
        let filled = at_third.set(5 * MIB);
        let refused = first.stopped();
        let again = at_second.set(5 * MIB);
        let third_again = at_third.set(5 * MIB + MIB / 2);
        let counted = refusals();
        drop((at_first, at_second, at_third));
        let ends = [ended(&first), ended(&second), ended(&third)];
        assert!(filled.is_ok() && refused, "the largest excess was not the one refused: {filled:?}");
        assert!(again.is_ok() && third_again.is_ok(), "{again:?} {third_again:?}");
        assert!(!second.stopped() && !third.stopped(), "a second statement was refused while the first unwound");
        assert_eq!((counted.0 - before.0, counted.1 - before.1), (1, 1), "the refused statement was counted twice");
        assert_eq!(ends, [Some((7 * MIB, StoppedBy::PoolFull)), None, None]);
        assert_eq!(leaving_bytes(), 0);
    }

    /// (2a) A REALM WITHIN ITS PART IS NEVER REFUSED FOR ANOTHER REALM'S
    /// BORROWING. Two realms, one query each, a share of 4 MiB of a pool of 8
    /// MiB: the first realm's borrows to 7 MiB; the second's arrives, grows
    /// within its share past where the pool is full, and is answered at every
    /// sizing; the first realm's borrower is refused at its next sizing.
    #[test]
    fn a_realm_within_its_part_is_never_refused_for_another_realms_borrowing() {
        let _held = alone();
        let _pool = Pool::of(8 * MIB, 4 * MIB);
        let (borrower, within) = (query(45, true), query(46, true));
        let (mut at_borrower, mut at_within) = (place(&borrower), place(&within));
        at_borrower.set(7 * MIB).expect("borrowing while the pool has room");
        let grows: Vec<Result<(), RunError>> = [MIB, 2 * MIB, 3 * MIB + MIB / 2].iter().map(|&b| at_within.set(b)).collect();
        let borrower_next = at_borrower.set(7 * MIB + MIB / 2);
        let within_next = at_within.set(4 * MIB);
        drop((at_borrower, at_within));
        let _ = (ended(&borrower), ended(&within));
        assert!(grows.iter().all(Result::is_ok), "a realm within its part was refused: {grows:?}");
        assert!(within_next.is_ok() && !within.stopped(), "{within_next:?}");
        assert!(matches!(borrower_next, Err(RunError::StatementMemory { .. })), "{borrower_next:?}");
        assert_eq!(leaving_bytes(), 0);
    }

    /// (2b) WITHIN ONE REALM, THE BORROWER IS REFUSED AND NOT THE STATEMENT
    /// WITHIN ITS SHARE, WHOEVER RUNS THEM. Two queries of one realm, keyed by
    /// two principals, a share of 4 MiB each of a pool of 8 MiB: one borrows
    /// to 7 MiB, the other grows to 3 MiB, within its share, past where the
    /// pool is full, and is answered; the borrower is refused at its next
    /// sizing, and the other answered at its own.
    #[test]
    fn within_one_realm_the_borrower_is_refused_and_not_the_statement_within_its_share() {
        let _held = alone();
        let _pool = Pool::of(8 * MIB, 4 * MIB);
        let principal = |key: u64| {
            Holder::new(HolderKind::Statement, realm_sums(47), 47, key, (true, true), Arc::new(AtomicBool::new(false)))
        };
        let (borrower, within) = (principal(0xa1), principal(0xb2));
        let (mut at_borrower, mut at_within) = (place(&borrower), place(&within));
        at_borrower.set(7 * MIB).expect("borrowing while the pool has room");
        let within_first = at_within.set(3 * MIB);
        let borrower_next = at_borrower.set(7 * MIB + MIB / 2);
        let within_next = at_within.set(3 * MIB + MIB / 2);
        drop((at_borrower, at_within));
        let _ = (ended(&borrower), ended(&within));
        assert!(within_first.is_ok() && within_next.is_ok(), "{within_first:?} {within_next:?}");
        assert!(!within.stopped() && !within.refused.load(Acquire), "the statement within its share was refused");
        assert!(matches!(borrower_next, Err(RunError::StatementMemory { .. })), "{borrower_next:?}");
        assert_eq!(leaving_bytes(), 0);
    }

    /// (A) A WRITER THAT TOOK EFFECT IS NO CANDIDATE, AND THE NEXT LARGEST
    /// REFUSABLE EXCESS IS REFUSED. Three queries of one realm, a share of 2
    /// MiB each of a pool of 6 MiB: a reader borrows to 4 MiB; a writer that
    /// publishes as it runs takes effect and grows to 10 MiB, the largest
    /// excess; a third sizes past its share over the full pool. The reader
    /// is refused, and the writer runs on, never stopped, answered at its
    /// next sizing.
    #[test]
    fn a_writer_that_took_effect_is_no_candidate_and_the_next_largest_refusable_excess_is_refused() {
        let _held = alone();
        let _pool = Pool::of(6 * MIB, 2 * MIB);
        let (reader, writer, sizing) = (query(48, true), query(48, false), query(48, true));
        let (mut at_reader, mut at_writer, mut at_sizing) = (place(&reader), place(&writer), place(&sizing));
        at_reader.set(4 * MIB).expect("borrowing while the pool has room");
        at_writer.set(MIB / 2).expect("within its share");
        with_meter(Some(Arc::clone(&writer)), took_effect);
        at_writer.set(10 * MIB).expect("a writer that took effect is never refused by its share");
        let sized = at_sizing.set(3 * MIB);
        let writer_next = at_writer.set(11 * MIB);
        let leaving = leaving_bytes();
        drop((at_reader, at_writer, at_sizing));
        let ends = [ended(&reader), ended(&writer), ended(&sizing)];
        assert!(sized.is_ok(), "{sized:?}");
        assert!(reader.stopped(), "the next largest refusable excess was not refused");
        assert!(writer_next.is_ok() && !writer.stopped(), "a writer that took effect was refused: {writer_next:?}");
        assert_eq!(leaving, 4 * MIB, "the reader's bytes were not counted as leaving");
        assert_eq!(ends, [Some((4 * MIB, StoppedBy::PoolFull)), None, None]);
        assert_eq!(leaving_bytes(), 0);
    }

    /// (B) LEAVING RETURNS TO NOTHING AFTER A SELF-REFUSAL, by the refused
    /// statement's end while its place still holds its bytes, and by its
    /// meter's drop when no end came.
    #[test]
    fn leaving_returns_to_nothing_after_a_self_refusal() {
        let _held = alone();
        let _pool = Pool::of(MIB, MIB);
        let h = query(49, true);
        let mut at = place(&h);
        let refused = at.set(3 * MIB);
        let leaving = leaving_bytes();
        let end = ended(&h);
        let after_its_end = leaving_bytes();
        drop(at);
        let lost = query(49, true);
        let mut at_lost = place(&lost);
        let refused_again = at_lost.set(2 * MIB);
        let leaving_again = leaving_bytes();
        drop((at_lost, lost));
        assert!(matches!(refused, Err(RunError::StatementMemory { held_mb: 3 })), "{refused:?}");
        assert_eq!(leaving, 3 * MIB, "a refused statement's bytes were not counted as leaving");
        assert_eq!(end, None, "a statement refused on its own thread is not stopped");
        assert_eq!(after_its_end, 0, "its end left its bytes counted as leaving");
        assert!(matches!(refused_again, Err(RunError::StatementMemory { held_mb: 2 })), "{refused_again:?}");
        assert_eq!(leaving_again, 2 * MIB);
        assert_eq!(leaving_bytes(), 0, "a refused meter dropped with its place and no end left bytes counted as leaving");
    }

    /// (B) LEAVING RETURNS TO NOTHING WHEN A REFUSAL FROM ANOTHER THREAD
    /// RACES THE REFUSED STATEMENT'S NORMAL END, whichever lands first. The
    /// end before the refusal's move: the statement ended as it would, no
    /// refusal counted, nothing leaving. The move first: the end answers the
    /// refusal, and takes its bytes off leaving though its place still holds
    /// them.
    #[test]
    fn leaving_returns_to_nothing_when_a_refusal_races_a_normal_end() {
        let _held = alone();
        let _pool = Pool::of(8 * MIB, 4 * MIB);
        // The end lands between the refusal counting it as leaving and the
        // refusal's move: the move is lost.
        let (large, small) = (query(50, true), query(50, true));
        let (mut at_large, mut at_small) = (place(&large), place(&small));
        at_large.set(7 * MIB).expect("borrowing while the pool has room");
        let before = refusals();
        let end_first = Arc::new(Mutex::new(None));
        BEFORE_THE_MOVE.with(|hook| {
            let (large, end_first) = (Arc::clone(&large), Arc::clone(&end_first));
            *hook.borrow_mut() = Some(Box::new(move || {
                let mid = leaving_bytes();
                *end_first.lock().unwrap_or_else(|e| e.into_inner()) = Some((ended(&large), mid));
            }));
        });
        let lost = at_small.set(5 * MIB);
        let counted_lost = refusals();
        let leaving_lost = leaving_bytes();
        let (end_lost, mid) = end_first.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the hook ran");
        drop((at_large, at_small));
        drop((ended(&small), large, small));
        // The move lands, and the end after it.
        let (large, small) = (query(50, true), query(50, true));
        let (mut at_large, mut at_small) = (place(&large), place(&small));
        at_large.set(7 * MIB).expect("borrowing while the pool has room");
        let won = at_small.set(5 * MIB);
        let leaving_won = leaving_bytes();
        let end_won = ended(&large);
        let after_won = leaving_bytes();
        drop((at_large, at_small));
        drop((ended(&small), large, small));
        assert!(lost.is_ok(), "{lost:?}");
        assert_eq!(mid, 7 * MIB, "the refusal did not count the statement as leaving before its move");
        assert_eq!(end_lost, None, "a statement that ended before the refusal's move was answered as refused");
        assert_eq!(counted_lost, before, "a refusal whose move was lost was counted");
        assert_eq!(leaving_lost, 0, "a refusal whose move was lost left bytes counted as leaving");
        assert!(won.is_ok(), "{won:?}");
        assert_eq!(leaving_won, 7 * MIB);
        assert_eq!(end_won, Some((7 * MIB, StoppedBy::PoolFull)));
        assert_eq!(after_won, 0, "its end left its bytes counted as leaving, its place still holding them");
        assert_eq!(leaving_bytes(), 0);
    }

    /// (B) LEAVING RETURNS TO NOTHING WHEN A REFUSED STATEMENT PANICS. A
    /// query borrowing to 7 MiB is refused at another's sizing over the full
    /// pool; its meter is held besides by another handle, as a worker's memo
    /// keeps one. Its thread panics before its end, and the unwinding takes
    /// its bytes off leaving, the meter still a holder.
    #[test]
    fn leaving_returns_to_nothing_when_a_refused_statement_panics() {
        let _held = alone();
        let _pool = Pool::of(8 * MIB, 4 * MIB);
        let (refused, sizing) = (query(51, true), query(51, true));
        refused.grow(7 * MIB);
        let mut at_sizing = place(&sizing);
        let sized = at_sizing.set(5 * MIB);
        let leaving = leaving_bytes();
        let its_own = Arc::clone(&refused);
        let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _entered = Entered {
                meter: Some(its_own),
                _installed: None,
                _flag: None,
            };
            panic!("a refused statement panics before its end");
        }));
        let after = leaving_bytes();
        let still_a_holder = holders().iter().any(|l| l.id == refused.id);
        drop(at_sizing);
        drop((ended(&sizing), refused, sizing));
        assert!(sized.is_ok(), "{sized:?}");
        assert_eq!(leaving, 7 * MIB, "the refused statement's bytes were not counted as leaving");
        assert!(died.is_err(), "the fixture: the statement's thread did not panic");
        assert!(still_a_holder, "the fixture: the meter was dropped with its thread");
        assert_eq!(after, 0, "a refused statement that panicked left its bytes counted as leaving");
        assert_eq!(leaving_bytes(), 0);
    }

    /// THE RECLAIM LINE REFUSES THE LARGEST EXCESS OVER A SHARE FIRST, NOT
    /// THE LARGEST HOLDER (ledgers L-2055, L-2525). A realm of one query
    /// holding 800 MiB and a realm of three, one holding 750 MiB, under a
    /// pool of 1500 MiB: the first's share is three times the second's, so
    /// the second's statement has the larger excess for any count of realms
    /// in flight under twenty, though it holds less. Asked for a byte, the
    /// line refuses it alone; asked again, the other, past its share too.
    #[test]
    fn the_reclaim_line_refuses_the_largest_excess_first_and_not_the_largest_holder() {
        let _held = alone();
        let _pool = Pool::of(1500 * MIB, MIB);
        let alone = query(53, true);
        let (crowded, idle_a, idle_b) = (query(54, true), query(54, true), query(54, true));
        alone.grow(800 * MIB);
        crowded.grow(750 * MIB);
        let first: Vec<u64> = refuse_past_their_share(1).iter().map(|(h, _)| h.look.id).collect();
        let next: Vec<u64> = refuse_past_their_share(1).iter().map(|(h, _)| h.look.id).collect();
        let leaving = leaving_bytes();
        let (crowded_id, alone_id) = (crowded.id, alone.id);
        let by = (ended(&crowded), ended(&alone));
        drop((alone, crowded, idle_a, idle_b));
        assert_eq!(first, vec![crowded_id], "the line refused the largest holder before the largest excess");
        assert_eq!(next, vec![alone_id], "asked again, the line did not refuse the other past its share");
        assert_eq!(leaving, 1550 * MIB, "the refused statements' bytes were not counted as leaving");
        assert_eq!(
            by,
            (Some((750 * MIB, StoppedBy::ReclaimLine)), Some((800 * MIB, StoppedBy::ReclaimLine))),
            "their ends are not answered as the line's refusals"
        );
        assert_eq!(leaving_bytes(), 0);
    }

    /// THE RECLAIM LINE'S FIRST MOVE REFUSES ONLY PAST THE WHOLE POOL
    /// (ledger L-2534). The statements a full pool's rule would refuse at a
    /// sizing go first, before the block cache gives way: the largest excess
    /// over a share of the whole pool, the cache's room in it, as the pool's
    /// refusal, and only while what the pool holds is past it. The realms of
    /// the test above: under a pool of 2000 MiB, which holds both, no one is
    /// refused, however far past a share; under 1500 MiB, the larger excess
    /// alone, which leaves the pool holding less than it; asked again, no one.
    #[test]
    fn the_lines_first_move_refuses_the_largest_excess_past_the_whole_pool_and_no_one_within_it() {
        let _held = alone();
        let _pool = Pool::of(2000 * MIB, MIB);
        let alone = query(57, true);
        let (crowded, idle_a, idle_b) = (query(58, true), query(58, true), query(58, true));
        alone.grow(800 * MIB);
        crowded.grow(750 * MIB);
        let line = LINE_POOL_FULL_REFUSALS.load(Relaxed);
        let within: Vec<u64> = refuse_pool_full_excess(u64::MAX).iter().map(|(h, _)| h.look.id).collect();
        STATEMENT_POOL.store(1500 * MIB, Relaxed);
        let past: Vec<u64> = refuse_pool_full_excess(u64::MAX).iter().map(|(h, _)| h.look.id).collect();
        let again: Vec<u64> = refuse_pool_full_excess(u64::MAX).iter().map(|(h, _)| h.look.id).collect();
        let counted = LINE_POOL_FULL_REFUSALS.load(Relaxed) - line;
        let (crowded_id, by) = (crowded.id, (ended(&crowded), ended(&alone)));
        drop((alone, crowded, idle_a, idle_b));
        assert!(within.is_empty(), "the line's first move refused statements within the whole pool: {within:?}");
        assert_eq!(past, vec![crowded_id], "past the whole pool, the line did not refuse the largest excess alone");
        assert!(again.is_empty(), "the line refused again with the pool holding less than it: {again:?}");
        assert!(counted >= 1, "the refusal was not counted as the line's with the pool full");
        assert_eq!(
            by,
            (Some((750 * MIB, StoppedBy::PoolFull)), None),
            "the refused statement's end is not answered as the pool's refusal, or the other was refused"
        );
        assert_eq!(leaving_bytes(), 0);
    }

    /// THE LINE AND A FULL POOL REFUSE AS THE POOL WITHOUT THE CACHE'S ROOM
    /// WOULD (ledger L-2534's review). Ranked by shares of the whole pool,
    /// the cache's room in it, a statement alone in its realm, with the
    /// larger share, could be left within its share while one of a crowded
    /// realm was refused, where the pool without the room refused the first
    /// and answered the second. A pool of 2,000 MiB, 1,000 MiB of it the
    /// cache's room, and no refusal pool published: X alone in its realm
    /// holds 900 MiB, within its share of 1,000 of the whole pool and 400
    /// past its 500 of the pool without the room; Y, one of three in its
    /// realm, holds 520 MiB, 187 past its 333 and 354 past its 166. A full
    /// pool's choice and the line's, asked for a mebibyte, are X alone.
    #[test]
    fn the_line_and_a_full_pool_refuse_as_the_pool_without_the_cache_room_would() {
        let _held = alone();
        let _pool = Pool::of(2000 * MIB, MIB);
        let room = STATEMENT_POOL_CACHE_ROOM.swap(1000 * MIB, Relaxed);
        let read = REFUSAL_POOL.swap(0, Relaxed);
        let x = query(61, true);
        let (y, idle_a, idle_b) = (query(62, true), query(62, true), query(62, true));
        x.grow(900 * MIB);
        y.grow(520 * MIB);
        let judged = refusal_pool();
        let largest = match largest_excess(&idle_a, 0, judged) {
            Largest::Other(h, _) => Some(h.id),
            Largest::Itself => None,
        };
        let refused: Vec<u64> = refuse_past_their_share(MIB).iter().map(|(h, _)| h.look.id).collect();
        STATEMENT_POOL_CACHE_ROOM.store(room, Relaxed);
        REFUSAL_POOL.store(read, Relaxed);
        let (x_id, y_id) = (x.id, y.id);
        let by = (ended(&x), ended(&y));
        drop((x, y, idle_a, idle_b));
        assert_eq!(judged, 1000 * MIB, "the fixture: the pool a refusal is ranked by is not the pool less its room");
        assert_eq!(largest, Some(x_id), "a full pool's choice was not the larger excess of the pool without the room");
        assert_eq!(refused, vec![x_id], "the line did not refuse as the pool without the room would (y is {y_id})");
        assert_eq!(by.1, None, "the statement the pool without the room answers was refused");
        assert_eq!(leaving_bytes(), 0);
    }

    /// A FULL POOL'S LARGEST EXCESS IS REFUSED AT ITS OWN SIZING THOUGH
    /// WITHIN ITS PUBLISHED SHARE (ledger L-2534's review). Ranked by the pool
    /// without the cache's room, the largest excess may be a statement within
    /// its share of the published pool: one a stop may not take was left by
    /// every other sizing to its own, which passed it within that share, and
    /// a full pool refused no one. The pools of the test above, the cache
    /// unable to give: X, alone in its realm and one a stop may not take,
    /// holds 900 MiB; Y, one of three, sizes to 520 MiB with the pool given
    /// of 1,000 MiB full. Y's sizing goes on, X left to its own; X's next
    /// sizing refuses X, as the pool without the room would.
    #[test]
    fn a_full_pools_largest_excess_is_refused_at_its_own_sizing_though_within_its_published_share() {
        let _held = alone();
        let _pool = Pool::of(2000 * MIB, MIB);
        let room = STATEMENT_POOL_CACHE_ROOM.swap(1000 * MIB, Relaxed);
        let read = REFUSAL_POOL.swap(0, Relaxed);
        // The cache cannot give: no sizing cuts, and the pool given is the
        // pool without the room.
        let latched = CACHE_CUT_LATCHED.swap(1, Relaxed);
        let (full, sizing) = (POOL_FULL_REFUSALS.load(Relaxed), SIZING_POOL_FULL_REFUSALS.load(Relaxed));
        let x = query(63, false);
        let (y, idle_a, idle_b) = (query(64, true), query(64, true), query(64, true));
        let (mut at_x, mut at_y) = (place(&x), place(&y));
        let grew = at_x.set(900 * MIB);
        let y_sized = at_y.set(520 * MIB);
        let x_sized = at_x.set(900 * MIB + 1);
        let moved = (POOL_FULL_REFUSALS.load(Relaxed) - full, SIZING_POOL_FULL_REFUSALS.load(Relaxed) - sizing);
        drop((at_x, at_y));
        CACHE_CUT_LATCHED.store(latched, Relaxed);
        STATEMENT_POOL_CACHE_ROOM.store(room, Relaxed);
        REFUSAL_POOL.store(read, Relaxed);
        let by = (ended(&x), ended(&y));
        drop((x, y, idle_a, idle_b));
        assert!(grew.is_ok(), "the fixture: X was refused before the pool was full: {grew:?}");
        assert!(y_sized.is_ok(), "Y was refused, not X, the larger excess of the pool without the room: {y_sized:?}");
        assert!(matches!(x_sized, Err(RunError::StatementMemory { .. })), "X's own sizing passed it: {x_sized:?}");
        assert_eq!(moved, (1, 1), "the refusal was not counted once, as the pool's at a sizing");
        assert_eq!(by.1, None, "Y was stopped");
        assert_eq!(leaving_bytes(), 0);
    }

    /// THE LINE'S FIRST MOVE REFUSES FOR THE NEED AT MOST (ledger L-2534's
    /// review). The move refused while what the pool held was past the whole
    /// pool, past what was past the reclaim's target: more than the pool
    /// without the room would refuse at the line at the same figures. Three
    /// statements alone in their realms, 700 MiB each, under a pool of 1,000
    /// MiB: asked for a mebibyte, the move refuses one though the pool stays
    /// full; asked for as much as it may, one more.
    #[test]
    fn the_lines_first_move_refuses_for_the_need_at_most() {
        let _held = alone();
        let _pool = Pool::of(1000 * MIB, MIB);
        let read = REFUSAL_POOL.swap(0, Relaxed);
        let runaways: Vec<Arc<Holder>> = (65..68).map(|realm| query(realm, true)).collect();
        for h in &runaways {
            h.grow(700 * MIB);
        }
        let first = refuse_pool_full_excess(MIB).len();
        let held_after_first = pool_held();
        let more = refuse_pool_full_excess(u64::MAX).len();
        REFUSAL_POOL.store(read, Relaxed);
        for h in &runaways {
            let _ = ended(h);
        }
        drop(runaways);
        assert_eq!(first, 1, "the first move refused past the need it was asked for");
        assert!(held_after_first > 1000 * MIB, "the fixture: the pool was not still full after one refusal");
        assert_eq!(more, 1, "asked for as much as it may, the move did not refuse until the pool held no more than it");
        assert_eq!(leaving_bytes(), 0);
    }

    /// A READ WITH A CHEAPER ROAD GIVES UP ONLY WHEN THE POOL IS FULL AND ITS
    /// STATEMENT IS THE LARGEST EXCESS (ledgers L-2404, L-2525). Two queries
    /// of one realm, a share of 4 MiB each of a pool of 8 MiB, one holding 6
    /// MiB and the reader 1 MiB: asked whether 5 MiB would pass its share,
    /// the reader is told no — the other's excess is larger; 9 MiB, yes. With
    /// the other at 1 MiB, the pool has room for 6 MiB: no. A read giving up
    /// at its share that grows to 5 MiB beside the other at 6 MiB does not
    /// give up: the other is refused, and the read goes on.
    #[test]
    fn a_read_gives_up_only_when_the_pool_is_full_and_its_statement_is_the_largest_excess() {
        let _held = alone();
        let _pool = Pool::of(8 * MIB, 4 * MIB);
        let (other, reader) = (query(52, true), query(52, true));
        let mut at_other = place(&other);
        at_other.set(6 * MIB).expect("borrowing while the pool has room");
        let (smaller, larger, roomy, read) = with_meter(Some(Arc::clone(&reader)), || {
            let mut at = Charge::new();
            at.set(MIB).expect("within its share");
            let smaller = at.would_pass_its_share(5 * MIB);
            let larger = at.would_pass_its_share(9 * MIB);
            at_other.set(MIB).expect("within its share");
            let roomy = at.would_pass_its_share(6 * MIB);
            at_other.set(6 * MIB).expect("borrowing while the pool has room");
            let (r, gave_up) = give_up_at_share(|| {
                let mut walk = Charge::new();
                walk.set(4 * MIB)
            });
            (smaller, larger, roomy, (r, gave_up, holds_past_its_share()))
        });
        drop(at_other);
        let _ = (ended(&other), ended(&reader));
        assert!(!smaller, "a read was told it passed its share while another's excess was larger");
        assert!(larger, "a read past the other's excess over a full pool was not told it passed its share");
        assert!(!roomy, "a read was told it passed its share while the pool had room");
        assert!(read.0.is_ok() && read.1.is_none(), "a read gave up while another's excess was larger: {read:?}");
        assert!(other.stopped(), "the larger excess was not refused");
        assert!(!read.2, "the reader holds past its share as its share would refuse it");
        assert_eq!(leaving_bytes(), 0);
    }

    /// THE LARGEST STEP OF EACH KIND IS KEPT (ledger L-2525): a whole
    /// structure charged at once, rows sized as a batch, and a list an
    /// expression builds, each a step larger than any kept so far.
    #[test]
    fn the_largest_step_of_each_kind_is_kept() {
        let _held = alone();
        let h = query(55, true);
        let was: Vec<u64> = LARGEST_STEP_BYTES.iter().map(|s| s.load(Relaxed)).collect();
        let structure = was[Step::Structure as usize] + MIB;
        let row = was[Step::Rows as usize] / 1000 + MIB;
        let values = usize::try_from(was[Step::List as usize] / LIST_VALUE_BYTES).unwrap_or(0) + 8192;
        with_meter(Some(Arc::clone(&h)), || {
            let mut whole = Charge::new();
            whole.set(structure).expect("no pool bounds it");
            let mut rows = Charge::new();
            rows.rows(1000, || row).expect("no pool bounds it");
            list_meter(values).expect("no pool bounds it");
            list_meter(0).expect("the evaluation ended");
        });
        let now: Vec<u64> = LARGEST_STEP_BYTES.iter().map(|s| s.load(Relaxed)).collect();
        let _ = ended(&h);
        assert!(now[Step::Structure as usize] >= structure, "a structure's step was not kept: {now:?}");
        assert!(now[Step::Rows as usize] >= row * 1000, "a batch of rows' step was not kept: {now:?}");
        assert!(
            now[Step::List as usize] >= values as u64 * LIST_VALUE_BYTES,
            "a list's step was not kept: {now:?}"
        );
        assert_eq!(STEP_KINDS, ["rows", "structure", "list"]);
    }

    // ─── What stopped a holder moves with its state (ledger L-2527) ─────────

    /// Every cause of a stop.
    const CAUSES: [StoppedBy; 4] = [StoppedBy::Stop, StoppedBy::ReclaimLine, StoppedBy::OwnShare, StoppedBy::PoolFull];

    /// Stop `h` as `by` stops it, by that cause's own path: a stop for
    /// memory, the reclaim line's refusal, its own share's refusal of a
    /// write it buffered, or a full pool's refusal at another's sizing.
    /// Whether its move landed.
    fn stop_as(h: &Arc<Holder>, by: StoppedBy) -> bool {
        match by {
            StoppedBy::Stop => stop(h.id).is_some(),
            StoppedBy::ReclaimLine => h.refuse_past_share(4 * MIB, Refusal::ReclaimLine).is_some(),
            StoppedBy::OwnShare => {
                h.refuse_own();
                StoppedBy::of_state(h.state.load(Acquire)) == Some(StoppedBy::OwnShare)
            }
            StoppedBy::PoolFull => h.refuse_past_share(4 * MIB, Refusal::PoolFull).is_some(),
        }
    }

    /// What the run answers a statement stopped by `by` with, holding
    /// `held`, as its client is told it: its error, and its message.
    fn told(held: u64, by: StoppedBy) -> (String, String) {
        let e = crate::interp::answer_stopped_for_memory(held, by);
        (format!("{e:?}"), e.to_string())
    }

    /// The cause `by`'s own answer, holding `held`: a stop's is one to run
    /// again, a refusal's the share's refusal.
    fn own_answer(held: u64, by: StoppedBy) -> (String, String) {
        let held_mb = held.div_ceil(MIB);
        let e = match by {
            StoppedBy::Stop => RunError::StoppedForMemory { held_mb },
            StoppedBy::ReclaimLine | StoppedBy::OwnShare | StoppedBy::PoolFull => RunError::StatementMemory { held_mb },
        };
        (format!("{e:?}"), e.to_string())
    }

    /// The stops and the refusals counted: the stops for memory, every
    /// reason's refusals, the full pool's, and the reclaim line's.
    fn stops_and_refusals() -> [u64; 4] {
        [
            MEMORY_STOPS.load(Relaxed),
            STATEMENT_BOUND_REFUSALS.load(Relaxed),
            POOL_FULL_REFUSALS.load(Relaxed),
            RECLAIM_LINE_REFUSALS.load(Relaxed),
        ]
    }

    /// A MOVE LOST TO A STOP OF ANOTHER KIND LEAVES A READING OF THE SAME METER
    /// (ledger L-2527). For each pair of causes, a stop of the second kind
    /// moves a statement holding 5 MiB between the first's start and its
    /// move, and the statement grows by a mebibyte before the first's move
    /// is lost: its end names the winner and reports the last reading taken
    /// before it, 6 MiB, one step from the winner's own and never nothing.
    #[test]
    fn a_move_lost_to_a_stop_of_another_kind_leaves_a_reading_of_the_same_meter() {
        let _held = alone();
        for lost in CAUSES {
            for won in CAUSES.into_iter().filter(|&c| c != lost) {
                let h = query(58, true);
                h.grow(5 * MIB);
                let first = Arc::new(AtomicBool::new(false));
                BEFORE_THE_MOVE.with(|hook| {
                    let (h, first) = (Arc::clone(&h), Arc::clone(&first));
                    *hook.borrow_mut() = Some(Box::new(move || {
                        first.store(stop_as(&h, won), Release);
                        h.grow(MIB);
                    }));
                });
                let landed = stop_as(&h, lost);
                let end = ended(&h);
                drop(h);
                assert!(first.load(Acquire), "{lost:?} lost to {won:?}: the winner's move did not land");
                assert!(!landed, "{lost:?} lost to {won:?}: the loser's move landed");
                assert_eq!(end, Some((6 * MIB, won)), "{lost:?} lost to {won:?}");
                assert_eq!(leaving_bytes(), 0, "{lost:?} lost to {won:?}: bytes left counted as leaving");
            }
        }
    }

    /// A MOVE THAT LANDS AFTER ONE LOST TO A COMMIT REPORTS ITS OWN READING
    /// (ledger L-2527). A statement holding 8 MiB is committing when a stop
    /// of the first kind comes, and its move is lost; the commit gives the
    /// statement back to running, it lets go of 3 MiB, and a stop of the
    /// second kind lands. Its end names the second and reports 5 MiB, what
    /// it held when that move landed, never the 8 MiB the lost one read.
    #[test]
    fn a_move_that_lands_after_one_lost_to_a_commit_reports_its_own_reading() {
        let _held = alone();
        for first in CAUSES {
            for won in CAUSES {
                let h = query(58, true);
                h.grow(8 * MIB);
                assert_eq!(h.state.compare_exchange(RUNNING, COMMITTING, AcqRel, Acquire), Ok(RUNNING));
                assert!(!stop_as(&h, first), "{first:?}: a move landed on a committing statement");
                assert_eq!(h.state.compare_exchange(COMMITTING, RUNNING, AcqRel, Acquire), Ok(COMMITTING));
                h.shrink(3 * MIB);
                let landed = stop_as(&h, won);
                let end = ended(&h);
                drop(h);
                assert!(landed, "{first:?} then {won:?}: the second move did not land");
                assert_eq!(end, Some((5 * MIB, won)), "{first:?} then {won:?}");
                assert_eq!(leaving_bytes(), 0, "{first:?} then {won:?}: bytes left counted as leaving");
            }
        }
    }

    /// AN END THE MOMENT AFTER A STOP'S MOVE ANSWERS WHAT STOPPED IT (ledger
    /// L-2527). What stopped a holder is the state its stop moved it to, in
    /// the one compare-and-swap that stops it. For each cause — a stop for
    /// memory, the reclaim line's refusal, its own share's refusal of a write
    /// it buffered, a full pool's refusal at another's sizing — a statement
    /// holding 5 MiB ends the moment its move lands, before anything else of
    /// the stop: its end names that cause and is answered with that cause's
    /// own error and message, a refusal never as a stop for memory. Its end
    /// once the stop has returned names the same cause, with what it held,
    /// and nothing of it is left counted as leaving.
    #[test]
    fn an_end_the_moment_after_a_stops_move_answers_what_stopped_it() {
        let _held = alone();
        for by in CAUSES {
            let h = query(56, true);
            h.grow(5 * MIB);
            let at_the_move = Arc::new(Mutex::new(None));
            AFTER_THE_MOVE.with(|hook| {
                let (h, at_the_move) = (Arc::clone(&h), Arc::clone(&at_the_move));
                *hook.borrow_mut() = Some(Box::new(move || {
                    *at_the_move.lock().unwrap_or_else(|e| e.into_inner()) = Some(ended(&h));
                }));
            });
            let moved = stop_as(&h, by);
            let racing = at_the_move.lock().unwrap_or_else(|e| e.into_inner()).take();
            let settled = ended(&h);
            let leaving = leaving_bytes();
            drop(h);
            assert!(moved, "{by:?}: its move did not land");
            let Some(Some((racing_held, racing_by))) = racing else {
                panic!("{by:?}: no end ran the moment after the move, or it was not answered as stopped: {racing:?}");
            };
            assert_eq!(racing_by, by, "an end the moment after the move named another cause");
            assert_eq!(racing_held, 5 * MIB, "{by:?}: an end the moment after the move read what it held as {racing_held}");
            let answered = told(racing_held, racing_by);
            assert_eq!(answered, own_answer(racing_held, by), "{by:?}: the end was answered as another cause");
            assert_eq!(
                answered.1.starts_with("stopped to relieve the server's memory"),
                by == StoppedBy::Stop,
                "{by:?}: {}",
                answered.1
            );
            assert_eq!(settled, Some((5 * MIB, by)), "its end once the stop returned");
            assert_eq!(told(5 * MIB, by), own_answer(5 * MIB, by), "{by:?}");
            assert_eq!(leaving, 0, "{by:?}: its end left its bytes counted as leaving");
        }
    }

    /// A STOP OF ANOTHER KIND THAT MOVES FIRST LEAVES ITS OWN CAUSE (ledger
    /// L-2527). For each pair of causes, a stop of the second kind moves a
    /// statement holding 5 MiB between the first's start and its move: the
    /// first's move is lost and leaves nothing of its cause behind, and the
    /// statement's end names the winner, with what it held, answered with
    /// the winner's own error and message. The lost move counts nothing: a
    /// stop for memory is counted by a winning stop alone, a refusal by a
    /// winning refusal from another thread alone — its own share's is counted
    /// by the check that refused it — and a refusal from another thread that
    /// lost gives back what it counted as leaving, the statement's end what
    /// the winner did.
    #[test]
    fn a_stop_of_another_kind_that_moves_first_leaves_its_own_cause() {
        let _held = alone();
        for lost in CAUSES {
            for won in CAUSES.into_iter().filter(|&c| c != lost) {
                let h = query(57, true);
                h.grow(5 * MIB);
                let first = Arc::new(AtomicBool::new(false));
                BEFORE_THE_MOVE.with(|hook| {
                    let (h, first) = (Arc::clone(&h), Arc::clone(&first));
                    *hook.borrow_mut() = Some(Box::new(move || first.store(stop_as(&h, won), Release)));
                });
                let before = stops_and_refusals();
                let landed = stop_as(&h, lost);
                let after = stops_and_refusals();
                let leaving = leaving_bytes();
                let end = ended(&h);
                let left = leaving_bytes();
                drop(h);
                let pair = format!("{lost:?} lost to {won:?}");
                assert!(first.load(Acquire), "{pair}: the winner did not move first");
                assert!(!landed, "{pair}: the lost move landed");
                let Some((held, by)) = end else {
                    panic!("{pair}: its end was not answered as stopped");
                };
                assert_eq!((held, by), (5 * MIB, won), "{pair}: its end did not name the winner");
                assert_eq!(told(held, by), own_answer(5 * MIB, won), "{pair}: its end was not answered as the winner");
                let from_another_thread = matches!(won, StoppedBy::ReclaimLine | StoppedBy::PoolFull);
                let counted: [u64; 4] = std::array::from_fn(|i| after[i] - before[i]);
                let wanted = [
                    won == StoppedBy::Stop,
                    from_another_thread,
                    won == StoppedBy::PoolFull,
                    won == StoppedBy::ReclaimLine,
                ]
                .map(u64::from);
                assert_eq!(counted, wanted, "{pair}: what was counted");
                assert_eq!(leaving, if from_another_thread { 5 * MIB } else { 0 }, "{pair}: what was counted as leaving");
                assert_eq!(left, 0, "{pair}: its end left its bytes counted as leaving");
            }
        }
    }

    // ─── A refusal or a stop beside another's sizing (ledger L-2534, the
    // image's pre-gate) ─────────────────────────────────────────────────────

    /// A STATEMENT REFUSED AT ITS OWN SIZING HAS LEFT THE POOL BEFORE ANOTHER
    /// SIZING CAN PASS IT OVER. Two queries of one realm, each with a share
    /// of 4 MiB of a pool of 8 MiB: the smaller holds 3 MiB, and the larger
    /// sizes to 7 MiB, the pool full, itself the largest excess, and is
    /// refused. The moment it is marked refused, the smaller sizes to 5 MiB,
    /// past its share: the larger is no candidate any more, and the pool
    /// without it holds 5 MiB of 8, so the smaller goes on. Marked before it
    /// was counted as leaving, the larger still filled the pool, the smaller
    /// found itself the largest excess, and was refused in its place.
    #[test]
    fn a_statement_refused_at_its_own_sizing_has_left_the_pool_before_another_can_pass_it_over() {
        let _held = alone();
        let _pool = Pool::of(8 * MIB, 4 * MIB);
        let (large, small) = (query(71, true), query(71, true));
        let (mut at_large, mut at_small) = (place(&large), place(&small));
        at_small.set(3 * MIB).expect("within its share");
        let before = refusals();
        let between = Arc::new(Mutex::new(None));
        AFTER_OWN_MARK.with(|hook| {
            let (small, between) = (Arc::clone(&small), Arc::clone(&between));
            *hook.borrow_mut() = Some(Box::new(move || {
                let mut more = place(&small);
                let answer = more.set(2 * MIB);
                *between.lock().unwrap_or_else(|e| e.into_inner()) = Some((answer, leaving_bytes()));
            }));
        });
        let large_answer = at_large.set(7 * MIB);
        let after = refusals();
        let (small_answer, leaving) = between.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the hook ran");
        drop((at_large, at_small));
        drop((ended(&large), ended(&small), large, small));
        assert!(
            small_answer.is_ok(),
            "a sizing between the mark and the count was refused in the refused statement's place: {small_answer:?}"
        );
        assert!(
            matches!(large_answer, Err(RunError::StatementMemory { .. })),
            "the largest excess was not refused at its own sizing: {large_answer:?}"
        );
        assert_eq!(leaving, 7 * MIB, "the refused statement was marked before it was counted as leaving");
        assert_eq!(after.0 - before.0, 1, "the full pool refused {} statements, not its largest excess alone", after.0 - before.0);
        assert_eq!(leaving_bytes(), 0, "the ends left bytes counted as leaving");
    }

    /// A SIZING JUDGES ITSELF ON THE POOL AS IT STANDS ONCE THE RANKING IS
    /// DONE. The larger borrows to 7 MiB while the pool has room; the smaller
    /// sizes to 5 MiB, past its share, and reads the pool full, 12 MiB of 8.
    /// Between that reading and its ranking, the larger is refused from
    /// another thread, counted as leaving and then marked: the ranking passes
    /// it over and finds the smaller the largest excess. Read once more, the
    /// pool holds 5 MiB of 8, and the smaller goes on. Judged on the reading
    /// before the ranking, it was refused for memory the larger had left.
    #[test]
    fn a_sizing_judges_itself_on_the_pool_as_it_stands_once_the_ranking_is_done() {
        let _held = alone();
        let _pool = Pool::of(8 * MIB, 4 * MIB);
        let (large, small) = (query(72, true), query(72, true));
        let (mut at_large, mut at_small) = (place(&large), place(&small));
        at_large.set(7 * MIB).expect("borrowing while the pool has room");
        let before = refusals();
        BEFORE_THE_RANKING.with(|hook| {
            let large = Arc::clone(&large);
            *hook.borrow_mut() = Some(Box::new(move || {
                let _ = large.refuse_past_share(4 * MIB, Refusal::PoolFull);
            }));
        });
        let small_answer = at_small.set(5 * MIB);
        let after = refusals();
        drop((at_large, at_small));
        let large_end = ended(&large);
        drop((ended(&small), large, small));
        assert!(
            small_answer.is_ok(),
            "a sizing that read the pool full before another's refusal was refused on that reading: {small_answer:?}"
        );
        assert!(matches!(large_end, Some((_, StoppedBy::PoolFull))), "the larger was not refused: {large_end:?}");
        assert_eq!(after.0 - before.0, 1, "refused {} statements, not the larger alone", after.0 - before.0);
        assert_eq!(leaving_bytes(), 0, "the ends left bytes counted as leaving");
    }

    /// A SIZING REFUSES ANOTHER ONLY ON THE POOL AS IT STANDS ONCE THE
    /// RANKING IS DONE. Three queries of one realm, each with a share of 4
    /// MiB of a pool of 12 MiB: the first borrows to 7 MiB and the second to
    /// 5 MiB, the pool just full; the third sizes to 4.5 MiB, past its share,
    /// and reads the pool past full. Between that reading and its ranking,
    /// the first is refused from another thread: the ranking passes it over
    /// and finds the second the largest excess. Read once more, the pool
    /// holds 9.5 MiB of 12, and no one more is refused. Refused on the
    /// reading before the ranking, the second was refused for memory the
    /// first had left.
    #[test]
    fn a_sizing_refuses_another_only_on_the_pool_as_it_stands_once_the_ranking_is_done() {
        let _held = alone();
        let _pool = Pool::of(12 * MIB, 4 * MIB);
        let (first, second, third) = (query(73, true), query(73, true), query(73, true));
        let (mut at_first, mut at_second, mut at_third) = (place(&first), place(&second), place(&third));
        at_first.set(7 * MIB).expect("borrowing while the pool has room");
        at_second.set(5 * MIB).expect("borrowing while the pool has room");
        let before = refusals();
        BEFORE_THE_RANKING.with(|hook| {
            let first = Arc::clone(&first);
            *hook.borrow_mut() = Some(Box::new(move || {
                let _ = first.refuse_past_share(4 * MIB, Refusal::PoolFull);
            }));
        });
        let third_answer = at_third.set(4 * MIB + MIB / 2);
        let after = refusals();
        drop((at_first, at_second, at_third));
        let (first_end, second_end) = (ended(&first), ended(&second));
        drop((ended(&third), first, second, third));
        assert_eq!(
            second_end, None,
            "a sizing that read the pool full before another's refusal refused a second statement on that reading"
        );
        assert!(third_answer.is_ok(), "{third_answer:?}");
        assert!(matches!(first_end, Some((_, StoppedBy::PoolFull))), "the first was not refused: {first_end:?}");
        assert_eq!(after.0 - before.0, 1, "refused {} statements, not the first alone", after.0 - before.0);
        assert_eq!(leaving_bytes(), 0, "the ends left bytes counted as leaving");
    }

    /// A STATEMENT A STOP HAS TAKEN COUNTS IN THE POOL UNTIL IT LETS GO OR
    /// ENDS. A stop that cannot take a committing statement takes nothing.
    /// Then the larger, borrowing 7 MiB of a pool of 8 MiB, is taken by a
    /// stop for memory: nothing of it is counted as leaving, and the pool
    /// holds its 7 MiB still. The smaller sizes to 5 MiB, past its share of
    /// 4 MiB: its sizing judges with the stopped statement, the pool full and
    /// the stopped one no candidate, and refuses the smaller. The smaller's
    /// end gives back what its refusal counted; the stopped one lets go of 6
    /// MiB, and the pool holds the 1 MiB left of it; at its end, nothing.
    #[test]
    fn a_statement_a_stop_has_taken_counts_in_the_pool_until_it_lets_go_or_ends() {
        let _held = alone();
        let _pool = Pool::of(8 * MIB, 4 * MIB);
        let (large, small) = (query(74, true), query(74, true));
        let (mut at_large, mut at_small) = (place(&large), place(&small));
        at_large.set(7 * MIB).expect("borrowing while the pool has room");
        let held_before = pool_held();
        assert_eq!(large.state.compare_exchange(RUNNING, COMMITTING, AcqRel, Acquire), Ok(RUNNING));
        let committing = (stop(large.id), leaving_bytes());
        assert_eq!(large.state.compare_exchange(COMMITTING, RUNNING, AcqRel, Acquire), Ok(COMMITTING));
        let taken = stop(large.id);
        let (leaving, held_at_stop) = (leaving_bytes(), pool_held());
        let before = refusals();
        let small_answer = at_small.set(5 * MIB);
        let after = refusals();
        drop(at_small);
        let small_end = ended(&small);
        let held_once_the_smaller_ended = pool_held();
        let let_go = at_large.set(MIB);
        let held_once_it_let_go = pool_held();
        drop(at_large);
        let large_end = ended(&large);
        let (held_at_end, leaving_at_end) = (pool_held(), leaving_bytes());
        drop((large, small));
        assert_eq!(leaving, 0, "a stopped statement was counted as leaving at its stop");
        assert_eq!(committing, (None, 0), "a stop took a committing statement, or counted it as leaving");
        assert_eq!(taken, Some(7 * MIB), "the stop did not take the larger");
        assert_eq!(held_at_stop, held_before, "the pool let go of a stopped statement's bytes at its stop");
        assert!(
            matches!(small_answer, Err(RunError::StatementMemory { .. })),
            "another's sizing past its share was judged without the stopped statement filling the pool: {small_answer:?}"
        );
        assert_eq!(after.0 - before.0, 1, "the smaller's refusal was not counted once");
        assert_eq!(small_end, None, "the smaller, refused at its own sizing, was answered as stopped");
        assert_eq!(held_once_the_smaller_ended, held_before, "the stopped statement left the pool as the smaller ended");
        assert!(let_go.is_ok(), "a stopped statement letting go was refused: {let_go:?}");
        assert_eq!(held_once_it_let_go, held_before - 6 * MIB, "what the stopped statement let go of stayed in the pool");
        assert!(matches!(large_end, Some((_, StoppedBy::Stop))), "{large_end:?}");
        assert_eq!(held_at_end, held_before - 7 * MIB, "the stopped statement's end left its bytes in the pool");
        assert_eq!(leaving_at_end, 0, "the ends left bytes counted as leaving");
    }

    /// THE CUT STEP IS A 64TH OF THE CEILING, 1 MIB AT LEAST AND 64 MIB AT
    /// MOST (ledger L-2534, the image's pre-gate): 1 MiB at a ceiling of 64
    /// MiB and under it, 16 MiB at 1 GiB, 32 MiB at 2 GiB, 64 MiB at 4 GiB
    /// and at 48 GiB. A test that starts no governor keeps the 64 MiB step.
    #[test]
    fn the_cut_step_is_a_64th_of_the_ceiling_within_1_and_64_mib() {
        for (ceiling, step) in [
            (16 * MIB, MIB),
            (64 * MIB, MIB),
            (1024 * MIB, 16 * MIB),
            (2048 * MIB, 32 * MIB),
            (4096 * MIB, 64 * MIB),
            (48 * 1024 * MIB, 64 * MIB),
        ] {
            assert_eq!(cut_step_for_ceiling(ceiling), step, "the cut step at a ceiling of {} MiB", ceiling / MIB);
        }
        assert_eq!(CACHE_CUT_STEP.load(Relaxed), 64 * MIB, "a test that starts no governor keeps the 64 MiB step");
    }

    /// A STATEMENT REFUSED AT ITS OWN SIZING AND THEN TAKEN BY A STOP IS
    /// COUNTED AS LEAVING ONCE (ledger L-2534, the image's pre-gate). Refused
    /// at its own sizing, a statement holding 9 MiB stays running, counted as
    /// leaving and marked; a stop for memory then takes it, its move the
    /// first. Right after both, what is counted as leaving is the 9 MiB its
    /// own sizing counted, and nothing at its end; its end is answered as the
    /// stop, and the stop moves no refusal counter: a stop counts nothing as
    /// leaving.
    #[test]
    fn a_statement_refused_at_its_own_sizing_and_then_stopped_is_counted_as_leaving_once() {
        let _held = alone();
        let _pool = Pool::of(8 * MIB, 4 * MIB);
        let (large, small) = (query(75, true), query(75, true));
        let mut at_large = place(&large);
        let before = stops_and_refusals();
        let refused = at_large.set(9 * MIB);
        let after_refusal = stops_and_refusals();
        let taken = stop(large.id);
        let after_both = leaving_bytes();
        let after_stop = stops_and_refusals();
        drop(at_large);
        let end = ended(&large);
        let at_end = leaving_bytes();
        drop((ended(&small), large, small));
        assert_eq!(
            after_both,
            9 * MIB,
            "a statement refused at its own sizing and then stopped was counted as leaving {after_both} bytes, holding {}",
            9 * MIB
        );
        assert!(matches!(refused, Err(RunError::StatementMemory { .. })), "its own sizing did not refuse it: {refused:?}");
        assert_eq!(after_refusal[1] - before[1], 1, "its own sizing's refusal was not counted once");
        assert_eq!(taken, Some(9 * MIB), "the stop did not take the statement its own sizing refused");
        assert_eq!(after_stop[0] - after_refusal[0], 1, "the stop was not counted");
        assert_eq!(after_stop[1..], after_refusal[1..], "the stop moved a refusal counter");
        let Some((held, by)) = end else {
            panic!("its end was not answered as stopped");
        };
        assert_eq!(by, StoppedBy::Stop, "its end did not name the stop");
        assert_eq!(told(held, by), own_answer(held, StoppedBy::Stop), "its end was not answered as the stop");
        assert_eq!(at_end, 0, "its end left bytes counted as leaving");
    }

    /// A STATEMENT A STOP TAKES AS ITS OWN SIZING REFUSES IT IS COUNTED AS
    /// LEAVING ONCE (ledger L-2534, the image's pre-gate). A held result of
    /// 9 MiB keeps a pool of 8 MiB full, and is no candidate; a statement
    /// sizes to 5 MiB, past its share, and reads the pool full. Between that
    /// reading and its ranking a stop for memory takes it, and counts
    /// nothing as leaving and marks nothing; the sizing then finds itself the
    /// largest excess, the pool still full with it, counts it as leaving and
    /// counts its refusal. Right after both, what is counted as leaving is
    /// the 5 MiB it holds, and nothing at its end; its end is answered as the
    /// stop, and its own sizing's refusal is counted once.
    #[test]
    fn a_statement_stopped_as_its_own_sizing_refuses_it_is_counted_as_leaving_once() {
        let _held = alone();
        let _pool = Pool::of(8 * MIB, 4 * MIB);
        let result = Holder::new(HolderKind::Result, realm_sums(77), 77, 0, (true, true), Arc::new(AtomicBool::new(false)));
        result.grow(9 * MIB);
        let (large, small) = (query(76, true), query(76, true));
        let mut at_large = place(&large);
        let before = stops_and_refusals();
        let taken = Arc::new(Mutex::new(None));
        BEFORE_THE_RANKING.with(|hook| {
            let (large, taken) = (Arc::clone(&large), Arc::clone(&taken));
            *hook.borrow_mut() = Some(Box::new(move || {
                *taken.lock().unwrap_or_else(|e| e.into_inner()) = Some(stop(large.id));
            }));
        });
        let answer = at_large.set(5 * MIB);
        let after_both = leaving_bytes();
        let after = stops_and_refusals();
        drop(at_large);
        let end = ended(&large);
        let at_end = leaving_bytes();
        drop((ended(&small), large, small, result));
        let taken = taken.lock().unwrap_or_else(|e| e.into_inner()).take();
        assert_eq!(
            after_both,
            5 * MIB,
            "a statement stopped as its own sizing refused it was counted as leaving {after_both} bytes, holding {}",
            5 * MIB
        );
        assert_eq!(taken, Some(Some(5 * MIB)), "the stop did not land between the sizing's reading and its ranking");
        assert!(answer.is_err(), "the sizing of a statement a stop took went on: {answer:?}");
        assert_eq!(after[0] - before[0], 1, "the stop was not counted");
        assert_eq!(
            [after[1] - before[1], after[2] - before[2], after[3] - before[3]],
            [1, 1, 0],
            "its own sizing's refusal, a full pool's, was not counted once"
        );
        let Some((held, by)) = end else {
            panic!("its end was not answered as stopped");
        };
        assert_eq!(by, StoppedBy::Stop, "its end did not name the stop");
        assert_eq!(told(held, by), own_answer(held, StoppedBy::Stop), "its end was not answered as the stop");
        assert_eq!(at_end, 0, "its end left bytes counted as leaving");
    }

    // ─── What a statement's growing buffers hold (ledger L-2622) ───────────

    /// A GROWING BUFFER'S OLD CAPACITY IS HELD ON IT UNTIL ITS HOLD HAS
    /// PASSED (ledger L-2622). A buffer of 64 Ki eight-byte items, full, grows
    /// by one under a meter: its old buffer's 512 KiB is held, apart from
    /// what its place charges, through the governor's next turn and given
    /// back at the one after. A buffer under 256 KiB grows uncharged.
    #[test]
    fn a_growing_buffers_old_capacity_is_held_on_it_until_its_hold_has_passed() {
        let _held = alone();
        set_governed();
        let h = test_meter(78);
        let (small, grown, old) = with_meter(Some(Arc::clone(&h)), || {
            let mut little: Vec<u64> = Vec::with_capacity(1024);
            little.resize(1024, 1);
            push_growing(&mut little, 2).expect("a small buffer grows");
            let small = h.held();
            let mut v: Vec<u64> = Vec::with_capacity(1 << 16);
            v.resize(1 << 16, 1);
            let old = v.capacity() as u64 * 8;
            push_growing(&mut v, 2).expect("within any share");
            (small, h.held(), old)
        });
        h.turn_old_buffers();
        let through_one_turn = h.held();
        h.turn_old_buffers();
        let after = h.held();
        assert_eq!(small, 0, "a buffer under 256 KiB was charged its growth: {small} bytes");
        assert_eq!(grown, old, "the old buffer of {old} bytes was not charged as its buffer grew: the meter held {grown}");
        assert_eq!(through_one_turn, old, "the old buffer was given back before its hold had passed");
        assert_eq!(after, 0, "the old buffer was not given back once its hold had passed: the meter held {after}");
    }

    /// A GROWING BUFFER PAST ITS STATEMENT'S SHARE IS REFUSED BEFORE IT GROWS
    /// (ledger L-2622). Two queries of one realm, each with a share of 1 MiB
    /// of a pool of 2 MiB: the larger holds 1.5 MiB, and a full buffer of
    /// 1 MiB of its grows: the old buffer charged first takes the pool past
    /// full, and the statement is refused with the buffer as it was.
    #[test]
    fn a_growing_buffer_past_its_statements_share_is_refused_before_it_grows() {
        let _held = alone();
        set_governed();
        let _pool = Pool::of(2 * MIB, MIB);
        let (large, small) = (query(79, true), query(79, true));
        let mut at_large = place(&large);
        at_large.set(MIB + MIB / 2).expect("borrowing while the pool has room");
        let (answer, before, after) = with_meter(Some(Arc::clone(&large)), || {
            let mut v: Vec<u64> = Vec::with_capacity(1 << 17);
            v.resize(1 << 17, 1);
            let before = v.capacity();
            let answer = push_growing(&mut v, 2);
            (answer, before, v.capacity())
        });
        drop(at_large);
        drop((ended(&large), ended(&small), large, small));
        assert!(
            matches!(answer, Err(RunError::StatementMemory { .. })),
            "a growth past the statement's share was not refused: {answer:?}"
        );
        assert_eq!(after, before, "the buffer grew before its growth was refused");
    }

    /// Grow `v` from nothing to `items` eight-byte items, each step a full
    /// buffer growing as `push_growing` grows it.
    fn grown_to(v: &mut Vec<u64>, items: usize) {
        while v.capacity() < items {
            let more = v.capacity() - v.len() + 1;
            reserve_growing(v, more).expect("within any share");
            v.resize(v.capacity(), 0);
        }
    }

    /// The old buffers of one buffer of eight-byte items grown from nothing
    /// to 1 MiB, as held: those of 256 and 512 KiB.
    const ONE_SET: u64 = 768 * 1024;

    /// A THOUSAND LISTS IN A ROW HOLD THEIR OLD BUFFERS ONCE, BY SIZE (ledger
    /// L-2622): each grows from nothing to 1 MiB through the same sizes, and
    /// each growth takes off the old buffer of its new size the list before
    /// let go of. Summed, they were charged a thousand times over.
    #[test]
    fn a_thousand_lists_in_a_row_hold_their_old_buffers_once() {
        let _held = alone();
        set_governed();
        let h = test_meter(81);
        with_meter(Some(Arc::clone(&h)), || {
            for _ in 0..1_000 {
                let mut v: Vec<u64> = Vec::new();
                grown_to(&mut v, 1 << 17);
            }
        });
        let held = h.held();
        assert!(held >= ONE_SET, "the fixture: one list's old buffers are held, {held} bytes");
        assert!(
            held <= 2 * ONE_SET,
            "a thousand lists in a row held {held} bytes of old buffers, more than two lists' {}",
            2 * ONE_SET
        );
    }

    /// TWO LISTS ALIVE AT ONCE HOLD BOTH THEIR OLD BUFFERS (ledger L-2622):
    /// grown side by side, neither's growth finds an old buffer of its new
    /// size the other let go of.
    #[test]
    fn two_lists_alive_at_once_hold_both_their_old_buffers() {
        let _held = alone();
        set_governed();
        let h = test_meter(82);
        with_meter(Some(Arc::clone(&h)), || {
            let (mut a, mut b): (Vec<u64>, Vec<u64>) = (Vec::new(), Vec::new());
            while a.capacity() < 1 << 17 {
                for v in [&mut a, &mut b] {
                    let more = v.capacity() - v.len() + 1;
                    reserve_growing(v, more).expect("within any share");
                    v.resize(v.capacity(), 0);
                }
            }
        });
        assert_eq!(h.held(), 2 * ONE_SET, "two lists alive at once did not hold both their old buffers");
    }

    /// A GROWING BUFFER'S COPY IS AN ADVANCE UNTIL IT IS MADE (ledger
    /// L-2622): as the copy of a full buffer of 512 KiB is about to be made,
    /// its statement counts the old buffer it was charged as not made yet,
    /// and nothing once the buffer has grown.
    #[test]
    fn a_growing_buffers_copy_is_an_advance_until_it_is_made() {
        let _held = alone();
        set_governed();
        let h = test_meter(83);
        let during = std::rc::Rc::new(std::cell::Cell::new(0i64));
        let (seen, h2) = (std::rc::Rc::clone(&during), Arc::clone(&h));
        BEFORE_RESERVE.with(|hook| *hook.borrow_mut() = Some(Box::new(move || seen.set(h2.advance.load(Acquire)))));
        let old = with_meter(Some(Arc::clone(&h)), || {
            let mut v: Vec<u64> = Vec::with_capacity(1 << 16);
            v.resize(1 << 16, 1);
            push_growing(&mut v, 2).expect("within any share");
            (1u64 << 16) * 8
        });
        BEFORE_RESERVE.with(|hook| *hook.borrow_mut() = None);
        assert_eq!(during.get(), old as i64, "the copy was not told as an advance as it was made");
        assert_eq!(h.advance.load(Acquire), 0, "the copy was still told as an advance once it was made");
    }

    /// TWO BUILDERS OF ONE STATEMENT TELL THEIR OWN ADVANCES (ledger L-2622):
    /// their tells interleaved as no swap of one count survives — 8, 5, 4,
    /// 1, 0, 0 — the statement counts their sum at every step and nothing at
    /// the end; and two threads of it, a thousand guards each, leave nothing.
    #[test]
    fn two_builders_of_one_statement_tell_their_own_advances() {
        let _held = alone();
        let h = test_meter(84);
        let (mut a, mut b) = (AdvanceTold::to(Some(Arc::clone(&h))), AdvanceTold::to(Some(Arc::clone(&h))));
        for (which, told, sum) in [(0, 8, 8), (1, 5, 13), (0, 4, 9), (1, 1, 5), (0, 0, 1), (1, 0, 0)] {
            if which == 0 { a.tell(told) } else { b.tell(told) }
            assert_eq!(h.advance.load(Acquire), sum, "two builders' advances were not their sum after {which} told {told}");
        }
        drop((a, b));
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| {
                    for i in 0..1_000u64 {
                        let mut g = AdvanceTold::to(Some(Arc::clone(&h)));
                        g.tell(i * 8);
                        g.tell(i * 4);
                    }
                });
            }
        });
        assert_eq!(h.advance.load(Acquire), 0, "two threads of one statement left an advance told");
    }

    /// AN ADVANCE LEFT TOLD COMES OFF WITH ITS STATEMENT, COUNTED AS A
    /// CORRECTION (ledger L-2622): a statement ends with 1,000 bytes told
    /// that no guard takes back; they come off the process's advance, and
    /// one correction of 1,000 bytes is counted.
    #[test]
    fn an_advance_left_told_comes_off_with_its_statement_as_a_correction() {
        let _held = alone();
        let (n0, b0) = (ADVANCE_CORRECTIONS.load(Acquire), ADVANCE_CORRECTED_BYTES.load(Acquire));
        let h = test_meter(85);
        h.move_advance(1_000);
        drop(h);
        assert_eq!(ADVANCE_CORRECTIONS.load(Acquire) - n0, 1, "an advance left told at a statement's end was not counted");
        assert_eq!(ADVANCE_CORRECTED_BYTES.load(Acquire) - b0, 1_000, "the correction did not count the bytes left told");
    }

    /// A REFUSED STATEMENT'S OLD BUFFERS STAY COUNTED AT ITS REFUSAL (ledger
    /// L-2622): holding 1 MiB at its places and 512 KiB of old buffers, it is
    /// refused; 1 MiB leaves the pool's reckoning, the old buffers stay in it.
    #[test]
    fn a_refused_statements_old_buffers_stay_counted_at_its_refusal() {
        let _held = alone();
        let h = query(86, true);
        let mut at = place(&h);
        at.set(MIB).expect("within any share");
        drop(h.grew_where(512 * 1024, MIB, true));
        let refused = h.refuse_past_share_of(MIB, 2 * MIB, Refusal::PoolFull);
        let leaving = h.leaving.load(Acquire);
        drop(at);
        let _ = ended(&h);
        assert_eq!(refused, Some(MIB + 512 * 1024), "the fixture: refused, holding both");
        assert_eq!(leaving, MIB, "a refused statement's old buffers left the pool's reckoning at its refusal");
    }

    /// A GROWING BUFFER'S FIRST CAPACITY IS A VECTOR'S (ledger L-2622): four
    /// items of eight bytes, then doubling; eight of one byte; one of two
    /// kibibytes. Grown to exactly what they needed, the first four took
    /// three allocations.
    #[test]
    fn a_growing_buffers_first_capacity_is_a_vectors() {
        let mut words: Vec<u64> = Vec::new();
        let mut caps = Vec::new();
        for i in 0..9 {
            push_growing(&mut words, i).expect("no meter on the thread");
            caps.push(words.capacity());
        }
        assert_eq!(caps, [4, 4, 4, 4, 8, 8, 8, 8, 16], "a buffer of eight-byte items did not grow as a vector does");
        let mut bytes: Vec<u8> = Vec::new();
        push_growing(&mut bytes, 1).expect("no meter on the thread");
        assert_eq!(bytes.capacity(), 8, "a buffer of bytes did not take eight at its first allocation");
        let mut blocks: Vec<[u8; 2048]> = Vec::new();
        push_growing(&mut blocks, [0; 2048]).expect("no meter on the thread");
        assert_eq!(blocks.capacity(), 1, "a buffer of large items did not take one at its first allocation");
    }

    /// WITH NO GOVERNOR NO OLD BUFFER IS HELD (ledger L-2622): nothing would
    /// give it back.
    #[test]
    fn with_no_governor_no_old_buffer_is_held() {
        let _held = alone();
        let h = test_meter(87);
        drop(h.grew_where(512 * 1024, MIB, false));
        assert_eq!(h.held(), 0, "an old buffer was held where no governor gives it back");
    }

    /// A CHARGE IN ADVANCE IS ROOM NO OTHER STATEMENT IS GRANTED (ledger
    /// L-2622): two queries of one realm in a pool of 2 MiB, each with a share
    /// of 1 MiB; one is charged 1.5 MiB before it makes any of it, told as an
    /// advance; the other asks for 1.25 MiB, past its share, and the pool is
    /// full with both: one of them is refused, the largest excess. (Asking
    /// for its share and no more it would be answered, whatever the pool
    /// holds.) The advance is kept out of what stands beside the pool,
    /// never out of what the pool holds.
    #[test]
    fn a_charge_in_advance_is_room_no_other_statement_is_granted() {
        let _held = alone();
        let _pool = Pool::of(2 * MIB, MIB);
        let (ahead, other) = (query(88, true), query(88, true));
        let mut told = AdvanceTold::to(Some(Arc::clone(&ahead)));
        told.tell(MIB + MIB / 2);
        let mut at_ahead = place(&ahead);
        at_ahead.set(MIB + MIB / 2).expect("the first charge, while the pool has room");
        let mut at_other = place(&other);
        let answer = at_other.set(MIB + MIB / 4);
        let refused = answer.is_err() || ahead.stopped();
        drop((told, at_ahead, at_other));
        drop((ended(&ahead), ended(&other), ahead, other));
        assert!(
            refused,
            "the pool was not full: a statement was granted room another was charged in advance and had not made yet"
        );
    }

    /// A KEPT VALUE IS TOLD BY ITS BYTES, NOT ONLY BY ITS COUNT (ledger
    /// L-2622): a thousand texts of a mebibyte kept one by one, the meter
    /// never more than a step and an item's weight behind what is kept; and
    /// 1,024 items of nothing told all the same.
    #[test]
    fn a_kept_value_is_told_by_its_bytes_not_only_by_its_count() {
        let _held = alone();
        let h = test_meter(89);
        let behind = with_meter(Some(Arc::clone(&h)), || {
            let mut kept = KeptCharge::new();
            let mut most = 0u64;
            for i in 1..=1_000u64 {
                kept.add(MIB).expect("no pool");
                most = most.max((i * MIB).saturating_sub(h.held()));
            }
            most
        });
        assert!(
            behind <= MIB + KEPT_ITEM_WEIGHT,
            "kept texts stood {behind} bytes ahead of what the meter was told, past a step"
        );
        let small = test_meter(90);
        let told = with_meter(Some(Arc::clone(&small)), || {
            let mut kept = KeptCharge::new();
            for _ in 0..1_024 {
                kept.add(1).expect("no pool");
            }
            small.held()
        });
        assert_eq!(told, 1_024, "1,024 small items were not told");
    }

    /// A HANDOVER MOVES A CHARGE, NOT THE SUM (ledger L-2622): two charges of
    /// 3 and 5 MiB on one statement's meter; the first takes over the second,
    /// and the meter holds 8 MiB before, after and at its most; the charge
    /// left goes back whole as it drops. One that told no meter is charged as
    /// new when it is taken over.
    #[test]
    fn a_handover_moves_a_charge_and_not_the_sum() {
        let _held = alone();
        let h = test_meter(92);
        let (before, after, kept) = with_meter(Some(Arc::clone(&h)), || {
            let (mut a, mut b) = (KeptCharge::new(), KeptCharge::new());
            a.add(3 * MIB).expect("no pool");
            b.add(5 * MIB).expect("no pool");
            let before = h.held();
            a.take_over(b).expect("no pool");
            let after = h.held();
            let kept = a.bytes();
            drop(a);
            (before, after, kept)
        });
        assert_eq!(before, 8 * MIB, "the fixture: two charges told");
        assert_eq!(after, before, "a handover moved the statement's sum");
        assert_eq!(h.peak(), before, "a handover raised the sum on its way: the peak is {}", h.peak());
        assert_eq!(kept, 8 * MIB, "the charge left did not keep what both kept");
        assert_eq!(h.held(), 0, "the charge left did not give back what both told");
        let unmetered = KeptCharge::new();
        let m = test_meter(93);
        let held = with_meter(Some(Arc::clone(&m)), || {
            let mut a = KeptCharge::new();
            let mut b = unmetered;
            b.add(2 * MIB).expect("no meter");
            a.take_over(b).expect("no pool");
            m.held()
        });
        assert_eq!(held, 2 * MIB, "what a charge to no meter kept was not charged when taken over");
    }

    /// A HANDOVER TELLS WHAT IS UNTOLD PAST A STEP (ledger L-2622, the
    /// reviewer's line): two charges keep 600 KiB each, told to no one yet;
    /// handed over, the 1,200 KiB past a step are told at once, as no further
    /// item may come to tell them.
    #[test]
    fn a_handover_tells_what_is_untold_past_a_step() {
        let _held = alone();
        let h = test_meter(95);
        let (untold, told, kept) = with_meter(Some(Arc::clone(&h)), || {
            let (mut a, mut b) = (KeptCharge::new(), KeptCharge::new());
            a.add(600 * 1024).expect("no pool");
            b.add(600 * 1024).expect("no pool");
            let untold = h.held();
            a.take_over(b).expect("no pool");
            (untold, h.held(), a.bytes())
        });
        assert_eq!(untold, 0, "the fixture: under a step, nothing was told before the handover");
        assert_eq!(told, kept, "the handover left {kept} bytes past a step untold: the meter held {told}");
    }

    /// TWO PARTIALS OF FOUR TENTHS OF A SHARE EACH ARE ANSWERED (ledger
    /// L-2622, the reviewer's): a statement alone, a pool and a share of
    /// 10 MiB, two charges of 4 MiB merged by a handover. Charged first and let
    /// go of after, the merge stood at 12 MiB and was refused.
    #[test]
    fn two_partials_of_four_tenths_of_a_share_are_answered() {
        let _held = alone();
        let _pool = Pool::of(10 * MIB, 10 * MIB);
        let q = query(94, true);
        let merged = with_meter(Some(Arc::clone(&q)), || {
            let (mut a, mut b) = (KeptCharge::new(), KeptCharge::new());
            a.add(4 * MIB).expect("four tenths of the share fit");
            b.add(4 * MIB).expect("four tenths of the share fit");
            a.take_over(b)
        });
        let _ = ended(&q);
        assert!(merged.is_ok(), "two partials of four tenths of a share were refused at their merge: {merged:?}");
    }

    /// THE GOVERNOR READS IN ORDER (ledger L-2622): growth so far discarded,
    /// the advance, the process's memory, the statements' bytes, and growth
    /// again last — only what was charged while it read is counted.
    #[test]
    fn the_governor_reads_in_order_and_counts_only_what_was_charged_while_it_read() {
        let calls = std::cell::RefCell::new(Vec::new());
        let mut taken = [7u64, 3].into_iter();
        let (process, statements, advance, grown) = read_in_order_with(
            || {
                calls.borrow_mut().push("growth");
                taken.next().unwrap_or(0)
            },
            || {
                calls.borrow_mut().push("advance");
                11
            },
            || {
                calls.borrow_mut().push("process");
                13u64
            },
            || {
                calls.borrow_mut().push("statements");
                17
            },
        );
        assert_eq!(
            calls.into_inner(),
            ["growth", "advance", "process", "statements", "growth"],
            "the governor read out of order"
        );
        assert_eq!((process, statements, advance), (13, 17, 11), "the fixture: what was read");
        assert_eq!(grown, 3, "growth from before the reading was counted as charged while it read");
    }
}
