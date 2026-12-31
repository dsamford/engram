//! What a graph gives back under memory pressure (ledger L-1976, L-2055).
//!
//! # The defect this closes
//!
//! The server's memory governor refuses new statements past its high-water
//! mark and admits them again only at or under its low-water mark. Nothing
//! the engine held ever fell: the block cache evicted only to make room for
//! a block, adjacency tables and label memberships stayed until a share was
//! lowered, and a declared index was never let go of (L-1959). So once a
//! transient took the process past the high-water mark, a settled figure
//! anywhere between the two marks meant every statement refused for as long
//! as the process ran: on the benchmark machine, at a loaded server's shape, 1,110 refusals
//! and the process at 19,945 of 21,800 MiB after the mix, idle and refusing.
//!
//! The first reclaim weighed every byte alike and never stopped (L-2055). On
//! A loaded server (rc.327) it let go of the structures that kept statements'
//! memory small — adjacency, label memberships, and some 300 declared
//! indexes, most of them holding nothing measurable — while the statements
//! after it scanned what those had answered, and grew memory faster than
//! the reclaim freed it. The hot point poll on `Gorse`'s
//! composite index, a few megabytes a call before, grew the process by
//! 1,225 MB a call once its indexes were gone.
//!
//! # What a graph gives back
//!
//! The server's memory reclaim (`engram-server`) takes, rung by rung, what
//! each graph holds for SPEED alone, until the process is back under its
//! reclaim target ([`crate::interp::MEMORY_RECLAIM_TARGET_PCT`]):
//!
//! 1. the paged store's block cache, down to its floor (the store's, not a
//!    graph's: `BlockCache::set_target_bytes`);
//! 2. the range indexes the store loaded from the graph's sidecars that no
//!    slot has adopted (the files stay), then undeclared range and composite
//!    indexes, then the change feed's index of the graph's log by key;
//! 3. the projections algorithms ran over, every graph's and every view's
//!    (`algo::kept_projections`), then cached property columns, and the
//!    algorithms' results a file gives again;
//! 4. adjacency tables;
//! 5. label memberships, the all-nodes view kept;
//! 6. declared indexes, last, each named in the log the first time.
//!
//! Within a rung, the largest bytes times epochs idle go first. Three rules
//! hold at every rung ([`Graph::reclaimable`], [`Graph::reclaim`]):
//!
//! - **Nothing small goes.** A structure under [`RECLAIM_SMALL_FLOOR`] (1
//!   MiB) is never let go of: it frees almost nothing, and its seeks turn
//!   into scans of its label.
//! - **Nothing hot goes at first.** A structure a running statement sought
//!   within the last [`RECLAIM_HOT_EPOCHS`] use epochs (300, thirty seconds
//!   at the reclaim's wake of 100 ms) is HOT, and the reclaim's first pass
//!   takes cold structures alone. Stamped by statements only — a warm, a
//!   restore, the idle persist or maintenance make nothing hot.
//! - **A hot membership never goes.** Its next reader rebuilds it at once,
//!   with nothing to bound the rebuild; the all-nodes view is never let go
//!   of either.
//! - **What is read on a period goes after what is not.** A structure idle
//!   past the hot window but under one and a half times the PERIOD of its
//!   reads — the longer of the last two gaps between distinct statement
//!   reads of it, each of [`RECLAIM_PERIOD_MIN`] (50 epochs) to
//!   [`RECLAIM_PERIOD_MAX`] (3,000, five minutes) epochs — is WARM: the first
//!   pass passes it over, and [`Graph::reclaim_warm`] takes it, rung by rung,
//!   once the cold rungs have not covered what is past the target, before
//!   any statement is refused or stopped (ledger L-2398). On a loaded server a
//!   label's columns read every minute were cold for half of every minute,
//!   and, among the largest, went first at each hourly burst; the next
//!   minute's statements walked the label of 1.23M members again, running
//!   17 to 60 s against 1.4 to 2.3 s with the columns held. A gap past the
//!   cap makes no period: what is read once an hour is judged by the hot
//!   window alone. A declared index is not held warm: it goes after
//!   statements, as it did.
//! - **An adjacency table read again within its rebuild time is HELD**
//!   (unit B). Each table records what its last build took, in thousandths
//!   of a use epoch: the whole of the build thread's walk that built it,
//!   whatever other tables rode it, or a reader's own build; a table never
//!   built here is judged by its entries at the process's measured rate. A warm
//!   table whose period is under five times that
//!   ([`HELD_WITHIN_REBUILDS`]) is passed over by the cold and the warm
//!   passes, counted, and [`Graph::reclaim_held`] takes it after them, the
//!   largest period over rebuild time first, before any statement is
//!   stopped: let go of, it is soon asked for again, and its readers walk
//!   node rows at many times a table's cost while it is rebuilt.
//! - **What no statement has read since it was built goes before the block
//!   cache.** An adjacency table or label membership built into an empty
//!   slot for no statement — by the warm at boot, a compaction's fold, the
//!   build thread with no reader asking, maintenance — and sought by no
//!   statement since, is taken by [`Graph::reclaim_unread`] before the
//!   server cuts the cache, once past its grace: five times its measured
//!   rebuild time ([`HELD_WITHIN_REBUILDS`]), never less than the hot
//!   window, counted from the later of its build and the moment the server
//!   began serving statements ([`SERVING_SINCE`]); nothing while a server
//!   has not begun serving, and no adjacency table while the process has
//!   measured no adjacency build to price one by. It saves no reader any
//!   time while every statement reads through the cache, which a step cut
//!   to its floor first. A publish over a published snapshot (a fold's, a
//!   repair's) keeps a structure read or unread as it was. A slot a
//!   statement sought while it was empty is read when it is filled, by
//!   whatever fills it: a fold that builds a table a reader asked for with
//!   the degree gate shut builds it for that reader, however long ago the
//!   asking was, and the table is left to the cold pass.
//!
//! Hot structures of [`RECLAIM_HOT_TIER_FLOOR`] (64 MiB) or more form a
//! last tier, taken only by [`Graph::reclaim_hot`], when the server has
//! stopped statements first and memory is still past its high-water mark,
//! or while statements are refused for want of the pool; declared indexes
//! last there too. The server asks for the declared rung after statements:
//! its cold ones in the ladder, or in a probe of a paused descent, once what
//! statements, held results and open transactions hold could not cover what
//! is past its target, and otherwise in that last tier, under the same rule
//! but for the 95% steps, before any hot structure; a hot one only past 95%
//! of the ceiling (ledger L-2055 and the post-RC 3o review).
//!
//! An index a slot adopted whole from the graph's sidecar is the store's
//! copy itself, shared by the slot and the store's map: it is counted, and
//! let go of, at its slot's rung, the store's copy with the slot.
//!
//! Each is a structure whose absence is a path the engine already serves —
//! a seek scans its label, a hop walks its node's rows, a membership is read
//! again, a column gathered — so every answer is the same before and after.
//! A structure a statement holds is left: letting it go frees nothing until
//! the statement ends, and the next statement would build a second copy
//! beside it. One being built is left: what its build publishes would go
//! into a slot the cache no longer holds. A point-in-time view gives back
//! nothing: what it holds goes with it.
//!
//! A declared index let go of is remembered ([`Graph::declared_let_go`]) and
//! built again by [`Graph::restore_declared_let_go`], under the build budget,
//! once the server has seen the pressure gone; a statement's first seek of
//! it builds it sooner, judged against the high-water mark rather than the
//! low, since the scan its seek would make reads what the build reads.
//!
//! The engine reads no clock and starts no thread: the server's reclaim
//! thread asks, a rung, a tier and a number of bytes at a time, and moves
//! the use epoch once a wake ([`advance_use_epoch`]).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed};
use std::sync::atomic::{AtomicU32, AtomicU64};

use engram_observe::counted;

use crate::build_budget::{self, IndexSlot};
use crate::{CachedIndex, Graph, PropColumn, PropColumnCache, RoomUnder, composite_held, counters, range_held};

/// A structure under this many bytes is never let go of under memory
/// pressure, at any rung or tier (default 1 MiB): it frees almost nothing,
/// and its seeks turn into scans of its label (ledger L-2055). On a loaded server
/// one step let go of some 300 declared indexes, 245 of them under a
/// megabyte, and a point poll on them grew the process by a gigabyte a
/// call. An atomic so that a test of the ladder at a small scale lowers it.
pub static RECLAIM_SMALL_FLOOR: AtomicU64 = AtomicU64::new(1 << 20);

/// A structure a running statement sought within this many use epochs is
/// hot (default 300: thirty seconds at the server's reclaim wake of 100 ms,
/// one epoch a wake), and the reclaim's first pass passes it over: a hot
/// structure let go of is built again, or scanned around, by the next
/// statement that seeks it. An atomic so that a test lowers it.
pub static RECLAIM_HOT_EPOCHS: AtomicU32 = AtomicU32::new(300);

/// Hot structures of at least this many bytes (default 64 MiB) form the
/// reclaim's last tier ([`Graph::reclaim_hot`]): large enough that letting
/// one go relieves the process, taken only once stopping statements did not.
pub static RECLAIM_HOT_TIER_FLOOR: AtomicU64 = AtomicU64::new(64 << 20);

/// The fewest use epochs between two statement reads of a structure that
/// make a gap of its period (default 50: five seconds at the server's
/// wake): reads closer together are one burst of reads, a statement's or
/// statements' started together, and make no period (ledger L-2398). An
/// atomic so that a test lowers it.
pub static RECLAIM_PERIOD_MIN: AtomicU32 = AtomicU32::new(50);

/// The most use epochs between two statement reads of a structure that make
/// a gap of its period (default 3,000: five minutes at the server's wake;
/// at most `u16::MAX`): a longer gap makes none, and what is read less often
/// is judged by the hot window alone (ledger L-2398). An atomic so that a
/// test lowers it.
pub static RECLAIM_PERIOD_MAX: AtomicU32 = AtomicU32::new(3_000);

/// An adjacency table read on a period under this many times its rebuild
/// time is HELD (unit B): neither the cold pass nor the warm pass takes it,
/// and the HELD rung ([`Graph::reclaim_held`]) takes it after them, before
/// any statement is stopped. A ratio of two figures measured per table, its
/// read period P and its rebuild time R, not a size: a table let go of at
/// every period and built again would spend more than a fifth of its time
/// (R/P) rebuilding, its readers walking node rows meanwhile at about 25
/// times a table's cost per row on a loaded server. Five holds the case the rule
/// was written for, a table rebuilt in 38 s and read every three minutes
/// (P/R 4.7). A HELD table is still let go of before any statement is
/// stopped, so what holding it costs is a deeper cut elsewhere first: the
/// block cache to its floor, and the cold and warm structures of every
/// rung. It stands until the reclaim orders what it lets go of by measured
/// cost per byte. A constant, not a lever.
pub const HELD_WITHIN_REBUILDS: u64 = 5;

/// What every measured adjacency build took together, in thousandths of a
/// use epoch, and the entries they built (unit B): the process's rate, by
/// which a table with no measured build of its own is judged
/// ([`adj_rebuild`]).
static ADJ_BUILD_MILLI_EPOCHS: AtomicU64 = AtomicU64::new(0);

/// The entries of every measured adjacency build together
/// ([`ADJ_BUILD_MILLI_EPOCHS`]).
static ADJ_BUILD_ENTRIES: AtomicU64 = AtomicU64::new(0);

/// The use epoch: a count, not a clock, moved on once a reclaim wake by the
/// server ([`advance_use_epoch`]). Engine tests drive it; the library, which
/// runs no reclaim, never does.
static USE_EPOCH: AtomicU32 = AtomicU32::new(1);

/// The use epoch the server began serving statements in, its first
/// listener's accept loop starting or its first in-process connection
/// ([`note_serving_began`]); [`SERVING_NOT_YET`] from the server's start
/// until then ([`note_server_starting`]); 0 for the library, which serves
/// none. The unread pass counts a structure's grace from the later of its
/// fill and this (the reclaim's `unread_state`): what a boot's warm built before any
/// statement could arrive is left its whole grace against readers that
/// exist, and nothing is past its grace while a server has not begun
/// serving, so a step during its warm does not take what the warm just
/// built while it builds on. Public so a test can set it and put it back,
/// as it does the reclaim's thresholds.
pub static SERVING_SINCE: AtomicU32 = AtomicU32::new(0);

/// [`SERVING_SINCE`] from a server's start until it begins serving.
pub const SERVING_NOT_YET: u32 = u32::MAX;

/// A server starts: until it begins serving ([`note_serving_began`]),
/// nothing is past its grace for the unread pass. Nothing where serving
/// has begun already.
pub fn note_server_starting() {
    let _ = SERVING_SINCE.compare_exchange(0, SERVING_NOT_YET, Relaxed, Relaxed);
}

/// The server began serving statements now: [`SERVING_SINCE`] takes the
/// use epoch, once; a later listener's start, or a later connection,
/// changes nothing.
pub fn note_serving_began() {
    let now = use_epoch();
    let _ = SERVING_SINCE.fetch_update(Relaxed, Relaxed, |v| (v == 0 || v == SERVING_NOT_YET).then_some(now));
}

/// Move the use epoch on by one: the server's reclaim thread, once a wake.
pub fn advance_use_epoch() {
    USE_EPOCH.fetch_add(1, Relaxed);
}

/// The use epoch now.
#[must_use]
pub fn use_epoch() -> u32 {
    USE_EPOCH.load(Relaxed)
}

/// The milliseconds the server waits between two of its reclaim's wakes,
/// the use epoch's length as the server that moves it says it
/// ([`set_use_epoch_ms`]); 0 where nothing has said one: the library's,
/// whose use epoch no reclaim moves.
static USE_EPOCH_MS: AtomicU64 = AtomicU64::new(0);

/// Say how many milliseconds the server waits between two of its
/// reclaim's wakes, each of which moves the use epoch on once
/// ([`advance_use_epoch`]), so that a line counting use epochs says them in
/// seconds (ledger L-2653). The engine reads no clock: the length is the
/// server's, and a wake's own work makes an epoch a little longer.
pub fn set_use_epoch_ms(ms: u64) {
    USE_EPOCH_MS.store(ms, Relaxed);
}

/// `epochs` use epochs as a line says them: about so many seconds, the
/// wakes beside them, where the server said the epoch's length
/// ([`set_use_epoch_ms`]); the wakes alone where none did.
pub(crate) fn epochs_said(epochs: u64) -> String {
    epochs_said_at(epochs, USE_EPOCH_MS.load(Relaxed))
}

/// [`epochs_said`] at an epoch of `ms` milliseconds, 0 for unknown.
fn epochs_said_at(epochs: u64, ms: u64) -> String {
    if ms == 0 {
        return format!("{epochs} reclaim wakes");
    }
    let tenths = epochs.saturating_mul(ms) / 100;
    format!("about {}.{} s ({epochs} reclaim wakes)", tenths / 10, tenths % 10)
}

/// A structure's HOT STAMP, what a statement's reads of it leave: the use
/// epoch a running statement last sought it in, 0 for never, in the low 32
/// bits; above it the last gap between two distinct reads of it, then the
/// one before, 16 bits each, 0 for none (ledger L-2398). One word, so a
/// stamp is one load and at most one store, as the epoch alone was.
///
/// The stamp `old` becomes at a statement's read now: the same where the
/// epoch has not moved; the epoch moved on and the gaps kept where the last
/// read was under [`RECLAIM_PERIOD_MIN`] ago, the same burst of reads; and
/// otherwise the gap since it the last, the last the one before, a gap past
/// [`RECLAIM_PERIOD_MAX`] recorded as none.
pub(crate) fn stamped(old: u64) -> u64 {
    let now = use_epoch();
    let last = last_epoch(old);
    if last == now {
        return old;
    }
    if last == 0 {
        return u64::from(now);
    }
    let gap = now.saturating_sub(last);
    if gap < RECLAIM_PERIOD_MIN.load(Relaxed) {
        return (old & !u64::from(u32::MAX)) | u64::from(now);
    }
    let gap = if gap > RECLAIM_PERIOD_MAX.load(Relaxed) { 0 } else { u16::try_from(gap).unwrap_or(u16::MAX) };
    let before = (old >> 32) as u16;
    (u64::from(before) << 48) | (u64::from(gap) << 32) | u64::from(now)
}

/// Stamp `at` at a statement's read now ([`stamped`]): a store only when
/// the stamp has changed.
pub(crate) fn stamp(at: &AtomicU64) {
    let old = at.load(Relaxed);
    let new = stamped(old);
    if new != old {
        at.store(new, Relaxed);
    }
}

/// The use epoch a statement last sought what was stamped `stamp` in, 0
/// for never.
pub(crate) fn last_epoch(stamp: u64) -> u32 {
    stamp as u32
}

/// The period of the reads stamped `stamp`: the longer of its last two
/// gaps, 0 for none.
fn period_of(stamp: u64) -> u32 {
    u32::from(((stamp >> 32) as u16).max((stamp >> 48) as u16))
}

/// Epochs since a statement last sought what was stamped `stamp`: the
/// epoch's whole count when none has.
fn idle_epochs(stamp: u64) -> u64 {
    let now = use_epoch();
    let last = last_epoch(stamp);
    u64::from(if last == 0 { now } else { now.saturating_sub(last) })
}

/// Whether what was stamped `stamp` is hot.
fn is_hot(stamp: u64) -> bool {
    let last = last_epoch(stamp);
    last != 0 && use_epoch().saturating_sub(last) < RECLAIM_HOT_EPOCHS.load(Relaxed)
}

/// Whether what was stamped `stamp`, not hot, is warm: idle under one and a
/// half times the period of its reads.
fn is_warm(stamp: u64) -> bool {
    let period = u64::from(period_of(stamp));
    last_epoch(stamp) != 0 && period > 0 && idle_epochs(stamp) < period + period / 2
}

/// The order a rung's structures go in: the largest bytes times epochs idle
/// first.
pub(crate) fn score(bytes: u64, stamp: u64) -> u128 {
    u128::from(bytes) * u128::from(idle_epochs(stamp).max(1))
}

/// Thousandths of a use epoch since `started`, the use epoch read as a build
/// began (unit B). The use epoch is the reclaim's own count of its wakes, the
/// axis a structure's period is read on: a wake that runs late lengthens
/// neither, so the two stay comparable. Nothing moves it where no reclaim
/// runs, and a build there measures nothing.
pub(crate) fn milli_epochs_since(started: u32) -> u64 {
    u64::from(use_epoch().wrapping_sub(started)).saturating_mul(1000)
}

/// Note that the adjacency table in `slot` was built by a walk of `milli`
/// thousandths of a use epoch (unit B): its rebuild time. A table a walk
/// built with others records the walk's whole length, not a share of it:
/// let go of alone, it is built again by a walk of the same side, however
/// few tables ride it.
pub(crate) fn note_adj_rebuild(slot: &crate::derived::Slot<crate::AdjTable>, milli: u64) {
    slot.note_rebuild(milli);
}

/// Note that a walk of `milli` thousandths of a use epoch built adjacency
/// tables of `entries` entries in all (unit B): the process's measured rate,
/// each walk counted once, however many tables it built.
pub(crate) fn note_adj_walk(entries: u64, milli: u64) {
    ADJ_BUILD_MILLI_EPOCHS.fetch_add(milli, Relaxed);
    ADJ_BUILD_ENTRIES.fetch_add(entries, Relaxed);
}

/// [`note_adj_rebuild`] and [`note_adj_walk`] of a walk of `milli`
/// thousandths of a use epoch that built the one table in `slot`, of
/// `entries` entries.
pub(crate) fn note_adj_build(slot: &crate::derived::Slot<crate::AdjTable>, entries: u64, milli: u64) {
    note_adj_rebuild(slot, milli);
    note_adj_walk(entries, milli);
}

/// The rebuild time of the adjacency table in `slot`, of `entries` entries,
/// in thousandths of a use epoch (unit B): its last measured build's, or
/// else its entries at the process's measured rate so far; `None` while no
/// build has been measured, where the table is judged by its tier alone.
fn adj_rebuild(slot: &crate::derived::Slot<crate::AdjTable>, entries: u64) -> Option<u64> {
    slot.rebuild().or_else(|| {
        let built = ADJ_BUILD_ENTRIES.load(Relaxed);
        (built > 0).then(|| {
            let milli = u128::from(entries) * u128::from(ADJ_BUILD_MILLI_EPOCHS.load(Relaxed)) / u128::from(built);
            u64::try_from(milli).unwrap_or(u64::MAX)
        })
    })
}

/// Whether what was stamped `stamp`, rebuilt in `rebuild` thousandths of a
/// use epoch, is HELD (unit B): warm, its period under
/// [`HELD_WITHIN_REBUILDS`] times its rebuild time. Warm, so a table whose
/// reads have stopped is cold again past one and a half periods, and goes as
/// any cold one does.
fn held_for_rebuild(stamp: u64, rebuild: Option<u64>) -> bool {
    let Some(rebuild) = rebuild else {
        return false;
    };
    let period = u64::from(period_of(stamp));
    is_warm(stamp) && period.saturating_mul(1000) < HELD_WITHIN_REBUILDS.saturating_mul(rebuild)
}

/// [`tier_of`] for an adjacency table of `bytes` stamped `stamp`, rebuilt in
/// `rebuild` thousandths of a use epoch: a warm one read on a period under
/// [`HELD_WITHIN_REBUILDS`] times its rebuild time is HELD (unit B).
fn adj_tier(bytes: u64, stamp: u64, rebuild: Option<u64>) -> Result<Tier, Kept> {
    match tier_of(bytes, stamp, false) {
        Ok(Tier::Warm) if held_for_rebuild(stamp, rebuild) => Ok(Tier::Held),
        other => other,
    }
}

/// The order HELD tables go in (unit B): the largest period over rebuild
/// time first — keeping a table earns about its rebuild time over its
/// period, so the one asked least often against its rebuild earns least —
/// then the largest bytes.
fn held_score(bytes: u64, stamp: u64, rebuild: Option<u64>) -> (u128, u64) {
    let period = u128::from(period_of(stamp)) * 1000;
    let rebuild = u128::from(rebuild.unwrap_or(0).max(1));
    ((period << 32) / rebuild, bytes)
}

/// The entries of adjacency table `t`'s base: what its rebuild walks out.
fn adj_entries(t: &crate::AdjTable) -> u64 {
    t.entries.len() as u64
}

/// Whether a statement has sought what was stamped `stamp` in the use epoch
/// `since` or after: a slot's last emptying, or the publish that filled it
/// ([`crate::derived::Slot::unread_since`]).
pub(crate) fn sought_since(stamp: u64, since: u64) -> bool {
    let last = last_epoch(stamp);
    last != 0 && u64::from(last) >= since
}

/// The use epochs after which a column no running statement has read is
/// unserved on the memory report (ledger L-2555): 36,000, an hour at the
/// server's reclaim wake of 100 ms, one epoch a wake. A wake that runs late
/// moves the epoch on late, so this is an hour at least. The library, which
/// runs no reclaim, never moves the epoch, and so counts only what no
/// statement ever read.
pub(crate) const UNSERVED_EPOCHS: u32 = 36_000;

/// Whether what was stamped `stamp` is unserved at use epoch `now`: no
/// running statement has sought it in the last [`UNSERVED_EPOCHS`], or
/// ever. As coarse as the stamp: the epoch of its last read, one a wake; a
/// read outside a statement leaves none.
pub(crate) fn unserved(stamp: u64, now: u32) -> bool {
    let last = last_epoch(stamp);
    last == 0 || now.saturating_sub(last) >= UNSERVED_EPOCHS
}

/// The use epochs a structure built for no statement is left for its
/// readers to arrive (the unread pass): five times its rebuild time
/// ([`HELD_WITHIN_REBUILDS`], in mirror of the HELD rule), never less than
/// the hot window, the least a read structure is kept before the first pass
/// may take it; the hot window where there is no rebuild time to go by. No
/// membership's build is measured, so a membership has the hot window. A
/// table built in 38 s gets about three minutes.
fn unread_grace(rebuild: Option<u64>) -> u64 {
    let hot = u64::from(RECLAIM_HOT_EPOCHS.load(Relaxed));
    rebuild.map_or(hot, |milli| HELD_WITHIN_REBUILDS.saturating_mul(milli).div_ceil(1000).max(hot))
}

/// [`unread_grace`] for the adjacency table in `slot`, of `entries`
/// entries, by its rebuild time as unit B reads it ([`adj_rebuild`]): its
/// own last measured build, a start's warm included, or else its entries
/// at the process's measured rate, so a table adopted from disk is judged
/// by what building it would take. Where the process has measured no
/// adjacency build at all, a start that adopted every table and built
/// none, no table is past its grace: the pass takes no table it cannot
/// price.
fn adj_unread_grace(slot: &crate::derived::Slot<crate::AdjTable>, entries: u64) -> u64 {
    adj_rebuild(slot, entries).map_or(u64::MAX, |milli| unread_grace(Some(milli)))
}

/// Where a published structure stands with the unread pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unread {
    /// A statement sought it since it was built, or it was built for one.
    Read,
    /// Built for no statement, and no statement has sought it since, within
    /// its grace ([`unread_grace`]).
    InGrace,
    /// Built for no statement, no statement has sought it since, and past
    /// its grace: the unread pass takes it before the block cache is cut.
    Past,
}

/// Where a structure stamped `stamp`, built for no statement in the use
/// epoch `since` (0 for built for one, [`crate::derived::Slot::unread_since`])
/// and left `grace` use epochs ([`unread_grace`], [`adj_unread_grace`]),
/// stands. Its grace runs from the later of `since` and the epoch the
/// server began serving statements in ([`SERVING_SINCE`]): a boot's warm
/// publishes its tables before the listener accepts, and a grace counted
/// from the fill alone would have run out, in part or whole, before any
/// statement could read them. On a server that has not begun serving,
/// nothing unread is past its grace.
fn unread_state(stamp: u64, since: u64, grace: u64) -> Unread {
    if since == 0 || sought_since(stamp, since) {
        return Unread::Read;
    }
    let serving = SERVING_SINCE.load(Relaxed);
    if serving == SERVING_NOT_YET {
        return Unread::InGrace;
    }
    let from = since.max(u64::from(serving));
    if u64::from(use_epoch()).saturating_sub(from) < grace {
        Unread::InGrace
    } else {
        Unread::Past
    }
}

/// Which pass of the reclaim may take a structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tier {
    /// Not sought by a statement within the hot window, nor warm.
    Cold,
    /// Not hot, and idle under one and a half times the period of its reads
    /// (ledger L-2398): taken after the cold, by [`Graph::reclaim_warm`].
    Warm,
    /// An adjacency table warm and read on a period under
    /// [`HELD_WITHIN_REBUILDS`] times its rebuild time (unit B): taken after
    /// the warm, by [`Graph::reclaim_held`].
    Held,
    /// Hot, and at least the hot tier's floor.
    Hot,
}

/// Why a structure is under no tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kept {
    Small,
    Hot,
}

/// The tier a structure of `bytes` stamped `stamp` is under, or why it is
/// under none. A hot membership is under none (`membership`).
pub(crate) fn tier_of(bytes: u64, stamp: u64, membership: bool) -> Result<Tier, Kept> {
    if bytes < RECLAIM_SMALL_FLOOR.load(Relaxed) {
        return Err(Kept::Small);
    }
    if !is_hot(stamp) {
        return Ok(if is_warm(stamp) { Tier::Warm } else { Tier::Cold });
    }
    if membership || bytes < RECLAIM_HOT_TIER_FLOOR.load(Relaxed) {
        return Err(Kept::Hot);
    }
    Ok(Tier::Hot)
}

/// [`tier_of`] for a declared index, which is not held warm: it goes after
/// statements, where what was sought in the last minutes is no reason to
/// keep it beside what statements hold (ledger L-2398).
fn declared_tier(tier: Result<Tier, Kept>) -> Result<Tier, Kept> {
    match tier {
        Ok(Tier::Warm) => Ok(Tier::Cold),
        other => other,
    }
}

/// Count a structure a step passed over.
pub(crate) fn note_kept(kept: Kept) {
    match kept {
        Kept::Small => counters::RECLAIM_KEPT_SMALL.fetch_add(1, Relaxed),
        Kept::Hot => counters::RECLAIM_KEPT_HOT.fetch_add(1, Relaxed),
    };
}

/// Count a structure of tier `found` a pass taking `tier` passed over: a
/// warm one the cold pass left (ledger L-2398), and a HELD table the cold or
/// the warm pass left (unit B), each time a pass leaves one.
pub(crate) fn passed_over(found: Tier, tier: Tier) {
    if found == Tier::Warm && tier == Tier::Cold {
        counters::RECLAIM_KEPT_WARM.fetch_add(1, Relaxed);
    }
    if found == Tier::Held && matches!(tier, Tier::Cold | Tier::Warm) {
        counters::RECLAIM_KEPT_HELD.fetch_add(1, Relaxed);
        counted!("graph.reclaim kept a table read again within its rebuild time");
    }
}

/// A rung of the server's memory reclaim: what a graph holds for speed alone,
/// in the order the reclaim takes it. The block cache, the store's, is the
/// first rung and is not a graph's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReclaimRung {
    /// The range indexes the store loaded from the graph's sidecars that no
    /// slot holds, then undeclared range and composite indexes, then the
    /// change feed's index of the graph's log.
    UndeclaredIndexes,
    /// Cached whole-label property columns.
    Columns,
    /// Adjacency tables.
    Adjacency,
    /// Label membership snapshots; the all-nodes view is kept, and a hot one.
    Memberships,
    /// Declared range and composite indexes, last; one adopted from the
    /// graph's sidecar with the store's copy.
    DeclaredIndexes,
}

impl ReclaimRung {
    /// The rungs a graph holds, in the order the reclaim takes them.
    pub const LADDER: [ReclaimRung; 5] = [
        ReclaimRung::UndeclaredIndexes,
        ReclaimRung::Columns,
        ReclaimRung::Adjacency,
        ReclaimRung::Memberships,
        ReclaimRung::DeclaredIndexes,
    ];

    /// The rung's name in an operator's line.
    #[must_use]
    pub fn named(self) -> &'static str {
        match self {
            ReclaimRung::UndeclaredIndexes => "undeclared indexes",
            ReclaimRung::Columns => "property columns",
            ReclaimRung::Adjacency => "adjacency tables",
            ReclaimRung::Memberships => "label memberships",
            ReclaimRung::DeclaredIndexes => "declared indexes",
        }
    }
}

/// What a graph holds that the reclaim may take now, in bytes, by rung
/// ([`Graph::reclaimable`]): what no statement holds and no build is
/// building, which letting go of frees. The rung fields are what its first
/// pass takes, the cold structures of the small floor or more; `hot` is
/// its last tier.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reclaimable {
    /// Undeclared range and composite indexes, the range indexes the store
    /// loaded from the graph's sidecars that no slot holds, and the change
    /// feed's index of the graph's log by key.
    pub undeclared_index: u64,
    /// Declared range and composite indexes, those adopted from the
    /// graph's sidecars included.
    pub declared_index: u64,
    /// Cached property columns, the relationship property values kept, and the
    /// algorithms' results a file gives again.
    pub columns: u64,
    /// Adjacency tables.
    pub adjacency: u64,
    /// Label membership snapshots, the all-nodes view not among them.
    pub memberships: u64,
    /// The warm structures, which [`Graph::reclaim_warm`] takes after the
    /// cold (ledger L-2398).
    pub warm: WarmReclaimable,
    /// The HELD adjacency tables (unit B): warm, and read on a period under
    /// five times their rebuild time, which neither the cold pass nor the warm
    /// pass takes, and [`Graph::reclaim_held`] takes after them. Not among
    /// the warm.
    pub held_adjacency: u64,
    /// The hot structures of the hot tier's floor or more.
    pub hot: HotReclaimable,
    /// Structures under the small floor, which no pass takes.
    pub small: u64,
    /// Hot structures under the hot tier's floor, and hot memberships,
    /// which no pass takes.
    pub kept_hot: u64,
}

/// The warm structures a graph holds, in bytes, by rung: idle past the hot
/// window and under one and a half times the period of their reads, what
/// [`Graph::reclaim_warm`] takes once the cold rungs have not covered the
/// need (ledger L-2398). A declared index is never among them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WarmReclaimable {
    /// Undeclared range and composite indexes.
    pub undeclared_index: u64,
    /// Cached property columns, and the relationship property values kept.
    pub columns: u64,
    /// Adjacency tables.
    pub adjacency: u64,
    /// Label membership snapshots.
    pub memberships: u64,
}

/// The hot structures of [`RECLAIM_HOT_TIER_FLOOR`] or more a graph holds,
/// in bytes, by rung: the reclaim's last tier ([`Graph::reclaim_hot`]). A
/// membership is never among them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HotReclaimable {
    /// Undeclared range and composite indexes.
    pub undeclared_index: u64,
    /// Declared range and composite indexes.
    pub declared_index: u64,
    /// Cached property columns.
    pub columns: u64,
    /// Adjacency tables.
    pub adjacency: u64,
}

impl Reclaimable {
    /// What the first pass may take at `rung`.
    #[must_use]
    pub fn at(&self, rung: ReclaimRung) -> u64 {
        match rung {
            ReclaimRung::UndeclaredIndexes => self.undeclared_index,
            ReclaimRung::Columns => self.columns,
            ReclaimRung::Adjacency => self.adjacency,
            ReclaimRung::Memberships => self.memberships,
            ReclaimRung::DeclaredIndexes => self.declared_index,
        }
    }

    /// What the warm pass may take at `rung` (ledger L-2398).
    #[must_use]
    pub fn warm_at(&self, rung: ReclaimRung) -> u64 {
        match rung {
            ReclaimRung::UndeclaredIndexes => self.warm.undeclared_index,
            ReclaimRung::Columns => self.warm.columns,
            ReclaimRung::Adjacency => self.warm.adjacency,
            ReclaimRung::Memberships => self.warm.memberships,
            ReclaimRung::DeclaredIndexes => 0,
        }
    }

    /// What the HELD rung may take at `rung` (unit B): the HELD adjacency
    /// tables, and nothing at any other rung.
    #[must_use]
    pub fn held_at(&self, rung: ReclaimRung) -> u64 {
        match rung {
            ReclaimRung::Adjacency => self.held_adjacency,
            _ => 0,
        }
    }

    /// What the last tier may take at `rung`.
    #[must_use]
    pub fn hot_at(&self, rung: ReclaimRung) -> u64 {
        match rung {
            ReclaimRung::UndeclaredIndexes => self.hot.undeclared_index,
            ReclaimRung::Columns => self.hot.columns,
            ReclaimRung::Adjacency => self.hot.adjacency,
            ReclaimRung::Memberships => 0,
            ReclaimRung::DeclaredIndexes => self.hot.declared_index,
        }
    }

    fn add(&mut self, rung: ReclaimRung, bytes: u64, tier: Result<Tier, Kept>) {
        let tier = if rung == ReclaimRung::DeclaredIndexes { declared_tier(tier) } else { tier };
        let field = match tier {
            Ok(Tier::Cold) => match rung {
                ReclaimRung::UndeclaredIndexes => &mut self.undeclared_index,
                ReclaimRung::Columns => &mut self.columns,
                ReclaimRung::Adjacency => &mut self.adjacency,
                ReclaimRung::Memberships => &mut self.memberships,
                ReclaimRung::DeclaredIndexes => &mut self.declared_index,
            },
            Ok(Tier::Warm) => match rung {
                ReclaimRung::UndeclaredIndexes => &mut self.warm.undeclared_index,
                ReclaimRung::Columns => &mut self.warm.columns,
                ReclaimRung::Adjacency => &mut self.warm.adjacency,
                ReclaimRung::Memberships => &mut self.warm.memberships,
                ReclaimRung::DeclaredIndexes => &mut self.declared_index,
            },
            // Only an adjacency table is HELD ([`adj_tier`]).
            Ok(Tier::Held) => &mut self.held_adjacency,
            Ok(Tier::Hot) => match rung {
                ReclaimRung::UndeclaredIndexes => &mut self.hot.undeclared_index,
                ReclaimRung::Columns => &mut self.hot.columns,
                ReclaimRung::Adjacency => &mut self.hot.adjacency,
                ReclaimRung::Memberships => &mut self.kept_hot,
                ReclaimRung::DeclaredIndexes => &mut self.hot.declared_index,
            },
            Err(Kept::Small) => &mut self.small,
            Err(Kept::Hot) => &mut self.kept_hot,
        };
        *field = field.saturating_add(bytes);
    }
}

/// The adjacency tables and label memberships a graph holds that were built
/// for no statement and that no statement has sought since: what the unread
/// pass ([`Graph::reclaim_unread`]) takes before the block cache is cut,
/// those past their grace, and what it leaves, those within it. Each is
/// counted in [`Reclaimable`]'s tiers as well, by its stamp.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnreadReclaimable {
    /// Adjacency tables past their grace, in bytes.
    pub adjacency: u64,
    /// Label memberships past their grace, in bytes; never the all-nodes
    /// view.
    pub memberships: u64,
    /// Algorithm projections kept from before the graph's last commit, in
    /// bytes: no statement is served one again, and they have no grace.
    pub outdated: u64,
    /// Those within their grace, in bytes.
    pub in_grace: u64,
    /// How many are within their grace.
    pub in_grace_structures: u64,
}

impl UnreadReclaimable {
    /// What the unread pass may take at `rung`: nothing but at the
    /// adjacency and membership rungs, and the outdated projections at the
    /// columns'.
    #[must_use]
    pub fn at(&self, rung: ReclaimRung) -> u64 {
        match rung {
            ReclaimRung::Columns => self.outdated,
            ReclaimRung::Adjacency => self.adjacency,
            ReclaimRung::Memberships => self.memberships,
            _ => 0,
        }
    }

    fn add(&mut self, rung: ReclaimRung, bytes: u64, state: Unread) {
        if bytes < RECLAIM_SMALL_FLOOR.load(Relaxed) {
            return;
        }
        match state {
            Unread::Read => {}
            Unread::InGrace => {
                self.in_grace = self.in_grace.saturating_add(bytes);
                self.in_grace_structures += 1;
            }
            Unread::Past => match rung {
                ReclaimRung::Adjacency => self.adjacency = self.adjacency.saturating_add(bytes),
                ReclaimRung::Memberships => self.memberships = self.memberships.saturating_add(bytes),
                _ => {}
            },
        }
    }
}

/// What one reclaim of a graph's rung let go of ([`Graph::reclaim`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reclaimed {
    /// The bytes it let go of.
    pub freed: u64,
    /// Of those, the bytes nothing else held, which their going freed.
    pub alone: u64,
    /// How many structures it let go of.
    pub structures: u64,
}

impl Reclaimed {
    pub(crate) fn add(&mut self, bytes: u64, alone: bool) {
        self.freed = self.freed.saturating_add(bytes);
        if alone {
            self.alone = self.alone.saturating_add(bytes);
        }
        self.structures += 1;
    }
}

/// The all-nodes membership's key in the membership cache: kept by the
/// reclaim, since every unlabelled read starts from it.
const ALL_NODES: u32 = u32::MAX;

/// Seeks of a declared index let go of, since it went, from which its
/// rebuild is HOT: judged against the high-water mark rather than declined
/// at the low-water mark, whatever its size (`build_budget`, ledger L-2055).
/// The first: until its eighth seek its seeks scanned its label, each
/// costing more than the index freed.
pub(crate) const HOT_REBUILD_SEEKS: u32 = 1;

/// The declared indexes the reclaim let go of that nothing has built again
/// yet, every graph's together: the restore runs only while some are
/// (ledger L-2011).
static DECLARED_LET_GO_PENDING: AtomicU64 = AtomicU64::new(0);

/// How many declared indexes the memory reclaim let go of, process-wide,
/// that nothing has built again or forgotten yet: the server asks for a
/// restore only while this is more than none (ledger L-2011).
#[must_use]
pub fn declared_let_go_pending() -> u64 {
    DECLARED_LET_GO_PENDING.load(Acquire)
}

/// What the declared indexes the reclaim let go of held when they went, of
/// those a statement has sought since and nothing has built again,
/// process-wide (batch 3p, E1). Memory the process will hold again as soon
/// as their rebuild fits: the server's restore of the block cache leaves it
/// out of the room it raises the cache's target into. Counted in, the cache
/// regrew into the room the reclaim had taken from structures statements
/// still sought — on a loaded server its target went from 2,048 MB back to near
/// 8 GB within three minutes, maintenance rebuilt the indexes, and the next
/// step shed them again, round after round. Public for the server's tests,
/// which set it as the engine would.
pub static DECLARED_SOUGHT_LET_GO_BYTES: AtomicU64 = AtomicU64::new(0);

/// What the declared indexes the reclaim let go of held when they went, of
/// those nothing has built again, sought or not, process-wide (ledger
/// L-2430). Where memory has settled between the restore line and the
/// reclaim's target, the maintenance thread rebuilds them held under that
/// same target, so room the block cache's target took first is room their
/// rebuild is declined for: a raise made there leaves this out of its room,
/// and the declared indexes come back first. Under the restore line their
/// rebuild is held under the low-water mark, five points higher, and only
/// the sought ones are left out ([`DECLARED_SOUGHT_LET_GO_BYTES`]). Public
/// for the server's tests, which set it as the engine would.
pub static DECLARED_PENDING_LET_GO_BYTES: AtomicU64 = AtomicU64::new(0);

/// [`DECLARED_PENDING_LET_GO_BYTES`], read.
#[must_use]
pub fn declared_pending_let_go_bytes() -> u64 {
    DECLARED_PENDING_LET_GO_BYTES.load(Acquire)
}

/// `bytes` of a declared index no longer pending: rebuilt, forgotten or its
/// graph gone.
fn pending_gone(bytes: u64) {
    if bytes > 0 {
        let _ = DECLARED_PENDING_LET_GO_BYTES.fetch_update(AcqRel, Acquire, |n| Some(n.saturating_sub(bytes)));
    }
}

/// What the adjacency tables the reclaim let go of held when they went, of
/// those a statement has sought since and nothing has built again,
/// process-wide (ledger L-2133): beside [`DECLARED_SOUGHT_LET_GO_BYTES`],
/// room the block cache's restore leaves out. Counted in, the cache's
/// restore regrew into the room the reclaim had taken from tables the next
/// statements rebuilt, and the next step shed them again (a loaded server,
/// 2026-11-04: 500 to 1,100 MB of adjacency and declared indexes each step).
/// Public for the server's tests, which set it as the engine would.
pub static ADJACENCY_SOUGHT_LET_GO_BYTES: AtomicU64 = AtomicU64::new(0);

/// [`ADJACENCY_SOUGHT_LET_GO_BYTES`], read.
#[must_use]
pub fn adjacency_sought_let_go_bytes() -> u64 {
    ADJACENCY_SOUGHT_LET_GO_BYTES.load(Acquire)
}

/// What the undeclared range and composite indexes the reclaim let go of
/// held when they went, of those a statement has sought since and nothing
/// has built again, process-wide (ledger L-2155): beside
/// [`DECLARED_SOUGHT_LET_GO_BYTES`] and [`ADJACENCY_SOUGHT_LET_GO_BYTES`],
/// room the block cache's restore leaves out. Counted in, the restore raised
/// the cache's target on a loaded server from 5,299 to 8,191 MB within about four
/// minutes of a step that let go of 511 MB of partition-wide indexes the
/// shadow's writer went on seeking, and the next steps shed adjacency tables
/// again. Public for the server's tests, which set it as the engine would.
pub static UNDECLARED_SOUGHT_LET_GO_BYTES: AtomicU64 = AtomicU64::new(0);

/// [`UNDECLARED_SOUGHT_LET_GO_BYTES`], read.
#[must_use]
pub fn undeclared_sought_let_go_bytes() -> u64 {
    UNDECLARED_SOUGHT_LET_GO_BYTES.load(Acquire)
}

/// Undeclared indexes let go of under pressure a graph remembers at most
/// (256, the undeclared range indexes its cache holds at most): past it the
/// oldest is forgotten, so a graph whose statements seek ever more
/// undeclared properties under pressure keeps no more of them than its
/// cache would.
const UNDECLARED_LET_GO_KEPT: usize = 256;

/// A graph's undeclared range and composite indexes the memory reclaim let
/// go of under pressure, each with the seeks that found it gone since and
/// what it held when it went (ledger L-2155, L-2156): what a statement
/// seeking one again counts as room the process will hold again
/// ([`UNDECLARED_SOUGHT_LET_GO_BYTES`]), and what tells its rebuild it is of
/// a structure statements still seek. The reclaim takes the slot out of the
/// cache, so this, not the slot, remembers it.
#[derive(Debug, Default)]
pub(crate) struct UndeclaredLetGo {
    slots: std::sync::Mutex<BTreeMap<IndexSlot, LetGo>>,
}

/// `bytes` of a sought undeclared index no longer let go of: rebuilt,
/// forgotten or its graph gone.
fn undeclared_unsought(bytes: u64) {
    if bytes > 0 {
        let _ = UNDECLARED_SOUGHT_LET_GO_BYTES.fetch_update(AcqRel, Acquire, |n| Some(n.saturating_sub(bytes)));
    }
}

impl UndeclaredLetGo {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<IndexSlot, LetGo>> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Remember `slot` as let go of under pressure, holding `bytes` when it
    /// went; past [`UNDECLARED_LET_GO_KEPT`], the first by key forgotten.
    pub(crate) fn insert(&self, slot: IndexSlot, bytes: u64) {
        let mut slots = self.lock();
        if let Some(was) = slots.insert(slot, LetGo { seeks: 0, bytes }) {
            if was.seeks > 0 {
                undeclared_unsought(was.bytes);
            }
        }
        while slots.len() > UNDECLARED_LET_GO_KEPT {
            if let Some((_, was)) = slots.pop_first() {
                if was.seeks > 0 {
                    undeclared_unsought(was.bytes);
                }
            }
        }
    }

    /// Note a seek that found `slot` gone: the seeks since it went, or
    /// `None` when the reclaim did not let it go. The first counts what it
    /// held as sought.
    pub(crate) fn sought(&self, slot: &IndexSlot) -> Option<u32> {
        let mut slots = self.lock();
        let n = slots.get_mut(slot)?;
        if n.seeks == 0 {
            UNDECLARED_SOUGHT_LET_GO_BYTES.fetch_add(n.bytes, AcqRel);
        }
        n.seeks = n.seeks.saturating_add(1);
        Some(n.seeks)
    }

    /// Whether the reclaim let go of `slot` and nothing has built it again.
    pub(crate) fn holds(&self, slot: &IndexSlot) -> bool {
        self.lock().contains_key(slot)
    }

    /// `slot`'s index was built again and published: forgotten.
    pub(crate) fn built(&self, slot: &IndexSlot) {
        if let Some(was) = self.lock().remove(slot) {
            if was.seeks > 0 {
                undeclared_unsought(was.bytes);
            }
        }
    }
}

impl Drop for UndeclaredLetGo {
    fn drop(&mut self) {
        let sought = self.slots.get_mut().map_or(0, |s| {
            s.values().filter(|l| l.seeks > 0).map(|l| l.bytes).fold(0u64, u64::saturating_add)
        });
        undeclared_unsought(sought);
    }
}

/// [`DECLARED_SOUGHT_LET_GO_BYTES`], read.
#[must_use]
pub fn declared_sought_let_go_bytes() -> u64 {
    DECLARED_SOUGHT_LET_GO_BYTES.load(Acquire)
}

/// `bytes` of a sought declared index no longer pending: rebuilt, forgotten
/// or its graph gone.
fn unsought(bytes: u64) {
    if bytes > 0 {
        let _ = DECLARED_SOUGHT_LET_GO_BYTES.fetch_update(AcqRel, Acquire, |n| Some(n.saturating_sub(bytes)));
    }
}

#[cfg(test)]
thread_local! {
    /// A test's step between a let-go's entry in its list and the sums'
    /// adds, on the thread that lets go ([`DeclaredLetGo::insert`]).
    static BETWEEN_THE_LIST_AND_ITS_SUMS: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

/// A graph's declared indexes let go of under memory pressure, each with
/// the seeks that found it gone since and what it held when it went, and
/// the room the last declined restore saw ([`Graph::restore_declared_let_go`]).
#[derive(Debug, Default)]
pub(crate) struct DeclaredLetGo {
    slots: std::sync::Mutex<BTreeMap<IndexSlot, LetGo>>,
    /// The room epoch the last restore of this graph that was declined saw:
    /// a restore is not tried again until it moves (ledger L-2011).
    declined_at: std::sync::Mutex<Option<(u64, u64)>>,
}

/// One declared index let go of: the seeks that found it gone since, and
/// the bytes it held when it went — the size its rebuild is ordered by
/// before it is built (ledger L-2114).
#[derive(Debug, Default, Clone, Copy)]
struct LetGo {
    seeks: u32,
    bytes: u64,
}

impl DeclaredLetGo {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<IndexSlot, LetGo>> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Remember `slot` as let go of, holding `bytes` when it went.
    ///
    /// The sums move under the list's guard, here as where an entry leaves
    /// it (ledger L-2436). Added once the guard was let go, a rebuild of
    /// the same index in between took back from sums the entry was not
    /// yet in, which stop at nothing, and the add then counted an entry
    /// that was gone: bytes a raise of the block cache's target left out
    /// of its room, and a count the band's restore went on asking for,
    /// until a restart.
    fn insert(&self, slot: IndexSlot, bytes: u64) {
        let mut slots = self.lock();
        let was = slots.insert(slot, LetGo { seeks: 0, bytes });
        #[cfg(test)]
        BETWEEN_THE_LIST_AND_ITS_SUMS.with(|step| {
            if let Some(step) = step.borrow().as_ref() {
                step();
            }
        });
        DECLARED_PENDING_LET_GO_BYTES.fetch_add(bytes, AcqRel);
        match was {
            None => {
                DECLARED_LET_GO_PENDING.fetch_add(1, AcqRel);
            }
            Some(was) => {
                pending_gone(was.bytes);
                if was.seeks > 0 {
                    unsought(was.bytes);
                }
            }
        }
    }

    /// `slot`'s index was built again and published, by a seek or by a
    /// restore: forgotten at once, so what is pending counts only what no
    /// structure holds (ledger L-2114). Kept until the restore's next look,
    /// one a statement's first seek rebuilt left the band restore asking
    /// for a restore that built nothing and only forgot it.
    pub(crate) fn built(&self, slot: &IndexSlot) {
        self.remove(slot);
    }

    /// Whether `slot` was let go of and is pending, with no seek noted.
    pub(crate) fn holds(&self, slot: &IndexSlot) -> bool {
        self.lock().contains_key(slot)
    }

    /// What `slot` held when it was let go of, if it is pending.
    fn bytes(&self, slot: &IndexSlot) -> Option<u64> {
        self.lock().get(slot).map(|l| l.bytes)
    }

    /// Forget `slot`: built again, or no longer declared.
    fn remove(&self, slot: &IndexSlot) {
        if let Some(was) = self.lock().remove(slot) {
            let _ = DECLARED_LET_GO_PENDING.fetch_update(AcqRel, Acquire, |n| Some(n.saturating_sub(1)));
            pending_gone(was.bytes);
            if was.seeks > 0 {
                unsought(was.bytes);
            }
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }

    /// Keep only the slots `keep` admits.
    fn retain(&self, keep: impl Fn(&IndexSlot) -> bool) {
        let mut slots = self.lock();
        let before = slots.len();
        let (mut sought_gone, mut bytes_gone) = (0u64, 0u64);
        slots.retain(|s, l| {
            let kept = keep(s);
            if !kept {
                bytes_gone = bytes_gone.saturating_add(l.bytes);
                if l.seeks > 0 {
                    sought_gone = sought_gone.saturating_add(l.bytes);
                }
            }
            kept
        });
        pending_gone(bytes_gone);
        let gone = (before - slots.len()) as u64;
        if gone > 0 {
            let _ = DECLARED_LET_GO_PENDING.fetch_update(AcqRel, Acquire, |n| Some(n.saturating_sub(gone)));
        }
        unsought(sought_gone);
    }

    /// Note a seek that found `slot` gone: the seeks since it went, or
    /// `None` when it was not let go of.
    pub(crate) fn sought(&self, slot: &IndexSlot) -> Option<u32> {
        let mut slots = self.lock();
        let n = slots.get_mut(slot)?;
        if n.seeks == 0 {
            DECLARED_SOUGHT_LET_GO_BYTES.fetch_add(n.bytes, AcqRel);
        }
        n.seeks = n.seeks.saturating_add(1);
        Some(n.seeks)
    }

    /// Whether the last declined restore saw the room `now` describes.
    fn declined_for(&self, now: (u64, u64)) -> bool {
        *self.declined_at.lock().unwrap_or_else(|e| e.into_inner()) == Some(now)
    }

    fn note_declined(&self, at: Option<(u64, u64)>) {
        *self.declined_at.lock().unwrap_or_else(|e| e.into_inner()) = at;
    }
}

impl Drop for DeclaredLetGo {
    fn drop(&mut self) {
        let (n, sought, all) = self.slots.get_mut().map_or((0, 0, 0), |s| {
            (
                s.len() as u64,
                s.values().filter(|l| l.seeks > 0).map(|l| l.bytes).fold(0u64, u64::saturating_add),
                s.values().map(|l| l.bytes).fold(0u64, u64::saturating_add),
            )
        });
        pending_gone(all);
        if n > 0 {
            let _ = DECLARED_LET_GO_PENDING.fetch_update(AcqRel, Acquire, |p| Some(p.saturating_sub(n)));
        }
        unsought(sought);
    }
}

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static PICKED_HOOK: std::cell::RefCell<Option<ReclaimPickedHook>> = const { std::cell::RefCell::new(None) };
}

/// What a test runs between the reclaim's pick of a graph's undeclared
/// indexes and their let-go: where a statement takes one it picked. Only in
/// a build with the `race-hooks-for-test` feature.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type ReclaimPickedHook = Box<dyn FnOnce(&Graph)>;

/// Run `hook` once, on this thread, between the next reclaim's pick of a
/// graph's undeclared indexes and their let-go. Only in a build with the
/// `race-hooks-for-test` feature: a build that serves has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_reclaim_picked_hook_for_test(hook: Option<ReclaimPickedHook>) {
    PICKED_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// Where the reclaim stands between its pick and its let-go: an armed
/// [`set_reclaim_picked_hook_for_test`] runs here, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn picked_seam(g: &Graph) {
    if let Some(hook) = PICKED_HOOK.with(|h| h.borrow_mut().take()) {
        hook(g);
    }
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn picked_seam(_: &Graph) {}

/// The bytes of the populations in `cache` that nothing but it holds: 28 a
/// relationship (its id, its type token and its two ends), as the memory
/// report counts them.
fn populations_alone(cache: &crate::RelMembersCache) -> u64 {
    cache
        .values()
        .filter(|(_, (ids, types, ends))| {
            Arc::strong_count(ids) == 1 && Arc::strong_count(types) == 1 && Arc::strong_count(ends) == 1
        })
        .map(|(_, (ids, types, ends))| {
            (ids.len() * size_of::<u64>() + types.len() * size_of::<u32>() + ends.len() * size_of::<(u64, u64)>()) as u64
        })
        .sum()
}

/// The bytes of the per-node adjacency snapshots in `cache` that nothing
/// but it holds, as the memory report counts them.
fn snapshots_alone(cache: &crate::AdjCache) -> u64 {
    cache
        .values()
        .filter(|(_, rows)| Arc::strong_count(rows) == 1)
        .map(|(_, rows)| (rows.capacity() * size_of::<(u32, u64)>()) as u64)
        .sum()
}

/// Whether nothing holds an adjacency table's snapshot but its slot and the
/// caller's handle, and nothing shares its rows: a statement or a thread's
/// memo holding it, or a view its base was lent to, keeps it in memory.
fn adj_alone(snap: &Arc<crate::derived::Snapshot<crate::AdjTable>>) -> bool {
    Arc::strong_count(snap) <= 2 && Arc::strong_count(&snap.value) == 1 && Arc::strong_count(&snap.value.entries) == 1
}

/// The label (or the partition-wide mark) and the property the store's map
/// of persisted range indexes keys range slot `key`'s copy by: the slot key's
/// high half and low half (`range_key`).
fn persisted_key(key: u64) -> (u32, u32) {
    ((key >> 32) as u32, key as u32)
}

/// [`adj_alone`] for a membership's snapshot.
fn members_alone(snap: &Arc<crate::derived::Snapshot<crate::derived::MembersView>>) -> bool {
    Arc::strong_count(snap) <= 2 && Arc::strong_count(&snap.value) == 1 && snap.value.holds_its_base_alone()
}

/// What a membership's snapshot holds, as the memory line attributes it.
fn members_bytes(view: &crate::derived::MembersView) -> u64 {
    (view.len() * std::mem::size_of::<u64>()) as u64
}

/// An adjacency table's slot, as the reclaim orders them.
type AdjSlot = Arc<crate::derived::Slot<crate::AdjTable>>;

/// Whether a column entry nothing else holds.
fn column_alone(e: &crate::PropColumnEntry) -> bool {
    let col_alone = match &e.col {
        PropColumn::Values(v) => Arc::strong_count(v) == 1,
        PropColumn::Presence(v) => Arc::strong_count(v) == 1,
    };
    col_alone && e.aligned.as_ref().is_none_or(|(_, a)| Arc::strong_count(a) == 1)
}

impl PropColumnCache {
    /// Evict the columns of `tier` nothing else holds, the largest bytes
    /// times epochs idle first, until `bytes` have gone, leaving the budget
    /// as it is: the property-column shares a server hands its graphs are
    /// not undone. One a statement holds is kept: evicting it frees nothing
    /// until the statement ends.
    fn shed(&mut self, bytes: u64, tier: Tier) -> Reclaimed {
        let mut out = Reclaimed::default();
        let mut order: Vec<((u32, u32, bool), u128)> = Vec::new();
        for (k, e) in &self.entries {
            match tier_of(e.bytes as u64, e.hot_stamp, false) {
                Ok(t) if t == tier => order.push((*k, score(e.bytes as u64, e.hot_stamp))),
                Ok(t) => passed_over(t, tier),
                Err(kept) => note_kept(kept),
            }
        }
        order.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        for (key, _) in order {
            if out.alone >= bytes {
                break;
            }
            let Some(e) = self.entries.get(&key) else {
                continue;
            };
            if !column_alone(e) {
                continue;
            }
            if let Some(e) = self.entries.remove(&key) {
                self.bytes = self.bytes.saturating_sub(e.bytes);
                out.add(e.bytes as u64, true);
                self.free_later(e);
                counted!("graph.property column let go of under memory pressure");
            }
        }
        out
    }

    /// What [`PropColumnCache::shed`] could take now, by tier, into `r`.
    fn sheddable_into(&self, r: &mut Reclaimable) {
        for e in self.entries.values().filter(|e| column_alone(e)) {
            r.add(ReclaimRung::Columns, e.bytes as u64, tier_of(e.bytes as u64, e.hot_stamp, false));
        }
    }
}

impl crate::RelPropMemo {
    /// The tier a property's values are under: a column's, but where the graph
    /// has committed since they were read. No statement is served those any
    /// more, and the next that asks drops them: cold, however lately read.
    fn tier(kept: &crate::KeptRelProp, passed: bool) -> Result<Tier, Kept> {
        tier_of(kept.bytes as u64, if passed { 0 } else { kept.hot_stamp }, false)
    }

    /// Everything kept, taken out for the caller to free once it has let go of
    /// the memo ([`Graph::free_rel_props`]).
    #[must_use]
    pub(crate) fn emptied(&mut self) -> BTreeMap<u32, crate::KeptRelProp> {
        self.bytes = 0;
        std::mem::take(&mut self.cols)
    }

    /// [`PropColumnCache::shed`] of the relationship values kept (ledger
    /// L-2778), a property at a time, and those it took out, which the caller
    /// frees once it has let go of the memo ([`Graph::free_rel_props`]).
    /// `passed`: the graph has committed since they were read.
    #[must_use]
    fn shed(&mut self, bytes: u64, tier: Tier, passed: bool) -> (Reclaimed, Vec<crate::KeptRelProp>) {
        let mut out = Reclaimed::default();
        let mut gone = Vec::new();
        let mut order: Vec<(u32, u128)> = Vec::new();
        for (pt, kept) in &self.cols {
            match Self::tier(kept, passed) {
                Ok(t) if t == tier => order.push((*pt, score(kept.bytes as u64, kept.hot_stamp))),
                Ok(t) => passed_over(t, tier),
                Err(why) => note_kept(why),
            }
        }
        order.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        for (pt, _) in order {
            if out.alone >= bytes {
                break;
            }
            if self.cols.get(&pt).is_none_or(|kept| Arc::strong_count(&kept.values) > 1) {
                continue;
            }
            if let Some(kept) = self.cols.remove(&pt) {
                self.bytes = self.bytes.saturating_sub(kept.bytes);
                out.add(kept.bytes as u64, true);
                gone.push(kept);
                counted!("graph.relationship property values let go of under memory pressure");
            }
        }
        (out, gone)
    }

    /// What [`RelPropMemo::shed`](crate::RelPropMemo::shed) could take now, by
    /// tier, into `r`.
    fn sheddable_into(&self, r: &mut Reclaimable, passed: bool) {
        for kept in self.cols.values().filter(|kept| Arc::strong_count(&kept.values) == 1) {
            r.add(ReclaimRung::Columns, kept.bytes as u64, Self::tier(kept, passed));
        }
    }
}

impl Graph {
    /// The relationship property values kept, and whether the graph has
    /// committed since they were read, or is committing.
    fn rel_props_kept(&self) -> (std::sync::MutexGuard<'_, crate::RelPropMemo>, bool) {
        let now = self.cache_vintage();
        let memo = self.rel_prop_memo.lock().unwrap_or_else(|e| e.into_inner());
        let passed = now != Some(memo.at);
        (memo, passed)
    }

    /// Free what was taken out of the relationship values kept, the memo let go
    /// of first (ledger L-2778): gigabytes, millions of values each with a heap
    /// of its own, and every reader of a relationship's property waits for the
    /// memo.
    pub(crate) fn free_rel_props<T>(&self, gone: T) {
        #[cfg(test)]
        REL_PROPS_FREED.with(|f| f.borrow_mut().push(self.rel_prop_memo.try_lock().is_ok()));
        drop(gone);
    }

    /// The rung of the property columns: the relationship values kept between
    /// statements first (ledger L-2778), which any commit of the graph lets go
    /// of anyway, then the columns.
    fn reclaim_columns(&self, bytes: u64, tier: Tier) -> Reclaimed {
        let (mut memo, passed) = self.rel_props_kept();
        let (mut out, gone) = memo.shed(bytes, tier, passed);
        drop(memo);
        self.free_rel_props(gone);
        if out.alone < bytes {
            let more = self.columns_lock().shed(bytes - out.alone, tier);
            out.freed = out.freed.saturating_add(more.freed);
            out.alone = out.alone.saturating_add(more.alone);
            out.structures += more.structures;
        }
        if out.alone < bytes {
            self.reclaim_kept_results(bytes, tier, &mut out);
        }
        out
    }

    /// The algorithms' results a file gives again (`algo::kept`), each one
    /// structure, the largest bytes times epochs idle first. The next statement
    /// that names one reads its file: the answer is the same. A result without
    /// a file is nobody's to take, since only its algorithm gives it again.
    fn reclaim_kept_results(&self, bytes: u64, tier: Tier, out: &mut Reclaimed) {
        let mut results = self.algo_cache.borrow_mut();
        let mut order: Vec<(u128, u64, String)> = Vec::new();
        for (key, held, stamp) in results.read_again() {
            match tier_of(held, stamp, false) {
                Ok(t) if t == tier => order.push((score(held, stamp), held, key.clone())),
                Ok(t) => passed_over(t, tier),
                Err(kept) => note_kept(kept),
            }
        }
        // Stable: equal scores keep the keys' order.
        order.sort_by_key(|o| std::cmp::Reverse(o.0));
        for (_, held, key) in order {
            if out.alone >= bytes {
                break;
            }
            if results.drop_key(&key) {
                out.add(held, true);
                counted!("graph.kept algorithm result let go of under memory pressure");
            }
        }
    }

    /// What this graph holds that the server's memory reclaim may take now,
    /// by rung and tier: what no statement holds and no build is building,
    /// which letting go of would free. Nothing on a point-in-time view.
    ///
    /// A walk of its caches, as [`Graph::memory_report`]'s, split by the
    /// declared keys last read — read from no store, so it costs the same on
    /// a graph whose catalogue the store would serve only under a key view.
    /// The server asks it once a reclaim step, of each graph in turn, holding
    /// one at a time, and only while the process is past its low-water mark.
    ///
    /// An index a slot adopted from the graph's sidecar is shared with the
    /// store's copy, which the reclaim lets go of with the slot: counted at
    /// the slot's rung, declared or undeclared. The store's copies no slot
    /// holds count with the undeclared indexes, cold: no seek holds them.
    pub fn reclaimable(&self) -> Reclaimable {
        let mut r = Reclaimable::default();
        if self.view_ts().is_some() {
            return r;
        }
        let declared = self.declared_keys_read();
        let (realm, ns) = self.coordinate();
        for (_, _, bytes) in self.store.persisted_unheld(realm, ns) {
            r.add(ReclaimRung::UndeclaredIndexes, bytes, tier_of(bytes, 0, false));
        }
        for (k, slot) in self.range_cache.load().iter() {
            if slot.try_enter_build().is_none() {
                continue;
            }
            if let Some(snap) = slot.load() {
                let (bytes, alone) = self.range_held_beside_store(*k, &snap);
                if !alone {
                    continue;
                }
                let tier = tier_of(bytes, slot.hot_stamp(), false);
                match &declared {
                    Some(d) if d.range.contains(k) => r.add(ReclaimRung::DeclaredIndexes, bytes, tier),
                    Some(_) => r.add(ReclaimRung::UndeclaredIndexes, bytes, tier),
                    None => {}
                }
            }
        }
        for (k, slot) in self.composite_cache.load().iter() {
            if slot.try_enter_build().is_none() {
                continue;
            }
            if let Some(snap) = slot.load() {
                let (bytes, alone) = composite_held(&snap);
                if !alone {
                    continue;
                }
                let tier = tier_of(bytes, slot.hot_stamp(), false);
                match &declared {
                    Some(d) if d.composite.contains(k) => r.add(ReclaimRung::DeclaredIndexes, bytes, tier),
                    Some(_) => r.add(ReclaimRung::UndeclaredIndexes, bytes, tier),
                    None => {}
                }
            }
        }
        for (_, bytes, stamp) in self.rel_indexes_alone() {
            r.add(ReclaimRung::DeclaredIndexes, bytes, tier_of(bytes, stamp, false));
        }
        for (_, held, stamp) in self.point_indexes_alone() {
            r.add(ReclaimRung::DeclaredIndexes, held, tier_of(held, stamp, false));
        }
        // The change feed's index of the graph's log (`cdc::FeedKeys`), with
        // the undeclared indexes: built again by the next read that needs it.
        let feed = self.feed_keys_idle_bytes();
        if feed > 0 {
            r.add(ReclaimRung::UndeclaredIndexes, feed, tier_of(feed, 0, false));
        }
        self.columns_lock().sheddable_into(&mut r);
        {
            let (memo, passed) = self.rel_props_kept();
            memo.sheddable_into(&mut r, passed);
        }
        for (_, bytes, stamp) in self.algo_cache.borrow().read_again() {
            r.add(ReclaimRung::Columns, bytes, tier_of(bytes, stamp, false));
        }
        for slot in self.adj_tables.load().values() {
            if slot.try_enter_build().is_none() {
                continue;
            }
            if let Some(snap) = slot.load() {
                if adj_alone(&snap) {
                    let bytes = crate::adj_table_bytes(&snap.value) as u64;
                    let rebuild = adj_rebuild(slot, adj_entries(&snap.value));
                    r.add(ReclaimRung::Adjacency, bytes, adj_tier(bytes, slot.hot_stamp(), rebuild));
                }
            }
        }
        // The relationship populations and the per-node adjacency snapshots
        // (ledger L-2286), each cache one structure of this rung: what no
        // statement has in hand, as hot as the last statement that read one.
        let populations = self.rel_populations_alone();
        if populations > 0 {
            r.add(ReclaimRung::Adjacency, populations, tier_of(populations, self.rel_members_hot.load(Relaxed), false));
        }
        let snapshots = self.adj_snapshots_alone();
        if snapshots > 0 {
            r.add(ReclaimRung::Adjacency, snapshots, tier_of(snapshots, self.adj_cache_hot.load(Relaxed), false));
        }
        // The shortest paths' trees (`bfs_trees.rs`), one structure as those are.
        let (trees, stamp) = self.bfs_trees_alone();
        if trees > 0 {
            r.add(ReclaimRung::Adjacency, trees, tier_of(trees, stamp, false));
        }
        // And the sets of a hop's known ends (`constant_ends.rs`), one too.
        let (ends, stamp) = self.end_set_memo.borrow().alone();
        if ends > 0 {
            r.add(ReclaimRung::Adjacency, ends, tier_of(ends, stamp, false));
        }
        for (k, slot) in self.members_cache.load().iter() {
            if *k == ALL_NODES || slot.try_enter_build().is_none() {
                continue;
            }
            if let Some(snap) = slot.load() {
                if members_alone(&snap) {
                    let bytes = members_bytes(&snap.value);
                    r.add(ReclaimRung::Memberships, bytes, tier_of(bytes, slot.hot_stamp(), true));
                }
            }
        }
        r
    }

    /// Let go of the cold structures this graph holds at `rung`, the largest
    /// bytes times epochs idle first, until `bytes` nothing else held have
    /// gone, or nothing more can go: what was let go of. What a statement
    /// holds, what a build is building, what is under the small floor and
    /// what a statement sought within the hot window are left; a
    /// point-in-time view lets go of nothing. Called by the server's memory
    /// reclaim, its rungs in [`ReclaimRung::LADDER`]'s order, so a declared
    /// index goes only once nothing under it could.
    pub fn reclaim(&self, rung: ReclaimRung, bytes: u64) -> Reclaimed {
        self.reclaim_tier(rung, bytes, Tier::Cold)
    }

    /// [`Graph::reclaim`]'s second pass (ledger L-2398): the WARM structures
    /// at `rung`, idle past the hot window and under one and a half times
    /// the period of their reads, the largest bytes times epochs idle first.
    /// Never a declared index, which is not held warm. The server takes it
    /// once the cold rungs have not covered what is past its target, its
    /// rungs in order, before any statement is refused or stopped.
    pub fn reclaim_warm(&self, rung: ReclaimRung, bytes: u64) -> Reclaimed {
        if rung == ReclaimRung::DeclaredIndexes {
            return Reclaimed::default();
        }
        self.reclaim_tier(rung, bytes, Tier::Warm)
    }

    /// The HELD rung (unit B): the adjacency tables warm and read on a
    /// period under [`HELD_WITHIN_REBUILDS`] times their rebuild time, which
    /// neither the cold pass nor the warm pass takes, the largest period over
    /// rebuild time first, then the largest bytes. Only the adjacency rung
    /// holds them; any other gives nothing. The server takes it after the
    /// warm pass, before the declared indexes' rule after statements, and
    /// before any statement is stopped, except while its descent is paused
    /// short of the adjacency rung, as for the warm pass.
    pub fn reclaim_held(&self, rung: ReclaimRung, bytes: u64) -> Reclaimed {
        if rung != ReclaimRung::Adjacency {
            return Reclaimed::default();
        }
        self.reclaim_tier(rung, bytes, Tier::Held)
    }

    /// [`Graph::reclaim`]'s last tier: the HOT structures of the hot tier's
    /// floor or more at `rung`, the largest bytes times epochs idle first.
    /// Never a membership. The server takes it only once stopping statements
    /// has not brought memory down, or while statements are refused for want
    /// of the pool, its rungs in order, so declared indexes go last here too.
    pub fn reclaim_hot(&self, rung: ReclaimRung, bytes: u64) -> Reclaimed {
        if rung == ReclaimRung::Memberships {
            return Reclaimed::default();
        }
        self.reclaim_tier(rung, bytes, Tier::Hot)
    }

    /// What this graph holds that the unread pass ([`Graph::reclaim_unread`])
    /// may take now, and what that pass leaves within its grace: the
    /// adjacency tables and label memberships, the all-nodes view aside,
    /// built for no statement that no statement has sought since, of the
    /// small floor or more, that no statement holds and no build is
    /// building. A walk of those two maps alone, which the server makes once
    /// a step, before the block cache's cut. Nothing on a point-in-time
    /// view.
    pub fn unread_reclaimable(&self) -> UnreadReclaimable {
        let mut r = UnreadReclaimable::default();
        if self.view_ts().is_some() {
            return r;
        }
        r.outdated = self.outdated_projections();
        for slot in self.adj_tables.load().values() {
            if slot.try_enter_build().is_none() {
                continue;
            }
            if let Some(snap) = slot.load() {
                if adj_alone(&snap) {
                    let bytes = crate::adj_table_bytes(&snap.value) as u64;
                    let grace = adj_unread_grace(slot, adj_entries(&snap.value));
                    r.add(ReclaimRung::Adjacency, bytes, unread_state(slot.hot_stamp(), slot.unread_since(), grace));
                }
            }
        }
        for (k, slot) in self.members_cache.load().iter() {
            if *k == ALL_NODES || slot.try_enter_build().is_none() {
                continue;
            }
            if let Some(snap) = slot.load() {
                if members_alone(&snap) {
                    let bytes = members_bytes(&snap.value);
                    let grace = unread_grace(slot.rebuild());
                    r.add(ReclaimRung::Memberships, bytes, unread_state(slot.hot_stamp(), slot.unread_since(), grace));
                }
            }
        }
        r
    }

    /// THE UNREAD PASS, which the server takes before it cuts the block
    /// cache: let go of the adjacency tables (at the adjacency rung) or the
    /// label memberships (at the membership rung, the all-nodes view kept)
    /// built for no statement — by the warm at boot, by a compaction's fold
    /// or the build thread into an empty slot no reader had sought, by
    /// maintenance — that no statement has sought since and that are past
    /// their grace, five times their measured rebuild time and never less
    /// than the hot window; the largest first, until `bytes` nothing else
    /// held have gone. A structure no reader asked for saves no reader any
    /// time, while every statement reads through the cache: kept, it
    /// outranked the cache, which a step cut to its floor first. What a
    /// statement holds, what a build is building and what is under the small
    /// floor are left, as at every rung; a point-in-time view and any other
    /// rung give nothing. The next reader builds what went, as after any
    /// let-go.
    pub fn reclaim_unread(&self, rung: ReclaimRung, bytes: u64) -> Reclaimed {
        if self.view_ts().is_some() || bytes == 0 {
            return Reclaimed::default();
        }
        let r = match rung {
            // All of them, however little is asked for: none is of use.
            ReclaimRung::Columns => {
                let (n, alone) = self.let_go_of_outdated_projections();
                Reclaimed { freed: alone, alone, structures: n as u64 }
            }
            ReclaimRung::Adjacency => self.reclaim_unread_adjacency(bytes),
            ReclaimRung::Memberships => self.reclaim_unread_memberships(bytes),
            _ => return Reclaimed::default(),
        };
        if r.structures > 0 {
            counters::STRUCTURES_RECLAIMED.fetch_add(r.structures, Relaxed);
            counters::RECLAIM_UNREAD_LET_GO.fetch_add(r.structures, Relaxed);
            // Room may have appeared for a build deferred for it.
            build_budget::room_moved();
        }
        r
    }

    /// [`Graph::reclaim_unread`] at the adjacency rung: the tables alone,
    /// not the relationship populations or the per-node snapshots, which a
    /// statement's read fills. Each retracted under its build guard and
    /// remembered as let go of, as the other passes do.
    fn reclaim_unread_adjacency(&self, bytes: u64) -> Reclaimed {
        let mut out = Reclaimed::default();
        let tables = self.adj_tables.load();
        let mut order: Vec<(u64, AdjSlot)> = Vec::new();
        for s in tables.values() {
            let Some(snap) = s.load() else {
                continue;
            };
            let held = crate::adj_table_bytes(&snap.value) as u64;
            if held >= RECLAIM_SMALL_FLOOR.load(Relaxed)
                && unread_state(s.hot_stamp(), s.unread_since(), adj_unread_grace(s, adj_entries(&snap.value))) == Unread::Past
            {
                order.push((held, Arc::clone(s)));
            }
        }
        // The largest first; stable, so equal sizes keep the map's order.
        order.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, slot) in order {
            if out.alone >= bytes {
                break;
            }
            let Some(_build) = slot.try_enter_build() else {
                continue;
            };
            let Some(snap) = slot.load() else {
                continue;
            };
            // Judged again under the guard: a statement may have sought it
            // since the look.
            let grace = adj_unread_grace(&slot, adj_entries(&snap.value));
            if !adj_alone(&snap) || unread_state(slot.hot_stamp(), slot.unread_since(), grace) != Unread::Past {
                continue;
            }
            let held = crate::adj_table_bytes(&snap.value) as u64;
            if slot.retract_if(&snap) {
                slot.note_let_go(held);
                slot.note_emptied_by(crate::AdjEmptied::LetGoUnread as u8);
                out.add(held, true);
                counted!("graph.adjacency table let go of under memory pressure");
                counted!("graph.reclaim let go of a structure no statement read since it was built, before the cache");
            }
        }
        if out.structures > 0 {
            self.settle_lent_adj();
        }
        out
    }

    /// [`Graph::reclaim_unread`] at the membership rung, the all-nodes view
    /// kept.
    fn reclaim_unread_memberships(&self, bytes: u64) -> Reclaimed {
        let mut out = Reclaimed::default();
        let members = self.members_cache.load();
        let mut order: Vec<(u64, Arc<crate::derived::Slot<crate::derived::MembersView>>)> = Vec::new();
        for (k, s) in members.iter() {
            if *k == ALL_NODES {
                continue;
            }
            let Some(snap) = s.load() else {
                continue;
            };
            let held = members_bytes(&snap.value);
            if held >= RECLAIM_SMALL_FLOOR.load(Relaxed)
                && unread_state(s.hot_stamp(), s.unread_since(), unread_grace(s.rebuild())) == Unread::Past
            {
                order.push((held, Arc::clone(s)));
            }
        }
        order.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, slot) in order {
            if out.alone >= bytes {
                break;
            }
            let Some(_build) = slot.try_enter_build() else {
                continue;
            };
            let Some(snap) = slot.load() else {
                continue;
            };
            let grace = unread_grace(slot.rebuild());
            if !members_alone(&snap) || unread_state(slot.hot_stamp(), slot.unread_since(), grace) != Unread::Past {
                continue;
            }
            let held = members_bytes(&snap.value);
            if slot.retract_if(&snap) {
                out.add(held, true);
                counted!("graph.label membership let go of under memory pressure");
                counted!("graph.reclaim let go of a structure no statement read since it was built, before the cache");
            }
        }
        out
    }

    fn reclaim_tier(&self, rung: ReclaimRung, bytes: u64, tier: Tier) -> Reclaimed {
        if self.view_ts().is_some() || bytes == 0 {
            return Reclaimed::default();
        }
        let r = match rung {
            ReclaimRung::UndeclaredIndexes => self.reclaim_undeclared_indexes(bytes, tier),
            ReclaimRung::Columns => self.reclaim_columns(bytes, tier),
            ReclaimRung::Adjacency => self.reclaim_adjacency(bytes, tier),
            ReclaimRung::Memberships => self.reclaim_memberships(bytes, tier),
            ReclaimRung::DeclaredIndexes => self.reclaim_declared_indexes(bytes, tier),
        };
        if r.structures > 0 {
            counters::STRUCTURES_RECLAIMED.fetch_add(r.structures, Relaxed);
            // Room may have appeared for a build deferred for it.
            build_budget::room_moved();
        }
        r
    }

    /// The declared keys this graph last read, with no read of the store:
    /// `None` while none has been read, when nothing is known to be declared
    /// and no index rung lets go of anything.
    fn declared_keys_read(&self) -> Option<Arc<crate::DeclaredKeys>> {
        self.declared_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(_, keys)| Arc::clone(keys))
    }

    /// [`range_held`], with the store's copy of a sidecar the slot adopted
    /// whole counted as going with the slot: what range slot `key`'s index
    /// holds, and whether nothing holds it but the slot, the caller's handle
    /// and the store's map of persisted indexes, whose copy the reclaim lets
    /// go of with the slot ([`Graph::forget_store_copy`]).
    fn range_held_beside_store(&self, key: u64, snap: &Arc<crate::derived::Snapshot<crate::Ranged>>) -> (u64, bool) {
        let (bytes, alone) = range_held(snap);
        if alone {
            return (bytes, true);
        }
        let (realm, ns) = self.coordinate();
        let (label, token) = persisted_key(key);
        let beside_store = Arc::strong_count(snap) <= 2
            && Arc::strong_count(&snap.value) == 1
            && Arc::strong_count(&snap.value.index) == 2
            && self.store.persisted_index_is(realm, ns, label, token, &snap.value.index);
        (bytes, beside_store)
    }

    /// Let go of the store's copy of range slot `key`'s index `snap`, if the
    /// slot adopted it whole from its sidecar: whether it went. The file
    /// stays, for the next open; this process builds the index again.
    fn forget_store_copy(&self, key: u64, snap: &Arc<crate::derived::Snapshot<crate::Ranged>>) -> bool {
        let (realm, ns) = self.coordinate();
        let (label, token) = persisted_key(key);
        let gone = self.store.forget_persisted_index_if(realm, ns, label, token, &snap.value.index);
        if gone {
            counted!("graph.persisted range index let go of with the slot that adopted it, under memory pressure");
        }
        gone
    }

    /// The second rung. First, on the first pass, the range indexes the
    /// store loaded from this graph's sidecars that no slot holds, of the
    /// small floor or more: they serve no seek until one adopts them, and
    /// cost only that adoption. Then undeclared range and composite indexes
    /// of the pass's tier no statement holds, the largest bytes times epochs
    /// idle first, each with the store's copy when its slot adopted one (a
    /// partition-wide index served whole), which would otherwise keep it in
    /// memory. Then, on the first pass, the change feed's index of the
    /// graph's log, when no read is catching it up.
    fn reclaim_undeclared_indexes(&self, bytes: u64, tier: Tier) -> Reclaimed {
        let mut out = Reclaimed::default();
        let (realm, ns) = self.coordinate();
        if tier == Tier::Cold {
            let mut picked = Vec::new();
            let mut sized = 0u64;
            for (label, token, held) in self.store.persisted_unheld(realm, ns) {
                if sized >= bytes {
                    break;
                }
                match tier_of(held, 0, false) {
                    Ok(_) => {
                        sized = sized.saturating_add(held);
                        picked.push((realm, ns, label, token));
                    }
                    Err(kept) => note_kept(kept),
                }
            }
            let (n, freed) = self.store.forget_persisted_unheld_in(&picked);
            if n > 0 {
                counted!("graph.persisted range indexes let go of under memory pressure", n as u64);
                out.freed = freed;
                out.alone = freed;
                out.structures = n as u64;
            }
            if out.alone >= bytes {
                return out;
            }
        }
        if let Some(declared) = self.declared_keys_read() {
            let mut candidates: Vec<(u128, crate::RoomCandidate)> = Vec::new();
            for c in self.room_candidates(&declared) {
                let stamp = self.cached_index_hot_stamp(&c.slot);
                match tier_of(c.bytes, stamp, false) {
                    Ok(t) if t == tier => candidates.push((score(c.bytes, stamp), c)),
                    Ok(t) => passed_over(t, tier),
                    Err(kept) => note_kept(kept),
                }
            }
            // Stable: equal scores keep the candidates' own order.
            candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
            let mut picks = Vec::new();
            let mut alone = out.alone;
            for (_, c) in candidates {
                if alone >= bytes {
                    break;
                }
                let alone_now = c.alone || matches!(&c.slot, CachedIndex::Range(k) if self.release_store_copy(*k));
                if !alone_now {
                    continue;
                }
                alone = alone.saturating_add(c.bytes);
                picks.push((c.slot, RoomUnder::Pressure));
            }
            // Counted by what went: a statement may take a pick before it
            // goes, and it is kept (ledger L-2012).
            picked_seam(self);
            let (freed, credit, n) = self.let_go_picks(picks);
            out.freed = out.freed.saturating_add(freed);
            out.alone = out.alone.saturating_add(credit);
            out.structures += n;
        }
        // Last on the rung, the change feed's index of the graph's log
        // (`cdc::FeedKeys`): what only a read of the feed by a session that
        // withholds a property uses, and reads again where it needs it.
        if tier == Tier::Cold && out.alone < bytes {
            let idle = self.feed_keys_idle_bytes();
            if idle > 0 {
                match tier_of(idle, 0, false) {
                    Ok(_) => {
                        if let Some(held) = self.let_go_feed_keys("the process was past its memory ceiling's low-water mark") {
                            out.add(held, true);
                        }
                    }
                    Err(kept) => note_kept(kept),
                }
            }
        }
        out
    }

    /// The hot stamp of undeclared slot `slot` ([`stamped`]).
    fn cached_index_hot_stamp(&self, slot: &CachedIndex) -> u64 {
        match slot {
            CachedIndex::Range(k) => self.range_cache.load().get(k).map_or(0, |s| s.hot_stamp()),
            CachedIndex::Composite(k) => self.composite_cache.load().get(k).map_or(0, |s| s.hot_stamp()),
        }
    }

    /// Let go of the store's copy of undeclared range slot `key`'s index, if
    /// the store is all that holds it beside the slot: whether it went, and
    /// the slot is now alone.
    fn release_store_copy(&self, key: u64) -> bool {
        let Some(slot) = self.range_cache.load().get(&key).cloned() else {
            return false;
        };
        let Some(snap) = slot.load() else {
            return false;
        };
        self.range_held_beside_store(key, &snap).1 && self.forget_store_copy(key, &snap)
    }

    /// The bytes of the relationship populations nothing but their cache
    /// holds (ledger L-2286): one a statement has in hand stays in memory
    /// whatever the cache does, and frees nothing by going.
    fn rel_populations_alone(&self) -> u64 {
        populations_alone(&self.rel_members_cache.load())
    }

    /// The bytes of the per-node adjacency snapshots nothing but their
    /// cache holds.
    fn adj_snapshots_alone(&self) -> u64 {
        snapshots_alone(&self.adj_cache.borrow())
    }

    /// The relationship populations, let go of together where the pass's
    /// tier is theirs (ledger L-2286): the cache is one structure of the
    /// adjacency rung, as large as what it holds alone and as hot as the
    /// last statement that read one. A population is read again from its
    /// types' adjacency table, or by a walk of the out side: the answer is
    /// the same. They held 28 bytes a relationship, up to 32 of them, in
    /// no memory line and within no reclaim's reach.
    fn reclaim_rel_populations(&self, tier: Tier, out: &mut Reclaimed) {
        let held = self.rel_populations_alone();
        if held == 0 {
            return;
        }
        match tier_of(held, self.rel_members_hot.load(Relaxed), false) {
            Ok(t) if t == tier => {}
            Ok(t) => return passed_over(t, tier),
            Err(kept) => return note_kept(kept),
        }
        // Taken out whole and counted then: what nothing else holds goes
        // with the map; one a statement took since the look above is the
        // statement's, and is not counted as freed.
        let old = self.rel_members_cache.swap(Arc::new(crate::RelMembersCache::new()));
        out.add(populations_alone(&old), true);
        counted!("graph.relationship populations let go of under memory pressure");
    }

    /// The per-node adjacency snapshots, let go of together where the
    /// pass's tier is theirs (ledger L-2286): as the populations are. A
    /// probe reads its node's rows again.
    fn reclaim_adj_snapshots(&self, tier: Tier, out: &mut Reclaimed) {
        let held = self.adj_snapshots_alone();
        if held == 0 {
            return;
        }
        match tier_of(held, self.adj_cache_hot.load(Relaxed), false) {
            Ok(t) if t == tier => {}
            Ok(t) => return passed_over(t, tier),
            Err(kept) => return note_kept(kept),
        }
        let old = {
            let mut cache = self.adj_cache.borrow_mut();
            // The rows' count under the cache's latch, as its writers keep it.
            self.adj_cache_rows.store(0, Relaxed);
            std::mem::take(&mut *cache)
        };
        out.add(snapshots_alone(&old), true);
        counted!("graph.adjacency snapshots let go of under memory pressure");
    }

    /// The bytes of the shortest paths' trees nothing but the graph holds,
    /// and when a statement last read one.
    fn bfs_trees_alone(&self) -> (u64, u64) {
        let trees = self.bfs_memo.borrow();
        (trees.alone(), trees.hot_stamp())
    }

    /// The shortest paths' trees, let go of together where the pass's tier
    /// is theirs, as the snapshots are. The next search walks again: the
    /// answer is the same.
    fn reclaim_bfs_trees(&self, tier: Tier, out: &mut Reclaimed) {
        let (held, stamp) = self.bfs_trees_alone();
        if held == 0 {
            return;
        }
        match tier_of(held, stamp, false) {
            Ok(t) if t == tier => {}
            Ok(t) => return passed_over(t, tier),
            Err(kept) => return note_kept(kept),
        }
        out.add(self.let_go_of_bfs_trees(), true);
        counted!("graph.bfs forward trees let go of under memory pressure");
    }

    /// The sets of a hop's known ends, let go of together as the trees are.
    /// The next hop to one asks the index again: the answer is the same.
    fn reclaim_constant_ends(&self, tier: Tier, out: &mut Reclaimed) {
        let (held, stamp) = self.end_set_memo.borrow().alone();
        if held == 0 {
            return;
        }
        match tier_of(held, stamp, false) {
            Ok(t) if t == tier => {}
            Ok(t) => return passed_over(t, tier),
            Err(kept) => return note_kept(kept),
        }
        out.add(self.let_go_of_constant_ends(), true);
        counted!("graph.constant end sets let go of under memory pressure");
    }

    /// The fourth rung. First what a table, or one node's rows, makes again
    /// (ledger L-2286): the relationship populations, then the per-node
    /// adjacency snapshots, then the shortest paths' trees, then the sets of
    /// a hop's known ends, each cache whole.
    /// Then the
    /// adjacency tables of the pass's tier no statement,
    /// memo or view holds, the largest bytes times epochs idle first — on
    /// the HELD rung the largest period over rebuild time first, then the
    /// largest bytes (unit B) — each retracted under its build guard; the
    /// next reader builds it again if it fits, and walks its node's rows if
    /// not. The views lent a table's base then settle what they hold.
    fn reclaim_adjacency(&self, bytes: u64, tier: Tier) -> Reclaimed {
        let mut out = Reclaimed::default();
        if tier != Tier::Held {
            self.reclaim_rel_populations(tier, &mut out);
            if out.alone < bytes {
                self.reclaim_adj_snapshots(tier, &mut out);
            }
            if out.alone < bytes {
                self.reclaim_bfs_trees(tier, &mut out);
            }
            if out.alone < bytes {
                self.reclaim_constant_ends(tier, &mut out);
            }
        }
        let tables = self.adj_tables.load();
        let mut order: Vec<((u128, u64), AdjSlot)> = Vec::new();
        for s in tables.values() {
            let Some(snap) = s.load() else {
                continue;
            };
            let held = crate::adj_table_bytes(&snap.value) as u64;
            let rebuild = adj_rebuild(s, adj_entries(&snap.value));
            match adj_tier(held, s.hot_stamp(), rebuild) {
                Ok(Tier::Held) if tier == Tier::Held => {
                    order.push((held_score(held, s.hot_stamp(), rebuild), Arc::clone(s)));
                }
                Ok(t) if t == tier => order.push(((score(held, s.hot_stamp()), 0), Arc::clone(s))),
                Ok(t) => passed_over(t, tier),
                Err(kept) => note_kept(kept),
            }
        }
        // Stable: equal keys keep the map's order.
        order.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, slot) in order {
            if out.alone >= bytes {
                break;
            }
            let Some(_build) = slot.try_enter_build() else {
                continue;
            };
            let Some(snap) = slot.load() else {
                continue;
            };
            if !adj_alone(&snap) {
                continue;
            }
            let held = crate::adj_table_bytes(&snap.value) as u64;
            if slot.retract_if(&snap) {
                // Remembered, so a statement that seeks it before it is
                // built again counts its room (ledger L-2133). And by which
                // pass, for the build that fills it again to say (ledger
                // L-2653).
                slot.note_let_go(held);
                let pass = match tier {
                    Tier::Cold => crate::AdjEmptied::LetGoCold,
                    Tier::Warm => crate::AdjEmptied::LetGoWarm,
                    Tier::Held => crate::AdjEmptied::LetGoHeld,
                    Tier::Hot => crate::AdjEmptied::LetGoHot,
                };
                slot.note_emptied_by(pass as u8);
                out.add(held, true);
                counted!("graph.adjacency table let go of under memory pressure");
                if tier == Tier::Held {
                    counters::RECLAIM_HELD_LET_GO.fetch_add(1, Relaxed);
                    counted!("graph.reclaim let go of a held table before stopping a statement");
                }
            }
        }
        if out.structures > 0 {
            self.settle_lent_adj();
        }
        out
    }

    /// The fifth rung: label memberships of the pass's tier, cold or warm,
    /// no statement holds, the largest bytes times epochs idle first, the
    /// all-nodes view kept; the next reader of a label reads its members
    /// again. A hot membership is never let go of: its next reader rebuilds
    /// it at once, with nothing to bound the rebuild.
    fn reclaim_memberships(&self, bytes: u64, tier: Tier) -> Reclaimed {
        let mut out = Reclaimed::default();
        let members = self.members_cache.load();
        let mut order: Vec<(u128, Arc<crate::derived::Slot<crate::derived::MembersView>>)> = Vec::new();
        for (k, s) in members.iter() {
            if *k == ALL_NODES {
                continue;
            }
            let Some(snap) = s.load() else {
                continue;
            };
            let held = members_bytes(&snap.value);
            match tier_of(held, s.hot_stamp(), true) {
                Ok(t) if t == tier => order.push((score(held, s.hot_stamp()), Arc::clone(s))),
                Ok(t) => passed_over(t, tier),
                Err(kept) => note_kept(kept),
            }
        }
        order.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, slot) in order {
            if out.alone >= bytes {
                break;
            }
            let Some(_build) = slot.try_enter_build() else {
                continue;
            };
            let Some(snap) = slot.load() else {
                continue;
            };
            if !members_alone(&snap) {
                continue;
            }
            let held = members_bytes(&snap.value);
            if slot.retract_if(&snap) {
                out.add(held, true);
                counted!("graph.label membership let go of under memory pressure");
            }
        }
        out
    }

    /// The last rung: declared range and composite indexes of the pass's
    /// tier no statement holds, the largest bytes times epochs idle first,
    /// each retracted under its build guard and remembered for
    /// [`Graph::restore_declared_let_go`]. One its slot adopted from the
    /// graph's sidecar goes with the store's copy, which would otherwise keep
    /// it in memory. Its seeks scan until it is built again. Each is named in
    /// the log the first time it goes.
    ///
    /// And the declared indexes over relationships (`rel_index`) and of points
    /// (`point_index`), in one order with them. None of those is remembered for
    /// the restore: no warm makes one, and the next seek of it does.
    fn reclaim_declared_indexes(&self, bytes: u64, tier: Tier) -> Reclaimed {
        /// An index of this rung, by the cache it is in.
        enum Declared {
            Label(CachedIndex),
            Relationships(crate::rel_index::RelIndexKey),
            Points(u32),
        }
        let mut out = Reclaimed::default();
        let declared = self.declared_keys_read();
        // (score, slot) for each declared index of the tier nothing else
        // holds, the store's copy of an adopted one aside.
        let mut order: Vec<(u128, Declared)> = Vec::new();
        let mut consider = |held: u64, stamp: u64, index: Declared| match declared_tier(tier_of(held, stamp, false)) {
            Ok(t) if t == tier => order.push((score(held, stamp), index)),
            Ok(_) => {}
            Err(kept) => note_kept(kept),
        };
        for (k, s) in self.range_cache.load().iter() {
            if !declared.as_ref().is_some_and(|d| d.range.contains(k)) || s.try_enter_build().is_none() {
                continue;
            }
            if let Some((held, true)) = s.load().map(|snap| self.range_held_beside_store(*k, &snap)) {
                consider(held, s.hot_stamp(), Declared::Label(CachedIndex::Range(*k)));
            }
        }
        for (k, s) in self.composite_cache.load().iter() {
            if !declared.as_ref().is_some_and(|d| d.composite.contains(k)) || s.try_enter_build().is_none() {
                continue;
            }
            if let Some((held, true)) = s.load().map(|snap| composite_held(&snap)) {
                consider(held, s.hot_stamp(), Declared::Label(CachedIndex::Composite(k.clone())));
            }
        }
        for (key, held, stamp) in self.rel_indexes_alone() {
            consider(held, stamp, Declared::Relationships(key));
        }
        for (prop, held, stamp) in self.point_indexes_alone() {
            consider(held, stamp, Declared::Points(prop));
        }
        order.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, index) in order {
            if out.alone >= bytes {
                break;
            }
            let index = match index {
                Declared::Label(index) => index,
                Declared::Relationships(_) | Declared::Points(_) => {
                    let gone = match index {
                        Declared::Relationships(key) => self.let_go_of_rel_index(key),
                        Declared::Points(prop) => self.let_go_of_point_index(prop),
                        Declared::Label(_) => None,
                    };
                    if let Some(held) = gone {
                        out.add(held, true);
                        self.index_share.graph_held_moved(0, held);
                    }
                    continue;
                }
            };
            let gone = match &index {
                CachedIndex::Range(k) => self.let_go_declared_range(*k).map(|held| (held, IndexSlot::Range(*k))),
                CachedIndex::Composite(k) => self
                    .let_go_declared(&self.composite_cache, k, composite_held)
                    .map(|held| (held, IndexSlot::Composite(k.clone()))),
            };
            let Some((held, slot)) = gone else {
                continue;
            };
            out.add(held, true);
            self.index_share.graph_held_moved(0, held);
            counters::DECLARED_INDEXES_LET_GO_UNDER_PRESSURE.fetch_add(1, Relaxed);
            counted!("graph.declared index let go of under memory pressure");
            self.declared_let_go.insert(slot.clone(), held);
            let first = self.declared_let_go_named.lock().unwrap_or_else(|e| e.into_inner()).insert(slot);
            if first {
                let what = match &index {
                    CachedIndex::Range(k) => self.range_key_named(*k),
                    CachedIndex::Composite(k) => self.composite_key_named(k),
                };
                engram_observe::log_warn!(
                    "[engram-graph] let go of {what} ({} MB) in realm {} namespace {} under memory pressure: a \
                     declared index; its seeks scan until it is rebuilt",
                    held >> 20,
                    self.realm().0,
                    self.namespace().0
                );
            }
        }
        out
    }

    /// Retract `map`'s declared slot `key` under its build guard, if nothing
    /// but the slot holds its index: the bytes it held, or `None` when it is
    /// being built, empty, or held by a statement.
    fn let_go_declared<K: Ord, T>(
        &self,
        map: &arc_swap::ArcSwap<std::collections::BTreeMap<K, Arc<crate::derived::Slot<T>>>>,
        key: &K,
        held: fn(&Arc<crate::derived::Snapshot<T>>) -> (u64, bool),
    ) -> Option<u64> {
        let slot = map.load().get(key).cloned()?;
        let _build = slot.try_enter_build()?;
        let snap = slot.load()?;
        let (bytes, alone) = held(&snap);
        if !alone {
            counted!("graph.declared index kept: a statement took it after it was picked under memory pressure");
            return None;
        }
        slot.retract_if(&snap).then_some(bytes)
    }

    /// [`Graph::let_go_declared`] for declared range slot `key`, whose index
    /// the slot may have adopted whole from the graph's sidecar: the store's
    /// copy is let go of first, under the slot's build guard, so no seek
    /// adopts it again between the two, and the slot is then judged alone.
    fn let_go_declared_range(&self, key: u64) -> Option<u64> {
        let slot = self.range_cache.load().get(&key).cloned()?;
        let _build = slot.try_enter_build()?;
        let snap = slot.load()?;
        if !self.range_held_beside_store(key, &snap).1 {
            counted!("graph.declared index kept: a statement took it after it was picked under memory pressure");
            return None;
        }
        self.forget_store_copy(key, &snap);
        let (bytes, alone) = range_held(&snap);
        if !alone {
            // A statement took it meanwhile, or a reader of the store's map
            // as it was still holds that map: the next step finds it alone.
            counted!("graph.declared index kept: a statement took it after it was picked under memory pressure");
            return None;
        }
        slot.retract_if(&snap).then_some(bytes)
    }

    /// Build again, under the build budget, the declared indexes the memory
    /// reclaim let go of: how many were built. The smallest first, by what
    /// each held when it went, and past one whose build does not fit — the
    /// budget's line is the low-water mark, so a restore never builds back
    /// into the pressure that let them go — to every one smaller than it,
    /// stopping only when none left would fit (ledger L-2114). In the
    /// declaration order, and stopped at its first decline, one large index
    /// declared early held back every smaller one that fitted. What is left
    /// waits for the next restore, which tries this graph again
    /// only once room may have appeared (`build_budget::room_epoch` moved,
    /// ledger L-2011): a pending index that does not fit was tried at every
    /// tick, its label's membership read again each time, and each try was
    /// counted as a decline no statement asked for. One a seek has built
    /// meanwhile, or no longer declared, is forgotten. Under the graph's
    /// maintenance view, as a warm is; the server's maintenance thread calls
    /// it once its memory reclaim has seen the pressure gone.
    pub fn restore_declared_let_go(&self) -> usize {
        if self.declared_let_go.len() == 0 {
            return 0;
        }
        let room = build_budget::room_epoch();
        if self.declared_let_go.declined_for(room) {
            counted!("graph.declared index restore passed over: no room has appeared since its last decline");
            return 0;
        }
        let (restored, declined) = self.under_maintenance_view(|| self.restore_declared_let_go_in_view()).unwrap_or((0, false));
        self.declared_let_go.note_declined(declined.then_some(room));
        restored
    }

    /// [`Graph::restore_declared_let_go`], under the graph's maintenance
    /// view: how many were built, and whether one was declined.
    fn restore_declared_let_go_in_view(&self) -> (usize, bool) {
        let Ok(defs) = self.declared_range_indexes() else {
            return (0, false);
        };
        let forget = |slot: &IndexSlot| self.declared_let_go.remove(slot);
        let mut declared: std::collections::BTreeSet<IndexSlot> = std::collections::BTreeSet::new();
        // Each pending one with what it held when it went: a range, by its
        // label and property, or a composite, by its definition.
        enum Pending<'d> {
            Range(&'d str, &'d str),
            Composite(&'d crate::schema::RangeIndexDef),
        }
        let mut pending: Vec<(u64, IndexSlot, Pending<'_>)> = Vec::new();
        for def in defs.iter() {
            let Some(lt) = self.token_peek("lbl:", &self.labels, &def.label) else {
                continue;
            };
            for prop in &def.props {
                let Some(pt) = self.token_peek("prop:", &self.props, prop) else {
                    continue;
                };
                let slot = IndexSlot::Range(crate::range_key(Some(lt), pt));
                declared.insert(slot.clone());
                if let Some(bytes) = self.declared_let_go.bytes(&slot) {
                    pending.push((bytes, slot, Pending::Range(&def.label, prop)));
                }
            }
            if def.props.len() < 2 {
                continue;
            }
            let Some(tokens) = def
                .props
                .iter()
                .map(|p| self.token_peek("prop:", &self.props, p))
                .collect::<Option<Vec<u32>>>()
            else {
                continue;
            };
            let mut key = vec![lt];
            key.extend(tokens);
            let slot = IndexSlot::Composite(key);
            declared.insert(slot.clone());
            if let Some(bytes) = self.declared_let_go.bytes(&slot) {
                pending.push((bytes, slot, Pending::Composite(def)));
            }
        }
        // The smallest first; a range before a composite of its size, whose
        // component it may be.
        pending.sort_by_key(|(bytes, slot, _)| (*bytes, matches!(slot, IndexSlot::Composite(_))));
        let mut restored = 0usize;
        // The least that one declined held: nothing as large is tried after.
        let mut declined_at: Option<u64> = None;
        for (bytes, slot, what) in pending {
            if declined_at.is_some_and(|d| bytes >= d) {
                continue;
            }
            if self.declared_slot_held(&slot) {
                forget(&slot);
                continue;
            }
            let built = match what {
                Pending::Range(label, prop) => match self.range_index_look(prop, Some(label)) {
                    crate::RangeLook::Index(_) => Some(true),
                    crate::RangeLook::Declined => None,
                    crate::RangeLook::Absent => Some(false),
                },
                Pending::Composite(def) => {
                    let declined = build_budget::builds_in_flight().declined;
                    if self.ensure_composite_index(&def.label, &def.props).is_some() {
                        Some(true)
                    } else if build_budget::builds_in_flight().declined != declined {
                        None
                    } else {
                        Some(false)
                    }
                }
            };
            match built {
                Some(rebuilt) => {
                    forget(&slot);
                    if rebuilt {
                        restored += 1;
                        counters::DECLARED_INDEXES_RESTORED.fetch_add(1, Relaxed);
                        counted!("graph.declared index let go of under memory pressure built again");
                    }
                }
                None => {
                    counted!("graph.declared index restore went on past a decline to smaller ones");
                    declined_at = Some(declined_at.map_or(bytes, |d| d.min(bytes)));
                }
            }
        }
        // What is no longer declared is not rebuilt.
        self.declared_let_go.retain(|slot| declared.contains(slot));
        (restored, declined_at.is_some())
    }

    /// Whether `slot`'s index is held again: a seek built it meanwhile.
    fn declared_slot_held(&self, slot: &IndexSlot) -> bool {
        match slot {
            IndexSlot::Range(k) => self.range_cache.load().get(k).is_some_and(|s| s.peek().is_some()),
            IndexSlot::Composite(k) => self.composite_cache.load().get(k).is_some_and(|s| s.peek().is_some()),
            // Never declared: no declared index is remembered by it.
            IndexSlot::FeedKeys => false,
        }
    }

    /// How many declared indexes the memory reclaim let go of that nothing
    /// has built again yet: what [`Graph::restore_declared_let_go`] would
    /// rebuild. One a statement's seek rebuilt is forgotten as its build
    /// publishes (ledger L-2114).
    pub fn declared_let_go(&self) -> usize {
        self.declared_let_go.len()
    }

    /// Note a seek that found declared slot `slot` gone: whether its rebuild
    /// is HOT — a slot the reclaim let go of that statements have sought
    /// [`HOT_REBUILD_SEEKS`] times since, the first seek included — which the
    /// build budget judges against the high-water mark, whatever its size
    /// (ledger L-2055).
    pub(crate) fn declared_rebuild_is_hot(&self, slot: &IndexSlot) -> bool {
        self.declared_let_go.sought(slot).is_some_and(|n| n >= HOT_REBUILD_SEEKS)
    }
}

// The test below starts a thread and gives it time: the two calls the workspace keeps out of served code.
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod let_go_list_tests {
    use super::*;

    /// A REBUILD BETWEEN A LET-GO'S ENTRY AND ITS SUMS WAITS FOR THE SUMS
    /// (ledger L-2436). The list's guard is held from the entry's insert
    /// until the pending bytes and the pending count are added, so an index
    /// built again in that instant is forgotten after both, and the sums
    /// come back to where they were. With the adds made once the guard was
    /// let go, the rebuild took the entry's bytes back from a sum they were
    /// not yet in, which stops at nothing, and the add then left them
    /// counted for an entry that was gone. The entry here holds far more
    /// than every other pending index of the process could, so the sum
    /// stopping at nothing is certain where the guard is not held.
    #[test]
    fn a_rebuild_between_a_let_gos_entry_and_its_sums_waits_for_the_sums() {
        const HELD: u64 = 1 << 50;
        let list = Arc::new(DeclaredLetGo::default());
        let slot = IndexSlot::Range(0x2436_2436_2436_2436);
        let rebuilt = Arc::new(std::sync::Mutex::new(None::<std::thread::JoinHandle<()>>));
        let step = {
            let (list, slot, rebuilt) = (Arc::clone(&list), slot.clone(), Arc::clone(&rebuilt));
            move || {
                let (list, slot) = (Arc::clone(&list), slot.clone());
                let (started, has_started) = std::sync::mpsc::channel();
                let rebuild = std::thread::spawn(move || {
                    started.send(()).expect("the letting-go thread waits");
                    list.built(&slot);
                });
                has_started.recv().expect("the rebuilding thread started");
                // Room for the rebuild to run, were nothing holding it back.
                std::thread::sleep(std::time::Duration::from_millis(100));
                *rebuilt.lock().expect("the handle's") = Some(rebuild);
            }
        };
        BETWEEN_THE_LIST_AND_ITS_SUMS.with(|s| *s.borrow_mut() = Some(Box::new(step)));
        list.insert(slot.clone(), HELD);
        BETWEEN_THE_LIST_AND_ITS_SUMS.with(|s| *s.borrow_mut() = None);
        let rebuild = rebuilt.lock().expect("the handle's").take();
        let rebuild = rebuild.expect("the step ran between the entry and the sums");
        rebuild.join().expect("the rebuild");
        assert!(!list.holds(&slot), "the premise: the index was built again, and its entry forgotten");
        let pending = declared_pending_let_go_bytes();
        assert!(
            pending < HELD / 2,
            "an index built again as it was let go of is still counted as pending: {pending} of {HELD} bytes"
        );
    }
}

#[cfg(test)]
std::thread_local! {
    /// Of each time this thread freed relationship values, whether the memo
    /// was free to be had ([`Graph::free_rel_props`]).
    static REL_PROPS_FREED: std::cell::RefCell<Vec<bool>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
mod rel_props_freed_tests {
    use super::*;
    use engram_cypher::parse_statement;
    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    fn run(g: &Graph, src: &str) {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
        crate::run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
    }

    /// EVERY WAY THE VALUES GO, the reclaim, a lowered budget, a read after a
    /// commit, values read anew: they are freed with the memo let go of. Three
    /// hundred of 8 KiB each, past the size a reclaim passes over.
    #[test]
    fn relationship_values_are_freed_with_the_memo_let_go_of() {
        // No other test's ceiling: a metered read would leave the values hot.
        let _alone = crate::stmt_memory::alone();
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let long = "x".repeat(8 << 10);
        run(&g, &format!("CREATE (i:Tonic) WITH i UNWIND range(0, 299) AS e CREATE (:Article)-[:ABOUT {{text: '{long}', n: e}}]->(i)"));
        let read = || run(&g, "MATCH (:Tonic)<-[m:ABOUT]-(:Article) WHERE m.text > 'a' RETURN count(m)");
        let kept = || g.memory_report().rel_prop_bytes;
        let freed = || REL_PROPS_FREED.with(|f| std::mem::take(&mut *f.borrow_mut()));
        let _ = freed();
        read();
        assert!(kept() > 300 * long.len(), "the premise: the values are kept: {}", kept());
        let took = g.reclaim(ReclaimRung::Columns, u64::MAX);
        assert!(took.alone > 300 * long.len() as u64 && kept() == 0, "the premise: the reclaim took them: {took:?}");
        assert_eq!(freed(), [true], "the reclaim freed the values while their readers waited");
        read();
        g.set_prop_column_budget(1 << 20);
        assert_eq!((kept(), freed()), (0, vec![true]), "a lowered budget freed them while their readers waited");
        g.set_prop_column_budget(1 << 30);
        read();
        run(&g, "CREATE (:Other)");
        read();
        assert!(kept() > 0);
        assert_eq!(freed(), [true], "a read after a commit freed them while the others waited");
    }

    /// AN ENCRYPT, AND A REALM SHREDDED, drop what is kept in the clear, whatever
    /// the size of it: with the memo let go of too.
    #[test]
    fn an_encrypt_and_a_shred_free_the_relationship_values_with_the_memo_let_go_of() {
        use crate::{ColumnCatalog, ColumnDef, ColumnPhase};
        use engram_crypto::column::Mode;
        use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
        let rng = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        ));
        let store = Store::with_at_rest(engram_store::AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
        let g = Graph::new(store, Realm(7), Namespace(1));
        ring.provision(Realm(7), 1).expect("the tenant's key");
        run(&g, "CREATE (i:Tonic) WITH i UNWIND range(0, 299) AS e CREATE (:Article)-[:ABOUT {text: 't', n: e}]->(i)");
        let kept = || g.memory_report().rel_prop_bytes;
        let freed = || REL_PROPS_FREED.with(|f| std::mem::take(&mut *f.borrow_mut()));

        run(&g, "MATCH (:Tonic)<-[m:ABOUT]-(:Article) WHERE m.text > 'a' RETURN count(m)");
        assert!(kept() > 0, "the premise: the values are kept");
        let key = ring.create_column_key(Realm(7), 1).expect("a column key");
        let mut catalog = ColumnCatalog::default();
        catalog.columns.insert(
            "text".into(),
            ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
        );
        let _ = freed();
        g.set_columns(catalog).expect("the property encrypted");
        assert_eq!((kept(), freed()), (0, vec![true]), "an ENCRYPT freed the values while their readers waited");

        run(&g, "MATCH (:Tonic)<-[m:ABOUT]-(:Article) WHERE m.n >= 0 RETURN count(m)");
        assert!(kept() > 0, "the premise: values of another property are kept");
        let _ = freed();
        g.forget_all_cached();
        assert_eq!((kept(), freed()), (0, vec![true]), "a shred freed the values while their readers waited");
    }
}

#[cfg(test)]
mod epochs_said_tests {
    use super::epochs_said_at;

    /// A line says use epochs in seconds where their length is known, the
    /// wakes beside them, and the wakes alone where it is not (ledger
    /// L-2653).
    #[test]
    fn use_epochs_are_said_in_seconds_where_their_length_is_known() {
        assert_eq!(epochs_said_at(412, 100), "about 41.2 s (412 reclaim wakes)");
        assert_eq!(epochs_said_at(0, 100), "about 0.0 s (0 reclaim wakes)");
        assert_eq!(epochs_said_at(7, 250), "about 1.7 s (7 reclaim wakes)");
        assert_eq!(epochs_said_at(412, 0), "412 reclaim wakes");
    }
}
