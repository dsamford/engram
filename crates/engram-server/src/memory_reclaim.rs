//! The memory governor's admission, and the memory reclaim (ledger L-1976,
//! L-2055, L-2056).
//!
//! # The defect this closes
//!
//! The governor refused new statements at 90% of the ceiling and admitted
//! them again only at 80% or below, keeping whatever state it was in between
//! the two. Nothing in the process gave memory back: the block cache evicted
//! only to make room for a block, the graphs let go of a derived structure
//! only to make room for a build or when a share was lowered, and a declared
//! index never. So after one transient past 90%, any settled figure between
//! the marks meant refusing every statement for as long as the process ran.
//! On the benchmark machine, at a loaded server's shape (evidence/declared-index-scale-sf3-
//! 2026-10-26.md), the mix ended with 1,110 statements refused and the
//! process at 19,945 of 21,800 MiB, idle and refusing. The owner: "Something
//! that could cause a hard server break due to a simple rise in memory stops
//! the reasoning for having any form of throttling / governance / budget in
//! the first place."
//!
//! The first reclaim then weighed every byte alike and never stopped, and
//! nothing bounded what statements held (ledger L-2055, L-2056). On a loaded server
//! (rc.327, 2026-10-28) it let go of the structures that kept statements'
//! memory small, hundreds of them holding nothing measurable, while the
//! statements after it scanned what those had answered; and statements
//! already running grew the process from where new ones were refused past
//! the pod's limit in 14 s. The kernel killed it twice in an hour.
//!
//! # Four parts
//!
//! - **Admission never shuts for good** ([`GovernorState`]). Refusing is
//!   kept while memory falls; once three seconds of refusals see it fall by
//!   less than 1% of the ceiling, and not rise by more than 0.5%, admission
//!   NARROWS to one statement per realm at a time
//!   (`engram_graph::interp::MEMORY_NARROWED`) — slower service, never none
//!   — and refuses again once memory is at or past the high-water mark and
//!   has risen 2% of the ceiling above the lowest it reached since
//!   narrowing. While memory rises, refusing is what lets what runs finish;
//!   a flat window still narrows, so a refusal always ends.
//! - **The engine gives back what it holds for speed, and only what it can
//!   spare** ([`Reclaimer`]). At or above the low-water mark, a step a
//!   second takes what the process holds past the reclaim target (75% of
//!   the ceiling), in five moves. First the statements a full pool's rule
//!   would refuse at a sizing: while what the pool holds is past the pool,
//!   the largest excess over its share, for what is past the target at most
//!   (`engram_graph::stmt_memory::refuse_pool_full_excess_if_they_cover`).
//!   Then the statements past their share, as below, for all that is still
//!   past the target, before the first tier moves. Both only where the
//!   statements past their share hold all that is past the target together,
//!   never less what is pending — where what the process holds besides them
//!   is at or under the target: their refusal alone brings it back there,
//!   and the block cache, whose cut frees memory that comes back late, is
//!   not cut for them. A refusal that cannot cover it leaves the first tier
//!   to give the rest all the same, so the first tier gives way first, and
//!   they are refused for what it leaves (ledger L-2625). Every refusal at
//!   the line is ranked by each
//!   statement's share of the pool, and is no more than what is past the
//!   target.
//!   Then the first tier, for what the refusals left, what costs
//!   a re-read and no rebuild: the adjacency tables and label memberships
//!   built for no statement and sought by none since, the parsed statements
//!   the workers keep, but those that run, the block cache's
//!   target down to its floor, the imported identities, and the index copies
//!   the store loaded from its graphs' sidecars that nothing holds, every
//!   tenant's. Then the running statements holding more than their share of
//!   the statement pool, the largest excess over its share first, as far as
//!   what they hold covers what is still past it
//!   (`engram_graph::stmt_memory::refuse_past_their_share`); one within its
//!   share of the pool is not refused, and the structures give way to it. Then each open
//!   graph's COLD structures, rung by rung — undeclared indexes, property
//!   columns, adjacency tables, label memberships
//!   (`engram_graph::Graph::reclaim`). Declared indexes go after
//!   statements: the cold ones only once what statements, held results and
//!   open transactions hold could not cover what is still past the target
//!   — the structures hold the memory, as on a restart that adopted them —
//!   in the ladder or in the last tier alike, but for the 95% steps, where a
//!   hot one goes too. A seek of a declared index let go of rebuilds it at
//!   its first seek, judged with the builds in flight against the high-water
//!   mark. Any other structure let go of is rebuilt by its next reader as any
//!   build is (`engram_graph::build_budget`): held under the low-water mark,
//!   or the lower line a restore runs under, and declined past it, its seeks
//!   answered by a scan meanwhile, each counted and said at most once a
//!   minute an index (ledger L-2157, L-2160). A seek's rebuild of an index
//!   the reclaim let go of, declined for memory alone, takes its room from
//!   the block cache first, toward the cache's floor (ledger L-2156).
//!   Nothing under a megabyte goes, nothing a statement sought in the last
//!   thirty seconds goes at first, and a hot membership never goes. Each
//!   rung's take is split across the realms holding most first
//!   ([`plan_takes`]), within one structure of its need ([`Carry`]). When
//!   the median of the last three steps' falls is under half of what they
//!   let go of — the memory is not coming back by shedding more — the
//!   descent pauses below the rung it reached, and past 85% of the ceiling
//!   it probes one step of the next rung, at most 256 MiB, every ten
//!   seconds, resuming once a probe falls by half of what it let go of
//!   ([`Descent`]). Five seconds at or under 70% give the cache back, more
//!   slowly than the reclaim took it ([`Cut`]), and the declared indexes
//!   are rebuilt under the build budget by the maintenance thread.
//! - **The line's order where a test lends the cache's room.** A build
//!   without the test hooks lends statements none of the block cache's room
//!   (`engram_graph::stmt_memory::lends_cache_room`), and runs the five
//!   moves above. Where a test lends it, the statements past their share
//!   are refused before the first tier moves only for what the first tier
//!   cannot cover, counted, not taken, and as above only where they cover
//!   all that is past the target: the cache gives way before a statement
//!   borrowing within the pool is refused, and a let-go that leaves a
//!   refusal due anyway would empty the cache for nothing.
//! - **Statements are bounded and, last, stopped** (`engram_graph::stmt_memory`).
//!   Each sample publishes the pool statements may hold: the room under the
//!   high-water mark what the process holds besides statements, results and
//!   the block cache's room leaves, and never under a tenth of the ceiling
//!   ([`statement_pool`]). The cache's room is lent only as the cache gives
//!   it back: a statement's sizing that comes within a step of the pool
//!   without it first cuts the cache, on its own thread, and is granted what
//!   the cut freed. A statement past its share with the pool full is refused
//!   by name. Past the high-water mark with nothing cold
//!   left to give back, or the descent paused, and memory not falling by 1%
//!   of the ceiling over a second, the largest holder of the realm holding
//!   most is stopped — a running statement before anything it wrote took
//!   effect, a result held for its client, or an explicit transaction idle
//!   between its statements, rolled back — and answered with a named,
//!   retryable error; at 97% any holder, without waiting; at 98% and rising,
//!   every statement running. A statement is weighed with what the builds its
//!   threads run reserved. A kind of statement stopped three times in a
//!   minute is refused in its realm for ten seconds ([`Storms`]). Only
//!   then, or while statements are refused for want of the pool with nothing
//!   cold left, does the last tier go: the declared indexes no statement has
//!   sought within the hot window, then hot structures of 64 MiB or more.
//! - **Past 95% and rising**, builds in flight stop, the background work
//!   that builds — the restore, the maintenance thread's rebuilds and its
//!   persists — waits, and hot structures of 64 MiB or more go
//!   ([`Press`]): a fallback that does not depend on any figure but the
//!   process's own memory.
//!
//! Every answer stays the same: each structure let go of is one whose
//! absence the engine already serves, and a stopped statement answers
//! nothing it computed. All of it counts samples, not time. The reclaim runs
//! on a thread of its own, started through the database's control, never
//! on a worker (remediation plan H11), and is started only where a ceiling
//! is governed: the library, which governs none, gains no thread and bounds
//! no statement.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed, Release};
use std::sync::{Arc, Mutex, Weak};

use engram_graph::interp::{
    MEMORY_CACHE_ROOM_MB, MEMORY_HIGH_WATER_PCT, MEMORY_LOW_WATER_PCT, MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE,
    MEMORY_RECLAIM_TARGET_PCT, MEMORY_RESTORE_PCT, MEMORY_RSS_MB,
};
use engram_graph::stmt_memory::{HolderKind, HolderLook};
use engram_graph::{Graph, ReclaimRung, Reclaimable, Reclaimed, UnreadReclaimable};
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::counters;

const MIB: u64 = 1024 * 1024;

/// The samples the governor looks back over before it narrows a refusal:
/// three seconds at the governor's interval of 100 ms.
pub(crate) const NARROW_WINDOW: usize = 30;

/// The fall, in hundredths of a percent of the ceiling, under which a
/// refusal's window counts as memory not falling: 1%.
const NARROW_FALL_BP: u64 = 100;

/// The rise, in hundredths of a percent of the ceiling, of a refusal's
/// window past which admission does not narrow (0.5%): memory rising while
/// refusing is the statements already running growing, and admitting more
/// beside them is what took a loaded server from 22,177 MiB, where it refused,
/// past its limit (ledger L-2056).
const NARROW_RISE_HOLD_BP: u64 = 50;

/// The rise, in hundredths of a percent of the ceiling, past the lowest
/// sample since narrowing, at which a narrowed governor refuses again once
/// it is also past the high-water mark: 2%.
const NARROW_RISE_BP: u64 = 200;

/// Wakes of the reclaim thread between two reclaim steps: one a second, the
/// retry time a refusal carries, and the allocator's purge delay.
pub(crate) const RECLAIM_EVERY: u64 = 10;

/// Consecutive samples at or under the restore line, with admission open,
/// before the reclaim gives steps back, one a second while it stays there:
/// five seconds.
pub(crate) const RESTORE_AFTER: u64 = 50;

/// The samples after a reclaim step over which the fall of the process's
/// memory is watched and said: three seconds.
const OBSERVE_SAMPLES: u32 = 30;

/// Wakes after a reclaim step during which the reclaim counts as active
/// for the build budget (`engram_graph::build_budget::RECLAIM_ACTIVE`), if
/// memory has not come back to the restore line: five seconds.
const RECLAIM_ACTIVE_WAKES: u64 = 50;

/// A step's fall, in thousandths of what it let go of, under which it
/// counts as memory not coming back (half): the median of the last three
/// such falls under it pauses the descent ([`Descent`]).
const PAUSE_FALL_PERMILLE: u64 = 500;

/// Steps whose falls the pause rule takes the median of: one step's fall is
/// noise (round 6 measured 51%, 8%, 55% in a row, ledger L-2025).
const PAUSE_STEPS: usize = 3;

/// The percentage of the ceiling at or past which a paused descent probes
/// the next rung.
const PROBE_PCT: u64 = 85;

/// Wakes between two probes of a paused descent: ten seconds.
const PROBE_EVERY: u64 = 100;

/// The most a probe asks of the next rung: 256 MiB.
const PROBE_BYTES: u64 = 256 * MIB;

/// The percentage of the ceiling past which, with memory rising over a
/// second, builds stop, background work waits and hot structures go
/// ([`Press`]).
const PRESS_PCT: u64 = 95;

/// The percentage of the ceiling past which the next stop does not wait
/// for the last one's memory to go, and any holder may be stopped, however
/// little it holds.
const STOP_ANY_PCT: u64 = 97;

/// The percentage of the ceiling past which, with memory rising, every
/// statement running a stop can take is stopped: the kernel would stop them
/// all, and the process with them.
const STOP_ALL_PCT: u64 = 98;

/// The least a stopped holder holds, in hundredths of a percent of the
/// ceiling (1%), and never under [`STOP_FLOOR_BYTES`]: a stop that frees
/// less than that relieves nothing and fails a statement for it.
const STOP_FLOOR_BP: u64 = 100;

/// See [`STOP_FLOOR_BP`]: 64 MiB.
const STOP_FLOOR_BYTES: u64 = 64 * MIB;

/// Wakes after a stop within which the next waits for the stopped holder's
/// memory to go: one second.
const STOP_WAIT: u64 = 10;

/// Wakes in a minute, the storm rule's window.
const MINUTE: u64 = 600;

/// Stops of one kind of statement in its realm within a minute that have
/// its kind refused for [`STORM_REFUSED`].
const STORM_STOPS: usize = 3;

/// Wakes a kind is refused for: what its refusal tells the client to wait.
const STORM_REFUSED: u64 = engram_graph::stmt_memory::STORM_REFUSED_MS * MINUTE / 60_000;

/// Wakes after a reclaim step within which the block cache's target is not
/// raised again: thirty seconds (ledger L-2055's second cycle, where the
/// target was raised from its floor to its cap within eleven seconds of a
/// fall, and memory climbed with it).
const RESTORE_QUIET: u64 = 300;

/// The fraction of the budget a restore raises the cache's target by a
/// second: a 64th, against a 16th, so a cache lowered to a quarter of its
/// budget is whole again in about fifty seconds, not twelve.
const RESTORE_STEP_DIVISOR: u64 = 64;

/// The wakes after a reclaim step within which the cache's target is not
/// raised: [`RESTORE_QUIET`], in every build that serves; a test's own pace
/// ([`engram_graph::interp::restore_pace_override`], ledger L-2077) only in
/// a build with engram-graph's test hooks.
fn restore_quiet() -> u64 {
    match engram_graph::interp::restore_pace_override().0 {
        0 => RESTORE_QUIET,
        set => set,
    }
}

/// The fraction of the budget a restore raises the cache's target by a
/// second: [`RESTORE_STEP_DIVISOR`], in every build that serves; a test's
/// own pace only in a build with engram-graph's test hooks.
fn restore_step_divisor() -> u64 {
    match engram_graph::interp::restore_pace_override().1 {
        0 => RESTORE_STEP_DIVISOR,
        set => set,
    }
}


/// What statements, the results held for their clients and the explicit
/// transactions open may hold, in hundredths of a percent of the ceiling
/// (10%), at or past which the cache is not given back: that memory would be
/// the cache's when the statements need it.
const RESTORE_STATEMENTS_BP: u64 = 1_000;

/// The wakes a rise of the memory besides the block cache is measured over,
/// for the restore's reserve: ten seconds (ledger L-2390).
const TRANSIENT_SPAN_WAKES: usize = 100;

/// The minutes the restore's reserve remembers the largest such rise for.
const TRANSIENT_MINUTES: usize = 10;

/// The fall of what the block cache holds between two wakes past which the
/// restore's reserve measures rises afresh from the next sample: 64 MiB. A
/// cut lowers what the cache holds at once and the process's memory only as
/// the allocator gives the pages back, if it gives them all, so memory
/// besides the cache seems to rise by up to the cut for the wakes after it:
/// the reclaim's own lag, not anything statements grew into (the library
/// session's review of ledger L-2390). A compaction's replaced segment
/// leaving the cache is the same.
const TRANSIENT_REBASE_BYTES: u64 = 64 * MIB;

/// What the block cache's restore keeps free past the reclaim's target
/// (ledger L-2390): the part of `transient`, the largest rise of the memory
/// besides the cache within ten seconds over the last ten minutes, past the
/// band between the reclaim's target and its line. A cache filled to the
/// target leaves that band for what statements and builds grow into; a rise
/// larger than the band, seen again once the cache has filled, crosses the
/// line and takes the next step. On a loaded server (build 1075, a 49,152 MiB
/// ceiling) the restores raised the cache's target from 8,807 to 11,879 MB
/// with memory at 33,512 MiB, and twelve seconds later a step was taken at
/// 39,434 MiB, past the line at 39,322: it let go of 1,601 MB of the cache
/// again and 961 MB of adjacency tables and property columns, which the next
/// statements rebuilt.
///
/// Only a rise the cache's restraint can keep under the line is reserved: one
/// that, seen again from where memory stands now (`rss`), would cross the line
/// even with the cache never raised again is not, since holding the cache low
/// would cost its hits and spare no step (the library session's pre-gate of
/// ledger L-2390: a transient to 99% of the ceiling, memory settled at 50%,
/// kept the cache at its floor for the ten minutes after).
fn restore_reserve(transient: u64, ceiling: u64, rss: u64) -> u64 {
    let line = pct_of(ceiling, MEMORY_LOW_WATER_PCT);
    if rss.saturating_add(transient) > line {
        return 0;
    }
    transient.saturating_sub(line.saturating_sub(pct_of(ceiling, MEMORY_RECLAIM_TARGET_PCT)))
}

/// The room one restore may raise the block cache's target into, in bytes,
/// with the process at `rss`: what is left under the reclaim's target once
/// the cache has filled what its target already allows (`unfilled`), the
/// builds in flight and what was published since the sample have landed
/// (`building`), and the structures let go of and sought since are held
/// again (`sought`); and that room less the `reserve` kept for the largest
/// rise of the last ten minutes ([`restore_reserve`]). The first figure is
/// the room besides the reserve, the second the room.
fn restore_room(ceiling: u64, rss: u64, unfilled: u64, building: u64, sought: u64, reserve: u64) -> (u64, u64) {
    let besides_the_reserve = pct_of(ceiling, MEMORY_RECLAIM_TARGET_PCT)
        .saturating_sub(rss)
        .saturating_sub(unfilled)
        .saturating_sub(building)
        .saturating_sub(sought);
    (besides_the_reserve, besides_the_reserve.saturating_sub(reserve))
}

/// The reserve a raise made between the restore line and the reclaim's target
/// keeps (ledger L-2430): the largest rise of the last ten minutes less the
/// band, wherever memory stands. [`restore_reserve`] keeps nothing for a rise
/// that would cross the line from where memory stands now, which is right for
/// a process settled under the restore line and wrong for one sampled in the
/// band part-way down from a rise: its next rise starts lower, and a raise
/// made there with nothing reserved is into the room that rise needs.
fn band_reserve(transient: u64, ceiling: u64) -> u64 {
    let band = pct_of(ceiling, MEMORY_LOW_WATER_PCT).saturating_sub(pct_of(ceiling, MEMORY_RECLAIM_TARGET_PCT));
    transient.saturating_sub(band)
}

/// What a raise made between the restore line and the reclaim's target leaves
/// of its room (ledger L-2430): one sample's grain. The governor reads memory
/// in whole MiB, and the reserve is cut so that the largest rise seen lands on
/// the reclaim line to the MiB, which the line's test takes as crossed. Under
/// the restore line the band's other five points of the ceiling stood between
/// a raise and that; in the band nothing else does.
const BAND_RAISE_GRAIN: u64 = MIB;

/// What the stop line calls a holder of `kind`: the line names what was
/// stopped, never its text.
fn holder_noun(kind: HolderKind) -> &'static str {
    match kind {
        HolderKind::Statement => "a statement",
        HolderKind::Result => "a result held for its client",
        HolderKind::Transaction => "an open transaction, rolled back,",
    }
}

/// Whether `rss` is at or past `pct` of `ceiling`, exactly.
fn at_or_above(rss: u64, ceiling: u64, pct: u64) -> bool {
    u128::from(rss) * 100 >= u128::from(ceiling) * u128::from(pct)
}

/// Whether `rss` is at or under `pct` of `ceiling`, exactly.
fn at_or_under(rss: u64, ceiling: u64, pct: u64) -> bool {
    u128::from(rss) * 100 <= u128::from(ceiling) * u128::from(pct)
}

/// `bp` hundredths of a percent of `ceiling`.
fn of_ceiling(ceiling: u64, bp: u64) -> u64 {
    u64::try_from(u128::from(ceiling) * u128::from(bp) / 10_000).unwrap_or(u64::MAX)
}

/// `pct` percent of `ceiling`.
fn pct_of(ceiling: u64, pct: u64) -> u64 {
    of_ceiling(ceiling, pct * 100)
}

/// What statements running, the results held for their clients and the
/// explicit transactions open hold now, process-wide.
fn held_by_statements() -> u64 {
    engram_graph::stmt_memory::statement_bytes()
        .saturating_add(engram_graph::stmt_memory::result_bytes())
        .saturating_add(engram_graph::stmt_memory::transaction_bytes())
}

/// The statements refused past their share at a sizing that found the pool
/// full, the sizing statement or the largest excess beside it (ledger
/// L-2525): every refusal past a share less the reclaim's own at its
/// reclaim line, past their share or with the pool full (ledger L-2534),
/// which is what a step reads as statements short of the pool
/// ([`Reclaimer::hot_tier_due`]). Nor the refusals for memory no share
/// refused (ledger L-2650): no sizing found the pool full for them.
fn share_refusals() -> u64 {
    use engram_graph::stmt_memory::{
        LINE_POOL_FULL_REFUSALS, OTHER_MEMORY_REFUSALS, RECLAIM_LINE_REFUSALS, STATEMENT_BOUND_REFUSALS,
    };
    // The line's refusals are the reclaim thread's own, the thread that reads
    // this: each has moved both counts by the time it is read. One no share
    // refused is counted in `OTHER_MEMORY_REFUSALS` before the total, which
    // is read first: every such refusal the total holds is in what is read
    // of the other after it, so none is read as a share's.
    let total = STATEMENT_BOUND_REFUSALS.load(Acquire);
    let other = OTHER_MEMORY_REFUSALS.load(Acquire);
    let line = RECLAIM_LINE_REFUSALS.load(Acquire).saturating_add(LINE_POOL_FULL_REFUSALS.load(Acquire));
    total.saturating_sub(line).saturating_sub(other)
}

/// The statement pool for a sample of `rss` bytes against `ceiling`, with
/// `statements` held by statements, results and open transactions, and
/// `cache_room` of the rest the block cache's room
/// (`statement_cache_room_bytes`): the room under the high-water mark what
/// the process holds besides them and that room leaves, and never under a
/// tenth of the ceiling, so the structures give way to statements rather
/// than statements to the structures (ledger L-2056), and the cache first
/// (ledger L-2534). 0 with no ceiling, which bounds nothing. Of it, the
/// cache's room is what it is over the pool with no room: what a statement's
/// sizing is lent only as the cache gives it back
/// (`engram_graph::stmt_memory::publish_pool`).
#[must_use]
pub fn statement_pool(rss: u64, ceiling: u64, statements: u64, cache_room: u64) -> u64 {
    if ceiling == 0 {
        return 0;
    }
    let besides = rss.saturating_sub(statements).saturating_sub(cache_room);
    pct_of(ceiling, MEMORY_HIGH_WATER_PCT)
        .saturating_sub(besides)
        .max(pct_of(ceiling, 10))
}

/// What the statements' meters hold that the process's memory shows
/// already (ledger L-2622): `statements`, less what builders were charged for
/// in advance and have not made yet (`advance`), and less what was charged
/// while the governor read the process (`grown`, read last:
/// `engram_graph::stmt_memory::read_in_order`). Counted as held, what is charged and not yet touched
/// would leave what stands beside the pool short by it, and the pool long.
#[must_use]
pub fn statements_shown(statements: u64, advance: u64, grown: u64) -> u64 {
    statements.saturating_sub(advance).saturating_sub(grown)
}

/// What statements' sizings were granted of the block cache's room that the
/// process's memory has yet to show (ledger L-2534), as one chain credited
/// oldest first, as the reclaim's let-go is ([`Unshown`]). A grant is what a
/// cut's own evictions freed; the allocator may hold the pages, so the next
/// sample can show the cache smaller and the process no smaller. Taken off
/// the ledger with nothing to show for it, such a grant would leave what
/// stands beside the pool risen by it and the pool fallen by it, and the next
/// sizing would cut the cache again for room it was already given. So what
/// stands beside the pool has risen by since the last sample with no grant
/// counting is the grants' unshown part, no more than they were: counted as
/// freed, for at most [`PENDING_MS`] from each grant. Blocks a reader held as
/// a cut evicted them left the cache and not the process: no grant gave
/// them, and what they add beside the pool is taken into the reference, never
/// credited (ledger L-2534's review). The credit is never more than the room
/// left under the high-water mark ([`UnshownGrants::credit`]): a bound on
/// what it counts as freed, not on the process's memory, which the credit
/// does not move.
#[derive(Debug, Default)]
pub(crate) struct UnshownGrants {
    /// What stood beside the pool — the process's memory less what
    /// statements, held results and open transactions hold and the block
    /// cache's room — at the last sample with no grant counting, in bytes,
    /// and what of the grants that stopped counting since still had not
    /// shown.
    reference: u64,
    /// The grants taken off the ledger since, oldest first: the process's
    /// monotonic milliseconds at the sample that took each, and its part
    /// still unshown, in bytes.
    grants: VecDeque<(u64, u64)>,
    /// The registered caches' blocks a reader held as they were evicted,
    /// summed, at the last sample ([`held_evicted_bytes`]).
    held_seen: u64,
}

/// One governor sample's figures, as the unshown chain reads them
/// ([`UnshownGrants::credit`]).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct GrantReading {
    /// The process's monotonic milliseconds at the sample.
    pub(crate) now_ms: u64,
    /// The process's memory, in bytes.
    pub(crate) rss: u64,
    /// The ceiling governed, in bytes; 0 for none.
    pub(crate) ceiling: u64,
    /// What statements, held results and open transactions hold.
    pub(crate) statements: u64,
    /// The block cache's room in the pool.
    pub(crate) cache_room: u64,
    /// The borrow ledger the sample read.
    pub(crate) granted: u64,
    /// The blocks a reader held as the registered caches evicted them,
    /// summed since each was made ([`held_evicted_bytes`]), read after the
    /// process's memory.
    pub(crate) held_evicted: u64,
}

impl UnshownGrants {
    /// Note the sample at `now_ms`: `besides` what stands beside the pool,
    /// `granted` the ledger the sample read, which it takes off, and `held`
    /// the blocks a reader held that the caches evicted since the last
    /// sample, which stand beside the pool as no grant's. What of the grants
    /// counting the process's memory has yet to show.
    pub(crate) fn note(&mut self, now_ms: u64, besides: u64, granted: u64, held: u64) -> u64 {
        // What readers kept of what the caches evicted stands beside the
        // pool from here, and is no grant's unshown part.
        self.reference = self.reference.saturating_add(held);
        if granted > 0 {
            self.grants.push_back((now_ms, granted));
        }
        // A grant counted for a minute holds the pool up no longer: what of
        // it has not shown stands beside the pool from here.
        while let Some(&(at, bytes)) = self.grants.front() {
            if now_ms.saturating_sub(at) < PENDING_MS {
                break;
            }
            self.reference = self.reference.saturating_add(bytes);
            let _ = self.grants.pop_front();
        }
        let counting = self.grants.iter().fold(0u64, |a, (_, b)| a.saturating_add(*b));
        let mut shown = counting.saturating_sub(besides.saturating_sub(self.reference));
        while shown > 0 {
            let Some(oldest) = self.grants.front_mut() else {
                break;
            };
            if oldest.1 > shown {
                oldest.1 -= shown;
                break;
            }
            shown -= oldest.1;
            let _ = self.grants.pop_front();
        }
        if self.grants.is_empty() {
            self.reference = besides;
            return 0;
        }
        self.grants.iter().fold(0u64, |a, (_, b)| a.saturating_add(*b))
    }

    /// What the governor's sample `r` counts as freed of the process's
    /// memory: the grants' unshown part ([`UnshownGrants::note`]), the
    /// blocks readers held as the caches evicted them since the last sample
    /// taken out, and never more than the room left under the high-water
    /// mark. A bound on the credit: the process's own memory is what it is,
    /// and the credit counted as freed would not take the pool past that
    /// mark were the grants never to show.
    pub(crate) fn credit(&mut self, r: &GrantReading) -> u64 {
        let besides = r.rss.saturating_sub(r.statements).saturating_sub(r.cache_room);
        let held = r.held_evicted.saturating_sub(self.held_seen);
        self.held_seen = r.held_evicted;
        let unshown = self.note(r.now_ms, besides, r.granted, held);
        if r.ceiling == 0 {
            return 0;
        }
        unshown.min(pct_of(r.ceiling, MEMORY_HIGH_WATER_PCT).saturating_sub(r.rss))
    }
}

/// What a step's first tier holds, in bytes ([`Reclaimer::give_way_with`]): the
/// block cache's room — what it holds, or its target if less, above its
/// floor — the unread structures past their grace in `unread`, the imported
/// identities, and the index copies `store` loaded that no seek holds. What
/// the reclaim line counts before it refuses for what this cannot cover
/// (ledger L-2534's review). A count, so a reader holding some of it leaves
/// the take short of it: the line then refuses for what is still past the
/// target after the take, as it does for what the ladder cannot cover.
fn first_tier_holds(
    cache: Option<&engram_store::paged::BlockCache>,
    unread: &[(Weak<Graph>, Realm, UnreadReclaimable)],
    store: &Store,
) -> u64 {
    let room = cache.map_or(0, |c| {
        (c.resident_bytes() as u64).min(c.target_bytes() as u64).saturating_sub(c.floor_bytes() as u64)
    });
    let unread = unread
        .iter()
        .map(|(_, _, u)| u.adjacency.saturating_add(u.memberships).saturating_add(u.outdated))
        .fold(0u64, u64::saturating_add);
    let copies = store.persisted_unheld_copies().iter().map(|c| c.4).fold(0u64, u64::saturating_add);
    room.saturating_add(unread)
        .saturating_add(engram_graph::IDENTITY_CACHE_BYTES.load(Relaxed))
        .saturating_add(copies)
}

/// The blocks a reader held as the registered block caches evicted them,
/// summed since each was made, in bytes (ledger L-2534's review): memory that
/// left a cache and not the process, which the governor keeps out of what a
/// grant may be counted as not yet shown.
pub(crate) fn held_evicted_bytes() -> u64 {
    let mut caches = CACHES.lock().unwrap_or_else(|e| e.into_inner());
    caches.retain(|c| c.strong_count() > 0);
    caches.iter().filter_map(Weak::upgrade).map(|c| c.held_evicted_bytes()).fold(0u64, u64::saturating_add)
}

/// One block cache's part of the statement pool's cache room: what it holds
/// above its floor, and nothing at it.
fn cache_room_of(cache: &engram_store::paged::BlockCache) -> u64 {
    (cache.resident_bytes() as u64).saturating_sub(cache.floor_bytes() as u64)
}

/// The block cache's room, in bytes (ledger L-2534): what each registered
/// block cache holds above its floor. Memory the reclaim takes back with no
/// rebuild, ahead of any statement within the pool. Counted in the statement
/// pool only where a test lends it (`stmt_memory::lends_cache_room`), and a
/// statement's sizing past the pool without it then cuts it from the cache
/// on its own thread; only the cache's: a sizing cuts nothing else, and room
/// it cannot give is no room to lend. The governor reads it before it reads
/// the process's memory.
pub(crate) fn statement_cache_room_bytes() -> u64 {
    let mut caches = CACHES.lock().unwrap_or_else(|e| e.into_inner());
    caches.retain(|c| c.strong_count() > 0);
    caches.iter().filter_map(Weak::upgrade).map(|c| cache_room_of(&c)).fold(0u64, u64::saturating_add)
}

/// What the memory governor admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Every statement: memory is under the high-water mark, or has come back
    /// to the low-water mark.
    Open,
    /// One statement per realm at a time: memory past the low-water mark
    /// that refusing did not bring down.
    Narrowed,
    /// No new statement: memory past the high-water mark, and falling.
    Refusing,
}

impl Admission {
    /// The admission gauge's value: 0 open, 1 narrowed, 2 refusing.
    #[must_use]
    pub fn gauge(self) -> u64 {
        match self {
            Admission::Open => 0,
            Admission::Narrowed => 1,
            Admission::Refusing => 2,
        }
    }
}

/// The memory governor's state, stepped once a sample: what it admits, and
/// the samples it decides by. Counts samples, not time, so a test drives it
/// with no clock and no thread.
///
/// - Open → Refusing: the sample is at or past the high-water mark.
/// - Refusing → Open: the sample is at or under the low-water mark.
/// - Refusing → Narrowed: over the last thirty samples spent refusing, the
///   first of them the one that refused, memory fell by less than 1% of the
///   ceiling and rose by no more than 0.5% — at any level, past the
///   high-water mark too: memory that does not fall is not brought down by
///   refusing. A window that rose does not narrow: refusing is what lets
///   the statements running finish.
/// - Narrowed → Open: the sample is at or under the low-water mark.
/// - Narrowed → Refusing: the sample is at or past the high-water mark and
///   2% of the ceiling or more over the lowest since narrowing; the window
///   starts again.
#[derive(Debug, Clone)]
pub struct GovernorState {
    admission: Admission,
    /// The samples taken since refusing began, the last thirty of them.
    window: [u64; NARROW_WINDOW],
    /// How many of `window` hold samples.
    filled: usize,
    /// Where the next sample goes in `window`.
    next: usize,
    /// The lowest sample since admission narrowed.
    narrowed_floor: u64,
}

impl Default for GovernorState {
    fn default() -> Self {
        GovernorState {
            admission: Admission::Open,
            window: [0; NARROW_WINDOW],
            filled: 0,
            next: 0,
            narrowed_floor: 0,
        }
    }
}

impl GovernorState {
    /// What the governor admits now.
    #[must_use]
    pub fn admission(&self) -> Admission {
        self.admission
    }

    /// Take one sample of the process's memory, `rss` bytes against a
    /// ceiling of `ceiling` bytes, and say what is admitted after it. A
    /// ceiling of 0 admits everything.
    pub fn step(&mut self, rss: u64, ceiling: u64) -> Admission {
        if ceiling == 0 {
            self.admission = Admission::Open;
            return self.admission;
        }
        match self.admission {
            Admission::Open => {
                if at_or_above(rss, ceiling, MEMORY_HIGH_WATER_PCT) {
                    self.refuse(rss);
                }
            }
            Admission::Refusing => {
                if at_or_under(rss, ceiling, MEMORY_LOW_WATER_PCT) {
                    self.admission = Admission::Open;
                } else {
                    self.window[self.next] = rss;
                    self.next = (self.next + 1) % NARROW_WINDOW;
                    self.filled = (self.filled + 1).min(NARROW_WINDOW);
                    // Full, `next` is the oldest sample's place.
                    if self.filled == NARROW_WINDOW {
                        let oldest = self.window[self.next];
                        let not_falling = oldest.saturating_sub(rss) < of_ceiling(ceiling, NARROW_FALL_BP);
                        let not_rising = rss <= oldest.saturating_add(of_ceiling(ceiling, NARROW_RISE_HOLD_BP));
                        if not_falling && not_rising {
                            self.admission = Admission::Narrowed;
                            self.narrowed_floor = rss;
                        } else if not_falling {
                            engram_observe::counted!("server.a refusal kept: memory rose over its window");
                        }
                    }
                }
            }
            Admission::Narrowed => {
                if at_or_under(rss, ceiling, MEMORY_LOW_WATER_PCT) {
                    self.admission = Admission::Open;
                } else {
                    self.narrowed_floor = self.narrowed_floor.min(rss);
                    if at_or_above(rss, ceiling, MEMORY_HIGH_WATER_PCT)
                        && rss >= self.narrowed_floor.saturating_add(of_ceiling(ceiling, NARROW_RISE_BP))
                    {
                        self.refuse(rss);
                    }
                }
            }
        }
        self.admission
    }

    /// Refuse, the window starting again at `rss`.
    fn refuse(&mut self, rss: u64) {
        self.admission = Admission::Refusing;
        self.window = [0; NARROW_WINDOW];
        self.window[0] = rss;
        self.filled = 1;
        self.next = 1;
    }
}

/// What each of `held`'s realms gives up for `need` bytes, in order: taken
/// from the realms holding most first, by water-filling from the top — no
/// realm gives up anything while another holds more than it will after the
/// step, and every realm that gives up something is left level with the
/// others that do, within a byte. Everything, when `need` is more than
/// they hold together. O(realms log realms), a sort, at 10,000 tenants as
/// at one (owner item 48). A structure goes whole, so a reclaim step asks
/// each realm for its take in turn, each lessened by what the realms asked
/// before it let go of past theirs (`Carry`).
#[must_use]
pub fn plan_takes(held: &[(Realm, u64)], need: u64) -> Vec<u64> {
    water_fill(&held.iter().map(|(_, b)| *b).collect::<Vec<u64>>(), need)
}

/// [`plan_takes`] over the holdings alone.
pub(crate) fn water_fill(held: &[u64], need: u64) -> Vec<u64> {
    let total = held.iter().fold(0u64, |a, b| a.saturating_add(*b));
    if need >= total {
        return held.to_vec();
    }
    let mut takes = vec![0u64; held.len()];
    if need == 0 {
        return takes;
    }
    let mut order: Vec<usize> = (0..held.len()).collect();
    order.sort_by(|a, b| held[*b].cmp(&held[*a]).then(a.cmp(b)));
    // The top `k` brought down to the next one's holding covers `need` at
    // the first `k` that can: the level is then between the two.
    let mut prefix: u128 = 0;
    for k in 1..=order.len() {
        prefix += u128::from(held[order[k - 1]]);
        let next = order.get(k).map_or(0, |i| held[*i]);
        let k128 = k as u128;
        if prefix - k128 * u128::from(next) < u128::from(need) {
            continue;
        }
        // Each of the top `k` down to `level`, and the excess, under `k`
        // bytes, given back one byte each to the last of them.
        let level = (prefix - u128::from(need)) / k128;
        let mut excess = prefix - k128 * level - u128::from(need);
        for &i in order[..k].iter().rev() {
            let give_back = u64::from(excess > 0);
            excess = excess.saturating_sub(1);
            takes[i] = held[i] - u64::try_from(level).unwrap_or(u64::MAX) - give_back;
        }
        break;
    }
    takes
}

/// A reclaim step the reclaim watches the fall after, for the log and for
/// the pause rule.
#[derive(Debug)]
struct Watched {
    /// Its number in the process.
    number: u64,
    /// The sample it was taken at, in bytes.
    rss_at: u64,
    /// The bytes nothing else held that it let go of.
    alone: u64,
    /// The samples seen since.
    samples: u32,
    /// The lowest of them, in bytes.
    lowest: u64,
    /// What statements and results held when it was taken: what they grew
    /// by meanwhile is no measure of what the step's going gave back.
    statements_at: u64,
    /// What the builds in flight held when it was taken, at the larger of
    /// what they reserved and what they measured (ledger L-2082): what they
    /// grew by meanwhile is no measure of it either.
    building_at: u64,
    /// Whether another step was taken inside its window, or it inside
    /// another's: the two windows share their falls, and neither is a
    /// measure of its own step (ledger L-2082).
    overlapped: bool,
    /// Whether it was a probe of a paused descent.
    probe: bool,
}

/// How long a step's let-go counts as pending while the process's memory
/// has yet to show it ([`Unshown`]), in milliseconds of the process's
/// monotonic clock: a minute (ledger L-2396). What a step evicts from the
/// block cache while a statement reads it leaves the process's memory only
/// when the statement lets go of it, so a let-go shows about its readers'
/// remaining run after the step: on a loaded server two steps' 2,602 and 2,572 MB
/// showed 24.2 and 23.8 s after them, and statements reading through such a
/// step have run 30 and 60 s. Counted for three seconds, the step after the
/// second asked again for its 2,572 MB, and memory bottomed 3.9 GB under the
/// reclaim's target. A let-go not shown in a minute holds nothing back.
/// A safety bound, not a size: it protects against a let-go that never shows
/// (memory the allocator keeps, or a reader that runs on) holding every
/// later step back for good. Past it the step that follows asks again for
/// what is still past the target, as it would have with no let-go pending.
const PENDING_MS: u64 = 60_000;

/// How long a running spill's give-back counts as pending at or past the
/// high-water mark, in milliseconds: the three seconds a step's let-go is
/// watched there ([`Reclaimer::pending`]), and no longer. A safety bound,
/// not a size: it protects against a slow spill (25 s on a loaded server) holding
/// steps back while memory climbs past the high-water mark into the
/// refusals and the stops, where giving back memory at once outranks
/// letting the spill's install give it back.
const SPILL_WATCHED_MS: u64 = 3_000;

/// What a running spill and its Storage pass's release will give back, by a
/// `reading` of the store ([`Store::take_spill_reading`]), at `now_ms` of the
/// process's monotonic clock (unit B): `(segments, log)` in bytes.
///
/// - **segments**: every planned resident segment until the spill returns
///   ([`Store::spill_holds`]), whether its install converted it, a
///   compaction absorbed it while the spill wrote (its plan the last to hold
///   it) or it is still in the sealed set. The return gives back the
///   converted and the absorbed; a spill that fails keeps the rest resident.
/// - **log**: while a Storage pass that spills is under way
///   ([`Store::log_release_pending`]), until its release and at most
///   [`PENDING_MS`] after its spill's install, the in-memory commit log its
///   release will drop. With no change-feed window that is all of it,
///   records written while the spill ran included. With a window of N it is
///   what lies below the spill's boundary, and only while the log's length
///   less N is at or past the boundary: where the window reaches below it,
///   neither the checkpoint nor the release drops what lies between, and it
///   is none. Each figure is one load ([`engram_log::LogBytes`]).
#[must_use]
pub(crate) fn spill_gauge(reading: &engram_store::SpillReading, now_ms: u64) -> (u64, u64) {
    let holds = reading.holds;
    let log = match reading.pass {
        Some(p) if p.installed_ms == 0 || now_ms.saturating_sub(p.installed_ms) < PENDING_MS => {
            if p.window == 0 {
                reading.log_held
            } else {
                // While the spill runs, its plan's boundary; after its
                // install, the one it made durable.
                let (upto, bytes_upto) = if holds.log_upto > 0 {
                    (holds.log_upto, holds.log_bytes_upto)
                } else {
                    (p.log_upto, p.log_bytes_upto)
                };
                if upto > 0 && reading.log_len.saturating_sub(p.window) >= upto {
                    bytes_upto.saturating_sub(reading.log_released).min(reading.log_held)
                } else {
                    0
                }
            }
        }
        _ => 0,
    };
    (holds.bytes, log)
}

/// A step whose let-go the process's memory has yet to show, on its chain's
/// axis ([`Unshown`]): pending until its credit fills, or for
/// [`PENDING_MS`], and said either way (ledger L-2396). Timed by the clock,
/// not by wakes: a step comes when the process is busy, when the reclaim's
/// wakes run late, and wakes counted as tenths of a second would say a lag
/// shorter than it was.
#[derive(Clone, Debug)]
struct Showing {
    /// Its step's number in the process.
    number: u64,
    /// The process's monotonic milliseconds at the step (`crate::mono_ms`).
    at_ms: u64,
    /// The sample the step was taken at, in bytes.
    rss_at: u64,
    /// The bytes nothing else held that the step let go of.
    alone: u64,
    /// What statements and results held when the step was taken.
    statements_at: u64,
    /// What the builds in flight held when the step was taken.
    building_at: u64,
    /// The wakes seen since.
    samples: u32,
    /// Whether another step was taken while it counted: the two share what
    /// memory shows.
    overlapped: bool,
    /// Where its span starts on its chain's axis, in bytes of the chain's
    /// netted fall: past the spans of the steps before it, and past what had
    /// fallen at its own step, which is not its let-go.
    start: u64,
    /// Whether it still counts as pending: not shown, and taken under
    /// [`PENDING_MS`] ago.
    counting: bool,
    /// What gave it back, when it is not a reclaim step's let-go (unit B):
    /// a spill and its Storage pass, or statements ending that held what a
    /// cache let go of ([`engram_graph::let_go_held`]), numbered among the
    /// give-backs.
    given: Option<&'static str>,
}

/// The steps whose let-go the process's memory has yet to show, as one
/// chain credited oldest first (ledger L-2396). Each step measured from its
/// own sample credited a fall that two overlapping steps both saw to both:
/// at a loaded server's 23:00Z burst a show of one step's 2,572 MB after a later
/// step would have read as the later step's too, and the step after them
/// would have asked again for the 2,572 MB. A chain starts at the first step
/// taken while no step counts, and its fall is netted from there as
/// [`netted_fall`] nets it. Its steps sit end to end on that fall's axis in
/// step order, and the most the fall has been is credited to them oldest
/// first: a rise and fall back is credited once, and a step that stopped
/// counting keeps its span, so a late show is its own and not the next
/// step's. The chain ends when no step counts. Memory the allocator grows by
/// meanwhile is not metered and holds the steps' shows back: counted as
/// pending for at most [`PENDING_MS`], and not past the high-water mark
/// ([`Reclaimer::pending`]); so is a step's let-go that never shows, for the
/// steps after it in its chain.
#[derive(Debug, Default)]
struct Unshown {
    /// The sample the chain's first step was taken at, in bytes.
    rss_at: u64,
    /// What statements and results held at the chain's first step.
    statements_at: u64,
    /// What the builds in flight held at the chain's first step.
    building_at: u64,
    /// The most the chain's netted fall has been, in bytes.
    most_fallen: u64,
    /// Its steps, in step order.
    steps: Vec<Showing>,
}

impl Unshown {
    /// The chain's netted fall at the sample `rss`, statements and results
    /// holding `statements` and the builds in flight `building`.
    fn fallen(&self, rss: u64, statements: u64, building: u64) -> u64 {
        netted_fall(self.rss_at, rss, (self.statements_at, statements), (self.building_at, building))
    }

    /// What step `s` is credited of its let-go, the chain having fallen at
    /// most `most_fallen`.
    fn credit(most_fallen: u64, s: &Showing) -> u64 {
        most_fallen.saturating_sub(s.start).min(s.alone)
    }

    /// Whether a step still counts.
    fn counting(&self) -> bool {
        self.steps.iter().any(|s| s.counting)
    }

    /// What the steps still counting let go of that memory has yet to show.
    fn pending(&self) -> u64 {
        self.steps
            .iter()
            .filter(|s| s.counting)
            .map(|s| s.alone - Self::credit(self.most_fallen, s))
            .fold(0u64, u64::saturating_add)
    }

    /// Step `number`, at `at_ms` and the sample `rss`, let go of `alone`
    /// bytes nothing else held, statements and results holding `statements`
    /// and the builds in flight `building`: joined to the chain while a step
    /// counts, the first of a new one otherwise. A step that let go of
    /// nothing only it held is no step of a chain: it neither starts one nor
    /// marks the steps counting as overlapped, and it has nothing to show.
    fn push(&mut self, number: u64, at_ms: u64, rss: u64, alone: u64, statements: u64, building: u64) {
        self.push_as(number, at_ms, rss, alone, statements, building, None);
    }

    /// What `what` gave back, `bytes`, numbered `number` among the
    /// give-backs, joined to the chain as a step's let-go is
    /// ([`Unshown::push`]), against the sample `rss` of the last wake that
    /// still held it (unit B): memory that fell before this wake shows from
    /// there.
    #[allow(clippy::too_many_arguments)]
    fn push_given(
        &mut self,
        what: &'static str,
        number: u64,
        at_ms: u64,
        rss: u64,
        bytes: u64,
        statements: u64,
        building: u64,
    ) {
        self.push_as(number, at_ms, rss, bytes, statements, building, Some(what));
    }

    #[allow(clippy::too_many_arguments)]
    fn push_as(
        &mut self,
        number: u64,
        at_ms: u64,
        rss: u64,
        alone: u64,
        statements: u64,
        building: u64,
        given: Option<&'static str>,
    ) {
        if alone == 0 {
            return;
        }
        let overlapped = self.counting();
        if overlapped {
            self.most_fallen = self.most_fallen.max(self.fallen(rss, statements, building));
            for s in self.steps.iter_mut().filter(|s| s.counting) {
                s.overlapped = true;
            }
        } else {
            *self = Unshown {
                rss_at: rss,
                statements_at: statements,
                building_at: building,
                most_fallen: 0,
                steps: Vec::new(),
            };
        }
        let start = self.steps.last().map_or(0, |p| p.start.saturating_add(p.alone)).max(self.most_fallen);
        self.steps.push(Showing {
            number,
            at_ms,
            rss_at: rss,
            alone,
            statements_at: statements,
            building_at: building,
            samples: 0,
            overlapped,
            start,
            counting: true,
            given,
        });
    }

    /// Note the sample `rss` at `now_ms`, statements and results holding
    /// `statements` and the builds in flight `building`: the steps that
    /// stopped counting at it, each with whether memory showed its let-go
    /// (`false`: it had not in [`PENDING_MS`]).
    fn note(&mut self, now_ms: u64, rss: u64, statements: u64, building: u64) -> Vec<(Showing, bool)> {
        if !self.counting() {
            return Vec::new();
        }
        self.most_fallen = self.most_fallen.max(self.fallen(rss, statements, building));
        let most_fallen = self.most_fallen;
        let mut stopped = Vec::new();
        for s in self.steps.iter_mut().filter(|s| s.counting) {
            s.samples += 1;
            let shown = Self::credit(most_fallen, s) >= s.alone;
            if shown || now_ms.saturating_sub(s.at_ms) >= PENDING_MS {
                s.counting = false;
                stopped.push((s.clone(), shown));
            }
        }
        if !self.counting() {
            self.steps.clear();
        }
        stopped
    }
}

/// The process's memory fallen from `rss_at` to `rss`, with what statements
/// and results and the builds in flight grew by meanwhile added back and what
/// they let go of taken off, as [`fall_permille`] counts a fall; nothing when
/// it rose. A step's let-go has shown once its chain's fall reaches past it
/// ([`Unshown`], ledger L-2396).
#[must_use]
pub(crate) fn netted_fall(rss_at: u64, rss: u64, statements: (u64, u64), building: (u64, u64)) -> u64 {
    let fell = i128::from(rss_at) - i128::from(rss) + i128::from(statements.1) - i128::from(statements.0)
        + i128::from(building.1)
        - i128::from(building.0);
    u64::try_from(fell.max(0)).unwrap_or(u64::MAX)
}

/// A step's fall, in thousandths of what it let go of: the process's memory
/// at the step less the lowest within three seconds after it, with what
/// statements and results grew by meanwhile added back — a step that freed
/// what it let go of while statements grew is not memory that did not come
/// back (ledger L-2055) — and what the builds in flight grew by meanwhile
/// added back too, or what they let go of taken off (ledger L-2082): an
/// unmetered build growing into the memory a step freed made a step that let
/// go of 5,108 MB read as a fall of 80 per mille, and a rebuild ending in a
/// step's window made one that let go of 81 MB read as 126,976. `None`, no
/// ratio, when a build or the statements ending in its window let go of
/// more than the step did: the fall is theirs, not the step's.
#[must_use]
pub(crate) fn fall_permille(rss_at: u64, lowest: u64, alone: u64, statements: (u64, u64), building: (u64, u64)) -> Option<u64> {
    let (statements_at, statements_now) = statements;
    let (building_at, building_now) = building;
    if statements_at.saturating_sub(statements_now) > alone || building_at.saturating_sub(building_now) > alone {
        return None;
    }
    if alone == 0 {
        return Some(1000);
    }
    let fell = i128::from(rss_at.saturating_sub(lowest))
        + i128::from(statements_now) - i128::from(statements_at)
        + i128::from(building_now) - i128::from(building_at);
    let fell = u128::try_from(fell.max(0)).unwrap_or(0);
    Some(u64::try_from(fell * 1000 / u128::from(alone)).unwrap_or(u64::MAX))
}

/// What the builds in flight hold now, at the larger of what they reserved
/// and what they measured.
fn held_by_builds() -> u64 {
    let b = engram_graph::builds_in_flight();
    b.bytes.max(b.measured)
}

/// What the builds in flight reserved and what was published since the
/// governor's last sample: memory on its way that no sample shows yet.
fn landing() -> u64 {
    engram_graph::builds_in_flight().bytes.saturating_add(MEMORY_PUBLISHED_SINCE_SAMPLE.load(Acquire))
}

/// What the structures let go of and sought since held when they went; and
/// between the restore line and the reclaim's target (`in_band`) every
/// declared index pending its rebuild, sought or not.
fn let_go_and_awaited(in_band: bool) -> u64 {
    let declared = if in_band {
        engram_graph::declared_pending_let_go_bytes()
    } else {
        engram_graph::declared_sought_let_go_bytes()
    };
    declared
        .saturating_add(engram_graph::adjacency_sought_let_go_bytes())
        .saturating_add(engram_graph::undeclared_sought_let_go_bytes())
}

/// The room of the block cache's that statements hold
/// ([`engram_graph::stmt_memory::BORROWED_FROM_CACHE`]).
fn borrowed_from_the_cache() -> u64 {
    engram_graph::stmt_memory::BORROWED_FROM_CACHE.load(Acquire)
}

/// Whether a build or a statement runs, anywhere in the process: every
/// statement's meter is asked.
fn a_build_or_a_statement_runs() -> bool {
    held_by_builds() > 0 || engram_graph::stmt_memory::holders().iter().any(|h| h.kind == HolderKind::Statement)
}

/// What the process holds beside a [`Reclaimer`]'s own graphs, store and
/// cache, in the figures its sums are netted with and its raises leave room
/// for. Every one is the process's, and read through the reclaimer: one test
/// of a sum reads what it set, whatever the tests beside it hold.
#[derive(Clone, Copy)]
struct Beside {
    /// [`held_by_statements`].
    statements: fn() -> u64,
    /// [`held_by_builds`].
    builds: fn() -> u64,
    /// [`landing`].
    landing: fn() -> u64,
    /// [`let_go_and_awaited`].
    awaited: fn(bool) -> u64,
    /// [`borrowed_from_the_cache`].
    borrowed: fn() -> u64,
    /// What statements that ended freed of what a cache let go of before
    /// ([`engram_graph::take_let_go_freed`]): taken as it is read.
    freed: fn() -> u64,
    /// [`a_build_or_a_statement_runs`].
    works: fn() -> bool,
}

impl Beside {
    /// The process as it is: what a server's reclaim reads.
    const PROCESS: Beside = Beside {
        statements: held_by_statements,
        builds: held_by_builds,
        landing,
        awaited: let_go_and_awaited,
        borrowed: borrowed_from_the_cache,
        freed: engram_graph::take_let_go_freed,
        works: a_build_or_a_statement_runs,
    };

    /// Nothing beside it: a test's, whose sample of memory is a number of
    /// its own.
    #[cfg(test)]
    const NOTHING: Beside = Beside {
        statements: || 0,
        builds: || 0,
        landing: || 0,
        awaited: |_| 0,
        borrowed: || 0,
        freed: || 0,
        works: || false,
    };
}

/// The descent's pause (ledger L-2055): the falls of the last steps, the
/// deepest rung the descent has taken from since memory was last at the
/// restore line, and whether it is paused there.
///
/// When the median of the last three steps' falls is under half of what
/// they let go of, the descent below the rung reached PAUSES: memory the
/// process does not give back is not brought down by shedding more. While
/// paused, the cache and the cold structures at and above that rung are
/// still taken. Past 85% of the ceiling it PROBES: one step of the next
/// rung, at most 256 MiB, every ten seconds, and a probe that falls by half
/// of what it let go of resumes the descent. Memory back at the restore
/// line clears it.
#[derive(Debug, Default, Clone)]
pub(crate) struct Descent {
    falls: VecDeque<u64>,
    /// The deepest rung (its place in `ReclaimRung::LADDER`) taken from.
    reached: Option<usize>,
    paused: bool,
    last_probe: Option<u64>,
}

impl Descent {
    /// Whether the descent is paused.
    pub(crate) fn paused(&self) -> bool {
        self.paused
    }

    /// The deepest rung a step may take from: every rung while the descent
    /// runs, none past the one reached while it is paused.
    fn deepest(&self) -> Option<usize> {
        if self.paused {
            self.reached
        } else {
            Some(ReclaimRung::LADDER.len() - 1)
        }
    }

    /// Note that a step took from the rung at `i`.
    fn reached(&mut self, i: usize) {
        self.reached = Some(self.reached.map_or(i, |r| r.max(i)));
    }

    /// Note a step's fall, `permille` of what it let go of.
    pub(crate) fn note_fall(&mut self, permille: u64, probe: bool) {
        if probe {
            if self.paused && permille >= PAUSE_FALL_PERMILLE {
                self.paused = false;
                self.falls.clear();
                engram_observe::log_line!(
                    "[engram-server] {} memory reclaim's descent resumed: a probe's fall was {permille}\u{2030} of \
                     what it let go of",
                    crate::unix_ms_tag()
                );
            }
            return;
        }
        self.falls.push_back(permille);
        while self.falls.len() > PAUSE_STEPS {
            self.falls.pop_front();
        }
        if !self.paused && self.falls.len() == PAUSE_STEPS {
            let mut sorted: Vec<u64> = self.falls.iter().copied().collect();
            sorted.sort_unstable();
            let median = sorted[PAUSE_STEPS / 2];
            if median < PAUSE_FALL_PERMILLE {
                self.paused = true;
                counters::MEMORY_RECLAIM_PAUSES.fetch_add(1, Relaxed);
                engram_observe::log_warn!(
                    "[engram-server] {} memory reclaim's descent paused below the {} rung: the median of its last \
                     three steps' falls was {median}\u{2030} of what they let go of, so shedding more would not bring \
                     memory down",
                    crate::unix_ms_tag(),
                    self.reached.map_or("block cache", |i| ReclaimRung::LADDER[i].named())
                );
            }
        }
    }

    /// Whether a paused descent probes at wake `wake`, the process at `rss`
    /// of `ceiling`: past 85%, ten seconds after the last probe.
    fn probe_due(&self, wake: u64, rss: u64, ceiling: u64) -> bool {
        self.paused && at_or_above(rss, ceiling, PROBE_PCT) && self.last_probe.is_none_or(|at| wake - at >= PROBE_EVERY)
    }

    /// Memory back at the restore line: the descent starts again from the top.
    fn clear(&mut self) {
        *self = Descent::default();
    }
}

/// The storm rule (ledger L-2056): one kind of statement — its principal's
/// and its digest's, as the adapter keys it — stopped for memory three
/// times in a minute in its realm is refused there for [`STORM_REFUSED`], so
/// a driver's retry loop cannot drive a storm of stops, and no tenant's
/// stops change another tenant's answers. Its stops are counted on: the next
/// within a minute of the last two has it refused again. Counted in wakes.
#[derive(Debug, Default)]
pub(crate) struct Storms {
    stops: BTreeMap<(u32, u64), VecDeque<u64>>,
    refused: BTreeMap<(u32, u64), u64>,
}

impl Storms {
    /// Note a stop of `key` in `realm` at `wake`: whether its kind is
    /// refused from now.
    pub(crate) fn note_stop(&mut self, realm: u32, key: u64, wake: u64) -> bool {
        if key == 0 {
            return false;
        }
        let stops = self.stops.entry((realm, key)).or_default();
        stops.push_back(wake);
        while stops.front().is_some_and(|at| wake - at >= MINUTE) {
            stops.pop_front();
        }
        if stops.len() < STORM_STOPS || self.refused.contains_key(&(realm, key)) {
            return false;
        }
        self.refused.insert((realm, key), wake + STORM_REFUSED);
        self.publish();
        true
    }

    /// Let go of what a minute has passed since, at `wake`.
    pub(crate) fn expire(&mut self, wake: u64) {
        if self.stops.is_empty() && self.refused.is_empty() {
            return;
        }
        self.stops.retain(|_, stops| stops.back().is_some_and(|at| wake - at < MINUTE));
        let before = self.refused.len();
        self.refused.retain(|_, until| *until > wake);
        if self.refused.len() != before {
            self.publish();
        }
    }

    /// Whether `key`'s kind is refused in `realm` now.
    #[cfg(test)]
    pub(crate) fn refused(&self, realm: u32, key: u64) -> bool {
        self.refused.contains_key(&(realm, key))
    }

    fn publish(&self) {
        engram_graph::stmt_memory::set_stormed(self.refused.keys().copied().collect());
    }
}

/// The holder to stop, of `holders`: from the realm whose holders hold the
/// most together — statements, results, open transactions and all — the
/// largest a stop can take that holds `floor` bytes or more; the next
/// realm's when that one has none. A statement is weighed with what the
/// builds its threads run reserved (memory-pressure design 2, 3b: a build
/// stays the build budget's, and is added to its statement's figure here
/// alone). O(holders log holders), once a second, only past the high-water
/// mark.
#[must_use]
pub(crate) fn pick_victim(holders: &[HolderLook], floor: u64) -> Option<HolderLook> {
    let weight = |h: &HolderLook| h.held.saturating_add(h.building);
    let mut by_realm: BTreeMap<u32, (u64, Option<HolderLook>)> = BTreeMap::new();
    for h in holders {
        let e = by_realm.entry(h.realm).or_insert((0, None));
        e.0 = e.0.saturating_add(weight(h));
        if h.stoppable && weight(h) >= floor && e.1.is_none_or(|b| weight(h) > weight(&b)) {
            e.1 = Some(*h);
        }
    }
    let mut realms: Vec<(u64, u32, Option<HolderLook>)> = by_realm.into_iter().map(|(r, (s, h))| (s, r, h)).collect();
    realms.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    realms.into_iter().find_map(|(_, _, h)| h)
}

/// The last cut of the block cache's target (ledger L-2055's second cycle):
/// the target it was cut to, and what the process held besides the cache
/// when it was cut — the memory that forced the cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cut {
    /// The target the cut left, in bytes.
    pub(crate) target: u64,
    /// What the process held besides the cache at the cut, in bytes.
    pub(crate) besides: u64,
}

/// The target a restore may raise the block cache's to, from `target` with
/// a budget of `budget`, the process at `rss` with the cache holding
/// `resident`, after `cut`: no further past the cut than the memory that
/// forced it has fallen since — while it is still held, the cache does not
/// climb back into its place.
#[must_use]
pub(crate) fn restore_ceiling(cut: Option<Cut>, budget: u64, rss: u64, resident: u64) -> u64 {
    let Some(cut) = cut else {
        return budget;
    };
    let besides_now = rss.saturating_sub(resident);
    cut.target.saturating_add(cut.besides.saturating_sub(besides_now)).min(budget)
}

/// What the 95% steps call for at a sample ([`Reclaimer::press`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Press {
    /// Builds in flight stop, and background work that builds waits.
    pub(crate) on: bool,
    /// The steps came into force at this sample: said once.
    pub(crate) began: bool,
}

/// The memory reclaim: what the `memory-reclaim` thread runs once a sample
/// ([`Reclaimer::wake`]). It holds the database's open graphs, its store,
/// the paged store's block cache, and the state that spans its wakes.
pub(crate) struct Reclaimer {
    graphs: crate::GraphCache,
    /// The store every graph is over, every tenant's: the index copies it
    /// loaded for graphs not open are reached through it alone.
    store: Store,
    cache: Option<Arc<engram_store::paged::BlockCache>>,
    /// What the rest of the process holds.
    beside: Beside,
    /// The workers' parsed statements ([`Reclaimer::with_statements`]).
    statements: Option<Arc<engram_cypher::StatementCache>>,
    /// The wake at which they last had no more to give.
    statements_spent_at: Option<u64>,
    wakes: u64,
    /// The wake of the last step taken.
    last_step: Option<u64>,
    /// Consecutive samples at or under the restore line with admission open.
    calm: u64,
    /// Consecutive samples at or under the reclaim's target with admission
    /// open: how long memory has stayed in the band the declared indexes'
    /// restore is asked in ([`Reclaimer::band_restore`]), and the block
    /// cache's ([`Reclaimer::band_raise`]).
    band_calm: u64,
    /// The wake of the last step given back.
    last_give_back: Option<u64>,
    /// The steps whose fall is still being watched.
    watched: Vec<Watched>,
    /// The steps whose let-go the process's memory does not show yet.
    unshown: Unshown,
    /// Whether the last step let go of nothing: the next such is not said.
    nothing_left: bool,
    /// Whether the last step let go of nothing cold: the block cache, the
    /// store's copies and every cold and warm rung empty, or the descent
    /// paused. A step that let go of warm structures (ledger L-2398) holds
    /// off a stop as one that let go of cold ones does.
    nothing_cold: bool,
    /// The descent's pause.
    descent: Descent,
    /// The process's memory at each of the last eleven wakes: a second's
    /// rise or fall.
    recent: VecDeque<u64>,
    /// The process's memory less what the block cache holds, at each of the
    /// last eleven wakes: whether memory besides the cache rose over a
    /// second, which holds the cache's restore (ledger L-2085).
    recent_besides: VecDeque<u64>,
    /// The memory besides the block cache at this wake and each of the
    /// [`TRANSIENT_SPAN_WAKES`] before it: the rise within ten seconds the
    /// restore's reserve keeps room for (ledger L-2390).
    span_besides: VecDeque<u64>,
    /// The largest rise of the memory besides the block cache within ten
    /// seconds, for each of the last [`TRANSIENT_MINUTES`] minutes, the newest
    /// last and still filling ([`Reclaimer::transient`]).
    transients: VecDeque<u64>,
    /// What the block cache held at the last wake ([`TRANSIENT_REBASE_BYTES`]).
    cache_held_before: u64,
    /// The memory besides the block cache at the last wake, as the memory
    /// line reads it ([`Reclaimer::note_besides_for_line`]); `None` before
    /// the first.
    besides_before: Option<u64>,
    /// The holder stopped last, and the wake it was stopped at.
    last_stop: Option<(u64, u64)>,
    /// Whether a holder has been stopped since memory was last under the
    /// high-water mark: the hot tier waits for it.
    stopped_since_high: bool,
    /// The statement refusals for the pool's share seen at the last step.
    refusals_seen: u64,
    storms: Storms,
    /// The last cut of the block cache's target, for the restore.
    cut: Option<Cut>,
    /// Whether the 95% steps are in force.
    pressed: bool,
    /// The statements refused at the reclaim line whose going the process's
    /// memory may not show yet: each the sample it was refused at, what it
    /// held, and the samples seen since ([`Reclaimer::pending`]).
    refused: Vec<(u64, u64, u32)>,
    /// What the statements refused at the reclaim line this wake held, for
    /// the step that follows: going, they cover none of what is left.
    refused_now: u64,
    /// The holders refused at the reclaim line this wake: stopped, their
    /// meters still full until their threads unwind, and named as in flight
    /// beside none of its lines.
    refused_ids: BTreeSet<u64>,
    /// What a running spill and its pass's release will give back, at this
    /// wake ([`spill_gauge`]): `(segments, log)` in bytes.
    spill_now: (u64, u64),
    /// When the gauge last turned from nothing to something, by the
    /// process's monotonic clock: at or past the high-water mark it counts
    /// for [`SPILL_WATCHED_MS`] from there.
    spill_since_ms: Option<u64>,
    /// The sample, and what statements and builds held, at the last wake
    /// whose gauge counted something: what a spill then gives back is
    /// pushed against it ([`Unshown::push_given`]).
    spill_sample: Option<(u64, u64, u64)>,
    /// The give-backs pushed in the process: spills' and their passes', and
    /// statements' ending after a cache's let-go.
    spill_given: u64,
    /// The sample, and what statements and builds held, at the last wake:
    /// what statements ending after a cache's let-go freed since is pushed
    /// against it.
    last_sample: Option<(u64, u64, u64)>,
    /// Who asks for memory freed a second ago or longer, where it is short
    /// and nobody works.
    handed_back: crate::handed_back::HandedBack,
}

/// Write the lines naming the largest statements in flight now, beside the
/// reclaim step numbered `step`, or, with `None`, beside a wake whose
/// refusals at the reclaim line covered what was past the target and took no
/// step (`crate::statements_at_step_lines`, `crate::statements_at_reclaim_line_lines`).
///
/// THE LARGEST STATEMENTS IN FLIGHT, named at every wake that acts at the
/// line (ledger L-2056's build 1031 reading and its re-review): written only
/// beside a memory line whose own sample was past the reclaim line, they missed
/// the waves that crossed it between two samples, and the statements holding
/// the memory each step let go of for went unnamed all day; written beside a
/// step that let go of something alone, they missed the dry steps of a wave's
/// worst, the cache at its floor and the ladder empty, and the wakes whose
/// refusals at the line took no step.
///
/// Not the holders in `refused`, refused at the line this wake (the
/// re-review of ledger L-2056's N1): a refusal moves a statement to stopped
/// and leaves its meter full until its thread unwinds, so they were named
/// first, at full size, as if still running.
fn name_statements_in_flight(step: Option<u64>, refused: &BTreeSet<u64>) {
    let mut holders = engram_graph::stmt_memory::named_holders();
    // Neither those this wake refused nor any stopped before it: a statement
    // refused a wake earlier unwinds with its meter full, and was named
    // again beside the next wake's step as if it ran (ledger L-2117).
    holders.retain(|h| !h.look.stopped && !refused.contains(&h.look.id));
    let now = crate::unix_ms();
    let lines = match step {
        Some(number) => crate::statements_at_step_lines(&holders, number, now),
        None => crate::statements_at_reclaim_line_lines(&holders, now),
    };
    for line in lines {
        engram_bolt::log_statement(&line);
    }
}

/// Raised by the reclaim once the pressure has gone; the maintenance thread
/// then rebuilds, under the build budget, the declared indexes each graph's
/// reclaim let go of ([`take_restore_wanted`]). It holds the line, as a
/// percentage of the ceiling, the restore asked for holds its builds under
/// (`engram_graph::build_budget::with_build_line`): the low-water mark for
/// one asked at the restore line, the reclaim's target for one asked while
/// memory settles between the two (ledger L-2109); 0 when none is asked.
///
/// ONE ATOMIC, NOT A FLAG AND A LINE (the re-review of ledger L-2109): two
/// independent relaxed stores are not ordered for the thread that reads
/// them, so on a weakly ordered processor (aarch64) the maintenance thread
/// could take a request asked at the target with the line of an earlier one
/// asked at the low-water mark, and build the declared indexes up to the
/// line the reclaim starts at. The line is the request.
static RESTORE_WANTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The line the restore the reclaim asked for since this was last asked
/// holds its builds under, as a percentage of the ceiling, or `None` when
/// none was asked: the maintenance thread's to do.
pub(crate) fn take_restore_wanted() -> Option<u64> {
    match RESTORE_WANTED.swap(0, AcqRel) {
        0 => None,
        line_pct => Some(line_pct),
    }
}

/// Ask the maintenance thread to rebuild the declared indexes let go of,
/// its builds held under `line_pct` of the ceiling (never 0).
fn want_restore(line_pct: u64) {
    RESTORE_WANTED.store(line_pct.max(1), Release);
}

/// The process's monotonic milliseconds (`crate::mono_ms`, never 0 here) at
/// its last reclaim step, 0 before any: what the restore of declared indexes
/// waits [`RECLAIM_ACTIVE_WAKES`] past. Monotonic, as the wait is a span of
/// time: on the wall clock a step back of the system clock refused the
/// restore for as long as the step, and a step forward ended the wait early.
static LAST_STEP_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The memory besides the block cache at the reclaim's wakes, rss less what
/// the cache held, since the memory line last named it
/// ([`Reclaimer::note_besides`], [`memory_reclaim_clause`]): the reclaim's
/// own grain. The line is written only when a figure moved, and a reading of
/// its figures misses the wakes between.
pub(crate) struct BesidesSinceLine {
    /// The highest it stood at a wake, in bytes.
    peak: std::sync::atomic::AtomicU64,
    /// Its largest rise from one wake to the next, in bytes: how far a peak
    /// read at the wakes can be short of the peak between two of them.
    rise: std::sync::atomic::AtomicU64,
}

impl BesidesSinceLine {
    const fn new() -> BesidesSinceLine {
        BesidesSinceLine {
            peak: std::sync::atomic::AtomicU64::new(0),
            rise: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Note `besides` at a wake, and its rise from `before`, the last wake's,
    /// where there is one to rise from.
    fn note(&self, besides: u64, before: Option<u64>) {
        self.peak.fetch_max(besides, Relaxed);
        if let Some(before) = before {
            self.rise.fetch_max(besides.saturating_sub(before), Relaxed);
        }
    }

    /// The highest reading and the largest rise since the last take, and
    /// start again; `None` where no wake noted any.
    fn take(&self) -> Option<(u64, u64)> {
        let peak = self.peak.swap(0, Relaxed);
        let rise = self.rise.swap(0, Relaxed);
        (peak > 0).then_some((peak, rise))
    }
}

/// The process's [`BesidesSinceLine`].
static BESIDES_SINCE_LINE: BesidesSinceLine = BesidesSinceLine::new();

/// Whether the declared indexes the reclaim let go of may be rebuilt now
/// (ledger L-2085): memory under the high-water mark — the refusal line, 90%
/// of the ceiling — at the governor's last sample, and no reclaim step in
/// the last [`RECLAIM_ACTIVE_WAKES`] (five seconds), while the reclaim counts
/// as active for every build. Asked when the reclaim asks for the restore
/// and again when the maintenance thread would start it:
/// the restore was asked once memory had stayed at the restore line, and run
/// at the thread's next wake whatever memory had done since — on a loaded server it
/// rebuilt 20 declared indexes at 22,724 MB of a 24,576 MiB ceiling, past
/// the line where statements were being refused, in the millisecond a 21 MB
/// build was declined.
pub(crate) fn declared_restore_may_run() -> bool {
    declared_restore_may_run_at(
        engram_graph::interp::MEMORY_RSS_MB.load(Relaxed),
        engram_graph::interp::MEMORY_MAX_MB.load(Relaxed),
        LAST_STEP_MS.load(Relaxed),
        crate::mono_ms(),
    )
}

/// [`declared_restore_may_run`] at a sample of `rss_mb` against a ceiling of
/// `max_mb` (0 governs nothing), the last step at `last_step_ms` (0 for
/// none) and the clock at `now_ms`, both on the process's monotonic clock.
pub(crate) fn declared_restore_may_run_at(rss_mb: u64, max_mb: u64, last_step_ms: u64, now_ms: u64) -> bool {
    if max_mb > 0 && rss_mb.saturating_mul(100) >= max_mb.saturating_mul(MEMORY_HIGH_WATER_PCT) {
        return false;
    }
    last_step_ms == 0 || now_ms.saturating_sub(last_step_ms) >= RECLAIM_ACTIVE_WAKES * 1000 / RECLAIM_EVERY
}

/// Raised past 95% of the ceiling with memory rising ([`Press`]): the
/// background work that builds — the restore of declared indexes, the
/// maintenance thread's rebuilds and its persists — waits until it is
/// lowered, once memory is back under the high-water mark.
static BACKGROUND_PAUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the background work that builds waits ([`BACKGROUND_PAUSED`]).
pub(crate) fn background_paused() -> bool {
    BACKGROUND_PAUSED.load(Acquire)
}

/// How long a graph's derived sidecar persist waits for memory pressure to
/// pass ([`persist_waits_for`]): five minutes, as long as the maintenance
/// thread lets a tail stand before it seals it at the default tick.
pub(crate) const PERSIST_PRESSURE_WAIT_SECS: u64 = 300;

/// Whether a graph's derived sidecar persist waits for the pressure to pass
/// (ledger L-2064): while the reclaim counts as active for the builds, or
/// while declared indexes it let go of in THIS graph wait to be rebuilt —
/// and for [`PERSIST_PRESSURE_WAIT_SECS`] at the most, of which it has
/// waited `waited_secs`. A persist written then holds the subset the reclaim
/// left, and every later start adopts that subset: on a loaded server the adopted
/// set fell from 693 structures to 640 for good, and the warm went from
/// about 2,000 s to 6,000.
///
/// It waited while any graph's declared indexes did, and for as long as
/// they did (the review of L-2064): one tenant's let-go held back every
/// tenant's file, and a restore is asked only once memory stays under the
/// restore line, below the reclaim's own target, so a server that settled at
/// its target never wrote one again. A file written for one sealed set is
/// refused once the set moves, as a seal moves it; so a start after such a
/// wait adopted nothing at all, less than the subset the wait was to spare
/// it. Past its bound a persist writes what the graph holds, the subset the
/// reclaim left included.
pub(crate) fn persist_waits_for(reclaim_active: bool, own_let_go: usize, waited_secs: u64) -> bool {
    (reclaim_active || own_let_go > 0) && waited_secs < PERSIST_PRESSURE_WAIT_SECS
}

/// The graphs whose derived sidecar persist waits for memory pressure to
/// pass, each with the second it began to wait and whether its persist past
/// the bound has been said ([`persist_waits_for`]).
#[derive(Debug, Default)]
pub(crate) struct PersistWaits(BTreeMap<(Realm, Namespace), (u64, bool)>);

impl PersistWaits {
    /// Whether `graph`'s persist waits at `now_secs`. A graph pressure no
    /// longer holds is forgotten, so a wait after it is bounded afresh; a
    /// persist past the bound is said once a wait.
    pub(crate) fn waits(&mut self, graph: &Graph, now_secs: u64) -> bool {
        let reclaim_active = engram_graph::build_budget::RECLAIM_ACTIVE.load(Acquire);
        self.waits_at(graph.coordinate(), reclaim_active, graph.declared_let_go(), now_secs)
    }

    /// [`PersistWaits::waits`] of the graph at `key`, with the reclaim at
    /// work or not and `own` of its declared indexes let go of.
    fn waits_at(&mut self, key: (Realm, Namespace), reclaim_active: bool, own: usize, now_secs: u64) -> bool {
        if !reclaim_active && own == 0 {
            self.0.remove(&key);
            return false;
        }
        let (since, said) = self.0.entry(key).or_insert((now_secs, false));
        let waited = now_secs.saturating_sub(*since);
        let waits = persist_waits_for(reclaim_active, own, waited);
        if !waits && !*said {
            *said = true;
            counters::DERIVED_PERSISTS_PAST_PRESSURE_WAIT.fetch_add(1, Relaxed);
            engram_observe::log_warn!(
                "[engram-server] {} the derived bases of realm {} namespace {} are persisted after {waited} s of \
                 memory pressure ({own} declared index(es) let go of and not rebuilt, the reclaim {}): the file holds \
                 what the reclaim left, where the file on disk names a sealed set that has moved and is adopted by no \
                 start",
                crate::unix_ms_tag(),
                key.0.0,
                key.1.0,
                if reclaim_active { "at work" } else { "at rest" }
            );
        }
        waits
    }

    /// At each ticked wake, before any graph's persist is asked: forget the
    /// graphs `list` does not hold, a graph let go of waiting for nothing,
    /// and every graph `list` holds that pressure no longer holds — its own
    /// declared indexes rebuilt and the reclaim at rest — whether or not its
    /// persist is asked this tick (the review of ledger L-2064). A graph was
    /// forgotten only when its persist was asked with the pressure passed,
    /// and its persist is asked only while it is settled and idle: one being
    /// written through a calm spell kept the second its wait began, and when
    /// pressure came back after the bound its persist ran at once, while the
    /// reclaim was at work, holding the subset the reclaim left. Each wave of
    /// pressure is bounded from its own start.
    pub(crate) fn tick(&mut self, list: &[Arc<Graph>]) {
        if self.0.is_empty() {
            return;
        }
        let reclaim_active = engram_graph::build_budget::RECLAIM_ACTIVE.load(Acquire);
        self.tick_of(list.iter().map(|g| (g.coordinate(), g.declared_let_go())), reclaim_active);
    }

    /// [`PersistWaits::tick`] over the graphs held, each at its key with
    /// how many of its declared indexes are let go of, the reclaim at work
    /// or not.
    fn tick_of(&mut self, held: impl Iterator<Item = ((Realm, Namespace), usize)>, reclaim_active: bool) {
        let mut kept = BTreeMap::new();
        for (key, own) in held {
            if let Some(wait) = self.0.remove(&key) {
                if reclaim_active || own > 0 {
                    kept.insert(key, wait);
                }
            }
        }
        self.0 = kept;
    }
}

/// Whether memory pressure holds `graph` — the reclaim at work, or declared
/// indexes it let go of in the graph waiting to be rebuilt — as a settled
/// tick's persist judges it ([`persist_waits_for`]), with no bound. A start
/// under it writes its file at once all the same, holding what the warm
/// left, and owes a rewrite, which the maintenance thread writes once this
/// is false (the review of ledger L-2064): a start that waited for the
/// pressure to pass left, when killed meanwhile, no file the next start
/// adopts.
pub(crate) fn start_persist_waits(graph: &Graph) -> bool {
    engram_graph::build_budget::RECLAIM_ACTIVE.load(Acquire) || graph.declared_let_go() > 0
}

/// Lowers, when the memory reclaim's thread ends — a server stopped, or the
/// thread unwinding — the process-wide flags its wakes raise: builds told to
/// stop, the reclaim at work, the background work that builds held (the
/// review of ledger L-2091). The thread ended with them as its last wake
/// left them, and every build in the process after it — another server's, a
/// library's, a test's fixture — was told the server was short of memory.
pub(crate) struct FlagsLoweredAtExit;

impl Drop for FlagsLoweredAtExit {
    fn drop(&mut self) {
        engram_graph::build_budget::BUILD_STOP.store(false, Release);
        engram_graph::build_budget::RECLAIM_ACTIVE.store(false, Release);
        BACKGROUND_PAUSED.store(false, Release);
    }
}

/// The block caches whose room the governor publishes with each sample
/// ([`cache_room_bytes`]): each served database's paged store's, registered
/// by its memory reclaim ([`Reclaimer::new`]), held weakly, so a database
/// stopped drops out.
static CACHES: Mutex<Vec<Weak<engram_store::paged::BlockCache>>> = Mutex::new(Vec::new());

/// What the registered block caches will still take, in bytes, summed:
/// memory the process will hold that its memory does not show yet, which a
/// derived build is judged with (`MEMORY_CACHE_ROOM_MB`, ledger L-1975).
/// Each cache's is the room under its target as far as the blocks its
/// store's open segments hold that it does not hold yet go
/// ([`BlockCache::room_to_fill_bytes`](engram_store::paged::BlockCache::room_to_fill_bytes)):
/// a cache whose budget is more than its store's every block decoded never
/// fills, and the room past them, counted, declined every build for the life
/// of the process with memory nowhere near the ceiling. The governor reads
/// it just before it reads the process's memory, so what a cache fills
/// between the two is counted twice, the safe direction, and never not at
/// all.
pub(crate) fn cache_room_bytes() -> u64 {
    let mut caches = CACHES.lock().unwrap_or_else(|e| e.into_inner());
    caches.retain(|c| c.strong_count() > 0);
    caches
        .iter()
        .filter_map(Weak::upgrade)
        .map(|c| c.room_to_fill_bytes() as u64)
        .fold(0u64, u64::saturating_add)
}

/// `bytes` in whole MiB, rounded up: the room is never counted short.
pub(crate) fn mib_up(bytes: u64) -> u64 {
    bytes.div_ceil(MIB)
}

/// Register `cache` for the governor's samples, and count its room at
/// once, before the next sample: the boot's warm, which follows, is judged
/// with it. Only ever raised here; the governor's next sample sets it.
fn register_cache(cache: &Arc<engram_store::paged::BlockCache>) {
    CACHES.lock().unwrap_or_else(|e| e.into_inner()).push(Arc::downgrade(cache));
    MEMORY_CACHE_ROOM_MB.fetch_max(mib_up(cache_room_bytes()), Release);
}

/// The counter of what each rung of a graph let go of.
fn rung_counter(rung: ReclaimRung) -> &'static std::sync::atomic::AtomicU64 {
    match rung {
        ReclaimRung::UndeclaredIndexes => &counters::MEMORY_RECLAIMED_UNDECLARED_INDEX_BYTES,
        ReclaimRung::Columns => &counters::MEMORY_RECLAIMED_COLUMN_BYTES,
        ReclaimRung::Adjacency => &counters::MEMORY_RECLAIMED_ADJACENCY_BYTES,
        ReclaimRung::Memberships => &counters::MEMORY_RECLAIMED_MEMBERSHIP_BYTES,
        ReclaimRung::DeclaredIndexes => &counters::MEMORY_RECLAIMED_DECLARED_INDEX_BYTES,
    }
}

/// What a step's first tier let go of ([`Reclaimer::give_way_with`], ledger
/// L-2534), which its ladder counts and says with its own as one step.
#[derive(Debug, Default)]
struct GaveWay {
    /// The unread pass's take, by rung.
    by_unread: [u64; ReclaimRung::LADDER.len()],
    /// The structures the unread pass let go of.
    unread_structures: u64,
    /// What the unread pass left within its grace, and in how many
    /// structures.
    unread_in_grace: u64,
    unread_in_grace_structures: u64,
    /// The unread pass's take, summed.
    unread_total: u64,
    /// The workers' parsed statements.
    by_statements: u64,
    /// What the block cache's cut evicted, and of it what readers held.
    by_cache: u64,
    by_cache_held: u64,
    /// What the imported identities held.
    by_identities: u64,
    /// The index copies no seek held.
    by_copies: u64,
    /// What is still to take of the need.
    left: u64,
}

impl GaveWay {
    /// All it let go of.
    fn alone(&self) -> u64 {
        self.unread_total
            .saturating_add(self.by_statements)
            .saturating_add(self.by_cache)
            .saturating_add(self.by_identities)
            .saturating_add(self.by_copies)
    }
}

/// Which pass of a graph's rungs a take asks of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    /// The cold structures ([`Graph::reclaim`]).
    Cold,
    /// The warm structures, read on a period ([`Graph::reclaim_warm`],
    /// ledger L-2398).
    Warm,
    /// The HELD adjacency tables, read on a period under five times their
    /// rebuild time ([`Graph::reclaim_held`], unit B).
    Held,
    /// The hot structures of the hot tier's floor or more
    /// ([`Graph::reclaim_hot`]).
    Hot,
}

impl Reclaimer {
    /// A reclaim of `graphs`' derived structures, of the index copies
    /// `store` loaded that nothing holds, and of `cache`, the paged store's
    /// block cache, if there is one.
    pub(crate) fn new(
        graphs: crate::GraphCache,
        store: Store,
        cache: Option<Arc<engram_store::paged::BlockCache>>,
    ) -> Reclaimer {
        if let Some(c) = &cache {
            counters::MEMORY_CACHE_TARGET_MB.store(c.target_bytes() as u64 / MIB, Relaxed);
            // Before the boot's warm, which runs once this is started: its
            // builds are judged with the room the cache will take.
            register_cache(c);
        }
        Reclaimer {
            graphs,
            store,
            cache,
            beside: Beside::PROCESS,
            statements: None,
            statements_spent_at: None,
            wakes: 0,
            last_step: None,
            calm: 0,
            band_calm: 0,
            last_give_back: None,
            watched: Vec::new(),
            unshown: Unshown::default(),
            nothing_left: false,
            nothing_cold: false,
            descent: Descent::default(),
            recent: VecDeque::new(),
            recent_besides: VecDeque::new(),
            span_besides: VecDeque::new(),
            transients: VecDeque::new(),
            cache_held_before: 0,
            besides_before: None,
            last_stop: None,
            stopped_since_high: false,
            refusals_seen: 0,
            storms: Storms::default(),
            cut: None,
            pressed: false,
            refused: Vec::new(),
            refused_now: 0,
            refused_ids: BTreeSet::new(),
            spill_now: (0, 0),
            spill_since_ms: None,
            spill_sample: None,
            spill_given: 0,
            last_sample: None,
            handed_back: crate::handed_back::HandedBack::default(),
        }
    }

    /// The workers' parsed statements are its to let go of too: `cache` is
    /// one of the caches that share their budget, and answers for them all.
    pub(crate) fn with_statements(mut self, cache: Option<Arc<engram_cypher::StatementCache>>) -> Reclaimer {
        self.statements = cache;
        self
    }

    /// The parsed statements, where they may be asked for some now: not
    /// within [`RESTORE_QUIET`] of a step that took all there were. Under
    /// pressure that stays, what the workers send all the time would be let
    /// go of at every step and parsed again before the next, by each of them.
    /// While the 95% steps are in force they are asked all the same: a parse
    /// again is less than a statement stopped.
    fn statements_to_ask(&self) -> Option<&engram_cypher::StatementCache> {
        let due =
            self.pressed || self.statements_spent_at.is_none_or(|at| self.wakes.saturating_sub(at) >= RESTORE_QUIET);
        self.statements.as_deref().filter(|_| due)
    }

    /// Lets go of `need` bytes of the parsed statements, or of all none that
    /// runs holds: what went.
    fn let_go_of_statements(&mut self, need: u64) -> u64 {
        let Some(cache) = self.statements_to_ask() else {
            return 0;
        };
        // Where those asked hold what runs, and gave less for it, more are
        // asked: twice as much each time, until all were.
        let mut ask = usize::try_from(need).unwrap_or(usize::MAX);
        let mut went = 0u64;
        loop {
            went = went.saturating_add(cache.give_back(ask).1 as u64);
            if went >= need || ask >= cache.held_together().1 {
                break;
            }
            ask = ask.saturating_mul(2);
        }
        if went < need {
            self.statements_spent_at = Some(self.wakes);
        }
        counters::MEMORY_RECLAIMED_STATEMENT_CACHE_BYTES.fetch_add(went, Relaxed);
        went
    }

    /// One wake, a sample after the governor's: move the use epoch on, read
    /// the governor's last sample (the process is not read a second time),
    /// say the fall after each step watched, apply the 95% steps, take a
    /// reclaim step — at most one a second — while memory is at or past the
    /// low-water mark, stop a holder past the high-water mark when nothing
    /// cold is left, or, once memory has stayed at or under the restore line
    /// for five seconds with admission open, give one back each second it
    /// stays there. Settled over that line and under the reclaim's target,
    /// the block cache's target is still raised into the room under the
    /// target, and the declared indexes asked for under it (ledger L-2430).
    pub(crate) fn wake(&mut self) {
        self.wakes += 1;
        self.refused_ids.clear();
        // The reclaim's recency is counted in its wakes (ledger L-2055).
        engram_graph::advance_use_epoch();
        let (rss_mb, max_mb) = (MEMORY_RSS_MB.load(Relaxed), MEMORY_MAX_MB.load(Relaxed));
        if max_mb == 0 {
            return;
        }
        let (rss, ceiling) = (rss_mb.saturating_mul(MIB), max_mb.saturating_mul(MIB));
        self.watch(rss_mb);
        self.note_spill(rss);
        self.recent.push_back(rss);
        while self.recent.len() > 11 {
            self.recent.pop_front();
        }
        let cache_held = self.cache.as_ref().map_or(0, |c| c.resident_bytes() as u64);
        self.recent_besides.push_back(rss.saturating_sub(cache_held));
        while self.recent_besides.len() > 11 {
            self.recent_besides.pop_front();
        }
        let rebased = self.note_besides(rss, cache_held);
        self.note_besides_for_line(rss, cache_held, ceiling, rebased);
        counters::MEMORY_RESTORE_RESERVE_MB.store(restore_reserve(self.transient(), ceiling, rss) / MIB, Relaxed);
        self.storms.expire(self.wakes);
        let open = !engram_graph::interp::MEMORY_CEILING_REACHED.load(Relaxed)
            && !engram_graph::interp::MEMORY_NARROWED.load(Relaxed);
        let restored = at_or_under(rss, ceiling, MEMORY_RESTORE_PCT);
        if open && restored {
            self.calm += 1;
        } else {
            self.calm = 0;
        }
        if open && at_or_under(rss, ceiling, MEMORY_RECLAIM_TARGET_PCT) {
            self.band_calm += 1;
        } else {
            self.band_calm = 0;
        }
        if restored {
            self.descent.clear();
        }
        self.ask_for_freed(rss, ceiling, restored);
        if !at_or_above(rss, ceiling, MEMORY_HIGH_WATER_PCT) {
            self.stopped_since_high = false;
        }
        // Speculative builds wait while the reclaim is at work.
        let active = !restored && self.last_step.is_some_and(|at| self.wakes - at <= RECLAIM_ACTIVE_WAKES);
        engram_graph::build_budget::RECLAIM_ACTIVE.store(active, Release);
        let press = self.press(rss, ceiling);
        engram_graph::build_budget::BUILD_STOP.store(press.on, Release);
        BACKGROUND_PAUSED.store(press.on, Release);
        if press.began {
            counters::MEMORY_PRESS_ENTRIES.fetch_add(1, Relaxed);
            engram_observe::log_warn!(
                "[engram-server] {} memory at {} MiB of {} MiB, past {PRESS_PCT}% and rising: builds in flight stop, \
                 the background work that builds waits, and hot structures of 64 MiB or more are let go of",
                crate::unix_ms_tag(),
                rss / MIB,
                ceiling / MIB
            );
        }
        if at_or_above(rss, ceiling, MEMORY_LOW_WATER_PCT) {
            if self.last_step.is_none_or(|at| self.wakes - at >= RECLAIM_EVERY) {
                self.reclaim_past_the_line(rss, ceiling);
            }
            self.consider_stop(rss, ceiling);
        } else if self.calm >= RESTORE_AFTER && self.last_give_back.is_none_or(|at| self.wakes - at >= RECLAIM_EVERY) {
            self.last_give_back = Some(self.wakes);
            self.give_back(rss, ceiling);
        } else if self.last_give_back.is_none_or(|at| self.wakes - at >= RECLAIM_EVERY) {
            // Settled in the band: the declared indexes' restore and the
            // block cache's are each asked, and either is this second's.
            let asked = self.band_restore(rss, ceiling, open);
            let raised = self.band_raise(rss, ceiling, open);
            if asked || raised {
                self.last_give_back = Some(self.wakes);
            }
        }
    }

    /// What was freed and stands in the process's memory still, asked for once
    /// a second where memory is short, `restored` not holding or a let-go yet
    /// to show, and nobody works ([`crate::handed_back`]).
    fn ask_for_freed(&mut self, rss: u64, ceiling: u64, restored: bool) {
        let let_go = self.unshown.steps.iter().filter(|s| s.counting).map(|s| s.at_ms).max();
        let short = !restored || let_go.is_some();
        // Looked at only while it matters: it asks every statement's meter.
        let works = short && (self.beside.works)();
        let asks = self.wakes.is_multiple_of(RECLAIM_EVERY);
        let seen = crate::handed_back::Seen { short, works, let_go, rss, ceiling, asks };
        self.handed_back.wake(seen);
    }

    /// Read what a running spill and its pass's release will give back
    /// ([`spill_gauge`]), and push what spills and passes gave back since the
    /// last wake onto the chain of let-go the process's memory has yet to
    /// show, against the sample of the last wake whose gauge counted it
    /// (unit B). A give-back pushed is said.
    fn note_spill(&mut self, rss: u64) {
        let now_ms = crate::mono_ms();
        // Read as one: a byte is held or given back, never both.
        let reading = self.store.take_spill_reading();
        let gauge = spill_gauge(&reading, now_ms);
        let given = reading.given_back;
        let beside = self.beside;
        let now = || (rss, (beside.statements)(), (beside.builds)());
        if given > 0 {
            let (rss_at, statements_at, building_at) = self.spill_sample.unwrap_or_else(now);
            self.spill_given += 1;
            self.unshown.push_given("a spill and its pass", self.spill_given, now_ms, rss_at, given, statements_at, building_at);
            counters::MEMORY_SPILL_GIVEN_BACK_MB.fetch_add(given / MIB, Relaxed);
            engram_observe::log_line!(
                "[engram-server] {} memory reclaim: give-back #{}: a spill and its pass gave back {} MB, counted as \
                 pending until the process's memory shows it, from {} MiB; a spill and its pass still hold {} MB of \
                 resident segments and {} MB of the in-memory log",
                crate::unix_ms_tag(),
                self.spill_given,
                given / MIB,
                rss_at / MIB,
                gauge.0 / MIB,
                gauge.1 / MIB
            );
        }
        // What statements ending after a cache let go of what they held freed
        // since the last wake: pending until memory shows it, from that
        // wake's sample.
        let freed = (beside.freed)();
        if freed > 0 {
            let (rss_at, statements_at, building_at) = self.last_sample.unwrap_or_else(now);
            self.spill_given += 1;
            self.unshown.push_given(
                "statements ending after their let-go",
                self.spill_given,
                now_ms,
                rss_at,
                freed,
                statements_at,
                building_at,
            );
        }
        let held = gauge.0.saturating_add(gauge.1);
        let sample = now();
        if held > 0 {
            self.spill_since_ms.get_or_insert(now_ms);
            self.spill_sample = Some(sample);
        } else {
            self.spill_since_ms = None;
            self.spill_sample = None;
        }
        self.last_sample = Some(sample);
        counters::MEMORY_SPILL_PENDING_MB.store(held / MIB, Relaxed);
        self.spill_now = gauge;
    }

    /// What a running spill and its pass's release will give back, as
    /// pending at the sample `rss` of `ceiling`: all of it under the
    /// high-water mark, and at or past it only for [`SPILL_WATCHED_MS`] from
    /// when the gauge last turned to something.
    fn spill_pending(&self, rss: u64, ceiling: u64) -> u64 {
        self.spill_pending_at(rss, ceiling, crate::mono_ms())
    }

    /// [`Reclaimer::spill_pending`] at the process's monotonic `now_ms`.
    fn spill_pending_at(&self, rss: u64, ceiling: u64, now_ms: u64) -> u64 {
        let held = self.spill_now.0.saturating_add(self.spill_now.1);
        if at_or_above(rss, ceiling, MEMORY_HIGH_WATER_PCT)
            && self.spill_since_ms.is_none_or(|t| now_ms.saturating_sub(t) >= SPILL_WATCHED_MS)
        {
            return 0;
        }
        held
    }

    /// What is left of `need` once the built-in embedder gave its model back, of
    /// `gave` bytes. It counts as given for the next samples too, as what refused
    /// statements held does: memory that has not shown it yet is asked for no
    /// second time.
    fn less_the_model(&mut self, rss: u64, need: u64, gave: u64) -> u64 {
        if gave > 0 {
            self.refused.push((rss, gave, 0));
        }
        need.saturating_sub(gave)
    }

    /// A wake's reclaim at or past the reclaim line, `rss` held of `ceiling`,
    /// once a step is due: what is past the reclaim's target, less what
    /// earlier steps and refusals have yet to show fall, is reclaimed,
    /// statements first.
    fn reclaim_past_the_line(&mut self, rss: u64, ceiling: u64) {
        // The built-in embedder's model before anything else: a call that asks
        // for it reads it again within a second.
        let need = match self.need(rss, ceiling) {
            0 => 0,
            need => self.less_the_model(rss, need, crate::built_in::let_go()),
        };
        let spill = self.spill_pending(rss, ceiling);
        if spill > 0 {
            // What the spill held back of this step, wholly or in part: the
            // step asks for `need`, and would have asked for the more
            // without it.
            let without = need.saturating_add(spill).min(rss.saturating_sub(pct_of(ceiling, MEMORY_RECLAIM_TARGET_PCT)));
            counters::MEMORY_SPILL_HELD_BACK_STEPS.fetch_add(1, Relaxed);
            engram_observe::log_line!(
                "[engram-server] {} memory at {} MiB of {} MiB, past the reclaim line, with a spill under way: it and \
                 its pass hold {} MB of resident segments and {} MB of the in-memory log that they give back as they \
                 end, so the step asks for {} MB, not {} MB",
                crate::unix_ms_tag(),
                rss / MIB,
                ceiling / MIB,
                self.spill_now.0 / MIB,
                self.spill_now.1 / MIB,
                need / MIB,
                without / MIB
            );
        }
        if need > 0 {
            self.last_step = Some(self.wakes);
            LAST_STEP_MS.store(crate::mono_ms().max(1), Relaxed);
            self.refused_now = 0;
            // THE LINE'S FIVE MOVES (ledger L-2534). First the statements a
            // full pool's rule would refuse at a sizing: the pool full, the
            // largest excess first. Before the first tier moves, this move
            // and the next refuse only where the statements past their share
            // together hold all that is past the target (ledger L-2625): the
            // whole of it, never less what is pending, which a step right
            // after another leaves small enough for any of them to cover. A
            // refusal that cannot cover it leaves the first tier to give the
            // rest all the same, however little it freed: then the first
            // tier gives way first, and they are refused for what it leaves.
            let past = rss.saturating_sub(pct_of(ceiling, MEMORY_RECLAIM_TARGET_PCT));
            let (runaways, put_after) = self.refuse_runaways(rss, ceiling, need, past);
            let need = need.saturating_sub(runaways);
            if need == 0 {
                name_statements_in_flight(None, &self.refused_ids);
                return;
            }
            // Then the statements past their share, the largest excess
            // first, before the first tier — what costs a re-read and no
            // rebuild: the unread structures, the block cache's room, the
            // imported identities and the index copies no seek holds —
            // moves. For the whole need in a build without the test hooks,
            // which lends no room: the memory a cut of the cache frees comes
            // back late, so a statement borrowing past its share beside a
            // warm cache, where those past their share cover what is past the
            // target, is refused before the cache is cut, and the first
            // tier gives way only for what the refusals left. Where a test
            // lends the room, only for what the first tier cannot cover,
            // counted, not taken: a let-go that leaves a refusal due anyway
            // empties the cache for nothing (ledger L-2534's review). Asked
            // to cover what is past the target less what the move above
            // refused: the statements past their share are those it refused
            // from and the rest.
            let unread = self.unread_holdings();
            let parsed = self.statements_to_ask().map_or(0, |c| c.held_together().1 as u64);
            let first_tier = first_tier_holds(self.cache.as_deref(), &unread, &self.store).saturating_add(parsed);
            let short = if engram_graph::stmt_memory::lends_cache_room() { need.saturating_sub(first_tier) } else { need };
            let (first, also_after) = if short > 0 {
                self.refuse_statements_first(rss, ceiling, short, past.saturating_sub(runaways))
            } else {
                (0, None)
            };
            let put_after = also_after.or(put_after).filter(|_| runaways == 0 && first == 0);
            if let Some((statements, held)) = put_after {
                Self::say_put_after(rss, ceiling, past, statements, held);
            }
            let need = need.saturating_sub(first);
            if need == 0 {
                name_statements_in_flight(None, &self.refused_ids);
                return;
            }
            // Then the first tier gives way: the unread pass, the block cache
            // to its floor, the imported identities and the index copies no
            // seek holds.
            let gave = self.give_way_with(rss, need, &unread);
            // Then the statements past their share of the pool, the largest
            // excess first (ledger L-2055), for what is still past the
            // target; and the structures statements read only for what is
            // past it after them. With no cover: whatever they hold, the
            // first tier has given what it could.
            let refused = if gave.left > 0 { self.refuse_statements_first(rss, ceiling, gave.left, 0).0 } else { 0 };
            // What readers hold of the cache's cut is pending their end
            // (ledger L-2396): the refusals above were asked for it, the
            // structures are not.
            let left = gave.left.saturating_sub(refused).saturating_sub(gave.by_cache_held);
            if gave.alone() > 0 || left > 0 {
                self.ladder(rss, need, ceiling, gave, left);
            } else {
                // The line's refusals covered the need and no step is
                // taken: the statements left in flight are named all
                // the same (the re-review of ledger L-2056's N1).
                name_statements_in_flight(None, &self.refused_ids);
            }
        }
    }

    /// The restore of declared indexes once memory has settled between the
    /// restore line (70%) and the reclaim's target (75%) — there for five
    /// seconds with admission open, and not rising over the last second —
    /// with no step for thirty seconds (ledger L-2109): asked of the maintenance thread with its
    /// builds held under the target, so a rebuild never takes the process
    /// back to the reclaim line, and whether it was asked. Not while memory
    /// rises, nor before it has stayed in the band: a warm's or a
    /// statement's builds are still filling the room, and a restore beside
    /// them would build what they declined. The restore was asked only once
    /// memory had stayed at or under the restore line for five seconds, so a
    /// server that settled at its reclaim's target kept the cold declared
    /// indexes it let go of for as long as it stayed there, their seeks
    /// scanning; one a statement seeks is rebuilt at its first seek, under
    /// the high-water mark.
    fn band_restore(&self, rss: u64, ceiling: u64, open: bool) -> bool {
        let quiet = self.last_step.is_none_or(|at| self.wakes - at >= restore_quiet());
        if !open
            || !quiet
            || self.band_calm < RESTORE_AFTER
            || self.rising()
            || !at_or_under(rss, ceiling, MEMORY_RECLAIM_TARGET_PCT)
            || engram_graph::declared_let_go_pending() == 0
            || background_paused()
        {
            return false;
        }
        want_restore(MEMORY_RECLAIM_TARGET_PCT);
        true
    }

    /// The block cache's restore once memory has settled between the restore
    /// line (70%) and the reclaim's target (75%), there for five seconds with
    /// admission open (ledger L-2430): one raise into the room under the
    /// target, by the rules of any raise ([`Reclaimer::raise_the_cache`]), and
    /// whether it raised. The raise waited for memory to fall under the
    /// restore line, and a server that settled over it kept a cut cache for
    /// as long as it stayed there: on a loaded server a step cut the target from
    /// 12,929 to 10,298 MB, what it let go of left the process about 600 MB
    /// lower and still over the line, and no raise came for 33 minutes while
    /// the cache missed at six times its rate. The room is measured to the
    /// target less the reserve, so it says by itself how far a raise may go;
    /// between the lines it is small or nothing.
    fn band_raise(&mut self, rss: u64, ceiling: u64, open: bool) -> bool {
        if !open || self.band_calm < RESTORE_AFTER || !at_or_under(rss, ceiling, MEMORY_RECLAIM_TARGET_PCT) {
            return false;
        }
        self.raise_the_cache(rss, ceiling, true)
    }

    /// Whether memory rose over the last second.
    fn rising(&self) -> bool {
        match (self.recent.front(), self.recent.back()) {
            (Some(first), Some(last)) => last > first,
            _ => false,
        }
    }

    /// Whether memory besides the block cache rose over the last second.
    fn besides_cache_rising(&self) -> bool {
        match (self.recent_besides.front(), self.recent_besides.back()) {
            (Some(first), Some(last)) => last > first,
            _ => false,
        }
    }

    /// Note the memory besides the block cache at this wake, `rss` less
    /// `cache_held`, and its rise from the least it held over the ten seconds
    /// before, into this minute's largest (ledger L-2390). The cache's own
    /// filling is no rise, so a restore never reserves room for itself; what
    /// statements, results and builds grow into, metered or not, is. Where
    /// what the cache holds fell by [`TRANSIENT_REBASE_BYTES`] or more since
    /// the last wake (a cut, a compaction's segment let go of), the rises are
    /// measured afresh from this sample: the process's memory follows the
    /// cache down only as its pages go back, and that lag is no rise.
    /// Whether what the cache holds fell by [`TRANSIENT_REBASE_BYTES`] or
    /// more since the last wake.
    fn note_besides(&mut self, rss: u64, cache_held: u64) -> bool {
        let rebased = self.cache_held_before.saturating_sub(cache_held) >= TRANSIENT_REBASE_BYTES;
        if rebased {
            self.span_besides.clear();
        }
        self.cache_held_before = cache_held;
        self.note_transient(rss.saturating_sub(cache_held));
        rebased
    }

    /// Note, for the memory line, the memory besides the block cache at this
    /// wake ([`BesidesSinceLine`]): `rss` less what the cache holds and less
    /// what the reclaim let go of that memory does not show fallen yet
    /// ([`Reclaimer::pending`]). Right after a cut the process still holds the
    /// cut's pages, so the plain difference stood above the rest of memory by
    /// up to the cut; at the crossing itself nothing is pending and the
    /// reading is exact. A wake at which the cache fell (`rebased`) is no
    /// rise.
    fn note_besides_for_line(&mut self, rss: u64, cache_held: u64, ceiling: u64, rebased: bool) {
        let besides = rss.saturating_sub(cache_held).saturating_sub(self.pending(rss, ceiling));
        BESIDES_SINCE_LINE.note(besides, self.besides_before.filter(|_| !rebased));
        self.besides_before = Some(besides);
    }

    /// [`Reclaimer::note_besides`]'s record: `besides` into the ten seconds'
    /// window, and its rise from the window's least into this minute's
    /// largest, ten minutes kept.
    fn note_transient(&mut self, besides: u64) {
        self.span_besides.push_back(besides);
        while self.span_besides.len() > TRANSIENT_SPAN_WAKES + 1 {
            self.span_besides.pop_front();
        }
        let least = self.span_besides.iter().copied().min().unwrap_or(besides);
        if self.transients.is_empty() || self.wakes.is_multiple_of(MINUTE) {
            self.transients.push_back(0);
            while self.transients.len() > TRANSIENT_MINUTES {
                self.transients.pop_front();
            }
        }
        if let Some(newest) = self.transients.back_mut() {
            *newest = (*newest).max(besides.saturating_sub(least));
        }
    }

    /// The largest rise of the memory besides the block cache within ten
    /// seconds over the last ten minutes ([`Reclaimer::note_transient`]).
    fn transient(&self) -> u64 {
        self.transients.iter().copied().max().unwrap_or(0)
    }

    /// Whether memory fell by 1% of `ceiling` or more over the last second.
    fn falling(&self, ceiling: u64) -> bool {
        match (self.recent.front(), self.recent.back()) {
            (Some(first), Some(last)) => first.saturating_sub(*last) >= of_ceiling(ceiling, 100),
            _ => false,
        }
    }

    /// The 95% steps at a sample of `rss` against `ceiling`: in force once
    /// memory is past 95% and rose over the last second, until it is back
    /// under the high-water mark.
    pub(crate) fn press(&mut self, rss: u64, ceiling: u64) -> Press {
        let began = !self.pressed && at_or_above(rss, ceiling, PRESS_PCT) && self.rising();
        if began {
            self.pressed = true;
        } else if self.pressed && !at_or_above(rss, ceiling, MEMORY_HIGH_WATER_PCT) {
            self.pressed = false;
        }
        Press { on: self.pressed, began }
    }

    /// What a step due at the sample `rss` of `ceiling` asks for: what is
    /// past the reclaim's target, less what earlier steps and refusals have
    /// yet to show fall.
    fn need(&self, rss: u64, ceiling: u64) -> u64 {
        let target = pct_of(ceiling, MEMORY_RECLAIM_TARGET_PCT);
        rss.saturating_sub(target).saturating_sub(self.pending(rss, ceiling))
    }

    /// What earlier steps let go of, with nothing else holding it, and what
    /// the statements refused at the line held, that the sample `rss` does
    /// not show as fallen yet: memory freed that the process has not given
    /// back to the platform, or not yet. A step that asked again of it
    /// would take it twice. A refusal counts for three seconds. A step's
    /// let-go counts until its chain's fall shows it, for at most
    /// [`PENDING_MS`] ([`Unshown`], ledger L-2396): what a step evicts from
    /// the block cache while a statement reads it leaves memory when the
    /// statement ends. At or past the high-water mark a step's let-go counts
    /// for the three seconds its fall is watched, and no longer: there a
    /// let-go a reader holds off must not let memory climb into the
    /// refusals.
    fn pending(&self, rss: u64, ceiling: u64) -> u64 {
        let refused = self
            .refused
            .iter()
            .map(|(rss_at, held, _)| held.saturating_sub(rss_at.saturating_sub(rss)))
            .fold(0u64, u64::saturating_add);
        let refused = refused.saturating_add(self.spill_pending(rss, ceiling));
        if at_or_above(rss, ceiling, MEMORY_HIGH_WATER_PCT) {
            return self
                .watched
                .iter()
                .map(|w| w.alone.saturating_sub(w.rss_at.saturating_sub(rss)))
                .fold(refused, u64::saturating_add);
        }
        refused.saturating_add(self.unshown.pending())
    }

    /// The reclaim line's first move (ledger L-2534): refuse the statements a
    /// full pool's rule would refuse at a sizing, while what the pool holds
    /// is past the whole pool, and for `need` at most, the largest excess
    /// over its share of the pool a refusal is ranked by first
    /// (`engram_graph::stmt_memory::refuse_pool_full_excess`), before the
    /// block cache gives way. A build without the test hooks lends
    /// statements none of the cache's room, and its whole pool is the pool a
    /// refusal is ranked by. Where a test lends the room, the whole pool
    /// counts it, what a statement borrowing within the pool is lent is the
    /// cache's, and a statement past the pool is lent nothing; bounded by the
    /// need and ranked so, the line's refusals are those the pool without
    /// the room would make at these figures, in its order (ledger L-2534's
    /// review). What they held, counted as pending as the line's other
    /// refusals are ([`Reclaimer::note_refused`]). Said once a step, and each
    /// statement named by its connection. None unless the statements past
    /// their share hold `cover` together (ledger L-2625): their bytes, and
    /// where none was refused for want of it, how many they were and what
    /// they held.
    fn refuse_runaways(&mut self, rss: u64, ceiling: u64, need: u64, cover: u64) -> (u64, Option<(usize, u64)>) {
        let moved = engram_graph::stmt_memory::refuse_pool_full_excess_if_they_cover(need, cover);
        let refused = moved.refused;
        let bytes = self.note_refused(rss, &refused);
        if bytes == 0 {
            return (0, moved.short);
        }
        engram_observe::log_warn!(
            "[engram-server] {} memory at {} MiB of {} MiB, past the reclaim line: refused {} statement(s) holding \
             {} MB, the largest excesses over their shares, the statement pool of {} MB full, before the block \
             cache gave way, for the {} MB past the target",
            crate::unix_ms_tag(),
            rss / MIB,
            ceiling / MIB,
            refused.len(),
            bytes / MIB,
            engram_graph::stmt_memory::STATEMENT_POOL.load(Relaxed) / MIB,
            need / MIB
        );
        Self::name_refused(&refused);
        (bytes, None)
    }

    /// Note the statements the line refused, `refused` with what each held:
    /// their holder ids, beside any refused earlier in the wake, so the
    /// statements named in flight leave them out; what they held, added to
    /// what this wake refused (`refused_now`), and counted as pending for
    /// three seconds as a step's let-go is, so the next step does not ask
    /// again of memory the process has yet to show fall. Their bytes.
    fn note_refused(&mut self, rss: u64, refused: &[(engram_graph::stmt_memory::NamedHolder, u64)]) -> u64 {
        if refused.is_empty() {
            return 0;
        }
        self.refused_ids.extend(refused.iter().map(|(h, _)| h.look.id));
        let bytes = refused.iter().map(|(_, held)| *held).fold(0u64, u64::saturating_add);
        self.refused.push((rss, bytes, 0));
        self.refused_now = self.refused_now.saturating_add(bytes);
        bytes
    }

    /// Name each statement the line refused by its connection.
    fn name_refused(refused: &[(engram_graph::stmt_memory::NamedHolder, u64)]) {
        let now = crate::unix_ms();
        for (holder, held) in refused {
            if let Some(line) = crate::refused_statement_line(holder, *held, now) {
                engram_bolt::log_statement(&line);
            }
        }
    }

    /// The reclaim line's move before the first tier (the block cache's
    /// room, the unread structures, the imported identities and the index
    /// copies no seek holds, [`first_tier_holds`]) gives way, and for what is
    /// left after it (ledger L-2055, its place ledger L-2534's): refuse the
    /// running statements holding more than their share of the pool a
    /// refusal is ranked by, the pool without the cache's room, the largest
    /// excess over its share first, until what they hold covers `need`
    /// (`engram_graph::stmt_memory::refuse_past_their_share`), before any
    /// structure statements read is let go of. Before the first tier, `need`
    /// is all that is past the target in a build without the test hooks,
    /// which lends statements none of the cache's room, and only what the
    /// first tier cannot cover where a test lends the room. What they held,
    /// counted as pending ([`Reclaimer::note_refused`]). Said once a step,
    /// and each statement named by its connection. Before the first tier,
    /// none unless the statements past their share hold `cover` together,
    /// all that is past the target less what the line's first move refused
    /// (ledger L-2625); after it, `cover` is 0. Their bytes, and where none
    /// was refused for want of the cover, how many they were and what they
    /// held.
    ///
    /// The ladder let go of the structures that keep statements' memory small
    /// before it touched the statements whose working memory raised the
    /// pressure: on a loaded server (build 1032, 16:45Z) six steps took undeclared
    /// indexes, adjacency and the block cache to its floor, and only then did
    /// a statement's own bound refuse the sweep holding 3,243 MB against a
    /// share of 819 MB. A statement within its share of the pool without the
    /// cache's room is not refused here: the cache and the structures give
    /// way to it, and the high-water mark's
    /// stop is what ends it. Refused by its part of the room under the target
    /// instead, every statement over the share floor was refused at 80% of
    /// the ceiling once the structures alone held the target, the cache still
    /// above its floor, and a refusal ends an explicit transaction (the
    /// post-RC 3o review). Refused first whatever they held, a statement
    /// holding a small part of what was past the target was refused with the
    /// pool nearly empty, and the cache gave the rest all the same: its
    /// client lost its answer to spare the cache a small part of its cut
    /// (ledger L-2625).
    fn refuse_statements_first(
        &mut self,
        rss: u64,
        ceiling: u64,
        need: u64,
        cover: u64,
    ) -> (u64, Option<(usize, u64)>) {
        let moved = engram_graph::stmt_memory::refuse_past_their_share_if_they_cover(need, cover);
        let refused = moved.refused;
        let bytes = self.note_refused(rss, &refused);
        if bytes == 0 {
            return (0, moved.short);
        }
        engram_observe::log_warn!(
            "[engram-server] {} memory at {} MiB of {} MiB, past the reclaim line: refused {} statement(s) holding \
             {} MB, each holding more than its share of the statement pool of {} MB, before letting go of any \
             structure statements read for the {} MB past the target",
            crate::unix_ms_tag(),
            rss / MIB,
            ceiling / MIB,
            refused.len(),
            bytes / MIB,
            engram_graph::stmt_memory::STATEMENT_POOL.load(Relaxed) / MIB,
            need / MIB
        );
        Self::name_refused(&refused);
        (bytes, None)
    }

    /// Say that the line refused no statement before the first tier gave
    /// way, `statements` past their share holding `held` together, less than
    /// the `past` bytes past the target (ledger L-2625), and count the step.
    fn say_put_after(rss: u64, ceiling: u64, past: u64, statements: usize, held: u64) {
        counters::MEMORY_LINE_BORROWERS_SHORT_STEPS.fetch_add(1, Relaxed);
        engram_observe::log_line!(
            "[engram-server] {} memory at {} MiB of {} MiB, past the reclaim line: the {} statement(s) past their \
             share of the statement pool hold {} MB together, less than the {} MB past the target, so none is \
             refused before the block cache and the rest that costs no rebuild give way; they are refused only for \
             what those leave",
            crate::unix_ms_tag(),
            rss / MIB,
            ceiling / MIB,
            statements,
            held / MIB,
            past / MIB
        );
    }

    /// Note the sample `rss_mb` against each step watched, and say, once
    /// thirty samples have followed a step, how far the process's memory
    /// fell after it: what an operator needs to tell memory let go of from
    /// memory given back to the platform, and what the pause rule reads.
    fn watch(&mut self, rss_mb: u64) {
        let rss = rss_mb.saturating_mul(MIB);
        // A refusal's memory counted pending for three seconds, as a step's.
        for r in &mut self.refused {
            r.2 += 1;
        }
        self.refused.retain(|r| r.2 < OBSERVE_SAMPLES);
        for w in &mut self.watched {
            w.samples += 1;
            w.lowest = w.lowest.min(rss);
        }
        let statements_now = (self.beside.statements)();
        let building_now = (self.beside.builds)();
        let mut falls: Vec<(u64, bool)> = Vec::new();
        self.watched.retain(|w| {
            if w.samples < OBSERVE_SAMPLES {
                return true;
            }
            let grew = statements_now.saturating_sub(w.statements_at);
            let built = i128::from(building_now) - i128::from(w.building_at);
            let fall = fall_permille(
                w.rss_at,
                w.lowest,
                w.alone,
                (w.statements_at, statements_now),
                (w.building_at, building_now),
            )
            .filter(|_| !w.overlapped);
            let said = match fall {
                Some(permille) => format!("a fall of {permille}\u{2030}"),
                None if w.overlapped => "no fall taken: another step's window overlaps it".to_string(),
                None => "no fall taken: a build or the statements ending in its window let go of more than it did"
                    .to_string(),
            };
            engram_observe::log_line!(
                "[engram-server] {} memory reclaim step #{}: over the 3 s after it, the process's memory went from {} \
                 to {} MiB (lowest {} MiB), against {} MB the step let go of that nothing else held; statements grew \
                 {} MB and builds {} MB meanwhile, {said}{}",
                crate::unix_ms_tag(),
                w.number,
                w.rss_at / MIB,
                rss / MIB,
                w.lowest / MIB,
                w.alone / MIB,
                grew / MIB,
                built / i128::from(MIB),
                if w.probe { " (a probe)" } else { "" }
            );
            if let Some(permille) = fall {
                falls.push((permille, w.probe));
            }
            false
        });
        for (permille, probe) in falls {
            self.descent.note_fall(permille, probe);
        }
        // How long each step's let-go took to show, or that it had not in
        // a minute (ledger L-2396), by the clock.
        let now_ms = crate::mono_ms();
        for (s, shown) in self.unshown.note(now_ms, rss, statements_now, building_now) {
            let elapsed = now_ms.saturating_sub(s.at_ms);
            let grew = (i128::from(statements_now) - i128::from(s.statements_at)) / i128::from(MIB);
            let built = (i128::from(building_now) - i128::from(s.building_at)) / i128::from(MIB);
            let after = format!("{}.{} s after it ({} wakes)", elapsed / 1000, elapsed % 1000 / 100, s.samples);
            let when = if shown { format!("showed {after}") } else { format!("had not shown {after}") };
            if let Some(what) = s.given {
                engram_observe::log_line!(
                    "[engram-server] {} memory reclaim: give-back #{}: the {} MB {what} gave back {when}: the process's \
                     memory went from {} to {} MiB, statements grew {grew} MB and builds {built} MB meanwhile{}",
                    crate::unix_ms_tag(),
                    s.number,
                    s.alone / MIB,
                    s.rss_at / MIB,
                    rss / MIB,
                    if s.overlapped { "; a step was taken meanwhile" } else { "" }
                );
                continue;
            }
            engram_observe::log_line!(
                "[engram-server] {} memory reclaim step #{}: the {} MB it let go of that nothing else held {when}: the \
                 process's memory went from {} to {} MiB, statements grew {grew} MB and builds {built} MB meanwhile{}",
                crate::unix_ms_tag(),
                s.number,
                s.alone / MIB,
                s.rss_at / MIB,
                rss / MIB,
                if s.overlapped { "; another step was taken meanwhile" } else { "" }
            );
        }
    }

    /// The graphs held, each with its realm and what it may give back.
    fn holdings(&self) -> Vec<(Weak<Graph>, Realm, Reclaimable)> {
        // Held weakly, and each graph held only while it is asked
        // (L-1064): a graph let go of meanwhile is skipped.
        let listed: Vec<Weak<Graph>> = self.graphs.lock().unwrap_or_else(|e| e.into_inner()).listed();
        listed
            .into_iter()
            .filter_map(|w| {
                let g = w.upgrade()?;
                let r = (g.realm(), g.reclaimable());
                drop(g);
                Some((w, r.0, r.1))
            })
            .collect()
    }

    /// The graphs held, each with its realm and what the unread pass may
    /// take of it ([`Graph::unread_reclaimable`]): a walk of each graph's
    /// adjacency tables and label memberships alone, each graph held only
    /// while it is asked, as [`Reclaimer::holdings`] holds them.
    fn unread_holdings(&self) -> Vec<(Weak<Graph>, Realm, UnreadReclaimable)> {
        let listed: Vec<Weak<Graph>> = self.graphs.lock().unwrap_or_else(|e| e.into_inner()).listed();
        listed
            .into_iter()
            .filter_map(|w| {
                let g = w.upgrade()?;
                let r = (g.realm(), g.unread_reclaimable());
                drop(g);
                Some((w, r.0, r.1))
            })
            .collect()
    }

    /// Whether a step takes the hot tier: past the high-water mark once a
    /// holder has been stopped and memory still does not fall, while
    /// statements are refused for want of the pool with nothing cold left,
    /// or under the 95% steps.
    ///
    /// Refused for want of the pool by their own share's bound, not by this
    /// reclaim's own refusals at its line (the post-RC 3o review): counted
    /// together, a wake whose line refused some statements, the cache at its
    /// floor and nothing cold left, made the last tier due at 80% of the
    /// ceiling, and it let go of cold declared indexes while the statements
    /// left held what was still past the target.
    fn hot_tier_due(&self, rss: u64, ceiling: u64, nothing_cold: bool) -> bool {
        let refused_for_the_pool = share_refusals() != self.refusals_seen;
        self.pressed
            || (at_or_above(rss, ceiling, MEMORY_HIGH_WATER_PCT) && self.stopped_since_high && !self.falling(ceiling))
            || (refused_for_the_pool && nothing_cold)
    }

    /// One reclaim step: take `need` bytes of what the engine holds for
    /// speed: first each open graph's adjacency tables and label
    /// memberships built for no statement and sought by none since, past
    /// their grace (the unread pass, [`Graph::reclaim_unread`]), then the
    /// block cache, then the index copies the store loaded
    /// that nothing holds, every tenant's, then each open graph's cold
    /// structures, rung by rung as far as the descent goes — every rung but
    /// the declared indexes' — then its warm structures, read on a period
    /// (ledger L-2398), rung by rung as far, then its HELD adjacency tables,
    /// read on a period under five times their rebuild time (unit B), as far
    /// as the descent goes, the
    /// declared indexes' cold ones
    /// once statements could not cover what is left, a probe of the next
    /// rung when a paused descent is due one, and the last tier when it is
    /// due: the cold declared indexes, then the hot structures; each rung's
    /// take split fairly across
    /// the realms and their graphs. Counted, said, the largest statements in
    /// flight named beside it, and its fall watched. The step at the line
    /// with no statement past its share between its tiers: what gives way
    /// first ([`Reclaimer::give_way_with`]), then the ladder
    /// ([`Reclaimer::ladder`]). The tests' step: the line itself refuses
    /// between the two ([`Reclaimer::reclaim_past_the_line`]).
    #[cfg(test)]
    fn step(&mut self, rss: u64, need: u64, ceiling: u64) {
        let gave = self.give_way(rss, need);
        let left = gave.left.saturating_sub(gave.by_cache_held);
        self.ladder(rss, need, ceiling, gave, left);
    }

    /// [`Reclaimer::give_way_with`], the graphs' unread holdings read here:
    /// the tests' first tier.
    #[cfg(test)]
    fn give_way(&mut self, rss: u64, need: u64) -> GaveWay {
        let unread = if need > 0 { self.unread_holdings() } else { Vec::new() };
        self.give_way_with(rss, need, &unread)
    }

    /// A step's first tier (ledger L-2534): what costs a re-read and no
    /// rebuild, taken for `need` bytes — the adjacency tables and label
    /// memberships built for no statement and sought by none since (the
    /// unread pass, taken from `unread`, the graphs' unread holdings as the
    /// step read them), the block cache to its floor, the imported
    /// identities, and the index copies the store loaded that no seek holds.
    /// At the reclaim line it comes after the refusals of what it could not
    /// cover ([`Reclaimer::reclaim_past_the_line`], whose count of it is
    /// [`first_tier_holds`]): where it can cover the need, no statement within
    /// the pool is refused before it gives way; and before any refusal where
    /// the statements past their share cannot cover what is past the target
    /// (ledger L-2625). The statement pool counts the cache's room
    /// ([`statement_cache_room_bytes`]).
    fn give_way_with(&mut self, rss: u64, need: u64, unread: &[(Weak<Graph>, Realm, UnreadReclaimable)]) -> GaveWay {
        let mut left = need;
        // THE UNREAD PASS, before the block cache's cut: the adjacency
        // tables and label memberships built for no statement — by the warm
        // at boot, a compaction's fold, the build thread with no reader
        // asking — that no statement has sought since, once past their
        // grace, the largest first. They save no reader any time, while every
        // statement reads through the cache; kept, the cache was cut to its
        // floor before any of them went, and a cold one went only rung by
        // rung after it. Not bounded by the descent, which weighs what a
        // let-go costs readers: these cost none. What is unread within its
        // grace is left, and said.
        let mut by_unread = [0u64; ReclaimRung::LADDER.len()];
        let (mut unread_structures, mut unread_in_grace, mut unread_in_grace_structures) = (0u64, 0u64, 0u64);
        if left > 0 {
            for (_, _, u) in unread {
                unread_in_grace = unread_in_grace.saturating_add(u.in_grace);
                unread_in_grace_structures = unread_in_grace_structures.saturating_add(u.in_grace_structures);
            }
            for (i, rung) in ReclaimRung::LADDER.iter().enumerate() {
                if left == 0 {
                    break;
                }
                if !matches!(rung, ReclaimRung::Columns | ReclaimRung::Adjacency | ReclaimRung::Memberships) {
                    continue;
                }
                let got = take_unread(unread, *rung, left);
                by_unread[i] = got.alone;
                unread_structures = unread_structures.saturating_add(got.structures);
                rung_counter(*rung).fetch_add(got.alone, Relaxed);
                left = left.saturating_sub(got.alone);
            }
        }
        let unread_total = by_unread.iter().fold(0u64, |a, b| a.saturating_add(*b));
        if unread_total > 0 {
            counters::MEMORY_RECLAIMED_UNREAD_BYTES.fetch_add(unread_total, Relaxed);
        }
        // The parsed statements next: one that went is parsed again the next
        // time it is sent, and nothing is read for it.
        let by_statements = if left > 0 { self.let_go_of_statements(left) } else { 0 };
        left = left.saturating_sub(by_statements);
        let (mut by_cache, mut by_cache_held) = (0u64, 0u64);
        // No cut, and no cut remembered, where what went before covered the
        // need.
        if let Some(c) = self.cache.as_ref().filter(|_| left > 0) {
            let (resident, target, floor) = (c.resident_bytes() as u64, c.target_bytes() as u64, c.floor_bytes() as u64);
            // From what it holds, not from its target: a cache not yet full
            // lowered by its target's room would give back nothing. Lowered
            // by the need, read and stored under the cache's cut lock (ledger
            // L-2534's review): a statement's sizing or a build that cut it
            // since the read above is cut from, never put back.
            if resident.min(target) > floor {
                let (evicted, _) = c.lower_target_by_own(usize::try_from(left).unwrap_or(usize::MAX));
                (by_cache, by_cache_held) = (evicted.bytes as u64, evicted.held as u64);
                counters::MEMORY_CACHE_TARGET_MB.store(c.target_bytes() as u64 / MIB, Relaxed);
                // Blocks a reader holds left the cache and not the process:
                // they cover nothing of the need now (ledger L-2534's
                // review). The line's refusals after the first tier are
                // asked for them; the ladder is not, and they stay pending
                // their readers' end as a step's let-go does (ledger
                // L-2396), so no structure goes for memory readers give back.
                left = left.saturating_sub(by_cache.saturating_sub(by_cache_held));
                // What the restore may not climb back past while the memory
                // that forced the cut is still held.
                self.cut = Some(Cut {
                    target: c.target_bytes() as u64,
                    besides: rss.saturating_sub(resident),
                });
            }
        }
        counters::MEMORY_RECLAIMED_CACHE_BYTES.fetch_add(by_cache, Relaxed);
        counters::MEMORY_RECLAIMED_CACHE_HELD_BYTES.fetch_add(by_cache_held, Relaxed);
        // The imported-identity resolver cache (ledger L-2362), held for
        // speed alone and process-wide: each node's identity is read from
        // its row again at its next read. Before any graph's structures,
        // whose loss costs scans.
        let by_identities = if left > 0 { engram_graph::let_go_of_cached_identities() } else { 0 };
        left = left.saturating_sub(by_identities);
        let mut by_copies = 0;
        if left > 0 {
            // The undeclared rung's first part, and the store's: the index
            // copies it loaded from every graph's sidecars that nothing
            // holds. They serve no seek, so they go before anything a seek
            // reads, and a graph's own look finds only its own: those of a
            // tenant not opened since the boot, or of one let go of past the
            // cap of graphs held, fell under no rung (ledger L-1976's
            // review). Taken before the graphs are asked, so what each
            // graph says it holds is what is left.
            by_copies = take_unheld_copies(&self.store, left);
            rung_counter(ReclaimRung::UndeclaredIndexes).fetch_add(by_copies, Relaxed);
            left = left.saturating_sub(by_copies);
        }
        GaveWay {
            by_unread,
            unread_structures,
            unread_in_grace,
            unread_in_grace_structures,
            unread_total,
            by_statements,
            by_cache,
            by_cache_held,
            by_identities,
            by_copies,
            left,
        }
    }

    /// A step's ladder, after what gave way first (`gave`) and the
    /// statements past their share refused at the line, `left` bytes still
    /// to take of the `need` the step was asked for: each open graph's cold
    /// structures, rung by rung as far as the descent goes, its warm and its
    /// held, the declared indexes once statements could not cover what is
    /// left, a probe, and the last tier when it is due. Counted, said with
    /// what gave way first as one step, the largest statements in flight
    /// named beside it, and its fall watched.
    fn ladder(&mut self, rss: u64, need: u64, ceiling: u64, gave: GaveWay, left: u64) {
        let GaveWay {
            by_unread,
            unread_structures,
            unread_in_grace,
            unread_in_grace_structures,
            unread_total,
            by_statements,
            by_cache,
            by_cache_held,
            by_identities,
            by_copies,
            left: _,
        } = gave;
        let mut left = left;
        // The unread pass's take counted at its rungs, so every total and
        // rung figure holds it, and the copies' at the undeclared rung's.
        let mut by_rung = by_unread;
        by_rung[0] = by_rung[0].saturating_add(by_copies);
        let mut by_warm = [0u64; ReclaimRung::LADDER.len()];
        let mut by_held = 0u64;
        let mut by_hot = 0u64;
        // What the hot tier took of the adjacency rung: with the warm and the
        // held, the step's line splits the rung by tier (unit B).
        let mut hot_adjacency = 0u64;
        let adjacency = ReclaimRung::LADDER.iter().position(|r| *r == ReclaimRung::Adjacency).unwrap_or(2);
        let mut probed = false;
        // Parsed statements are something cold where they came to a megabyte:
        // the few parsed again since the last step are no reason to wait with
        // a stop, nor is any while the 95% steps are in force.
        let parsed = if self.pressed || by_statements < MIB { 0 } else { by_statements };
        let mut cold = by_cache.saturating_add(by_copies).saturating_add(unread_total).saturating_add(parsed);
        if left > 0 {
            let held = self.holdings();
            let deepest = self.descent.deepest();
            // What statements, held results and open transactions hold now,
            // less what this wake refused, which is going: whether stopping
            // them could cover what is still past the target.
            let statements = (self.beside.statements)().saturating_sub(self.refused_now);
            let declared = ReclaimRung::LADDER.len() - 1;
            let within = |i: usize| deepest.is_some_and(|d| i <= d);
            // THE COLD PASS: every rung but the declared indexes', as far as
            // the descent goes.
            for (i, rung) in ReclaimRung::LADDER.iter().enumerate().take(declared) {
                if left == 0 || !within(i) {
                    break;
                }
                let freed = take_from(&held, *rung, left, Pass::Cold);
                if freed > 0 {
                    self.descent.reached(i);
                }
                by_rung[i] = by_rung[i].saturating_add(freed);
                rung_counter(*rung).fetch_add(freed, Relaxed);
                cold = cold.saturating_add(freed);
                left = left.saturating_sub(freed);
            }
            // THE WARM PASS (ledger L-2398): what is read on a period, idle
            // past the hot window but under one and a half times its period,
            // once the cold rungs have not covered what is past the target,
            // rung by rung as far: the cold pass passed it over, so a column
            // read every minute is not let go of while cold adjacency waits
            // behind it. Taken before the declared indexes and before any
            // statement is refused or stopped, and counted as cold: what
            // went is no reason to stop a statement. A warm structure under
            // the hot tier's floor goes here as any other: warm is not hot.
            for (i, rung) in ReclaimRung::LADDER.iter().enumerate().take(declared) {
                if left == 0 || !within(i) {
                    break;
                }
                let freed = take_from(&held, *rung, left, Pass::Warm);
                if freed > 0 {
                    self.descent.reached(i);
                }
                by_rung[i] = by_rung[i].saturating_add(freed);
                by_warm[i] = by_warm[i].saturating_add(freed);
                rung_counter(*rung).fetch_add(freed, Relaxed);
                cold = cold.saturating_add(freed);
                left = left.saturating_sub(freed);
            }
            // THE HELD RUNG (unit B): the adjacency tables read on a period
            // under five times their rebuild time, which the cold and warm
            // passes passed over, the largest period over rebuild time first.
            // After every warm structure, and before the declared indexes'
            // rule after statements, any stop of a statement and the hot
            // tier: a table let go of costs its readers its rebuild walking
            // node rows, which is less than a client's statement stopped. As
            // far as the descent goes, as the warm pass: a paused descent
            // keeps them, and a stop then is counted
            // (`MEMORY_STOPPED_WITH_HELD_KEPT`). Counted as cold, so a step
            // that let go of one holds off a stop. Refusing statements past
            // their share still comes first, at the line.
            if left > 0 && within(adjacency) {
                let freed = take_from(&held, ReclaimRung::Adjacency, left, Pass::Held);
                if freed > 0 {
                    self.descent.reached(adjacency);
                }
                by_rung[adjacency] = by_rung[adjacency].saturating_add(freed);
                by_held = by_held.saturating_add(freed);
                rung_counter(ReclaimRung::Adjacency).fetch_add(freed, Relaxed);
                cold = cold.saturating_add(freed);
                left = left.saturating_sub(freed);
            }
            if by_held > 0 {
                counters::MEMORY_RECLAIMED_HELD_BYTES.fetch_add(by_held, Relaxed);
            }
            // DECLARED INDEXES GO AFTER STATEMENTS (ledger L-2055): the cold
            // ones here only once what statements hold could not cover what
            // is still past the target — the structures hold the memory, not
            // statements, as on a restart that adopted them (L-2024) — and
            // otherwise in the last tier below, once statements have been
            // stopped.
            if left > 0 && within(declared) && statements < left {
                let freed = take_from(&held, ReclaimRung::DeclaredIndexes, left, Pass::Cold);
                if freed > 0 {
                    self.descent.reached(declared);
                }
                by_rung[declared] = by_rung[declared].saturating_add(freed);
                rung_counter(ReclaimRung::DeclaredIndexes).fetch_add(freed, Relaxed);
                cold = cold.saturating_add(freed);
                left = left.saturating_sub(freed);
            }
            let warm: u64 = by_warm.iter().fold(0u64, |a, b| a.saturating_add(*b));
            if warm > 0 {
                counters::MEMORY_RECLAIMED_WARM_BYTES.fetch_add(warm, Relaxed);
            }
            // A paused descent's probe: one step of the next rung, at most
            // 256 MiB, every ten seconds past 85%.
            if left > 0 && self.descent.probe_due(self.wakes, rss, ceiling) {
                let next = self.descent.reached.map_or(0, |r| r + 1);
                // The declared rung only as the ladder takes it: once what
                // statements hold could not cover what is past the target.
                if let Some(rung) = ReclaimRung::LADDER
                    .get(next)
                    .filter(|r| **r != ReclaimRung::DeclaredIndexes || statements < left)
                {
                    self.descent.last_probe = Some(self.wakes);
                    probed = true;
                    counters::MEMORY_RECLAIM_PROBES.fetch_add(1, Relaxed);
                    let freed = take_from(&held, *rung, left.min(PROBE_BYTES), Pass::Cold);
                    if freed > 0 {
                        self.descent.reached(next);
                    }
                    by_rung[next] = by_rung[next].saturating_add(freed);
                    rung_counter(*rung).fetch_add(freed, Relaxed);
                    cold = cold.saturating_add(freed);
                    left = left.saturating_sub(freed);
                }
            }
            if left > 0 && self.hot_tier_due(rss, ceiling, cold == 0) {
                // THE LAST TIER, after statements (ledger L-2055): first the
                // declared indexes no statement has sought within the hot
                // window — a seek of one let go of rebuilds it at its first
                // seek, under the high-water mark (`build_budget::reserve_hot`)
                // — then the hot structures of the tier's floor or more, and
                // a hot declared index only under the 95% steps, where the
                // process itself is at stake: let go of, its seeks turn into
                // label scans that cost more than it freed.
                //
                // The cold declared indexes here too only once what
                // statements hold could not cover what is past the target, as
                // the ladder takes them (the post-RC 3o review), but for the
                // 95% steps: the stops take the statements past the
                // high-water mark, and the indexes' seeks would scan.
                let i = ReclaimRung::LADDER.len() - 1;
                if statements < left || self.pressed {
                    let freed = take_from(&held, ReclaimRung::DeclaredIndexes, left, Pass::Cold);
                    by_rung[i] = by_rung[i].saturating_add(freed);
                    rung_counter(ReclaimRung::DeclaredIndexes).fetch_add(freed, Relaxed);
                    left = left.saturating_sub(freed);
                }
                for (i, rung) in ReclaimRung::LADDER.iter().enumerate() {
                    if left == 0 {
                        break;
                    }
                    if *rung == ReclaimRung::DeclaredIndexes && !self.pressed {
                        continue;
                    }
                    let freed = take_from(&held, *rung, left, Pass::Hot);
                    by_rung[i] = by_rung[i].saturating_add(freed);
                    rung_counter(*rung).fetch_add(freed, Relaxed);
                    by_hot = by_hot.saturating_add(freed);
                    if i == adjacency {
                        hot_adjacency = hot_adjacency.saturating_add(freed);
                    }
                    left = left.saturating_sub(freed);
                }
                if by_hot > 0 {
                    counters::MEMORY_RECLAIMED_HOT_BYTES.fetch_add(by_hot, Relaxed);
                }
            }
        }
        self.refusals_seen = share_refusals();
        self.refused_now = 0;
        self.nothing_cold = cold == 0 || self.descent.paused();
        // All that went, not `need` less what is left: a structure goes
        // whole, so a step lets go of up to one structure past its need, and
        // counted short, the next step would ask again of what the platform
        // has yet to show fall (`pending`).
        let beside = by_cache.saturating_add(by_identities).saturating_add(by_statements);
        let alone = by_rung.iter().fold(beside, |a, b| a.saturating_add(*b));
        let number = counters::MEMORY_RECLAIM_STEPS.fetch_add(1, Relaxed) + 1;
        if alone == 0 {
            // Nothing left to let go of: said once in a run of such steps.
            if !self.nothing_left {
                engram_observe::log_warn!(
                    "[engram-server] {} memory at {} MiB of {} MiB, past the low-water mark, and nothing the engine \
                     holds for speed is left to give back (step #{number}){}",
                    crate::unix_ms_tag(),
                    rss / MIB,
                    ceiling / MIB,
                    if self.descent.paused() { "; the descent is paused" } else { "" }
                );
            }
            self.nothing_left = true;
            // Its statements named all the same, every step (the re-review
            // of ledger L-2056's N1): a dry step is a wave's worst, the cache
            // at its floor and the ladder empty, and its holders went unnamed
            // unless a memory line's own sample was past the line.
            name_statements_in_flight(Some(number), &self.refused_ids);
            return;
        }
        self.nothing_left = false;
        let mb = |b: u64| b / MIB;
        let warm: Vec<String> = ReclaimRung::LADDER
            .iter()
            .zip(by_warm)
            .filter(|(_, b)| *b > 0)
            .map(|(rung, b)| format!("{} {} MB", rung.named(), mb(b)))
            .collect();
        // Of what the cache evicted, what readers held (ledger L-2396): it
        // leaves memory when they end.
        let held = if by_cache > 0 {
            format!(", {} MB of it held by readers", mb(by_cache_held))
        } else {
            String::new()
        };
        let cache = self.cache.as_ref().map_or(String::new(), |c| {
            format!(" (target now {} of {} MB{held})", mb(c.target_bytes() as u64), mb(c.budget_bytes() as u64))
        });
        engram_observe::log_line!(
            "[engram-server] {} memory reclaim step #{number} at {} MiB of {} MiB: let go of {} MB for the {} MB past \
             the reclaim target — block cache {} MB{cache}, imported identities {} MB, undeclared indexes {} MB, \
             property columns {} MB, adjacency tables {} MB, label memberships {} MB, declared indexes {} MB{}{}{}{}{}{}",
            crate::unix_ms_tag(),
            mb(rss),
            mb(ceiling),
            mb(alone),
            mb(need),
            mb(by_cache),
            mb(by_identities),
            mb(by_rung[0]),
            mb(by_rung[1]),
            mb(by_rung[2]),
            mb(by_rung[3]),
            mb(by_rung[4]),
            // The unread pass, before the cache's cut: what it took, and
            // what it left within its grace, so a cut beside unread
            // structures reads as the rule.
            if unread_total > 0 || unread_in_grace > 0 {
                let memberships = ReclaimRung::LADDER.iter().position(|r| *r == ReclaimRung::Memberships).unwrap_or(3);
                format!(
                    "; before the cache, built for no statement and read by none since: adjacency tables {} MB, label \
                     memberships {} MB, {} structures; left within their grace {} MB in {}",
                    mb(by_unread[adjacency]),
                    mb(by_unread[memberships]),
                    unread_structures,
                    mb(unread_in_grace),
                    unread_in_grace_structures
                )
            } else {
                String::new()
            },
            if warm.is_empty() { String::new() } else { format!("; of it warm, read on a period: {}", warm.join(", ")) },
            if by_rung[adjacency] > 0 {
                // By tier (unit B): the unread pass's, the cold pass and a
                // probe's, the warm pass's, the held rung's, and the hot
                // tier's.
                let warm = by_warm[adjacency];
                let unread = by_unread[adjacency];
                let cold = by_rung[adjacency]
                    .saturating_sub(unread)
                    .saturating_sub(warm)
                    .saturating_sub(by_held)
                    .saturating_sub(hot_adjacency);
                format!(
                    "; adjacency tables by tier: unread {} MB, cold {} MB, warm {} MB, held (read on a period under {} \
                     times their rebuild time) {} MB, hot {} MB",
                    mb(unread),
                    mb(cold),
                    mb(warm),
                    engram_graph::HELD_WITHIN_REBUILDS,
                    mb(by_held),
                    mb(hot_adjacency)
                )
            } else {
                String::new()
            },
            if by_hot > 0 { format!("; {} MB of it hot", mb(by_hot)) } else { String::new() },
            if by_statements > 0 { format!("; statement caches {} MB", mb(by_statements)) } else { String::new() },
            if probed { "; a probe of a paused descent" } else { "" }
        );
        engram_graph::stmt_memory::RECLAIMED_BYTES.fetch_add(alone, Relaxed);
        name_statements_in_flight(Some(number), &self.refused_ids);
        // A step inside another's window: each shares the other's fall.
        let overlapped = !self.watched.is_empty();
        for w in &mut self.watched {
            w.overlapped = true;
        }
        let (statements_at, building_at) = ((self.beside.statements)(), (self.beside.builds)());
        self.watched.push(Watched {
            number,
            rss_at: rss,
            alone,
            samples: 0,
            lowest: rss,
            statements_at,
            building_at,
            overlapped,
            probe: probed,
        });
        // Pending until memory shows what it let go of (ledger L-2396).
        self.unshown.push(number, crate::mono_ms(), rss, alone, statements_at, building_at);
    }

    /// Past the high-water mark, with nothing cold left to give back or the
    /// descent paused, and memory not falling by 1% of the ceiling over the
    /// last second: stop the largest holder of the realm holding most, of a
    /// megabyte past the floor ([`pick_victim`]), once the last one stopped
    /// has let its memory go or a second has passed. At 97% any holder,
    /// without waiting; at 98% and rising, every statement running.
    fn consider_stop(&mut self, rss: u64, ceiling: u64) {
        if !at_or_above(rss, ceiling, MEMORY_HIGH_WATER_PCT) {
            return;
        }
        let any = at_or_above(rss, ceiling, STOP_ANY_PCT);
        if !any && (self.falling(ceiling) || !(self.nothing_cold || self.descent.paused())) {
            return;
        }
        if at_or_above(rss, ceiling, STOP_ALL_PCT) && self.rising() {
            let stopped = engram_graph::stmt_memory::stop_running();
            let n = stopped.len() as u64;
            let bytes = stopped.iter().map(|(_, held)| *held).fold(0u64, u64::saturating_add);
            if n > 0 {
                self.stopped_since_high = true;
                counters::MEMORY_STOPPED_EVERY_STATEMENT.fetch_add(1, Relaxed);
                self.note_stop_with_held_kept();
                engram_observe::log_warn!(
                    "[engram-server] {} memory at {} MiB of {} MiB, past {STOP_ALL_PCT}% and rising: stopped every \
                     statement running that nothing of had taken effect, {n} of them holding {} MB, and dropped the \
                     results held for their clients",
                    crate::unix_ms_tag(),
                    rss / MIB,
                    ceiling / MIB,
                    bytes / MIB
                );
                // Each holder it stopped, by its connection, and a statement or
                // a result by the statement's shape (ledger L-2072).
                let now = crate::unix_ms();
                for (holder, held) in &stopped {
                    if let Some(line) = crate::stopped_statement_line(holder, *held, now) {
                        engram_bolt::log_statement(&line);
                    }
                }
            }
            return;
        }
        if !any {
            if let Some((id, at)) = self.last_stop {
                let waited = self.wakes - at;
                if waited < STOP_WAIT && (waited < 1 || engram_graph::stmt_memory::held_still(id)) {
                    return;
                }
            }
        }
        let floor = if any { 1 } else { of_ceiling(ceiling, STOP_FLOOR_BP).max(STOP_FLOOR_BYTES) };
        let Some(victim) = pick_victim(&engram_graph::stmt_memory::holders(), floor) else {
            return;
        };
        // Its name read before the stop, while it is surely a holder.
        let name = engram_graph::stmt_memory::name_of(victim.id);
        let Some(held) = engram_graph::stmt_memory::stop(victim.id) else {
            return;
        };
        self.last_stop = Some((victim.id, self.wakes));
        self.stopped_since_high = true;
        self.note_stop_with_held_kept();
        let stormed = self.storms.note_stop(victim.realm, victim.storm_key, self.wakes);
        let n = engram_graph::stmt_memory::MEMORY_STOPS.load(Relaxed);
        // The operator's line: the realm, what was stopped and its figure,
        // and its kind's key, for the process's first twenty stops and every
        // hundredth after.
        if n <= 20 || n.is_multiple_of(100) {
            engram_observe::log_warn!(
                "[engram-server] {} memory at {} MiB of {} MiB: stopped {} (#{n}) holding {} MB in realm {}, the \
                 realm holding most, to relieve the server's memory{}{}",
                crate::unix_ms_tag(),
                rss / MIB,
                ceiling / MIB,
                holder_noun(victim.kind),
                held / MIB,
                victim.realm,
                if victim.storm_key != 0 { format!(" (kind {:016x})", victim.storm_key) } else { String::new() },
                if stormed { "; its kind was stopped three times in a minute and is refused in its realm for ten seconds" } else { "" }
            );
        }
        // And at EVERY stop, a line naming what it took by the connection
        // whose it was — a statement and a result by the statement's shape
        // too, never its text (ledger L-2072). Under the count above, a stop
        // named its statement for the process's first twenty stops alone,
        // and a loaded server, which rides wave after wave, passes twenty in its
        // first wave. One stop a wake at most, so one line a wake at most.
        let holder = engram_graph::stmt_memory::NamedHolder { look: victim, name };
        if let Some(line) = crate::stopped_statement_line(&holder, held, crate::unix_ms()) {
            engram_bolt::log_statement(&line);
        }
    }

    /// A stop just taken while HELD adjacency tables were kept (unit B):
    /// counted, as the held rung comes before any stop but for a descent
    /// paused short of the adjacency rung, and for the 97% and 98% stops,
    /// which take a statement without asking the ladder first. Read only at
    /// a stop, which comes at most once a wake.
    fn note_stop_with_held_kept(&self) {
        let kept = self
            .holdings()
            .iter()
            .map(|(_, _, r)| r.held_at(ReclaimRung::Adjacency))
            .fold(0u64, u64::saturating_add);
        if kept > 0 {
            counters::MEMORY_STOPPED_WITH_HELD_KEPT.fetch_add(1, Relaxed);
            engram_observe::log_line!(
                "[engram-server] {} memory reclaim: a statement was stopped while {} MB of held adjacency tables \
                 were kept{}",
                crate::unix_ms_tag(),
                kept / MIB,
                if self.descent.paused() { " (the descent is paused)" } else { "" }
            );
        }
    }

    /// Give a step back once the pressure has gone, with memory at or under
    /// the restore line: the declared indexes let
    /// go of asked of the maintenance thread, which rebuilds them under the
    /// build budget — only while some are pending (ledger L-2011) — and the
    /// block cache's target raised by a 64th of its budget, no further than
    /// leaves the process at the reclaim target once the cache has filled to
    /// it — what the process holds now, with the room the cache has still to
    /// fill and what the builds in flight reserved counted, as a build counts
    /// them — and never past the last cut while the memory that forced it is
    /// still held ([`restore_ceiling`]). None at all within thirty seconds
    /// of a reclaim step, or while statements and results hold a tenth of
    /// the ceiling: the restore has hysteresis against the reclaim, so the
    /// cache does not climb back into the room the reclaim just made
    /// (ledger L-2055's second cycle).
    fn give_back(&mut self, rss: u64, ceiling: u64) {
        let active = self.last_step.is_some_and(|at| self.wakes - at < RECLAIM_ACTIVE_WAKES);
        // The declared indexes' restore is asked only once the reclaim no
        // longer counts as active, and never past the refusal line (ledger
        // L-2085).
        if !active
            && engram_graph::declared_let_go_pending() > 0
            && !background_paused()
            && !at_or_above(rss, ceiling, MEMORY_HIGH_WATER_PCT)
        {
            want_restore(MEMORY_LOW_WATER_PCT);
        }
        let _ = self.raise_the_cache(rss, ceiling, false);
    }

    /// One raise of the block cache's target, by a 64th of its budget and no
    /// further than its room ([`restore_room`]) and the last cut allow
    /// ([`restore_ceiling`]), and whether it raised: [`Reclaimer::give_back`]'s
    /// under the restore line, and [`Reclaimer::band_raise`]'s between it and
    /// the reclaim's target (`in_band`), which leaves one grain of its room
    /// ([`BAND_RAISE_GRAIN`]) and every declared index pending its rebuild the
    /// room it held, sought or not. None within thirty seconds of a reclaim step,
    /// while memory besides the cache rises, or while statements and results
    /// hold a tenth of the ceiling; each of those is counted as held.
    fn raise_the_cache(&mut self, rss: u64, ceiling: u64, in_band: bool) -> bool {
        let quiet = self.last_step.is_none_or(|at| self.wakes - at >= restore_quiet());
        let Some(c) = self.cache.clone() else {
            return false;
        };
        let (target, budget) = (c.target_bytes() as u64, c.budget_bytes() as u64);
        if target >= budget {
            self.cut = None;
            return false;
        }
        if !quiet {
            counters::MEMORY_CACHE_RESTORES_HELD.fetch_add(1, Relaxed);
            return false;
        }
        // Nor while memory besides the cache rose over the last second
        // (ledger L-2085): the cache climbs no faster than the rest of memory
        // stays flat, so it does not take the room an unmetered statement or
        // build is growing into — on a loaded server its target went from 2,176 to
        // 5,248 MB within 30 s of a reclaim wave while unattributed memory
        // grew from 6,100 to 13,034. The cache's own filling is no rise.
        if self.besides_cache_rising() {
            counters::MEMORY_CACHE_RESTORES_HELD.fetch_add(1, Relaxed);
            return false;
        }
        if (self.beside.statements)() >= of_ceiling(ceiling, RESTORE_STATEMENTS_BP) {
            counters::MEMORY_CACHE_RESTORES_HELD.fetch_add(1, Relaxed);
            return false;
        }
        // Nor while statements hold room the cache lent them at their sizings
        // (ledger L-2534): a raise takes that room back first, and the next
        // sizing would cut the cache again for it.
        if (self.beside.borrowed)() > 0 {
            counters::MEMORY_CACHE_RESTORES_HELD.fetch_add(1, Relaxed);
            return false;
        }
        let unfilled = c.room_to_fill_bytes() as u64;
        let building = (self.beside.landing)();
        // Nor the room of the declared indexes the reclaim let go of that
        // statements have sought since (batch 3p, E1): memory the process
        // holds again as soon as their rebuild fits. Counted in, the cache
        // climbed back into it, the rebuild filled the rest, and the next
        // step shed the indexes again. And the adjacency tables' alike
        // (ledger L-2133): each step on a loaded server shed 500 to 1,100 MB of
        // adjacency and declared indexes the next statements rebuilt. And
        // the undeclared indexes' (ledger L-2155): after a step that let go
        // of 511 MB of partition-wide indexes the replay's writer went on
        // seeking, the restore raised the cache's target from 5,299 to 8,191
        // MB within about four minutes, and the next steps shed adjacency
        // tables again.
        // In the band every declared index pending counts, sought or not:
        // the maintenance thread rebuilds them held under the same target,
        // so they have the room first (ledger L-2430).
        let sought = (self.beside.awaited)(in_band);
        // Nor the room the largest rise of the memory besides the cache within
        // ten seconds, over the last ten minutes, took past the band between
        // the reclaim's target and its line (ledger L-2390): the cache filled
        // to the target, a rise like it seen again crosses the line, and the
        // step it takes lets go of the cache and the derived structures the
        // next statements rebuild ([`restore_reserve`]).
        // In the band the reserve is kept wherever memory stands, and one
        // grain of the room is left ([`band_reserve`], `BAND_RAISE_GRAIN`).
        let reserve = if in_band {
            band_reserve(self.transient(), ceiling)
        } else {
            restore_reserve(self.transient(), ceiling, rss)
        };
        let (room_besides_the_reserve, room) = restore_room(ceiling, rss, unfilled, building, sought, reserve);
        let room = if in_band { room.saturating_sub(BAND_RAISE_GRAIN) } else { room };
        let allowed = restore_ceiling(self.cut, budget, rss, c.resident_bytes() as u64);
        let raise = (budget / restore_step_divisor()).min(room).min(allowed.saturating_sub(target));
        if raise == 0 {
            // Held by the cut's memory, or by the reserve where it alone took
            // the room left: a restore that found no room for another reason
            // is not the reserve's (the library session's review).
            if allowed <= target || (room == 0 && room_besides_the_reserve > 0) {
                counters::MEMORY_CACHE_RESTORES_HELD.fetch_add(1, Relaxed);
            }
            return false;
        }
        // By the raise from where the target stands under the cache's cut
        // lock, not to the target read above plus it (ledger L-2534): a
        // statement's sizing may have cut the cache since, and the cut stands.
        let _ = c.raise_target_bytes(
            usize::try_from(raise).unwrap_or(usize::MAX),
            usize::try_from(allowed).unwrap_or(usize::MAX),
        );
        if allowed >= budget && c.target_bytes() as u64 >= budget {
            self.cut = None;
        }
        // The room given counted at once, not at the next sample: a restore
        // the maintenance thread starts now is judged with it. Only what the
        // raise adds to the room the cache can fill: none, when its store's
        // blocks would not fill the lower target.
        let added = (c.room_to_fill_bytes() as u64).saturating_sub(unfilled);
        MEMORY_CACHE_ROOM_MB.fetch_add(mib_up(added), Release);
        counters::MEMORY_CACHE_TARGET_MB.store(c.target_bytes() as u64 / MIB, Relaxed);
        counters::MEMORY_CACHE_TARGET_RESTORES.fetch_add(1, Relaxed);
        if in_band {
            counters::MEMORY_CACHE_TARGET_RESTORES_IN_BAND.fetch_add(1, Relaxed);
        }
        let kept = if reserve > 0 {
            format!(
                ", keeping {} MB free past the reclaim's target for the largest rise of memory besides the cache \
                 in the last ten minutes",
                mib_up(reserve)
            )
        } else {
            String::new()
        };
        let stood = if in_band {
            "between the restore line and the reclaim's target for 5 s or more, with room under the target"
        } else {
            "at or under the restore line for 5 s or more"
        };
        engram_observe::log_line!(
            "[engram-server] {} memory at {} MiB of {} MiB, {stood}: the block cache's target raised to {} of {} \
             MB{kept}",
            crate::unix_ms_tag(),
            rss / MIB,
            ceiling / MIB,
            c.target_bytes() as u64 / MIB,
            budget / MIB
        );
        true
    }
}

/// The asks of a split, made one after another: each share less what the
/// asks before it let go of past theirs. A structure goes whole, so an ask
/// lets go of up to one structure more than it asked, and a need split
/// across 10,000 tenants holding level gives each a share of a byte or so:
/// every share rounded up to a whole structure cost every tenant one for a
/// need of a few kilobytes (ledger L-1976's second review). Carried forward,
/// what one ask let go of past its share is taken off the shares asked
/// after it, so the asks together let go of what the split needs and less
/// than one structure more — and each tenant gives its share to within one
/// structure. What an ask falls short by is not carried: the step's next
/// rung asks for it.
#[derive(Debug, Default)]
struct Carry {
    /// What the asks so far let go of past their shares that no share has
    /// been lessened by yet.
    excess: u64,
}

impl Carry {
    /// What to ask for a share of `share` bytes: 0 when the asks before it
    /// let go of it already.
    fn ask(&mut self, share: u64) -> u64 {
        let spared = self.excess.min(share);
        self.excess -= spared;
        share - spared
    }

    /// Note that an ask of `asked` bytes let go of `got`.
    fn got(&mut self, asked: u64, got: u64) {
        self.excess = self.excess.saturating_add(got.saturating_sub(asked));
    }
}

/// The places of `held`, those holding most first, ties in place order:
/// the order [`water_fill`] levels them in, and so the order a split asks
/// them in, so what one ask lets go of past its share spares those holding
/// less.
fn most_first(held: &[u64]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..held.len()).collect();
    order.sort_by(|a, b| held[*b].cmp(&held[*a]).then(a.cmp(b)));
    order
}

/// Take up to `want` bytes at `rung`, of `pass`, from `held`'s graphs:
/// split across their realms by [`plan_takes`]'s water-fill, and within a
/// realm across its graphs the same way, each asked in turn, those holding
/// most first, with a [`Carry`]: the step lets go of less than one structure
/// past `want`. The bytes nothing else held that went.
///
/// At the columns' rung the projections kept of the algorithms go first: they
/// are kept beside the graphs, those of views of the past among them, and are
/// split across the realms where they are kept
/// (`engram_graph::algo::reclaim_kept_projections`).
fn take_from(held: &[(Weak<Graph>, Realm, Reclaimable)], rung: ReclaimRung, want: u64, pass: Pass) -> u64 {
    let projections = match (rung, pass) {
        (ReclaimRung::Columns, Pass::Cold) => engram_graph::algo::reclaim_kept_projections(want).alone,
        (ReclaimRung::Columns, Pass::Warm) => engram_graph::algo::reclaim_warm_kept_projections(want).alone,
        (ReclaimRung::Columns, Pass::Hot) => engram_graph::algo::reclaim_hot_kept_projections(want).alone,
        _ => 0,
    };
    projections.saturating_add(take_from_graphs(held, rung, want.saturating_sub(projections), pass))
}

/// [`take_from`], of what the graphs themselves hold.
fn take_from_graphs(held: &[(Weak<Graph>, Realm, Reclaimable)], rung: ReclaimRung, want: u64, pass: Pass) -> u64 {
    let at = |r: &Reclaimable| match pass {
        Pass::Cold => r.at(rung),
        Pass::Warm => r.warm_at(rung),
        Pass::Held => r.held_at(rung),
        Pass::Hot => r.hot_at(rung),
    };
    split_take(held, &at, want, &|graph: &Graph, ask: u64| match pass {
        Pass::Cold => graph.reclaim(rung, ask),
        Pass::Warm => graph.reclaim_warm(rung, ask),
        Pass::Held => graph.reclaim_held(rung, ask),
        Pass::Hot => graph.reclaim_hot(rung, ask),
    })
    .alone
}

/// [`take_from`] for the unread pass ([`Graph::reclaim_unread`]): up to
/// `want` bytes of the structures built for no statement and sought by none
/// since, past their grace, at `rung`, split across realms and graphs as
/// every pass is. The bytes nothing else held that went, and how many
/// structures.
fn take_unread(held: &[(Weak<Graph>, Realm, UnreadReclaimable)], rung: ReclaimRung, want: u64) -> Reclaimed {
    split_take(held, &|r: &UnreadReclaimable| r.at(rung), want, &|graph: &Graph, ask: u64| {
        graph.reclaim_unread(rung, ask)
    })
}

/// Take up to `want` bytes from `held`'s graphs, each of which holds `at`
/// of what `ask_of` lets go of: split across their realms by
/// [`plan_takes`]'s water-fill, and within a realm across its graphs the
/// same way, each asked in turn, those holding most first, with a
/// [`Carry`]. What went, summed: the bytes, those nothing else held, and
/// the structures.
fn split_take<R>(
    held: &[(Weak<Graph>, Realm, R)],
    at: &dyn Fn(&R) -> u64,
    want: u64,
    ask_of: &dyn Fn(&Graph, u64) -> Reclaimed,
) -> Reclaimed {
    let mut realms: BTreeMap<Realm, Vec<usize>> = BTreeMap::new();
    for (i, (_, realm, r)) in held.iter().enumerate() {
        if at(r) > 0 {
            realms.entry(*realm).or_default().push(i);
        }
    }
    let realms: Vec<Vec<usize>> = realms.into_values().collect();
    let sums: Vec<u64> = realms
        .iter()
        .map(|graphs| graphs.iter().map(|i| at(&held[*i].2)).fold(0u64, u64::saturating_add))
        .collect();
    let takes = water_fill(&sums, want);
    let mut carry = Carry::default();
    let mut freed = Reclaimed::default();
    for r in most_first(&sums) {
        if takes[r] == 0 {
            continue;
        }
        let graphs = &realms[r];
        let holds: Vec<u64> = graphs.iter().map(|i| at(&held[*i].2)).collect();
        let shares = water_fill(&holds, takes[r]);
        for g in most_first(&holds) {
            let ask = carry.ask(shares[g]);
            if ask == 0 {
                continue;
            }
            let got = held[graphs[g]].0.upgrade().map_or_else(Reclaimed::default, |graph| ask_of(&graph, ask));
            carry.got(ask, got.alone);
            freed.freed = freed.freed.saturating_add(got.freed);
            freed.alone = freed.alone.saturating_add(got.alone);
            freed.structures = freed.structures.saturating_add(got.structures);
        }
    }
    freed
}

/// One index copy a store loaded from a graph's sidecar that nothing holds
/// ([`Store::persisted_unheld_copies`]): its realm, its namespace, its label
/// (or `engram_store::PARTITION_WIDE`), its property, and its bytes.
pub(crate) type UnheldCopy = (Realm, Namespace, u32, u32, u64);

/// Which of `copies`, the index copies a store loaded from its graphs'
/// sidecars that nothing holds, go for `want` bytes, every graph's whether
/// or not it is open. Split across the realms by [`plan_takes`]'s
/// water-fill, and within a realm across its graphs the same way, as every
/// rung is; each graph's share is met by whole copies — the smallest that
/// covers what is left of it, or else its largest and on, so few copies go
/// and little past the share — and asked with a [`Carry`]. So the copies
/// picked hold at least `want` and less than one copy more, or are every
/// copy when they hold less together, and each tenant gives up its share to
/// within one copy, those holding most first. A copy under the small floor
/// (`engram_graph::RECLAIM_SMALL_FLOOR`) frees next to nothing and costs a
/// build in its place, and is never picked (ledger L-2055). O(copies log
/// copies): one sort of every tenant's copies, at 10,000 tenants as at one
/// (owner item 48).
pub(crate) fn plan_unheld_takes(copies: &[UnheldCopy], want: u64) -> Vec<UnheldCopy> {
    let floor = engram_graph::RECLAIM_SMALL_FLOOR.load(Relaxed).max(1);
    // Each realm's graphs, each graph's copies, as places in `copies`.
    let mut realms: BTreeMap<Realm, BTreeMap<Namespace, Vec<usize>>> = BTreeMap::new();
    for (i, (realm, ns, _, _, bytes)) in copies.iter().enumerate() {
        if *bytes >= floor {
            realms.entry(*realm).or_default().entry(*ns).or_default().push(i);
        }
    }
    let realms: Vec<Vec<Vec<usize>>> = realms.into_values().map(|graphs| graphs.into_values().collect()).collect();
    let held = |of: &[usize]| of.iter().map(|i| copies[*i].4).fold(0u64, u64::saturating_add);
    let sums: Vec<u64> = realms
        .iter()
        .map(|graphs| graphs.iter().map(|g| held(g)).fold(0u64, u64::saturating_add))
        .collect();
    let takes = water_fill(&sums, want);
    let mut carry = Carry::default();
    let mut out = Vec::new();
    for r in most_first(&sums) {
        if takes[r] == 0 {
            continue;
        }
        let holds: Vec<u64> = realms[r].iter().map(|g| held(g)).collect();
        let shares = water_fill(&holds, takes[r]);
        for g in most_first(&holds) {
            let ask = carry.ask(shares[g]);
            if ask == 0 {
                continue;
            }
            let got = pick_copies(copies, &realms[r][g], ask, &mut out);
            carry.got(ask, got);
        }
    }
    out
}

/// Pick of one graph's copies `of` (places in `copies`) whole copies that
/// hold at least `ask` bytes, or all of them when they hold less: the
/// smallest that covers what is left of the ask, or else the largest, and
/// on. Pushed onto `out`; the bytes they hold.
fn pick_copies(copies: &[UnheldCopy], of: &[usize], ask: u64, out: &mut Vec<UnheldCopy>) -> u64 {
    let mut left: Vec<usize> = of.to_vec();
    left.sort_by_key(|i| (copies[*i].4, *i));
    let mut got = 0u64;
    while got < ask {
        let short = ask - got;
        let covers = left.partition_point(|i| copies[*i].4 < short);
        let picked = if covers < left.len() { Some(left.remove(covers)) } else { left.pop() };
        let Some(i) = picked else {
            break;
        };
        got = got.saturating_add(copies[i].4);
        out.push(copies[i]);
    }
    got
}

/// Let go of up to `want` bytes of the index copies `store` loaded from its
/// graphs' sidecars that nothing holds, every graph's whether or not it is
/// open, as [`plan_unheld_takes`] picks them: the bytes that went, at least
/// `want` and less than one copy more while they hold more than it. One read
/// of the store's map, a plan in a sort, and one swap of the map that lets
/// every copy picked go ([`Store::forget_persisted_unheld_in`]): the map is
/// copied once a step, not once for each graph the plan names, which at
/// 10,000 tenants was seconds of work on this thread (ledger L-1976's second
/// review). The files stay, for the next open; a graph opened later builds
/// what it seeks.
fn take_unheld_copies(store: &Store, want: u64) -> u64 {
    let copies = store.persisted_unheld_copies();
    if copies.is_empty() {
        return 0;
    }
    let picked: Vec<(Realm, Namespace, u32, u32)> = plan_unheld_takes(&copies, want)
        .into_iter()
        .map(|(realm, ns, label, token, _)| (realm, ns, label, token))
        .collect();
    store.forget_persisted_unheld_in(&picked).1
}

/// How many index copies `store` loaded from its graphs' sidecars that no
/// seek holds, every tenant's, and their bytes: which no graph's figure
/// counts, and the memory line names and keeps out of what it calls
/// unattributed (ledger L-2083). The range-index files of them held for
/// adoption — loaded, and neither adopted nor let go of — are a figure of
/// their own, and the copies' the rest (ledger L-2225); the step's take
/// ([`take_unheld_copies`]) lets both go.
pub(crate) fn index_copies_no_seek_holds(store: &Store) -> crate::IndexCopies {
    let (copies, bytes) = store
        .persisted_unheld_by_graph()
        .iter()
        .fold((0usize, 0u64), |(n, b), (_, _, count, bytes)| (n + count, b.saturating_add(*bytes)));
    let (held, held_bytes) = store.persisted_held_for_adoption();
    // Read apart from the copies': a file adopted or let go of between the
    // two reads leaves no figure below zero.
    crate::IndexCopies {
        copies: copies.saturating_sub(held),
        bytes: bytes.saturating_sub(held_bytes),
        held_for_adoption: held.min(copies),
        held_for_adoption_bytes: held_bytes.min(bytes),
    }
}

/// The memory line's clause for the reclaim (`memory_line`'s caller appends
/// it): the block cache's target against its budget and floor, what the
/// reclaim has let go of and in how many steps, whether its descent is
/// paused, the holders it has stopped, admission when it is not open, and
/// the memory besides the cache at the reclaim's wakes since the last line,
/// its highest and its largest rise between two wakes, which the clause
/// takes. Empty when there is nothing to say. The index copies no seek holds are
/// the line's own figure ([`index_copies_no_seek_holds`]).
pub(crate) fn memory_reclaim_clause(cache: Option<&engram_store::paged::BlockCache>) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(c) = cache {
        parts.push(format!(
            "cache target {} of {} MB (floor {})",
            c.target_bytes() as u64 / MIB,
            c.budget_bytes() as u64 / MIB,
            c.floor_bytes() as u64 / MIB
        ));
    }
    let steps = counters::MEMORY_RECLAIM_STEPS.load(Relaxed);
    if steps > 0 {
        let reclaimed = [
            &counters::MEMORY_RECLAIMED_CACHE_BYTES,
            &counters::MEMORY_RECLAIMED_UNDECLARED_INDEX_BYTES,
            &counters::MEMORY_RECLAIMED_COLUMN_BYTES,
            &counters::MEMORY_RECLAIMED_ADJACENCY_BYTES,
            &counters::MEMORY_RECLAIMED_MEMBERSHIP_BYTES,
            &counters::MEMORY_RECLAIMED_DECLARED_INDEX_BYTES,
        ]
        .iter()
        .map(|c| c.load(Relaxed))
        .fold(0u64, u64::saturating_add);
        parts.push(format!("reclaimed {} MB in {steps} step(s)", reclaimed / MIB));
    }
    let stops = engram_graph::stmt_memory::MEMORY_STOPS.load(Relaxed);
    if stops > 0 {
        parts.push(format!(
            "stopped {stops} holder(s) holding {} MB",
            engram_graph::stmt_memory::MEMORY_STOP_BYTES.load(Relaxed) / MIB
        ));
    }
    if engram_graph::interp::MEMORY_CEILING_REACHED.load(Relaxed) {
        parts.push("admission refusing".to_string());
    } else if engram_graph::interp::MEMORY_NARROWED.load(Relaxed) {
        parts.push("admission narrowed".to_string());
    }
    // The memory besides the cache at the reclaim's wakes since the last
    // line: its highest, and its largest rise from one wake to the next.
    if let Some((peak, rise)) = BESIDES_SINCE_LINE.take() {
        parts.push(format!(
            "besides the cache at most {} MB since the last line, rising at most {} MB between wakes",
            peak / MIB,
            rise / MIB
        ));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(", {}", parts.join(", "))
    }
}

/// Held by a unit test that sets the process's memory figures: a ceiling, a
/// pool, a share, the kinds of statement refused, or that memory is short. And
/// by one they would judge: whose index is built, whose statement holds a
/// mebibyte or more, the least share a test here sets, that asks for a standby
/// worker, or that boots a server, which starts a reclaim of its own where a
/// ceiling is set. A refusal at the reclaim line takes the largest
/// statement of the process, whoever runs it, and is then not the one its test
/// is about.
#[cfg(test)]
pub(crate) static MEMORY_FIGURES_SET: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    //! The reclaim over a server's graphs: at 10,000 tenants (owner item
    //! 48), and the restore of what it let go of, which works only on
    //! graphs their holder still holds (L-1064).

    use super::*;
    use std::sync::atomic::Ordering::Relaxed;

    fn run(g: &Graph, src: &str) {
        let stmt = engram_cypher::parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
        engram_graph::run_stmt(g, &stmt, Default::default()).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
    }

    /// A holder with room for `graphs` graphs.
    fn holder(store: &Store, graphs: usize) -> crate::GraphCache {
        Arc::new(Mutex::new(crate::resident::Resident::new(graphs, store.now_ts(), None)))
    }

    /// The tenants held, each with one graph.
    const TENANTS: u32 = 10_000;
    /// The tenants holding more: each of the first holds four label
    /// memberships of 40 members, every other one membership of two.
    const HEAVY: u32 = 100;
    /// Bytes one membership of the heavy tenants holds: 40 ids of 8 bytes.
    const HEAVY_MEMBERSHIP: u64 = 40 * 8;

    /// A RECLAIM STEP AT 10,000 TENANTS. A step lists every open graph,
    /// asks each what it may give back, and splits each rung's take across
    /// the realms holding most first: per-tenant work the owner asked to be
    /// designed and tested at 10,000 tenants, on the reclaim thread's
    /// cadence of a step a second. One step over 10,000 graphs, a hundred of
    /// them holding more, takes well under that second, and takes half of
    /// what each of the hundred holds and nothing of the other 9,900, as
    /// `plan_takes` says: no realm gives up anything while another holds
    /// more than it will after the step.
    #[test]
    fn a_reclaim_step_over_ten_thousand_tenants_graphs_is_well_under_its_second_and_takes_as_planned() {
        // At a small scale: no structure is small or hot (ledger L-2055).
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, TENANTS as usize + 1);
        let mut graphs = Vec::with_capacity(TENANTS as usize);
        for r in 1..=TENANTS {
            let g = Arc::new(Graph::new(store.clone(), Realm(r), Namespace(1)));
            let (labels, rows) = if r <= HEAVY { (4, 40) } else { (1, 2) };
            for l in 0..labels {
                for _ in 0..rows {
                    g.create_node(&[format!("L{l}")], &BTreeMap::new()).expect("a node");
                }
                let _ = g.members(Some(&format!("L{l}"))).expect("a membership");
            }
            drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(r), Namespace(1)), Arc::clone(&g)));
            graphs.push(g);
        }
        let before: Vec<usize> = graphs.iter().map(|g| g.memory_report().memberships).collect();
        assert!(
            graphs[..HEAVY as usize].iter().all(|g| g.reclaimable().memberships == 4 * HEAVY_MEMBERSHIP),
            "the fixture: each heavy tenant may give back its four memberships"
        );
        // Half of what each heavy tenant holds: the water-fill takes each of
        // them down to the level of two memberships, and no light one.
        let need = u64::from(HEAVY) * 2 * HEAVY_MEMBERSHIP;
        let mut reclaimer = alone_over(Arc::clone(&held), &store, None);
        let t = std::time::Instant::now();
        reclaimer.step(1 << 30, need, 1 << 30);
        let took = t.elapsed();
        assert!(
            took < std::time::Duration::from_millis(500),
            "one reclaim step over {TENANTS} tenants' graphs took {took:?}, against a step a second"
        );
        for (i, g) in graphs.iter().enumerate() {
            let now = g.memory_report().memberships;
            if (i as u32) < HEAVY {
                assert_eq!(now, before[i] - 2, "heavy tenant {} gave up other than its half: {now}", i + 1);
            } else {
                assert_eq!(now, before[i], "light tenant {} gave something up while heavier ones held more", i + 1);
            }
        }
    }

    /// THE STORE'S COPIES AT 10,000 TENANTS. The undeclared rung's first
    /// part plans across every tenant whose sidecars the store loaded,
    /// whether or not its graph is open — at thousands of tenants, more
    /// than the server holds open. Over 10,000 tenants' copies, a hundred of
    /// them holding more in two graphs of two copies each, a plan for 40% of
    /// what each of the hundred holds takes whole copies from those hundred
    /// alone, each within one copy of its share, and nothing from the 9,900;
    /// at least what was asked and less than one copy more; and plans well
    /// under the step's second.
    #[test]
    fn the_store_wide_take_over_ten_thousand_tenants_copies_plans_well_under_its_second_and_takes_most_first() {
        // At a small scale: no structure is small or hot (ledger L-2055).
        let _scale = small_scale();
        const LIGHT: u64 = 1_000;
        const HEAVY_COPY: u64 = 25_000;
        let mut copies: Vec<UnheldCopy> = Vec::new();
        for r in 1..=TENANTS {
            if r <= HEAVY {
                for ns in 1..=2 {
                    for label in 1..=2 {
                        copies.push((Realm(r), Namespace(ns), label, 1, HEAVY_COPY));
                    }
                }
            } else {
                copies.push((Realm(r), Namespace(1), 1, 1, LIGHT));
            }
        }
        // Each heavy tenant's share, from 100,000 bytes down to 60,000.
        let share = 40_000u64;
        let need = u64::from(HEAVY) * share;
        let t = std::time::Instant::now();
        let picked = plan_unheld_takes(&copies, need);
        let took = t.elapsed();
        assert!(
            took < std::time::Duration::from_millis(500),
            "planning the store's copies over {TENANTS} tenants took {took:?}, against a step a second"
        );
        let freed: u64 = picked.iter().map(|c| c.4).sum();
        assert!(
            freed >= need && freed < need + HEAVY_COPY,
            "the plan picked {freed} bytes for {need}: short of it, or a copy or more past it"
        );
        assert!(
            picked.iter().all(|c| c.0.0 <= HEAVY),
            "a light tenant gave something up while heavier ones held more: {:?}",
            picked.iter().find(|c| c.0.0 > HEAVY)
        );
        let mut by_realm: BTreeMap<Realm, u64> = BTreeMap::new();
        for c in &picked {
            *by_realm.entry(c.0).or_default() += c.4;
        }
        assert_eq!(by_realm.len(), HEAVY as usize, "a heavy tenant gave up nothing while the others gave");
        assert!(
            by_realm.values().all(|t| t.abs_diff(share) < HEAVY_COPY),
            "a heavy tenant gave up more than one copy past or short of its share of {share}: {by_realm:?}"
        );
        // Asked for more than they hold together: every copy.
        let all: u64 = copies.iter().map(|c| c.4).sum();
        let picked = plan_unheld_takes(&copies, all + 1);
        assert_eq!(picked.iter().map(|c| c.4).sum::<u64>(), all, "past what they hold: everything");
        assert_eq!(picked.len(), copies.len());
    }

    /// A GRAPH'S SHARE IS MET BY THE SMALLEST COPY THAT COVERS IT. A share
    /// a small copy covers takes that copy, not the largest; a share no copy
    /// covers takes the largest, and covers what is left with the smallest
    /// that does; a copy that holds nothing is never picked, even when every
    /// copy is asked for.
    #[test]
    fn a_graphs_share_is_met_by_the_smallest_copy_that_covers_it() {
        // At a small scale: no structure is small or hot (ledger L-2055).
        let _scale = small_scale();
        let copies: Vec<UnheldCopy> = [(1, 100), (2, 10), (3, 40), (4, 0)]
            .iter()
            .map(|(label, bytes)| (Realm(1), Namespace(1), *label, 1, *bytes))
            .collect();
        let labels = |want: u64| {
            let mut l: Vec<u32> = plan_unheld_takes(&copies, want).iter().map(|c| c.2).collect();
            l.sort_unstable();
            l
        };
        assert_eq!(labels(8), vec![2], "the smallest copy covering 8 bytes is the one of 10");
        assert_eq!(labels(30), vec![3], "the smallest covering 30 is the one of 40");
        assert_eq!(labels(120), vec![1, 3], "120: the largest, then the 40 that covers the 20 left");
        assert_eq!(labels(1_000), vec![1, 2, 3], "everything that holds something; the empty copy is kept");
    }

    /// Give `store` `copies` index copies of each of `tenants` tenants' one
    /// graph, as an open loads them from sidecars no graph has taken up: one
    /// entry each, so every copy holds the same bytes, which this returns.
    fn seed_copies(store: &Store, tenants: u32, copies: u32) -> u64 {
        let mut loaded = Vec::with_capacity((tenants * copies) as usize);
        for r in 1..=tenants {
            for label in 1..=copies {
                let def = engram_store::IndexDef::new(1, engram_store::PropertyId(1));
                let entry = (engram_store::IndexKey::Int(i64::from(r)), u64::from(label).to_le_bytes().to_vec());
                loaded.push(((Realm(r), Namespace(1), label, 1), engram_store::RangeIndex::from_entries(def, 1, vec![entry], 0)));
            }
        }
        store.load_persisted_indexes_for_test(loaded);
        let copies_held = store.persisted_unheld(Realm(1), Namespace(1));
        assert_eq!(copies_held.len(), copies as usize, "the fixture: nothing holds the copies but the store");
        assert!(copies_held.iter().all(|(_, _, b)| *b == copies_held[0].2), "the fixture: the copies are level");
        copies_held[0].2
    }

    /// What `store` holds of the index copies nothing else holds: how many,
    /// and their bytes.
    fn unheld(store: &Store) -> (usize, u64) {
        store
            .persisted_unheld_by_graph()
            .iter()
            .fold((0, 0), |(n, b), (_, _, count, bytes)| (n + count, b + bytes))
    }

    /// What the built-in embedder gave back is not asked for once more by a sample
    /// that does not show it yet, nor counted once it does.
    #[test]
    fn what_the_built_in_embedder_gave_is_asked_for_once() {
        let store = Store::new();
        let mut reclaimer = alone_over(holder(&store, 1), &store, None);
        let need = reclaimer.need(800 * MIB, 1000 * MIB);
        assert_eq!(reclaimer.less_the_model(800 * MIB, need, 30 * MIB), 20 * MIB);
        assert_eq!(reclaimer.need(800 * MIB, 1000 * MIB), 20 * MIB, "what the model gave back is asked for again");
        assert_eq!(reclaimer.need(770 * MIB, 1000 * MIB), 20 * MIB, "what a sample shows is counted twice");
    }

    /// THE STORE-WIDE TAKE AT 10,000 TENANTS, AGAINST A STORE. A step asked
    /// for more than every tenant's copies hold together — what real
    /// pressure asks, the cache aside — lets go of every one of them, and
    /// takes well under the step's second: one read of the store's map and
    /// one copy of it, not one copy of every tenant's copies for each tenant
    /// (ledger L-1976's second review). Thirty thousand copies, the store's
    /// whole map, with no graph open.
    #[test]
    fn a_store_wide_take_over_ten_thousand_tenants_copies_lets_go_of_every_one_well_under_its_second() {
        // At a small scale: no structure is small or hot (ledger L-2055).
        let _scale = small_scale();
        let store = Store::new();
        let _ = seed_copies(&store, TENANTS, 3);
        let (copies, total) = unheld(&store);
        assert_eq!(copies, 3 * TENANTS as usize, "the fixture");
        let mut reclaimer = alone_over(holder(&store, 1), &store, None);
        let t = std::time::Instant::now();
        reclaimer.step(1 << 40, total + 1, 1 << 40);
        let took = t.elapsed();
        assert!(
            took < std::time::Duration::from_millis(500),
            "one reclaim step over {TENANTS} tenants' {copies} index copies took {took:?}, against a step a second"
        );
        assert_eq!(unheld(&store), (0, 0), "asked for more than they hold, the step let go of every copy");
        assert_eq!(reclaimer.watched.len(), 1, "the step is watched");
        assert_eq!(reclaimer.watched[0].alone, total, "the step counts what went");
    }

    /// RANGE FILES HELD FOR ADOPTION ARE THE MEMORY LINE'S OWN FIGURE, AND
    /// A RECLAIM LETS THEM GO. Loaded and adopted by no graph, the files are
    /// named at their bytes apart from the copies no seek holds; one an
    /// adoption took leaves their figure for the copies'; and a step asked
    /// for more than every copy holds lets go of each, the files held for
    /// adoption with the rest, and the line names none (ledger L-2225).
    #[test]
    fn range_files_held_for_adoption_are_the_memory_lines_own_figure_and_a_reclaim_lets_them_go() {
        // At a small scale: no structure is small or hot (ledger L-2055).
        let _scale = small_scale();
        let store = Store::new();
        let copy = seed_copies(&store, 2, 3);
        let (copies, total) = unheld(&store);
        assert_eq!((copies, total), (6, 6 * copy), "the fixture");
        let line = |on: crate::IndexCopies| {
            crate::memory_line_with(
                &engram_graph::MemoryReport::default(),
                (0, 0),
                engram_graph::BuildsInFlight::default(),
                crate::StatementsHeld::default(),
                on,
                (0, 0),
                0,
                None,
            )
        };

        assert_eq!(store.persisted_held_for_adoption(), (6, total), "loaded and adopted by none");
        let on = index_copies_no_seek_holds(&store);
        assert_eq!(
            on,
            crate::IndexCopies { copies: 0, bytes: 0, held_for_adoption: 6, held_for_adoption_bytes: total },
            "the files held for adoption read as the copies' figure"
        );
        let said = line(on);
        assert!(said.contains(", range files held for adoption 0 MB in 6;"), "{said}");
        assert!(!said.contains("index copies no seek holds"), "{said}");

        // Realm 1's label 1, over property 1: an adoption took it.
        store.note_persisted_adopted(Realm(1), Namespace(1), 1, 1);
        let on = index_copies_no_seek_holds(&store);
        assert_eq!(
            on,
            crate::IndexCopies { copies: 1, bytes: copy, held_for_adoption: 5, held_for_adoption_bytes: 5 * copy },
            "an adopted file still read as held for adoption"
        );
        let said = line(on);
        assert!(
            said.contains(", index copies no seek holds 0 MB in 1, range files held for adoption 0 MB in 5;"),
            "{said}"
        );

        let mut reclaimer = alone_over(holder(&store, 1), &store, None);
        reclaimer.step(1 << 40, total + 1, 1 << 40);
        assert_eq!(store.persisted_held_for_adoption(), (0, 0), "a reclaim kept a file held for adoption");
        assert_eq!(index_copies_no_seek_holds(&store), crate::IndexCopies::default());
        assert!(!line(index_copies_no_seek_holds(&store)).contains("held for adoption"));
        assert_eq!(reclaimer.watched[0].alone, total, "the step counts what went");
    }

    /// A STEP LETS GO OF WHAT IT NEEDS AND AT MOST ONE COPY MORE. Each copy
    /// goes whole, and a split of a step's need across 10,000 tenants
    /// holding level gives each a share of a byte or so: asked of each in
    /// turn, each rounded up to a whole copy, a need of a few kilobytes cost
    /// every tenant a copy its next open rebuilds at O(label). What a tenant
    /// lets go of past its share is taken off the shares of those asked
    /// after it, so the step lets go of at least its need and less than one
    /// copy more, no tenant gives a second copy while another keeps all of
    /// its own, and the step counts all it let go of — not its need — so the
    /// next step does not ask again of what the platform has yet to show
    /// fall.
    #[test]
    fn a_store_wide_take_at_level_holdings_lets_go_of_its_need_and_less_than_one_copy_more() {
        // At a small scale: no structure is small or hot (ledger L-2055).
        let _scale = small_scale();
        let store = Store::new();
        let copy = seed_copies(&store, TENANTS, 3);
        let (_, total) = unheld(&store);
        // At least a byte for every tenant, and many copies' worth.
        let need = u64::from(TENANTS) * 2;
        assert!(need > copy * 4 && need < total / 4, "the fixture: a need of several copies, every tenant a share");
        let mut reclaimer = alone_over(holder(&store, 1), &store, None);
        reclaimer.step(1 << 40, need, 1 << 40);
        let freed = total - unheld(&store).1;
        assert!(freed >= need, "the step let go of {freed} bytes, short of the {need} it needed");
        assert!(
            freed < need + copy,
            "the step let go of {freed} bytes for a need of {need}: more than one copy of {copy} bytes past it"
        );
        let left: Vec<usize> = store.persisted_unheld_by_graph().iter().map(|(_, _, n, _)| *n).collect();
        assert_eq!(left.len(), TENANTS as usize, "a tenant gave up all three of its copies");
        assert!(left.iter().all(|n| *n >= 2), "a tenant gave up a second copy while another kept all of its own");
        assert_eq!(reclaimer.watched[0].alone, freed, "the step counts all it let go of, not only its need");
    }

    /// THE SAME OVER OPEN GRAPHS. Each of 10,000 open graphs holds one label
    /// membership, and a need of two bytes a tenant gives each a share of a
    /// byte or so: a membership goes whole, so the step lets go of its need
    /// and less than one membership more, not every tenant's.
    #[test]
    fn a_reclaim_step_over_ten_thousand_open_graphs_holding_level_lets_go_of_less_than_one_structure_past_its_need() {
        // At a small scale: no structure is small or hot (ledger L-2055).
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, TENANTS as usize + 1);
        let mut graphs = Vec::with_capacity(TENANTS as usize);
        for r in 1..=TENANTS {
            let g = Arc::new(Graph::new(store.clone(), Realm(r), Namespace(1)));
            for _ in 0..2 {
                g.create_node(&["L".to_string()], &BTreeMap::new()).expect("a node");
            }
            let _ = g.members(Some("L")).expect("a membership");
            drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(r), Namespace(1)), Arc::clone(&g)));
            graphs.push(g);
        }
        let membership = graphs[0].reclaimable().memberships;
        assert!(
            membership > 0 && graphs.iter().all(|g| g.reclaimable().memberships == membership),
            "the fixture: every tenant holds one membership, level"
        );
        let need = u64::from(TENANTS) * 2;
        assert!(need > membership * 4, "the fixture: a need of several memberships");
        let mut reclaimer = alone_over(Arc::clone(&held), &store, None);
        reclaimer.step(1 << 40, need, 1 << 40);
        let gone = graphs.iter().filter(|g| g.reclaimable().memberships == 0).count() as u64;
        let freed = gone * membership;
        assert!(freed >= need, "the step let go of {freed} bytes, short of the {need} it needed");
        assert!(
            freed < need + membership,
            "the step let go of {gone} memberships, {freed} bytes, for a need of {need}: more than one past it"
        );
        assert_eq!(reclaimer.watched[0].alone, freed, "the step counts all it let go of, not only its need");
    }

    /// THE RESTORE WORKS ONLY ON A GRAPH ITS HOLDER STILL HOLDS. The pass
    /// rebuilds, graph by graph, the declared indexes the reclaim let go of;
    /// over many graphs it runs for minutes, and a graph its holder lets go
    /// of meanwhile — one of its coordinate may be opened beside it, whose
    /// writes its change logs never see — is skipped, as the persist passes
    /// skip one (L-1064). It upgraded the listing it took at its start, and
    /// built into every graph on it.
    #[test]
    fn the_restore_rebuilds_nothing_in_a_graph_its_holder_let_go_of_during_the_pass() {
        // At a small scale: no structure is small or hot (ledger L-2055).
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, 8);
        let graphs: Vec<Arc<Graph>> = (1..=2)
            .map(|r| {
                let g = Arc::new(Graph::new(store.clone(), Realm(r), Namespace(1)));
                run(&g, "UNWIND range(1, 200) AS i CREATE (:A {k: i})");
                run(&g, "CREATE INDEX a_k FOR (n:A) ON (n.k)");
                let _ = g.warm();
                assert_eq!(g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 1, "the fixture");
                drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(r), Namespace(1)), Arc::clone(&g)));
                g
            })
            .collect();
        // Realm 1's rebuild runs while its holder lets go of realm 2's graph,
        // as an open past the cap would.
        let during = Arc::clone(&held);
        engram_graph::set_build_reserved_hook_for_test(Some(Box::new(move || {
            drop(during.lock().unwrap_or_else(|e| e.into_inner()).forget_graph((Realm(2), Namespace(1))));
        })));
        crate::restore_declared_let_go(&held);
        engram_graph::set_build_reserved_hook_for_test(None);
        assert_eq!(graphs[0].declared_let_go(), 0, "the graph still held was not rebuilt");
        assert_eq!(graphs[1].declared_let_go(), 1, "a graph let go of during the pass was rebuilt into");
    }

    /// A test's reclaimer, over `graphs`, `store` and `cache`: it reads
    /// nothing of what the process holds beside them ([`Beside::NOTHING`]).
    /// The tests beside it build at any time, and an index published while a
    /// test had a ceiling set stays in the process's figure, as no governor
    /// samples here: with either in it, a sum or a raise is another's. A test
    /// of what one of those figures does gives it one of its own, or names
    /// the one it reads of the process and says why.
    fn alone_over(
        graphs: crate::GraphCache,
        store: &Store,
        cache: Option<Arc<engram_store::paged::BlockCache>>,
    ) -> Reclaimer {
        let mut r = Reclaimer::new(graphs, store.clone(), cache);
        r.beside = Beside::NOTHING;
        r
    }

    /// Whether `figure` reads what `parts` add up to, all of it once: at one
    /// of a thousand readings the parts stood the same before and after it.
    /// A build beside this test moves the process's between two readings, and
    /// not between every two.
    fn adds_up(figure: impl Fn() -> u64, parts: impl Fn() -> u64) -> bool {
        (0..1_000).any(|_| {
            let before = parts();
            let read = figure();
            read == before && parts() == before
        })
    }

    /// The engine's thresholds of the reclaim's new rule (ledger L-2055),
    /// lowered for a test of the ladder's mechanics at a small scale: no
    /// structure is under the small floor and none is hot. Taken by every
    /// test here that reclaims, one at a time, and put back when dropped.
    struct SmallScale {
        _held: std::sync::MutexGuard<'static, ()>,
        was: (u64, u32),
    }

    static SCALE: &Mutex<()> = &super::MEMORY_FIGURES_SET;

    fn small_scale() -> SmallScale {
        let held = SCALE.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            engram_graph::RECLAIM_SMALL_FLOOR.swap(0, Relaxed),
            engram_graph::RECLAIM_HOT_EPOCHS.swap(0, Relaxed),
        );
        SmallScale { _held: held, was }
    }

    impl Drop for SmallScale {
        fn drop(&mut self) {
            engram_graph::RECLAIM_SMALL_FLOOR.store(self.was.0, Relaxed);
            engram_graph::RECLAIM_HOT_EPOCHS.store(self.was.1, Relaxed);
        }
    }

    /// A MEDIAN FALL UNDER HALF PAUSES THE DESCENT (ledger L-2055). Steps
    /// that fell by 34%, 46% and 108% of what they let go of — a loaded server's
    /// steps #7 to #9 — have a median under half: memory the process does
    /// not give back is not brought down by shedding more, and the descent
    /// pauses at the rung it reached. One fall under half alone, round 6's
    /// 51%, 8%, 55%, does not.
    #[test]
    fn a_median_fall_under_half_pauses_the_descent() {
        let mut d = Descent::default();
        d.reached(2);
        for permille in [340, 460, 1080] {
            d.note_fall(permille, false);
        }
        assert!(d.paused(), "a median fall of 46% did not pause the descent");
        assert_eq!(d.deepest(), Some(2), "paused, the descent goes no deeper than the rung it reached");
        let mut round6 = Descent::default();
        for permille in [510, 80, 550] {
            round6.note_fall(permille, false);
        }
        assert!(!round6.paused(), "a median fall of 51% paused the descent");
        assert_eq!(round6.deepest(), Some(ReclaimRung::LADDER.len() - 1));
    }

    /// A STEP THAT FELL FULLY WHILE STATEMENTS GREW DOES NOT PAUSE IT: what
    /// statements and results grew by over the three seconds is added back
    /// to the process's fall, so a step whose memory went while the
    /// statements running grew is counted as falling by what it let go of.
    #[test]
    fn a_step_that_fell_fully_while_statements_grew_does_not_pause_it() {
        let gb = 1000 * MIB;
        // Let go of 1,000 MiB; the process fell 200 as statements grew 800.
        let fell = fall_permille(20 * gb, 20 * gb - 200 * MIB, gb, (0, 800 * MIB), (0, 0)).expect("a fall");
        assert!(fell >= 990, "a step that freed all it let go of while statements grew fell {fell}\u{2030}");
        let mut d = Descent::default();
        for _ in 0..3 {
            d.note_fall(fell, false);
        }
        assert!(!d.paused(), "statements growing paused the descent");
        let alone = fall_permille(20 * gb, 20 * gb - 200 * MIB, gb, (0, 0), (0, 0));
        assert_eq!(alone, Some(200), "without the statements' growth the same fall is a fifth");
    }

    /// A STEP'S LET-GO SHOWS WHEN MEMORY HAS FALLEN BY IT, WITH WHAT
    /// STATEMENTS AND BUILDS GREW ADDED BACK (ledger L-2396). On a loaded server a
    /// step let go of 2,512 MB of block cache while statements grew, and its
    /// three seconds saw memory rise; it showed some six to eight seconds on.
    #[test]
    fn a_steps_let_go_shows_when_memory_has_fallen_by_it_net_of_growth() {
        let gb = 1000 * MIB;
        let shown = |rss_at: u64, rss: u64, alone: u64, statements: (u64, u64), building: (u64, u64)| {
            netted_fall(rss_at, rss, statements, building) >= alone
        };
        // Memory rose 300 MiB while statements grew 1,500: not yet shown.
        assert!(!shown(39 * gb, 39 * gb + 300 * MIB, 2 * gb + 512 * MIB, (0, 1500 * MIB), (0, 0)));
        // Then 2.2 GB under where the step was, the statements still 1,500 MiB up: shown.
        assert!(shown(39 * gb, 36 * gb + 800 * MIB, 2 * gb + 512 * MIB, (0, 1500 * MIB), (0, 0)));
        // Exactly what it let go of is shown; a byte less is not.
        assert!(shown(10 * gb, 9 * gb, gb, (0, 0), (0, 0)));
        assert!(!shown(10 * gb, 9 * gb + 1, gb, (0, 0), (0, 0)));
        // What a build let go of meanwhile is not the step's.
        assert!(!shown(10 * gb, 9 * gb, gb, (0, 0), (gb, 0)));
        // Nor what the statements ending let go of.
        assert!(!shown(10 * gb, 9 * gb, gb, (gb, 0), (0, 0)));
        // Memory that rose is no fall, and no fall below nothing.
        assert_eq!(netted_fall(10 * gb, 11 * gb, (0, 0), (0, 0)), 0);
    }

    /// The steps that stopped counting at a sample, by number, each with
    /// whether memory showed its let-go.
    fn stopped(said: &[(Showing, bool)]) -> Vec<(u64, bool)> {
        said.iter().map(|(s, shown)| (s.number, *shown)).collect()
    }

    /// No step stopped counting.
    const NONE: [(u64, bool); 0] = [];

    /// A LET-GO COUNTS AS PENDING UNTIL MEMORY SHOWS IT, FOR AT MOST A
    /// MINUTE (ledger L-2396). On a loaded server a step's 2,572 MB of block cache
    /// showed 23.8 s after it while memory rose with the statements, past
    /// the three seconds it counted for, and the step 3.5 s after it asked
    /// again for it. It now counts until it shows; one that never shows
    /// stops counting at a minute, and holds nothing back after it.
    #[test]
    fn a_let_go_counts_as_pending_until_memory_shows_it_for_at_most_a_minute() {
        let mut u = Unshown::default();
        let at = 39_394 * MIB;
        let up = 1_324 * MIB;
        u.push(4, 0, at, 2_572 * MIB, 0, 0);
        for wake in 1..238u64 {
            assert_eq!(stopped(&u.note(wake * 100, at + up, up, 0)), NONE, "a let-go not shown stopped counting");
        }
        assert_eq!(u.pending(), 2_572 * MIB, "a let-go not shown in 23.7 s did not count in full");
        // 23.8 s on, memory has fallen by it, the statements still up.
        assert_eq!(stopped(&u.note(23_800, at + up - 2_572 * MIB, up, 0)), [(4, true)], "its show was not seen");
        assert_eq!(u.pending(), 0, "a let-go shown still counted");
        assert!(!u.counting(), "the chain did not end with no step counting");
        // A let-go that never shows: in full for a minute, then nothing.
        u.push(5, 100_000, at, 1_000 * MIB, 0, 0);
        assert_eq!(stopped(&u.note(100_000 + PENDING_MS - 1, at, 0, 0)), NONE);
        assert_eq!(u.pending(), 1_000 * MIB, "a let-go not shown stopped counting under a minute");
        assert_eq!(stopped(&u.note(100_000 + PENDING_MS, at, 0, 0)), [(5, false)], "it was said shown");
        assert_eq!(u.pending(), 0, "a let-go not shown in a minute still held a step back");
    }

    /// A FALL TWO OVERLAPPING STEPS BOTH SEE GOES TO THE OLDER, AND IS NOT
    /// CREDITED TO BOTH (the library session's review of ledger L-2396's
    /// design). Each measured from its own sample, the 23:00Z burst's #4,
    /// 2,572 MB, showing after #7's step would have read as #7's too: #7's
    /// 3,577 MB would have counted 1,005, and the next step would have asked
    /// again for the 2,572 MB.
    #[test]
    fn a_fall_two_overlapping_steps_both_see_goes_to_the_older_and_is_not_credited_to_both() {
        let mut u = Unshown::default();
        let at = 40_000 * MIB;
        u.push(4, 0, at, 2_572 * MIB, 0, 0);
        assert_eq!(stopped(&u.note(1_000, at, 0, 0)), NONE);
        u.push(7, 3_500, at, 3_577 * MIB, 0, 0);
        assert_eq!(u.pending(), (2_572 + 3_577) * MIB, "two steps not shown");
        // #4's let-go shows, after #7's step: as much as each measured from its own sample.
        let said = u.note(10_000, at - 2_572 * MIB, 0, 0);
        assert_eq!(stopped(&said), [(4, true)], "the older step's show was not its own");
        assert!(said[0].0.overlapped, "a step another overlapped was not said so");
        assert_eq!(u.pending(), 3_577 * MIB, "the older step's show was credited to the later one too");
        let said = u.note(12_000, at - (2_572 + 3_577) * MIB, 0, 0);
        assert_eq!(stopped(&said), [(7, true)]);
        assert!(said[0].0.overlapped, "a step taken while another counted was not said so");
        assert_eq!(u.pending(), 0);
        assert!(!u.counting());
    }

    /// A FALL BEFORE A STEP IS NOT ITS LET-GO (ledger L-2396). One after
    /// every step before it showed starts a chain of its own at its sample;
    /// one at a step's own sample, past the steps before it, puts the step's
    /// span past it; and a fall in a chain goes to its older steps first.
    #[test]
    fn a_fall_before_a_step_is_not_credited_to_it() {
        let mut u = Unshown::default();
        let at = 10_000 * MIB;
        u.push(1, 0, at, 1_000 * MIB, 0, 0);
        // Memory falls 1,500 MB, step 1's 1,000 and 500 more, before step 2.
        assert_eq!(stopped(&u.note(1_000, at - 1_500 * MIB, 0, 0)), [(1, true)]);
        u.push(2, 1_100, at - 1_500 * MIB, 800 * MIB, 0, 0);
        assert_eq!(u.pending(), 800 * MIB, "a fall before a step was credited to it");
        // Step 3 joins the chain; 600 MB falls, step 2's first.
        u.push(3, 1_200, at - 1_500 * MIB, 400 * MIB, 0, 0);
        assert_eq!(stopped(&u.note(1_300, at - 2_100 * MIB, 0, 0)), NONE);
        assert_eq!(u.pending(), 600 * MIB, "a fall went to a later step before an older one showed");
        // A fall at a step's own sample past every span before it: not the step's.
        let mut u = Unshown::default();
        u.push(1, 0, at, 1_000 * MIB, 0, 0);
        u.push(2, 100, at - 1_500 * MIB, 800 * MIB, 0, 0);
        assert_eq!(u.pending(), 800 * MIB, "a fall at a step's own sample was credited to it");
        assert_eq!(stopped(&u.note(200, at - 1_500 * MIB, 0, 0)), [(1, true)]);
        assert_eq!(u.pending(), 800 * MIB);
    }

    /// A STEP THAT LET GO OF NOTHING IS NO STEP OF A CHAIN (the library
    /// session's review of ledger L-2396 step two): it neither starts one,
    /// which would say a line about nothing at the next wake, nor marks the
    /// steps counting as overlapped, which would say another step was taken.
    #[test]
    fn a_step_that_let_go_of_nothing_neither_starts_a_chain_nor_overlaps_one() {
        let mut u = Unshown::default();
        let at = 10_000 * MIB;
        u.push(1, 0, at, 0, 0, 0);
        assert!(!u.counting(), "a step that let go of nothing started a chain");
        assert_eq!(stopped(&u.note(100, at, 0, 0)), NONE, "a step that let go of nothing was said to show");
        u.push(2, 200, at, 1_000 * MIB, 0, 0);
        u.push(3, 300, at, 0, 0, 0);
        assert_eq!(u.steps.len(), 1, "a step that let go of nothing joined a chain");
        let said = u.note(400, at - 1_000 * MIB, 0, 0);
        assert_eq!(stopped(&said), [(2, true)]);
        assert!(!said[0].0.overlapped, "a step that let go of nothing was taken for another step");
    }

    /// A RISE AND FALL BACK OF MEMORY IS CREDITED ONCE (ledger L-2396): what
    /// is credited is the most the chain has fallen, not each fall summed.
    #[test]
    fn a_rise_and_fall_back_of_memory_is_credited_once() {
        let mut u = Unshown::default();
        let at = 10_000 * MIB;
        u.push(1, 0, at, 1_000 * MIB, 0, 0);
        u.push(2, 100, at, 1_000 * MIB, 0, 0);
        for (ms, rss) in [(200, at - 500 * MIB), (300, at), (400, at - 500 * MIB), (500, at), (600, at - 500 * MIB)] {
            assert_eq!(stopped(&u.note(ms, rss, 0, 0)), NONE, "a step showed on 500 MB seen three times");
        }
        assert_eq!(u.pending(), 1_500 * MIB, "a fall of 500 MB seen three times was credited more than once");
    }

    /// A STEP THAT STOPPED COUNTING UNSHOWN KEEPS ITS PLACE (ledger L-2396):
    /// a late show of its let-go is its own, and not the next step's. The
    /// cost, named in the design's review: a let-go that never shows holds
    /// the steps after it in its chain as not shown for their own minute.
    #[test]
    fn a_step_that_stopped_counting_unshown_keeps_its_place_and_a_late_show_is_its_own() {
        let mut u = Unshown::default();
        let at = 10_000 * MIB;
        u.push(1, 0, at, 1_000 * MIB, 0, 0);
        u.push(2, 40_000, at, 700 * MIB, 0, 0);
        assert_eq!(stopped(&u.note(PENDING_MS, at, 0, 0)), [(1, false)]);
        assert_eq!(u.pending(), 700 * MIB);
        // Step 1's let-go shows late.
        assert_eq!(stopped(&u.note(70_000, at - 1_000 * MIB, 0, 0)), NONE, "a late show was the next step's");
        assert_eq!(u.pending(), 700 * MIB, "a late show of an older step was credited to the next");
        assert_eq!(stopped(&u.note(75_000, at - 1_700 * MIB, 0, 0)), [(2, true)]);
        assert!(!u.counting());
    }

    /// GROWTH IS TAKEN FOR AS IT GROWS, AND AT THE HIGH-WATER MARK A LET-GO
    /// COUNTS ONLY ITS THREE SECONDS (ledger L-2396). A statement growing
    /// while a let-go counts raises a step's need by what it grew at once.
    /// At or past 90% of the ceiling a let-go a reader holds off must not
    /// let memory climb into the refusals: there it counts while its fall is
    /// watched, as before, and no longer.
    #[test]
    fn a_pending_let_go_holds_back_no_growth_and_only_its_three_seconds_at_the_high_water_mark() {
        let store = Store::new();
        let mut r = alone_over(holder(&store, 1), &store, None);
        // A ceiling every percentage of which is whole bytes: the high-water mark exactly.
        let ceiling = 50_000 * MIB;
        let target = pct_of(ceiling, MEMORY_RECLAIM_TARGET_PCT);
        let at = pct_of(ceiling, 80);
        r.unshown.push(1, 0, at, 2_000 * MIB, 0, 0);
        assert_eq!(r.need(at, ceiling), at - target - 2_000 * MIB, "the let-go did not count");
        // Statements grow 500 MB, memory with them; the let-go not shown.
        assert_eq!(stopped(&r.unshown.note(100, at + 500 * MIB, 500 * MIB, 0)), NONE);
        assert_eq!(
            r.need(at + 500 * MIB, ceiling),
            at + 500 * MIB - target - 2_000 * MIB,
            "the statements' growth was not asked for while a let-go counted"
        );
        // At the high-water mark, its three seconds past: a step asks for all past the target.
        let high = pct_of(ceiling, MEMORY_HIGH_WATER_PCT);
        assert!(at_or_above(high, ceiling, MEMORY_HIGH_WATER_PCT), "the fixture: at the high-water mark");
        assert_eq!(stopped(&r.unshown.note(5_000, high, 500 * MIB, 0)), NONE);
        assert!(r.unshown.pending() > 0, "the fixture: the let-go still counts in its chain");
        assert_eq!(r.need(high, ceiling), high - target, "a let-go held a step back at the high-water mark");
        // A step still watched counts there, as before.
        r.watched.push(Watched {
            number: 2,
            rss_at: high,
            alone: 1_000 * MIB,
            samples: 0,
            lowest: high,
            statements_at: 0,
            building_at: 0,
            overlapped: false,
            probe: false,
        });
        assert_eq!(r.need(high, ceiling), high - target - 1_000 * MIB, "a step in its three seconds did not count");
    }

    /// A STEP'S FALL NETS OUT THE BUILDS IN FLIGHT, AND A BUILD ENDING IN ITS
    /// WINDOW TAKES NO RATIO (ledger L-2082). On a loaded server (build 1029) a
    /// step that let go of 5,108 MB of block cache read as a fall of 80 per
    /// mille while an unmetered rebuild grew into the memory it freed, and
    /// one that let go of 81 MB read as 126,976 per mille when the rebuild
    /// ended in its window: the median the pause rule takes was made of
    /// both. What the builds grew by is added back to the fall, as the
    /// statements' growth is; a build or the statements letting go of more
    /// than the step did in its window gives no ratio.
    #[test]
    fn a_steps_fall_nets_out_the_builds_and_a_build_ending_in_its_window_takes_no_ratio() {
        let gb = 1000 * MIB;
        // Let go of 5,108 MB; the process fell 157 MiB while a build grew
        // from nothing to 6 GB.
        let fell = fall_permille(20 * gb, 20 * gb - 157 * MIB, 5_108 * MIB, (0, 0), (0, 6 * gb));
        assert!(
            fell.is_some_and(|f| f >= 1000),
            "a step whose freed memory a growing build took read as a fall of {fell:?}\u{2030}"
        );
        // Let go of 81 MB; the process fell 10,387 MiB as a 10 GB build ended.
        let ended = fall_permille(20 * gb, 20 * gb - 10_387 * MIB, 81 * MIB, (0, 0), (10 * gb, 0));
        assert_eq!(ended, None, "a step in whose window a build of 10 GB ended took its fall as its own: {ended:?}");
        // The statements ending likewise.
        let ended = fall_permille(20 * gb, 20 * gb - 5 * gb, 81 * MIB, (5 * gb, 0), (0, 0));
        assert_eq!(ended, None, "a step in whose window the statements let 5 GB go took their fall as its own");
    }

    /// A PAUSED DESCENT PROBES PAST 85% AND RESUMES. Under 85% it does not
    /// probe; past it, one probe every ten seconds of wakes; a probe whose
    /// fall is under half keeps it paused, one of half or more resumes it,
    /// and memory back at the restore line clears it.
    #[test]
    fn a_paused_descent_probes_past_85_percent_and_resumes() {
        let ceiling = 1000 * MIB;
        let mut d = Descent::default();
        d.reached(1);
        for permille in [100, 200, 300] {
            d.note_fall(permille, false);
        }
        assert!(d.paused());
        assert!(!d.probe_due(1, 840 * MIB, ceiling), "a paused descent probed under 85%");
        assert!(d.probe_due(1, 850 * MIB, ceiling), "a paused descent did not probe at 85%");
        d.last_probe = Some(1);
        assert!(!d.probe_due(50, 900 * MIB, ceiling), "probed again within ten seconds");
        assert!(d.probe_due(101, 900 * MIB, ceiling), "did not probe again after ten seconds");
        d.note_fall(300, true);
        assert!(d.paused(), "a probe that fell by under half resumed the descent");
        d.note_fall(600, true);
        assert!(!d.paused(), "a probe that fell by half or more did not resume the descent");
        for permille in [100, 200, 300] {
            d.note_fall(permille, false);
        }
        assert!(d.paused());
        d.clear();
        assert!(!d.paused() && d.reached.is_none(), "the restore line did not clear the pause");
    }

    /// A RISING WINDOW NEVER NARROWS ADMISSION (ledger L-2056). Refusing
    /// with memory rising is the statements already running growing:
    /// admitting one per realm beside them took a loaded server from where it
    /// refused past its limit, narrowing twice on the way. A window that
    /// rose by more than half a percent keeps refusing; a flat one still
    /// narrows, so a refusal always ends (L-1976).
    #[test]
    fn a_rising_window_never_narrows_admission() {
        let ceiling = 24_576 * MIB;
        let mut rising = GovernorState::default();
        let mut rss = 22_177 * MIB;
        assert_eq!(rising.step(rss, ceiling), Admission::Refusing);
        for _ in 0..(3 * NARROW_WINDOW) {
            rss += 20 * MIB;
            assert_ne!(rising.step(rss, ceiling), Admission::Narrowed, "admission narrowed with memory rising at {rss}");
        }
        let mut flat = GovernorState::default();
        assert_eq!(flat.step(22_177 * MIB, ceiling), Admission::Refusing);
        let narrowed = (0..NARROW_WINDOW).any(|_| flat.step(22_177 * MIB, ceiling) == Admission::Narrowed);
        assert!(narrowed, "a flat window past the high-water mark did not narrow");
    }

    /// PAST 95% AND RISING, BUILDS STOP AND BACKGROUND WORK PAUSES: the
    /// steps come into force once memory is past 95% and rose over the last
    /// second, are said once, hold while memory stays past the high-water
    /// mark, and end under it. Past 95% and falling, they do not begin.
    #[test]
    fn past_95_percent_builds_stop_and_background_work_pauses() {
        let store = Store::new();
        let mut r = alone_over(holder(&store, 1), &store, None);
        let ceiling = 1000 * MIB;
        r.recent = [960, 958, 955].iter().map(|m| m * MIB).collect();
        assert_eq!(r.press(955 * MIB, ceiling), Press::default(), "falling past 95%: no press");
        r.recent = [950, 955, 962].iter().map(|m| m * MIB).collect();
        assert_eq!(r.press(962 * MIB, ceiling), Press { on: true, began: true }, "rising past 95%: the press begins");
        r.recent = [962, 940].iter().map(|m| m * MIB).collect();
        assert_eq!(r.press(940 * MIB, ceiling), Press { on: true, began: false }, "held past the high-water mark");
        r.recent = [940, 890].iter().map(|m| m * MIB).collect();
        assert_eq!(r.press(890 * MIB, ceiling), Press::default(), "under the high-water mark it ends");
    }

    /// A RESTORE DOES NOT CLIMB BACK PAST WHAT THE LAST RECLAIM CUT WHILE THE
    /// MEMORY THAT FORCED IT IS STILL HELD (ledger L-2055's second cycle,
    /// where the cache's target went from its 2,048 MB floor to its 8,192 MB
    /// cap in eleven seconds, memory climbing with it). The cut is recorded
    /// with what the process held besides the cache; the target may rise
    /// past the cut by no more than that has fallen since.
    #[test]
    fn a_restore_does_not_climb_back_past_what_the_last_reclaim_cut_while_the_memory_that_forced_it_is_still_held() {
        let cut = Cut {
            target: 2_048 * MIB,
            besides: 20_000 * MIB,
        };
        let budget = 8_192 * MIB;
        // The cache fell to its floor; nothing else did.
        assert_eq!(restore_ceiling(Some(cut), budget, 22_048 * MIB, 2_048 * MIB), 2_048 * MIB);
        // A gigabyte of what forced the cut went: a gigabyte more of cache.
        assert_eq!(restore_ceiling(Some(cut), budget, 21_024 * MIB, 2_048 * MIB), 3_072 * MIB);
        // All of it went: the budget.
        assert_eq!(restore_ceiling(Some(cut), budget, 10_000 * MIB, 2_048 * MIB), budget);
        assert_eq!(restore_ceiling(None, budget, 22_000 * MIB, 2_048 * MIB), budget);
    }

    /// A paged store's block cache holding blocks, and a reclaim over it
    /// whose step has just cut the cache's target to its floor, as a step
    /// past the low-water mark does: what the restore's rules (ledger
    /// L-2055's second cycle) are read against. Its directory goes when it
    /// is dropped.
    struct CutCache {
        reclaimer: Reclaimer,
        cache: Arc<engram_store::paged::BlockCache>,
        /// What the process held besides the cache at the cut, in bytes.
        besides: u64,
        dir: std::path::PathBuf,
    }

    impl Drop for CutCache {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// The ceiling the restore tests read against: a GiB, whose reclaim
    /// target, 75%, leaves the restore room at the samples they take.
    const RESTORE_CEILING: u64 = 1024 * MIB;
    /// The block cache's budget there, and its floor.
    const CUT_BUDGET: usize = 32 << 20;
    const CUT_FLOOR: usize = 1 << 20;

    /// A [`CutCache`]: a paged store of 20,000 nodes spilled to `tag`'s
    /// directory, read once so its cache holds blocks past its floor, and
    /// one reclaim step at 600 MiB of the ceiling asking for the cache's
    /// whole budget, taken at wake 0 as `wake` takes one.
    fn cut_cache(tag: &str) -> CutCache {
        cut_cache_at(tag, 600 * MIB)
    }

    /// A [`cut_cache`] whose step was taken with the process at `rss`.
    /// THE PARSED STATEMENTS GIVE WAY BEFORE THE BLOCK CACHE, as many as the
    /// need asks, but none that runs; what went is parsed again to the same
    /// answer; and once they had no more to give they are left thirty
    /// seconds.
    #[test]
    fn the_parsed_statements_give_way_first_and_are_parsed_again_to_the_same_answer() {
        let _scale = small_scale();
        let store = Store::new();
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        run(&g, "UNWIND range(0, 9) AS i CREATE (:Boat {k: i})");
        let caches = engram_cypher::StatementCache::new(64, 1 << 20).within(1 << 30).sharing(2);
        let caches: Vec<Arc<engram_cypher::StatementCache>> = caches.into_iter().map(Arc::new).collect();
        let text = |i: usize| format!("MATCH (n:Boat) WHERE n.k >= {i} RETURN count(n) AS n");
        let ask = |i: usize| {
            let (stmt, hit) = caches[i % 2].parse_reporting((1, 1), &text(i)).expect("parsed");
            (engram_graph::run_stmt(&g, &stmt, BTreeMap::new()).expect("answered").rows, hit)
        };
        let first: Vec<_> = (0..8).map(|i| ask(i).0).collect();
        assert!(ask(3).1, "the control: one kept is not parsed again");
        let (kept, bytes) = caches[0].held_together();
        assert_eq!(kept, 8, "the premise: every statement is kept");
        let mut r = alone_over(holder(&store, 1), &store, None).with_statements(Some(Arc::clone(&caches[0])));
        // For a byte, one of each cache at the most.
        let gave = r.give_way(1 << 30, 1);
        assert!(gave.by_statements > 0 && gave.left == 0, "the parsed statements stayed under pressure: {gave:?}");
        assert!(caches[0].held_together().0 >= 6, "more went than the need asked for");
        // For all there are, with one that runs.
        let runs = caches[1].parse((1, 1), &text(3)).expect("parsed");
        let counted = || counters::MEMORY_RECLAIMED_STATEMENT_CACHE_BYTES.load(Relaxed);
        let before = counted();
        let gave = r.give_way(1 << 30, 1 << 30);
        assert!(gave.by_statements > 0 && gave.by_statements < bytes as u64, "{gave:?}");
        assert!(counted() >= before + gave.by_statements, "what went is on no count");
        assert_eq!(caches[0].held_together().0, 1, "one that runs is held still, and nothing else");
        drop(runs);
        for (i, answer) in first.iter().enumerate() {
            let (again, hit) = ask(i);
            assert_eq!((&again, hit), (answer, i == 3), "statement {i} after it went");
        }
        // Spent, they are left for thirty seconds.
        r.wakes += RESTORE_QUIET - 1;
        assert_eq!(r.give_way(1 << 30, 1 << 30).by_statements, 0, "they were asked again at the next step");
        r.wakes += 1;
        assert!(r.give_way(1 << 30, 1 << 30).by_statements > 0);
        assert_eq!(caches[0].held_together(), (0, 0));
    }

    /// WHERE MEMORY IS REALLY SHORT the parsed statements are not left alone
    /// for their thirty seconds, and what little they give then holds back no
    /// stop; and where the realm holding most runs all of its own, another's
    /// are asked for, and not taken for spent.
    #[test]
    fn the_parsed_statements_are_asked_past_what_runs_and_while_memory_is_short() {
        let _scale = small_scale();
        let store = Store::new();
        let cache = Arc::new(engram_cypher::StatementCache::new(64, 1 << 20).within(1 << 30).sharing(1).remove(0));
        let parse = |realm: u32, i: usize| {
            cache.parse((realm, 1), &format!("MATCH (n:Boat {{k: {i}}}) RETURN n.k AS k")).expect("parsed")
        };
        let run: Vec<_> = (0..12).map(|i| parse(1, i)).collect();
        (0..4).for_each(|i| drop(parse(2, i)));
        let mut r = alone_over(holder(&store, 1), &store, None).with_statements(Some(Arc::clone(&cache)));
        let gave = r.give_way(1 << 30, 1);
        assert!(gave.by_statements > 0, "a realm that runs all it holds stood before one that runs nothing");
        assert_eq!(r.statements_spent_at, None, "they were taken for spent with some left");
        assert!(r.give_way(1 << 30, 1 << 30).by_statements > 0);
        assert_eq!(cache.held_together().0, run.len(), "those that run are held still, and nothing else");

        parse(2, 0);
        assert_eq!(r.give_way(1 << 30, 1 << 30).by_statements, 0, "the premise: spent, they are left alone");
        r.pressed = true;
        r.step(8 << 30, 1 << 30, 8 << 30);
        assert_eq!(cache.held_together().0, run.len(), "they were left alone while memory is short");
        assert!(r.nothing_cold, "a few kilobytes of parsed statements hold back a stop");
    }

    fn cut_cache_at(tag: &str, rss: u64) -> CutCache {
        let dir = std::env::temp_dir().join(format!("engram-restore-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the paged directory");
        let (store, cache) = Store::open_paged_dir(&dir, CUT_BUDGET).expect("open paged");
        cache.set_floor_bytes_for_test(CUT_FLOOR);
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        run(&g, "UNWIND range(1, 20000) AS i CREATE (:A {k: i, s: 'a property of some length, ' + toString(i)})");
        store.seal();
        store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
        run(&Graph::new(store.clone(), Realm(1), Namespace(1)), "MATCH (n:A) RETURN count(n.s) AS n");
        let resident = cache.resident_bytes() as u64;
        assert!(resident > CUT_FLOOR as u64, "the fixture: the cache holds {resident} bytes, not past its floor");
        let mut reclaimer = alone_over(holder(&store, 1), &store, Some(Arc::clone(&cache)));
        reclaimer.last_step = Some(reclaimer.wakes);
        reclaimer.step(rss, CUT_BUDGET as u64, RESTORE_CEILING);
        assert_eq!(cache.target_bytes(), CUT_FLOOR, "the fixture: the step cut the cache's target to its floor");
        assert_eq!(
            reclaimer.cut,
            Some(Cut {
                target: CUT_FLOOR as u64,
                besides: rss - resident,
            }),
            "the fixture: the step recorded its cut"
        );
        CutCache {
            reclaimer,
            cache,
            besides: rss - resident,
            dir,
        }
    }

    /// What the restores held back so far.
    fn restores_held() -> u64 {
        counters::MEMORY_CACHE_RESTORES_HELD.load(Relaxed)
    }

    /// THE RESTORE WAITS THIRTY SECONDS AFTER A STEP (ledger L-2055's second
    /// cycle, where the cache's target climbed from its floor to its cap
    /// within eleven seconds of a fall). Within the quiet window after the
    /// step that cut the cache, a give-back raises nothing, with memory far
    /// under the restore line and the memory that forced the cut gone, and
    /// is counted as held back.
    #[test]
    fn a_restore_within_thirty_seconds_of_a_reclaim_step_raises_nothing() {
        let _scale = small_scale();
        let mut c = cut_cache("quiet");
        c.reclaimer.wakes = RESTORE_QUIET - 1;
        let held = restores_held();
        c.reclaimer.give_back(100 * MIB, RESTORE_CEILING);
        assert_eq!(c.cache.target_bytes(), CUT_FLOOR, "the cache's target was raised within the quiet window");
        assert_eq!(restores_held(), held + 1, "a restore held back by the quiet window was not counted");
    }

    /// THE RESTORE WAITS WHILE STATEMENTS HOLD A TENTH OF THE CEILING: that
    /// memory would be the cache's when the statements need it. Past the
    /// quiet window, with statements and held results holding a tenth or
    /// more, a give-back raises nothing; once they let it go, it raises.
    #[test]
    fn a_restore_raises_nothing_while_statements_hold_a_tenth_of_the_ceiling() {
        let _scale = small_scale();
        let mut c = cut_cache("statements");
        c.reclaimer.wakes = RESTORE_QUIET;
        // What statements hold is the process's, raised here by a tenth of the
        // ceiling. Else only a statement metered under a ceiling moves it, and
        // the lock keeps every large one out: none comes near a tenth.
        c.reclaimer.beside = Beside {
            statements: held_by_statements,
            ..Beside::NOTHING
        };
        let tenth = of_ceiling(RESTORE_CEILING, RESTORE_STATEMENTS_BP);
        engram_graph::stmt_memory::STATEMENT_BYTES.fetch_add(tenth, Relaxed);
        let held = restores_held();
        c.reclaimer.give_back(100 * MIB, RESTORE_CEILING);
        let target = c.cache.target_bytes();
        engram_graph::stmt_memory::STATEMENT_BYTES.fetch_sub(tenth, Relaxed);
        assert_eq!(target, CUT_FLOOR, "the cache's target was raised while statements held a tenth of the ceiling");
        assert_eq!(restores_held(), held + 1, "a restore held back for the statements was not counted");
        c.reclaimer.give_back(100 * MIB, RESTORE_CEILING);
        assert!(c.cache.target_bytes() > CUT_FLOOR, "the control: with the statements gone, the restore raised nothing");
    }

    /// THE RESTORE CLIMBS A 64TH OF THE BUDGET A STEP, so a cache cut to a
    /// quarter of its budget is whole again in about fifty seconds, not
    /// twelve. Once quiet and calm, one give-back raises the target by
    /// exactly that, with room and the cut allowing far more.
    #[test]
    fn once_quiet_and_calm_one_restore_raises_the_cache_by_a_64th_of_its_budget_and_no_more() {
        let _scale = small_scale();
        let mut c = cut_cache("step");
        c.reclaimer.wakes = RESTORE_QUIET;
        c.reclaimer.give_back(100 * MIB, RESTORE_CEILING);
        assert_eq!(
            c.cache.target_bytes(),
            CUT_FLOOR + CUT_BUDGET / RESTORE_STEP_DIVISOR as usize,
            "one restore raised the cache's target by other than a 64th of its budget"
        );
    }

    /// A CUT CACHE CLIMBS BACK WHILE MEMORY STAYS BETWEEN THE RESTORE LINE AND
    /// THE TARGET (ledger L-2430). The raise waited for memory to fall under
    /// the restore line; a server settled over it kept its cut cache. A step
    /// taken at 80% of the ceiling, memory then settled at 72%, over the
    /// restore line and under the target: a raise is made once memory has
    /// stayed there five seconds with admission open, and not before, not
    /// with admission narrowed or refusing, and not past the target. Each of
    /// a raise's holds holds it there too: the thirty seconds after a step,
    /// memory besides the cache rising, statements holding a tenth of the
    /// ceiling.
    #[test]
    fn a_cut_cache_climbs_back_while_memory_stays_between_the_restore_line_and_the_target() {
        let _scale = small_scale();
        let mut c = cut_cache_at("band", pct_of(RESTORE_CEILING, MEMORY_LOW_WATER_PCT));
        let rss = pct_of(RESTORE_CEILING, 72);
        assert!(
            !at_or_under(rss, RESTORE_CEILING, MEMORY_RESTORE_PCT)
                && at_or_under(rss, RESTORE_CEILING, MEMORY_RECLAIM_TARGET_PCT),
            "the fixture: 72% is between the lines"
        );
        // Two figures are the process's, each raised here for one hold: what
        // statements hold, and what the declared indexes pending take. More of
        // either only holds a raise the more, and the raise asked for at the
        // end reads neither.
        c.reclaimer.beside = Beside {
            statements: held_by_statements,
            awaited: let_go_and_awaited,
            ..Beside::NOTHING
        };
        c.reclaimer.wakes = RESTORE_QUIET;
        c.reclaimer.band_calm = RESTORE_AFTER - 1;
        assert!(!c.reclaimer.band_raise(rss, RESTORE_CEILING, true), "raised before memory had stayed in the band 5 s");
        c.reclaimer.band_calm = RESTORE_AFTER;
        assert!(!c.reclaimer.band_raise(rss, RESTORE_CEILING, false), "raised while admission was not open");
        let past = pct_of(RESTORE_CEILING, 76);
        assert!(!c.reclaimer.band_raise(past, RESTORE_CEILING, true), "raised past the reclaim's target");
        // The holds.
        let held = restores_held();
        c.reclaimer.wakes = RESTORE_QUIET - 1;
        assert!(!c.reclaimer.band_raise(rss, RESTORE_CEILING, true), "raised within thirty seconds of a step");
        c.reclaimer.wakes = RESTORE_QUIET;
        c.reclaimer.recent_besides = VecDeque::from([rss - 10 * MIB, rss]);
        assert!(!c.reclaimer.band_raise(rss, RESTORE_CEILING, true), "raised while memory besides the cache rose");
        c.reclaimer.recent_besides = VecDeque::from([rss, rss]);
        let tenth = of_ceiling(RESTORE_CEILING, RESTORE_STATEMENTS_BP);
        engram_graph::stmt_memory::STATEMENT_BYTES.fetch_add(tenth, Relaxed);
        let with_statements = c.reclaimer.band_raise(rss, RESTORE_CEILING, true);
        engram_graph::stmt_memory::STATEMENT_BYTES.fetch_sub(tenth, Relaxed);
        assert!(!with_statements, "raised while statements held a tenth of the ceiling");
        assert!(restores_held() >= held + 3, "the three holds were not each counted as held");
        // The declared indexes pending their rebuild have the room first: with
        // theirs taking all of it, no raise, though none of them was sought.
        let room = pct_of(RESTORE_CEILING, MEMORY_RECLAIM_TARGET_PCT) - rss;
        engram_graph::DECLARED_PENDING_LET_GO_BYTES.fetch_add(room, Relaxed);
        let with_pending = c.reclaimer.band_raise(rss, RESTORE_CEILING, true);
        engram_graph::DECLARED_PENDING_LET_GO_BYTES.fetch_sub(room, Relaxed);
        assert!(!with_pending, "raised into the room of the declared indexes pending their rebuild");
        assert_eq!(c.cache.target_bytes(), CUT_FLOOR, "the cache's target moved where no raise was due");
        // Settled, open, quiet, calm: one raise, of a step and no more, with
        // nothing beside it.
        c.reclaimer.beside = Beside::NOTHING;
        let in_band = counters::MEMORY_CACHE_TARGET_RESTORES_IN_BAND.load(Relaxed);
        assert!(
            c.reclaimer.band_raise(rss, RESTORE_CEILING, true),
            "a cache cut at 80% of the ceiling, memory settled at 72%, was not raised"
        );
        assert_eq!(
            c.cache.target_bytes(),
            CUT_FLOOR + CUT_BUDGET / RESTORE_STEP_DIVISOR as usize,
            "a raise in the band was other than a 64th of the budget"
        );
        assert!(
            counters::MEMORY_CACHE_TARGET_RESTORES_IN_BAND.load(Relaxed) > in_band,
            "a raise in the band was not counted as one"
        );
    }

    /// A RAISE IN THE BAND NEVER GIVES THE CACHE MORE THAN THE ROOM UNDER THE
    /// TARGET (ledger L-2430). Raised again and again with memory held at one
    /// sample, at each of three places in the band, the raises stop by
    /// themselves, and what the process holds with what the cache may still
    /// fill is under the reclaim's target by the grain a band raise leaves.
    #[test]
    fn raises_in_the_band_stop_at_the_room_under_the_reclaims_target() {
        let _scale = small_scale();
        let _neighbour = neighbour();
        let line = pct_of(RESTORE_CEILING, MEMORY_RECLAIM_TARGET_PCT);
        for (tag, rss) in [
            ("room-low", pct_of(RESTORE_CEILING, MEMORY_RESTORE_PCT) + MIB),
            ("room-mid", pct_of(RESTORE_CEILING, 73)),
            ("room-high", line - 2 * MIB),
        ] {
            let mut c = cut_cache_at(tag, pct_of(RESTORE_CEILING, MEMORY_LOW_WATER_PCT));
            c.reclaimer.beside = Beside::NOTHING;
            c.reclaimer.wakes = RESTORE_QUIET;
            c.reclaimer.band_calm = RESTORE_AFTER;
            let mut raises = 0;
            while c.reclaimer.band_raise(rss, RESTORE_CEILING, true) {
                raises += 1;
                assert!(raises <= 2 * RESTORE_STEP_DIVISOR, "{tag}: the raises did not stop");
            }
            assert!(raises >= 1, "{tag}: no raise at all with room under the target");
            let may_hold = rss + c.cache.room_to_fill_bytes() as u64;
            assert!(
                may_hold + BAND_RAISE_GRAIN <= line,
                "{tag}: at {rss} the raises gave the cache room to {may_hold}, past the target {line} less a grain"
            );
        }
    }

    /// NO CYCLE WITHOUT THE LINE (ledger L-2430, the library session's
    /// review). The restore line also kept a raise and the next step apart;
    /// with the room deciding, the reserve does. A model process: what it
    /// holds besides the cache, and a cache that fills to its target at once.
    /// Each wake it takes a step where it is at the reclaim line (the cache
    /// gives what is past the target, to its floor) and otherwise, a second
    /// apart and thirty seconds past a step, raises by the band's rule: a
    /// 64th of the budget, no more than [`restore_room`] with
    /// [`band_reserve`] less the grain. The model leaves out the hold on
    /// memory rising and the five seconds in the band, so it raises more
    /// freely than the server does.
    /// - A base that rises by 8% of the ceiling within ten seconds and falls
    ///   again takes its one step when that rise first meets a full cache,
    ///   and no step in the ten minutes of the same wander after it.
    /// - A larger rise, 12%, takes one step; repeated every minute for five
    ///   more, it takes no other: one step, not a train.
    #[test]
    fn a_base_wandering_within_what_the_reserve_has_seen_takes_no_step_and_a_larger_rise_takes_one() {
        struct Model {
            r: Reclaimer,
            ceiling: u64,
            budget: u64,
            floor: u64,
            target: u64,
            steps: u32,
            last_step: Option<u64>,
        }
        impl Model {
            fn wake(&mut self, besides: u64) {
                self.r.wakes += 1;
                self.r.note_transient(besides);
                let rss = besides + self.target;
                if at_or_above(rss, self.ceiling, MEMORY_LOW_WATER_PCT) {
                    self.steps += 1;
                    self.last_step = Some(self.r.wakes);
                    let need = rss - pct_of(self.ceiling, MEMORY_RECLAIM_TARGET_PCT);
                    self.target = self.target.saturating_sub(need).max(self.floor);
                    return;
                }
                let quiet = self.last_step.is_none_or(|at| self.r.wakes - at >= RESTORE_QUIET);
                if quiet
                    && self.r.wakes.is_multiple_of(RECLAIM_EVERY)
                    && at_or_under(rss, self.ceiling, MEMORY_RECLAIM_TARGET_PCT)
                {
                    let reserve = band_reserve(self.r.transient(), self.ceiling);
                    let (_, room) = restore_room(self.ceiling, rss, 0, 0, 0, reserve);
                    let room = room.saturating_sub(BAND_RAISE_GRAIN);
                    self.target += (self.budget / RESTORE_STEP_DIVISOR).min(room).min(self.budget - self.target);
                }
            }
            /// A minute of the base at `low` with one rise of `by` over five
            /// seconds, held five, fallen over five.
            fn minute(&mut self, low: u64, by: u64) {
                for w in 0..MINUTE {
                    let up = match w {
                        100..=149 => by * (w - 100) / 50,
                        150..=199 => by,
                        200..=249 => by * (250 - w) / 50,
                        _ => 0,
                    };
                    self.wake(low + up);
                }
            }
        }
        let store = Store::new();
        let ceiling = 1024 * MIB;
        let mut m = Model {
            r: alone_over(holder(&store, 1), &store, None),
            ceiling,
            budget: 512 * MIB,
            floor: 16 * MIB,
            target: 16 * MIB,
            steps: 0,
            last_step: None,
        };
        let low = pct_of(ceiling, 40);
        // Three quiet minutes: the cache climbs to the room under the target.
        for _ in 0..3 {
            m.minute(low, 0);
        }
        assert_eq!(m.steps, 0, "a flat base took a step");
        let filled = low + m.target;
        assert!(
            filled + BAND_RAISE_GRAIN <= pct_of(ceiling, MEMORY_RECLAIM_TARGET_PCT)
                && filled > pct_of(ceiling, MEMORY_RESTORE_PCT),
            "the model: a flat base left the cache at {filled}, not in the band under the target"
        );
        // The wander: its first rise meets the full cache and takes a step; the
        // reserve then holds its room.
        let wander = pct_of(ceiling, 8);
        m.minute(low, wander);
        let after_first = m.steps;
        assert_eq!(after_first, 1, "the first rise of 8% onto a cache filled to the target took {after_first} steps");
        for _ in 0..10 {
            m.minute(low, wander);
        }
        assert_eq!(m.steps, after_first, "a base wandering within what the reserve had seen took a step");
        assert!(m.target > m.floor, "the model: the cache never climbed back between the wander's rises");
        // A larger rise: one step, and no other while it is remembered.
        let larger = pct_of(ceiling, 12);
        m.minute(low, larger);
        assert_eq!(m.steps, after_first + 1, "a rise larger than any seen took other than one step");
        for _ in 0..5 {
            m.minute(low, larger);
        }
        assert_eq!(m.steps, after_first + 1, "the same larger rise, repeated, took a train of steps");
    }

    /// The sample at which the room under the reclaim's target is `left`, with
    /// `unfilled` left to the cache and `beside` on its way or awaited.
    fn sample_leaving(left: u64, unfilled: u64, beside: u64) -> u64 {
        pct_of(RESTORE_CEILING, MEMORY_RECLAIM_TARGET_PCT)
            .checked_sub(left + unfilled + beside)
            .expect("the fixture: the room is under the target")
    }

    /// What one restore raises a cut cache's target by, `tag`'s, with
    /// `beside` as all the reclaimer reads beside it, at the sample `rss`
    /// makes of the room the cache has still to fill.
    fn raised_beside(tag: &str, beside: Beside, rss: impl Fn(u64) -> u64) -> u64 {
        let mut c = cut_cache(tag);
        c.reclaimer.wakes = RESTORE_QUIET;
        c.reclaimer.beside = beside;
        let rss = rss(c.cache.room_to_fill_bytes() as u64);
        c.reclaimer.give_back(rss, RESTORE_CEILING);
        (c.cache.target_bytes() - CUT_FLOOR) as u64
    }

    /// A RESTORE'S RAISE IS SHORTENED BY THE BUILDS IN FLIGHT AND THE INDEXES
    /// PUBLISHED SINCE THE SAMPLE (ledger L-1975's path, L-2065). What the
    /// builds in flight reserved and what was published since the governor's
    /// last sample is memory the process will hold that the sample does not
    /// show yet: the room a restore raises the cache's target into is taken
    /// short by both, as a build is judged. Past the quiet window, calm, the
    /// cut's memory gone, with the room under the reclaim target less a
    /// reservation in flight and the bytes published since leaving less than
    /// a step: one give-back raises the target by that room, not a step.
    #[test]
    fn a_restores_raise_is_shortened_by_the_builds_in_flight_and_the_indexes_published_since_the_sample() {
        let _scale = small_scale();
        let _neighbour = neighbour();
        const LANDING: u64 = 600 * MIB;
        let room = 256u64 << 10;
        assert!(room < (CUT_BUDGET / RESTORE_STEP_DIVISOR as usize) as u64, "the fixture: the room left is under a step");
        // What is on its way is a figure of the test's own: the builds beside it
        // move the process's.
        let on_its_way = Beside {
            landing: || LANDING,
            ..Beside::NOTHING
        };
        let raised = raised_beside("building", on_its_way, |unfilled| sample_leaving(room, unfilled, LANDING));
        assert_eq!(
            raised, room,
            "a restore with a build in flight and indexes published since the sample raised the cache's target by \
             {raised} bytes, not the {room} they leave"
        );
        // And the process's, which a server's reclaimer reads, is what the builds
        // in flight reserved and what was published, both of them something here.
        let published = 128u64 << 10;
        MEMORY_PUBLISHED_SINCE_SAMPLE.fetch_add(published, Relaxed);
        let parts = || engram_graph::builds_in_flight().bytes + MEMORY_PUBLISHED_SINCE_SAMPLE.load(Relaxed);
        let (read, adds_up) = (landing(), adds_up(landing, parts));
        MEMORY_PUBLISHED_SINCE_SAMPLE.fetch_sub(published, Relaxed);
        assert!(read >= 4 * MIB + published, "the fixture: a build's 4 MiB or what was published is not in {read}");
        assert!(adds_up, "what is on its way is not what the builds in flight reserved and what was published");
    }

    /// What the declared indexes, the adjacency tables and the undeclared
    /// indexes let go of and sought since held, in the whole process.
    fn sought_since() -> u64 {
        engram_graph::declared_sought_let_go_bytes()
            + engram_graph::adjacency_sought_let_go_bytes()
            + engram_graph::undeclared_sought_let_go_bytes()
    }

    /// A RESTORE'S RAISE LEAVES THE ROOM OF THE DECLARED INDEXES STATEMENTS
    /// STILL SEEK (batch 3p, E1). On a loaded server the block cache's target was
    /// cut to 2,048 MB and was back near 8 GB within three minutes: the
    /// restore raised it into the room the reclaim had taken from declared
    /// indexes statements went on seeking, maintenance rebuilt them, and the
    /// next step shed them again, round after round, while the dual-write
    /// follower applied 8 writes in 11 minutes. Past the quiet window, calm,
    /// the cut's memory gone, with the room under the reclaim target less
    /// what such indexes held leaving less than a step: one give-back raises
    /// the target by what is left, not a step; once they are built again, by
    /// a step.
    #[test]
    fn a_restores_raise_leaves_the_room_of_the_declared_indexes_statements_still_seek() {
        let _scale = small_scale();
        let _neighbour = neighbour();
        const SOUGHT: u64 = 600 * MIB;
        let left = 256u64 << 10;
        assert!(left < (CUT_BUDGET / RESTORE_STEP_DIVISOR as usize) as u64, "the fixture: the room left is under a step");
        // What is awaited is a figure of the test's own.
        let sought = Beside {
            awaited: |in_band| if in_band { 0 } else { SOUGHT },
            ..Beside::NOTHING
        };
        let raised = raised_beside("sought", sought, |unfilled| sample_leaving(left, unfilled, SOUGHT));
        assert_eq!(
            raised, left,
            "a restore raised the cache's target by {raised} bytes into the room of declared indexes statements still \
             seek, not the {left} bytes left beside them"
        );
        // And the process's, which a server's reclaimer reads, is what each kind
        // sought since held, the declared indexes among them.
        engram_graph::DECLARED_SOUGHT_LET_GO_BYTES.fetch_add(4 * MIB, Relaxed);
        let (read, adds_up) = (let_go_and_awaited(false), adds_up(|| let_go_and_awaited(false), sought_since));
        engram_graph::DECLARED_SOUGHT_LET_GO_BYTES.fetch_sub(4 * MIB, Relaxed);
        assert!(read >= 4 * MIB, "the fixture: 4 MiB sought since are not in {read}");
        assert!(adds_up, "what is awaited is not what the structures let go of and sought since held");
    }

    /// A RESTORE'S RAISE LEAVES THE ROOM OF THE ADJACENCY TABLES STATEMENTS
    /// STILL SEEK (ledger L-2133), as it leaves the declared indexes'. On
    /// A loaded server each reclaim step shed 500 to 1,100 MB of adjacency and
    /// declared indexes, the cache's restore raised its target back into
    /// that room, the next statements rebuilt the tables, and the next step
    /// shed them again. With the room under the reclaim target less what
    /// such tables held leaving less than a step, one give-back raises the
    /// target by what is left.
    #[test]
    fn a_restores_raise_leaves_the_room_of_the_adjacency_tables_statements_still_seek() {
        let _scale = small_scale();
        let _neighbour = neighbour();
        const SOUGHT: u64 = 600 * MIB;
        let left = 256u64 << 10;
        assert!(left < (CUT_BUDGET / RESTORE_STEP_DIVISOR as usize) as u64, "the fixture: the room left is under a step");
        // What is awaited is a figure of the test's own.
        let sought = Beside {
            awaited: |in_band| if in_band { 0 } else { SOUGHT },
            ..Beside::NOTHING
        };
        let raised = raised_beside("sought-adjacency", sought, |unfilled| sample_leaving(left, unfilled, SOUGHT));
        assert_eq!(
            raised, left,
            "a restore raised the cache's target by {raised} bytes into the room of adjacency tables statements \
             still seek, not the {left} bytes left beside them"
        );
        // And the process's, which a server's reclaimer reads, is what each kind
        // sought since held, the adjacency tables among them.
        engram_graph::ADJACENCY_SOUGHT_LET_GO_BYTES.fetch_add(4 * MIB, Relaxed);
        let (read, adds_up) = (let_go_and_awaited(false), adds_up(|| let_go_and_awaited(false), sought_since));
        engram_graph::ADJACENCY_SOUGHT_LET_GO_BYTES.fetch_sub(4 * MIB, Relaxed);
        assert!(read >= 4 * MIB, "the fixture: 4 MiB sought since are not in {read}");
        assert!(adds_up, "what is awaited is not what the structures let go of and sought since held");
    }

    /// THE CACHE'S RESTORE IS HELD WHILE MEMORY RISES (ledger L-2085). Past
    /// the quiet window after a step, with what forced the cut gone, a
    /// give-back raised the cache's target by a step whatever memory was
    /// doing: on a loaded server the target climbed from 2,176 to 5,248 MB within
    /// thirty seconds of a reclaim wave while unmetered statements grew
    /// unattributed memory from 6,100 to 13,034 MB. While memory rose over
    /// the last second it raises nothing, and is counted as held back.
    #[test]
    fn the_caches_restore_is_held_while_memory_rises() {
        let _scale = small_scale();
        let mut c = cut_cache("rising");
        c.reclaimer.wakes = RESTORE_QUIET;
        // Memory besides the cache rising over the last second.
        c.reclaimer.recent_besides.clear();
        c.reclaimer.recent_besides.push_back(100 * MIB);
        c.reclaimer.recent_besides.push_back(160 * MIB);
        let held = restores_held();
        c.reclaimer.give_back(160 * MIB, RESTORE_CEILING);
        assert_eq!(c.cache.target_bytes(), CUT_FLOOR, "the cache's restore raised its target while memory rose");
        assert_eq!(restores_held(), held + 1, "a restore held back while memory rose was not counted");
        // Flat again: the restore takes its step.
        c.reclaimer.recent_besides.clear();
        c.reclaimer.recent_besides.push_back(100 * MIB);
        c.reclaimer.recent_besides.push_back(100 * MIB);
        c.reclaimer.give_back(100 * MIB, RESTORE_CEILING);
        assert_eq!(
            c.cache.target_bytes(),
            CUT_FLOOR + CUT_BUDGET / RESTORE_STEP_DIVISOR as usize,
            "with memory flat, the restore did not raise the cache by a step"
        );
    }

    /// A RESTORE KEEPS ROOM FOR THE LARGEST RISE OF THE LAST TEN MINUTES PAST
    /// THE BAND (ledger L-2390). On a loaded server the restores raised the cache's
    /// target from 8,807 to 11,879 MB with memory at 33,512 MiB, and twelve
    /// seconds later a step was taken at 39,434 MiB: what statements grew into
    /// was larger than the band between the reclaim's target and its line.
    /// Past the quiet window, calm, the cut's memory gone, with a rise noted
    /// that is larger than the band by the room under the target less `left`:
    /// one give-back raises the target by `left`, not a step, and that rise,
    /// seen again on top of all the cache may now take, stays under the line.
    #[test]
    fn a_restores_raise_keeps_room_for_the_largest_rise_of_the_last_ten_minutes_past_the_band() {
        let _scale = small_scale();
        let _neighbour = neighbour();
        let mut c = cut_cache("transient");
        c.reclaimer.wakes = RESTORE_QUIET;
        let rss = 100 * MIB;
        let unfilled = c.cache.room_to_fill_bytes() as u64;
        let (target, line) = (
            pct_of(RESTORE_CEILING, MEMORY_RECLAIM_TARGET_PCT),
            pct_of(RESTORE_CEILING, MEMORY_LOW_WATER_PCT),
        );
        let left = 256u64 << 10;
        let rise = (line - target) + (target - rss - unfilled - left);
        // Memory besides the cache up by `rise` within a wake, and down again.
        c.reclaimer.note_transient(rss);
        c.reclaimer.note_transient(rss + rise);
        c.reclaimer.note_transient(rss);
        assert_eq!(c.reclaimer.transient(), rise, "the rise noted");
        let held = restores_held();
        c.reclaimer.give_back(rss, RESTORE_CEILING);
        let raised = (c.cache.target_bytes() - CUT_FLOOR) as u64;
        assert!(left < (CUT_BUDGET / RESTORE_STEP_DIVISOR as usize) as u64, "the fixture: the room left is under a step");
        assert_eq!(
            raised, left,
            "a restore raised the cache's target by {raised} bytes into the room the largest rise of the last ten \
             minutes took past the band, not the {left} bytes left beside it"
        );
        assert!(
            rss + unfilled + raised + rise <= line,
            "the rise, seen again on top of all the cache may now take, crosses the reclaim line"
        );
        assert_eq!(restores_held(), held, "a restore that raised the target was counted as held");
        // With the room left taken, the next raises nothing and is counted as held.
        c.reclaimer.give_back(rss + raised, RESTORE_CEILING);
        assert_eq!((c.cache.target_bytes() - CUT_FLOOR) as u64, raised, "a second restore raised past the reserve");
        assert_eq!(restores_held(), held + 1, "a restore held for the reserve was not counted");
    }

    /// THE RESERVE IS THE LARGEST RISE WITHIN TEN SECONDS, PAST THE BAND, AND
    /// IS FORGOTTEN AFTER TEN MINUTES (ledger L-2390). A rise spread over more
    /// than ten seconds counts only by what it rose within ten; one no larger
    /// than the band between the reclaim's target and its line reserves
    /// nothing; and ten minutes after the largest, it is no longer held.
    #[test]
    fn the_restores_reserve_is_the_largest_rise_within_ten_seconds_past_the_band_for_ten_minutes() {
        fn wake(r: &mut Reclaimer, besides: u64) {
            r.wakes += 1;
            r.note_transient(besides);
        }
        let store = Store::new();
        let mut r = alone_over(holder(&store, 1), &store, None);
        let ceiling = 1000 * MIB;
        // 800 MiB less 750: 50 MiB.
        let band = pct_of(ceiling, MEMORY_LOW_WATER_PCT) - pct_of(ceiling, MEMORY_RECLAIM_TARGET_PCT);
        let mut at = 100 * MIB;
        // A slow climb, 1 MiB a wake for thirty seconds: 100 MiB within any ten.
        for _ in 0..300 {
            at += MIB;
            wake(&mut r, at);
        }
        assert_eq!(r.transient(), 100 * MIB, "a slow climb counted by other than its rise within ten seconds");
        assert_eq!(restore_reserve(r.transient(), ceiling, at), 100 * MIB - band, "the reserve: the rise past the band");
        // Flat for ten minutes and more: forgotten.
        for _ in 0..(TRANSIENT_MINUTES as u64 * MINUTE + MINUTE) {
            wake(&mut r, at);
        }
        assert_eq!(r.transient(), 0, "a rise was held past ten minutes");
        assert_eq!(restore_reserve(r.transient(), ceiling, at), 0);
        // A rise within the band, within a wake, and back: it reserves nothing.
        wake(&mut r, at + band);
        wake(&mut r, at);
        assert_eq!(r.transient(), band, "the rise within the band");
        assert_eq!(restore_reserve(r.transient(), ceiling, at), 0, "a rise within the band reserved room");
        // A rise past the band: the reserve is what it took past the band.
        wake(&mut r, at + band + 80 * MIB);
        wake(&mut r, at);
        assert_eq!(r.transient(), band + 80 * MIB, "the rise past the band");
        assert_eq!(restore_reserve(r.transient(), ceiling, at), 80 * MIB, "the reserve: the rise past the band");
        // The same rise from memory nearer the line, where it would cross the line even with the cache never
        // raised again: holding the cache low would spare no step, so nothing is reserved.
        let line = pct_of(ceiling, MEMORY_LOW_WATER_PCT);
        let near = line - band;
        assert_eq!(
            restore_reserve(r.transient(), ceiling, near),
            0,
            "a rise the cache cannot keep under the line was reserved"
        );
        assert_eq!(
            restore_reserve(r.transient(), ceiling, line - r.transient()),
            80 * MIB,
            "the rise that just stays under the line"
        );
    }

    /// A CUT IS NO RISE (the library session's review of ledger L-2390). A
    /// step lowers what the block cache holds at once and the process's
    /// memory only as the allocator gives its pages back, so at the wakes
    /// after it the memory besides the cache seems to rise by the cut. Past a
    /// fall of 64 MiB or more in what the cache holds, rises are measured
    /// afresh: the cut with memory unchanged reserves nothing, a rise after
    /// it counts from the sample after the cut, and a smaller eviction does
    /// not reset the window.
    #[test]
    fn a_cut_of_the_cache_is_not_a_rise_of_the_memory_besides_it() {
        fn wake(r: &mut Reclaimer, rss: u64, cache: u64) {
            r.wakes += 1;
            r.note_besides(rss, cache);
        }
        let store = Store::new();
        let mut r = alone_over(holder(&store, 1), &store, None);
        for _ in 0..20 {
            wake(&mut r, 1000 * MIB, 500 * MIB);
        }
        assert_eq!(r.transient(), 0, "flat");
        // A cut of 400 MiB, memory unchanged at the wakes after it.
        for _ in 0..20 {
            wake(&mut r, 1000 * MIB, 100 * MIB);
        }
        assert_eq!(r.transient(), 0, "the cut was taken for a rise of the memory besides the cache");
        // A rise after the cut, counted from the sample after it.
        wake(&mut r, 1300 * MIB, 100 * MIB);
        assert_eq!(r.transient(), 300 * MIB, "the rise after the cut");
        // An eviction of 40 MiB does not reset the window: the rise counts from 900 MiB still.
        wake(&mut r, 1300 * MIB, 60 * MIB);
        assert_eq!(r.transient(), 340 * MIB, "a small eviction reset the window");
    }

    /// The memory line's figures of the memory besides the block cache at
    /// the reclaim's own grain ([`BesidesSinceLine`]): the highest reading
    /// at a wake since the last line, and the largest rise from one wake to
    /// the next. A take starts them again, and a reading with nothing to rise
    /// from adds no rise.
    #[test]
    fn the_memory_line_takes_the_highest_reading_and_the_largest_rise_between_wakes() {
        let line = BesidesSinceLine::new();
        assert_eq!(line.take(), None, "no wake: nothing to name");
        line.note(1_000 * MIB, None);
        line.note(1_300 * MIB, Some(1_000 * MIB));
        line.note(1_200 * MIB, Some(1_300 * MIB));
        line.note(1_250 * MIB, Some(1_200 * MIB));
        assert_eq!(line.take(), Some((1_300 * MIB, 300 * MIB)));
        assert_eq!(line.take(), None, "a take starts them again");
        line.note(2_000 * MIB, None);
        assert_eq!(line.take(), Some((2_000 * MIB, 0)), "a reading with nothing to rise from");
    }

    /// A CUT IS NEITHER A PEAK NOR A RISE ON THE LINE. Right after a cut the
    /// process still holds the cut's pages, so rss less what the cache holds
    /// stands above the rest of memory by what memory does not show fallen
    /// yet. The line reads it less that: at the crossing, nothing pending,
    /// rss less the cache; after the cut, the same.
    #[test]
    fn a_cut_is_neither_a_peak_nor_a_rise_of_the_memory_besides_the_cache_on_the_line() {
        let store = Store::new();
        let mut r = alone_over(holder(&store, 1), &store, None);
        let ceiling = 100_000 * MIB;
        // The crossing: rss 10,000 MiB, the cache 4,000.
        r.note_besides_for_line(10_000 * MIB, 4_000 * MIB, ceiling, false);
        assert_eq!(r.besides_before, Some(6_000 * MIB), "at the crossing: rss less the cache");
        // The cut: the cache down to 1,500, its 2,500 MiB let go of and not shown, rss as it was.
        r.unshown.push(1, 0, 10_000 * MIB, 2_500 * MIB, 0, 0);
        assert_eq!(r.pending(10_000 * MIB, ceiling), 2_500 * MIB, "the fixture: the cut is pending");
        r.note_besides_for_line(10_000 * MIB, 1_500 * MIB, ceiling, true);
        assert_eq!(r.besides_before, Some(6_000 * MIB), "the cut's pages were read as memory besides the cache");
    }

    /// A RESTORE WITH NO ROOM FOR ANOTHER REASON IS NOT THE RESERVE'S (the
    /// library session's review of ledger L-2390): held back by the room the
    /// declared indexes statements seek take, with a reserve held too, it
    /// raises nothing and is not counted as held, so the counter says what the
    /// reserve and the cut's memory held alone.
    #[test]
    fn a_restore_with_no_room_for_another_reason_is_not_counted_as_held_by_the_reserve() {
        let _scale = small_scale();
        let mut c = cut_cache("not-the-reserve");
        c.reclaimer.wakes = RESTORE_QUIET;
        // What is awaited is the process's, raised here by all the room: more
        // of it leaves no room too.
        c.reclaimer.beside.awaited = let_go_and_awaited;
        let rss = 100 * MIB;
        let unfilled = c.cache.room_to_fill_bytes() as u64;
        let sought = pct_of(RESTORE_CEILING, MEMORY_RECLAIM_TARGET_PCT) - rss - unfilled;
        let band = pct_of(RESTORE_CEILING, MEMORY_LOW_WATER_PCT) - pct_of(RESTORE_CEILING, MEMORY_RECLAIM_TARGET_PCT);
        c.reclaimer.note_transient(rss);
        c.reclaimer.note_transient(rss + band + MIB);
        assert_eq!(restore_reserve(c.reclaimer.transient(), RESTORE_CEILING, rss), MIB, "the fixture: a reserve held");
        engram_graph::DECLARED_SOUGHT_LET_GO_BYTES.fetch_add(sought, Relaxed);
        let held = restores_held();
        c.reclaimer.give_back(rss, RESTORE_CEILING);
        let target = c.cache.target_bytes();
        engram_graph::DECLARED_SOUGHT_LET_GO_BYTES.fetch_sub(sought, Relaxed);
        assert_eq!(target, CUT_FLOOR, "a restore raised the cache's target with no room under the reclaim's target");
        assert_eq!(restores_held(), held, "a restore with no room for another reason was counted as held");
    }

    /// A PERSIST WAITS WHILE THE RECLAIM IS AT WORK OR WHAT IT LET GO OF IN ITS
    /// GRAPH WAITS TO BE REBUILT, FOR A BOUNDED TIME (ledger L-2064 and its
    /// review). A derived sidecar written then holds the subset the reclaim
    /// left, and every later start adopts that subset; but the file on disk is
    /// refused once the sealed set moves, so a wait with no end left the next
    /// start nothing to adopt.
    #[test]
    fn a_persist_waits_while_the_reclaim_is_at_work_or_what_it_let_go_of_waits() {
        assert!(persist_waits_for(true, 0, 0), "a persist ran while the reclaim was at work");
        assert!(persist_waits_for(false, 3, 0), "a persist ran while declared indexes let go of waited to be rebuilt");
        assert!(!persist_waits_for(false, 0, 0), "a calm server's persist waited");
        assert!(
            persist_waits_for(false, 3, PERSIST_PRESSURE_WAIT_SECS - 1),
            "a persist ran before its wait's bound"
        );
        assert!(
            !persist_waits_for(true, 3, PERSIST_PRESSURE_WAIT_SECS),
            "a persist waited past its bound: the file on disk names a sealed set that has moved"
        );
    }

    /// A PERSIST'S WAIT IS BOUNDED FROM THE START OF ITS OWN WAVE OF PRESSURE
    /// (the review of ledger L-2064). A graph whose persist waited under
    /// pressure was forgotten only when its persist was next asked with the
    /// pressure passed, and its persist is asked only while it is settled and
    /// idle: one written through a calm spell kept the second its first wait
    /// began, and under a second wave of pressure past the bound, settled and
    /// idle at last, its persist ran at once, with the reclaim at work. Each
    /// ticked wake forgets every graph pressure no longer holds.
    #[test]
    fn a_persists_wait_is_bounded_from_the_start_of_its_own_wave_of_pressure() {
        let key = (Realm(1), Namespace(1));
        let mut waits = PersistWaits::default();
        // Pressure, the graph settled and idle: its persist waits.
        waits.tick_of([(key, 0)].into_iter(), true);
        assert!(waits.waits_at(key, true, 0, 0), "a persist ran while the reclaim was at work");
        // Still pressure, then a calm spell, the graph being written
        // throughout: its persist is not asked.
        waits.tick_of([(key, 0)].into_iter(), true);
        waits.tick_of([(key, 0)].into_iter(), false);
        // Pressure again, past the bound since the first wave began, and the
        // graph settled and idle under it.
        let later = PERSIST_PRESSURE_WAIT_SECS + 100;
        waits.tick_of([(key, 0)].into_iter(), true);
        assert!(
            waits.waits_at(key, true, 0, later),
            "a persist under a second wave of pressure ran at once, its wait measured from the first wave's start"
        );
        // That wave's own bound still ends its wait.
        waits.tick_of([(key, 0)].into_iter(), true);
        assert!(
            !waits.waits_at(key, true, 0, later + PERSIST_PRESSURE_WAIT_SECS),
            "a persist waited past its own wave's bound"
        );
        // A graph the server no longer holds is forgotten.
        waits.tick_of(std::iter::empty(), true);
        assert!(waits.0.is_empty(), "a graph let go of still waits: {:?}", waits.0);
    }

    /// A DECLARED INDEX'S RESTORE IS NEVER STARTED PAST THE REFUSAL LINE, NOR
    /// WHILE THE RECLAIM IS AT WORK (ledger L-2085). On a loaded server
    /// the reclaim rebuilt 20 declared indexes it had let go of at 22,724 MB
    /// of a 24,576 MiB ceiling, past the 90% line where statements were
    /// refused, in the millisecond a 21 MB build was declined: it was asked
    /// once memory had stayed at the restore line, and run at the
    /// maintenance thread's next wake whatever memory had done since.
    #[test]
    fn a_declared_restore_is_never_started_past_the_refusal_line_nor_while_the_reclaim_is_at_work() {
        let now = 1_800_000_000_000u64;
        assert!(!declared_restore_may_run_at(22_724, 24_576, 0, now), "a declared restore was started at 92%");
        assert!(
            !declared_restore_may_run_at(19_000, 24_576, now - 3_000, now),
            "a declared restore was started three seconds after a reclaim step, while the reclaim was at work"
        );
        assert!(declared_restore_may_run_at(19_000, 24_576, now - 6_000, now), "a quiet server under the line");
        assert!(declared_restore_may_run_at(19_000, 24_576, 0, now), "a server that never stepped");
        assert!(declared_restore_may_run_at(30_000, 0, 0, now), "no ceiling governs nothing");
    }

    /// THROUGH A STEP AND A RESTORE, THE CACHE DOES NOT CLIMB BACK INTO THE
    /// ROOM THE STEP MADE while the memory that forced the cut is still
    /// held: past the quiet window, with what the process holds besides the
    /// cache as it was at the cut, a give-back raises nothing and is counted
    /// as held back; once that memory falls by two MiB, the target may rise
    /// past the cut, by a step.
    #[test]
    fn through_a_step_and_a_restore_the_cache_stays_at_its_cut_while_what_forced_it_is_held() {
        let _scale = small_scale();
        let mut c = cut_cache("ceiling");
        c.reclaimer.wakes = RESTORE_QUIET;
        let resident = c.cache.resident_bytes() as u64;
        let held = restores_held();
        c.reclaimer.give_back(c.besides + resident, RESTORE_CEILING);
        assert_eq!(c.cache.target_bytes(), CUT_FLOOR, "the cache climbed back while the memory that forced its cut was held");
        assert_eq!(restores_held(), held + 1, "a restore held back by the cut was not counted");
        c.reclaimer.give_back(c.besides - 2 * MIB + resident, RESTORE_CEILING);
        assert_eq!(
            c.cache.target_bytes(),
            CUT_FLOOR + CUT_BUDGET / RESTORE_STEP_DIVISOR as usize,
            "with two MiB of what forced the cut gone, the restore did not raise the cache by a step"
        );
    }

    /// THE VICTIM IS TAKEN FROM THE REALM HOLDING MOST, at 10,000 realms
    /// (owner item 48): of the realm whose holders hold the most together,
    /// its largest holder a stop can take — not the largest holder of the
    /// process, which another realm's many small statements outweigh — and
    /// never one under the floor, nor one whose write took effect.
    #[test]
    fn the_victim_is_taken_from_the_realm_holding_most() {
        let look = |id: u64, realm: u32, held: u64, stoppable: bool| HolderLook {
            id,
            kind: HolderKind::Statement,
            realm,
            held,
            building: 0,
            stoppable,
            storm_key: 0,
            stopped: false,
        };
        let mut holders = Vec::new();
        for realm in 1..=10_000u32 {
            holders.push(look(u64::from(realm), realm, 10 * MIB, true));
        }
        // Realm 7 holds the most together, in many statements.
        for i in 0..20 {
            holders.push(look(100_000 + i, 7, 90 * MIB, true));
        }
        // Realm 9 holds the largest single statement, and less together.
        holders.push(look(200_000, 9, 900 * MIB, true));
        // Realm 7's largest took effect: never stopped.
        holders.push(look(300_000, 7, 1_500 * MIB, false));
        let t = std::time::Instant::now();
        let victim = pick_victim(&holders, 64 * MIB).expect("a victim");
        assert!(t.elapsed() < std::time::Duration::from_millis(500), "choosing over 10,000 realms took {:?}", t.elapsed());
        assert_eq!(victim.realm, 7, "the victim was not taken from the realm holding most: {victim:?}");
        assert!(victim.stoppable && victim.held == 90 * MIB, "not realm 7's largest stoppable holder: {victim:?}");
        assert!(pick_victim(&holders[..10_000], 64 * MIB).is_none(), "a holder under the floor was stopped");
    }

    /// A STATEMENT IS WEIGHED WITH THE BUILDS ITS THREADS RUN, AND AN IDLE
    /// TRANSACTION IS A HOLDER LIKE ANY (ledger L-2056's review). A
    /// membership rebuild a statement triggers is reserved in the build
    /// budget and was counted against no statement, so the reclaim never
    /// saw it when it chose whom to stop; nor did it see an explicit
    /// transaction's buffered writes between its statements. Realm 3's
    /// statement holds little itself and runs a 600 MiB rebuild; realm 4's
    /// transaction, idle, holds 500 MiB; realm 5's statements hold 400 MiB
    /// together. The rebuild's statement is chosen first, then the
    /// transaction.
    #[test]
    fn a_statement_is_weighed_with_the_builds_it_runs_and_an_idle_transaction_is_a_holder() {
        let look = |id: u64, kind: HolderKind, realm: u32, held: u64, building: u64| HolderLook {
            id,
            kind,
            realm,
            held,
            building,
            stoppable: true,
            storm_key: 0,
            stopped: false,
        };
        let mut holders = vec![
            look(1, HolderKind::Statement, 3, 4 * MIB, 600 * MIB),
            look(2, HolderKind::Transaction, 4, 500 * MIB, 0),
        ];
        for i in 0..4 {
            holders.push(look(10 + i, HolderKind::Statement, 5, 100 * MIB, 0));
        }
        let victim = pick_victim(&holders, 64 * MIB).expect("a victim");
        assert_eq!(victim.id, 1, "the statement running a 600 MiB rebuild was not weighed with it: {victim:?}");
        let victim = pick_victim(&holders[1..], 64 * MIB).expect("a victim");
        assert_eq!(victim.id, 2, "an idle transaction holding most was not chosen: {victim:?}");
    }

    /// A DIGEST STOPPED THREE TIMES IS REFUSED ONLY IN ITS OWN REALM, for as
    /// long as its refusal says to wait: the same kind in another realm is
    /// not, and after it it is refused no more. Stopped again within the
    /// minute, it is refused again at once.
    #[test]
    fn a_digest_stopped_three_times_is_refused_only_in_its_own_realm() {
        let _scale = small_scale();
        let mut s = Storms::default();
        let key = 0xfa3d_6243_70ca_ebed;
        assert!(!s.note_stop(1, key, 10));
        assert!(!s.note_stop(1, key, 20));
        assert!(!s.note_stop(2, key, 25), "another realm's stop counted toward realm 1's");
        assert!(s.note_stop(1, key, 30), "a third stop in a minute did not refuse its kind");
        assert!(s.refused(1, key) && !s.refused(2, key), "refused in a realm it was not stopped in three times");
        s.expire(30 + STORM_REFUSED - 1);
        assert!(s.refused(1, key), "refused for less than its refusal says to wait");
        s.expire(30 + STORM_REFUSED);
        assert!(!s.refused(1, key), "refused for longer than its refusal says to wait");
        assert!(s.note_stop(1, key, 30 + STORM_REFUSED + 5), "stopped again within the minute, its kind ran on");
        s.expire(30 + 2 * STORM_REFUSED + 5);
        assert!(!s.refused(1, key));
        s.expire(30 + STORM_REFUSED + 5 + MINUTE);
        assert!(!s.note_stop(1, key, 40 + STORM_REFUSED + MINUTE), "a minute with no stop was not forgotten");
        engram_graph::stmt_memory::set_stormed(std::collections::BTreeSet::new());
    }

    /// A CALM SERVER WITH NOTHING PENDING ASKS FOR NO RESTORE (ledger
    /// L-2011). The reclaim asked the maintenance thread for a restore every
    /// calm second whether or not anything was pending, and the restore then
    /// listed every graph and took its holder's lock once a graph, at 10,000
    /// tenants every five seconds. It asks only while a declared index it
    /// let go of is still to be built again.
    #[test]
    fn a_calm_server_with_nothing_pending_asks_for_no_restore() {
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, 4);
        let mut r = alone_over(Arc::clone(&held), &store, None);
        let _ = take_restore_wanted();
        assert_eq!(engram_graph::declared_let_go_pending(), 0, "the fixture: nothing is pending");
        r.give_back(0, 1 << 30);
        assert_eq!(take_restore_wanted(), None, "a restore was asked for with nothing pending");
        let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
        run(&g, "UNWIND range(1, 200) AS i CREATE (:A {k: i})");
        run(&g, "CREATE INDEX a_k FOR (n:A) ON (n.k)");
        let _ = g.warm();
        assert_eq!(g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 1, "the fixture");
        r.give_back(0, 1 << 30);
        assert_eq!(
            take_restore_wanted(),
            Some(MEMORY_LOW_WATER_PCT),
            "no restore was asked for with an index pending, held under the low-water mark"
        );
    }

    /// WHAT NO STATEMENT READ SINCE IT WAS BUILT GOES BEFORE THE BLOCK CACHE
    /// (the unread-first unit). On a loaded server a start's warm built every
    /// adjacency table, 8.7 GB allocated where the workload reads about 1.4
    /// GB, and the steps after it took every byte they freed from the block
    /// cache, which every statement reads through, while those tables were
    /// held. Here a paged store's cache holds blocks past its floor, and a
    /// graph holds adjacency tables and a membership the warm built that no
    /// statement has read, past their grace. A step asked for what they hold
    /// lets go of them all, counts them, and leaves the cache's target where
    /// it was, with no cut remembered. The warm builds them again, and a step
    /// asked for 64 KiB more than they hold lets go of them all and cuts the
    /// cache by the 64 KiB.
    #[test]
    fn what_no_statement_read_since_it_was_built_goes_before_the_block_cache() {
        let _scale = small_scale();
        // Serving marked as begun before the warm: a listener another test
        // here starts later would otherwise count this test's grace from its
        // own start.
        engram_graph::note_serving_began();
        let dir = std::env::temp_dir().join(format!("engram-unread-first-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the paged directory");
        let (store, cache) = Store::open_paged_dir(&dir, CUT_BUDGET).expect("open paged");
        cache.set_floor_bytes_for_test(CUT_FLOOR);
        let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
        run(&g, "UNWIND range(1, 20000) AS i CREATE (:A {k: i, s: 'a property of some length, ' + toString(i)})");
        run(&g, "CREATE INDEX a_k FOR (n:A) ON (n.k)");
        run(&g, "UNWIND range(1, 1999) AS i MATCH (a:A {k: i}), (b:A {k: i + 1}) CREATE (a)-[:NEXT]->(b)");
        store.seal();
        store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
        run(&Graph::new(store.clone(), Realm(1), Namespace(1)), "MATCH (n:A) RETURN count(n.s) AS n");
        let held = holder(&store, 2);
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(1), Namespace(1)), Arc::clone(&g)));
        let mut reclaimer = alone_over(Arc::clone(&held), &store, Some(Arc::clone(&cache)));
        for round in 0..2u64 {
            let _ = g.warm();
            for _ in 0..1_000 {
                engram_graph::advance_use_epoch();
            }
            let unread = g.unread_reclaimable();
            assert!(
                unread.adjacency > 0 && unread.memberships > 0,
                "round {round}, the fixture: the warm's tables and membership are not unread past their grace: {unread:?}"
            );
            let total = unread.adjacency + unread.memberships;
            let more = round * 64 * 1024;
            let from = (cache.resident_bytes() as u64).min(cache.target_bytes() as u64);
            assert!(
                from > CUT_FLOOR as u64 + more,
                "round {round}, the fixture: the cache holds {from} bytes, not {more} past its floor"
            );
            let counted = counters::MEMORY_RECLAIMED_UNREAD_BYTES.load(Relaxed);
            // No refusal for the pool seen since: the last tier is not due.
            reclaimer.refusals_seen = share_refusals();
            reclaimer.step(600 * MIB, total + more, RESTORE_CEILING);
            let after = g.unread_reclaimable();
            assert_eq!(
                (after.adjacency, after.memberships),
                (0, 0),
                "round {round}: the step left structures unread past their grace: {after:?}"
            );
            assert!(
                counters::MEMORY_RECLAIMED_UNREAD_BYTES.load(Relaxed) - counted >= total,
                "round {round}: what the unread pass let go of was not counted"
            );
            if more == 0 {
                assert_eq!(cache.target_bytes(), CUT_BUDGET, "a step the unread structures covered cut the block cache");
                assert_eq!(reclaimer.cut, None, "a step the unread structures covered remembered a cut");
            } else {
                assert_eq!(
                    cache.target_bytes() as u64,
                    from - more,
                    "the step cut the cache by other than what the unread structures left of its need"
                );
                assert!(reclaimer.cut.is_some(), "the step's cut was not remembered");
            }
        }
        drop(reclaimer);
        drop(held);
        drop(g);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// THE STATEMENT POOL is the room under the high-water mark what the
    /// process holds besides statements leaves, and never under a tenth of
    /// the ceiling.
    #[test]
    fn the_statement_pool_is_the_room_under_the_high_water_mark_and_never_under_a_tenth() {
        let ceiling = 1000 * MIB;
        assert_eq!(statement_pool(500 * MIB, ceiling, 100 * MIB, 0), 500 * MIB);
        assert_eq!(statement_pool(950 * MIB, ceiling, 0, 0), 100 * MIB, "the floor gives way to statements");
        assert_eq!(statement_pool(0, 0, 0, 0), 0, "no ceiling bounds nothing");
    }

    /// THE STATEMENT POOL COUNTS THE CACHE'S ROOM (ledger L-2534): what the
    /// block cache holds above its floor is memory the reclaim takes back
    /// with no rebuild, and a sizing's cut can free, so the pool
    /// is the room under the high-water mark what the process holds besides
    /// statements and that room leaves. Of it, the cache's room is what it
    /// is over the pool with no room — none at the pool's floor of a tenth
    /// of the ceiling, and none with no cache — and no ceiling bounds
    /// nothing, whatever the cache holds.
    #[test]
    fn the_statement_pool_counts_the_cache_room_over_its_floor_and_none_with_no_cache_or_no_ceiling() {
        let ceiling = 1000 * MIB;
        // A sample of 800 MiB, 100 of it statements' and 300 the cache's
        // room: what is besides them is 400, and the pool 900 less it.
        let (rss, statements, room) = (800 * MIB, 100 * MIB, 300 * MIB);
        let pool = statement_pool(rss, ceiling, statements, room);
        let without = statement_pool(rss, ceiling, statements, 0);
        assert_eq!(pool, 500 * MIB, "the cache's room was not counted in the pool");
        assert_eq!(without, 200 * MIB);
        assert_eq!(pool - without, room, "the pool's cache room is not the cache's room");
        // At the pool's floor: room under it counts nothing, and room past it
        // only what it raises the pool over the floor.
        assert_eq!(statement_pool(950 * MIB, ceiling, 0, 30 * MIB), 100 * MIB, "room under the floor raised the pool");
        assert_eq!(statement_pool(950 * MIB, ceiling, 0, 200 * MIB) - statement_pool(950 * MIB, ceiling, 0, 0), 50 * MIB);
        // No cache, no room: the pool as it is without one.
        assert_eq!(statement_pool(rss, ceiling, statements, 0), without);
        // No ceiling bounds nothing.
        assert_eq!(statement_pool(rss, 0, statements, room), 0, "a pool with no ceiling bounded statements");
        // A cache's room is what it holds above its floor: none under its
        // floor of a quarter of its budget, and what it holds past a floor
        // lowered under it; none once cut to its floor.
        let cache = engram_store::paged::BlockCache::new(1024 << 20);
        let blocks: Vec<_> = (0..16u64).map(|i| cache.admit_for_test(1, i * 4096, 1 << 20)).collect();
        assert_eq!(cache.resident_bytes(), 16 << 20, "the fixture: the cache holds what it admitted");
        assert_eq!(cache_room_of(&cache), 0, "a cache under its floor counted room");
        cache.set_floor_bytes_for_test(4 << 20);
        assert_eq!(cache_room_of(&cache), 12 << 20, "the room is not what the cache holds above its floor");
        drop(blocks);
        let _ = cache.set_target_bytes(0);
        assert_eq!(cache_room_of(&cache), 0, "a cache cut to its floor counted room");
    }

    /// A COLD DECLARED INDEX GOES ONLY ONCE WHAT STATEMENTS HOLD COULD NOT
    /// COVER WHAT IS PAST THE TARGET (ledger L-2055). On a loaded server the ladder
    /// let go of declared indexes while statements held the memory that
    /// raised the pressure, and their seeks scanned their labels, costing
    /// more than they freed. A graph whose only structure is a declared index,
    /// a step asked for less than a held result holds: the index is kept.
    /// The result gone, the next step lets go of it: with nothing statements
    /// hold to cover the need, the structures hold the memory, as on a
    /// restart that adopted them (L-2024).
    #[test]
    fn a_cold_declared_index_goes_only_once_what_statements_hold_could_not_cover_what_is_past_the_target() {
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, 2);
        let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
        run(&g, "UNWIND range(1, 2000) AS i CREATE (:D {k: i})");
        run(&g, "CREATE INDEX d_k FOR (n:D) ON (n.k)");
        let _ = g.warm();
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(1), Namespace(1)), Arc::clone(&g)));
        assert!(g.reclaimable().declared_index > 0, "the fixture: the declared index is reclaimable: {:?}", g.reclaimable());
        let need = 1 << 30;
        let max = MEMORY_MAX_MB.swap(1000, Relaxed);
        let result = engram_graph::stmt_memory::hold_result(&g, 2 * need, true, None);
        MEMORY_MAX_MB.store(max, Relaxed);
        let mut reclaimer = alone_over(Arc::clone(&held), &store, None);
        // What statements hold is the process's: a result held here raises it.
        // Else only a statement metered under a ceiling moves it, and the lock
        // keeps every large one out.
        reclaimer.beside = Beside {
            statements: held_by_statements,
            ..Beside::NOTHING
        };
        // No refusal for the pool seen since: the last tier is not due.
        reclaimer.refusals_seen = share_refusals();
        reclaimer.step(4 << 30, need, 8 << 30);
        let kept = g.declared_let_go();
        drop(result);
        reclaimer.refusals_seen = share_refusals();
        reclaimer.step(4 << 30, need, 8 << 30);
        let gone = g.declared_let_go();
        assert_eq!(kept, 0, "a declared index was let go of while what statements held could cover what was past the target");
        assert_eq!(gone, 1, "with nothing statements hold to cover the need, the cold declared index was kept");
    }

    /// A COLUMN READ ON A PERIOD GOES AFTER EVERY COLD RUNG AND BEFORE A COLD
    /// DECLARED INDEX (ledger L-2398). On a loaded server a label's columns read
    /// every minute went first at each hourly burst, among the largest cold
    /// structures, while cold adjacency no statement had read for minutes
    /// waited behind their rung. A graph holding a column read on a period of
    /// 1,000 epochs, one read once and a declared index never sought: a step
    /// asked for what the cold rungs hold lets go of the cold and keeps the
    /// warm column; the next, asked for the warm column too, lets go of it in
    /// its warm pass, before the declared rung's take, which statements
    /// holding nothing would allow, and counts it.
    #[test]
    fn a_column_read_on_a_period_goes_after_every_cold_rung_and_before_a_cold_declared_index() {
        // At a small scale: no structure is small or hot.
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, 2);
        let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
        run(&g, "UNWIND range(1, 2000) AS i CREATE (:P {v: i % 7}), (:Q {w: i % 5, k: i})");
        run(&g, "CREATE INDEX q_k FOR (n:Q) ON (n.k)");
        let _ = g.warm();
        // Metered, so that the reads stamp what they read.
        let max = MEMORY_MAX_MB.swap(100_000, Relaxed);
        const PERIODIC: &str = "MATCH (n:P) WHERE n.v > 3 RETURN count(n)";
        run(&g, PERIODIC);
        for _ in 0..1_000 {
            engram_graph::advance_use_epoch();
        }
        run(&g, PERIODIC);
        run(&g, "MATCH (n:Q) WHERE n.w > 2 RETURN count(n)");
        MEMORY_MAX_MB.store(max, Relaxed);
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(1), Namespace(1)), Arc::clone(&g)));
        let before = g.reclaimable();
        assert!(before.warm.columns > 0, "the fixture: the column read on a period is warm: {before:?}");
        assert!(before.columns > 0, "the fixture: the column read once is cold: {before:?}");
        assert!(before.declared_index > 0, "the fixture: the declared index is cold: {before:?}");
        let cold = |r: &Reclaimable| ReclaimRung::LADDER[..4].iter().map(|rung| r.at(*rung)).fold(0u64, u64::saturating_add);
        let mut reclaimer = alone_over(Arc::clone(&held), &store, None);
        // No refusal for the pool seen since: the last tier is not due.
        reclaimer.refusals_seen = share_refusals();
        reclaimer.step(4 << 30, cold(&before), 8 << 30);
        let first = g.reclaimable();
        assert_eq!(first.warm.columns, before.warm.columns, "the cold pass let go of a warm column: {first:?}");
        assert_eq!(g.declared_let_go(), 0, "a step the cold rungs covered let go of the declared index");
        let warm_bytes = counters::MEMORY_RECLAIMED_WARM_BYTES.load(Relaxed);
        reclaimer.refusals_seen = share_refusals();
        reclaimer.step(4 << 30, cold(&first) + first.warm.undeclared_index + first.warm.columns, 8 << 30);
        let second = g.reclaimable();
        assert_eq!(second.warm.columns, 0, "the warm pass kept the warm column: {second:?}");
        assert_eq!(g.declared_let_go(), 0, "the declared index went before the warm column");
        assert!(
            counters::MEMORY_RECLAIMED_WARM_BYTES.load(Relaxed) >= warm_bytes + first.warm.columns,
            "the warm pass's take was not counted"
        );
    }

    /// A HELD ADJACENCY TABLE GOES BEFORE ANY STATEMENT IS STOPPED (unit B).
    /// A table read again within five times its rebuild time is passed over by the
    /// cold and the warm passes; under pressure past what they give, the held
    /// rung lets go of it after them, before the declared indexes' rule, any
    /// stop of a statement and the hot tier, and counts it as cold. A graph
    /// whose `:Y` table of 6,000 entries the build thread built in a walk its
    /// stop timed at 250 epochs (five looks, 50 epochs each), read every 100
    /// epochs, and a result of 256 MiB held for a client: a step at 92% of
    /// the ceiling, asked for more than the graph holds, lets go of the table
    /// in its held rung, counted, and a stop after it stops nothing, the step
    /// having let go of something; the next step, with nothing left, leaves
    /// the stop to take the result.
    #[test]
    fn a_held_adjacency_table_goes_before_any_statement_is_stopped() {
        /// Move the use epoch on `n` times, as `n` wakes of the reclaim.
        fn epochs(n: u32) {
            for _ in 0..n {
                engram_graph::advance_use_epoch();
            }
        }
        // At a small scale: no structure is small or hot. The period's bounds
        // are the defaults, 50 and 3,000 epochs.
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, 2);
        let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
        g.set_degree_table_after(0);
        let label = vec!["N".to_string()];
        let none = BTreeMap::new();
        let ids: Vec<u64> = (0..300i64)
            .map(|k| {
                let props = BTreeMap::from([("k".to_string(), engram_cypher::Value::Int(k))]);
                g.create_node(&label, &props).expect("node")
            })
            .collect();
        for (i, &src) in ids.iter().enumerate() {
            for j in 1..=20 {
                g.create_rel(src, "Y", ids[(i + j) % ids.len()], &none).expect("relationship");
            }
        }
        g.shared_store().seal();
        g.set_adj_build_on_thread(true);
        // A statement's read of the node at `k` 1's twenty `:Y` neighbours,
        // then the thread's memo let go of, as an idle worker's is, so the
        // reclaim finds the table held by its slot alone.
        let read = || {
            let src = "MATCH (a:N {k: 1})-[:Y]->(b) RETURN b.k";
            let stmt = engram_cypher::parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
            let rows = engram_graph::run_stmt(&g, &stmt, Default::default())
                .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
                .rows;
            assert_eq!(rows.len(), 20, "the :Y neighbours moved");
            engram_graph::let_go_of_this_threads_adjacency_tables();
        };
        // Metered, so that the reads stamp what they read.
        let max = MEMORY_MAX_MB.swap(100_000, Relaxed);
        read();
        let (_, built) = g.bring_asked_adj_tables_current(&|| {
            epochs(50);
            false
        });
        for _ in 0..3 {
            epochs(100);
            read();
        }
        MEMORY_MAX_MB.store(max, Relaxed);
        epochs(20);
        assert_eq!(built, 1, "the fixture: the build thread built the table");
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(1), Namespace(1)), Arc::clone(&g)));
        let before = g.reclaimable();
        assert!(before.held_adjacency > 0, "the fixture: the table read every 100 epochs, rebuilt in 250, is held: {before:?}");

        let (rss, ceiling) = (920 * MIB, 1000 * MIB);
        let max = MEMORY_MAX_MB.swap(1000, Relaxed);
        let result = engram_graph::stmt_memory::hold_result(&g, 256 * MIB, true, None);
        MEMORY_MAX_MB.store(max, Relaxed);
        let let_go = engram_graph::counters::RECLAIM_HELD_LET_GO.load(Relaxed);
        let held_bytes = counters::MEMORY_RECLAIMED_HELD_BYTES.load(Relaxed);
        let mut reclaimer = alone_over(Arc::clone(&held), &store, None);
        // What statements hold is the process's: a result held here raises it.
        // Else only a statement metered under a ceiling moves it, and the lock
        // keeps every large one out.
        reclaimer.beside = Beside {
            statements: held_by_statements,
            ..Beside::NOTHING
        };
        // No refusal for the pool seen since: the last tier is not due.
        reclaimer.refusals_seen = share_refusals();
        reclaimer.step(rss, 1 << 40, ceiling);
        let after = g.reclaimable();
        assert_eq!(after.held_adjacency, 0, "the held rung kept the held table: {after:?}");
        assert!(
            engram_graph::counters::RECLAIM_HELD_LET_GO.load(Relaxed) > let_go,
            "the held table went other than in the held rung"
        );
        assert!(
            counters::MEMORY_RECLAIMED_HELD_BYTES.load(Relaxed) >= held_bytes + before.held_adjacency,
            "the held rung's take was not counted"
        );
        assert!(!reclaimer.nothing_cold, "a step that let go of the held table counted nothing cold");
        reclaimer.consider_stop(rss, ceiling);
        assert_eq!(reclaimer.last_stop, None, "a statement was stopped at 92% with the held table just let go of");

        reclaimer.refusals_seen = share_refusals();
        reclaimer.step(rss, 1 << 40, ceiling);
        assert!(reclaimer.nothing_cold, "the fixture: nothing is left to let go of");
        reclaimer.consider_stop(rss, ceiling);
        assert!(reclaimer.last_stop.is_some(), "with nothing left to let go of, the result was not stopped");
        drop(result);
    }

    /// THE RECLAIM'S OWN REFUSALS AT ITS LINE DO NOT MAKE ITS LAST TIER DUE,
    /// AND THE LAST TIER KEEPS A COLD DECLARED INDEX WHILE STATEMENTS COVER
    /// WHAT IS PAST THE TARGET (the post-RC 3o review). The last tier is due
    /// while statements are refused for want of the pool with nothing cold
    /// left, and the reclaim's own refusals at its line were counted as such:
    /// a wake whose line refused statements, the cache at its floor and
    /// nothing cold left, let go of cold declared indexes at 80% of the
    /// ceiling while the statements left held what was still past the
    /// target. A graph whose only structure is a declared index, statements
    /// holding more than the step's need: a refusal at the line (both counts
    /// moved) leaves the index held; a refusal by a statement's own share
    /// makes the last tier due, and its cold declared rung still keeps the
    /// index, as the ladder's does; with nothing statements hold, the index
    /// goes.
    #[test]
    fn the_reclaims_own_line_refusals_do_not_take_the_last_tier_and_it_keeps_a_declared_index_statements_cover() {
        use engram_graph::stmt_memory::{RECLAIM_LINE_REFUSALS, STATEMENT_BOUND_REFUSALS};
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, 2);
        let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
        run(&g, "UNWIND range(1, 2000) AS i CREATE (:L {k: i})");
        run(&g, "CREATE INDEX l_k FOR (n:L) ON (n.k)");
        let _ = g.warm();
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(1), Namespace(1)), Arc::clone(&g)));
        assert!(g.reclaimable().declared_index > 0, "the fixture: the declared index is reclaimable: {:?}", g.reclaimable());
        let need = 1 << 30;
        let max = MEMORY_MAX_MB.swap(1000, Relaxed);
        let result = engram_graph::stmt_memory::hold_result(&g, 2 * need, true, None);
        MEMORY_MAX_MB.store(max, Relaxed);
        let mut reclaimer = alone_over(Arc::clone(&held), &store, None);
        // What statements hold is the process's: a result held here raises it.
        // Else only a statement metered under a ceiling moves it, and the lock
        // keeps every large one out.
        reclaimer.beside = Beside {
            statements: held_by_statements,
            ..Beside::NOTHING
        };
        reclaimer.refusals_seen = share_refusals();
        // A refusal at the reclaim line, as the line counts one: both counts.
        STATEMENT_BOUND_REFUSALS.fetch_add(1, Relaxed);
        RECLAIM_LINE_REFUSALS.fetch_add(1, Relaxed);
        assert!(
            !reclaimer.hot_tier_due(820 * MIB, 1000 * MIB, true),
            "the reclaim's own refusal at its line made its last tier due"
        );
        reclaimer.step(820 * MIB, need, 1000 * MIB);
        let after_line = g.declared_let_go();
        // A refusal by a statement's own share: the last tier is due, and its
        // cold declared rung keeps the index while statements cover the need.
        reclaimer.refusals_seen = share_refusals();
        STATEMENT_BOUND_REFUSALS.fetch_add(1, Relaxed);
        let due = reclaimer.hot_tier_due(820 * MIB, 1000 * MIB, true);
        reclaimer.step(820 * MIB, need, 1000 * MIB);
        let after_share = g.declared_let_go();
        drop(result);
        reclaimer.refusals_seen = share_refusals();
        STATEMENT_BOUND_REFUSALS.fetch_add(1, Relaxed);
        reclaimer.step(820 * MIB, need, 1000 * MIB);
        let gone = g.declared_let_go();
        assert_eq!(after_line, 0, "the reclaim's own refusal at its line let go of a declared index statements covered");
        assert!(due, "a refusal by a statement's own share did not make the last tier due with nothing cold left");
        assert_eq!(after_share, 0, "the last tier let go of a cold declared index while statements covered the need");
        assert_eq!(gone, 1, "with nothing statements hold to cover the need, the last tier kept the cold declared index");
    }

    /// A SERVER SETTLED BETWEEN THE RESTORE LINE AND THE RECLAIM'S TARGET
    /// ASKS FOR ITS DECLARED INDEXES BACK, HELD UNDER THE TARGET (ledger
    /// L-2109). The restore was asked only once memory had stayed at or under
    /// the restore line (70%) for five seconds: a server that settled at its
    /// reclaim's target (75%) kept the cold declared indexes it let go of for
    /// as long as it stayed there. At 72% of its ceiling, there for five
    /// seconds with admission open and thirty seconds past its last step,
    /// with a declared index let go of, a wake asks for the restore with its
    /// builds held under the target; not within thirty seconds of a step,
    /// not before memory has stayed in the band for five seconds, not past
    /// the target, not while admission is narrowed or refusing.
    #[test]
    fn a_server_settled_between_the_restore_line_and_the_target_asks_for_its_declared_indexes_back_under_the_target() {
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, 1);
        let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
        run(&g, "UNWIND range(1, 200) AS i CREATE (:B {k: i})");
        run(&g, "CREATE INDEX b_k FOR (n:B) ON (n.k)");
        let _ = g.warm();
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(1), Namespace(1)), Arc::clone(&g)));
        assert_eq!(g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 1, "the fixture: the index went");
        let mut r = alone_over(Arc::clone(&held), &store, None);
        let _ = take_restore_wanted();
        let ceiling = 1000 * MIB;
        r.last_step = Some(0);
        r.band_calm = RESTORE_AFTER;
        r.wakes = RESTORE_QUIET - 1;
        assert!(!r.band_restore(720 * MIB, ceiling, true), "a restore was asked within thirty seconds of a step");
        r.wakes = RESTORE_QUIET;
        r.band_calm = RESTORE_AFTER - 1;
        assert!(
            !r.band_restore(720 * MIB, ceiling, true),
            "a restore was asked before memory had settled in the band for five seconds"
        );
        r.band_calm = RESTORE_AFTER;
        assert!(!r.band_restore(760 * MIB, ceiling, true), "a restore was asked past the reclaim's target");
        assert!(!r.band_restore(720 * MIB, ceiling, false), "a restore was asked while admission was not open");
        // Not while memory rises over the last second (the full suite's warm
        // race, post-RC 3o): a warm's builds are still filling the room.
        r.recent = VecDeque::from([700 * MIB, 720 * MIB]);
        assert!(!r.band_restore(720 * MIB, ceiling, true), "a restore was asked while memory rose");
        assert_eq!(take_restore_wanted(), None, "a restore was asked where none should be");
        r.recent = VecDeque::from([720 * MIB, 720 * MIB]);
        assert!(
            r.band_restore(720 * MIB, ceiling, true),
            "a server settled at 72% of its ceiling with a declared index let go of asked for no restore"
        );
        assert_eq!(
            take_restore_wanted(),
            Some(MEMORY_RECLAIM_TARGET_PCT),
            "the restore asked for was not the maintenance thread's to do, its builds held under the target"
        );
        drop(held);
    }

    /// The process's log lines, as a test's sink takes them.
    #[derive(Default)]
    struct Lines(Mutex<Vec<String>>);

    impl engram_observe::log::LogSink for Lines {
        fn log(&self, _level: engram_observe::log::Level, line: &str) {
            self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
        }
    }

    /// A STEP THAT FINDS NOTHING TO LET GO OF STILL NAMES THE STATEMENTS IN
    /// FLIGHT (the re-review of ledger L-2056's N1). The largest statements in
    /// flight were named beside a step that let go of something alone: a step
    /// that found nothing left wrote its one line and returned, and the dry
    /// steps of a wave's worst, the cache at its floor and the ladder empty,
    /// left their holders unnamed. A graph holding nothing the reclaim may
    /// take, no block cache, and a statement in flight its adapter named: the
    /// step lets go of nothing, says so, and names the statement beside it by
    /// the step's number and its connection.
    #[test]
    fn a_step_that_finds_nothing_to_let_go_of_still_names_the_statements_in_flight() {
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, 1);
        let g = Arc::new(Graph::new(store.clone(), Realm(43), Namespace(1)));
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(43), Namespace(1)), Arc::clone(&g)));
        // A statement in flight, named as a Bolt session names one, that runs
        // until it is stopped.
        const CONN: u64 = 4_343;
        const RUNNING: &str = "UNWIND range(1, 20000) AS a RETURN sum(reduce(s = 0, x IN range(1, 2000) | s + x)) AS n";
        let max = MEMORY_MAX_MB.swap(1000, Relaxed);
        let name = Arc::new(engram_graph::stmt_memory::StatementName {
            conn: CONN,
            text: Arc::from(RUNNING),
            began_ms: crate::unix_ms(),
            digest: [0; 8],
        });
        let running = {
            let g = Arc::clone(&g);
            std::thread::spawn(move || {
                engram_graph::stmt_memory::with_statement_name(Some(name), || {
                    let stmt = engram_cypher::parse_any(RUNNING).expect("parse");
                    engram_graph::run_stmt(&g, &stmt, Default::default()).map(|r| r.rows.len())
                })
            })
        };
        let in_flight = || {
            engram_graph::stmt_memory::named_holders()
                .into_iter()
                .find(|h| h.name.as_ref().is_some_and(|n| n.conn == CONN))
                .map(|h| h.look.id)
        };
        let began = std::time::Instant::now();
        let mut id = in_flight();
        while id.is_none() && began.elapsed() < std::time::Duration::from_secs(10) {
            std::thread::sleep(std::time::Duration::from_millis(5));
            id = in_flight();
        }
        let lines = Arc::new(Lines::default());
        let (said, numbered) = {
            let _swapped = crate::LOG_SINK_SWAPPED.lock().unwrap_or_else(|e| e.into_inner());
            let was =
                engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
            let mut reclaimer = alone_over(Arc::clone(&held), &store, None);
            // Every test of this binary that takes a step holds the scale
            // lock, as this one does: the numbers taken while it holds it
            // are its own reclaimer's.
            let before = counters::MEMORY_RECLAIM_STEPS.load(Relaxed);
            reclaimer.step(850 * MIB, 64 * MIB, 1000 * MIB);
            let after = counters::MEMORY_RECLAIM_STEPS.load(Relaxed);
            engram_observe::log::set_sink(was);
            (lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone(), (before + 1)..=after)
        };
        let still_running = id.and_then(engram_graph::stmt_memory::stop).is_some();
        let _ = running.join().expect("the statement's thread");
        MEMORY_MAX_MB.store(max, Relaxed);
        drop(held);
        let all = said.join("\n");
        assert!(id.is_some(), "the fixture: the statement was never in flight under its name");
        assert!(still_running, "the fixture: the statement had ended before the step was taken");
        assert!(!numbered.is_empty(), "the fixture: no step was taken");
        // The dry line of the step this reclaimer took, by its number.
        let dry: Vec<u64> = numbered
            .filter(|n| {
                let line = format!("nothing the engine holds for speed is left to give back (step #{n})");
                said.iter().any(|l| l.contains(&line))
            })
            .collect();
        assert!(!dry.is_empty(), "the step said nothing of finding nothing to let go of:\n{all}");
        let conn = format!(" in flight on conn {CONN}, ");
        for n in dry {
            let head = format!(" memory reclaim step #{n}: statement ");
            assert!(
                said.iter().any(|l| l.contains(&head) && l.contains(&conn)),
                "a step that found nothing to let go of named no statement in flight beside its line:\n{all}"
            );
        }
    }

    /// A RESTORE'S REQUEST CARRIES THE LINE ITS BUILDS ARE HELD UNDER (the
    /// re-review of ledger L-2109). The flag and the line were two relaxed
    /// atomics, and the maintenance thread could read a request asked at the
    /// reclaim's target with the line of one asked earlier at the low-water
    /// mark. Taken, a request names the line it was asked at, the last
    /// asked, and is taken once.
    #[test]
    fn a_restores_request_carries_the_line_its_builds_are_held_under() {
        let _scale = small_scale();
        let _ = take_restore_wanted();
        want_restore(MEMORY_RECLAIM_TARGET_PCT);
        assert_eq!(take_restore_wanted(), Some(MEMORY_RECLAIM_TARGET_PCT), "the request lost its line");
        assert_eq!(take_restore_wanted(), None, "one request was taken twice");
        want_restore(MEMORY_LOW_WATER_PCT);
        want_restore(MEMORY_RECLAIM_TARGET_PCT);
        assert_eq!(
            take_restore_wanted(),
            Some(MEMORY_RECLAIM_TARGET_PCT),
            "a request was taken with a line other than the one asked last"
        );
    }

    /// The reclaim line's head after refusals that covered the need: the
    /// lines naming the statements in flight beside a wake that took no step.
    const AT_THE_LINE: &str = " memory reclaim line: statement ";

    /// AFTER REFUSALS AT THE RECLAIM LINE THAT COVER THE NEED, THE STATEMENTS
    /// LEFT IN FLIGHT ARE NAMED, AND NOT THE ONES REFUSED (the re-review of
    /// ledger L-2056's N1). A refusal moves a statement to stopped without
    /// shrinking its meter, and it stays among the holders until its thread
    /// unwinds: the head named the statements just refused first, at their
    /// full size, as if they were still running. Two named statements in
    /// flight: one holding a list of a million items past a share of 32
    /// MiB, parked in a build of a declared index it seeks, and one well
    /// within its share. A wake just past the reclaim line refuses the first,
    /// which covers what is past the target, takes no step, and names the
    /// second alone.
    #[test]
    fn after_refusals_at_the_line_that_cover_the_need_the_statements_left_in_flight_are_named_and_not_the_refused() {
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, 1);
        let g = Arc::new(Graph::new(store.clone(), Realm(44), Namespace(1)));
        run(&g, "UNWIND range(1, 200) AS i CREATE (:B {k: i})");
        run(&g, "CREATE INDEX b_k FOR (n:B) ON (n.k)");
        let _ = g.warm();
        assert_eq!(g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 1, "the fixture: the index went");
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(44), Namespace(1)), Arc::clone(&g)));
        const REFUSED_CONN: u64 = 4_401;
        const LEFT_CONN: u64 = 4_402;
        // Iterates a list of a million items, held on its meter, and seeks
        // the declared index the reclaim let go of at its first row.
        const LARGE: &str = "UNWIND range(1, 1000000) AS i MATCH (n:B {k: i}) RETURN count(n) AS n";
        const SMALL: &str = "UNWIND range(1, 20000) AS a RETURN sum(reduce(s = 0, x IN range(1, 2000) | s + x)) AS n";
        let max = MEMORY_MAX_MB.swap(1000, Relaxed);
        let named = |conn: u64, text: &'static str| {
            Arc::new(engram_graph::stmt_memory::StatementName {
                conn,
                text: Arc::from(text),
                began_ms: crate::unix_ms(),
                digest: [0; 8],
            })
        };
        let (parked_tx, parked) = std::sync::mpsc::channel::<()>();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let large = {
            let g = Arc::clone(&g);
            let name = named(REFUSED_CONN, LARGE);
            std::thread::spawn(move || {
                engram_graph::set_build_reserved_hook_for_test(Some(Box::new(move || {
                    let _ = parked_tx.send(());
                    let _ = released.recv_timeout(std::time::Duration::from_secs(30));
                })));
                let out = engram_graph::stmt_memory::with_statement_name(Some(name), || {
                    let stmt = engram_cypher::parse_any(LARGE).expect("parse");
                    engram_graph::run_stmt(&g, &stmt, Default::default()).map(|r| r.rows.len())
                });
                engram_graph::set_build_reserved_hook_for_test(None);
                out
            })
        };
        let small = {
            let g = Arc::clone(&g);
            let name = named(LEFT_CONN, SMALL);
            std::thread::spawn(move || {
                engram_graph::stmt_memory::with_statement_name(Some(name), || {
                    let stmt = engram_cypher::parse_any(SMALL).expect("parse");
                    engram_graph::run_stmt(&g, &stmt, Default::default()).map(|r| r.rows.len())
                })
            })
        };
        let look = |conn: u64| {
            engram_graph::stmt_memory::named_holders()
                .into_iter()
                .find(|h| h.name.as_ref().is_some_and(|n| n.conn == conn))
                .map(|h| (h.look.id, h.look.held))
        };
        let was_parked = parked.recv_timeout(std::time::Duration::from_secs(20)).is_ok();
        let began = std::time::Instant::now();
        let mut left = look(LEFT_CONN);
        while left.is_none() && began.elapsed() < std::time::Duration::from_secs(10) {
            std::thread::sleep(std::time::Duration::from_millis(5));
            left = look(LEFT_CONN);
        }
        let refused_look = look(REFUSED_CONN);
        // A share of 32 MiB, whatever divides the pool, only while the wake
        // runs: the large statement, parked, sizes nothing meanwhile.
        const SHARE: u64 = 32 * MIB;
        let lines = Arc::new(Lines::default());
        let (said, steps) = {
            let _swapped = crate::LOG_SINK_SWAPPED.lock().unwrap_or_else(|e| e.into_inner());
            let was =
                engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
            let pool = engram_graph::stmt_memory::STATEMENT_POOL.swap(1, Relaxed);
            let floor = engram_graph::stmt_memory::STATEMENT_SHARE_FLOOR.swap(SHARE, Relaxed);
            let mut reclaimer = alone_over(Arc::clone(&held), &store, None);
            let before = counters::MEMORY_RECLAIM_STEPS.load(Relaxed);
            // Just past the reclaim line: 51 MiB past the target, which the
            // large statement's list covers.
            reclaimer.reclaim_past_the_line(801 * MIB, 1000 * MIB);
            let steps = counters::MEMORY_RECLAIM_STEPS.load(Relaxed) - before;
            engram_graph::stmt_memory::STATEMENT_SHARE_FLOOR.store(floor, Relaxed);
            engram_graph::stmt_memory::STATEMENT_POOL.store(pool, Relaxed);
            engram_observe::log::set_sink(was);
            (lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone(), steps)
        };
        drop(release);
        let _ = left.and_then(|(id, _)| engram_graph::stmt_memory::stop(id));
        let large = large.join().expect("the large statement's thread");
        let _ = small.join().expect("the small statement's thread");
        MEMORY_MAX_MB.store(max, Relaxed);
        drop(held);
        let all = said.join("\n");
        assert!(was_parked, "the fixture: the large statement never reached the build of the index it seeks");
        let (_, refused_held) = refused_look.unwrap_or_else(|| panic!("the fixture: the large statement was not in flight"));
        assert!(
            refused_held > 51 * MIB,
            "the fixture: the large statement held {refused_held} bytes, which do not cover what is past the target"
        );
        let (_, left_held) = left.unwrap_or_else(|| panic!("the fixture: the small statement was not in flight"));
        assert!(left_held < SHARE, "the fixture: the small statement held {left_held} bytes, past its share");
        assert!(
            matches!(large, Err(engram_graph::RunError::StatementMemory { .. })),
            "the fixture: the large statement was not refused at the reclaim line: {large:?}"
        );
        assert_eq!(steps, 0, "the fixture: the refusal did not cover the need, and a step was taken:\n{all}");
        let at_the_line: Vec<&String> = said.iter().filter(|l| l.contains(AT_THE_LINE)).collect();
        assert!(
            at_the_line.iter().any(|l| l.contains(&format!(" in flight on conn {LEFT_CONN}, "))),
            "a wake whose refusals covered the need did not name the statement left in flight:\n{all}"
        );
        assert!(
            !at_the_line.iter().any(|l| l.contains(&format!(" on conn {REFUSED_CONN}, "))),
            "a wake whose refusals covered the need named the statement it had just refused as in flight:\n{all}"
        );
    }

    /// A STATEMENT REFUSED AT THE RECLAIM LINE IN ONE WAKE, AND STILL
    /// UNWINDING AT THE NEXT, IS NOT NAMED IN FLIGHT BESIDE THE NEXT WAKE'S
    /// STEP (ledger L-2117). A refusal moves a statement to stopped and
    /// leaves its meter full until its thread unwinds; the naming left out
    /// only the statements refused in the wake it named for, so one refused
    /// a wake earlier was named again, at its full size, as if it ran. The
    /// fixture of the test above: the large statement, parked in a build of
    /// the declared index it seeks, is refused by a wake just past the
    /// reclaim line; a second wake, further past it, refuses nothing more
    /// and takes a step, naming the small statement in flight and not the
    /// refused one.
    #[test]
    fn a_statement_refused_a_wake_earlier_and_still_unwinding_is_not_named_in_flight() {
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, 1);
        let g = Arc::new(Graph::new(store.clone(), Realm(45), Namespace(1)));
        run(&g, "UNWIND range(1, 200) AS i CREATE (:B {k: i})");
        run(&g, "CREATE INDEX b_k FOR (n:B) ON (n.k)");
        let _ = g.warm();
        assert_eq!(g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 1, "the fixture: the index went");
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(45), Namespace(1)), Arc::clone(&g)));
        const REFUSED_CONN: u64 = 4_501;
        const LEFT_CONN: u64 = 4_502;
        const LARGE: &str = "UNWIND range(1, 1000000) AS i MATCH (n:B {k: i}) RETURN count(n) AS n";
        const SMALL: &str = "UNWIND range(1, 20000) AS a RETURN sum(reduce(s = 0, x IN range(1, 2000) | s + x)) AS n";
        let max = MEMORY_MAX_MB.swap(1000, Relaxed);
        let named = |conn: u64, text: &'static str| {
            Arc::new(engram_graph::stmt_memory::StatementName {
                conn,
                text: Arc::from(text),
                began_ms: crate::unix_ms(),
                digest: [0; 8],
            })
        };
        let (parked_tx, parked) = std::sync::mpsc::channel::<()>();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let large = {
            let g = Arc::clone(&g);
            let name = named(REFUSED_CONN, LARGE);
            std::thread::spawn(move || {
                engram_graph::set_build_reserved_hook_for_test(Some(Box::new(move || {
                    let _ = parked_tx.send(());
                    let _ = released.recv_timeout(std::time::Duration::from_secs(30));
                })));
                let out = engram_graph::stmt_memory::with_statement_name(Some(name), || {
                    let stmt = engram_cypher::parse_any(LARGE).expect("parse");
                    engram_graph::run_stmt(&g, &stmt, Default::default()).map(|r| r.rows.len())
                });
                engram_graph::set_build_reserved_hook_for_test(None);
                out
            })
        };
        let small = {
            let g = Arc::clone(&g);
            let name = named(LEFT_CONN, SMALL);
            std::thread::spawn(move || {
                engram_graph::stmt_memory::with_statement_name(Some(name), || {
                    let stmt = engram_cypher::parse_any(SMALL).expect("parse");
                    engram_graph::run_stmt(&g, &stmt, Default::default()).map(|r| r.rows.len())
                })
            })
        };
        let look = |conn: u64| {
            engram_graph::stmt_memory::named_holders()
                .into_iter()
                .find(|h| h.name.as_ref().is_some_and(|n| n.conn == conn))
                .map(|h| h.look.id)
        };
        let was_parked = parked.recv_timeout(std::time::Duration::from_secs(20)).is_ok();
        let began = std::time::Instant::now();
        let mut left = look(LEFT_CONN);
        while left.is_none() && began.elapsed() < std::time::Duration::from_secs(10) {
            std::thread::sleep(std::time::Duration::from_millis(5));
            left = look(LEFT_CONN);
        }
        const SHARE: u64 = 32 * MIB;
        let lines = Arc::new(Lines::default());
        let (first, second, refused_still_held) = {
            let _swapped = crate::LOG_SINK_SWAPPED.lock().unwrap_or_else(|e| e.into_inner());
            let was =
                engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
            let pool = engram_graph::stmt_memory::STATEMENT_POOL.swap(1, Relaxed);
            let floor = engram_graph::stmt_memory::STATEMENT_SHARE_FLOOR.swap(SHARE, Relaxed);
            let mut reclaimer = alone_over(Arc::clone(&held), &store, None);
            // The first wake refuses the large statement at the line.
            reclaimer.reclaim_past_the_line(801 * MIB, 1000 * MIB);
            let first = lines.0.lock().unwrap_or_else(|e| e.into_inner()).len();
            let refused_still_held = look(REFUSED_CONN).is_some();
            // The next, further past it: nothing more to refuse, and a step.
            reclaimer.reclaim_past_the_line(950 * MIB, 1000 * MIB);
            engram_graph::stmt_memory::STATEMENT_SHARE_FLOOR.store(floor, Relaxed);
            engram_graph::stmt_memory::STATEMENT_POOL.store(pool, Relaxed);
            engram_observe::log::set_sink(was);
            let all = lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
            (all[..first].to_vec(), all[first..].to_vec(), refused_still_held)
        };
        drop(release);
        let _ = left.and_then(engram_graph::stmt_memory::stop);
        let large = large.join().expect("the large statement's thread");
        let _ = small.join().expect("the small statement's thread");
        MEMORY_MAX_MB.store(max, Relaxed);
        drop(held);
        let all = format!("{}\n--- the second wake ---\n{}", first.join("\n"), second.join("\n"));
        assert!(was_parked, "the fixture: the large statement never reached the build of the index it seeks");
        assert!(left.is_some(), "the fixture: the small statement was not in flight");
        assert!(
            matches!(large, Err(engram_graph::RunError::StatementMemory { .. })),
            "the fixture: the large statement was not refused at the reclaim line: {large:?}"
        );
        assert!(refused_still_held, "the fixture: the refused statement had unwound before the second wake");
        assert!(
            second.iter().any(|l| l.contains(&format!(" in flight on conn {LEFT_CONN}, "))),
            "the fixture: the second wake named no statement in flight:\n{all}"
        );
        assert!(
            !second.iter().any(|l| l.contains(&format!(" on conn {REFUSED_CONN}, "))),
            "the second wake named the statement the first had refused, still unwinding, as in flight:\n{all}"
        );
    }

    // ─── The cache gives way to statements (ledger L-2534) ──────────────────

    /// A block cache of 1 GiB holding 512 MiB of blocks of 64 KiB, each read
    /// twice, its floor lowered to 64 MiB: 448 MiB above it. No reader holds
    /// a block, so a cut frees what it evicts.
    fn warm_cache() -> Arc<engram_store::paged::BlockCache> {
        let cache = engram_store::paged::BlockCache::new(1024 << 20);
        cache.set_floor_bytes_for_test(64 << 20);
        for i in 0..8192u64 {
            drop(cache.admit_for_test(9, i * 4096, 64 << 10));
        }
        assert_eq!(cache.resident_bytes(), 512 << 20, "the fixture: the cache holds what it admitted");
        cache
    }

    /// A parked statement: the sender whose drop releases it, and its thread,
    /// which answers how it ended.
    type Parked = (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<Result<(), engram_graph::RunError>>);

    /// A metered statement over `g` on a thread of its own, named on `conn`,
    /// that holds `bytes` once it has sized, parked until its sender drops:
    /// then it sizes once more, which a refusal or a stop answers.
    fn park_statement(g: &Arc<Graph>, conn: u64, bytes: u64) -> Parked {
        let (sized_tx, sized) = std::sync::mpsc::channel::<()>();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let g = Arc::clone(g);
        let name = Arc::new(engram_graph::stmt_memory::StatementName {
            conn,
            text: Arc::from("a statement a test parks"),
            began_ms: crate::unix_ms(),
            digest: [0; 8],
        });
        let thread = std::thread::spawn(move || {
            engram_graph::stmt_memory::with_statement_name(Some(name), || {
                engram_graph::stmt_memory::with_statement_charge_for_test(&g, |size| {
                    size(bytes)?;
                    let _ = sized_tx.send(());
                    let _ = released.recv_timeout(std::time::Duration::from_secs(60));
                    size(bytes + 1)
                })
            })
        });
        assert!(sized.recv_timeout(std::time::Duration::from_secs(20)).is_ok(), "the fixture: a parked statement never sized");
        (release, thread)
    }

    /// The scene of the reclaim order's tests: a borrower holding `borrower`
    /// bytes in `g`'s realm, named on `conn`, beside four statements of a
    /// mebibyte in four realms of their own, each parked, so that a pool of
    /// 1,000 MiB gives each statement a share of at most 200 MiB.
    struct Scene {
        parked: Vec<Parked>,
        conn: u64,
    }

    impl Scene {
        fn stand(store: &Store, g: &Arc<Graph>, conn: u64, borrower: u64) -> Scene {
            let mut parked = vec![park_statement(g, conn, borrower)];
            for i in 1..=4u32 {
                let beside = Arc::new(Graph::new(store.clone(), Realm(g.realm().0 + i), Namespace(1)));
                parked.push(park_statement(&beside, conn + u64::from(i), MIB));
            }
            Scene { parked, conn }
        }

        /// The borrower as the reclaim sees it, while it is a holder.
        fn borrower(&self) -> Option<HolderLook> {
            engram_graph::stmt_memory::named_holders()
                .into_iter()
                .find(|h| h.name.as_ref().is_some_and(|n| n.conn == self.conn))
                .map(|h| h.look)
        }

        /// Release every statement and take how each ended, the borrower's
        /// first.
        fn end(self) -> Vec<Result<(), engram_graph::RunError>> {
            let (releases, threads): (Vec<_>, Vec<_>) = self.parked.into_iter().unzip();
            drop(releases);
            threads.into_iter().map(|t| t.join().expect("a parked statement's thread")).collect()
        }
    }

    /// The refusals the reclaim makes at its line: the borrowers past their
    /// share, and a full pool's largest excesses.
    fn line_refusals() -> (u64, u64) {
        (
            engram_graph::stmt_memory::RECLAIM_LINE_REFUSALS.load(Relaxed),
            engram_graph::stmt_memory::LINE_POOL_FULL_REFUSALS.load(Relaxed),
        )
    }

    /// The block cache's room lent while it lives, for a test of the line's
    /// order where the room is lent; put back however the test ends.
    struct Lending(bool);

    impl Lending {
        fn on() -> Lending {
            Lending(engram_graph::stmt_memory::LEND_CACHE_ROOM.swap(true, Relaxed))
        }
    }

    impl Drop for Lending {
        fn drop(&mut self) {
            engram_graph::stmt_memory::LEND_CACHE_ROOM.store(self.0, Relaxed);
        }
    }

    /// The pool and the share floor as a wake is judged with, put back
    /// however the test ends.
    struct PoolFor(u64, u64);

    impl PoolFor {
        fn wake(pool: u64) -> PoolFor {
            PoolFor(
                engram_graph::stmt_memory::STATEMENT_POOL.swap(pool, Relaxed),
                engram_graph::stmt_memory::STATEMENT_SHARE_FLOOR.swap(64 * MIB, Relaxed),
            )
        }
    }

    impl Drop for PoolFor {
        fn drop(&mut self) {
            engram_graph::stmt_memory::STATEMENT_POOL.store(self.0, Relaxed);
            engram_graph::stmt_memory::STATEMENT_SHARE_FLOOR.store(self.1, Relaxed);
        }
    }

    /// A BORROWER WITHIN THE POOL IS NOT REFUSED AT THE LINE WHILE THE
    /// CACHE IS ABOVE ITS FLOOR: THE CACHE'S TARGET FALLS FIRST (ledger
    /// L-2534). The line refused every statement past its equal share before
    /// the block cache was cut, a pure speed buffer that costs a re-read and
    /// no rebuild. A statement holding 600 MiB against a share of at most
    /// 200 MiB, the pool of 1,000 MiB not full, and a cache holding 448 MiB
    /// above its floor: a wake 100 MiB past the reclaim's target cuts the
    /// cache by it and refuses no one. Where the block cache's room is lent:
    /// where none is, the borrower is refused first (the test below).
    #[test]
    fn a_borrower_within_the_pool_is_not_refused_at_the_line_while_the_cache_gives_way_first() {
        let _scale = small_scale();
        let _lent = Lending::on();
        let store = Store::new();
        let held = holder(&store, 1);
        let g = Arc::new(Graph::new(store.clone(), Realm(4_610), Namespace(1)));
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(4_610), Namespace(1)), Arc::clone(&g)));
        let cache = warm_cache();
        let max = MEMORY_MAX_MB.swap(1000, Relaxed);
        let scene = Scene::stand(&store, &g, 4_610, 600 * MIB);
        let refusals = line_refusals();
        let (borrower, refused, target) = {
            let _pool = PoolFor::wake(1000 * MIB);
            let mut reclaimer = alone_over(Arc::clone(&held), &store, Some(Arc::clone(&cache)));
            reclaimer.reclaim_past_the_line(850 * MIB, 1000 * MIB);
            (scene.borrower(), line_refusals(), cache.target_bytes() as u64)
        };
        let ended = scene.end();
        MEMORY_MAX_MB.store(max, Relaxed);
        let borrower = borrower.unwrap_or_else(|| panic!("the fixture: the borrower was not in flight"));
        assert!(borrower.held >= 600 * MIB, "the fixture: the borrower held {} bytes", borrower.held);
        assert!(!borrower.stopped, "a borrower within the pool was refused at the line while the cache was above its floor");
        assert_eq!(refused, refusals, "the line refused a statement while the cache was above its floor");
        assert!(target <= 412 * MIB, "the cache's target was not cut for the need first: {} MiB", target / MIB);
        assert!(ended[0].is_ok(), "the borrower did not run on: {:?}", ended[0]);
    }

    /// WHERE NO ROOM IS LENT, A BORROWER PAST ITS SHARE IS REFUSED AT THE
    /// LINE BEFORE THE CACHE IS CUT (ledger L-2534, the line's order asleep).
    /// The scene of the test above, nothing lending the block cache's room:
    /// the memory a cut frees comes back late, so the line refuses the
    /// borrower for the whole need first, the refusal covers it, and the
    /// cache keeps its target.
    #[test]
    fn where_no_room_is_lent_a_borrower_past_its_share_is_refused_at_the_line_before_the_cache_is_cut() {
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, 1);
        let g = Arc::new(Graph::new(store.clone(), Realm(4_611), Namespace(1)));
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(4_611), Namespace(1)), Arc::clone(&g)));
        let cache = warm_cache();
        let before = cache.target_bytes() as u64;
        let max = MEMORY_MAX_MB.swap(1000, Relaxed);
        let scene = Scene::stand(&store, &g, 4_611, 600 * MIB);
        let refusals = line_refusals();
        let (borrower, refused, target) = {
            let _pool = PoolFor::wake(1000 * MIB);
            let mut reclaimer = alone_over(Arc::clone(&held), &store, Some(Arc::clone(&cache)));
            reclaimer.reclaim_past_the_line(850 * MIB, 1000 * MIB);
            (scene.borrower(), line_refusals(), cache.target_bytes() as u64)
        };
        let ended = scene.end();
        MEMORY_MAX_MB.store(max, Relaxed);
        let borrower = borrower.unwrap_or_else(|| panic!("the fixture: the borrower was not in flight"));
        assert!(borrower.held >= 600 * MIB, "the fixture: the borrower held {} bytes", borrower.held);
        assert_eq!(
            target,
            before,
            "the block cache was cut before a borrower past its share was refused, with no room lent: its target {} MiB \
             of {} MiB",
            target / MIB,
            before / MIB
        );
        assert!(borrower.stopped, "a borrower past its share was not refused at the line, with no room lent");
        assert_eq!(refused.0 - refusals.0, 1, "the line did not refuse the borrower past its share once");
        assert!(ended[0].is_err(), "the borrower refused at the line ran on: {:?}", ended[0]);
    }

    /// A RUNAWAY PAST THE POOL IS REFUSED BEFORE THE CACHE MOVES (ledger
    /// L-2534). The cache's room is what a borrower within the pool is lent:
    /// a statement past the whole pool, its cache room in it, is the one a
    /// full pool's rule refuses at a sizing, and the line refuses it so
    /// before the cache gives way. The scene of the test above, the pool
    /// 400 MiB: the borrower's 600 MiB are past it, the line refuses it with
    /// the pool full, which covers the need, and the cache keeps its target.
    #[test]
    fn a_runaway_past_the_pool_is_refused_at_the_line_before_the_cache_moves() {
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, 1);
        let g = Arc::new(Graph::new(store.clone(), Realm(4_620), Namespace(1)));
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(4_620), Namespace(1)), Arc::clone(&g)));
        let cache = warm_cache();
        let max = MEMORY_MAX_MB.swap(1000, Relaxed);
        let scene = Scene::stand(&store, &g, 4_620, 600 * MIB);
        let refusals = line_refusals();
        let (borrower, refused, target, resident) = {
            let _pool = PoolFor::wake(400 * MIB);
            let mut reclaimer = alone_over(Arc::clone(&held), &store, Some(Arc::clone(&cache)));
            reclaimer.reclaim_past_the_line(850 * MIB, 1000 * MIB);
            (scene.borrower(), line_refusals(), cache.target_bytes(), cache.resident_bytes())
        };
        let ended = scene.end();
        MEMORY_MAX_MB.store(max, Relaxed);
        let borrower = borrower.unwrap_or_else(|| panic!("the fixture: the runaway was not in flight"));
        assert!(borrower.stopped, "a runaway past the whole pool was not refused at the line");
        assert_eq!(refused.1, refusals.1 + 1, "the runaway was not refused as a full pool's largest excess");
        assert_eq!(refused.0, refusals.0, "a borrower was refused past its share besides the runaway");
        assert_eq!(target, cache.budget_bytes(), "the cache's target moved before the runaway was refused");
        assert_eq!(resident, 512 << 20, "the cache let go of blocks before the runaway was refused");
        assert!(ended[0].is_err(), "the refused runaway sized on: {:?}", ended[0]);
        assert!(ended[1..].iter().all(Result::is_ok), "a statement within its share was refused: {ended:?}");
    }

    /// WITH THE CACHE AT ITS FLOOR, A BORROWER PAST ITS SHARE IS REFUSED
    /// BEFORE ANY COLD STRUCTURE GOES (ledger L-2055, kept by ledger
    /// L-2534). Six steps let go of indexes, adjacency and the block cache
    /// before a statement's own bound refused a sweep holding 3,243 MB
    /// against a share of 819 MB: the structures that keep statements small
    /// went first. Scaled by a quarter: a borrower holding 811 MiB against a
    /// share of at most 200 MiB, the pool of 1,000 MiB not full, the cache cut
    /// to its floor, and a graph whose structures statements read, all cold.
    /// A wake 100 MiB past the target refuses the borrower at the line and
    /// lets go of none of them.
    #[test]
    fn with_the_cache_at_its_floor_a_borrower_past_its_share_is_refused_before_any_cold_structure() {
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, 1);
        let g = Arc::new(Graph::new(store.clone(), Realm(4_630), Namespace(1)));
        run(&g, "UNWIND range(1, 3000) AS i CREATE (:Article {k: i})-[:QUOTES]->(:Article {k: -i})");
        run(&g, "MATCH (a:Article)-[:QUOTES]->(b:Article) RETURN count(b) AS n");
        run(&g, "MATCH (a:Article) WHERE a.k > 1500 RETURN count(a) AS n");
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(4_630), Namespace(1)), Arc::clone(&g)));
        let cold = |r: Reclaimable| r.undeclared_index + r.columns + r.adjacency + r.memberships;
        let before = cold(g.reclaimable());
        let cache = warm_cache();
        let _ = cache.set_target_bytes(0);
        assert!(cache.resident_bytes() <= cache.floor_bytes(), "the fixture: the cache is not at its floor");
        let max = MEMORY_MAX_MB.swap(1000, Relaxed);
        let scene = Scene::stand(&store, &g, 4_630, 811 * MIB);
        let refusals = line_refusals();
        let (borrower, refused) = {
            let _pool = PoolFor::wake(1000 * MIB);
            let mut reclaimer = alone_over(Arc::clone(&held), &store, Some(Arc::clone(&cache)));
            reclaimer.reclaim_past_the_line(850 * MIB, 1000 * MIB);
            (scene.borrower(), line_refusals())
        };
        let after = cold(g.reclaimable());
        let ended = scene.end();
        MEMORY_MAX_MB.store(max, Relaxed);
        assert!(before > 0, "the fixture: the graph holds no cold structure");
        let borrower = borrower.unwrap_or_else(|| panic!("the fixture: the borrower was not in flight"));
        assert!(borrower.stopped, "with the cache at its floor, the borrower past its share was not refused at the line");
        assert_eq!(refused.0, refusals.0 + 1, "the borrower was not refused past its share at the line");
        assert_eq!(refused.1, refusals.1, "the pool was judged full where it was not");
        assert_eq!(after, before, "a cold structure went before the borrower past its share was refused");
        assert!(ended[0].is_err(), "the refused borrower sized on: {:?}", ended[0]);
    }

    /// WHERE THE CACHE'S ROOM CANNOT COVER THE NEED, THE BORROWER PAST ITS
    /// SHARE IS REFUSED FIRST AND THE CACHE KEEPS ITS ROOM (ledger L-2534's
    /// review). The line cut the cache to its floor and then refused the
    /// borrower for what was left, which the refusal alone covered: the cache's
    /// room was emptied for nothing. The scene of the tests above, the cache's
    /// floor raised so that 40 MiB of it is room: a wake 100 MiB past the
    /// target refuses the borrower holding 600 MiB past its share, and the
    /// cache keeps its target and its blocks.
    #[test]
    fn where_the_cache_room_cannot_cover_the_need_the_borrower_is_refused_first_and_the_cache_keeps_its_room() {
        let _scale = small_scale();
        let store = Store::new();
        let held = holder(&store, 1);
        let g = Arc::new(Graph::new(store.clone(), Realm(4_640), Namespace(1)));
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(4_640), Namespace(1)), Arc::clone(&g)));
        let cache = warm_cache();
        cache.set_floor_bytes_for_test(472 << 20);
        let max = MEMORY_MAX_MB.swap(1000, Relaxed);
        let scene = Scene::stand(&store, &g, 4_640, 600 * MIB);
        let refusals = line_refusals();
        let (borrower, refused, target, resident) = {
            let _pool = PoolFor::wake(1000 * MIB);
            let mut reclaimer = alone_over(Arc::clone(&held), &store, Some(Arc::clone(&cache)));
            reclaimer.reclaim_past_the_line(850 * MIB, 1000 * MIB);
            (scene.borrower(), line_refusals(), cache.target_bytes(), cache.resident_bytes())
        };
        let ended = scene.end();
        MEMORY_MAX_MB.store(max, Relaxed);
        let borrower = borrower.unwrap_or_else(|| panic!("the fixture: the borrower was not in flight"));
        assert!(borrower.stopped, "the borrower past its share was not refused where the cache could not cover the need");
        assert_eq!(refused.0, refusals.0 + 1, "the borrower was not refused past its share at the line");
        assert_eq!(refused.1, refusals.1, "the pool was judged full where it was not");
        assert_eq!(target, cache.budget_bytes(), "the cache's target fell where the refusal covered the need");
        assert_eq!(resident, 512 << 20, "the cache let go of blocks where the refusal covered the need");
        assert!(ended[0].is_err(), "the refused borrower sized on: {:?}", ended[0]);
        assert!(ended[1..].iter().all(Result::is_ok), "a statement within its share was refused: {ended:?}");
    }

    /// THE POOL LENDS THE BLOCK CACHE'S ROOM AND NOT THE INDEX COPIES NO SEEK
    /// HOLDS (ledger L-2534's review). The pool counted the copies as the
    /// cache's room, and a sizing cuts the cache alone: their part was lent
    /// and never given, and a statement within the pool was judged against
    /// room no sizing could free. A reclaim over a store holding copies no
    /// seek holds, its cache registered, wakes past its once-a-second figures:
    /// the room grows by the cache's room above its floor, and by nothing for
    /// the copies.
    #[test]
    fn the_pool_lends_the_block_caches_room_and_not_the_index_copies_no_seek_holds() {
        let _scale = small_scale();
        let store = Store::new();
        let _ = seed_copies(&store, 4, 3);
        let (copies, bytes) = unheld(&store);
        let cache = warm_cache();
        let (max, rss) = (MEMORY_MAX_MB.swap(1000, Relaxed), MEMORY_RSS_MB.swap(100, Relaxed));
        let before = statement_cache_room_bytes();
        let mut reclaimer = alone_over(holder(&store, 1), &store, Some(Arc::clone(&cache)));
        for _ in 0..=RECLAIM_EVERY {
            reclaimer.wake();
        }
        let after = statement_cache_room_bytes();
        MEMORY_RSS_MB.store(rss, Relaxed);
        MEMORY_MAX_MB.store(max, Relaxed);
        assert!(copies > 0 && bytes > 0, "the fixture: the store holds no copy no seek holds");
        assert_eq!(unheld(&store), (copies, bytes), "the fixture: a wake took copies");
        assert_eq!(after.saturating_sub(before), cache_room_of(&cache), "the pool's room is not the cache's alone");
    }

    /// FREED MEMORY IS ASKED FOR BY THE RECLAIM'S WAKES, once memory is past
    /// the restore line and nobody works, and not while somebody does. When
    /// and how often is [`crate::handed_back`]'s, tested there. Whether
    /// somebody works is the test's own to say, and the process's answer, which
    /// a server's reclaimer reads, is asked apart: a build is work, and so is a
    /// statement.
    #[test]
    fn freed_memory_is_asked_for_by_the_reclaims_wakes() {
        let _scale = small_scale();
        let store = Store::new();
        // At each of a thousand readings, whatever else runs or ends meanwhile.
        let always = || (0..1_000).all(|_| a_build_or_a_statement_runs());
        let by_a_build = {
            let _neighbour = neighbour();
            always()
        };
        let (max, rss) = (MEMORY_MAX_MB.swap(1000, Relaxed), MEMORY_RSS_MB.swap(720, Relaxed));
        let by_a_statement = {
            let g = Arc::new(Graph::new(store.clone(), Realm(4_710), Namespace(1)));
            let (release, statement) = park_statement(&g, 4_710, MIB);
            let always = always();
            drop(release);
            (always, statement.join().expect("the statement's thread").is_ok())
        };
        // Three seconds of wakes, one of each second's to ask at.
        let asked = |works: fn() -> bool| {
            let mut reclaimer = alone_over(holder(&store, 1), &store, None);
            reclaimer.beside.works = works;
            (0..3 * RECLAIM_EVERY).any(|_| {
                reclaimer.wake();
                reclaimer.handed_back.ended()
            })
        };
        let (beside_work, asked) = (asked(|| true), asked(|| false));
        MEMORY_RSS_MB.store(rss, Relaxed);
        MEMORY_MAX_MB.store(max, Relaxed);
        let _ = take_restore_wanted();
        assert!(asked, "no wake of the reclaim asked for freed memory");
        assert!(!beside_work, "a wake of the reclaim asked for freed memory while somebody worked");
        assert!(by_a_build, "a build that runs is not taken for work");
        assert_eq!(by_a_statement, (true, true), "a statement that runs is not taken for work, or did not run on");
    }

    /// AN UNSHOWN GRANT IS CREDITED FOR A MINUTE AT MOST, NEVER FOR BLOCKS A
    /// READER HOLDS, AND NEVER PAST THE ROOM UNDER THE MARK (ledger L-2534's
    /// review). A sizing is granted what its cut evicted, and the allocator
    /// may keep the pages: taken off the ledger at the next sample with
    /// nothing to show for it, the grant lowered the pool by what it gave, and
    /// the next sizing cut the cache again for room already given. What
    /// stands beside the pool rising by a grant is its unshown part, credited
    /// oldest first, no more than the grants, and for a minute from each.
    /// Blocks a reader held as a cut evicted them rise beside the pool too,
    /// and no grant gave them: they were credited as the grant's. They are
    /// taken into the reference, through the caches' summed figure, and the
    /// credit is never more than the room under the high-water mark.
    #[test]
    fn an_unshown_grant_is_credited_for_a_minute_at_most_never_for_blocks_a_reader_holds_and_never_past_the_room_under_the_mark() {
        let mut u = UnshownGrants::default();
        assert_eq!(u.note(0, 1000 * MIB, 0, 0), 0, "with no grant, something was counted unshown");
        assert_eq!(u.note(100, 1000 * MIB, 64 * MIB, 0), 0, "a grant the sample showed was counted unshown");
        assert_eq!(u.note(200, 1064 * MIB, 64 * MIB, 0), 64 * MIB, "a grant whose pages stayed was not counted unshown");
        assert_eq!(u.note(300, 1032 * MIB, 0, 0), 32 * MIB, "half of it shown, the rest was not what was counted");
        assert_eq!(u.note(400, 1200 * MIB, 0, 0), 32 * MIB, "a rise past the grants was counted as theirs");
        assert_eq!(u.note(200 + PENDING_MS, 1200 * MIB, 0, 0), 0, "a grant a minute old still held the pool up");
        // Its unshown part stands beside the pool from there: a grant after it
        // that shows is counted as shown.
        assert_eq!(u.note(300 + PENDING_MS, 1200 * MIB, 16 * MIB, 0), 0, "a shown grant was counted against an old one");
        // A grant of 64 MiB, 40 MiB of it shown, and 16 MiB of blocks a reader
        // held as the cut evicted them: what stands beside the pool rose by
        // 40, of which 24 is the grant's unshown part.
        let mut u = UnshownGrants::default();
        assert_eq!(u.note(0, 1000 * MIB, 0, 0), 0);
        assert_eq!(u.note(100, 1040 * MIB, 64 * MIB, 16 * MIB), 24 * MIB, "blocks a reader held were credited as a grant's");
        // Through the governor's reading, under a ceiling whose mark is far
        // off: the caches' summed figure, read at each sample, moves by 16 MiB
        // of blocks a reader held, which come off the unshown part.
        let reading = |now_ms, rss, ceiling, statements, granted, held_evicted| GrantReading {
            now_ms,
            rss,
            ceiling,
            statements,
            cache_room: 0,
            granted,
            held_evicted,
        };
        let mut u = UnshownGrants::default();
        assert_eq!(u.credit(&reading(0, 800 * MIB, 2000 * MIB, 100 * MIB, 0, 8 * MIB)), 0);
        assert_eq!(u.credit(&reading(100, 880 * MIB, 2000 * MIB, 116 * MIB, 64 * MIB, 8 * MIB)), 64 * MIB);
        assert_eq!(
            u.credit(&reading(200, 880 * MIB, 2000 * MIB, 116 * MIB, 0, 24 * MIB)),
            48 * MIB,
            "the blocks a reader held since the last sample were credited as the grant's"
        );
        // Never more than the room under the mark: a ceiling of 1,000 MiB, its
        // mark at 900 MiB, the process at 880 MiB and 64 MiB unshown counts
        // 20 MiB.
        let mut u = UnshownGrants::default();
        assert_eq!(u.credit(&reading(0, 800 * MIB, 1000 * MIB, 100 * MIB, 0, 0)), 0);
        assert_eq!(
            u.credit(&reading(100, 880 * MIB, 1000 * MIB, 116 * MIB, 64 * MIB, 0)),
            20 * MIB,
            "the credit passed the room under the mark"
        );
        assert_eq!(u.credit(&reading(200, 880 * MIB, 0, 116 * MIB, 0, 0)), 0, "with no ceiling, something was credited");
    }

    /// THE RESTORE HOLDS WHILE STATEMENTS HOLD ROOM THE CACHE LENT THEM
    /// (ledger L-2534's review). A raise takes the lent room back first, and
    /// the next sizing cuts the cache again for it: the cache filled and was
    /// cut by turns. A cache cut to its floor, with room under the restore
    /// line, is not raised while statements are counted as holding lent
    /// room, the hold counted; and is raised once they are not.
    #[test]
    fn the_restore_holds_while_statements_hold_room_the_cache_lent_them() {
        use engram_graph::stmt_memory::BORROWED_FROM_CACHE;
        let _scale = small_scale();
        let store = Store::new();
        let cache = warm_cache();
        let _ = cache.set_target_bytes(0);
        let floor = cache.target_bytes();
        let max = MEMORY_MAX_MB.swap(1000, Relaxed);
        let mut reclaimer = alone_over(holder(&store, 1), &store, Some(Arc::clone(&cache)));
        // The room lent is the process's, set here: only a registered cache
        // lends any, and one is registered under the lock alone.
        reclaimer.beside.borrowed = borrowed_from_the_cache;
        let held_before = counters::MEMORY_CACHE_RESTORES_HELD.load(Relaxed);
        let lent = BORROWED_FROM_CACHE.swap(32 * MIB, Relaxed);
        let while_lent = reclaimer.raise_the_cache(100 * MIB, 1000 * MIB, false);
        let target_while_lent = cache.target_bytes();
        let held = counters::MEMORY_CACHE_RESTORES_HELD.load(Relaxed) - held_before;
        BORROWED_FROM_CACHE.store(0, Relaxed);
        let once_repaid = reclaimer.raise_the_cache(100 * MIB, 1000 * MIB, false);
        let target_once_repaid = cache.target_bytes();
        BORROWED_FROM_CACHE.store(lent, Relaxed);
        MEMORY_MAX_MB.store(max, Relaxed);
        assert!(!while_lent, "the cache was raised while statements held room it lent them");
        assert_eq!(target_while_lent, floor, "the cache's target moved while statements held room it lent them");
        assert!(held >= 1, "the restore's hold was not counted");
        assert!(once_repaid, "the fixture: the cache was not raised once the lent room was repaid");
        assert!(target_once_repaid > floor, "the fixture: the raise did not lift the target");
    }

    /// A CEILING OF 2 GiB WITH EVERYTHING FULL (ledger L-2778), at a 32nd: the
    /// property columns at their default, a quarter; the relationship values as
    /// much again beside them; the block cache a third, its floor a quarter of
    /// that. A statement holds a mebibyte throughout.
    ///
    /// Beside an eighth of other memory the process stands at 95%: the cache's
    /// room, which is a quarter of the ceiling, brings it under the line by
    /// itself, and both kinds of values stay. Where other memory has taken that
    /// room, the cache at its floor, the relationship values go, all that is
    /// past the target, and the columns stay. No statement is refused in either.
    ///
    /// The process's memory is what the structures say they hold. So this does
    /// not show what the allocator gives back and when, admission's refusals at
    /// 90% while a step's fall is awaited, nor, with no structure here too small
    /// or too lately read to go, how long full hot values hold off a step.
    #[test]
    fn a_small_ceiling_with_its_columns_and_relationship_values_full_gets_under_its_line() {
        const CEILING: u64 = 64 * MIB;
        const THIRD: usize = 21 << 20;
        let _scale = small_scale();
        for (other, cache_full) in [(8 * MIB, true), (26 * MIB, false)] {
            let store = Store::new();
            let held = holder(&store, 1);
            let g = Arc::new(Graph::new(store.clone(), Realm(4_700), Namespace(1)));
            drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(4_700), Namespace(1)), Arc::clone(&g)));
            g.set_prop_column_budget((CEILING / 4) as usize);
            // Four properties each, of 500 texts of 8 KiB: just under a quarter.
            let long = "x".repeat(8 << 10);
            let props = (0..4).map(|p| format!("p{p}: '{long}'")).collect::<Vec<_>>().join(", ");
            run(&g, "CREATE (:Tonic)");
            run(&g, &format!("MATCH (i:Tonic) UNWIND range(1, 500) AS e CREATE (:Item {{{props}}})-[:ABOUT {{{props}}}]->(i)"));
            for p in 0..4 {
                run(&g, &format!("MATCH (n:Item) WHERE n.p{p} > 'a' RETURN count(n)"));
                run(&g, &format!("MATCH (:Tonic)<-[m:ABOUT]-(:Item) WHERE m.p{p} > 'a' RETURN count(m)"));
            }
            let cache = engram_store::paged::BlockCache::new(2 * THIRD);
            cache.set_floor_bytes_for_test(THIRD / 4);
            for i in 0..(THIRD >> 16) as u64 {
                drop(cache.admit_for_test(9, i * 4096, 64 << 10));
            }
            if !cache_full {
                let _ = cache.set_target_bytes(0);
            }
            let values = || {
                let r = g.memory_report();
                ((r.prop_column_bytes - r.rel_prop_bytes) as u64, r.rel_prop_bytes as u64)
            };
            let rss = || other + cache.resident_bytes() as u64 + g.memory_report().prop_column_bytes as u64;
            let before = values();
            assert!(before.0 > 12 * MIB && before.1 > 12 * MIB, "the fixture: both are full: {before:?}");
            assert!(rss() > pct_of(CEILING, MEMORY_LOW_WATER_PCT) && rss() < CEILING, "the fixture: {} MiB of 64", rss() / MIB);
            let max = MEMORY_MAX_MB.swap(CEILING / MIB, Relaxed);
            let refusals = (line_refusals(), share_refusals());
            let (after, ended) = {
                let _pool = PoolFor::wake(6 * MIB);
                let (release, statement) = park_statement(&g, 4_700, MIB);
                let mut reclaimer = alone_over(Arc::clone(&held), &store, Some(Arc::clone(&cache)));
                reclaimer.reclaim_past_the_line(rss(), CEILING);
                let after = rss();
                drop(release);
                (after, statement.join().expect("the statement's thread"))
            };
            let refused = (line_refusals(), share_refusals());
            MEMORY_MAX_MB.store(max, Relaxed);
            let left = values();
            assert!(after <= pct_of(CEILING, MEMORY_RECLAIM_TARGET_PCT), "one step left {} MiB of 64", after / MIB);
            assert!(ended.is_ok(), "the statement was refused: {ended:?}");
            assert_eq!(refused, refusals, "a statement was refused");
            assert_eq!(left.0, before.0, "the relationship values stayed and the columns went: {before:?}, {left:?}");
            if cache_full {
                assert_eq!(left.1, before.1, "values went where the cache's room was enough");
            } else {
                assert!(left.1 < before.1 / 2, "the relationship values were not let go of: {before:?}, {left:?}");
            }
        }
    }

    /// WHERE THE FIRST TIER COVERS THE NEED, NO BORROWER IS REFUSED BEFORE IT
    /// GIVES WAY (ledger L-2534's review). The line refused for what the
    /// block cache's room alone could not cover, and only then let go of the
    /// rest of what costs no rebuild: the index copies no seek holds, the
    /// imported identities, the unread structures. A borrower was refused
    /// for what the copies covered. The scene of the tests above, the
    /// cache's floor raised so 40 MiB of it is room, and index copies no
    /// seek holds in the store: a wake past the target by the room and half
    /// the copies' bytes refuses no one, and the cache and the copies give
    /// way. Where the block cache's room is lent, as only a test lends it.
    #[test]
    fn where_the_first_tier_covers_the_need_no_borrower_is_refused_before_it_gives_way() {
        let _scale = small_scale();
        let _lent = Lending::on();
        let store = Store::new();
        let _ = seed_copies(&store, 4, 3);
        let (copies, copy_bytes) = unheld(&store);
        let held = holder(&store, 1);
        let g = Arc::new(Graph::new(store.clone(), Realm(4_660), Namespace(1)));
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(4_660), Namespace(1)), Arc::clone(&g)));
        let cache = warm_cache();
        cache.set_floor_bytes_for_test(472 << 20);
        let max = MEMORY_MAX_MB.swap(1000, Relaxed);
        let scene = Scene::stand(&store, &g, 4_660, 600 * MIB);
        let refusals = line_refusals();
        // Past the target of 750 MiB by the cache's room and half the copies.
        let rss = 750 * MIB + 40 * MIB + copy_bytes / 2;
        let (borrower, refused, resident, left) = {
            let _pool = PoolFor::wake(1000 * MIB);
            let mut reclaimer = alone_over(Arc::clone(&held), &store, Some(Arc::clone(&cache)));
            reclaimer.reclaim_past_the_line(rss, 1000 * MIB);
            (scene.borrower(), line_refusals(), cache.resident_bytes(), unheld(&store))
        };
        let ended = scene.end();
        MEMORY_MAX_MB.store(max, Relaxed);
        let borrower = borrower.unwrap_or_else(|| panic!("the fixture: the borrower was not in flight"));
        assert!(copies > 0 && copy_bytes > 0, "the fixture: the store holds no copy no seek holds");
        assert!(!borrower.stopped, "the borrower was refused where the cache's room and the copies covered the need");
        assert_eq!(refused, refusals, "a statement was refused at the line where the first tier covered the need");
        assert_eq!(resident, 472 << 20, "the cache did not give way to its floor");
        assert!(left.1 < copy_bytes, "the copies no seek holds were not let go of: {left:?}");
        assert!(ended.iter().all(Result::is_ok), "a statement was refused: {ended:?}");
    }

    /// BLOCKS A READER HOLDS COVER NOTHING OF THE LINE'S NEED: THE LINE'S
    /// REFUSALS ARE ASKED FOR THEM (ledger L-2534's review). The first tier's
    /// cut counted every block it evicted as given way, those a reader held
    /// too: they left the cache and not the process, the need read as
    /// covered, and they stayed pending a minute. The scene of the tests
    /// above, a reader holding every block of the cache, its room 448 MiB: a
    /// wake 100 MiB past the target cuts the cache, which frees nothing, and
    /// the borrower past its share is refused for what the cut left. Where
    /// the block cache's room is lent, as only a test lends it.
    #[test]
    fn blocks_a_reader_holds_cover_nothing_of_the_lines_need_and_the_lines_refusals_are_asked_for_them() {
        let _scale = small_scale();
        let _lent = Lending::on();
        let store = Store::new();
        let held = holder(&store, 1);
        let g = Arc::new(Graph::new(store.clone(), Realm(4_680), Namespace(1)));
        drop(held.lock().unwrap_or_else(|e| e.into_inner()).insert((Realm(4_680), Namespace(1)), Arc::clone(&g)));
        let cache = engram_store::paged::BlockCache::new(1024 << 20);
        cache.set_floor_bytes_for_test(64 << 20);
        let readers: Vec<_> = (0..8192u64).map(|i| cache.admit_for_test(9, i * 4096, 64 << 10)).collect();
        let max = MEMORY_MAX_MB.swap(1000, Relaxed);
        let scene = Scene::stand(&store, &g, 4_680, 600 * MIB);
        let refusals = line_refusals();
        let (borrower, refused, resident) = {
            let _pool = PoolFor::wake(1000 * MIB);
            let mut reclaimer = alone_over(Arc::clone(&held), &store, Some(Arc::clone(&cache)));
            reclaimer.reclaim_past_the_line(850 * MIB, 1000 * MIB);
            (scene.borrower(), line_refusals(), cache.resident_bytes())
        };
        let ended = scene.end();
        let let_go = readers.iter().filter(|r| Arc::strong_count(r) == 1).count();
        drop(readers);
        MEMORY_MAX_MB.store(max, Relaxed);
        let borrower = borrower.unwrap_or_else(|| panic!("the fixture: the borrower was not in flight"));
        assert!(resident < 512 << 20 && let_go > 0, "the fixture: the first tier's cut evicted no block the reader held");
        assert!(borrower.stopped, "the borrower was answered while the cut's blocks a reader held covered the need");
        assert_eq!(refused.0, refusals.0 + 1, "the borrower was not refused at the line for what the cut left");
        assert!(ended[0].is_err(), "the refused borrower sized on: {:?}", ended[0]);
        assert!(ended[1..].iter().all(Result::is_ok), "a statement within its share was refused: {ended:?}");
    }

    // ─── The line refuses first only what covers what is past the target ────
    // (ledger L-2625)

    /// The ceiling of the tests below: 4 GiB, a twelfth of 48 GiB.
    const TWELFTH_CEILING: u64 = 4096 * MIB;

    /// What is past the reclaim's target of [`TWELFTH_CEILING`], 3,072 MiB,
    /// just past its reclaim line: a twelfth of what is past it there under a
    /// ceiling of 48 GiB.
    const PAST_IT: u64 = 205 * MIB;

    /// Just past the reclaim line of [`TWELFTH_CEILING`].
    const JUST_PAST: u64 = 3072 * MIB + PAST_IT;

    /// Borrowers the line refused before the block cache gave way, with the
    /// pool nearly empty, in their proportions at [`TWELFTH_CEILING`]: what
    /// the borrower held, the pool, how many statements shared it and what
    /// the others held together, in MiB. Each held more than its share, and
    /// 29, 20 and 14% of what was past the target.
    const SEEN: [(u64, u64, usize, u64); 3] = [(59, 500, 10, 42), (41, 446, 32, 0), (29, 437, 32, 3)];

    /// The steps the line counted as refusing no statement before the first
    /// tier, their borrowers short of what was past the target.
    fn short_steps() -> u64 {
        counters::MEMORY_LINE_BORROWERS_SHORT_STEPS.load(Relaxed)
    }

    /// What each statement of a crowd holds: `borrowers` first, then as many
    /// more as make `sharing` statements, holding `others` bytes together.
    fn holds(borrowers: &[u64], sharing: usize, others: u64) -> Vec<u64> {
        let beside = sharing.saturating_sub(borrowers.len());
        let each = others / beside.max(1) as u64;
        borrowers.iter().copied().chain(std::iter::repeat_n(each, beside)).collect()
    }

    /// Statements parked holding what [`holds`] gives each, the `i`-th in
    /// realm `realm + i` of a store and named on conn `realm + i`: as many
    /// realms share the pool, a statement each.
    struct Crowd {
        parked: Vec<Parked>,
        conn: u64,
    }

    impl Crowd {
        fn stand(store: &Store, realm: u32, holds: &[u64]) -> Crowd {
            let parked = (realm..)
                .zip(holds)
                .map(|(r, &bytes)| {
                    let g = Arc::new(Graph::new(store.clone(), Realm(r), Namespace(1)));
                    park_statement(&g, u64::from(r), bytes)
                })
                .collect();
            Crowd {
                parked,
                conn: u64::from(realm),
            }
        }

        /// The `i`-th statement as the reclaim sees it, while it is a holder.
        fn look(&self, i: u64) -> Option<HolderLook> {
            engram_graph::stmt_memory::named_holders()
                .into_iter()
                .find(|h| h.name.as_ref().is_some_and(|n| n.conn == self.conn + i))
                .map(|h| h.look)
        }

        /// Release every statement and take how each ended, in order.
        fn end(self) -> Vec<Result<(), engram_graph::RunError>> {
            let (releases, threads): (Vec<_>, Vec<_>) = self.parked.into_iter().unzip();
            drop(releases);
            threads.into_iter().map(|t| t.join().expect("a parked statement's thread")).collect()
        }
    }

    /// The pool and the pool a refusal is ranked by, both `pool`, and a
    /// share floor of a mebibyte, so that the shares of a twelfth stand, as a
    /// wake is judged with; put back however the test ends.
    struct Figures(u64, u64, u64);

    impl Figures {
        fn wake(pool: u64) -> Figures {
            use engram_graph::stmt_memory::{REFUSAL_POOL, STATEMENT_POOL, STATEMENT_SHARE_FLOOR};
            Figures(
                STATEMENT_POOL.swap(pool, Relaxed),
                REFUSAL_POOL.swap(pool, Relaxed),
                STATEMENT_SHARE_FLOOR.swap(MIB, Relaxed),
            )
        }
    }

    impl Drop for Figures {
        fn drop(&mut self) {
            use engram_graph::stmt_memory::{REFUSAL_POOL, STATEMENT_POOL, STATEMENT_SHARE_FLOOR};
            STATEMENT_POOL.store(self.0, Relaxed);
            REFUSAL_POOL.store(self.1, Relaxed);
            STATEMENT_SHARE_FLOOR.store(self.2, Relaxed);
        }
    }

    /// A BORROWER SHORT OF WHAT IS PAST THE TARGET IS NOT REFUSED BEFORE THE
    /// CACHE GIVES WAY (ledger L-2625). The line refused a statement past its
    /// share before the first tier moved however little it held: each of the
    /// borrowers of [`SEEN`] held a small part of what was past the target,
    /// with the pool nearly empty, and the cache gave the rest all the same.
    /// Each, beside a warm cache with 448 MiB above its floor, at a wake just
    /// past the line: it is not refused, the cache's target falls by what is
    /// past the target, the step is counted as one whose borrowers were
    /// short, and every statement runs on.
    #[test]
    fn a_borrower_short_of_what_is_past_the_target_is_not_refused_before_the_cache_gives_way() {
        let _scale = small_scale();
        let max = MEMORY_MAX_MB.swap(4096, Relaxed);
        let mut seen = Vec::new();
        for (i, &(borrower, pool, sharing, others)) in (0u32..).zip(SEEN.iter()) {
            let store = Store::new();
            let cache = warm_cache();
            let crowd = Crowd::stand(&store, 5_000 + 40 * i, &holds(&[borrower * MIB], sharing, others * MIB));
            let (refusals, short) = (line_refusals(), short_steps());
            let (look, refused, target, counted) = {
                let _figures = Figures::wake(pool * MIB);
                let mut reclaimer = alone_over(holder(&store, 1), &store, Some(Arc::clone(&cache)));
                reclaimer.reclaim_past_the_line(JUST_PAST, TWELFTH_CEILING);
                (crowd.look(0), line_refusals() != refusals, cache.target_bytes() as u64, short_steps() - short)
            };
            let ended = crowd.end();
            seen.push((borrower, pool / sharing as u64, look, refused, target, counted, ended));
        }
        MEMORY_MAX_MB.store(max, Relaxed);
        for (borrower, share, look, refused, target, counted, ended) in seen {
            let look = look.unwrap_or_else(|| panic!("the fixture: the borrower of {borrower} MiB was not in flight"));
            assert!(look.held >= borrower * MIB, "the fixture: the borrower held {} bytes", look.held);
            assert!(
                !look.stopped && !refused,
                "the line refused a borrower holding {borrower} MiB against a share of {share} MiB, {}% of the {} MiB \
                 past the target, before the block cache gave way",
                borrower * MIB * 100 / PAST_IT,
                PAST_IT / MIB
            );
            assert!(target <= 512 * MIB - PAST_IT, "the cache was not cut for what is past the target: {} MiB", target / MIB);
            assert!(counted >= 1, "the step that refused no borrower before the first tier was not counted");
            assert!(ended.iter().all(Result::is_ok), "a statement was refused: {ended:?}");
        }
    }

    /// A RUNAWAY THAT COVERS WHAT IS PAST THE TARGET IS STILL REFUSED BEFORE
    /// THE CACHE MOVES, BY EITHER MOVE (ledger L-2625; the sweep of ledger
    /// L-2055, in its proportions at [`TWELFTH_CEILING`]). A statement holding
    /// 270 MiB against a share of 68, more than all that is past the target:
    /// in a pool of 682 MiB among ten statements, not full, the line refuses
    /// it past its share; in one of 136 MiB between two, full, as the full
    /// pool's largest excess. Either way the cache keeps its target and its
    /// blocks.
    #[test]
    fn a_runaway_that_covers_what_is_past_the_target_is_refused_before_the_cache_moves_by_either_move() {
        let _scale = small_scale();
        let max = MEMORY_MAX_MB.swap(4096, Relaxed);
        let mut seen = Vec::new();
        for (i, (pool, sharing)) in (0u32..).zip([(682 * MIB, 10usize), (136 * MIB, 2)]) {
            let store = Store::new();
            let cache = warm_cache();
            let others = MIB * (sharing as u64 - 1);
            let crowd = Crowd::stand(&store, 5_120 + 10 * i, &holds(&[270 * MIB], sharing, others));
            let refusals = line_refusals();
            let (look, refused, kept) = {
                let _figures = Figures::wake(pool);
                let mut reclaimer = alone_over(holder(&store, 1), &store, Some(Arc::clone(&cache)));
                reclaimer.reclaim_past_the_line(JUST_PAST, TWELFTH_CEILING);
                let now = line_refusals();
                let kept = cache.target_bytes() == cache.budget_bytes() && cache.resident_bytes() == 512 << 20;
                (crowd.look(0), (now.0 - refusals.0, now.1 - refusals.1), kept)
            };
            let ended = crowd.end();
            seen.push((look, refused, kept, ended));
        }
        MEMORY_MAX_MB.store(max, Relaxed);
        let arms = [("past its share", (1, 0)), ("a full pool's largest excess", (0, 1))];
        for ((arm, counts), (look, refused, kept, ended)) in arms.into_iter().zip(seen) {
            let look = look.unwrap_or_else(|| panic!("the fixture: the runaway was not in flight ({arm})"));
            assert!(
                look.stopped,
                "a runaway covering what is past the target was not refused at the line before the cache moved ({arm})"
            );
            assert_eq!(refused, counts, "the runaway was not refused once as {arm}");
            assert!(kept, "the block cache gave way before the runaway was refused ({arm})");
            assert!(ended[0].is_err(), "the refused runaway sized on ({arm}): {:?}", ended[0]);
            assert!(ended[1..].iter().all(Result::is_ok), "a statement within its share was refused ({arm}): {ended:?}");
        }
    }

    /// PAST A FULL POOL, A BORROWER SHORT OF WHAT IS PAST THE TARGET IS LEFT
    /// TO ITS OWN SIZING (ledger L-2625). The line's first move refused a
    /// full pool's largest excess however little it held, as its second
    /// refused a statement past its share. The first borrower of [`SEEN`]
    /// alone in a pool of 50 MiB, which it holds more than: a wake just past
    /// the line refuses it at neither move and cuts the cache; its own next
    /// sizing, which finds the pool full, refuses it.
    #[test]
    fn past_a_full_pool_a_borrower_short_of_what_is_past_the_target_is_left_to_its_own_sizing() {
        let _scale = small_scale();
        let max = MEMORY_MAX_MB.swap(4096, Relaxed);
        let store = Store::new();
        let cache = warm_cache();
        let crowd = Crowd::stand(&store, 5_150, &[59 * MIB]);
        let refusals = line_refusals();
        let (look, refused, target, ended) = {
            let _figures = Figures::wake(50 * MIB);
            let mut reclaimer = alone_over(holder(&store, 1), &store, Some(Arc::clone(&cache)));
            reclaimer.reclaim_past_the_line(JUST_PAST, TWELFTH_CEILING);
            let (look, refused, target) = (crowd.look(0), line_refusals() != refusals, cache.target_bytes() as u64);
            // Its next sizing, judged against the full pool.
            (look, refused, target, crowd.end())
        };
        MEMORY_MAX_MB.store(max, Relaxed);
        let look = look.unwrap_or_else(|| panic!("the fixture: the borrower was not in flight"));
        assert!(
            !look.stopped && !refused,
            "the line refused a full pool's largest excess holding 59 MiB of the {} MiB past the target before the \
             block cache gave way",
            PAST_IT / MIB
        );
        assert!(target <= 512 * MIB - PAST_IT, "the cache was not cut for what is past the target: {} MiB", target / MIB);
        assert!(
            matches!(ended[0], Err(engram_graph::RunError::StatementMemory { .. })),
            "its own sizing past the full pool did not refuse it: {:?}",
            ended[0]
        );
    }

    /// A STEP RIGHT AFTER ANOTHER JUDGES ALL THAT IS PAST THE TARGET, NOT ITS
    /// NEED (ledger L-2625). What earlier steps have yet to show fall is no
    /// less past the target: judged by the need less it, a step right after
    /// the cache's cut asks for little, and any borrower covers that. The last
    /// borrower of [`SEEN`]: a wake just past the line spares it and cuts the
    /// cache by what is past the target; the next, the process 10 MiB higher
    /// and the cut not yet shown, asks for 10 MiB, spares it again and takes
    /// those from the cache too.
    #[test]
    fn a_step_right_after_another_judges_all_that_is_past_the_target_and_not_its_need() {
        let _scale = small_scale();
        let max = MEMORY_MAX_MB.swap(4096, Relaxed);
        let store = Store::new();
        let cache = warm_cache();
        let (borrower, pool, sharing, others) = SEEN[2];
        let crowd = Crowd::stand(&store, 5_160, &holds(&[borrower * MIB], sharing, others * MIB));
        let refusals = line_refusals();
        let (first, second, target) = {
            let _figures = Figures::wake(pool * MIB);
            let mut reclaimer = alone_over(holder(&store, 1), &store, Some(Arc::clone(&cache)));
            reclaimer.reclaim_past_the_line(JUST_PAST, TWELFTH_CEILING);
            let first = (crowd.look(0), line_refusals() != refusals, reclaimer.pending(JUST_PAST, TWELFTH_CEILING));
            reclaimer.reclaim_past_the_line(JUST_PAST + 10 * MIB, TWELFTH_CEILING);
            (first, (crowd.look(0), line_refusals() != refusals), cache.target_bytes() as u64)
        };
        let ended = crowd.end();
        MEMORY_MAX_MB.store(max, Relaxed);
        let (look, refused, pending) = first;
        let look = look.unwrap_or_else(|| panic!("the fixture: the borrower was not in flight"));
        assert!(!look.stopped && !refused, "the fixture: the first step refused the borrower of {borrower} MiB");
        assert!(pending >= PAST_IT, "the fixture: the first step's cut was not pending: {} MiB", pending / MIB);
        let (look, refused) = second;
        let look = look.unwrap_or_else(|| panic!("the fixture: the borrower was not in flight at the second step"));
        assert!(
            !look.stopped && !refused,
            "the second step refused the borrower the first spared, its need mostly pending: {borrower} MiB of the {} \
             MiB past the target",
            (PAST_IT + 10 * MIB) / MIB
        );
        assert!(
            target <= 512 * MIB - PAST_IT - 10 * MIB,
            "the cache did not give the second step's need: its target {} MiB",
            target / MIB
        );
        assert!(ended.iter().all(Result::is_ok), "a statement was refused: {ended:?}");
    }

    /// BORROWERS THAT COVER WHAT IS PAST THE TARGET ONLY TOGETHER ARE REFUSED
    /// TOGETHER BEFORE THE CACHE, AND THREE OF THEM ARE NOT (ledger L-2625).
    /// Four statements each holding 60 MiB against a share of 50, ten sharing
    /// a pool of 500: none covers the 205 MiB past the target, the four do,
    /// and a wake just past the line refuses all four, the largest excess
    /// first, before the cache's target moves. Three such do not cover it:
    /// none is refused, and the cache gives way.
    #[test]
    fn borrowers_that_cover_what_is_past_the_target_only_together_are_refused_together_and_three_are_not() {
        let _scale = small_scale();
        let max = MEMORY_MAX_MB.swap(4096, Relaxed);
        let mut seen = Vec::new();
        for (i, borrowers) in (0u32..).zip([4usize, 3]) {
            let store = Store::new();
            let cache = warm_cache();
            let mine: Vec<u64> = std::iter::repeat_n(60 * MIB, borrowers).collect();
            let crowd = Crowd::stand(&store, 5_200 + 20 * i, &holds(&mine, 10, (10 - borrowers as u64) * MIB));
            let refusals = line_refusals();
            let (stopped, refused, kept, cut) = {
                let _figures = Figures::wake(500 * MIB);
                let mut reclaimer = alone_over(holder(&store, 1), &store, Some(Arc::clone(&cache)));
                reclaimer.reclaim_past_the_line(JUST_PAST, TWELFTH_CEILING);
                let stopped = (0..borrowers as u64).filter(|&k| crowd.look(k).is_some_and(|l| l.stopped)).count();
                let target = cache.target_bytes() as u64;
                let kept = target == cache.budget_bytes() as u64;
                (stopped, line_refusals().0 - refusals.0, kept, target <= 512 * MIB - PAST_IT)
            };
            let ended = crowd.end();
            seen.push((borrowers, stopped, refused, kept, cut, ended));
        }
        MEMORY_MAX_MB.store(max, Relaxed);
        let (_, stopped, refused, kept, _, ended) = &seen[0];
        assert!(
            *stopped == 4 && *refused == 4,
            "four borrowers covering what is past the target only together were not refused together: {stopped} \
             stopped, {refused} refused"
        );
        assert!(*kept, "the block cache gave way before the four borrowers covering what is past the target were refused");
        assert!(
            ended[..4].iter().all(Result::is_err) && ended[4..].iter().all(Result::is_ok),
            "the four were not the ones refused: {ended:?}"
        );
        let (_, stopped, refused, _, cut, ended) = &seen[1];
        assert!(
            *stopped == 0 && *refused == 0,
            "three borrowers short of what is past the target together were refused before the cache gave way: \
             {stopped} stopped, {refused} refused"
        );
        assert!(*cut, "the cache was not cut for what is past the target with three borrowers short of it");
        assert!(ended.iter().all(Result::is_ok), "a statement was refused: {ended:?}");
    }

    /// WITH NOTHING LEFT TO GIVE WAY BEFORE THEM, A BORROWER SHORT OF WHAT IS
    /// PAST THE TARGET IS REFUSED FOR WHAT IS LEFT, IN THE SAME WAKE (ledger
    /// L-2625). The cache at its floor, nothing unread, no copy no seek holds:
    /// the first tier gives nothing, and the line asks again, with no cover,
    /// for what is still past the target. The last borrower of [`SEEN`] is
    /// refused there past its share, as the line refused it before the first
    /// tier moved; the statements within their share are not, and past the
    /// high-water mark the stops are what end them. The step counts as one
    /// whose borrowers were short.
    #[test]
    fn with_nothing_left_to_give_way_a_borrower_short_of_what_is_past_the_target_is_refused_for_what_is_left() {
        let _scale = small_scale();
        let max = MEMORY_MAX_MB.swap(4096, Relaxed);
        let store = Store::new();
        let cache = warm_cache();
        let _ = cache.set_target_bytes(0);
        let (borrower, pool, sharing, others) = SEEN[2];
        let crowd = Crowd::stand(&store, 5_240, &holds(&[borrower * MIB], sharing, others * MIB));
        let (refusals, short) = (line_refusals(), short_steps());
        let (look, refused, counted, at_floor) = {
            let _figures = Figures::wake(pool * MIB);
            let mut reclaimer = alone_over(holder(&store, 1), &store, Some(Arc::clone(&cache)));
            reclaimer.reclaim_past_the_line(JUST_PAST, TWELFTH_CEILING);
            let now = line_refusals();
            let at_floor = cache.resident_bytes() <= cache.floor_bytes();
            (crowd.look(0), (now.0 - refusals.0, now.1 - refusals.1), short_steps() - short, at_floor)
        };
        let ended = crowd.end();
        MEMORY_MAX_MB.store(max, Relaxed);
        assert!(at_floor, "the fixture: the cache is not at its floor");
        let look = look.unwrap_or_else(|| panic!("the fixture: the borrower was not in flight"));
        assert!(
            look.stopped,
            "with nothing left to give way, the borrower short of what is past the target was not refused for what is left"
        );
        assert_eq!(refused, (1, 0), "the borrower was not refused once past its share at the line");
        assert!(counted >= 1, "the step whose borrowers were short of what is past the target was not counted");
        assert!(ended[0].is_err(), "the refused borrower sized on: {:?}", ended[0]);
        assert!(ended[1..].iter().all(Result::is_ok), "a statement within its share was refused: {ended:?}");
    }

    /// A RECLAIM'S CUT RACING A SIZING'S NEVER PUTS THE TARGET BACK UP
    /// (ledger L-2534's review). The reclaim read what the cache held and
    /// its target, and then stored an absolute target: a statement's sizing
    /// that cut the cache between the two was put back. Every cut now lowers
    /// the target by what it needs from what the cache holds, read and stored
    /// under the cache's cut lock. A statement grows past the pool without
    /// the cache's room, its sizings cutting the cache a step of 4 MiB at a
    /// time, while the reclaim's first tier lowers it by 4 MiB again and
    /// again on another thread, and a third thread watches the target: with
    /// no raise and no read admitting a block, it never rises, and the
    /// statement within its share is answered.
    #[test]
    fn a_reclaim_cut_racing_a_sizings_cut_never_puts_the_target_back_up() {
        use engram_graph::stmt_memory::{
            CACHE_CUT_STEP, STATEMENT_POOL, STATEMENT_POOL_CACHE_ROOM, granted_since_sample, publish_pool,
            with_statement_charge_for_test,
        };
        use std::sync::atomic::{AtomicBool, AtomicU64};
        let _scale = small_scale();
        let store = Store::new();
        let cache = warm_cache();
        let max = MEMORY_MAX_MB.swap(1000, Relaxed);
        let (pool_was, room_was) = (STATEMENT_POOL.load(Relaxed), STATEMENT_POOL_CACHE_ROOM.load(Relaxed));
        let step_was = CACHE_CUT_STEP.swap(4 * MIB, Relaxed);
        engram_graph::build_budget::set_block_cache(Some(&cache));
        // The pool without the room 100 MiB; the room the cache's 448 MiB.
        publish_pool(548 * MIB, 448 * MIB, granted_since_sample());
        let done = Arc::new(AtomicBool::new(false));
        let rises = Arc::new(AtomicU64::new(0));
        let watch = {
            let (cache, done, rises) = (Arc::clone(&cache), Arc::clone(&done), Arc::clone(&rises));
            std::thread::spawn(move || {
                let mut last = cache.target_bytes();
                while !done.load(Relaxed) {
                    let now = cache.target_bytes();
                    if now > last {
                        rises.fetch_add(1, Relaxed);
                    }
                    last = now;
                }
            })
        };
        let start = Arc::new(std::sync::Barrier::new(2));
        let sizing = {
            let (start, store) = (Arc::clone(&start), store.clone());
            std::thread::spawn(move || {
                let g = Graph::new(store, Realm(4_700), Namespace(1));
                with_statement_charge_for_test(&g, |size| {
                    start.wait();
                    let mut held = 96 * MIB;
                    while held < 300 * MIB {
                        held += MIB;
                        size(held)?;
                    }
                    Ok::<(), engram_graph::RunError>(())
                })
            })
        };
        let mut reclaimer = alone_over(holder(&store, 1), &store, Some(Arc::clone(&cache)));
        start.wait();
        let mut by_reclaim = 0u64;
        for _ in 0..48 {
            by_reclaim += reclaimer.give_way(800 * MIB, 4 * MIB).by_cache;
        }
        let answered = sizing.join().expect("the sizing's thread");
        done.store(true, Relaxed);
        watch.join().expect("the watching thread");
        let (target, resident) = (cache.target_bytes() as u64, cache.resident_bytes() as u64);
        engram_graph::build_budget::set_block_cache(None);
        publish_pool(pool_was, room_was, granted_since_sample());
        CACHE_CUT_STEP.store(step_was, Relaxed);
        MEMORY_MAX_MB.store(max, Relaxed);
        assert!(answered.is_ok(), "the statement within its share was refused: {answered:?}");
        assert!(by_reclaim > 0, "the fixture: the reclaim's cuts evicted nothing");
        assert_eq!(rises.load(Relaxed), 0, "a cut put the cache's target back up while the other cut it");
        assert!(target < 512 << 20 && resident <= target, "the cache's target {target} stands over what it holds, {resident}");
    }

    // UNIT B, B1: a running spill and its pass's release, pending.

    /// `n` writes of 100-byte values, keyed from `from`.
    fn written(store: &Store, from: u32, n: u32) {
        let prefix = engram_key::KeyPrefix {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: engram_key::Kind::KV,
            partition: engram_key::Partition(1),
        };
        for i in from..from + n {
            store
                .put(&prefix, format!("k-{i:06}").as_bytes(), engram_store::StoredValue::Plain(vec![7; 100]))
                .expect("put");
        }
    }

    /// A SERVER'S RECLAIMER READS THE PROCESS: made as a boot makes it, each
    /// of its seven figures is read by the process's own function, and only a
    /// test takes one that reads nothing. By the functions' addresses, so
    /// that nothing the tests beside this one judge by is moved.
    ///
    /// That each function reads what it says is held where it is used:
    /// - [`held_by_statements`] and [`let_go_and_awaited`] in the band:
    ///   `a_cut_cache_climbs_back_while_memory_stays_between_the_restore_line_and_the_target`;
    /// - [`held_by_builds`]: the premise of [`neighbour`];
    /// - `landing`:
    ///   `a_restores_raise_is_shortened_by_the_builds_in_flight_and_the_indexes_published_since_the_sample`;
    /// - [`let_go_and_awaited`] under the restore line:
    ///   `a_restores_raise_leaves_the_room_of_the_declared_indexes_statements_still_seek` and
    ///   `a_restores_raise_leaves_the_room_of_the_adjacency_tables_statements_still_seek`;
    /// - `borrowed_from_the_cache`:
    ///   `the_restore_holds_while_statements_hold_room_the_cache_lent_them`;
    /// - [`engram_graph::take_let_go_freed`]: engram-graph's `let_go_held`;
    /// - `a_build_or_a_statement_runs`:
    ///   `freed_memory_is_asked_for_by_the_reclaims_wakes`.
    #[test]
    fn a_servers_reclaimer_reads_what_the_process_holds() {
        use std::ptr::fn_addr_eq;
        let store = Store::new();
        let beside = Reclaimer::new(holder(&store, 1), store.clone(), None).with_statements(None).beside;
        let figures = [
            ("what statements hold", fn_addr_eq(beside.statements, held_by_statements as fn() -> u64)),
            ("what builds hold", fn_addr_eq(beside.builds, held_by_builds as fn() -> u64)),
            ("what is on its way", fn_addr_eq(beside.landing, landing as fn() -> u64)),
            ("what was let go of and is awaited", fn_addr_eq(beside.awaited, let_go_and_awaited as fn(bool) -> u64)),
            ("the cache's room statements hold", fn_addr_eq(beside.borrowed, borrowed_from_the_cache as fn() -> u64)),
            ("what ended statements freed", fn_addr_eq(beside.freed, engram_graph::take_let_go_freed as fn() -> u64)),
            ("what runs", fn_addr_eq(beside.works, a_build_or_a_statement_runs as fn() -> bool)),
        ];
        for (what, is_the_process) in figures {
            assert!(is_the_process, "a server's reclaimer does not read {what} of the process");
        }
    }

    /// A reclaimer over no graph, that reads nothing beside it.
    fn alone(store: &Store) -> Reclaimer {
        alone_over(holder(store, 1), store, None)
    }

    /// Room held as a build of another test holds it, 4 MiB, until dropped.
    fn neighbour() -> engram_graph::build_budget::Room {
        let room = engram_graph::build_budget::hold_room(4 * MIB, MEMORY_RECLAIM_TARGET_PCT).expect("no ceiling here");
        assert!(held_by_builds() >= 4 * MIB, "the premise: a build beside this one is in the process's figure");
        room
    }

    /// A scratch directory of the test's own.
    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("engram-spill-pass-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    /// A paged store with a write-ahead log, in `dir`, holding two resident
    /// segments of 200 writes each.
    fn paged_with_two_segments(dir: &std::path::Path) -> (Store, Arc<engram_store::paged::BlockCache>) {
        let (store, cache) = Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("open");
        written(&store, 0, 200);
        store.seal().expect("seal");
        written(&store, 200, 200);
        store.seal().expect("seal");
        (store, cache)
    }

    /// A Storage pass as the server runs one, on a thread of its own: begun
    /// as the server begins it (`crate::begin_spill_pass`), its spill
    /// (`crate::spill_and_report`) held at its plan ("planned"), and, if
    /// asked, after its install and before it returns ("converted"), then
    /// held again after its return and checkpoint ("installed"), then its
    /// release (`crate::release_log`) unless the log is kept whole
    /// ("released"). `reached` says where it is held, and `go` lets it on.
    struct HeldPass {
        at: std::sync::mpsc::Receiver<&'static str>,
        go: std::sync::mpsc::Sender<()>,
        thread: std::thread::JoinHandle<Option<usize>>,
    }

    impl HeldPass {
        fn start(
            store: &Store,
            dir: &std::path::Path,
            cache: &Arc<engram_store::paged::BlockCache>,
            truncate_log: bool,
            window: u64,
        ) -> HeldPass {
            Self::start_at(store, dir, cache, truncate_log, window, false)
        }

        /// [`HeldPass::start`], held also after the install if `hold_install`.
        fn start_at(
            store: &Store,
            dir: &std::path::Path,
            cache: &Arc<engram_store::paged::BlockCache>,
            truncate_log: bool,
            window: u64,
            hold_install: bool,
        ) -> HeldPass {
            let (at_tx, at) = std::sync::mpsc::channel::<&'static str>();
            let (go, go_rx) = std::sync::mpsc::channel::<()>();
            let go_rx = Arc::new(Mutex::new(go_rx));
            let (hook_at, hook_go) = (Mutex::new(at_tx.clone()), Arc::clone(&go_rx));
            store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
                let at = if phase == engram_store::SPILL_PLANNED_PHASE {
                    "planned"
                } else if hold_install && phase == engram_store::SPILL_INSTALLED_PHASE {
                    "converted"
                } else {
                    return;
                };
                let _ = hook_at.lock().unwrap_or_else(|e| e.into_inner()).send(at);
                let _ = hook_go.lock().unwrap_or_else(|e| e.into_inner()).recv();
            })));
            // As the server sets it at its start.
            store.set_log_kept_at_checkpoint(if truncate_log { window } else { u64::MAX });
            let (store, dir, cache) = (store.clone(), dir.to_path_buf(), Arc::clone(cache));
            let thread = std::thread::spawn(move || {
                let pass = crate::begin_spill_pass(&store, truncate_log, window);
                let spilled = crate::spill_and_report(&store, &dir, &cache, pass.as_ref());
                let _ = at_tx.send("installed");
                let _ = go_rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                if truncate_log {
                    crate::release_log(&store, window);
                }
                drop(pass);
                store.set_phase_hook(None);
                let _ = at_tx.send("released");
                spilled
            });
            HeldPass { at, go, thread }
        }

        fn reached(&self) -> &'static str {
            self.at.recv_timeout(std::time::Duration::from_secs(120)).expect("the pass went quiet")
        }

        fn go(&self) {
            self.go.send(()).expect("the pass is gone");
        }

        fn join(self) -> Option<usize> {
            self.thread.join().expect("the pass's thread")
        }
    }

    /// A RUNNING SPILL'S SEGMENTS ARE PENDING: A STEP ASKS ONLY FOR WHAT IS
    /// PAST THEM, AND FOR NOTHING WHEN THEY COVER ITS NEED (unit B, tests 1
    /// to 3). On a loaded server (build 1084) a step 1 s into a spill cut the
    /// block cache by the whole excess while the spill was about to give
    /// back its resident segments. From the spill's plan what it will give
    /// back counts as pending, as a step's unshown let-go does, and from its
    /// return what it converted is on the chain until memory shows it. At
    /// the high-water mark it counts only for the three seconds a let-go is
    /// watched there. A log kept whole counts nothing.
    #[test]
    fn a_running_spills_segments_are_pending_and_a_step_asks_only_for_what_is_past_them() {
        let _scale = small_scale();
        let store = Store::new();
        written(&store, 0, 200);
        store.seal().expect("seal");
        written(&store, 200, 200);
        store.seal().expect("seal");
        let (segments, bytes) = store.resident_segment_bytes();
        assert_eq!(segments, 2, "the fixture: two resident segments");
        let dir = scratch("segments");
        let cache = Arc::new(engram_store::paged::BlockCache::new(1 << 20));
        let mut r = alone(&store);
        let ceiling = 50_000 * MIB;
        let target = pct_of(ceiling, MEMORY_RECLAIM_TARGET_PCT);
        let (within, past) = (target + bytes / 2, target + 3 * bytes);
        r.note_spill(within);
        assert_eq!(r.need(within, ceiling), bytes / 2, "the fixture: with no spill a step asks for all past the target");

        let pass = HeldPass::start(&store, &dir, &cache, false, 0);
        assert_eq!(pass.reached(), "planned");
        r.note_spill(within);
        assert_eq!(r.spill_now, (bytes, 0), "the gauge: the planned segments, and nothing of a log kept whole");
        let (_, statements_at, building_at) = r.spill_sample.expect("the sample the gauge counted at");
        assert_eq!(r.need(within, ceiling), 0, "test 1: a step asked for memory the running spill gives back");
        let held_back = counters::MEMORY_SPILL_HELD_BACK_STEPS.load(Relaxed);
        r.reclaim_past_the_line(within, ceiling);
        assert_eq!(r.last_step, None, "test 1: a step was taken that the spill's give-back covered");
        assert!(counters::MEMORY_SPILL_HELD_BACK_STEPS.load(Relaxed) > held_back, "the held-back step went uncounted");
        assert_eq!(r.need(past, ceiling), 2 * bytes, "test 2: past the spill's bytes a step asks for the difference only");

        // Test 3: at the high-water mark, for the three seconds it is watched.
        let high = pct_of(ceiling, MEMORY_HIGH_WATER_PCT);
        let since = r.spill_since_ms.expect("the gauge's start");
        assert_eq!(r.spill_pending_at(high, ceiling, since + SPILL_WATCHED_MS - 1), bytes, "test 3: not counted in its 3 s");
        assert_eq!(r.spill_pending_at(high, ceiling, since + SPILL_WATCHED_MS), 0, "test 3: counted past its 3 s");
        assert_eq!(
            r.spill_pending_at(within, ceiling, since + PENDING_MS),
            bytes,
            "under the high-water mark a running spill counts for as long as it runs"
        );

        pass.go();
        assert_eq!(pass.reached(), "installed");
        r.note_spill(within);
        assert_eq!(r.spill_now, (0, 0), "a spill that returned is out of the gauge");
        assert_eq!(r.unshown.pending(), bytes, "test 1: the spill's give-back is pending until memory shows it");
        assert_eq!(r.need(within, ceiling), 0, "test 1: a step after the spill returned asked for what it gave back");
        pass.go();
        assert_eq!(pass.reached(), "released");
        assert_eq!(pass.join(), Some(2), "the spill converted both segments");
        // Memory falls by it: shown, and pending no more.
        let said = r.unshown.note(crate::mono_ms(), within - bytes, statements_at, building_at);
        assert_eq!(stopped(&said), [(1, true)], "the give-back's fall was not seen");
        assert_eq!(r.unshown.pending(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// WHAT A SPILL CONVERTED COUNTS AS HELD UNTIL IT RETURNS, AND ONE
    /// GIVE-BACK CARRIES IT (unit B, the install gap). Between the install's
    /// swap and the spill's return the converted segments are out of the
    /// sealed set: the gauge still counts them there, and nothing is given
    /// back yet. Once the spill returns, one reading lets them go from the
    /// gauge and pushes exactly one give-back carrying them; the next pushes
    /// nothing.
    #[test]
    fn what_a_spill_converted_counts_as_held_until_it_returns_and_one_give_back_carries_it() {
        let _scale = small_scale();
        let store = Store::new();
        written(&store, 0, 200);
        store.seal().expect("seal");
        written(&store, 200, 200);
        store.seal().expect("seal");
        let bytes = store.resident_segment_bytes().1;
        let dir = scratch("converted");
        let cache = Arc::new(engram_store::paged::BlockCache::new(1 << 20));
        let mut r = alone(&store);
        let rss = pct_of(50_000 * MIB, 80);

        let pass = HeldPass::start_at(&store, &dir, &cache, false, 0, true);
        assert_eq!(pass.reached(), "planned");
        r.note_spill(rss);
        assert_eq!(r.spill_now, (bytes, 0), "the fixture: the planned segments, and nothing of a log kept whole");
        pass.go();
        assert_eq!(pass.reached(), "converted");
        assert_eq!(store.resident_segment_bytes(), (0, 0), "the fixture: the install swapped both out of the set");
        r.note_spill(rss);
        assert_eq!(r.spill_now, (bytes, 0), "a converted segment left the gauge before the spill returned");
        assert_eq!((r.spill_given, r.unshown.pending()), (0, 0), "a give-back before the spill returned");
        pass.go();
        assert_eq!(pass.reached(), "installed");
        r.note_spill(rss);
        assert_eq!(r.spill_now, (0, 0), "the spill returned: nothing held");
        assert_eq!((r.spill_given, r.unshown.pending()), (1, bytes), "one give-back carries what it converted");
        r.note_spill(rss);
        assert_eq!((r.spill_given, r.unshown.pending()), (1, bytes), "what it converted was given back twice");
        pass.go();
        assert_eq!(pass.reached(), "released");
        assert_eq!(pass.join(), Some(2), "the spill converted both segments");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A SPILL THAT FAILS IS PENDING ONLY WHILE IT RUNS, AND GIVES NOTHING
    /// BACK (unit B, test 4): the gauge clears as it returns, and nothing is
    /// pushed for memory to show.
    #[test]
    fn a_spill_that_fails_is_pending_only_while_it_runs_and_gives_nothing_back() {
        let _scale = small_scale();
        let store = Store::new();
        written(&store, 0, 200);
        store.seal().expect("seal");
        let bytes = store.resident_segment_bytes().1;
        let dir = scratch("failed");
        let cache = Arc::new(engram_store::paged::BlockCache::new(1 << 20));
        let mut r = alone(&store);
        let ceiling = 50_000 * MIB;
        let within = pct_of(ceiling, MEMORY_RECLAIM_TARGET_PCT) + bytes / 2;
        let pass = HeldPass::start(&store, &dir.join("no such directory"), &cache, false, 0);
        assert_eq!(pass.reached(), "planned");
        r.note_spill(within);
        assert_eq!(r.spill_now.0, bytes, "the fixture: pending while it runs");
        pass.go();
        assert_eq!(pass.reached(), "installed");
        r.note_spill(within);
        assert_eq!(r.spill_now, (0, 0), "a spill that failed still held its segments back");
        assert_eq!(r.unshown.pending(), 0, "a spill that failed gave something back");
        assert_eq!(r.need(within, ceiling), bytes / 2, "a step after a failed spill held something back");
        pass.go();
        assert_eq!(pass.reached(), "released");
        assert_eq!(pass.join(), None, "the premise: the spill failed");
        assert_eq!(store.resident_segment_bytes(), (1, bytes), "the segment stays resident");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A PASS BEGINS ONLY WHERE A SPILL HAS RESIDENT SEGMENTS TO WRITE, AND A
    /// LOG KEPT WHOLE COUNTS NOTHING (unit B, test 4d). With no pass, no log
    /// is pending; with one, a window of none counts the whole log from just
    /// before the spill, and a log kept whole (`--keep-full-log`) none of it.
    #[test]
    fn a_pass_begins_only_where_a_spill_has_segments_to_write_and_a_log_kept_whole_counts_nothing() {
        let store = Store::new();
        written(&store, 0, 10);
        assert!(crate::begin_spill_pass(&store, true, 0).is_none(), "a pass began with nothing to spill");
        assert_eq!(spill_gauge(&store.spill_reading(), crate::mono_ms()), (0, 0), "no pass: no log pending");
        store.seal().expect("seal");
        let pass = crate::begin_spill_pass(&store, true, 0).expect("a resident segment: a pass");
        assert_eq!(store.log_release_pending().map(|p| p.window), Some(0));
        assert_eq!(spill_gauge(&store.spill_reading(), crate::mono_ms()).1, store.log_bytes().held(), "a window of none: the whole log");
        drop(pass);
        assert_eq!(spill_gauge(&store.spill_reading(), crate::mono_ms()), (0, 0), "a pass let go of counts nothing");
        let pass = crate::begin_spill_pass(&store, false, 0).expect("a pass");
        assert_eq!(store.log_release_pending().map(|p| p.window), Some(u64::MAX), "a log kept whole keeps every entry");
        assert_eq!(spill_gauge(&store.spill_reading(), crate::mono_ms()).1, 0, "a log kept whole counted its entries");
        drop(pass);
    }

    /// AT A WINDOW OF NONE THE WHOLE LOG IS PENDING WHILE THE PASS RUNS, AND
    /// EACH TRUNCATION GIVES BACK ITS OWN WHERE IT HAPPENS (unit B, test 4d).
    /// Records written while the spill runs, above its boundary, count too,
    /// and fall at the pass's release, not at its install; the memory line
    /// names the log's entries; and a pass held a minute past its install
    /// counts the log no more.
    #[test]
    fn at_a_window_of_none_the_whole_log_is_pending_and_each_truncation_gives_back_its_own() {
        let _scale = small_scale();
        let dir = scratch("log-whole");
        let (store, cache) = paged_with_two_segments(&dir);
        let log = store.log_bytes();
        let anchors = crate::SegmentAnchors::of(&store);
        assert_eq!((anchors.log_entries, anchors.log_bytes), (log.held_entries(), log.held()), "the memory line's log");
        assert!(log.held_entries() >= 400, "the fixture: the log holds the writes");
        let bytes = store.resident_segment_bytes().1;
        let mut r = alone(&store);
        let rss = pct_of(50_000 * MIB, 80);

        let pass = HeldPass::start(&store, &dir, &cache, true, 0);
        assert_eq!(pass.reached(), "planned");
        r.note_spill(rss);
        assert_eq!(r.spill_now, (bytes, log.held()), "the planned segments and the whole log");
        let boundary = store.spill_holds().log_upto;
        assert!(boundary > 0 && boundary <= log.len(), "the fixture: the newest seal's boundary");
        written(&store, 400, 50);
        r.note_spill(rss);
        assert_eq!(r.spill_now.1, log.held(), "records written while the spill runs went uncounted");
        let above = log.len() - boundary;
        let released = log.released();
        let _neighbour = neighbour();

        pass.go();
        assert_eq!(pass.reached(), "installed");
        let checkpoint = log.released() - released;
        assert!(checkpoint > 0, "the fixture: the checkpoint released the records below the boundary");
        assert_eq!(log.held_entries(), above, "the checkpoint kept what is above the boundary");
        r.note_spill(rss);
        assert_eq!(r.unshown.pending(), bytes + checkpoint, "the install's and the checkpoint's give-back");
        assert_eq!(r.spill_now, (0, log.held()), "what the release will drop still counts after the install");
        let p = store.log_release_pending().expect("the pass under way");
        assert_eq!(spill_gauge(&store.spill_reading(), p.installed_ms + PENDING_MS - 1).1, log.held());
        assert_eq!(spill_gauge(&store.spill_reading(), p.installed_ms + PENDING_MS), (0, 0), "a minute past its install it still counted");

        let released = log.released();
        pass.go();
        assert_eq!(pass.reached(), "released");
        let release = log.released() - released;
        assert!(release > 0 && log.held_entries() == 0, "a window of none releases every entry");
        r.note_spill(rss);
        assert_eq!(r.spill_now, (0, 0), "a pass let go of counts nothing");
        assert_eq!(r.unshown.pending(), bytes + checkpoint + release, "the release gives back its own, at the release");
        assert_eq!(pass.join(), Some(2));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// WITH A WINDOW, ONLY THE LOG BELOW THE BOUNDARY IS PENDING, AND THE
    /// WINDOW IS NEITHER COUNTED NOR DROPPED (unit B, test 4d,
    /// `--cdc-retain N`). While the window reaches below the planned
    /// segments' boundary the figure is 0; from the write that takes it to
    /// the boundary, it is the log below the boundary and none above it; the
    /// checkpoint releases exactly that; and the release keeps the last N.
    #[test]
    fn with_a_window_only_the_log_below_the_boundary_is_pending_and_the_window_is_kept() {
        let _scale = small_scale();
        let window = 30u64;
        let dir = scratch("log-window");
        let (store, cache) = paged_with_two_segments(&dir);
        let log = store.log_bytes();
        let bytes = store.resident_segment_bytes().1;
        let mut r = alone(&store);
        let rss = pct_of(50_000 * MIB, 80);

        let pass = HeldPass::start(&store, &dir, &cache, true, window);
        assert_eq!(pass.reached(), "planned");
        let holds = store.spill_holds();
        let boundary = holds.log_upto;
        assert!(boundary > 0 && boundary <= log.len(), "the fixture: the newest seal's boundary");
        let short = u32::try_from(boundary + window - 1 - log.len()).expect("a few writes");
        written(&store, 400, short);
        r.note_spill(rss);
        assert_eq!(r.spill_now, (bytes, 0), "a window reaching below the boundary counted the log");
        written(&store, 400 + short, 1);
        r.note_spill(rss);
        let below = holds.log_bytes_upto - log.released();
        assert!(below > 0 && below < log.held(), "the fixture: the log below the boundary is part of it");
        assert_eq!(r.spill_now.1, below, "the figure is the log below the boundary, from the write reaching it");
        written(&store, 401 + short, 20);
        r.note_spill(rss);
        assert_eq!(r.spill_now.1, below, "records above the boundary were counted");

        let released = log.released();
        pass.go();
        assert_eq!(pass.reached(), "installed");
        assert_eq!(log.released() - released, below, "the checkpoint released what the figure counted");
        r.note_spill(rss);
        assert_eq!(r.spill_now, (0, 0), "after the install nothing below the boundary is left to count");
        assert_eq!(r.unshown.pending(), bytes + below);

        let released = log.released();
        pass.go();
        assert_eq!(pass.reached(), "released");
        let release = log.released() - released;
        assert_eq!(log.held_entries(), window, "the release kept the window's entries");
        assert!(release > 0, "the fixture: the release dropped the records between the boundary and the window");
        r.note_spill(rss);
        assert_eq!(r.unshown.pending(), bytes + below + release, "the release gives back its own");
        assert_eq!(pass.join(), Some(2));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A PLANNED SEGMENT A COMPACTION ABSORBS MID-SPILL COUNTS UNTIL THE
    /// SPILL RETURNS, AND ITS BOUNDARY DOES NOT (unit B, tests 4b and 4d):
    /// at the compaction's install the gauge drops the log below its
    /// boundary, none of whose records the spill makes durable, and keeps its
    /// bytes, which its plan holds until the spill returns; the return gives
    /// them back.
    #[test]
    fn a_planned_segment_a_compaction_absorbs_counts_until_the_spill_returns_and_its_boundary_does_not() {
        let _scale = small_scale();
        let window = 30u64;
        let dir = scratch("log-absorbed");
        let (store, cache) = Store::open_paged_dir_with_wal(&dir, 1 << 20, &dir.join("engram.wal")).expect("open");
        written(&store, 0, 200);
        store.seal().expect("seal");
        store.spill_sealed_into(&dir, &cache).expect("a paged segment for the compaction");
        written(&store, 200, 200);
        store.seal().expect("seal");
        let log = store.log_bytes();
        let mut r = alone(&store);
        let rss = pct_of(50_000 * MIB, 80);

        let pass = HeldPass::start(&store, &dir, &cache, true, window);
        assert_eq!(pass.reached(), "planned");
        let boundary = store.spill_holds().log_upto;
        written(&store, 400, u32::try_from(boundary + window + 10 - log.len()).expect("a few writes"));
        r.note_spill(rss);
        assert!(r.spill_now.0 > 0 && r.spill_now.1 > 0, "the fixture: the segment and the log below it count");
        let bytes = r.spill_now.0;
        store.compact_paged_to_dir(&dir, &cache).expect("a compaction while the spill is held");
        r.note_spill(rss);
        assert_eq!(r.spill_now, (bytes, 0), "an absorbed segment left before the spill returned, or its boundary counted");
        assert_eq!(r.unshown.pending(), 0, "nothing given back before the spill returned");

        let released = log.released();
        pass.go();
        assert_eq!(pass.reached(), "installed");
        assert_eq!(log.released(), released, "the fixture: an install converting nothing checkpoints nothing");
        r.note_spill(rss);
        assert_eq!(r.spill_now, (0, 0), "a spill that returned holds nothing");
        assert_eq!(r.unshown.pending(), bytes, "the spill's return gave back what the compaction absorbed");
        pass.go();
        assert_eq!(pass.reached(), "released");
        assert_eq!(pass.join(), Some(0));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A FAILED CHECKPOINT GIVES NOTHING BACK FOR THE LOG (unit B, test 4d):
    /// the file system refuses the log's successor, the checkpoint fails, and
    /// only the install's converted segments are pushed.
    #[test]
    fn a_failed_checkpoint_gives_nothing_back_for_the_log() {
        let _scale = small_scale();
        let dir = scratch("log-failed");
        let (store, cache) = paged_with_two_segments(&dir);
        let log = store.log_bytes();
        let bytes = store.resident_segment_bytes().1;
        let mut r = alone(&store);
        let rss = pct_of(50_000 * MIB, 80);
        // A directory where the checkpoint writes the log's successor.
        let blocker = dir.join("engram.wal").with_extension("wal.rotating");
        std::fs::create_dir_all(&blocker).expect("a directory in the successor's place");

        let pass = HeldPass::start(&store, &dir, &cache, true, 0);
        assert_eq!(pass.reached(), "planned");
        r.note_spill(rss);
        let released = log.released();
        pass.go();
        assert_eq!(pass.reached(), "installed");
        assert_eq!(log.released(), released, "the fixture: the checkpoint failed and released nothing");
        assert!(store.owed_checkpoint().is_some(), "the fixture: the failed checkpoint is owed");
        r.note_spill(rss);
        assert_eq!(r.unshown.pending(), bytes, "a failed checkpoint gave something back for the log");
        pass.go();
        assert_eq!(pass.reached(), "released");
        let _ = pass.join();
        std::fs::remove_dir(&blocker).expect("the blocker gone");
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// WHAT WAS CHARGED AND NOT YET TOUCHED IS NO PART OF WHAT STANDS BESIDE
    /// THE POOL (ledger L-2622). A ceiling of 1,000 MiB, the process at 600
    /// MiB: 300 of its own, and 300 of a statement charged 600 MiB in
    /// advance, half of it made. Counted as held, the advance left what
    /// stands beside the pool at 0 and the pool at 900 MiB; shown, 300 and
    /// 600.
    #[test]
    fn what_was_charged_and_not_yet_touched_is_no_part_of_what_stands_beside_the_pool() {
        let ceiling = 1000 * MIB;
        let (rss, charged, advance) = (600 * MIB, 600 * MIB, 300 * MIB);
        assert_eq!(
            statement_pool(rss, ceiling, statements_shown(charged, advance, 0), 0),
            600 * MIB,
            "the pool counted an advance not made yet as memory the process holds"
        );
        assert_eq!(statement_pool(rss, ceiling, charged, 0), 900 * MIB, "the fixture: the advance counted as held");
        assert_eq!(statements_shown(900 * MIB, 300 * MIB, 100 * MIB), 500 * MIB, "a charge since the reading was shown");
        assert_eq!(statements_shown(100 * MIB, 300 * MIB, 0), 0, "more not shown than held");
    }
}
