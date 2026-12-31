//! One budget for the derived structures a running statement builds (ledger
//! L-1972, with L-1959).
//!
//! # The defect this closes
//!
//! The memory ceiling is ADMISSION control: the server's governor samples the
//! process's memory and, above its high-water mark, refuses NEW statements
//! (`interp::memory_admit`). It never looks inside a statement already
//! running, and a running statement can allocate gigabytes before it ends. A
//! range index built on first use holds its label's candidate rows, their
//! sorted `(key, body)` entries and the chunked copy of those entries its base
//! is cut into, all outside every figure the memory line names, until it is
//! published. Each build is single-flight on its own slot and on no other, so
//! up to the worker count of them ran at once.
//!
//! On a loaded server (a 24 GiB pod, 7.97M nodes, 810 range and 97 composite
//! declared indexes, 2026-10-26) every attributed figure held still — the
//! block cache at its cap, adjacency at 3,699 MB, range indexes at about
//! 1,100 MB — while the process went from 16.7 to 23.9 GB in five minutes,
//! every megabyte of it unattributed and in statements still running. The
//! ceiling refused more than 2,000 new statements meanwhile, and the kernel
//! killed the process anyway, eight times in a day. The count caps of the
//! slot maps (L-1959) multiplied the builds; this is why each one could take
//! the pod down, and it stays true for an undeclared index once every
//! declared one is held.
//!
//! # The design
//!
//! - **Reserved before it allocates.** A build that a scan can stand in for
//!   (a range index, a composite index) asks `reserve` for its estimated
//!   PEAK bytes before it reads a record: its candidate rows times what one
//!   row costs at the build's peak (`RANGE_BUILD_BYTES_PER_ROW`; a
//!   composite's from its components, `composite_build_bytes`). The rows are
//!   known before anything is read: a label-scoped build's are the label's
//!   members, a composite's the live entries of its components.
//! - **Against the ceiling's LOW-water mark, from one budget.** A build fits
//!   while what the process will hold — its memory at the governor's last
//!   sample, the indexes published since, and the room the block cache will
//!   still take, to its target or to its store's last block (`figures`) —
//!   plus every reservation in flight, plus
//!   its own, stays at or under the governor's low-water mark
//!   ([`crate::interp::MEMORY_LOW_WATER_PCT`] of the ceiling). Not the
//!   high-water mark: above it the governor refuses new statements until
//!   memory falls to the low-water mark or stops falling, and at or past the
//!   low-water mark the server's memory reclaim gives back what the engine
//!   holds for speed, declared indexes last. Builds held to the high-water
//!   mark could leave what they published holding memory in the band
//!   between the two, where each transient past the high-water mark costs
//!   refusals and the reclaim lets go of the indexes just built —
//!   a loaded server's steady figures, about 19.6 GB against a low-water mark of
//!   19.66 GB, sat at that edge. The budget is the process's, as the
//!   ceiling is: every graph's builds draw on it, so five workers cannot
//!   each start a multi-gigabyte build at once.
//! - **And against its graph's share.** Each graph holds a share of the
//!   process's derived-index bytes, as it holds a share of the adjacency
//!   entry budget (remediation plan M40; `Graph::set_derived_index_budget`):
//!   what its range and composite indexes hold, declared and undeclared, its
//!   builds in flight and the build asking stay within it. So one tenant's
//!   declarations, or its ad-hoc seeks, cannot take the room every other
//!   tenant's builds are held to: first come, first served, one tenant's
//!   warm held up to the whole line for ever, and every other tenant's seeks
//!   scanned. A build past its share is declined; a declared index is never
//!   let go of for one. No graph's build makes room from another graph's
//!   indexes: what one tenant keeps does not move with what another runs
//!   (remediation plan M39).
//! - **Not started when it does not fit.** The caller answers from a scan —
//!   a seek scans its label, a composite seek takes its per-key path — and
//!   the slot stays empty for a later statement that finds room. It never
//!   waits for room: an engine crate reads no clock, and a wait would hold
//!   the worker every session pinned to it waits behind, which is why the
//!   ceiling refuses rather than queues (remediation plan H11). A declined
//!   build changes no answer and refuses nothing, so a statement that writes
//!   is never refused after one of its writes took effect (L-1947). A decline is
//!   counted ([`DERIVED_BUILDS_DECLINED`]) and logged: the first decline of
//!   each declared index by each line, its graph's share or the ceiling's, for
//!   the graph and every point-in-time view of it together (of each undeclared
//!   one, while ten have been named), and every thousandth, with the figures
//!   it was judged by.
//! - **Room made from what nobody asked for, all of it or none.** Before a
//!   build is declined, its graph lets go of undeclared indexes it caches,
//!   least recently used first; a declared index is never let go of for
//!   room. Against the ceiling, only an index no statement still holds
//!   counts toward the room made, and one a statement holds is not let go of
//!   for it: it stays in memory until the statement ends, wherever the cache
//!   stands, and the next statement would build a second copy beside it.
//!   Against the graph's share, every index the cache lets go of counts: the
//!   share bounds what the graph keeps. What the candidates would free is
//!   summed first, and nothing is let go of unless it covers the shortfall:
//!   a build past everything the cache could free emptied it and was
//!   declined anyway. A point-in-time view makes no room: what it holds goes
//!   with it.
//! - **A view inside its graph's share.** A point-in-time view — a
//!   transaction's view of its snapshot, a pin's, a `BEGIN {engram.asOf}`
//!   read — shares its graph's account (`ShareAccount`): it is lent its
//!   part of the graph's share, and what it builds, in flight and held, is
//!   charged against the graph's share until the view is let go of. One view
//!   takes no more than its part, and the views and the graph together no
//!   more than the share. A view held no share, so a graph at its share,
//!   whose slot its declined build left empty, had each view build that
//!   index itself, held only to the process's line.
//! - **Released when the build ends**, on every path: a `Reservation` is
//!   given back when it is dropped, whether its build published, declined to
//!   keep what it built, or unwound.
//! - **Attributed while it runs.** [`builds_in_flight`] says how many builds
//!   hold a reservation and how many bytes they reserved: the memory line's
//!   `building N MB in K build(s)`, so that what it calls unattributed is
//!   memory no figure names, not a build no figure counted.
//!
//! With no ceiling (`--memory-max-mb 0`, or an embedding that governs none)
//! every build fits the process's line, and is still counted in flight; a
//! graph's share binds whatever the ceiling.
//!
//! # What the estimate is, and is not
//!
//! The peak of a range build is its entries twice — the sorted run and the
//! chunks its base is cut into, which are copied out of the run before it is
//! freed — and each entry's body and key on the heap once, since the copy
//! moves them. The run is reserved for its rows at once, so it never holds a
//! doubling's spare capacity or the copy a doubling makes. The estimate takes
//! a range key as a short string; a column of long strings costs more than it
//! reserves, and one of integers less. A composite's key is sized from what
//! its components' keys hold on the heap, sampled. These are estimates from
//! the structures' layout, not measurements: the measurement of one build's
//! peak against its reservation, on a loaded server's shape, is the benchmark machine's
//! (measurements/pod/declared-index-scale.sh). The reservation is compared
//! with the governor's sample, which lags the process by up to its interval
//! and counts what a build in flight has already allocated as well as its
//! reservation: the error runs toward declining a build that would have fit,
//! which costs a scan, not toward admitting one that does not.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed, Release};

use engram_observe::counted;

/// Builds that hold a reservation now (`reserve`): derived structures a
/// running statement, a warm or a maintenance pass is building, not yet
/// published. A gauge.
pub static DERIVED_BUILDS_IN_FLIGHT: AtomicU64 = AtomicU64::new(0);

/// The bytes the builds in flight reserved ([`DERIVED_BUILDS_IN_FLIGHT`]):
/// their estimated peak, held against the memory ceiling until each build
/// ends. A gauge.
pub static DERIVED_BUILD_BYTES_RESERVED: AtomicU64 = AtomicU64::new(0);

/// What the builds in flight measured they hold, as each says it
/// (`Reservation::measured`): a partition-wide index build at each step of
/// its run, every other build once it is built and before it publishes. The
/// memory line names it beside the reservation (memory-pressure design 2,
/// 3a), so a build reserved at one figure and holding another is read from
/// the log, not guessed. A gauge.
pub static DERIVED_BUILD_BYTES_MEASURED: AtomicU64 = AtomicU64::new(0);

/// Raised by the server while its memory reclaim has taken a step in the
/// last five seconds and memory has not come back to the restore line
/// (ledger L-2055): what is built now for speed alone would be let go of
/// again. While it is raised, an undeclared build that is not small is
/// declined and counted, and a columnar aggregate reads its label a batch at
/// a time rather than whole to keep its columns. The engine reads no clock:
/// the server publishes it.
pub static RECLAIM_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the server's memory reclaim is active ([`RECLAIM_ACTIVE`]).
pub(crate) fn reclaim_active() -> bool {
    RECLAIM_ACTIVE.load(Acquire)
}

/// Builds not started because their estimated bytes did not fit under the
/// memory ceiling's low-water mark, or within their graph's share of the
/// derived-index bytes: each statement that asked answered from a scan
/// instead.
pub static DERIVED_BUILDS_DECLINED: AtomicU64 = AtomicU64::new(0);

/// Peak bytes one candidate row of a range-index build costs: its entry
/// (an [`engram_store::IndexKey`] and its body, [`ENTRY_BYTES`] inline) in
/// the sorted run and again in the chunk it is copied into, and a short
/// string key's bytes on the heap once. The body, an id's eight bytes, is
/// held in the entry (ledger L-2392). An estimate: see the module doc: what
/// a partition-wide build is judged at before it starts. A label's build
/// sizes the key from its members' values instead
/// ([`range_build_bytes_per_row`]), and a partition-wide build counts what
/// it holds as it runs from the keys it has taken.
pub(crate) const RANGE_BUILD_BYTES_PER_ROW: u64 = 2 * ENTRY_BYTES + SHORT_KEY_HEAP_BYTES;

/// The heap bytes [`RANGE_BUILD_BYTES_PER_ROW`] allows a key: a short
/// string's.
pub(crate) const SHORT_KEY_HEAP_BYTES: u64 = 40;

/// How many of a label's members a range build reads the key of, spread over
/// them, to size its rows ([`range_build_bytes_per_row`], ledger L-1984).
pub(crate) const RANGE_BUILD_KEY_SAMPLE: usize = 16;

/// What one row of a label's range build reserves, its keys holding a mean
/// of `key_heap` bytes on the heap (ledger L-1984): the entry twice, as
/// [`RANGE_BUILD_BYTES_PER_ROW`] counts it, and the key as sampled. A number
/// holds nothing there and a long string several times the short key's
/// [`SHORT_KEY_HEAP_BYTES`]: at the fixed allowance a column of numbers
/// reserved a third over what its rows take, and one of 200-byte strings
/// half of it.
pub(crate) fn range_build_bytes_per_row(key_heap: u64) -> u64 {
    (2 * ENTRY_BYTES).saturating_add(key_heap)
}

/// Bytes one `(key, body)` entry of a range index takes inline, its body
/// held in it (ledger L-2392): the size of a key and a `Vec<u8>`, which the
/// body is no larger than (engram-store pins that).
pub(crate) const ENTRY_BYTES: u64 = std::mem::size_of::<(engram_store::IndexKey, Vec<u8>)>() as u64;

/// What one entry of a leading component costs a composite's derivation
/// while it runs: one `(body, key)` pair of references in the join's lookup
/// of that component, sorted in place.
pub(crate) const COMPOSITE_LOOKUP_BYTES_PER_ENTRY: u64 = std::mem::size_of::<(&[u8], &engram_store::IndexKey)>() as u64;

const MIB: u64 = 1024 * 1024;

/// The most entries a composite over `components` makes: one a node of the
/// first; and for one of strings alone (`every` false), which each of them has
/// to have, no more than the shortest.
pub(crate) fn composite_rows(components: &[Arc<engram_store::RangeIndex>], every: bool) -> usize {
    let mut rows = components.iter().map(|c| c.len_at_most());
    if every { rows.next() } else { rows.min() }.unwrap_or(0)
}

/// The most bytes a composite's part takes that is no string: a byte for its
/// kind and sixteen of a digest. A datetime in a named zone has the zone's name
/// beside, which its own index holds on the heap.
const PART_BYTES: u64 = 17;

/// The peak bytes a composite index's derivation over `components` (in
/// declaration order, the first driving the join) holds: a lookup of each
/// component after it at that component's OWN size — a pair of references for
/// each of its entries, sorted in place — and, for each entry it makes
/// ([`composite_rows`]), a tuple's entry twice (its run, and the chunk it is
/// copied into), its body held in it (ledger L-2392), and a key of every
/// component's part, each sized from what that component's keys hold on the heap.
///
/// The lookups were reserved at the LAST component's rows, 16 bytes a
/// component: a composite over `(k, j)` with `k` on every member of a large
/// label and `j` on ten of them reserved about two kilobytes, and held a
/// lookup of every member's `k`.
pub(crate) fn composite_build_bytes(components: &[Arc<engram_store::RangeIndex>], every: bool) -> u64 {
    let lookups = components
        .get(1..)
        .unwrap_or_default()
        .iter()
        .map(|c| (c.len_at_most() as u64).saturating_mul(COMPOSITE_LOOKUP_BYTES_PER_ENTRY))
        .fold(0u64, u64::saturating_add);
    let key = components
        .iter()
        .map(|c| match key_heap_bytes(c) {
            0 => PART_BYTES,
            heap => heap.saturating_add(2),
        })
        .fold(0u64, u64::saturating_add)
        .next_multiple_of(8);
    let per_row = (2 * ENTRY_BYTES).saturating_add(key);
    lookups.saturating_add((composite_rows(components, every) as u64).saturating_mul(per_row))
}

/// The mean bytes a key of `idx` holds on the heap: what it holds an entry
/// ([`engram_store::RangeIndex::approx_bytes`], from a sample of its entries)
/// less the entry's inline bytes, its body among them (ledger L-2392).
fn key_heap_bytes(idx: &engram_store::RangeIndex) -> u64 {
    let n = idx.len_at_most() as u64;
    if n == 0 {
        return 0;
    }
    (idx.approx_bytes() as u64 / n).saturating_sub(ENTRY_BYTES)
}

/// What the builds in flight hold now, process-wide — see
/// [`builds_in_flight`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BuildsInFlight {
    /// Builds holding a reservation.
    pub builds: u64,
    /// The bytes they reserved.
    pub bytes: u64,
    /// The bytes they measured they hold, as each said it last
    /// ([`DERIVED_BUILD_BYTES_MEASURED`]).
    pub measured: u64,
    /// Builds declined since the process started, for not fitting.
    pub declined: u64,
}

/// What the derived-structure builds in flight hold now, and how many were
/// declined: the figures the memory line names as `building N MB in K
/// build(s)`. Process-wide, as the memory ceiling is.
#[must_use]
pub fn builds_in_flight() -> BuildsInFlight {
    BuildsInFlight {
        builds: DERIVED_BUILDS_IN_FLIGHT.load(Acquire),
        bytes: DERIVED_BUILD_BYTES_RESERVED.load(Acquire),
        measured: DERIVED_BUILD_BYTES_MEASURED.load(Acquire),
        declined: DERIVED_BUILDS_DECLINED.load(Relaxed),
    }
}

/// One build in flight by name (ledger L-2204): what the memory line and a
/// decline line say holds the builds' reservations, so a reservation held for
/// minutes can be traced to what made it. On a loaded server (build 1038) a build
/// held 4,547 to 4,611 MB for minutes, `building 4599 MB in 1 build(s)` all
/// the log said, while every undeclared index past the low-water mark was
/// declined beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedBuild {
    /// What it builds, and for whom: a statement's, and the thread it runs
    /// on (an engine or standby worker's, or a maintenance thread's).
    pub what: String,
    /// The bytes it reserved.
    pub reserved: u64,
    /// The bytes it measured it holds.
    pub measured: u64,
}

/// A build in flight, as [`NAMED_IN_FLIGHT`] keeps it.
struct InFlight {
    what: String,
    whose: String,
    reserved: u64,
    measured: u64,
}

/// The builds in flight by their reservations' ids: entered as each is
/// reserved, left as it is given back. A lock taken per reservation and per
/// measure of one, never per statement.
static NAMED_IN_FLIGHT: std::sync::Mutex<std::collections::BTreeMap<u64, InFlight>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The id the next reservation enters [`NAMED_IN_FLIGHT`] under.
static NEXT_BUILD_ID: AtomicU64 = AtomicU64::new(1);

fn named_in_flight() -> std::sync::MutexGuard<'static, std::collections::BTreeMap<u64, InFlight>> {
    NAMED_IN_FLIGHT.lock().unwrap_or_else(|e| e.into_inner())
}

/// Enter a reservation of `bytes` for a build of `kind`, whose name its
/// caller may give it ([`Reservation::name_as`]); its id.
fn enter(kind: &str, bytes: u64) -> u64 {
    let id = NEXT_BUILD_ID.fetch_add(1, Relaxed);
    let thread = std::thread::current();
    let on = thread.name().unwrap_or("an unnamed thread");
    let whose =
        if crate::stmt_memory::in_statement() { format!("for a statement on {on}") } else { format!("on {on}") };
    named_in_flight().insert(
        id,
        InFlight { what: kind.to_string(), whose, reserved: bytes, measured: 0 },
    );
    id
}

/// The builds in flight, named, the largest reservation first.
#[must_use]
pub fn builds_in_flight_named() -> Vec<NamedBuild> {
    let mut named: Vec<NamedBuild> = named_in_flight()
        .values()
        .map(|b| NamedBuild {
            what: format!("{}, {}", b.what, b.whose),
            reserved: b.reserved,
            measured: b.measured,
        })
        .collect();
    named.sort_by(|a, b| b.reserved.cmp(&a.reserved).then_with(|| a.what.cmp(&b.what)));
    named
}

/// The largest build in flight, said for a line that names what the builds
/// reserve: `; the largest, <what>, <n> MB reserved (<m> MB measured)`, or
/// nothing while none is in flight. No age: the graph reads no clock of its
/// own (the simulation could not see it), and a build that holds its room
/// for minutes is named on each memory line it outlives.
#[must_use]
pub fn largest_in_flight() -> String {
    match builds_in_flight_named().first() {
        Some(b) => format!(
            "; the largest, {}, {} MB reserved ({} MB measured)",
            b.what,
            b.reserved / MIB,
            b.measured / MIB
        ),
        None => String::new(),
    }
}

/// Moved whenever room may have appeared under the budget: a reservation
/// given back, an index let go of, a graph's share changed. What a pass that
/// deferred a build for room looks at before it asks again (`room_epoch`).
static ROOM_MOVES: AtomicU64 = AtomicU64::new(0);

/// Note that room may have appeared under the budget.
pub(crate) fn room_moved() {
    ROOM_MOVES.fetch_add(1, Relaxed);
}

/// Note `bytes` of a range or composite index a build has just published:
/// memory the governor's last sample does not show yet, which the next
/// build is judged with ([`figures`], ledger L-1975). Only while a ceiling
/// is governed: with none no build is judged, and nothing would ever take
/// the figure back to 0.
pub(crate) fn note_published(bytes: u64) {
    if crate::interp::MEMORY_MAX_MB.load(Relaxed) > 0 {
        let _ = crate::interp::MEMORY_PUBLISHED_SINCE_SAMPLE.fetch_update(AcqRel, Acquire, |b| {
            Some(b.saturating_add(bytes))
        });
    }
}

/// The block cache of the paged store the server serves, which the rebuild
/// of an index statements seek again may take room from (ledger L-2156):
/// registered by the server where its memory reclaim governs it, and held
/// weakly, so it goes with its store.
static BLOCK_CACHE: std::sync::Mutex<Option<std::sync::Weak<engram_store::paged::BlockCache>>> =
    std::sync::Mutex::new(None);

/// Register `cache` as the block cache a sought index's rebuild may take
/// its room from (ledger L-2156), or none. The server registers its paged
/// store's cache where it governs a memory ceiling; the library, which
/// governs none, registers nothing. The room a cache lent statements is the
/// registered cache's, and is forgotten with it (ledger L-2534).
pub fn set_block_cache(cache: Option<&Arc<engram_store::paged::BlockCache>>) {
    *BLOCK_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = cache.map(Arc::downgrade);
    crate::stmt_memory::forget_lent_room();
}

/// The registered block cache's target, in bytes, or `None` with no cache
/// registered: where the room it lent statements sees a raise (ledger
/// L-2534).
pub fn block_cache_target() -> Option<u64> {
    let cache = BLOCK_CACHE.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(std::sync::Weak::upgrade)?;
    Some(cache.target_bytes() as u64)
}

/// Take up to `bytes` from the registered block cache for a build: its
/// target cut by that much, never under its floor, from what it holds or
/// its target if lower (ledger L-2156). What the cut gave, as the credit a
/// build reserves with: the bytes it evicted, which the governor's last
/// sample still counts. The room it will no longer fill is taken off the
/// governor's published figure for it at once, so no build counts it.
/// Nothing with no cache registered, or one at its floor.
pub(crate) fn room_from_block_cache(bytes: u64) -> u64 {
    let (evicted, _, unfilled) = cut_block_cache(bytes);
    let evicted = evicted.bytes as u64;
    crate::counters::BYTES_TAKEN_FROM_THE_BLOCK_CACHE_FOR_BUILDS.fetch_add(evicted.saturating_add(unfilled), Relaxed);
    evicted
}

/// Cut the registered block cache's target by `bytes`, from what it holds
/// or its target if lower, never under its floor: what the cut evicted, of
/// it what readers held, and the room under the target it will no longer
/// fill, which is taken off the governor's published figure for it at once,
/// so no build counts it. Nothing with no cache registered, or one at its
/// floor. A build's room ([`room_from_block_cache`], ledger L-2156) and a
/// statement's sizing past the pool without the cache's room (ledger
/// L-2534) cut the cache through here, on their own threads. The cut is
/// relative, read and stored under the cache's cut lock
/// ([`BlockCache::lower_target_by_own`](engram_store::paged::BlockCache::lower_target_by_own)):
/// a cut another made meanwhile is lowered from, never put back.
///
/// What the lowering gave is counted by the target (ledger L-2534's third
/// review, [`BlockCache::lower_target_by_counted`](engram_store::paged::BlockCache::lower_target_by_counted)):
/// its fall, whoever evicted for it, less what the cache still held past it
/// and what readers held of what left.
pub(crate) fn cut_block_cache(bytes: u64) -> (engram_store::paged::Evicted, engram_store::paged::Lowered, u64) {
    let Some(cache) = BLOCK_CACHE.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(std::sync::Weak::upgrade)
    else {
        return Default::default();
    };
    if bytes == 0 {
        return Default::default();
    }
    let room_before = cache.room_to_fill_bytes() as u64;
    let (evicted, lowered) = cache.lower_target_by_counted(usize::try_from(bytes).unwrap_or(usize::MAX));
    let unfilled = room_before.saturating_sub(cache.room_to_fill_bytes() as u64);
    if unfilled > 0 {
        let _ = crate::interp::MEMORY_CACHE_ROOM_MB.fetch_update(AcqRel, Acquire, |mb| Some(mb.saturating_sub(unfilled / MIB)));
    }
    (evicted, lowered, unfilled)
}

/// What the block cache registered for the process holds that a reader
/// holds too ([`BlockCache::pinned_bytes`](engram_store::paged::BlockCache::pinned_bytes)),
/// and its floor: what a statement's sizing judges whether the cache can
/// give anything more by (ledger L-2534's third review). `None` with no
/// cache registered.
pub(crate) fn block_cache_evictable_and_floor() -> Option<(u64, u64)> {
    let cache = BLOCK_CACHE.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(std::sync::Weak::upgrade)?;
    let evictable = cache.resident_bytes().saturating_sub(cache.pinned_bytes()) as u64;
    Some((evictable, cache.floor_bytes() as u64))
}

/// Count, and log, the build of `what`, `bytes`, an index the memory
/// reclaim let go of that a statement seeks again, made with `gave` bytes
/// the block cache gave up (ledger L-2156): the first ten and every
/// thousandth.
pub(crate) fn note_given_room_by_the_block_cache(what: &dyn Fn() -> String, bytes: u64, gave: u64) {
    let n = crate::counters::BUILDS_GIVEN_ROOM_BY_THE_BLOCK_CACHE.fetch_add(1, Relaxed) + 1;
    counted!("graph.a sought index let go of was built again with room the block cache gave up");
    if n <= 10 || n.is_multiple_of(1000) {
        engram_observe::log_line!(
            "[engram-graph] built {} again (#{n}), {} MB, which the memory reclaim had let go of and statements seek: \
             its rebuild did not fit under the memory ceiling's low-water mark, and the block cache gave up {} MB \
             toward its floor for it, so its seeks are served by the index and not by a scan",
            what(),
            bytes / MIB,
            gave.div_ceil(MIB)
        );
    }
}

/// How long, by the clock of the statements that seek it, between two lines
/// saying an index's seeks were answered by a scan (ledger L-2157): a
/// minute.
const SCAN_LINE_EVERY_MS: u64 = 60_000;

/// The indexes whose scans a line has said, at most this many (256): past
/// it the first by key is forgotten, and may be said again sooner.
const SCAN_LINES_KEPT: usize = 256;

/// Each index whose seeks were answered by a scan, by its name: when a line
/// last said it, by the statements' clock (0 for never), and the scans since.
static SCANS_SAID: std::sync::Mutex<std::collections::BTreeMap<String, (u64, u64)>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Say, at most once a minute an index, that a statement's seek of `what`
/// was answered by a scan, its build declined — `let_go` when the memory
/// reclaim had let it go of (ledger L-2157): how many seeks were since the
/// last line, and the digest and connection of the statement that sought it
/// last. The minute is the statements' clock, which their adapter stamps
/// them with ([`crate::stmt_memory::StatementName`]); a statement it named
/// at no time is said once. Nothing for a statement its adapter named not.
pub(crate) fn note_scan_for(what: &dyn Fn() -> String, let_go: bool) {
    let Some(name) = crate::stmt_memory::current_statement_name() else {
        return;
    };
    let index = what();
    let n = {
        let mut said = SCANS_SAID.lock().unwrap_or_else(|e| e.into_inner());
        let e = said.entry(index.clone()).or_insert((0, 0));
        e.1 += 1;
        let due = e.0 == 0 || (name.began_ms > 0 && name.began_ms.saturating_sub(e.0) >= SCAN_LINE_EVERY_MS);
        let said_n = due.then(|| {
            let n = e.1;
            *e = (name.began_ms.max(1), 0);
            n
        });
        while said.len() > SCAN_LINES_KEPT {
            said.pop_first();
        }
        said_n
    };
    let Some(n) = n else {
        return;
    };
    let why = if let_go {
        "the memory reclaim let go of the index and its rebuild was declined"
    } else {
        "its build was declined for memory or its graph's share"
    };
    let digest: String = name.digest.iter().map(|b| format!("{b:02x}")).collect();
    engram_observe::log_warn!(
        "[engram-graph] {n} seek(s) of {index} answered by a scan since its last line: {why}; the last by the \
         statement of digest {digest} on conn {}",
        name.conn
    );
}

/// What says whether room may have appeared since it was last read: the
/// moves of the budget ([`room_moved`]) and the governor's sample, in steps
/// of 64 MiB. A build declined for room is asked again once this has moved,
/// not before: nothing else can make room for it.
pub(crate) fn room_epoch() -> (u64, u64) {
    (ROOM_MOVES.load(Relaxed), crate::interp::MEMORY_RSS_MB.load(Relaxed) >> 6)
}

/// A build of [`small_build_bytes`] or fewer is SMALL: admitted at any
/// level under [`SMALL_BUILD_CEILING_PCT`] of the ceiling, judged outside
/// the marks and outside other builds' reservations (ledger L-2055). Such a
/// build reads what the scan it replaces reads, and holds a sliver of the
/// ceiling more; on a loaded server a rebuild of a 0 MB declared index was
/// declined past the low-water mark beside a 1,094 MB reservation, and its
/// point poll scanned its label, a gigabyte a call.
///
/// The gate is a share of the ceiling, [`SMALL_BUILD_CEILING_SHARE`], and
/// never under this (1 MiB) (ledger L-2164): fixed at a mebibyte, a build of
/// a megabyte and a half — the composite index a loaded server's poller
/// polled about 1,200 times a second, a sliver of its 28 GiB ceiling — was
/// judged as a gigabyte build is and declined behind a compaction's
/// reservation, and every seek scanned its label.
pub(crate) const SMALL_BUILD_FLOOR_BYTES: u64 = 1 << 20;

/// The share of the memory ceiling a build of which or less is small, as
/// its divisor: a 4,096th — 7 MiB of a 28 GiB ceiling, 1 MiB of 4 GiB or
/// less ([`SMALL_BUILD_FLOOR_BYTES`]).
const SMALL_BUILD_CEILING_SHARE: u64 = 4096;

/// How many small builds' worth the small builds in flight together hold
/// at most (64): past it a small build is judged as any other. 64 MiB at a
/// ceiling of 4 GiB or less, scaled with the gate above it.
const SMALL_BUILDS_IN_FLIGHT: u64 = 64;

/// The most bytes a SMALL build is estimated at, under the memory ceiling
/// governed now: a 4,096th of it, never under a mebibyte (ledger L-2164).
/// With no ceiling, a mebibyte.
pub(crate) fn small_build_bytes() -> u64 {
    small_build_bytes_for(crate::interp::MEMORY_MAX_MB.load(Relaxed))
}

/// [`small_build_bytes`] under a ceiling of `max_mb` MiB.
fn small_build_bytes_for(max_mb: u64) -> u64 {
    (max_mb.saturating_mul(MIB) / SMALL_BUILD_CEILING_SHARE).max(SMALL_BUILD_FLOOR_BYTES)
}

/// What the small builds in flight together hold at most under a ceiling of
/// `max_mb` MiB: [`SMALL_BUILDS_IN_FLIGHT`] small builds.
fn small_builds_cap_for(max_mb: u64) -> u64 {
    small_build_bytes_for(max_mb).saturating_mul(SMALL_BUILDS_IN_FLIGHT)
}

/// The percentage of the ceiling at or past which even a small build is
/// declined: there the server stops statements, and a build of any size is
/// memory it cannot give.
const SMALL_BUILD_CEILING_PCT: u64 = 97;

/// What the small builds in flight reserved, held to
/// `SMALL_BUILDS_IN_FLIGHT` small builds' worth together. A gauge.
pub static SMALL_BUILD_BYTES_RESERVED: AtomicU64 = AtomicU64::new(0);

/// Small builds admitted that the low-water mark would have declined
/// (ledger L-2055).
pub static SMALL_BUILDS_PAST_LOW_WATER: AtomicU64 = AtomicU64::new(0);

/// Undeclared builds, not small, declined while the server's memory reclaim
/// was active ([`RECLAIM_ACTIVE`]): what would be built for speed alone and
/// let go of again (ledger L-2055). Counted in [`DERIVED_BUILDS_DECLINED`] too.
pub static BUILDS_DECLINED_WHILE_RECLAIMING: AtomicU64 = AtomicU64::new(0);

/// Builds stopped part way, nothing of them published: a partition-wide
/// build whose next step of room was refused, or any build in flight the
/// server stopped past 95% of its ceiling ([`BUILD_STOP`]).
pub static BUILDS_STOPPED_FOR_MEMORY: AtomicU64 = AtomicU64::new(0);

/// Raised by the server past 95% of its ceiling with memory still rising
/// (ledger L-2055): every build in flight stops at its next look, every
/// 1,024 records, and publishes nothing; lowered once memory is back under
/// the high-water mark.
pub static BUILD_STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether builds in flight are told to stop ([`BUILD_STOP`]).
pub(crate) fn builds_told_to_stop() -> bool {
    BUILD_STOP.load(Acquire)
}

/// Whether the process is past the line the builds this thread runs are
/// held under — the memory reclaim's line, the ceiling's low-water mark,
/// unless [`with_build_line`] set a lower one — by the governor's last
/// sample and what was published and reserved since, or builds are told to
/// stop ([`BUILD_STOP`]): where a stop's repair of the derived bases, whose
/// overlays the process holds, ends (ledger L-2523). With no ceiling, only
/// the stop.
pub(crate) fn past_the_reclaim_line() -> bool {
    builds_told_to_stop() || short_of(0, 0).is_some()
}

/// What a build in flight's look at its stops answers, every 1,024 records
/// it reads: `Some(true)` to stop for memory — the server tells builds to
/// stop ([`BUILD_STOP`]), or the statement running it was stopped for memory
/// — `Some(false)` to stop with its statement, stopped for another reason (a
/// timeout, a RESET, its client gone); `None` to go on. A statement's stop
/// reaches the build it runs (ledger L-2086): a partition-wide build read
/// the server's stop alone, and a statement stopped for memory went on
/// building until it was done.
pub(crate) fn stop_asked() -> Option<bool> {
    if builds_told_to_stop() {
        return Some(true);
    }
    if crate::cancel::cancel_requested() {
        return Some(crate::stmt_memory::current().is_some_and(|h| h.stopped()));
    }
    None
}

/// What a column read of the graph's asks as it walks (ledger L-2099): the
/// store's look ([`engram_store::ScanLook`]), at each window of a paged
/// segment's blocks and every 1,024 rows, told the bytes the read holds. A
/// statement's read stops with its statement — a timeout, a RESET, its
/// client gone, a stop for memory — and charges what the read holds to the
/// statement's meter as it walks. A build's read — a vector index's, a
/// structure's the warm or a refresh builds — stops with the statement whose
/// thread runs it, and, whoever runs it, when the server tells builds to
/// stop ([`BUILD_STOP`]), as every partition-wide build does
/// ([`stop_asked`]); what it builds is its reservation's to count. A build a
/// statement runs, stopped so, fails its statement with the transient
/// refusal for memory ([`crate::GraphError::StatementMemory`]): a vector
/// query has no path but its index.
///
/// The column read of a vector index's build, a property's statistics or a
/// statement's columnar aggregate read no stop at all: on a loaded server
/// (build 1030) the reads that held the partition ran on past every stop
/// the reclaim made, to the kernel's.
pub(crate) struct ScanStop {
    /// The statement's meter, charged with what the read holds; none for a
    /// build's read.
    charge: Option<crate::stmt_memory::Charge>,
    /// Whether the server's stop of builds in flight reaches it: a build's
    /// read, whoever runs it.
    builds: bool,
    /// Whether a read past its statement's share declines, to a cheaper path
    /// its caller has, instead of refusing its statement.
    declines: bool,
    /// Whether it declined so.
    declined: bool,
    /// Why it stopped, once it has.
    why: Option<crate::GraphError>,
}

impl ScanStop {
    /// The look of a statement's read: its statement's stop, and its meter
    /// charged with what the read holds.
    pub(crate) fn statement() -> ScanStop {
        ScanStop {
            charge: Some(crate::stmt_memory::Charge::new()),
            builds: false,
            declines: false,
            declined: false,
            why: None,
        }
    }

    /// The look of a statement's read that has a per-member path: as
    /// [`ScanStop::statement`]'s, but past its statement's share the read
    /// declines to that path ([`ScanStop::past_its_share`]), the statement
    /// neither refused nor counted as refused.
    pub(crate) fn statement_with_a_fallback() -> ScanStop {
        ScanStop {
            declines: true,
            ..ScanStop::statement()
        }
    }

    /// The look of a build's read: the stop of the statement whose thread
    /// runs it, and the server's stop of builds in flight, whoever runs it.
    /// Run by a statement, a build read its statement's stop alone: past 95%
    /// of the ceiling and rising every other build in flight stopped, and a
    /// statement's vector index build read on until the reclaim stopped its
    /// statement.
    pub(crate) fn build() -> ScanStop {
        ScanStop {
            charge: None,
            builds: true,
            declines: false,
            declined: false,
            why: None,
        }
    }

    /// Whether the read goes on, told the bytes it holds now: for a build's,
    /// what it measured it holds, which a stop of builds names when it fails
    /// the statement running the build.
    pub(crate) fn look(&mut self, held: u64) -> bool {
        if self.why.is_some() {
            return false;
        }
        if crate::cancel::cancel_requested() {
            self.why = Some(crate::GraphError::Cancelled);
            return false;
        }
        if self.builds && builds_told_to_stop() {
            // A statement's build fails its statement as a refusal for
            // memory, which its client may retry once memory comes back; one
            // run by no statement ends, nothing of it published.
            self.why = Some(if crate::stmt_memory::in_statement() {
                crate::GraphError::StatementMemory {
                    held_mb: held.div_ceil(1 << 20),
                }
            } else {
                crate::GraphError::Cancelled
            });
            return false;
        }
        if let Some(charge) = &mut self.charge {
            if self.declines && charge.would_pass_its_share(held) {
                self.declined = true;
                self.why = Some(crate::GraphError::StatementMemory {
                    held_mb: held.div_ceil(1 << 20),
                });
                return false;
            }
            if let Err(e) = charge.set(held) {
                self.why = Some(crate::stmt_memory::graph_err(e));
                return false;
            }
        }
        true
    }

    /// Whether a statement's meter counts what the read is told it holds: a
    /// read may skip sizing what it holds when none does — the library's,
    /// and an ungoverned server's.
    pub(crate) fn counting(&self) -> bool {
        self.charge.as_ref().is_some_and(crate::stmt_memory::Charge::counting)
    }

    /// Whether a statement's read with a per-member path stopped at its
    /// statement's share alone, nothing having stopped the statement: it
    /// declines to that path then ([`ScanStop::statement_with_a_fallback`]).
    pub(crate) fn past_its_share(&self) -> bool {
        self.declined
    }

    /// Why the read was stopped: its statement's stop, a refusal past its
    /// statement's share, or the server's stop of builds.
    pub(crate) fn stopped(self) -> crate::GraphError {
        self.why.unwrap_or(crate::GraphError::Cancelled)
    }
}

/// Count, and for memory log, a build of `what` stopped part way, nothing of
/// it published, by what [`stop_asked`] answered.
pub(crate) fn note_stopped(for_memory: bool, what: &dyn Fn() -> String) {
    if for_memory {
        note_build_stopped(what);
    } else {
        counted!("graph.a derived build was stopped with its statement and published nothing");
    }
}

/// A partition-wide build reserves its room this much at a time as it runs
/// (64 MiB), not its estimate of the whole partition at its start: on
/// A loaded server one reserved 1,094 MB for a build measured at 174 MB.
pub(crate) const BUILD_STEP_BYTES: u64 = 64 << 20;

/// A build's hold on the budget: given back when dropped.
#[derive(Debug)]
pub(crate) struct Reservation {
    /// Its entry in the builds in flight by name ([`NAMED_IN_FLIGHT`]).
    id: u64,
    bytes: u64,
    /// Whether it is a small build's, held in [`SMALL_BUILD_BYTES_RESERVED`]
    /// too: until it is extended ([`Reservation::extend`]).
    small: bool,
    /// Its hold on its graph's share, given back with it.
    _graph: Option<GraphCharge>,
    /// What it measured it holds ([`Reservation::measured`]).
    measured: u64,
    /// Its bytes, added to the figure of the statement whose thread runs the
    /// build when the reclaim chooses whom to stop.
    statement: crate::stmt_memory::BuildShare,
}

impl Reservation {
    /// This reservation holding `charge` on its graph's share as well.
    pub(crate) fn with_graph(mut self, charge: Option<GraphCharge>) -> Reservation {
        self._graph = charge;
        self
    }

    /// Hold `charge` on its graph's share too, beside what it holds there
    /// already: a step of room a build charged to its share as it grew (the
    /// re-review of ledger L-2084), given back with the rest.
    pub(crate) fn charge_graph(&mut self, charge: GraphCharge) {
        match self._graph.as_mut() {
            Some(held) => held.absorb(charge),
            None => self._graph = Some(charge),
        }
    }
}

impl Reservation {
    /// Reserve `bytes` more for the build that holds this, as [`reserve`]
    /// judges a build: whether they fit. A partition-wide build's next step
    /// of room ([`BUILD_STEP_BYTES`]).
    ///
    /// A SMALL reservation grown is small no more: it leaves the small
    /// builds' gauge first, whole, and is given back to the builds' alone.
    /// A partition-wide build of a megabyte or less is admitted as small and
    /// grows once it finds more records than its count said (a write burst
    /// whose counts landed after its commit was visible, or deletes between
    /// its point and its count); grown in the small class, it gave the
    /// small builds' gauge back its steps too, and the gauge wrapped.
    pub(crate) fn extend(&mut self, bytes: u64) -> bool {
        self.extend_crediting(bytes, 0)
    }

    /// [`Reservation::extend`], `credit` being memory the caller has just
    /// let go of that the governor's last sample still counts, as
    /// [`reserve`] takes it: the room a range index's catch-up at its
    /// adoption made for what it has left (the second re-review of ledger
    /// L-2084).
    pub(crate) fn extend_crediting(&mut self, bytes: u64, credit: u64) -> bool {
        if let Some((limit, held)) = figures() {
            let cur = DERIVED_BUILD_BYTES_RESERVED.load(Acquire);
            if held.saturating_sub(credit).saturating_add(cur).saturating_add(bytes) > limit {
                return false;
            }
        }
        if self.small {
            give_back(&SMALL_BUILD_BYTES_RESERVED, self.bytes);
            self.small = false;
        }
        DERIVED_BUILD_BYTES_RESERVED.fetch_add(bytes, AcqRel);
        self.bytes = self.bytes.saturating_add(bytes);
        self.statement.grow(bytes);
        self.tell_reserved();
        true
    }

    /// Reserve `bytes` more for a build no reservation declines
    /// ([`reserve_always`]): a membership rebuild that found more members
    /// than its figure said, or had no figure to reserve by (ledger L-2081).
    pub(crate) fn grow_always(&mut self, bytes: u64) {
        if self.small {
            give_back(&SMALL_BUILD_BYTES_RESERVED, self.bytes);
            self.small = false;
        }
        DERIVED_BUILD_BYTES_RESERVED.fetch_add(bytes, AcqRel);
        self.bytes = self.bytes.saturating_add(bytes);
        self.statement.grow(bytes);
        self.tell_reserved();
    }

    /// The bytes it holds.
    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Name the build this reservation holds for, in place of its kind: the
    /// index or structure it builds, as its decline would name it.
    pub(crate) fn name_as(&self, what: String) {
        if let Some(b) = named_in_flight().get_mut(&self.id) {
            b.what = what;
        }
    }

    /// Say this reservation's bytes to the builds in flight by name.
    fn tell_reserved(&self) {
        if let Some(b) = named_in_flight().get_mut(&self.id) {
            b.reserved = self.bytes;
        }
    }

    /// The build measured it holds `bytes` now: named on the memory line
    /// beside what it reserved ([`DERIVED_BUILD_BYTES_MEASURED`]).
    pub(crate) fn measured(&mut self, bytes: u64) {
        if bytes >= self.measured {
            DERIVED_BUILD_BYTES_MEASURED.fetch_add(bytes - self.measured, AcqRel);
        } else {
            give_back(&DERIVED_BUILD_BYTES_MEASURED, self.measured - bytes);
        }
        self.measured = bytes;
        if let Some(b) = named_in_flight().get_mut(&self.id) {
            b.measured = bytes;
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.small {
            give_back(&SMALL_BUILD_BYTES_RESERVED, self.bytes);
        }
        give_back(&DERIVED_BUILD_BYTES_RESERVED, self.bytes);
        give_back(&DERIVED_BUILD_BYTES_MEASURED, self.measured);
        DERIVED_BUILDS_IN_FLIGHT.fetch_sub(1, AcqRel);
        named_in_flight().remove(&self.id);
        room_moved();
    }
}

/// Take `bytes` off `gauge`, never past 0. A gauge that wrapped would read
/// about 2^64 for the life of the process, and every build judged by it
/// would be declined: the small builds' cap, or the ceiling's line.
fn give_back(gauge: &AtomicU64, bytes: u64) {
    let _ = gauge.fetch_update(AcqRel, Acquire, |held| Some(held.saturating_sub(bytes)));
}

/// What is charged against one graph's share of the derived-index bytes,
/// kept for the graph and every point-in-time view of it alike
/// (`Graph::lend_limits`): a view is a graph of its own, over the store
/// frozen at its point, and charged to an account of its own its builds and
/// what it held counted against no share, so a tenant at its share built past
/// it through its transactions' views and its `BEGIN {engram.asOf}` reads.
#[derive(Debug)]
pub(crate) struct ShareAccount {
    /// The graph's share, in bytes; `u64::MAX` for none.
    share: AtomicU64,
    /// What the builds in flight of the graph and of its views reserved.
    reserved: AtomicU64,
    /// What the graph's own range and composite indexes held when it last
    /// sized them (`Graph::held_index_bytes`), moved by what it has built and
    /// let go of since: what a view's build judges its graph's indexes by,
    /// since a view cannot walk its graph's caches.
    graph_held: AtomicU64,
    /// What the graph's views hold of the indexes they built themselves,
    /// each until its view is let go of.
    views_held: AtomicU64,
    /// The indexes whose declined build has been named in the log, each
    /// with the line it was judged by (`true` for the graph's share): named
    /// once for the graph and its views together ([`ShareAccount::first_named`]).
    named: std::sync::Mutex<std::collections::BTreeSet<(IndexSlot, bool)>>,
    /// What the graph is judged by as its realm's budgets are shared, and what
    /// it may hold beside its share. The graph's own: its views ask none of it.
    pub(crate) judged: crate::shares::Judged,
}

/// A range or composite index's slot, by its cache key: what a decline's
/// line is named once for ([`ShareAccount::first_named`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum IndexSlot {
    /// A range index's, by its label and property tokens.
    Range(u64),
    /// A composite index's, by its label's token and its properties'.
    Composite(Vec<u32>),
    /// The change feed's index of its graph's log by key (ledger L-1923),
    /// one a graph.
    FeedKeys,
}

impl ShareAccount {
    /// An account with no share set and nothing charged.
    pub(crate) fn new() -> Arc<ShareAccount> {
        Arc::new(ShareAccount {
            share: AtomicU64::new(u64::MAX),
            reserved: AtomicU64::new(0),
            graph_held: AtomicU64::new(0),
            views_held: AtomicU64::new(0),
            named: std::sync::Mutex::new(std::collections::BTreeSet::new()),
            judged: crate::shares::Judged::default(),
        })
    }

    /// Whether a declined build of `slot`, judged by its graph's share
    /// (`share`) or by the ceiling's line, is to be named in the log: the
    /// first of the graph's and its views' for that slot and that line, if
    /// the slot is `declared`, or, of an undeclared one, while fewer than ten
    /// undeclared indexes have been named in the process. `declared` is
    /// asked only of a slot and line not named yet.
    ///
    /// Kept here, which the graph and its views share, and not on the slot:
    /// a view is a graph of its own, with slots of its own, and a graph at
    /// its share holds none of the index it declined, so each view that
    /// seeks it builds it itself and is declined for the same share. Named
    /// at each slot's first decline, the line was printed once for every
    /// explicit transaction, pin and `BEGIN {engram.asOf}` read that sought
    /// the index, for as long as the graph stayed at its share. Bounded by
    /// the schema: two entries a declared index at the most, and ten
    /// undeclared ones in the process.
    pub(crate) fn first_named(&self, slot: IndexSlot, share: bool, declared: &dyn Fn() -> bool) -> bool {
        let key = (slot, share);
        // Claimed before `declared` is asked, which reads the catalogue, and
        // with no lock held while it does: a decline racing this one for the
        // same slot and line finds it claimed, and names nothing.
        if !self.named.lock().unwrap_or_else(|e| e.into_inner()).insert(key.clone()) {
            return false;
        }
        if declared() || UNDECLARED_NAMED.fetch_add(1, Relaxed) < 10 {
            return true;
        }
        // An undeclared index past the ten named: not kept, so the set holds
        // only what was named.
        self.named.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        false
    }

    /// The graph's share, or `None` with none set.
    pub(crate) fn share(&self) -> Option<u64> {
        Some(self.share.load(Acquire)).filter(|s| *s != u64::MAX)
    }

    /// Set the graph's share: `usize::MAX` sets none.
    pub(crate) fn set_share(&self, bytes: usize) {
        self.share.store(if bytes == usize::MAX { u64::MAX } else { bytes as u64 }, Release);
    }

    /// What the graph's own indexes hold, as it last noted it.
    pub(crate) fn graph_held(&self) -> u64 {
        self.graph_held.load(Acquire)
    }

    /// Note what the graph's own indexes hold now, sized from its caches.
    pub(crate) fn note_graph_held(&self, bytes: u64) {
        self.graph_held.store(bytes, Release);
    }

    /// Move what the graph's own indexes hold by what it published,
    /// `added`, less what that replaced or what it let go of, `gone`.
    pub(crate) fn graph_held_moved(&self, added: u64, gone: u64) {
        let _ = self
            .graph_held
            .fetch_update(AcqRel, Acquire, |h| Some(h.saturating_add(added).saturating_sub(gone)));
    }

    /// What the graph's views hold of the indexes they built themselves.
    pub(crate) fn views_held(&self) -> u64 {
        self.views_held.load(Acquire)
    }

    /// What the builds in flight of the graph and of its views reserved: a
    /// look that charges nothing ([`ShareAccount::charge`] charges).
    pub(crate) fn reserved(&self) -> u64 {
        self.reserved.load(Acquire)
    }

    /// Charge `bytes` to the builds in flight: the charge, and what the
    /// other builds in flight had reserved before it. Charged first, so two
    /// builds asking at once see each other's bytes.
    pub(crate) fn charge(self: &Arc<Self>, bytes: u64) -> (GraphCharge, u64) {
        let before = self.reserved.fetch_add(bytes, AcqRel);
        (
            GraphCharge {
                account: Arc::clone(self),
                bytes,
                kept: false,
            },
            before,
        )
    }

    /// Charge `bytes` an index a view built and holds to what the views
    /// hold, until the charge — kept by the view — is dropped with it.
    pub(crate) fn keep_for_view(self: &Arc<Self>, bytes: u64) -> GraphCharge {
        self.views_held.fetch_add(bytes, AcqRel);
        GraphCharge {
            account: Arc::clone(self),
            bytes,
            kept: true,
        }
    }
}

/// A hold on a graph's share of the derived-index bytes, given back when
/// dropped: a build's in flight, or what a view keeps of an index it built.
#[derive(Debug)]
pub(crate) struct GraphCharge {
    account: Arc<ShareAccount>,
    bytes: u64,
    /// Whether it is a view's hold on an index it built, rather than a
    /// build's in flight.
    kept: bool,
}

impl GraphCharge {
    /// The bytes it holds.
    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Take `more`, a build's further charge on the same account, into this
    /// one: given back with it, once.
    fn absorb(&mut self, mut more: GraphCharge) {
        debug_assert!(Arc::ptr_eq(&self.account, &more.account) && !self.kept && !more.kept);
        self.bytes = self.bytes.saturating_add(std::mem::take(&mut more.bytes));
    }
}

impl Drop for GraphCharge {
    fn drop(&mut self) {
        if self.kept {
            self.account.views_held.fetch_sub(self.bytes, AcqRel);
            // A view let go of: room for a build its graph deferred.
            room_moved();
        } else {
            self.account.reserved.fetch_sub(self.bytes, AcqRel);
        }
    }
}

/// Why a reservation was refused: by how much it passed the limit, and the
/// figures it was judged by, for the decline's log line.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Shortfall {
    /// Bytes past the limit.
    pub(crate) by: u64,
    /// The line it was held to, in bytes: the governor's low-water mark, or
    /// its graph's share.
    pub(crate) limit: u64,
    /// What it was judged to hold already, in bytes: the process's memory at
    /// the governor's last sample, or what its graph's indexes hold.
    pub(crate) held: u64,
    /// What the builds in flight had reserved: the process's, or its
    /// graph's.
    pub(crate) reserved: u64,
    /// Whether the line was its graph's share rather than the ceiling's.
    pub(crate) share: bool,
    /// Whether, of its graph's share, the line was a point-in-time view's
    /// part ([`ShareAccount`]), which `held` is what the view holds against.
    pub(crate) view_part: bool,
}

/// The limit builds are held to and the memory the process will hold, both
/// in bytes: `None` with no ceiling, where every build fits.
///
/// WHAT IT WILL HOLD, NOT ONLY WHAT IT HELD (ledger L-1975): the governor's
/// last sample, the indexes published since it, which it does not show yet
/// (`MEMORY_PUBLISHED_SINCE_SAMPLE`), and the room the block cache will
/// still take (`MEMORY_CACHE_ROOM_MB`): up to its target, its budget unless
/// memory pressure lowered it, and no more than the blocks of its store it
/// does not hold yet, since a cache larger than its store never fills and
/// room counted past the store declined every build for good at a fraction
/// of the ceiling. On the benchmark machine the warm settled at 89% of
/// the ceiling with not one build declined: each build was judged by a
/// sample that showed neither the build published a moment before it nor
/// the block cache that went on filling, as the builds read records, from
/// 5,409 to 8,191 MB. So builds decline before the figure the process
/// settles at, the cache at its cap, reaches the low-water mark, and the
/// declared indexes past it are declined, each named once, their seeks
/// scanning.
///
/// Read in the order the governor publishes backwards: what was published
/// since the sample first, then the cache's room, then the sample. One that
/// reads the governor's take-back of the published bytes reads the sample
/// and the room that went with it, so no build is judged by an old sample
/// with what was published since it taken back; the other mixes count more,
/// never less.
fn figures() -> Option<(u64, u64)> {
    use crate::interp::{MEMORY_CACHE_ROOM_MB, MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
    let max_mb = MEMORY_MAX_MB.load(Relaxed);
    if max_mb == 0 {
        return None;
    }
    let limit = max_mb.saturating_mul(MIB).saturating_mul(build_line_pct()) / 100;
    let published = MEMORY_PUBLISHED_SINCE_SAMPLE.load(Acquire);
    let room_mb = MEMORY_CACHE_ROOM_MB.load(Acquire);
    let held = MEMORY_RSS_MB
        .load(Acquire)
        .saturating_add(room_mb)
        .saturating_mul(MIB)
        .saturating_add(published);
    Some((limit, held))
}

std::thread_local! {
    /// The percentage of the ceiling the builds this thread runs are held
    /// under ([`with_build_line`]): the low-water mark unless a caller set a
    /// lower line.
    static BUILD_LINE_PCT: std::cell::Cell<u64> = const { std::cell::Cell::new(crate::interp::MEMORY_LOW_WATER_PCT) };
}

/// The line, as a percentage of the ceiling, the builds this thread runs
/// are held under now: the low-water mark, or a lower one a caller set.
fn build_line_pct() -> u64 {
    BUILD_LINE_PCT.with(std::cell::Cell::get).min(crate::interp::MEMORY_LOW_WATER_PCT)
}

/// Run `f` with the builds it runs on this thread held under `pct` of the
/// memory ceiling rather than its low-water mark — a line above that mark is
/// held at it — and the line as it was however `f` ends. The server's restore
/// of the declared indexes its reclaim let go of, asked while memory settles
/// between the restore line (70%) and the reclaim's target (75%), holds its
/// builds under that target (ledger L-2109): built up to the low-water mark,
/// they would take the process back to the line the reclaim starts at, and
/// what it let go of would go again.
pub fn with_build_line<R>(pct: u64, f: impl FnOnce() -> R) -> R {
    struct Back(u64);
    impl Drop for Back {
        fn drop(&mut self) {
            BUILD_LINE_PCT.with(|l| l.set(self.0));
        }
    }
    let _back = Back(BUILD_LINE_PCT.with(|l| l.replace(pct)));
    f()
}

/// By how much `bytes` would pass the memory ceiling's low-water mark now,
/// with `credit` let go of, or `None` when it fits: a look that reserves
/// nothing. A build asks it before it makes room, so that one the room it
/// could make would not cover lets go of nothing, and gives back no
/// reservation to say room appeared (`room_moved`).
pub(crate) fn short_of(bytes: u64, credit: u64) -> Option<Shortfall> {
    let (limit, held) = figures()?;
    let cur = DERIVED_BUILD_BYTES_RESERVED.load(Acquire);
    let need = held.saturating_sub(credit).saturating_add(cur).saturating_add(bytes);
    (need > limit).then(|| Shortfall {
        by: need - limit,
        limit,
        held,
        reserved: cur,
        share: false,
        view_part: false,
    })
}

/// Whether the process is past its build line now (ledger L-2657): a build
/// of nothing would pass the memory ceiling's low-water mark. Work that
/// builds only for speed, as a warm after a start listens, does none past
/// it.
#[must_use]
pub fn past_the_build_line() -> bool {
    short_of(0, 0).is_some()
}

/// Reserve `bytes` for a build that has not allocated yet, or say by how
/// much it would pass the memory ceiling's low-water mark. `credit` is
/// memory the caller has just let go of that the governor's last sample
/// still counts: indexes taken out of a cache that nothing else held.
pub(crate) fn reserve(bytes: u64, credit: u64) -> Result<Reservation, Shortfall> {
    let figures = figures();
    let mut cur = DERIVED_BUILD_BYTES_RESERVED.load(Acquire);
    loop {
        if let Some((limit, held)) = figures {
            let need = held.saturating_sub(credit).saturating_add(cur).saturating_add(bytes);
            if need > limit {
                return Err(Shortfall {
                    by: need - limit,
                    limit,
                    held,
                    reserved: cur,
                    share: false,
                    view_part: false,
                });
            }
        }
        match DERIVED_BUILD_BYTES_RESERVED.compare_exchange_weak(cur, cur.saturating_add(bytes), AcqRel, Acquire) {
            Ok(_) => break,
            Err(now) => cur = now,
        }
    }
    DERIVED_BUILDS_IN_FLIGHT.fetch_add(1, AcqRel);
    counted!("graph.derived build reserved its bytes against the memory ceiling");
    Ok(Reservation {
        id: enter("a derived build", bytes),
        bytes,
        small: false,
        _graph: None,
        measured: 0,
        statement: crate::stmt_memory::BuildShare::of_current(bytes),
    })
}

/// Room under the memory ceiling, held for something made beside the graphs
/// until it stands ([`hold_room`]).
pub struct Room {
    /// Gives the room back as it goes.
    _held: Reservation,
}

impl Room {
    /// What it was held for stands and takes `bytes`: counted beside the
    /// governor's last sample, which does not show it.
    pub fn taken_up_by(self, bytes: u64) {
        note_published(bytes);
    }
}

/// Room for `bytes` under `pct` of the memory ceiling, held as a build's is, or
/// none. What is short is asked of the block cache, once. None past the low-water
/// mark, where the memory reclaim is at work. Without a ceiling there is always
/// room.
#[must_use]
pub fn hold_room(bytes: u64, pct: u64) -> Option<Room> {
    if past_the_build_line() {
        return None;
    }
    with_build_line(pct, || match reserve(bytes, 0) {
        Ok(room) => Some(Room { _held: room }),
        Err(short) => {
            let gave = room_from_block_cache(short.by.saturating_add(1 << 20));
            reserve(bytes, gave).ok().map(|room| Room { _held: room })
        }
    })
}

/// Hold `bytes` for a build with no reservation to decline: counted in
/// flight, as every build is, and never refused. A membership rebuild,
/// which has no other path: a reader of a label needs its members, and
/// declined it would read them anyway (ledger L-2055).
pub(crate) fn reserve_always(bytes: u64) -> Reservation {
    DERIVED_BUILD_BYTES_RESERVED.fetch_add(bytes, AcqRel);
    DERIVED_BUILDS_IN_FLIGHT.fetch_add(1, AcqRel);
    counted!("graph.membership rebuild reserved its bytes, which nothing declines");
    Reservation {
        id: enter("a membership rebuild", bytes),
        bytes,
        small: false,
        _graph: None,
        measured: 0,
        statement: crate::stmt_memory::BuildShare::of_current(bytes),
    }
}

/// Hold `bytes` for a paged compaction's merge: counted in flight, measured
/// as it goes, and never refused, as a membership rebuild's is
/// ([`reserve_always`]): a compaction that never ran would leave the
/// store's segments, and every read's cost over them, growing (ledger
/// L-2130). Its rows a chunk at a time are bounded by the store; what the
/// derived bases it emits hold is reserved apart, and declined
/// ([`note_compaction_emission_declined`]).
pub(crate) fn reserve_compaction(bytes: u64) -> Reservation {
    DERIVED_BUILD_BYTES_RESERVED.fetch_add(bytes, AcqRel);
    DERIVED_BUILDS_IN_FLIGHT.fetch_add(1, AcqRel);
    counted!("graph.a paged compaction reserved its merge's bytes, which nothing declines");
    Reservation {
        id: enter("a paged compaction's merge", bytes),
        bytes,
        small: false,
        _graph: None,
        measured: 0,
        statement: crate::stmt_memory::BuildShare::of_current(bytes),
    }
}

/// Count, and log, a paged compaction that emits no derived bases because
/// their `bytes` would not fit (ledger L-2130): it runs without them, and the
/// structures published stay, caught up from the change log as their readers
/// catch them up. Built beside them, a second copy of every adjacency table
/// held about 10 GB on a loaded server's full store, reserved nowhere. The first
/// ten and every thousandth.
pub(crate) fn note_compaction_emission_declined(bytes: u64, s: &Shortfall) {
    let n = DERIVED_BUILDS_DECLINED.fetch_add(1, AcqRel) + 1;
    counted!("graph.a paged compaction's derived bases were declined: they did not fit under the memory ceiling");
    if n <= 10 || n.is_multiple_of(1000) {
        engram_observe::log_warn!(
            "[engram-graph] a paged compaction emits no derived bases (decline #{n}): their {} MB would pass the \
             memory ceiling's low-water mark of {} MB by {} MB ({} MB held at the last sample, {} MB reserved by \
             builds in flight{}); it compacts without them, and the structures published are caught up from the \
             change log by their readers",
            bytes / MIB,
            s.limit / MIB,
            (s.by / MIB).max(1),
            s.held / MIB,
            s.reserved / MIB,
            largest_in_flight()
        );
    }
}

/// Hold `bytes` for a vector index's build: counted in flight, measured as
/// it grows, and never refused, as a membership rebuild's is
/// ([`reserve_always`]): a vector query has no path but its index. Its build
/// read every node's embedding holding no reservation, so the memory line
/// could not name it (ledger L-2099); declining it to an exact scoring is
/// the design L-1980 owes.
pub(crate) fn reserve_vector_build(bytes: u64) -> Reservation {
    DERIVED_BUILD_BYTES_RESERVED.fetch_add(bytes, AcqRel);
    DERIVED_BUILDS_IN_FLIGHT.fetch_add(1, AcqRel);
    counted!("graph.a vector index build reserved its bytes, which nothing declines");
    Reservation {
        id: enter("a vector index build", bytes),
        bytes,
        small: false,
        _graph: None,
        measured: 0,
        statement: crate::stmt_memory::BuildShare::of_current(bytes),
    }
}

/// Reserve `bytes`, [`small_build_bytes`] or fewer, for a SMALL build:
/// under [`SMALL_BUILD_CEILING_PCT`] of the ceiling and within the small
/// builds' cap in flight together, whatever the marks and the other builds'
/// reservations say; `None` past either, and the build is judged as any
/// other. Counted when the low-water mark would have declined it.
pub(crate) fn reserve_small(bytes: u64) -> Option<Reservation> {
    use crate::interp::{MEMORY_MAX_MB, MEMORY_RSS_MB};
    let max_mb = MEMORY_MAX_MB.load(Relaxed);
    if max_mb > 0
        && u128::from(MEMORY_RSS_MB.load(Acquire)) * 100 >= u128::from(max_mb) * u128::from(SMALL_BUILD_CEILING_PCT)
    {
        return None;
    }
    // UNDER A LINE A CALLER SET, A SMALL BUILD IS HELD THERE TOO (the review
    // of ledger L-2164). The small builds are admitted past the low-water
    // mark, the line every build is held under by default; a caller that
    // lowered the line for what it runs ([`with_build_line`]) — the restore
    // held under the reclaim's target (ledger L-2109) — holds its small
    // builds under it as the rest. Scaled to a 4,096th of the ceiling, the
    // gate admits indexes of megabytes (7 MiB on a loaded server's 28 GiB), and
    // each restore of one would have taken the process back to the line the
    // reclaim starts at.
    if build_line_pct() < crate::interp::MEMORY_LOW_WATER_PCT && short_of(bytes, 0).is_some() {
        return None;
    }
    let cap = small_builds_cap_for(max_mb);
    SMALL_BUILD_BYTES_RESERVED
        .fetch_update(AcqRel, Acquire, |held| (held.saturating_add(bytes) <= cap).then(|| held + bytes))
        .ok()?;
    if short_of(bytes, 0).is_some() {
        SMALL_BUILDS_PAST_LOW_WATER.fetch_add(1, Relaxed);
        counted!("graph.a small derived build was admitted past the low-water mark");
    }
    DERIVED_BUILD_BYTES_RESERVED.fetch_add(bytes, AcqRel);
    DERIVED_BUILDS_IN_FLIGHT.fetch_add(1, AcqRel);
    Some(Reservation {
        id: enter("a small derived build", bytes),
        bytes,
        small: true,
        _graph: None,
        measured: 0,
        statement: crate::stmt_memory::BuildShare::of_current(bytes),
    })
}

/// Reserve `bytes` for a HOT rebuild — a declared index the reclaim let go
/// of that a statement seeks, at its first seek, whatever its size — judged
/// against the high-water mark on what the process will hold, the builds in
/// flight and its own bytes, not the low-water mark, so the index the
/// statements would scan without is built while the reclaim is still at work
/// (ledger L-2055). `None` past it.
///
/// Judged with the builds in flight, and reserved by the same
/// compare-and-swap, as [`reserve`] judges and reserves (the post-RC 3o
/// review): judged on the sample and its own bytes alone, the first seeks of
/// several let-go indexes at once each passed against the same sample, and
/// together built past the high-water mark — the last tier lets go of
/// hundreds of declared indexes in one step.
pub(crate) fn reserve_hot(bytes: u64) -> Option<Reservation> {
    let r = reserve_under_the_high_water_mark(bytes)?;
    counted!("graph.a hot rebuild of a declared index let go of was judged against the high-water mark");
    Some(r)
}

/// Reserve `bytes`, the whole peak of a composite index's derivation that
/// replaces the composite its slot still holds and serves, judged as a hot
/// rebuild is ([`reserve_hot`]): against the high-water mark, with the
/// builds in flight (ledger L-2166, and its review). The one it replaces is
/// in the process's sample until the new one is published, so the peak is
/// both; declined past the low-water mark, as a new build is, the composite
/// the poller polled stayed stale and each seek took the per-key
/// path. `None` past the mark.
pub(crate) fn reserve_replacing(bytes: u64) -> Option<Reservation> {
    let r = reserve_under_the_high_water_mark(bytes)?;
    counted!("graph.a composite derivation replacing the composite it serves was judged against the high-water mark");
    Some(r)
}

/// Reserve `bytes` where what the process will hold, the builds in flight
/// and `bytes` stay under the high-water mark, by one compare-and-swap with
/// the builds in flight; `None` past it.
fn reserve_under_the_high_water_mark(bytes: u64) -> Option<Reservation> {
    use crate::interp::{MEMORY_HIGH_WATER_PCT, MEMORY_MAX_MB};
    let figures = figures();
    let limit = MEMORY_MAX_MB.load(Relaxed).saturating_mul(MIB).saturating_mul(MEMORY_HIGH_WATER_PCT) / 100;
    DERIVED_BUILD_BYTES_RESERVED
        .fetch_update(AcqRel, Acquire, |cur| {
            let fits = figures.is_none_or(|(_, held)| held.saturating_add(cur).saturating_add(bytes) <= limit);
            fits.then(|| cur.saturating_add(bytes))
        })
        .ok()?;
    DERIVED_BUILDS_IN_FLIGHT.fetch_add(1, AcqRel);
    Some(Reservation {
        id: enter("a derived build judged at the high-water mark", bytes),
        bytes,
        small: false,
        _graph: None,
        measured: 0,
        statement: crate::stmt_memory::BuildShare::of_current(bytes),
    })
}

/// Count, and log, an undeclared build of `what` of `bytes` declined while
/// the server's memory reclaim is at work ([`RECLAIM_ACTIVE`]): the first ten
/// and every thousandth. `None` for a build declined before any figure of
/// its size exists — a partition-wide build with no count of the graph's
/// nodes kept — which the line says, rather than "0 MB", a size an operator
/// reads as an empty build (ledger L-2098).
pub(crate) fn note_declined_while_reclaiming(what: &dyn Fn() -> String, bytes: Option<u64>) {
    DERIVED_BUILDS_DECLINED.fetch_add(1, AcqRel);
    let n = BUILDS_DECLINED_WHILE_RECLAIMING.fetch_add(1, AcqRel) + 1;
    counted!("graph.an undeclared build was declined while the memory reclaim was at work");
    if n <= 10 || n.is_multiple_of(1000) {
        let size = match bytes {
            Some(b) => format!("{} MB", b / MIB),
            None => "no figure of its size kept".to_string(),
        };
        engram_observe::log_warn!(
            "[engram-graph] did not build {} ({size}, decline #{n} while reclaiming): the server's memory reclaim \
             is at work, and an undeclared index built now would be let go of again; the statement answers from a \
             scan instead",
            what()
        );
    }
}

/// Count, and log, a build of `what` stopped part way, nothing of it
/// published: its next step of room refused, or the server telling builds
/// to stop ([`BUILD_STOP`]). The first ten and every thousandth.
pub(crate) fn note_build_stopped(what: &dyn Fn() -> String) {
    let n = BUILDS_STOPPED_FOR_MEMORY.fetch_add(1, AcqRel) + 1;
    counted!("graph.a derived build was stopped part way for memory and published nothing");
    if n <= 10 || n.is_multiple_of(1000) {
        engram_observe::log_warn!(
            "[engram-graph] stopped building {} (#{n}): the server is short of memory; nothing of it was published, \
             and the statement answers from a scan instead",
            what()
        );
    }
}

/// Undeclared indexes whose first decline was named, process-wide: past ten,
/// only every thousandth decline of one is.
static UNDECLARED_NAMED: AtomicU64 = AtomicU64::new(0);

/// Count, and log, a build of `what` declined for `bytes` it could not
/// reserve. Logged when `named` says so ([`ShareAccount::first_named`]): at
/// the first decline of each DECLARED index by each line, for its graph and
/// the graph's views together, which a schema bounds; at the first of an
/// undeclared one's while fewer than ten have been named, since a workload
/// seeking ever more undeclared properties under pressure mints a slot a
/// statement; and at every thousandth decline, each with its running count.
/// One line for the process told an operator of the first index declined
/// and of none of the others its statements went on scanning for.
pub(crate) fn note_declined(what: &dyn Fn() -> String, bytes: u64, s: &Shortfall, named: &dyn Fn(bool) -> bool) {
    let n = DERIVED_BUILDS_DECLINED.fetch_add(1, AcqRel) + 1;
    counted!("graph.derived build declined: it did not fit under the memory ceiling");
    if s.share {
        counted!("graph.derived build declined: it did not fit within its graph's share");
    }
    // Asked whatever `n` is, so the slot is marked named however its line
    // came to be printed.
    let named = named(s.share);
    if !(named || n.is_multiple_of(1000)) {
        return;
    }
    let mb = |b: u64| b / MIB;
    if s.view_part {
        // Told as the view's: judged against its graph's share, a view
        // declined for its own part read "its graph's share, 0 MB".
        engram_observe::log_warn!(
            "[engram-graph] did not build {} (decline #{n}): its {} MB would pass a point-in-time view's part of its \
             graph's share of the derived-index memory, {} MB, by {} MB ({} MB held by the indexes the view built); \
             the statement answers from a scan instead",
            what(),
            mb(bytes),
            mb(s.limit),
            mb(s.by).max(1),
            mb(s.held)
        );
    } else if s.share {
        engram_observe::log_warn!(
            "[engram-graph] did not build {} (decline #{n}): its {} MB would pass its graph's share of the derived-index \
             memory, {} MB, by {} MB ({} MB held by the graph's indexes, {} MB reserved by its builds in flight{}); the \
             statement answers from a scan instead",
            what(),
            mb(bytes),
            mb(s.limit),
            mb(s.by).max(1),
            mb(s.held),
            mb(s.reserved),
            largest_in_flight()
        );
    } else {
        engram_observe::log_warn!(
            "[engram-graph] did not build {} (decline #{n}): its {} MB would pass the memory ceiling's low-water \
             mark of {} MB by {} MB ({} MB held at the last sample, {} MB reserved by builds in flight{}); the \
             statement answers from a scan instead",
            what(),
            mb(bytes),
            mb(s.limit),
            mb(s.by).max(1),
            mb(s.held),
            mb(s.reserved),
            largest_in_flight()
        );
    }
}

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static RESERVED_HOOK: std::cell::RefCell<Option<BuildReservedHook>> = const { std::cell::RefCell::new(None) };
}

/// What a test runs inside a range or composite index's build, once its
/// bytes are reserved and before it reads a record: where a second
/// statement's build is asked for while the first is in flight. Only in a
/// build with the `race-hooks-for-test` feature.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type BuildReservedHook = Box<dyn FnOnce()>;

/// Run `hook` once, on this thread, inside the next range or composite
/// index build it starts, once that build holds its reservation. Only in a
/// build with the `race-hooks-for-test` feature: a build that serves has no
/// hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_build_reserved_hook_for_test(hook: Option<BuildReservedHook>) {
    RESERVED_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// Where a build stands once its bytes are reserved: an armed
/// [`set_build_reserved_hook_for_test`] runs here, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub(crate) fn reserved_seam() {
    if let Some(hook) = RESERVED_HOOK.with(|h| h.borrow_mut().take()) {
        hook();
    }
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
pub(crate) fn reserved_seam() {}

#[cfg(test)]
mod tests {
    use super::*;

    /// A SMALL RESERVATION GROWN PAST ITS CLASS LEAVES THE SMALL BUILDS'
    /// GAUGE WHERE IT WAS (ledger L-2055's review). A partition-wide build
    /// whose estimate is a megabyte or less is admitted as small, and grows
    /// its reservation a step at a time once it finds more records than its
    /// count said: a write burst whose counts landed after its commit was
    /// visible, or deletes between its point and its count. Grown, it gave
    /// the small builds' gauge back its whole reservation, step included,
    /// which wrapped the gauge to about 2^64: no build was admitted as small
    /// again for the life of the process.
    ///
    /// No ceiling is governed in this crate's tests, so the step fits; other
    /// tests' small builds may hold the gauge meanwhile, so it is held to
    /// what a wrap would pass, not to an exact figure.
    #[test]
    fn a_small_reservation_extended_and_dropped_leaves_the_small_builds_gauge_where_it_was() {
        let mut r = reserve_small(SMALL_BUILD_FLOOR_BYTES).expect("the fixture: a small build is admitted");
        assert!(r.extend(BUILD_STEP_BYTES), "the fixture: with no ceiling the step fits");
        drop(r);
        let held = SMALL_BUILD_BYTES_RESERVED.load(Acquire);
        assert!(
            held <= small_builds_cap_for(0),
            "a small reservation grown by a step and dropped left the small builds' gauge at {held} bytes"
        );
        assert!(
            reserve_small(SMALL_BUILD_FLOOR_BYTES).is_some(),
            "once a small reservation was grown and dropped, the next small build was not admitted as small"
        );
        let reserved = DERIVED_BUILD_BYTES_RESERVED.load(Acquire);
        assert!(reserved < 1 << 40, "the builds' gauge was left at {reserved} bytes");
    }

    /// THE SMALL-BUILD GATE AND ITS CAP SCALE WITH THE CEILING (ledger
    /// L-2164): a 4,096th of the ceiling, never under a mebibyte, and
    /// sixty-four of them in flight, at two ceilings and at none.
    #[test]
    fn the_small_build_gate_is_a_share_of_the_ceiling_never_under_a_mebibyte() {
        const MB: u64 = 1 << 20;
        assert_eq!(small_build_bytes_for(28 * 1024), 7 * MB, "a 28 GiB ceiling's");
        assert_eq!(small_builds_cap_for(28 * 1024), 448 * MB, "a 28 GiB ceiling's cap in flight");
        assert_eq!(small_build_bytes_for(1024), MB, "a 1 GiB ceiling's, at the floor");
        assert_eq!(small_builds_cap_for(1024), 64 * MB, "a 1 GiB ceiling's cap in flight");
        assert_eq!(small_build_bytes_for(0), MB, "with no ceiling");
    }
}
