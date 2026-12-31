//! The block cache's evicted blocks, followed on a sample (ledger L-2503).
//!
//! A miss is either a block the cache never held or one it held and let go
//! of, and the cache's counters cannot tell the two apart: a cache too small
//! for the reads it serves and a cache serving reads it has never seen look
//! alike. Each [`BlockCache`](crate::paged::BlockCache) keeps a
//! [`BlockReturns`], which follows one block key in [`SAMPLE_ONE_IN`] from its
//! eviction to its next miss and says:
//!
//! - for a block read again after it left, what made it leave (a cut of the
//!   cache's target by the memory reclaim, probation dropping it unread, or
//!   the main queue's second chance spent), how long it stayed away, and
//!   whether a point read or a span scan read it again;
//! - which kind of key the sampled blocks missed and evicted begin with (a
//!   node record, an index entry, ...), from a closed set of names;
//! - which statement shapes miss the sampled blocks, and whose admissions
//!   evict them, by the shape's digest alone, the top ten an hour;
//! - how many distinct blocks an hour misses, from a HyperLogLog of every
//!   miss.
//!
//! It changes nothing the cache keeps. The engine reads no clock: the server
//! gives the record one ([`BlockReturns::set_clock`]). A statement's shape
//! reaches the store through a thread-local the serving layer sets for the
//! statement's run ([`reads_for_shape`]); its guard gives back what the
//! thread held before however the run ends, an unwind included, so a pooled
//! thread never names a later statement's misses by an earlier one.

use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64};
use std::sync::{Mutex, OnceLock};

use engram_key::Kind;

/// One block key in this many is followed: a stated bound, keeping the record
/// to an entry for every 64 blocks of the store at most.
pub const SAMPLE_ONE_IN: u64 = 64;

// ── the statement's shape ───────────────────────────────────────────────────

std::thread_local! {
    /// The digest of the shape of the statement this thread runs, or runs
    /// part of; 0 for none.
    static SHAPE: Cell<u64> = const { Cell::new(0) };
}

/// Holds a statement's shape on its thread while the statement runs, and
/// gives back what the thread held before when it drops: at the end of the
/// run, on a return or an unwind alike.
#[must_use = "the shape is held only while the guard lives"]
pub struct ShapeGuard {
    before: u64,
    /// Not `Send`: the guard restores the thread it was made on.
    _thread: std::marker::PhantomData<*const ()>,
}

/// Name this thread's block misses and evictions by `shape`, a statement
/// shape's digest (0: none), until the guard drops.
pub fn reads_for_shape(shape: u64) -> ShapeGuard {
    let before = SHAPE.try_with(|s| s.replace(shape)).unwrap_or(0);
    ShapeGuard {
        before,
        _thread: std::marker::PhantomData,
    }
}

impl Drop for ShapeGuard {
    fn drop(&mut self) {
        let _ = SHAPE.try_with(|s| s.set(self.before));
    }
}

/// The shape this thread's reads are named by now; 0 for none.
#[must_use]
pub fn reading_shape() -> u64 {
    SHAPE.try_with(Cell::get).unwrap_or(0)
}

// ── the kinds ───────────────────────────────────────────────────────────────

/// Every named kind of key, by its label: a closed set. A block whose first
/// key carries any other byte is counted under `other`.
pub const KINDS: [(Kind, &str); 35] = [
    (Kind::NODE, "node"),
    (Kind::EDGE, "edge"),
    (Kind::PROPERTY, "property"),
    (Kind::ADJACENCY, "adjacency"),
    (Kind::INDEX_ENTRY, "index_entry"),
    (Kind::INDEX_DEF, "index_def"),
    (Kind::KV, "kv"),
    (Kind::BLOB_MANIFEST, "blob_manifest"),
    (Kind::BLOB_TOMBSTONE, "blob_tombstone"),
    (Kind::BLOB_T1, "blob_t1"),
    (Kind::ROLE_DEF, "role_def"),
    (Kind::GRANT, "grant"),
    (Kind::SUBJECT_ROLE, "subject_role"),
    (Kind::ORG_BINDING, "org_binding"),
    (Kind::ENCRYPTED_PROPERTY, "encrypted_property"),
    (Kind::AUDIT_SESSION, "audit_session"),
    (Kind::AUDIT_AUTH, "audit_auth"),
    (Kind::AUDIT_DDL, "audit_ddl"),
    (Kind::AUDIT_DENIAL, "audit_denial"),
    (Kind::AUDIT_KEY, "audit_key"),
    (Kind::AUDIT_CONFIG, "audit_config"),
    (Kind::AUDIT_PRIVILEGED, "audit_privileged"),
    (Kind::AUDIT_DATA_ACCESS, "audit_data_access"),
    (Kind::ADMIN_REQUEST, "admin_request"),
    (Kind::SUBJECT_REVOCATION, "subject_revocation"),
    (Kind::NAMESPACE_DECL, "namespace_decl"),
    (Kind::LOG_BEACON, "log_beacon"),
    (Kind::LEGAL_HOLD, "legal_hold"),
    (Kind::DATABASE, "database"),
    (Kind::LATER_GRANT, "later_grant"),
    (Kind::PROTECTED_PROPERTY, "protected_property"),
    (Kind::PROTECTED_INDEX_ENTRY, "protected_index_entry"),
    (Kind::REALM_KEY, "realm_key"),
    (Kind::COLUMN_KEY, "column_key"),
    (Kind::LOCAL_CREDENTIAL, "local_credential"),
];

/// The place of `other` among the kinds' series: after every named kind.
pub const KIND_OTHER: usize = KINDS.len();

/// The kinds' series: the named kinds, then `other`.
pub const KIND_SERIES: usize = KINDS.len() + 1;

/// The label of the kinds' series at `i`: a named kind's, or `other`.
#[must_use]
pub fn kind_label(i: usize) -> &'static str {
    KINDS.get(i).map_or("other", |(_, name)| *name)
}

/// The place among the kinds' series of a block whose first key is `first`:
/// the kind byte of the key's prefix (engram-key's `KeyPrefix`), or `other`
/// for a byte no named kind has, or a key too short to carry a prefix.
#[must_use]
pub fn kind_of_first_key(first: &[u8]) -> usize {
    if first.len() < engram_key::PREFIX_LEN {
        return KIND_OTHER;
    }
    KINDS.iter().position(|(k, _)| k.byte() == first[8]).unwrap_or(KIND_OTHER)
}

// ── why a block left, how it was read again, how long it stayed away ────────

/// What made a block leave the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The memory reclaim lowered the cache's target.
    Cut = 0,
    /// Probation dropped it unread, to admit another block.
    Probation = 1,
    /// The main queue dropped it with its second chance spent, to admit
    /// another block.
    Main = 2,
    /// Its segment closed for the last time (a compaction replaced it, or its
    /// store closed). Such a block never returns: a later read of its place
    /// is of another segment's block.
    Segment = 3,
}

/// Each cause's `evicted_by` label, in the causes' order.
pub const EVICTED_BY: [&str; 4] = ["cut", "probation", "main", "segment"];

/// The causes a block can return from: every one but [`Cause::Segment`].
pub const RETURN_CAUSES: usize = 3;

/// How a missed block was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    /// A point read or a walk's read, which the cache admits.
    Point = 0,
    /// A span scan's read, which the cache admits only into free room.
    Scan = 1,
}

/// The labels of the reads, in their order.
pub const READS: [&str; 2] = ["point", "scan"];

/// How long a returning block stayed away, in milliseconds: under each
/// bound, then longer than the last. From the question asked (a read that
/// comes back hourly) and the memory reclaim's cadence (minutes).
pub const WITHIN_MS: [u64; 4] = [60_000, 600_000, 3_600_000, 21_600_000];

/// The labels of the time-away buckets, in their order.
pub const WITHIN: [&str; 5] = ["1m", "10m", "1h", "6h", "later"];

/// The bucket of a block away `away_ms`.
fn bucket(away_ms: u64) -> usize {
    WITHIN_MS.iter().position(|&b| away_ms < b).unwrap_or(WITHIN_MS.len())
}

/// The record's shards, by a key's mix.
const RECORD_SHARDS: usize = 16;

/// The fewest entries a record shard keeps, for a store with few blocks.
const RECORD_SHARD_MIN: usize = 64;

/// What the record keeps of a sampled block away from the cache.
#[derive(Clone, Copy)]
struct Away {
    at_ms: u64,
    cause: Cause,
    /// The entry's place in its shard's order: an older place for the same
    /// key in the order is stale.
    stamp: u64,
}

struct RecordShard {
    away: BTreeMap<(u64, u64), Away>,
    /// The keys in the order they left, each with its stamp, oldest first.
    order: VecDeque<((u64, u64), u64)>,
    next_stamp: u64,
}

impl RecordShard {
    const fn new() -> RecordShard {
        RecordShard {
            away: BTreeMap::new(),
            order: VecDeque::new(),
            next_stamp: 0,
        }
    }
}

/// A key's mix: what samples it, places it in the record, and feeds the
/// HyperLogLog. splitmix64's finaliser over both words, so the sample is the
/// same keys on every run and needs no random source.
fn mix(seq: u64, offset: u64) -> u64 {
    let mut z = seq.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ offset.wrapping_add(0xD1B5_4A32_D192_ED03).rotate_left(29);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Whether the block at `(seq, offset)` is one of the sample.
#[must_use]
pub fn sampled(seq: u64, offset: u64) -> bool {
    mix(seq, offset).is_multiple_of(SAMPLE_ONE_IN)
}

// ── the hour's shapes ───────────────────────────────────────────────────────

/// Who a sampled miss or eviction is named by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum By {
    /// A statement shape's digest.
    Shape(u64),
    /// No statement: a build, a compaction, a replica's apply.
    None,
    /// The memory reclaim's cut.
    Reclaim,
}

impl By {
    fn shape(digest: u64) -> By {
        if digest == 0 { By::None } else { By::Shape(digest) }
    }
}

/// The most shapes an hour's table counts; past it, a new shape's counts go
/// to `other`. A stated bound: 16 bytes a shape, so at most 64 KiB a table
/// and 128 KiB for the hour's two.
pub const SHAPES_PER_HOUR: usize = 4096;

/// How many shapes the hourly line names, each way.
pub const SHAPES_NAMED: usize = 10;

/// An hour's counts by shape, exact up to [`SHAPES_PER_HOUR`] shapes.
struct Tally {
    /// By digest, in digest order.
    by_shape: Vec<(u64, u64)>,
    other: u64,
    none: u64,
    reclaim: u64,
}

impl Tally {
    const fn new() -> Tally {
        Tally {
            by_shape: Vec::new(),
            other: 0,
            none: 0,
            reclaim: 0,
        }
    }

    fn add(&mut self, by: By) {
        match by {
            By::Shape(d) => match self.by_shape.binary_search_by_key(&d, |e| e.0) {
                Ok(i) => self.by_shape[i].1 += 1,
                Err(i) if self.by_shape.len() < SHAPES_PER_HOUR => self.by_shape.insert(i, (d, 1)),
                Err(_) => self.other += 1,
            },
            By::None => self.none += 1,
            By::Reclaim => self.reclaim += 1,
        }
    }

    /// The ten most counted shapes, most first (the smaller digest first
    /// among equals), and the rest summed into `other`.
    fn top(&self) -> (Vec<(u64, u64)>, u64) {
        let mut all = self.by_shape.clone();
        all.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let rest: u64 = all.iter().skip(SHAPES_NAMED).map(|(_, n)| n).sum();
        all.truncate(SHAPES_NAMED);
        (all, rest + self.other)
    }
}

struct Hour {
    misses: Tally,
    evictions: Tally,
}

/// What an hour's sample says, for the server's hourly line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HourReport {
    /// The shapes that missed the most sampled blocks, most first, by digest.
    pub misses_top: Vec<(u64, u64)>,
    /// Sampled misses of every other shape.
    pub misses_other: u64,
    /// Sampled misses on a thread running no statement.
    pub misses_none: u64,
    /// The shapes whose admissions evicted the most sampled blocks.
    pub evictions_top: Vec<(u64, u64)>,
    /// Sampled evictions by every other shape.
    pub evictions_other: u64,
    /// Sampled evictions on a thread running no statement.
    pub evictions_none: u64,
    /// Sampled evictions by the memory reclaim's cuts.
    pub evictions_reclaim: u64,
    /// Distinct blocks missed over the hour, estimated.
    pub distinct_missed: u64,
}

impl HourReport {
    /// The hourly line: digests, counts and fixed words only, never a
    /// statement's text.
    #[must_use]
    pub fn line(&self) -> String {
        use std::fmt::Write as _;
        let mut out = format!("block misses by shape (1 in {SAMPLE_ONE_IN} sampled):");
        for (d, n) in &self.misses_top {
            let _ = write!(out, " {d:016x} {n},");
        }
        let _ = write!(out, " other {}, none {}; evictions by shape:", self.misses_other, self.misses_none);
        for (d, n) in &self.evictions_top {
            let _ = write!(out, " {d:016x} {n},");
        }
        let _ = write!(
            out,
            " reclaim {}, other {}, none {}; distinct blocks missed in the hour {}",
            self.evictions_reclaim, self.evictions_other, self.evictions_none, self.distinct_missed
        );
        out
    }
}

/// The HyperLogLog's register bits: 2^12 registers, 4 KiB, about 1.6% error.
const HLL_BITS: u32 = 12;
const HLL_REGISTERS: usize = 1 << HLL_BITS;

// ── the record ──────────────────────────────────────────────────────────────

/// One block cache's sampled record of its evicted blocks, and its series.
pub struct BlockReturns {
    enabled: AtomicBool,
    /// The clock the record reads, in milliseconds; none reads as 0.
    clock: OnceLock<fn() -> u64>,
    /// The blocks of the segments open against the cache: the record's bound
    /// is derived from it.
    store_blocks: AtomicU64,
    record: [Mutex<RecordShard>; RECORD_SHARDS],
    /// Sampled returns, by read, by cause, by time away.
    returns: [[[AtomicU64; 5]; RETURN_CAUSES]; 2],
    forgotten: AtomicU64,
    misses_sampled: [AtomicU64; KIND_SERIES],
    evictions_sampled: [[AtomicU64; 4]; KIND_SERIES],
    distinct_last_hour: AtomicU64,
    hour: Mutex<Hour>,
    hll: [AtomicU8; HLL_REGISTERS],
}

impl Default for BlockReturns {
    fn default() -> Self {
        Self::new()
    }
}

/// The record's series as read at one moment, to be summed over caches and
/// exported.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReturnsSnapshot {
    /// Sampled returns, by read ([`READS`]), cause (the first
    /// [`RETURN_CAUSES`] of [`EVICTED_BY`]) and time away ([`WITHIN`]).
    pub returns: [[[u64; 5]; RETURN_CAUSES]; 2],
    /// Entries the record's bound pushed out before they returned.
    pub forgotten: u64,
    /// Sampled misses, by kind (the kinds' series, `other` last).
    pub misses_sampled: Vec<u64>,
    /// Sampled evictions, by kind and cause ([`EVICTED_BY`]).
    pub evictions_sampled: Vec<[u64; 4]>,
    /// Block-cache hits of point reads: the cache's own count, kept in each
    /// shard under the lock a hit holds and summed by
    /// [`crate::paged::BlockCache::returns_snapshot`]; none in the record's
    /// own [`BlockReturns::snapshot`].
    pub hits: u64,
    /// Distinct blocks missed in the last whole hour.
    pub distinct_last_hour: u64,
    /// Sampled blocks away from the cache now, held by the record.
    pub away: u64,
}

impl ReturnsSnapshot {
    /// Add `other`'s series to these.
    pub fn add(&mut self, other: &ReturnsSnapshot) {
        for (r, o) in self.returns.iter_mut().flatten().flatten().zip(other.returns.iter().flatten().flatten()) {
            *r += o;
        }
        self.forgotten += other.forgotten;
        self.misses_sampled.resize(KIND_SERIES, 0);
        for (m, o) in self.misses_sampled.iter_mut().zip(&other.misses_sampled) {
            *m += o;
        }
        self.evictions_sampled.resize(KIND_SERIES, [0; 4]);
        for (e, o) in self.evictions_sampled.iter_mut().zip(&other.evictions_sampled) {
            for (a, b) in e.iter_mut().zip(o) {
                *a += b;
            }
        }
        self.hits += other.hits;
        self.distinct_last_hour += other.distinct_last_hour;
        self.away += other.away;
    }
}

impl BlockReturns {
    /// An empty record, measuring.
    #[must_use]
    pub const fn new() -> BlockReturns {
        BlockReturns {
            enabled: AtomicBool::new(true),
            clock: OnceLock::new(),
            store_blocks: AtomicU64::new(0),
            record: [const { Mutex::new(RecordShard::new()) }; RECORD_SHARDS],
            returns: [const { [const { [const { AtomicU64::new(0) }; 5] }; RETURN_CAUSES] }; 2],
            forgotten: AtomicU64::new(0),
            misses_sampled: [const { AtomicU64::new(0) }; KIND_SERIES],
            evictions_sampled: [const { [const { AtomicU64::new(0) }; 4] }; KIND_SERIES],
            distinct_last_hour: AtomicU64::new(0),
            hour: Mutex::new(Hour {
                misses: Tally::new(),
                evictions: Tally::new(),
            }),
            hll: [const { AtomicU8::new(0) }; HLL_REGISTERS],
        }
    }

    /// Turn the measurement on or off (`--no-block-returns` turns it off).
    /// Off, no series moves and nothing is recorded; what was recorded is
    /// let go of.
    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Relaxed);
        if !on {
            for shard in &self.record {
                let mut s = shard.lock().unwrap_or_else(|e| e.into_inner());
                s.away.clear();
                s.order.clear();
            }
        }
    }

    /// Whether the measurement runs.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.enabled.load(Relaxed)
    }

    /// Give the record its clock, in milliseconds: the server's. The first
    /// given is kept. Only differences of it are read.
    pub fn set_clock(&self, clock: fn() -> u64) {
        let _ = self.clock.set(clock);
    }

    fn now_ms(&self) -> u64 {
        self.clock.get().map_or(0, |c| c())
    }

    /// The store's blocks, as the cache counts its open segments'.
    pub(crate) fn set_store_blocks(&self, blocks: u64) {
        self.store_blocks.store(blocks, Relaxed);
    }

    /// The most entries a record shard keeps: the store's blocks over the
    /// sample, spread over the shards, so that every sampled block of the
    /// store can be away at once and none forgotten for want of room.
    fn shard_bound(&self) -> usize {
        let blocks = usize::try_from(self.store_blocks.load(Relaxed)).unwrap_or(usize::MAX);
        (blocks / SAMPLE_ONE_IN as usize / RECORD_SHARDS + 1).max(RECORD_SHARD_MIN)
    }

    fn shard(&self, m: u64) -> &Mutex<RecordShard> {
        &self.record[((m >> 32) as usize) % RECORD_SHARDS]
    }

    /// A block left the cache, for `cause`; `kind` gives its first key's
    /// place among the kinds' series, read only for a sampled block. A cut
    /// is the memory reclaim's; an admission's eviction is named by the
    /// shape this thread reads for. A block gone with its segment is counted
    /// and not recorded: it cannot return.
    pub(crate) fn evicted(&self, seq: u64, offset: u64, cause: Cause, kind: impl FnOnce() -> usize) {
        if !self.enabled() {
            return;
        }
        let m = mix(seq, offset);
        if !m.is_multiple_of(SAMPLE_ONE_IN) {
            return;
        }
        self.evictions_sampled[kind().min(KIND_OTHER)][cause as usize].fetch_add(1, Relaxed);
        let by = match cause {
            Cause::Segment => return,
            Cause::Cut => By::Reclaim,
            Cause::Probation | Cause::Main => By::shape(reading_shape()),
        };
        self.hour.lock().unwrap_or_else(|e| e.into_inner()).evictions.add(by);
        let bound = self.shard_bound();
        let at_ms = self.now_ms();
        let mut s = self.shard(m).lock().unwrap_or_else(|e| e.into_inner());
        let stamp = s.next_stamp;
        s.next_stamp += 1;
        s.away.insert((seq, offset), Away { at_ms, cause, stamp });
        s.order.push_back(((seq, offset), stamp));
        while s.away.len() > bound || s.order.len() > 2 * bound {
            let Some((key, stamp)) = s.order.pop_front() else {
                break;
            };
            if s.away.get(&key).is_some_and(|a| a.stamp == stamp) {
                s.away.remove(&key);
                self.forgotten.fetch_add(1, Relaxed);
            }
        }
    }

    /// A `read` of the block at `(seq, offset)` missed the cache; `kind`
    /// gives its first key's place among the kinds' series, read only for a
    /// sampled block. Every miss feeds the hour's distinct count; a sampled
    /// one is named by kind and shape, and counted as a return if the record
    /// holds it.
    pub(crate) fn missed(&self, seq: u64, offset: u64, read: Read, kind: impl FnOnce() -> usize) {
        if !self.enabled() {
            return;
        }
        let m = mix(seq, offset);
        self.hll_add(m);
        if !m.is_multiple_of(SAMPLE_ONE_IN) {
            return;
        }
        self.misses_sampled[kind().min(KIND_OTHER)].fetch_add(1, Relaxed);
        self.hour.lock().unwrap_or_else(|e| e.into_inner()).misses.add(By::shape(reading_shape()));
        let away = self.shard(m).lock().unwrap_or_else(|e| e.into_inner()).away.remove(&(seq, offset));
        if let Some(a) = away {
            let within = bucket(self.now_ms().saturating_sub(a.at_ms));
            self.returns[read as usize][a.cause as usize][within].fetch_add(1, Relaxed);
        }
    }

    /// Segment `seq` closed for the last time: its blocks the record holds
    /// leave it with no return.
    pub(crate) fn segment_gone(&self, seq: u64) {
        for shard in &self.record {
            let mut s = shard.lock().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<(u64, u64)> = s.away.range((seq, 0)..=(seq, u64::MAX)).map(|(k, _)| *k).collect();
            for k in keys {
                s.away.remove(&k);
            }
        }
    }

    /// The sampled blocks the record holds now, away from the cache.
    #[must_use]
    pub fn away_now(&self) -> usize {
        self.record
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).away.len())
            .sum()
    }

    /// The record's series now.
    #[must_use]
    pub fn snapshot(&self) -> ReturnsSnapshot {
        let mut returns = [[[0u64; 5]; RETURN_CAUSES]; 2];
        for (r, c) in returns.iter_mut().flatten().flatten().zip(self.returns.iter().flatten().flatten()) {
            *r = c.load(Relaxed);
        }
        ReturnsSnapshot {
            returns,
            forgotten: self.forgotten.load(Relaxed),
            misses_sampled: self.misses_sampled.iter().map(|c| c.load(Relaxed)).collect(),
            evictions_sampled: self
                .evictions_sampled
                .iter()
                .map(|row| std::array::from_fn(|i| row[i].load(Relaxed)))
                .collect(),
            hits: 0,
            distinct_last_hour: self.distinct_last_hour.load(Relaxed),
            away: self.away_now() as u64,
        }
    }

    /// Close the hour: its report, with the distinct blocks it missed, and a
    /// fresh hour begun.
    pub fn hour_turned(&self) -> HourReport {
        let (misses, evictions) = {
            let mut h = self.hour.lock().unwrap_or_else(|e| e.into_inner());
            (
                std::mem::replace(&mut h.misses, Tally::new()),
                std::mem::replace(&mut h.evictions, Tally::new()),
            )
        };
        let distinct = self.hll_take();
        self.distinct_last_hour.store(distinct, Relaxed);
        let (misses_top, misses_other) = misses.top();
        let (evictions_top, evictions_other) = evictions.top();
        HourReport {
            misses_top,
            misses_other,
            misses_none: misses.none,
            evictions_top,
            evictions_other,
            evictions_none: evictions.none,
            evictions_reclaim: evictions.reclaim,
            distinct_missed: distinct,
        }
    }

    fn hll_add(&self, m: u64) {
        let register = (m >> (64 - HLL_BITS)) as usize;
        // The rest of the bits, with a bit set past them so the rank is bounded.
        let rest = (m << HLL_BITS) | (1 << (HLL_BITS - 1));
        let rank = u8::try_from(rest.leading_zeros() + 1).unwrap_or(u8::MAX);
        self.hll[register].fetch_max(rank, Relaxed);
    }

    /// The registers' estimate of the distinct keys added since the last
    /// take, and the registers cleared.
    fn hll_take(&self) -> u64 {
        let m = HLL_REGISTERS as f64;
        let mut sum = 0.0f64;
        let mut zeros = 0usize;
        for r in &self.hll {
            let rank = r.swap(0, Relaxed);
            if rank == 0 {
                zeros += 1;
            }
            sum += (-f64::from(rank)).exp2();
        }
        let alpha = 0.7213 / (1.0 + 1.079 / m);
        let raw = alpha * m * m / sum;
        let estimate = if raw <= 2.5 * m && zeros > 0 {
            m * (m / zeros as f64).ln()
        } else {
            raw
        };
        estimate.round() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first `n` sampled keys of segment `seq`.
    fn sampled_keys(seq: u64, n: usize) -> Vec<(u64, u64)> {
        (0..).map(|o| (seq, o * 4096)).filter(|(s, o)| sampled(*s, *o)).take(n).collect()
    }

    fn returns(r: &BlockReturns, read: Read, cause: Cause, within: usize) -> u64 {
        r.snapshot().returns[read as usize][cause as usize][within]
    }

    fn all_returns(r: &BlockReturns) -> u64 {
        r.snapshot().returns.iter().flatten().flatten().sum()
    }

    /// A clock a test moves by hand: each test that reads time has its own.
    macro_rules! hand_clock {
        ($now:ident, $read:ident) => {
            static $now: AtomicU64 = AtomicU64::new(0);
            fn $read() -> u64 {
                $now.load(Relaxed)
            }
        };
    }

    #[test]
    fn a_return_counts_under_what_evicted_it_how_it_was_read_and_its_time_away() {
        hand_clock!(NOW, now);
        let r = BlockReturns::new();
        r.set_clock(now);
        let keys = sampled_keys(7, 3);
        NOW.store(1_000, Relaxed);
        r.evicted(keys[0].0, keys[0].1, Cause::Cut, || 0);
        r.evicted(keys[1].0, keys[1].1, Cause::Probation, || 0);
        r.evicted(keys[2].0, keys[2].1, Cause::Main, || 0);
        NOW.store(1_000 + 30_000, Relaxed);
        r.missed(keys[0].0, keys[0].1, Read::Point, || 0);
        NOW.store(1_000 + 2 * 3_600_000, Relaxed);
        r.missed(keys[1].0, keys[1].1, Read::Scan, || 0);
        NOW.store(1_000 + 7 * 3_600_000, Relaxed);
        r.missed(keys[2].0, keys[2].1, Read::Point, || 0);
        assert_eq!(returns(&r, Read::Point, Cause::Cut, 0), 1, "under a minute");
        assert_eq!(returns(&r, Read::Scan, Cause::Probation, 3), 1, "under six hours, by a scan");
        assert_eq!(returns(&r, Read::Point, Cause::Main, 4), 1, "later");
        assert_eq!(all_returns(&r), 3);
        // A second miss is no second return: the entry went with the first.
        r.missed(keys[0].0, keys[0].1, Read::Point, || 0);
        assert_eq!(all_returns(&r), 3);
        assert_eq!(r.away_now(), 0);
    }

    #[test]
    fn the_bucket_edges_fall_in_the_longer_bucket() {
        assert_eq!(bucket(0), 0);
        assert_eq!(bucket(59_999), 0);
        assert_eq!(bucket(60_000), 1);
        assert_eq!(bucket(599_999), 1);
        assert_eq!(bucket(600_000), 2);
        assert_eq!(bucket(3_599_999), 2);
        assert_eq!(bucket(3_600_000), 3);
        assert_eq!(bucket(21_599_999), 3);
        assert_eq!(bucket(21_600_000), 4);
    }

    #[test]
    fn an_unsampled_block_is_never_recorded_and_the_sample_is_the_same_every_run() {
        let r = BlockReturns::new();
        let all: Vec<(u64, u64)> = (0..64 * 200).map(|o| (3, o)).collect();
        let picked: Vec<&(u64, u64)> = all.iter().filter(|(s, o)| sampled(*s, *o)).collect();
        // About one in 64: 200 expected.
        assert!((120..=280).contains(&picked.len()), "{} sampled", picked.len());
        let again: Vec<&(u64, u64)> = all.iter().filter(|(s, o)| sampled(*s, *o)).collect();
        assert_eq!(picked, again);
        // Both words count: the same offsets of another segment are another sample.
        let other: Vec<u64> = (0..64 * 200).filter(|o| sampled(4, *o)).collect();
        assert_ne!(picked.iter().map(|k| k.1).collect::<Vec<_>>(), other);
        let unsampled = all.iter().find(|(s, o)| !sampled(*s, *o)).expect("one");
        r.evicted(unsampled.0, unsampled.1, Cause::Main, || panic!("an unsampled block's kind is never read"));
        assert_eq!(r.away_now(), 0);
        r.missed(unsampled.0, unsampled.1, Read::Point, || panic!("an unsampled block's kind is never read"));
        assert_eq!(r.snapshot().misses_sampled.iter().sum::<u64>(), 0);
    }

    #[test]
    fn the_record_keeps_its_bound_and_counts_what_it_forgets() {
        // A store of few blocks: the least bound, per shard.
        let r = BlockReturns::new();
        let keys = sampled_keys(11, RECORD_SHARDS * RECORD_SHARD_MIN * 3);
        for (s, o) in &keys {
            r.evicted(*s, *o, Cause::Probation, || 0);
        }
        assert!(r.away_now() <= RECORD_SHARDS * RECORD_SHARD_MIN, "{} kept", r.away_now());
        assert_eq!(
            r.snapshot().forgotten as usize + r.away_now(),
            keys.len(),
            "every entry is kept or counted forgotten"
        );
        // A store the bound is derived from: every sampled block of it can be away.
        let r = BlockReturns::new();
        r.set_store_blocks(64 * RECORD_SHARDS as u64 * 1_000);
        let keys = sampled_keys(12, RECORD_SHARDS * 500);
        for (s, o) in &keys {
            r.evicted(*s, *o, Cause::Probation, || 0);
        }
        assert_eq!(r.snapshot().forgotten, 0);
        assert_eq!(r.away_now(), keys.len());
    }

    #[test]
    fn a_block_evicted_again_is_timed_from_its_latest_eviction() {
        hand_clock!(NOW, now);
        let r = BlockReturns::new();
        r.set_clock(now);
        let k = sampled_keys(13, 1)[0];
        r.evicted(k.0, k.1, Cause::Probation, || 0);
        r.missed(k.0, k.1, Read::Point, || 0);
        NOW.store(10 * 60_000, Relaxed);
        r.evicted(k.0, k.1, Cause::Cut, || 0);
        NOW.store(10 * 60_000 + 1_000, Relaxed);
        r.missed(k.0, k.1, Read::Point, || 0);
        assert_eq!(returns(&r, Read::Point, Cause::Probation, 0), 1);
        assert_eq!(returns(&r, Read::Point, Cause::Cut, 0), 1, "timed from its latest eviction");
    }

    #[test]
    fn a_closed_segments_blocks_are_counted_and_never_returns() {
        let r = BlockReturns::new();
        let keys = sampled_keys(21, 4);
        for (s, o) in &keys[..2] {
            r.evicted(*s, *o, Cause::Main, || 0);
        }
        for (s, o) in &keys[2..] {
            r.evicted(*s, *o, Cause::Segment, || 4);
        }
        assert_eq!(r.away_now(), 2, "a block gone with its segment is not recorded");
        r.segment_gone(21);
        assert_eq!(r.away_now(), 0);
        for (s, o) in &keys {
            r.missed(*s, *o, Read::Point, || 0);
        }
        assert_eq!(all_returns(&r), 0);
        assert_eq!(r.snapshot().evictions_sampled[4][Cause::Segment as usize], 2);
    }

    #[test]
    fn the_kinds_are_the_named_ones_and_any_other_byte_is_other() {
        let mut key = vec![0u8; engram_key::PREFIX_LEN];
        key[8] = Kind::INDEX_ENTRY.byte();
        assert_eq!(kind_label(kind_of_first_key(&key)), "index_entry");
        key[8] = 0x7F;
        assert_eq!(kind_of_first_key(&key), KIND_OTHER);
        assert_eq!(kind_label(KIND_OTHER), "other");
        assert_eq!(kind_of_first_key(&key[..9]), KIND_OTHER, "a key too short for a prefix");
        // No two kinds share a byte or a label.
        let mut bytes: Vec<u8> = KINDS.iter().map(|(k, _)| k.byte()).collect();
        bytes.sort_unstable();
        bytes.dedup();
        assert_eq!(bytes.len(), KINDS.len());
        let mut labels: Vec<&str> = KINDS.iter().map(|(_, l)| *l).collect();
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(labels.len(), KINDS.len());
    }

    #[test]
    fn every_named_kind_of_key_has_its_label() {
        // The kinds engram-key names, read from its source: a kind added there
        // and not here would be counted as `other`.
        let source = include_str!("../../engram-key/src/kind.rs");
        let named: Vec<&str> = source
            .lines()
            .filter_map(|l| l.trim().strip_prefix("pub const "))
            .filter(|l| l.contains(": Kind = Kind("))
            .filter_map(|l| l.split(':').next())
            .collect();
        assert_eq!(named.len(), KINDS.len(), "kinds named in engram-key: {named:?}");
        for name in named {
            let label = name.to_ascii_lowercase();
            assert!(KINDS.iter().any(|(_, l)| *l == label), "{name} has no label");
        }
    }

    #[test]
    fn a_guard_gives_back_the_shape_on_a_return_and_on_an_unwind() {
        assert_eq!(reading_shape(), 0);
        {
            let _g = reads_for_shape(0xabc);
            assert_eq!(reading_shape(), 0xabc);
            {
                let _inner = reads_for_shape(0xdef);
                assert_eq!(reading_shape(), 0xdef);
            }
            assert_eq!(reading_shape(), 0xabc, "a nested guard gives back the outer shape");
        }
        assert_eq!(reading_shape(), 0);
        let unwound = std::panic::catch_unwind(|| {
            let _g = reads_for_shape(0x123);
            panic!("the statement failed");
        });
        assert!(unwound.is_err());
        assert_eq!(reading_shape(), 0, "an unwind clears the shape");
    }

    #[test]
    fn a_statement_that_panics_leaves_its_thread_naming_the_next_by_its_own_shape() {
        let r = BlockReturns::new();
        let keys = sampled_keys(23, 3);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = reads_for_shape(0xdead);
            r.missed(keys[0].0, keys[0].1, Read::Point, || 0);
            panic!("the statement failed");
        }));
        assert!(unwound.is_err());
        {
            let _g = reads_for_shape(0xbeef);
            r.missed(keys[1].0, keys[1].1, Read::Point, || 0);
        }
        r.missed(keys[2].0, keys[2].1, Read::Point, || 0);
        let h = r.hour_turned();
        assert_eq!(h.misses_top, vec![(0xbeef, 1), (0xdead, 1)]);
        assert_eq!(h.misses_none, 1, "a miss with no statement is `none`");
    }

    #[test]
    fn the_hour_names_shapes_by_digest_and_the_reclaim_and_holds_no_text() {
        let r = BlockReturns::new();
        let keys = sampled_keys(31, 40);
        {
            let _g = reads_for_shape(0x00c0_ffee_0000_0001);
            for (s, o) in &keys[..30] {
                r.missed(*s, *o, Read::Point, || 0);
                r.evicted(*s, *o, Cause::Probation, || 0);
            }
        }
        {
            let _g = reads_for_shape(0x00c0_ffee_0000_0002);
            for (s, o) in &keys[30..35] {
                r.missed(*s, *o, Read::Point, || 0);
            }
        }
        for (s, o) in &keys[35..] {
            r.missed(*s, *o, Read::Point, || 0);
            r.evicted(*s, *o, Cause::Cut, || 0);
        }
        let h = r.hour_turned();
        assert_eq!(h.misses_top, vec![(0x00c0_ffee_0000_0001, 30), (0x00c0_ffee_0000_0002, 5)]);
        assert_eq!(h.misses_none, 5);
        assert_eq!(h.evictions_top, vec![(0x00c0_ffee_0000_0001, 30)]);
        assert_eq!(h.evictions_reclaim, 5);
        let line = h.line();
        assert!(line.contains("00c0ffee00000001 30"), "{line}");
        assert!(line.contains("reclaim 5"), "{line}");
        // Only digests, counts and the fixed words: no other word.
        let words: Vec<&str> = line
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty() && !w.chars().all(|c| c.is_ascii_hexdigit()))
            .collect();
        for w in words {
            assert!(
                [
                    "block", "misses", "by", "shape", "in", "sampled", "other", "none", "evictions", "reclaim",
                    "distinct", "blocks", "missed", "the", "hour"
                ]
                .contains(&w),
                "{w} in {line}"
            );
        }
        // The next hour starts empty.
        let h = r.hour_turned();
        assert!(h.misses_top.is_empty() && h.misses_none == 0 && h.evictions_reclaim == 0);
    }

    #[test]
    fn the_hours_table_is_bounded_and_the_rest_is_other() {
        let mut t = Tally::new();
        for d in 1..=(SHAPES_PER_HOUR as u64 + 100) {
            t.add(By::Shape(d));
            t.add(By::Shape(d));
        }
        assert_eq!(t.by_shape.len(), SHAPES_PER_HOUR);
        assert_eq!(t.other, 200, "the shapes past the bound");
        let (top, rest) = t.top();
        assert_eq!(top.len(), SHAPES_NAMED);
        assert_eq!(top[0], (1, 2), "the smaller digest first among equals");
        assert_eq!(rest, 2 * (SHAPES_PER_HOUR - SHAPES_NAMED) as u64 + 200);
    }

    #[test]
    fn the_hours_distinct_count_is_within_its_error() {
        let r = BlockReturns::new();
        for o in 0..100_000u64 {
            r.missed(5, o * 4096, Read::Point, || 0);
            r.missed(5, o * 4096, Read::Point, || 0); // a block missed twice is one block
        }
        let h = r.hour_turned();
        let err = (h.distinct_missed as f64 - 100_000.0).abs() / 100_000.0;
        assert!(err < 0.05, "estimated {} of 100,000", h.distinct_missed);
        assert_eq!(r.snapshot().distinct_last_hour, h.distinct_missed);
        assert_eq!(r.hour_turned().distinct_missed, 0, "the registers start the next hour clear");
    }

    #[test]
    fn turned_off_nothing_moves_and_nothing_is_recorded() {
        let r = BlockReturns::new();
        let k = sampled_keys(41, 2);
        r.evicted(k[0].0, k[0].1, Cause::Main, || 0);
        assert_eq!(r.away_now(), 1);
        r.set_enabled(false);
        assert_eq!(r.away_now(), 0, "what was recorded is let go of");
        r.evicted(k[1].0, k[1].1, Cause::Cut, || 0);
        r.missed(k[1].0, k[1].1, Read::Point, || 0);
        r.set_enabled(true);
        let s = r.snapshot();
        assert_eq!(s.away, 0);
        assert_eq!(s.misses_sampled.iter().sum::<u64>(), 0);
        assert_eq!(s.evictions_sampled.iter().flatten().sum::<u64>(), 1, "only the eviction before");
        assert_eq!(r.hour_turned().distinct_missed, 0);
    }

    #[test]
    fn snapshots_add_up() {
        let (a, b) = (BlockReturns::new(), BlockReturns::new());
        let k = sampled_keys(51, 2);
        a.evicted(k[0].0, k[0].1, Cause::Cut, || 2);
        a.missed(k[0].0, k[0].1, Read::Point, || 2);
        b.evicted(k[1].0, k[1].1, Cause::Cut, || 2);
        b.missed(k[1].0, k[1].1, Read::Point, || 2);
        let mut sum = ReturnsSnapshot::default();
        sum.add(&ReturnsSnapshot { hits: 1, ..a.snapshot() });
        sum.add(&b.snapshot());
        assert_eq!(sum.returns[0][0][0], 2);
        assert_eq!(sum.misses_sampled[2], 2);
        assert_eq!(sum.evictions_sampled[2][0], 2);
        assert_eq!(sum.hits, 1);
    }
}
