//! Track B milestone M1 — the block cache and the `paged` segment reader.
//!
//! A [`PagedSegment`] keeps only the small resident anchors of an on-disk
//! segment — its footer and its sparse first-key index — and resolves each
//! data block **on demand**: a point get locates the one covering block by a
//! binary search over first keys, fetches it (cache hit, or `pread` + BLAKE3
//! verify + decode on a miss), and reads the key out of it. A bounded
//! [`BlockCache`] keyed `(seq, block_offset)` holds decoded blocks under a byte
//! budget, so a graph larger than the cache answers every query with bounded
//! memory — the property `paged` mode exists for.
//!
//! # What it preserves
//!
//! `PagedSegment::get_at` returns the SAME `Version` a resident
//! [`Segment`](crate::segment) would (M1's differential gate). The block is the
//! read/verify unit: a corrupt block fails BLAKE3 at the exact `pread` that
//! needs it — never a silent wrong answer. Eviction is drop-the-frame (sealed
//! blocks are clean, never dirty), so there is no writeback stall.
//!
//! The cache uses `Arc`-pinned file handles (design fork (a)) and **S3-FIFO
//! scan-resistant admission** (M2): a small probation queue in front of a main
//! queue, so a one-shot scan cannot evict the hot working set, and a ghost
//! queue of the keys probation let go, so a block read again later is kept. Async readahead
//! and the CSR/Gorder adjacency reorder at seal are the remaining M2 items.

// M1.0: the block cache + paged reader are complete and gated by this module's
// differential tests, but not yet CALLED from non-test `Store` code — that
// wiring (a `StorageMode::Paged` that resolves sealed segments through here) is
// M1.1. Remove this allow when the Store dispatches to `PagedSegment`.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use engram_observe::counted;

use crate::block_returns::{BlockReturns, Cause, Read, ReturnsSnapshot};
use crate::sst::{self, BlockHandle, SegmentFooter, SstError};
use crate::{LogicalKey, Version};

/// A data block as the cache holds it, its entries in key order read in place
/// ([`sst::FlatBlock`], ledger L-2391), shared out of the cache.
pub(crate) type Block = Arc<sst::FlatBlock>;

/// Opening a `paged` segment failed — the OS read, or the format/verification.
#[derive(Debug)]
pub enum OpenError {
    /// The segment file could not be opened or read.
    Io(std::io::Error),
    /// The footer or index did not parse / verify.
    Format(SstError),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Io(e) => write!(f, "paged segment I/O: {e}"),
            OpenError::Format(e) => write!(f, "paged segment: {e}"),
        }
    }
}
impl std::error::Error for OpenError {}

// ── the block cache ─────────────────────────────────────────────────────────

struct CacheSlot {
    block: Block,
    size: usize,
    /// Touched by a `get` since it was (re)admitted — the second-chance bit.
    hit: bool,
    /// In the MAIN queue (true) or the small probation queue (false).
    in_main: bool,
}

struct Shard {
    /// `BTreeMap` (not `HashMap`) to satisfy the store's determinism lint — the
    /// cache is never iterated in a trace-affecting way, but the type ban is
    /// blanket; ordered lookup over a bounded map is cheap.
    map: BTreeMap<(u64, u64), CacheSlot>,
    /// The SMALL probation queue: every newly-fetched block enters here, except
    /// one whose key `ghost` remembers. A block evicted from `small` WITHOUT
    /// a hit is dropped (a scan block dies here) and its key remembered; a
    /// block that WAS hit is promoted to `main`. Kept to ~10% of the budget.
    small: VecDeque<(u64, u64)>,
    /// The MAIN queue: the durable working set. Evicted with a second chance
    /// (a hit block rotates to the back; an un-hit block is dropped).
    main: VecDeque<(u64, u64)>,
    /// The GHOST queue: the keys of blocks evicted from `small` unread, oldest
    /// first, as many as the shard holds blocks (S3-FIFO's ghost, ledger
    /// L-2173). A block fetched again while its key is here was read twice at
    /// a distance longer than probation holds a block, and goes straight to
    /// `main`. Without it a point lookup's block, read again a while later,
    /// re-entered probation each time and died there unread: 400 lookups
    /// repeated missed 343 times a pass, while blocks a walk had promoted held
    /// `main`. Entries a re-admission took out stay in the queue until they
    /// age out of it, and are skipped (`ghost_keys` is the truth).
    ghost: VecDeque<(u64, u64)>,
    /// The keys in `ghost` still remembered.
    ghost_keys: BTreeSet<(u64, u64)>,
    /// The block this shard last served or admitted. A read of it again, next,
    /// is the same reference (ledger L-2173): a walk reads a block's records
    /// in a row, one read each, and counted as re-references they promoted
    /// every block a label walk or an index build crossed into `main`, over
    /// the working set (200,000 records read one by one touched their 2,000
    /// blocks 198,000 times and flushed every hot lookup's block).
    last: Option<(u64, u64)>,
    small_bytes: usize,
    main_bytes: usize,
    /// The bytes each segment's blocks hold in this shard, and how many of
    /// its blocks they are, by the segment's sequence: what
    /// [`BlockCache::room_to_fill_bytes`] sets against what the segments
    /// still open could fault in. At a segment's last close its blocks leave
    /// this map, the queues and the byte counts of every shard
    /// (`BlockCache::segment_closed`), and its entry here with them.
    by_seq: BTreeMap<u64, (usize, u64)>,
    /// Point reads' hits in this shard while the block record is on (ledger
    /// L-2503), counted under the shard's lock the hit already holds, so a
    /// hit adds no word the readers of every shard pass between them.
    hits: u64,
}

impl Shard {
    /// A block of segment `seq` holding `bytes` came to be held here.
    fn held_more(&mut self, seq: u64, bytes: usize) {
        let held = self.by_seq.entry(seq).or_default();
        held.0 += bytes;
        held.1 += 1;
    }

    /// A block of segment `seq` holding `bytes` is held here no more.
    fn held_less(&mut self, seq: u64, bytes: usize) {
        if let Some(held) = self.by_seq.get_mut(&seq) {
            held.0 = held.0.saturating_sub(bytes);
            held.1 = held.1.saturating_sub(1);
            if held.1 == 0 {
                self.by_seq.remove(&seq);
            }
        }
    }

    /// A block of segment `seq` held here now holds `new` bytes, not `old`.
    fn held_resized(&mut self, seq: u64, old: usize, new: usize) {
        if let Some(held) = self.by_seq.get_mut(&seq) {
            held.0 = held.0.saturating_sub(old).saturating_add(new);
        }
    }

    /// Remember `key`, a block probation let go unread, in the ghost queue,
    /// forgetting the oldest past as many keys as the shard holds blocks (at
    /// least [`GHOST_MIN`]): a block read again further apart than that is no
    /// more the working set than a scan's.
    fn remember(&mut self, key: (u64, u64)) {
        if self.ghost_keys.insert(key) {
            self.ghost.push_back(key);
        }
        let bound = self.map.len().max(GHOST_MIN);
        while self.ghost_keys.len() > bound || self.ghost.len() > 2 * bound {
            let Some(old) = self.ghost.pop_front() else {
                break;
            };
            self.ghost_keys.remove(&old);
        }
    }
}

/// The fewest keys a shard's ghost queue remembers, for a shard that holds few
/// blocks yet.
const GHOST_MIN: usize = 64;

/// A bounded, sharded block cache keyed `(segment seq, block offset)`.
/// **S3-FIFO** admission (Yang et al., SOSP'23): a small probation FIFO in
/// front of a main FIFO makes it SCAN-RESISTANT — a one-shot scan fills only the
/// small queue and its blocks are evicted from there without ever displacing the
/// hot working set in `main`. Blocks re-referenced while in the small queue are
/// promoted; a block fetched again while the ghost queue remembers its key goes
/// to `main` directly; a read of the block a shard last served is not a second
/// reference; the main queue evicts with a CLOCK-style second chance.
pub struct BlockCache {
    shards: Vec<Mutex<Shard>>,
    /// Total per-shard byte budget.
    per_shard_budget: usize,
    /// The bytes the cache is held to now, across every shard: its budget,
    /// unless the server's memory reclaim lowered it under memory pressure
    /// ([`BlockCache::set_target_bytes`]). Never below `floor` nor above the
    /// budget.
    target: AtomicUsize,
    /// Held by [`BlockCache::set_target_bytes`] from its read of what the
    /// cache holds, before it stores the target, to the end of its loop over
    /// the shards. A reclaim step's cut on the maintenance thread and a
    /// build's on a statement's are serialized by nothing else. A cut counts
    /// the cache's fall across its own window, so one that overlapped another
    /// would count the other's evictions as its own while the other counted
    /// them too (ledger L-2423). A raise takes it as well.
    cut: Mutex<()>,
    /// The least a lowered target may be: a quarter of the budget, or
    /// 64 MiB, whichever is more, and never more than the budget.
    floor: AtomicUsize,
    /// The segments open against the cache, by sequence: how many opens of
    /// each, the most its blocks cost decoded ([`decoded_bound`]), and how
    /// many blocks it holds. What the cache can still fill with
    /// ([`BlockCache::room_to_fill_bytes`]).
    segments: Mutex<BTreeMap<u64, (usize, u64, u64)>>,
    /// The sampled record of the blocks this cache lets go of and reads
    /// again, and its series (ledger L-2503).
    returns: BlockReturns,
    /// The bytes of blocks a reader held as the cache evicted them, summed
    /// since the cache was made, by a cut or by an admission's eviction
    /// alike ([`BlockCache::held_evicted_bytes`], ledger L-2534): memory
    /// that left the cache and not the process.
    held_evicted: AtomicU64,
    /// The bytes admissions evicted past what each needed, summed since the
    /// cache was made, of those past it by more than the last block they
    /// evicted ([`BlockCache::admission_evicted_past_need_bytes`], ledger
    /// L-2576).
    admission_past_need: AtomicU64,
    /// Those admissions, counted ([`BlockCache::admissions_evicting_past_need`]).
    admissions_past_need: AtomicU64,
}

/// The blocks a cache holds in each of its queues, and the keys its ghost
/// queues remember, across every shard ([`BlockCache::queue_blocks`],
/// ledger L-2503).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueBlocks {
    /// Blocks in the probation queues.
    pub probation: u64,
    /// Blocks in the main queues.
    pub main: u64,
    /// Keys the ghost queues remember: blocks probation let go of unread,
    /// which go to the main queue if read again while remembered.
    pub ghost: u64,
}

/// The place among the kinds' series of the first key `block` holds
/// ([`crate::block_returns::kind_of_first_key`]); `other` for an empty block.
fn first_kind(block: &sst::FlatBlock) -> usize {
    block
        .iter()
        .next()
        .map_or(crate::block_returns::KIND_OTHER, |(k, _)| crate::block_returns::kind_of_first_key(k))
}

/// The least a lowered target may be, in bytes, beside a quarter of the
/// budget: under it a paged store's every read would fault its block in.
const TARGET_FLOOR_MIN: usize = 64 << 20;

/// The key [`BlockCache::evict_to_budget`] keeps when nothing was just
/// admitted: no segment has this sequence number.
const KEEP_NOTHING: (u64, u64) = (u64::MAX, u64::MAX);

#[cfg(test)]
std::thread_local! {
    /// Run once by [`BlockCache::set_target_bytes`] on this thread, between
    /// storing the lowered target and its loop over the shards: a test's read
    /// in that window (ledger L-2423).
    static AFTER_TARGET_STORED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(any(test, feature = "fault-hooks-for-test"))]
std::thread_local! {
    /// Run by every lowering of the target on this thread, between storing
    /// it and its loop over the shards, until set again
    /// ([`set_after_target_stored_hook_for_test`]).
    static AFTER_EVERY_TARGET_STORED: std::cell::RefCell<Option<std::rc::Rc<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `hook` on this thread at every store of a lowered target, between it
/// and the lowering's loop over the shards, until set again: a test's
/// admissions landing there, in shards the loop has not reached, as a
/// reader's do from another thread (ledger L-2534's third review). Only in a
/// build with the `fault-hooks-for-test` feature: a build that serves has no
/// hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "fault-hooks-for-test"))]
pub fn set_after_target_stored_hook_for_test(hook: Option<Box<dyn Fn()>>) {
    AFTER_EVERY_TARGET_STORED.with(|h| *h.borrow_mut() = hook.map(std::rc::Rc::from));
}

/// A test's read between a cut's store of its target and its loop
/// ([`AFTER_TARGET_STORED`]), and the hook every lowering runs there
/// ([`set_after_target_stored_hook_for_test`]).
#[cfg(any(test, feature = "fault-hooks-for-test"))]
fn after_target_stored() {
    #[cfg(test)]
    {
        if let Some(read) = AFTER_TARGET_STORED.with(|h| h.borrow_mut().take()) {
            read();
        }
    }
    let every = AFTER_EVERY_TARGET_STORED.with(|h| h.borrow().clone());
    if let Some(hook) = every {
        hook();
    }
}

/// Nothing, outside the tests.
#[cfg(not(any(test, feature = "fault-hooks-for-test")))]
fn after_target_stored() {}

/// What [`BlockCache::set_target_bytes`] evicted: its bytes, and of them the
/// bytes of the blocks a reader held at their eviction (ledger L-2396). A
/// held block leaves the cache at once but the process's memory only when
/// its reader lets go of it: on a loaded server a step's 2,572 MB of evicted blocks
/// showed 23.8 s after it, about the remaining run of the statements reading
/// them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Evicted {
    /// The cache's fall across the cut: what it held just before the lowered
    /// target was stored, less what each shard held as the cut left it. The
    /// blocks a read's admission evicted against the lowered target, in a
    /// shard the cut had not reached yet, are in it (ledger L-2423). Nothing
    /// for a call that raised the target or left it where it was: what fell
    /// meanwhile was reads' churn, not the call's.
    pub bytes: usize,
    /// Of them, the bytes of blocks a reader held, as the cut's own
    /// evictions show them. A lower bound, as an eviction a read's admission
    /// made is not looked at. Never more than `bytes`: reads refilling other
    /// shards under the lowered target can leave the fall under what the
    /// cut's own evictions held.
    pub held: usize,
}

/// What a cut's own evictions took, shard by shard, each read under the
/// shard's lock (ledger L-2534): no read's admission moves a shard while its
/// lock is held, so these are bytes the cut itself evicted, of them `held` a
/// reader's. What a statement's sizing is granted is `bytes` less `held`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnEvictions {
    /// The bytes the cut's own evictions took.
    pub bytes: usize,
    /// Of them, the bytes of blocks a reader held, which leave memory only
    /// when the reader lets go of them.
    pub held: usize,
}

/// What a lowering of the cache's target gave, counted by the target
/// ([`BlockCache::lower_target_by_counted`], ledger L-2534's third review).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lowered {
    /// The target's fall: from what the cache held, or its target if that
    /// was less, to the lowered target. 0 where it could not be lowered.
    pub by: usize,
    /// What the cache still held past the lowered target as the lowering
    /// left it.
    pub over: usize,
    /// The bytes of the blocks a reader held as they left the cache in the
    /// lowering's window, by its evictions or a read's admission's: out of
    /// the cache, and in memory until their readers let go.
    pub pinned: usize,
    /// What the lowering's own loop evicted, shard by shard: no measure of
    /// what it gave, as reads' admissions evict for it too. Said for the
    /// record.
    pub own: usize,
}

impl Lowered {
    /// What the lowering gave: the target's fall, less what the cache still
    /// held past it and what readers held of what left.
    #[must_use]
    pub fn given(&self) -> usize {
        self.by.saturating_sub(self.over).saturating_sub(self.pinned)
    }
}

impl BlockCache {
    /// A cache holding at most `budget_bytes` of decoded blocks (spread across
    /// a fixed shard count). A budget smaller than the graph is the point.
    pub fn new(budget_bytes: usize) -> Arc<BlockCache> {
        Self::with_shards(budget_bytes, 8)
    }

    /// As [`BlockCache::new`] but with an explicit shard count — tests use a
    /// single shard so eviction is deterministic rather than spread.
    pub(crate) fn with_shards(budget_bytes: usize, shard_count: usize) -> Arc<BlockCache> {
        let floor = (budget_bytes / 4).max(TARGET_FLOOR_MIN);
        Self::with_shards_and_floor(budget_bytes, shard_count, floor)
    }

    /// [`BlockCache::with_shards`] for another crate's test or measurement:
    /// one shard holds the whole of a cut's eviction under one lock, the
    /// bound on any single hold of a shard's lock a cut makes.
    #[doc(hidden)]
    #[cfg(any(test, feature = "fault-hooks-for-test"))]
    pub fn with_shards_for_test(budget_bytes: usize, shard_count: usize) -> Arc<BlockCache> {
        Self::with_shards(budget_bytes, shard_count)
    }

    /// As [`BlockCache::with_shards`], with the least a lowered target may be
    /// named: tests lower a cache of a few blocks' budget.
    pub(crate) fn with_shards_and_floor(budget_bytes: usize, shard_count: usize, floor: usize) -> Arc<BlockCache> {
        let shard_count = shard_count.max(1);
        let per_shard_budget = (budget_bytes / shard_count).max(1);
        let budget = per_shard_budget * shard_count;
        let shards = (0..shard_count)
            .map(|_| {
                Mutex::new(Shard {
                    map: BTreeMap::new(),
                    small: VecDeque::new(),
                    main: VecDeque::new(),
                    ghost: VecDeque::new(),
                    ghost_keys: BTreeSet::new(),
                    last: None,
                    small_bytes: 0,
                    main_bytes: 0,
                    by_seq: BTreeMap::new(),
                    hits: 0,
                })
            })
            .collect();
        Arc::new(BlockCache {
            shards,
            per_shard_budget,
            target: AtomicUsize::new(budget),
            cut: Mutex::new(()),
            floor: AtomicUsize::new(floor.min(budget)),
            segments: Mutex::new(BTreeMap::new()),
            returns: BlockReturns::new(),
            held_evicted: AtomicU64::new(0),
            admission_past_need: AtomicU64::new(0),
            admissions_past_need: AtomicU64::new(0),
        })
    }

    /// Note segment `seq` opened against the cache, its `blocks` blocks
    /// costing at most `decoded` bytes once decoded. A second open of the
    /// same segment shares its blocks, which the cache keys by sequence and
    /// offset, so it is counted once.
    fn segment_opened(&self, seq: u64, decoded: u64, blocks: u64) {
        let mut segments = self.segments.lock().unwrap_or_else(|e| e.into_inner());
        let open = segments.entry(seq).or_insert((0, decoded, blocks));
        open.0 += 1;
        open.1 = open.1.max(decoded);
        open.2 = open.2.max(blocks);
        self.returns.set_store_blocks(segments.values().map(|(_, _, b)| *b).sum());
    }

    /// Note an open of segment `seq` let go of: once its last is, its blocks
    /// are no longer room the cache can fill, and they leave the cache
    /// (ledger L-2015). Eviction runs only when a shard is past its target,
    /// so a segment a compaction replaced kept its decoded blocks resident
    /// until eviction reached them, and in a cache under its target never:
    /// memory held for nothing, which the memory line reported as cache. A
    /// block a reader still holds stays in memory until the reader lets go
    /// of it, as it does under any eviction.
    fn segment_closed(&self, seq: u64) {
        let last = {
            let mut segments = self.segments.lock().unwrap_or_else(|e| e.into_inner());
            match segments.get_mut(&seq) {
                Some(open) => {
                    open.0 = open.0.saturating_sub(1);
                    let last = open.0 == 0;
                    if last {
                        segments.remove(&seq);
                        self.returns.set_store_blocks(segments.values().map(|(_, _, b)| *b).sum());
                    }
                    last
                }
                None => false,
            }
        };
        if !last {
            return;
        }
        let mut dropped = 0usize;
        for shard in &self.shards {
            let mut shard = shard.lock().unwrap_or_else(|e| e.into_inner());
            if !shard.by_seq.contains_key(&seq) {
                continue;
            }
            let keys: Vec<(u64, u64)> = shard.map.range((seq, 0)..=(seq, u64::MAX)).map(|(k, _)| *k).collect();
            for key in keys {
                if let Some(slot) = shard.map.remove(&key) {
                    self.returns.evicted(key.0, key.1, Cause::Segment, || first_kind(&slot.block));
                    if slot.in_main {
                        shard.main_bytes = shard.main_bytes.saturating_sub(slot.size);
                    } else {
                        shard.small_bytes = shard.small_bytes.saturating_sub(slot.size);
                    }
                    dropped += slot.size;
                }
            }
            shard.small.retain(|k| k.0 != seq);
            shard.main.retain(|k| k.0 != seq);
            shard.by_seq.remove(&seq);
        }
        if dropped > 0 {
            counted!("paged.a closed segment's blocks left the block cache");
        }
        self.returns.segment_gone(seq);
    }

    /// The cache's sampled record of the blocks it lets go of and reads
    /// again (ledger L-2503): the server gives it its clock and its lever,
    /// and reads its series.
    pub fn returns(&self) -> &BlockReturns {
        &self.returns
    }

    /// The record's series with the cache's point-read hits, summed over its
    /// shards (ledger L-2503): what the server exports.
    pub fn returns_snapshot(&self) -> ReturnsSnapshot {
        let mut s = self.returns.snapshot();
        s.hits = self.shards.iter().map(|sh| sh.lock().expect("cache shard").hits).sum();
        s
    }

    /// The blocks the cache holds in each queue, and the keys its ghost
    /// queues remember, across every shard (ledger L-2503). Takes each
    /// shard's lock briefly; called from a reporting thread, not a query.
    pub fn queue_blocks(&self) -> QueueBlocks {
        let mut q = QueueBlocks::default();
        for s in &self.shards {
            let g = s.lock().unwrap_or_else(|e| e.into_inner());
            q.probation += g.small.len() as u64;
            q.main += g.main.len() as u64;
            q.ghost += g.ghost_keys.len() as u64;
        }
        q
    }

    /// The most the blocks of every segment open against the cache cost
    /// decoded, summed: what the cache would hold with every block of its
    /// store faulted in. An upper bound, from each segment's index and
    /// footer, never short.
    pub fn fillable_bytes(&self) -> u64 {
        self.segments
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|(_, decoded, _)| *decoded)
            .fold(0u64, u64::saturating_add)
    }

    /// What the cache will still take before it stops growing: the room
    /// under its target, and no more than the blocks of the segments open
    /// against it that it does not hold yet, at what they cost decoded.
    ///
    /// The target alone is not what it will take (ledger L-1975's review): a
    /// cache fills only with the blocks its store holds, so one whose budget
    /// is more than its store's every block decoded never reaches it, and
    /// the room past them is memory the process will never hold. Counted as
    /// room, it stayed counted for the life of the process, and every
    /// derived build judged with it was declined at a fraction of the
    /// memory ceiling. A closed segment's blocks the cache still holds take
    /// up room under the target and are not room to fill: what each open
    /// segment's blocks hold is counted against it alone.
    ///
    /// A segment every block of which the cache holds has no room left at
    /// all (ledger L-2065): its decoded bound is up to twice what its blocks
    /// cost, and counted less what they held, the bound's slack — about a
    /// fifth of the store's decoded size for rows of a few dozen bytes —
    /// stayed room for the life of the process, and builds judged with it
    /// were declined under the mark. A segment partly held is counted by its
    /// blocks not yet held: its bound's share for each, and never more than
    /// its bound less what it holds (the post-RC 3o review). Counted at the
    /// bound less what it held, a segment with all but one block resident
    /// kept nearly the whole slack as room. The share is the bound over the
    /// segment's blocks, so a block larger than its segment's mean is room
    /// counted short by its excess.
    ///
    /// Takes each shard's lock briefly; read by the memory governor once a
    /// sample, not by a query.
    pub fn room_to_fill_bytes(&self) -> usize {
        let mut resident = 0usize;
        let mut held: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
        for shard in &self.shards {
            let g = shard.lock().unwrap_or_else(|e| e.into_inner());
            resident += g.small_bytes + g.main_bytes;
            for (seq, (bytes, blocks)) in &g.by_seq {
                let e = held.entry(*seq).or_default();
                e.0 = e.0.saturating_add(*bytes as u64);
                e.1 = e.1.saturating_add(*blocks);
            }
        }
        let unfilled = self
            .segments
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(seq, (_, decoded, blocks))| {
                let (bytes, resident_blocks) = held.get(seq).copied().unwrap_or((0, 0));
                if *blocks == 0 {
                    return decoded.saturating_sub(bytes);
                }
                let unread = blocks.saturating_sub(resident_blocks);
                let by_blocks = u64::try_from((u128::from(*decoded) * u128::from(unread)).div_ceil(u128::from(*blocks)))
                    .unwrap_or(u64::MAX);
                decoded.saturating_sub(bytes).min(by_blocks)
            })
            .fold(0u64, u64::saturating_add);
        let under_target = self.target_bytes().saturating_sub(resident);
        usize::try_from(unfilled).map_or(under_target, |u| u.min(under_target))
    }

    /// The bytes the cache is held to now: its budget, or less while memory
    /// pressure has lowered it ([`BlockCache::set_target_bytes`]).
    pub fn target_bytes(&self) -> usize {
        self.target.load(Ordering::Acquire)
    }

    /// The least [`BlockCache::set_target_bytes`] lowers the target to: a
    /// quarter of the budget, or 64 MiB, whichever is more, and never more
    /// than the budget.
    pub fn floor_bytes(&self) -> usize {
        self.floor.load(Ordering::Acquire)
    }

    /// Set the least a lowered target may be, never more than the budget:
    /// for a test of the server's memory reclaim, whose cache of a few
    /// megabytes the 64 MiB the floor never goes under would hold whole.
    /// Only in a build with the `fault-hooks-for-test` feature: a build that
    /// serves holds every cache to the floor's own rule.
    #[doc(hidden)]
    #[cfg(any(test, feature = "fault-hooks-for-test"))]
    pub fn set_floor_bytes_for_test(&self, bytes: usize) {
        self.floor.store(bytes.min(self.budget_bytes()), Ordering::Release);
    }

    /// Admit a block of no entries, counted at `size` bytes, as segment
    /// `seq`'s block at `offset`, the way two point reads' misses admit one —
    /// the second marks it read again, so the cache's eviction keeps it as a
    /// block of the working set — evicting down to the target: the handle a
    /// reader holds, which keeps the block in memory, and counted as held at
    /// a cut, until it is dropped. For the tests of what a statement's
    /// sizing takes from the cache (ledger L-2534), which hundreds of
    /// megabytes of real blocks would make slow: the cache counts what a
    /// block holds as it is told. Only in a build with the
    /// `fault-hooks-for-test` feature: a build that serves admits only blocks
    /// it read.
    #[doc(hidden)]
    #[cfg(any(test, feature = "fault-hooks-for-test"))]
    pub fn admit_for_test(&self, seq: u64, offset: u64, size: usize) -> Arc<dyn std::any::Any + Send + Sync> {
        let block: Block = Arc::new(sst::FlatBlock::of_entries(&[]));
        self.insert(seq, offset, Arc::clone(&block), size);
        self.insert(seq, offset, Arc::clone(&block), size);
        block
    }

    /// Hold the cache to `bytes`, clamped between its floor and its budget,
    /// and evict, shard by shard, down to it: the bytes evicted. The server's
    /// memory reclaim lowers it under memory pressure, before any derived
    /// structure is let go of, and raises it again, a step at a time, once
    /// the pressure has gone; a raised target fills again as reads fault
    /// blocks in. Eviction is the cache's own, by use and not by tenant:
    /// the probation queue first, then the main queue with its second
    /// chance. A block a reader holds stays in memory until the reader lets
    /// go of it, as it does under any eviction: what such blocks hold is
    /// said apart ([`Evicted::held`]), as the process's memory shows it only
    /// once their readers end (ledger L-2396).
    ///
    /// What it evicted is the cache's whole fall, read before the target is
    /// stored and as each shard is left (ledger L-2423). Once the lowered
    /// target is stored, a read that admits a block into a shard this loop
    /// has not reached evicts that shard down to it, under that shard's
    /// lock; counted shard by shard as the loop reached each, those bytes
    /// were no one's. On a loaded server a cut of 2,500 MB under load counted 998
    /// MB, and the reclaim step went on to let go of 2,508 MB of
    /// structures.
    ///
    /// Each call holds the cache's cut lock from that first read to the end
    /// of its loop, so no other cut or raise lands in its window and neither
    /// counts the other's evictions. A call that raises the target or leaves
    /// it where it was says it evicted nothing.
    pub fn set_target_bytes(&self, bytes: usize) -> Evicted {
        self.set_target_bytes_own(bytes).0
    }

    /// As [`BlockCache::set_target_bytes`], and what the cut's own evictions
    /// took ([`OwnEvictions`]): for a statement's sizing, which is granted
    /// what its own cut freed and no more (ledger L-2534).
    pub fn set_target_bytes_own(&self, bytes: usize) -> (Evicted, OwnEvictions) {
        let _cut = self.cut.lock().unwrap_or_else(|e| e.into_inner());
        self.store_target_cut_held(bytes.clamp(self.floor_bytes(), self.budget_bytes()))
    }

    /// Lower the target by `by` from what the cache holds, or its target if
    /// that is less, never under its floor, and never raise it: what the cut
    /// evicted, and what its own evictions took ([`OwnEvictions`]). What the
    /// cache holds and its target are read and the lowered target stored
    /// under the cut lock that every cut and raise holds (ledger L-2534's
    /// review), so a cut that another lowered meanwhile is lowered from
    /// there, never put back to what this one read before it: the reclaim's
    /// cut, a build's and a statement's sizing's all cut through here.
    /// Nothing, evicting nothing and storing nothing, where the cache holds
    /// no more than its floor — a cold cache keeps its target, as a build on
    /// a server just started finds it — or where the lowered target would
    /// not be under the target now.
    pub fn lower_target_by_own(&self, by: usize) -> (Evicted, OwnEvictions) {
        let _cut = self.cut.lock().unwrap_or_else(|e| e.into_inner());
        let target = self.target.load(Ordering::Acquire);
        let from = self.resident_bytes().min(target);
        if from <= self.floor_bytes() {
            return (Evicted::default(), OwnEvictions::default());
        }
        let to = from.saturating_sub(by).clamp(self.floor_bytes(), self.budget_bytes());
        if to >= target {
            return (Evicted::default(), OwnEvictions::default());
        }
        self.store_target_cut_held(to)
    }

    /// [`BlockCache::lower_target_by_own`], what it gave counted BY THE
    /// TARGET (ledger L-2534's third review): the target's fall from what the
    /// cache held, or its target if that is less, to the lowered target —
    /// whoever evicted for it, the cut's own loop or a read's admission into
    /// a shard the loop had not reached yet, which evicts that shard down to
    /// the lowered target under its own lock. Every lowering and raise holds
    /// the cut lock, so the target this one moved is moved by no other: its
    /// fall is this lowering's alone, and no byte of it is counted twice. Of
    /// it, what the cache still holds past the lowered target as the loop
    /// leaves it, and the blocks a reader held as they left the cache in this
    /// window ([`BlockCache::held_evicted_bytes`]), which leave memory only
    /// when their readers let go, are not given ([`Lowered::given`]).
    /// Nothing, as `lower_target_by_own` does nothing, where the target
    /// cannot be lowered: the cache at its floor.
    ///
    /// The cut lock is held from the first read of what the cache holds to
    /// the read after the loop: the loop evicts what the target fell by — a
    /// step at most for a statement's sizing — a shard at a time, each under
    /// its own lock. Waiting on the cut lock are the other lowerings and
    /// raises alone: a second sizing's, which waits on the sizings' own lock
    /// first, the reclaim's, a build's. A reader takes no cut lock: it waits
    /// only on the shard the loop is in, for that shard's part of the fall,
    /// and on the two reads of what the cache holds, each shard's lock
    /// briefly.
    pub fn lower_target_by_counted(&self, by: usize) -> (Evicted, Lowered) {
        let _cut = self.cut.lock().unwrap_or_else(|e| e.into_inner());
        let target = self.target.load(Ordering::Acquire);
        let from = self.resident_bytes().min(target);
        if from <= self.floor_bytes() {
            return (Evicted::default(), Lowered::default());
        }
        let to = from.saturating_sub(by).clamp(self.floor_bytes(), self.budget_bytes());
        if to >= target {
            return (Evicted::default(), Lowered::default());
        }
        let pinned_before = self.held_evicted_bytes();
        let (evicted, own) = self.store_target_cut_held(to);
        let over = self.resident_bytes().saturating_sub(to);
        let pinned = usize::try_from(self.held_evicted_bytes().saturating_sub(pinned_before)).unwrap_or(usize::MAX);
        (evicted, Lowered { by: from - to, over, pinned, own: own.bytes })
    }

    /// The bytes of the blocks the cache holds that a reader holds too: what
    /// an eviction takes out of the cache and not out of memory. Takes each
    /// shard's lock in turn and looks at every block it holds: for the rare
    /// moment a statement's sizing would give up cutting (ledger L-2534's
    /// third review), never on a read's path.
    pub fn pinned_bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|s| {
                let g = s.lock().unwrap_or_else(|e| e.into_inner());
                g.map.values().filter(|slot| Arc::strong_count(&slot.block) > 1).map(|slot| slot.size).sum::<usize>()
            })
            .sum()
    }

    /// Store `target` and evict every shard down to its part of it, the cut
    /// lock held by the caller: what the cache fell by and what the cut's
    /// own evictions took, nothing for a raise or a target left where it was
    /// ([`BlockCache::set_target_bytes_own`]).
    fn store_target_cut_held(&self, target: usize) -> (Evicted, OwnEvictions) {
        let before = self.resident_bytes();
        let was = self.target.swap(target, Ordering::AcqRel);
        after_target_stored();
        let (mut held, mut after) = (0usize, 0usize);
        let mut own = OwnEvictions::default();
        for shard in &self.shards {
            let mut shard = shard.lock().unwrap_or_else(|e| e.into_inner());
            let had = shard.small_bytes + shard.main_bytes;
            let held_here = self.evict_to_budget(&mut shard, KEEP_NOTHING, true);
            let left = shard.small_bytes + shard.main_bytes;
            held += held_here;
            after += left;
            own.bytes += had.saturating_sub(left);
            own.held += held_here;
        }
        if target >= was {
            return (Evicted::default(), OwnEvictions::default());
        }
        let fell = before.saturating_sub(after);
        let evicted = Evicted { bytes: fell, held: held.min(fell) };
        if evicted.bytes > 0 {
            counted!("paged.block cache evicted down to a lowered target");
        }
        if evicted.held > 0 {
            counted!("paged.block evicted down to a lowered target while a reader held it");
        }
        (evicted, own)
    }

    /// The bytes of blocks a reader held as the cache evicted them, summed
    /// since the cache was made, by every cut and every admission's
    /// eviction: memory that left the cache while a reader kept it. The
    /// governor takes what it moved by between two samples out of what a
    /// cut's grant may be counted as not yet shown (ledger L-2534's review).
    pub fn held_evicted_bytes(&self) -> u64 {
        self.held_evicted.load(Ordering::Relaxed)
    }

    /// The bytes admissions evicted past what each needed, summed since the
    /// cache was made (ledger L-2576): an admission into a shard past its
    /// budget needs the shard's excess freed, the block it admits in, and the
    /// probation queue's drain to its share of the budget, the scan sink, can
    /// evict far past that. Whole blocks are evicted, so nearly every
    /// eviction passes its need by part of its last block: an admission is
    /// summed only where it passed its need by more than the last block it
    /// evicted, and then all it passed it by. Blocks that leave with a closed
    /// segment, and a cut's evictions, are no part of it.
    pub fn admission_evicted_past_need_bytes(&self) -> u64 {
        self.admission_past_need.load(Ordering::Relaxed)
    }

    /// The admissions [`BlockCache::admission_evicted_past_need_bytes`] sums,
    /// counted: by the same rule, so the two divide (ledger L-2576).
    pub fn admissions_evicting_past_need(&self) -> u64 {
        self.admissions_past_need.load(Ordering::Relaxed)
    }

    /// A point read of block `(seq, offset)`, as a reader makes it: a hit,
    /// `true`, or a miss, whose block of `size` bytes is faulted in and
    /// admitted: for another crate's measurement of what the cache keeps for
    /// its readers (ledger L-2576's remedy).
    #[doc(hidden)]
    #[cfg(any(test, feature = "fault-hooks-for-test"))]
    pub fn read_a_block_for_bench_for_test(&self, seq: u64, offset: u64, size: usize) -> bool {
        if self.get(seq, offset).is_some() {
            return true;
        }
        let block: Block = Arc::new(sst::FlatBlock::of_entries(&[]));
        self.insert(seq, offset, block, size);
        false
    }

    /// Admit a block of `size` bytes once, as a read that faulted it in
    /// admits it, unread since: for another crate's measurement of what an
    /// admission evicts (ledger L-2576). [`BlockCache::admit_for_test`]
    /// admits twice, which marks the block read again.
    #[doc(hidden)]
    #[cfg(any(test, feature = "fault-hooks-for-test"))]
    pub fn admit_once_for_test(&self, seq: u64, offset: u64, size: usize) {
        let block: Block = Arc::new(sst::FlatBlock::of_entries(&[]));
        self.insert(seq, offset, block, size);
    }

    /// Raise the target by `by`, never past `at_most`, clamped between the
    /// floor and the budget, and never lowered: the target read and stored
    /// under the cut lock that each cut holds, so a cut between a restore's
    /// read of the target and its raise is kept, not undone (ledger L-2534).
    /// The target after it.
    pub fn raise_target_bytes(&self, by: usize, at_most: usize) -> usize {
        let _cut = self.cut.lock().unwrap_or_else(|e| e.into_inner());
        let was = self.target.load(Ordering::Acquire);
        let to = was.saturating_add(by).min(at_most).clamp(self.floor_bytes(), self.budget_bytes());
        if to > was {
            self.target.store(to, Ordering::Release);
        }
        self.target.load(Ordering::Acquire)
    }

    /// The bytes one shard is held to now: its share of the target, never
    /// more than its share of the budget.
    fn shard_target(&self) -> usize {
        (self.target_bytes() / self.shards.len()).clamp(1, self.per_shard_budget)
    }

    /// Bytes of decoded blocks the cache holds right now, across every shard —
    /// the attribution a memory report needs beside the budget. Takes each
    /// shard's lock briefly; called from a reporting thread, not a query.
    pub fn resident_bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|s| {
                let g = s.lock().unwrap_or_else(|e| e.into_inner());
                g.small_bytes + g.main_bytes
            })
            .sum()
    }

    /// The cache's total budget in bytes (the per-shard budgets summed).
    pub fn budget_bytes(&self) -> usize {
        self.per_shard_budget * self.shards.len()
    }

    fn shard_for(&self, seq: u64, offset: u64) -> &Mutex<Shard> {
        &self.shards[self.shard_index(seq, offset)]
    }

    /// The shard a block of segment `seq` at file `offset` lives on.
    fn shard_index(&self, seq: u64, offset: u64) -> usize {
        // A cheap mix so consecutive block offsets of one segment spread across
        // shards rather than all landing in one. The shard is read off the
        // mix's HIGH bits: a product's low bits depend only on its factors'
        // low bits, and a segment of like rows writes its blocks one frame
        // apart, so their offsets' low bits took one value when the frame was
        // a multiple of eight bytes long, two when of four, four when of two:
        // every block on one, two or four of eight shards (ledger L-1055).
        let mixed = seq
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(offset.wrapping_mul(0xC2B2_AE3D_27D4_EB4F));
        ((u128::from(mixed) * self.shards.len() as u128) >> 64) as usize
    }

    /// The cached block, or `None`. A hit sets the block's second-chance bit —
    /// which both keeps it in `main` and PROMOTES it out of the probation queue
    /// on that queue's next eviction (the re-reference signal S3-FIFO admits on).
    fn get(&self, seq: u64, offset: u64) -> Option<Block> {
        let mut shard = self.shard_for(seq, offset).lock().expect("cache shard");
        let key = (seq, offset);
        let in_a_row = shard.last == Some(key);
        shard.last = Some(key);
        match shard.map.get_mut(&key) {
            Some(slot) => {
                if in_a_row {
                    counted!("paged.block read again in a row: one reference");
                } else {
                    slot.hit = true;
                }
                counted!("paged.block cache hit");
                let block = Arc::clone(&slot.block);
                if self.returns.enabled() {
                    shard.hits += 1;
                }
                Some(block)
            }
            None => {
                counted!("paged.block cache miss");
                crate::PAGED_BLOCK_MISSES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                None
            }
        }
    }

    /// [`BlockCache::get`] for a SPAN SCAN: the cached block if present, WITHOUT
    /// setting its second-chance bit. A scan touches every block exactly once,
    /// so its touch is not a re-reference signal — treating it as one would
    /// promote every probation block the scan crossed and renew the second
    /// chance of every main block, which is how a full-table rebuild came to
    /// look like the working set to the eviction loop.
    fn get_scan(&self, seq: u64, offset: u64) -> Option<Block> {
        let shard = self.shard_for(seq, offset).lock().expect("cache shard");
        match shard.map.get(&(seq, offset)) {
            Some(slot) => {
                counted!("paged.block cache scan hit");
                Some(Arc::clone(&slot.block))
            }
            None => {
                counted!("paged.block cache scan miss");
                None
            }
        }
    }

    /// Admit a block a SPAN SCAN faulted in — only into FREE ROOM. A scan of a
    /// corpus smaller than the cache leaves it resident (the 2 GB-cache case,
    /// where every block used to re-fault on the next scan); a scan of a corpus
    /// larger than the cache READS THROUGH and admits nothing, so the working
    /// set in `main` and `small` is never displaced by rows read once. Nothing
    /// is evicted on this path, by construction.
    fn insert_scan(&self, seq: u64, offset: u64, block: Block, size: usize) {
        self.returns.missed(seq, offset, Read::Scan, || first_kind(&block));
        let mut shard = self.shard_for(seq, offset).lock().expect("cache shard");
        let key = (seq, offset);
        if shard.map.contains_key(&key) {
            return; // a concurrent fetch admitted it; the block is immutable
        }
        if shard.small_bytes + shard.main_bytes + size > self.shard_target() {
            counted!("paged.block scan bypassed the cache");
            return;
        }
        counted!("paged.block scan admitted into free room");
        shard.map.insert(
            key,
            CacheSlot {
                block,
                size,
                hit: false,
                in_main: false,
            },
        );
        shard.small.push_back(key);
        shard.small_bytes += size;
        shard.held_more(seq, size);
    }

    /// Admit a freshly-fetched block into the probation queue, then evict to the
    /// budget. A concurrent fetch of the same block overwrites with an identical
    /// value (blocks are immutable) — its queue membership is left as-is.
    fn insert(&self, seq: u64, offset: u64, block: Block, size: usize) {
        self.returns.missed(seq, offset, Read::Point, || first_kind(&block));
        let mut shard = self.shard_for(seq, offset).lock().expect("cache shard");
        let key = (seq, offset);
        shard.last = Some(key);
        match shard.map.get_mut(&key) {
            Some(old) => {
                // Already present — refresh bytes, keep its queue; mark hit.
                let old_size = old.size;
                let delta = size as isize - old_size as isize;
                if old.in_main {
                    shard.main_bytes = (shard.main_bytes as isize + delta).max(0) as usize;
                } else {
                    shard.small_bytes = (shard.small_bytes as isize + delta).max(0) as usize;
                }
                let old = shard.map.get_mut(&key).expect("present");
                old.block = block;
                old.size = size;
                old.hit = true;
                shard.held_resized(seq, old_size, size);
                return;
            }
            None => {
                // Read again after probation let it go unread: a block of the
                // working set whose reads are further apart than probation
                // holds a block. Into `main`.
                let again = shard.ghost_keys.remove(&key);
                shard.map.insert(
                    key,
                    CacheSlot {
                        block,
                        size,
                        hit: false,
                        in_main: again,
                    },
                );
                if again {
                    counted!("paged.block read again after probation admitted to main");
                    shard.main.push_back(key);
                    shard.main_bytes += size;
                } else {
                    shard.small.push_back(key);
                    shard.small_bytes += size;
                }
                shard.held_more(seq, size);
            }
        }
        self.evict_to_budget(&mut shard, key, false);
    }

    /// Evict until within budget, never evicting the just-admitted `keep`.
    /// Drains the probation queue first (where scan blocks die), promoting any
    /// re-referenced block to `main`; then the main queue with a second chance.
    ///
    /// The budget is the shard's share of the TARGET, which memory pressure
    /// may have lowered under the configured budget
    /// ([`BlockCache::set_target_bytes`]), and the probation queue's share a
    /// tenth of that.
    ///
    /// Returns the bytes of the evicted blocks a reader held: a block's slot
    /// is the cache's one reference to it (the queues and the ghost queue
    /// hold keys), so a strong count past one at its eviction, read under the
    /// shard's lock that every hit's clone takes, is a reader's.
    ///
    /// `cut`: whether a cut of the target evicts (ledger L-2503's record
    /// names the cause), not an admission.
    fn evict_to_budget(&self, shard: &mut Shard, keep: (u64, u64), cut: bool) -> usize {
        let budget = self.shard_target();
        let small_budget = (budget / 10).max(1);
        // Nothing is evicted while the shard has ROOM. The probation share used
        // to be enforced unconditionally, so a one-touch block was dropped at
        // 10% of the budget even with the other 90% empty: a warm-up scan of a
        // 200 MB corpus under a 2 GB cache left ~10% resident and the next
        // scan re-faulted every block. Eviction is a response to being full,
        // not a policy applied to free memory; the probation share below is
        // what decides WHICH blocks go once there is something to decide.
        if shard.small_bytes + shard.main_bytes <= budget {
            return 0;
        }
        // What an admission needs freed: the shard's excess over its budget,
        // the block it admits in. What it evicts past that, the probation
        // queue drained to its share, is counted apart (ledger L-2576).
        let need = (shard.small_bytes + shard.main_bytes).saturating_sub(budget);
        let (mut evicted, mut last) = (0usize, 0usize);
        let mut held = 0usize;
        // Keep the probation queue near its share: over-cap probation blocks are
        // either promoted (if hit) or dropped (if not) — this is the scan sink.
        // A cut and an admission alike stop as soon as the shard is within
        // its budget (ledger L-2534's second review, L-2576's remedy):
        // probation still goes first, and only what is needed goes. Drained
        // to its share whatever it had freed, probation threw out 950 of a
        // shard's 1,000 bytes read once for a cut of 200, or for an
        // admission of 50.
        let mut guard = shard.small.len() + shard.main.len() + 2;
        while shard.small_bytes > small_budget && shard.small_bytes + shard.main_bytes > budget && guard > 0 {
            guard -= 1;
            let Some(v) = shard.small.pop_front() else {
                break;
            };
            if v == keep {
                shard.small.push_back(v);
                continue;
            }
            let hit = shard.map.get(&v).map(|s| s.hit).unwrap_or(false);
            let size = shard.map.get(&v).map(|s| s.size).unwrap_or(0);
            shard.small_bytes -= size;
            if hit {
                // Re-referenced in probation → promote to the main queue.
                if let Some(s) = shard.map.get_mut(&v) {
                    s.in_main = true;
                    s.hit = false;
                }
                shard.main.push_back(v);
                shard.main_bytes += size;
            } else {
                if let Some(s) = shard.map.remove(&v) {
                    let cause = if cut { Cause::Cut } else { Cause::Probation };
                    self.returns.evicted(v.0, v.1, cause, || first_kind(&s.block));
                    if Arc::strong_count(&s.block) > 1 {
                        held += size;
                    }
                    evicted += size;
                    last = size;
                }
                shard.held_less(v.0, size);
                shard.remember(v);
                counted!("paged.block evicted");
                crate::PAGED_BLOCK_EVICTIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        // Total over budget → evict from main with a CLOCK second chance.
        let mut guard = shard.main.len() * 2 + 2;
        while shard.small_bytes + shard.main_bytes > budget && guard > 0 {
            guard -= 1;
            let Some(v) = shard.main.pop_front() else {
                break;
            };
            if v == keep {
                shard.main.push_back(v);
                continue;
            }
            let hit = shard.map.get(&v).map(|s| s.hit).unwrap_or(false);
            if hit {
                if let Some(s) = shard.map.get_mut(&v) {
                    s.hit = false; // spend the second chance
                }
                shard.main.push_back(v);
            } else {
                if let Some(s) = shard.map.remove(&v) {
                    let cause = if cut { Cause::Cut } else { Cause::Main };
                    self.returns.evicted(v.0, v.1, cause, || first_kind(&s.block));
                    if Arc::strong_count(&s.block) > 1 {
                        held += s.size;
                    }
                    shard.main_bytes -= s.size;
                    evicted += s.size;
                    last = s.size;
                    shard.held_less(v.0, s.size);
                    counted!("paged.block evicted");
                crate::PAGED_BLOCK_EVICTIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        if held > 0 {
            self.held_evicted.fetch_add(held as u64, Ordering::Relaxed);
        }
        // Past its need by more than the last block it evicted: whole blocks
        // nearly always pass the need by part of one, which is no drain.
        if !cut {
            let past = evicted.saturating_sub(need);
            if past > last {
                self.admission_past_need.fetch_add(past as u64, Ordering::Relaxed);
                self.admissions_past_need.fetch_add(1, Ordering::Relaxed);
                crate::PAGED_ADMISSION_EVICTED_PAST_NEED_BYTES.fetch_add(past as u64, Ordering::Relaxed);
                crate::PAGED_ADMISSIONS_EVICTING_PAST_NEED.fetch_add(1, Ordering::Relaxed);
                counted!("paged.an admission evicted past what it needed");
            }
        }
        held
    }
}

/// The decoded-size estimate a block contributes to the cache budget: key
/// bytes + per-version overhead + value bytes. Approximate but monotone, which
/// is all the budget needs.
/// What a decoded block COSTS IN MEMORY — the number the cache budget is
/// enforced on, so it must be the heap the block actually holds, not the
/// bytes it encodes.
///
/// A block is one allocation, its payload as on disk and eight bytes of
/// offsets an entry ([`sst::FlatBlock`], ledger L-2391), charged as a size-class
/// allocator rounds it (16-byte granularity plus ~12 % class slack), so the
/// charge tracks RSS rather than the sum of lengths.
fn block_size(block: &sst::FlatBlock) -> usize {
    let rounded = block.bytes().div_ceil(16) * 16;
    rounded + rounded / 8
}

/// The most a segment's blocks cost in the cache — what [`block_size`]
/// charges, summed over every block — from what its index and footer say,
/// with no block read: `payload` bytes of block payloads in `blocks` blocks,
/// holding `entries` keys. A block holds its payload and eight bytes an entry
/// in one allocation, rounded up to 16 and an eighth more: at most
/// `9/8 × (payload + 8·entries + 15·blocks)`. What lets the cache count as
/// room only what its store's blocks can fill
/// ([`BlockCache::room_to_fill_bytes`]).
fn decoded_bound(payload: u64, blocks: u64, entries: u64) -> u64 {
    let unrounded = u128::from(payload) + 8 * u128::from(entries) + 15 * u128::from(blocks);
    u64::try_from((unrounded * 9).div_ceil(8)).unwrap_or(u64::MAX)
}

// ── the paged segment ───────────────────────────────────────────────────────

/// An on-disk segment read block-by-block through a shared [`BlockCache`].
/// Holds only the resident anchors (footer fields + sparse index + file
/// handle); block bytes live on disk and transit the cache.
pub struct PagedSegment {
    seq: u64,
    max_commit_ts: u64,
    /// Whether the footer says `max_commit_ts` is the newest commit a
    /// compaction's merge was given, not only the newest version the file
    /// keeps (`SegmentWriter::covers_to`): a paged full compaction's `-full`
    /// file, or a resident compaction's output spilled.
    covers_its_merge: bool,
    /// Tombstone density from the footer (v3+). `(0, 0)` for a v2 file, which
    /// did not record it — "cannot say", not "holds nothing".
    tombstones: u64,
    versions: u64,
    /// The file, open until the store's owner closes it
    /// ([`PagedSegment::let_go_of_file`]).
    file: arc_swap::ArcSwapOption<File>,
    index: Vec<BlockHandle>,
    /// What `index` and `max_key` hold in memory, as the open counted it
    /// into [`crate::SEGMENT_INDEX_BYTES`] and the drop takes it out.
    index_bytes: u64,
    /// The greatest key this segment holds (v4+). `None` for an older file,
    /// which cannot say — then a lookup above the range faults its last block
    /// in and scans it, as every reader did before v4.
    max_key: Option<LogicalKey>,
    /// The on-disk format the file's footer declares.
    format_version: u32,
    cache: Arc<BlockCache>,
    /// Opens a value sealed at rest when a read takes it. Blocks are cached
    /// as they are on disk, so a block serving one row costs one open.
    at_rest: Option<Arc<crate::AtRest>>,
    /// How a block read from the file is verified: the hash rule its footer
    /// named — keyed in a store that seals at rest — and whether a value in
    /// the clear is admitted.
    check: sst::BlockCheck,
    /// The spans [`PagedSegment::may_hold_in`] answered by reading a block,
    /// and its answers. The file never changes, so an answer never goes
    /// stale, and a server asks again for every graph at every tick.
    spans_read: Mutex<BTreeMap<(LogicalKey, Option<LogicalKey>), bool>>,
    /// The key filter the file carries ([`crate::key_filter`], ledger
    /// L-2181), held for as long as the segment is open: a point read of a
    /// key it rules out reads no block here. `None` for a file written
    /// without one, which is probed by its range alone.
    filter: Option<crate::key_filter::KeyFilter>,
    /// The path the file was opened at: its name is what a backup records it
    /// under and a restore writes it back as (ledger L-2180).
    path: std::path::PathBuf,
}

/// What a segment's sparse index holds in memory: a handle for every block
/// and the allocation of its first key, and the `max_key` bytes of the
/// segment's greatest key.
fn index_held(index: &[BlockHandle], max_key: usize) -> u64 {
    let handles = std::mem::size_of_val(index);
    let keys: usize = index.iter().map(|h| h.first_key.capacity()).sum();
    (handles + keys + max_key) as u64
}

impl Drop for PagedSegment {
    /// Its blocks are no longer room its cache can fill. At the segment's
    /// last close they leave every shard's map, queues and byte counts
    /// (`BlockCache::segment_closed`); a block a reader still holds stays in
    /// memory until the reader lets go of it.
    fn drop(&mut self) {
        self.cache.segment_closed(self.seq);
        crate::SEGMENT_INDEX_BYTES.fetch_sub(self.index_bytes, std::sync::atomic::Ordering::Relaxed);
        if let Some(f) = &self.filter {
            crate::SEGMENT_FILTER_BYTES.fetch_sub(f.bytes(), std::sync::atomic::Ordering::Relaxed);
            crate::SEGMENT_FILTERS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// How many spans a segment remembers answering from a block — one per graph
/// whose keys lie inside one of its blocks. Past it the memory is forgotten
/// and refilled, which costs a block read per span, not a wrong answer.
const SPANS_REMEMBERED: usize = 4096;

impl PagedSegment {
    /// Open a segment file for paged reads against `cache`. **Bounded open**:
    /// `pread`s only the fixed footer (from the file tail) and then the sparse
    /// index extent it names — never the whole file — so opening a graph larger
    /// than RAM costs only its per-segment anchors, not a resident load. Data
    /// blocks fault in later, on demand, each verified as it is read.
    ///
    /// The footer is verified, and then the index region against the hash the
    /// footer carries, before a byte of the index is parsed (format 5; an
    /// older file hashed no index). With `at_rest` every hash is checked under
    /// the store's integrity key, and a file written without it is refused.
    pub fn open(path: &Path, cache: Arc<BlockCache>) -> Result<PagedSegment, OpenError> {
        Self::open_with(path, cache, None)
    }

    /// [`PagedSegment::open`], opening values sealed at rest with `at_rest`
    /// and verifying the file under its store's integrity key.
    pub fn open_with(
        path: &Path,
        cache: Arc<BlockCache>,
        at_rest: Option<Arc<crate::AtRest>>,
    ) -> Result<PagedSegment, OpenError> {
        let trust = sst::Trust::of(at_rest.as_deref()).map_err(|e| OpenError::Format(SstError::AtRest(e)))?;
        let file = File::open(path).map_err(OpenError::Io)?;
        let len = file.metadata().map_err(OpenError::Io)?.len();
        if len < sst::FOOTER_LEN_V2 as u64 {
            return Err(OpenError::Format(SstError::Truncated { what: "footer" }));
        }
        // pread the fixed footer from the tail; `read_footer` accepts a buffer
        // whose last bytes are the footer. The largest footer any version
        // uses, or the whole of a file shorter than that.
        let tail = (sst::FOOTER_LEN as u64).min(len);
        let mut footer_buf = vec![0u8; tail as usize];
        pread_exact(&file, len - tail, &mut footer_buf).map_err(OpenError::Io)?;
        let footer: SegmentFooter = sst::read_footer(&footer_buf, &trust).map_err(OpenError::Format)?;
        // pread exactly the index region, verify it, and parse it — once it
        // is known to lie inside the file: a length read from a footer is
        // the size of an allocation, and must not be one the file cannot hold.
        if footer
            .index_offset
            .checked_add(footer.index_len)
            .is_none_or(|end| end > len)
        {
            return Err(OpenError::Format(SstError::Truncated { what: "index region" }));
        }
        let mut index_buf = vec![0u8; footer.index_len as usize];
        pread_exact(&file, footer.index_offset, &mut index_buf).map_err(OpenError::Io)?;
        sst::verify_index(&index_buf, &footer).map_err(OpenError::Format)?;
        let (index, max_key, filter) = sst::read_index_max_and_filter(&index_buf, footer.format_version)
            .map_err(OpenError::Format)?;
        // So must every block the index names: a block's length is the size
        // of the buffer its read allocates, and one the file cannot hold was
        // an allocation that ended the process before a byte was read.
        if index.iter().any(|h| {
            h.offset
                .checked_add(h.len)
                .and_then(|end| end.checked_add(sst::HASH_LEN as u64))
                .is_none_or(|end| end > len)
        }) {
            return Err(OpenError::Format(SstError::Truncated { what: "data block" }));
        }
        let check = footer.block_check(&trust);
        // What its blocks can fill the cache with, counted from now until it
        // is let go of (`Drop`): the open cannot fail past this point.
        let payload = index.iter().map(|h| h.len).fold(0u64, u64::saturating_add);
        cache.segment_opened(
            footer.seq,
            decoded_bound(payload, index.len() as u64, footer.entry_count),
            index.len() as u64,
        );
        // The sparse index is resident for as long as the segment is open,
        // outside the block cache: counted, so that a store of many blocks
        // says what its anchors hold (ledger L-2281). The open cannot fail
        // past this point, and the drop takes the same figure out.
        let index_bytes = index_held(&index, max_key.as_ref().map_or(0, |k| k.capacity()));
        crate::SEGMENT_INDEX_BYTES.fetch_add(index_bytes, std::sync::atomic::Ordering::Relaxed);
        Ok(PagedSegment {
            seq: footer.seq,
            max_commit_ts: footer.max_commit_ts,
            covers_its_merge: footer.covers_its_merge,
            tombstones: footer.tombstones,
            versions: footer.versions,
            file: arc_swap::ArcSwapOption::from_pointee(file),
            index,
            index_bytes,
            max_key,
            format_version: footer.format_version,
            cache,
            at_rest,
            check,
            spans_read: Mutex::new(BTreeMap::new()),
            path: path.to_path_buf(),
            filter: filter.inspect(|f| {
                crate::SEGMENT_FILTER_BYTES.fetch_add(f.bytes(), std::sync::atomic::Ordering::Relaxed);
                crate::SEGMENT_FILTERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }),
        })
    }

    /// The newest commit timestamp the footer names (`max_commit_ts`): what a
    /// backup records, and no restore cuts below (ledger L-2180).
    pub fn newest_commit(&self) -> u64 {
        self.max_commit_ts
    }

    /// The file's name, as the directory holds it (ledger L-2180).
    pub fn file_name(&self) -> Option<&str> {
        self.path.file_name().and_then(|n| n.to_str())
    }

    /// Whether the file is a full paged compaction's output,
    /// `seg-<seq>-full.seg`: the base the young segments sealed after it are
    /// merged above (ledger L-2143).
    pub fn is_full_output(&self) -> bool {
        self.file_name().is_some_and(|n| n.ends_with("-full.seg"))
    }

    /// The first segment a young merge's output supersedes, read from its
    /// name, `seg-<seq>-young-<first>.seg` ([`crate::young_segment_name`]):
    /// it holds what the segments numbered from there to below its own held.
    /// `None` for any other file.
    pub fn young_first(&self) -> Option<u64> {
        let name = self.file_name()?.strip_suffix(".seg")?;
        let (_, first) = name.split_once(crate::YOUNG_SEGMENT_INFIX)?;
        first.parse().ok()
    }

    /// The file's size in bytes, or 0 when it cannot be read.
    pub fn file_bytes(&self) -> u64 {
        std::fs::metadata(&self.path).map_or(0, |m| m.len())
    }

    /// Copy this segment's file, byte for byte, to `out`, every block's hash,
    /// the index region and the footer verified as they are read (ledger
    /// L-2180). Read through this segment's OWN handle, so a compaction that
    /// unlinked the file since does not take it from under the copy, and
    /// beside the block cache, never through it: a backup neither evicts
    /// what readers use nor fills the cache with what they do not. `pace` is
    /// told each piece's size before the piece is read, so the reads are held
    /// to a rate. Answers the file's BLAKE3 and its length.
    pub fn copy_verified_to(
        &self,
        out: &mut dyn FnMut(&[u8]) -> std::io::Result<()>,
        pace: &dyn Fn(u64),
    ) -> std::io::Result<([u8; 32], u64)> {
        /// What one read takes at most, in whole block frames past the first.
        const PIECE: u64 = 4 << 20;
        let file = self.file.load_full().ok_or_else(|| std::io::Error::other(SstError::Closed))?;
        let len = file.metadata()?.len();
        let corrupt = |e: SstError| std::io::Error::new(std::io::ErrorKind::InvalidData, e);
        let mut hasher = blake3::Hasher::new();
        let mut at = 0u64;
        let mut bi = 0usize;
        let mut buf: Vec<u8> = Vec::new();
        while bi < self.index.len() {
            // A run of whole frames from `at`, up to a piece.
            let start = at;
            let first = bi;
            while bi < self.index.len() {
                let h = &self.index[bi];
                if h.offset != at {
                    return Err(corrupt(SstError::Corrupt { why: "a data block that does not follow the one before it" }));
                }
                let frame = h.len.saturating_add(sst::HASH_LEN as u64);
                if bi > first && at + frame - start > PIECE {
                    break;
                }
                at = at.saturating_add(frame);
                bi += 1;
            }
            pace(at - start);
            buf.resize(usize::try_from(at - start).map_err(std::io::Error::other)?, 0);
            pread_exact(&file, start, &mut buf)?;
            for h in &self.index[first..bi] {
                let from = usize::try_from(h.offset - start).map_err(std::io::Error::other)?;
                let to = from + usize::try_from(h.len).map_err(std::io::Error::other)? + sst::HASH_LEN;
                sst::verify_block_frame(&buf[from..to], h.offset, &self.check).map_err(corrupt)?;
            }
            hasher.update(&buf);
            out(&buf)?;
        }
        // The index region and the footer, verified as an open verifies them.
        let tail = len.checked_sub(at).ok_or_else(|| corrupt(SstError::Truncated { what: "footer" }))?;
        pace(tail);
        buf.resize(usize::try_from(tail).map_err(std::io::Error::other)?, 0);
        pread_exact(&file, at, &mut buf)?;
        let trust = sst::Trust::of(self.at_rest.as_deref()).map_err(|e| corrupt(SstError::AtRest(e)))?;
        let footer = sst::read_footer(&buf, &trust).map_err(corrupt)?;
        if footer.seq != self.seq || footer.index_offset != at {
            return Err(corrupt(SstError::Corrupt { why: "a footer that is not this segment's" }));
        }
        let region = usize::try_from(footer.index_len).map_err(std::io::Error::other)?;
        let index_region = buf.get(..region).ok_or_else(|| corrupt(SstError::Truncated { what: "index region" }))?;
        sst::verify_index(index_region, &footer).map_err(corrupt)?;
        hasher.update(&buf);
        out(&buf)?;
        counted!("paged.a segment copied whole, verified, beside the cache");
        Ok((*hasher.finalize().as_bytes(), len))
    }

    /// Whether the file carries a key filter (ledger L-2181).
    pub(crate) fn has_key_filter(&self) -> bool {
        self.filter.is_some()
    }

    /// The block a POINT read of `key` must read here, or `None` when this
    /// segment cannot hold it: below its first key, above its greatest, or
    /// ruled out by its key filter (ledger L-2181). Asked in that order, and
    /// the block index searched last (ledger L-2344): the bounds are two
    /// comparisons and the filter one cache line, where the search is a
    /// binary search of the segment's sparse index, a pointer to each block's
    /// first key at every step. The filter rules out about 99 of 100 young
    /// segments a key falls inside, so a read searches the index only of the
    /// segments that may hold its key. Asked before the filter, the search
    /// cost every segment a read passed: a young segment of ~8,000 blocks is
    /// ~13 steps, and on a loaded server a record's get cost ~30 µs more at 89
    /// sealed segments than at 25. Only a point read asks the filter;
    /// a range starts at its block by [`Self::covering_block`] whatever keys
    /// the filter holds.
    fn point_block(&self, key: &[u8]) -> Option<usize> {
        if !self.spans(key) {
            return None;
        }
        if let Some(f) = &self.filter {
            if !f.may_contain(key) {
                counted!("paged.point read ruled out by the segment's key filter");
                crate::note_probe(crate::Probe::Skipped);
                return None;
            }
        }
        Some(self.block_at_or_below(key))
    }

    /// Close the file: the store's owner has stopped everything that reads
    /// it ([`crate::Store::let_go_of_files`]). A block not cached is read
    /// from no file after it ([`SstError::Closed`]). Whether it was open.
    pub(crate) fn let_go_of_file(&self) -> bool {
        self.file.swap(None).is_some()
    }

    /// Whether the file's hashes are keyed by its store's integrity key — a
    /// file a store that seals at rest wrote.
    pub fn is_keyed(&self) -> bool {
        self.check.is_keyed()
    }

    /// Whether the keys of `at_rest` open what the file holds sealed: the first
    /// value it holds under each key generation of each graph is opened. The
    /// file's own checks are keyed by the store's one stable key, which an older
    /// copy of the key table has too: they pass where that table has never had
    /// a generation the file was written under.
    ///
    /// A key that was destroyed answers, its values being gone. Of one that can't
    /// be had now nothing can be told: those are returned, each a graph and the
    /// generation of its key.
    pub fn sealed_values_open(&self, at_rest: &crate::AtRest) -> Result<BTreeSet<crate::KeyNotHad>, SstError> {
        let mut not_had = BTreeSet::new();
        let _pass = crate::key_view::install(crate::key_view::every_realm_pass(Some(at_rest), |_| true));
        let mut opener = at_rest.opener();
        let mut met: BTreeSet<([u8; 8], engram_crypto::KeyEpoch)> = BTreeSet::new();
        for bi in 0..self.index.len() {
            for (k, versions) in self.block_in(bi, true)?.iter() {
                for v in crate::Chain::Flat(versions).iter().filter(|v| v.at_rest) {
                    let Some(value) = v.value else { continue };
                    let graph = k.get(..8).and_then(|g| <[u8; 8]>::try_from(g).ok());
                    let epoch = engram_crypto::envelope_key_epoch(value);
                    if let (Some(graph), Some(epoch)) = (graph, epoch) {
                        if !met.insert((graph, epoch)) {
                            continue;
                        }
                    }
                    match opener.open(k, value) {
                        Ok(_) => {}
                        Err(crate::AtRestError::Unavailable(_)) => {
                            not_had.insert((graph.unwrap_or_default(), epoch.map_or(0, |e| e.0)));
                        }
                        Err(e) => return Err(SstError::AtRest(under_what(k, epoch, e))),
                    }
                }
            }
        }
        Ok(not_had)
    }

    /// The segment's seal sequence.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The greatest commit timestamp any version in this segment carries, or
    /// the greatest a compaction's merge was given when the file is its
    /// output and says so (`SegmentWriter::covers_to`): a paged full
    /// compaction's `-full` file, or a resident compaction's spilled — a
    /// store opened from disk advances its clock past it.
    pub(crate) fn max_commit_ts(&self) -> u64 {
        self.max_commit_ts
    }

    /// The on-disk format the file's footer declares.
    pub(crate) fn format_version(&self) -> u32 {
        self.format_version
    }

    /// Whether the footer says its newest commit is the newest a
    /// compaction's merge was given (`SegmentWriter::covers_to`).
    pub(crate) fn covers_its_merge(&self) -> bool {
        self.covers_its_merge
    }

    /// The file's first key, by its sparse index; `None` for a file that
    /// holds none.
    pub(crate) fn first_key(&self) -> Option<&[u8]> {
        self.index.first().map(|h| h.first_key.as_slice())
    }

    /// The file's greatest key, where its footer records one (format 4 and
    /// later).
    pub(crate) fn max_key(&self) -> Option<&[u8]> {
        self.max_key.as_deref()
    }

    /// Whether this file holds a key in `[lo, hi)` — exactly, as the resident
    /// segment it was spilled from answers, so a segment answers the same
    /// before and after it is spilled (remediation plan NEW-5, from M39).
    ///
    /// It answered by the span its index covers, first key to greatest: a
    /// file holding the keys of the realms either side of a graph's was taken
    /// for one holding that graph's once it was spilled, and a paged
    /// directory spills every seal, so the graph's vintage moved with its
    /// neighbours' writes and its sidecar was rewritten, or refused at a
    /// restart, for them.
    ///
    /// The index settles most spans: one outside the file's, one holding a
    /// block's first key, one holding the greatest key. What is left is a
    /// span inside one block's keys, answered from that block — read through
    /// the cache without displacing what readers use, and remembered, as the
    /// file never changes. A block that cannot be read answers that the file
    /// may hold the span: a vintage that moves, never one that leaves out a
    /// segment holding the graph's keys.
    pub(crate) fn may_hold_in(&self, lo: &[u8], hi: Option<&[u8]>) -> bool {
        let below_hi = |k: &[u8]| hi.is_none_or(|h| k < h);
        let Some(first) = self.index.first().map(|h| h.first_key.as_slice()) else {
            return false;
        };
        if !below_hi(first) {
            return false;
        }
        if lo <= first {
            return true; // the first key is in the span
        }
        if self.max_key.as_deref().is_some_and(|m| m < lo) {
            return false;
        }
        // The block covering `lo`, and the one after it: a block starting
        // inside the span holds its first key, and the greatest key is in
        // it when it is below `hi` (it is not below `lo`, by the test above).
        let bi = self.index.partition_point(|h| h.first_key.as_slice() <= lo) - 1;
        if self.index[bi].first_key.as_slice() == lo
            || self.index.get(bi + 1).is_some_and(|h| below_hi(&h.first_key))
            || self.max_key.as_deref().is_some_and(below_hi)
        {
            return true;
        }
        let span = (lo.to_vec(), hi.map(<[u8]>::to_vec));
        if let Some(&held) = self.spans_read.lock().unwrap_or_else(|e| e.into_inner()).get(&span) {
            return held;
        }
        let Ok(block) = self.block_in(bi, true) else {
            return true;
        };
        let at = block.partition_point(|k| k < lo);
        let held = at < block.len() && below_hi(block.key(at));
        let mut spans = self.spans_read.lock().unwrap_or_else(|e| e.into_inner());
        if spans.len() >= SPANS_REMEMBERED {
            spans.clear();
        }
        spans.insert(span, held);
        held
    }

    /// The graphs whose keys this file holds, each as the first eight bytes of
    /// its keys — the realm and namespace that lead every key a graph writes
    /// — and a key shorter than that whole, ascending: `None` when a block it
    /// must read cannot be read, or the footer names no greatest key.
    ///
    /// What the open keeps of a file a full compaction's output superseded
    /// before it removes it (ledger L-2030): asked of it later, whether it
    /// held a key of a graph's span is answered exactly, as
    /// [`PagedSegment::may_hold_in`] answers it while the file is there. A
    /// block whose first key and the next block's — or, for the last, the
    /// greatest key — share their eight leading bytes holds only keys that
    /// do, so only a block that spans two graphs is read: as many as the
    /// file holds graphs, at most.
    pub(crate) fn coordinates_held(&self) -> Option<Vec<Vec<u8>>> {
        let max = self.max_key.as_deref()?;
        let lead = |k: &[u8]| k[..k.len().min(8)].to_vec();
        let mut held: std::collections::BTreeSet<Vec<u8>> = std::collections::BTreeSet::new();
        for (bi, h) in self.index.iter().enumerate() {
            let next = self.index.get(bi + 1).map_or(max, |n| n.first_key.as_slice());
            let first = h.first_key.as_slice();
            if first.len() >= 8 && next.len() >= 8 && first[..8] == next[..8] {
                held.insert(lead(first));
                continue;
            }
            let block = self.block_in(bi, true).ok()?;
            held.extend(block.iter().map(|(k, _)| lead(k)));
        }
        Some(held.into_iter().collect())
    }

    /// The first key of every data block — the sparse index's keys.
    ///
    /// These are natural CHUNK BOUNDARIES for a streaming merge: splitting on
    /// them means a chunk is a bounded number of whole blocks per segment, so
    /// peak memory is O(segments x blocks-per-chunk) rather than O(corpus).
    pub(crate) fn block_first_keys(&self) -> Vec<LogicalKey> {
        self.index.iter().map(|h| h.first_key.clone()).collect()
    }

    /// Where a walk of this file from `from` has crossed `blocks` of its
    /// blocks: the first key of the block `blocks` past the one holding
    /// `from` (block 0 when `from` sorts before every block), always above
    /// `from`. `None` when fewer blocks than that are left, or none at all
    /// holds a key at or past `from`: nothing here bounds the walk.
    pub(crate) fn window_end(&self, from: &[u8], blocks: usize) -> Option<&[u8]> {
        let first = self.index.first()?;
        let start = if from < first.first_key.as_slice() {
            0
        } else {
            if self.max_key.as_deref().is_some_and(|m| from > m) {
                return None;
            }
            self.index.partition_point(|h| h.first_key.as_slice() <= from) - 1
        };
        self.index
            .get(start.saturating_add(blocks.max(1)))
            .map(|h| h.first_key.as_slice())
    }

    /// The bytes of the file's blocks that can hold a key in `[lo, hi)`
    /// (`None`: to the file's end), from the sparse index: two searches of it.
    pub(crate) fn span_file_bytes(&self, lo: &[u8], hi: Option<&[u8]>) -> u64 {
        if self.max_key.as_deref().is_some_and(|max| lo > max) {
            return 0;
        }
        let start = self.index.partition_point(|h| h.first_key.as_slice() <= lo).saturating_sub(1);
        let end = hi.map_or(self.index.len(), |hi| self.index.partition_point(|h| h.first_key.as_slice() < hi));
        match (self.index.get(start), end.checked_sub(1).and_then(|last| self.index.get(last))) {
            (Some(first), Some(last)) if start < end => last.offset.saturating_add(last.len).saturating_sub(first.offset),
            _ => 0,
        }
    }

    /// `(tombstones, versions)` from the footer, or `None` for a v2 file that
    /// did not record them.
    ///
    /// `None` and `Some((0, n))` are DIFFERENT: the first means this segment
    /// cannot say, the second means it says there are no tombstones. Folding
    /// them together would let an old file read as a clean one.
    pub(crate) fn tombstone_counts(&self) -> Option<(u64, u64)> {
        if self.versions == 0 {
            return None;
        }
        Some((self.tombstones, self.versions))
    }

    /// The index of the one block whose key range covers `key`: the last block
    /// whose first key is `<= key`. `None` when `key` sorts before every block
    /// or after the greatest key (so this segment cannot hold it).
    fn covering_block(&self, key: &[u8]) -> Option<usize> {
        if !self.spans(key) {
            return None;
        }
        Some(self.block_at_or_below(key))
    }

    /// Whether `key` lies within this segment's keys, its first to its
    /// greatest: two comparisons, no search of the index.
    fn spans(&self, key: &[u8]) -> bool {
        if self.index.is_empty() || key < self.index[0].first_key.as_slice() {
            return false;
        }
        // ABOVE THE SEGMENT IS ALSO OUTSIDE IT.
        //
        // Pruning ran from below only, so a key past this file's last key
        // still selected the final block, faulted it in from disk, verified
        // its BLAKE3 and searched it — to find nothing. Every point lookup for
        // a key beyond a segment's range paid that, and a store keeps many
        // segments, of which at most one can hold the key.
        if let Some(max) = &self.max_key {
            if key > max.as_slice() {
                counted!("paged.segment pruned above its max key");
                return false;
            }
        }
        true
    }

    /// The last block whose first key is `<= key`, for a `key` this segment
    /// [spans](Self::spans): a binary search of the sparse index.
    fn block_at_or_below(&self, key: &[u8]) -> usize {
        counted!("paged.a segment's block index searched");
        // partition_point → count of handles with first_key <= key; the last
        // such is that minus one. Blocks are contiguous key ranges, so exactly
        // one block can hold the key. A spanned key is at or above the first
        // block's first key, so the count is at least one.
        let after = self
            .index
            .partition_point(|h| h.first_key.as_slice() <= key);
        after - 1
    }

    /// Fetch block `bi` — cache hit, or `pread` its frame, verify BLAKE3,
    /// decode, and admit.
    fn block(&self, bi: usize) -> Result<Block, SstError> {
        self.block_in(bi, false)
    }

    /// [`PagedSegment::block`] with the cache policy chosen by the caller:
    /// `scan` reads through the cache without promoting a hit or displacing a
    /// resident block on a miss (see [`BlockCache::get_scan`] /
    /// [`BlockCache::insert_scan`]). The bytes returned are identical either
    /// way — only what the cache remembers about the touch differs.
    fn block_in(&self, bi: usize, scan: bool) -> Result<Block, SstError> {
        self.block_in_noting(bi, scan).map(|(b, _)| b)
    }

    /// [`PagedSegment::block_in`], and whether the block was read from disk:
    /// `false` where the cache held it.
    fn block_in_noting(&self, bi: usize, scan: bool) -> Result<(Block, bool), SstError> {
        let h = &self.index[bi];
        let cached = if scan {
            self.cache.get_scan(self.seq, h.offset)
        } else {
            self.cache.get(self.seq, h.offset)
        };
        if let Some(b) = cached {
            return Ok((b, false));
        }
        // Miss: read the payload + its 32-byte hash trailer in one positioned
        // read, verify, decode.
        let frame_len = (h.len as usize)
            .checked_add(sst::HASH_LEN)
            .ok_or(SstError::Corrupt {
                why: "block frame overflow",
            })?;
        let mut frame = vec![0u8; frame_len];
        counted!("paged.pread");
        crate::PAGED_PREADS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let file = self.file.load();
        let file = file.as_deref().ok_or(SstError::Closed)?;
        crate::counted_block_read(|| pread_exact(file, h.offset, &mut frame)).map_err(|_| SstError::Truncated {
            what: "data block pread",
        })?;
        // Indexed, NOT decoded nor opened: the cache holds the block as it is
        // on disk, in one allocation, and a reader reads in place and opens
        // only the version it reads (ledger L-2391).
        let block: Block = Arc::new(sst::verify_and_index_block(&frame, h.offset, &self.check)?);
        let size = block_size(&block);
        if scan {
            self.cache
                .insert_scan(self.seq, h.offset, Arc::clone(&block), size);
        } else {
            self.cache
                .insert(self.seq, h.offset, Arc::clone(&block), size);
        }
        Ok((block, true))
    }

    /// Note what this segment answered a point read whose block it searched
    /// (the format probe counter, [`crate::Probe`]): `held`, whether the
    /// block held a row for the key; `from_disk`, whether the block was read
    /// from disk for the read.
    fn note_searched(&self, held: bool, from_disk: bool) {
        use crate::Probe;
        match (self.filter.is_some(), held) {
            (true, true) => crate::note_probe(Probe::Found),
            (true, false) => crate::note_probe(Probe::False),
            (false, true) => crate::note_probe(Probe::BareFound),
            (false, false) => {
                crate::note_probe(Probe::BareEmpty);
                if from_disk {
                    crate::note_probe(Probe::BareEmptyFromDisk);
                }
            }
        }
    }

    /// The newest version at or below `ts` for `key`, if this segment holds one
    /// — read through the block cache, byte-identical to a resident
    /// [`Segment::get_at`](crate::segment::Segment). Crate-internal until M1.1
    /// wires `paged` into the `Store`'s public read API (which returns the
    /// public value types, not the internal `Version`).
    pub(crate) fn get_at(&self, key: &LogicalKey, ts: u64) -> Result<Option<Version>, SstError> {
        let Some(bi) = self.point_block(key) else {
            return Ok(None);
        };
        let (block, from_disk) = self.block_in_noting(bi, false)?;
        let Ok(row) = block.search(key) else {
            self.note_searched(false, from_disk);
            return Ok(None); // the covering block is the only candidate
        };
        self.note_searched(true, from_disk);
        // Copied: the answer outlives the block it was read from.
        Ok(crate::Chain::Flat(block.entry(row).1).newest_at(ts).map(|v| v.to_version()))
    }

    /// [`PagedSegment::get_at`] for a RUN of point reads, BORROWED: `f` sees
    /// the newest visible value's bytes in the block itself (no `Version`
    /// clone — `get_at` copies the record out), and `cursor` keeps the last
    /// block fetched so a key covered by that same block is answered without
    /// a cache touch (a shard lock, a map probe and an `Arc` clone per read).
    /// A gather over a sorted id set reads a block's rows in a row, so a
    /// 37,270-id gather (the MENTIONS aggregate's ends on the mirror, ~7 µs
    /// a get) touches each block once. `Some(true)`: a value, handed to `f`;
    /// `Some(false)`: a tombstone (this segment's answer is "deleted" — no
    /// older segment is consulted, as `get_at` has it); `None`: no visible
    /// version here. The value, sealed in the block, opens through the run's
    /// `opener`, which asks the key ring once per key the run meets — this
    /// segment's own keys when the run brought none.
    pub(crate) fn visit_at_with_cursor(
        &self,
        key: &LogicalKey,
        ts: u64,
        cursor: &mut Option<(usize, Block)>,
        opener: &mut Option<crate::at_rest::Opener<'_>>,
        f: impl FnOnce(&[u8]),
    ) -> Result<Option<bool>, SstError> {
        let Some(bi) = self.point_block(key) else {
            return Ok(None);
        };
        let (block, from_disk) = match cursor {
            Some((at, b)) if *at == bi => {
                counted!("paged.block reused by the gather cursor");
                (Arc::clone(b), false)
            }
            _ => {
                let (b, from_disk) = self.block_in_noting(bi, false)?;
                *cursor = Some((bi, Arc::clone(&b)));
                (b, from_disk)
            }
        };
        let Ok(row) = block.search(key) else {
            self.note_searched(false, from_disk);
            return Ok(None); // the covering block is the only candidate
        };
        self.note_searched(true, from_disk);
        match crate::Chain::Flat(block.entry(row).1).newest_at(ts) {
            None => Ok(None),
            Some(v) => {
                let readable = match opener {
                    Some(_) => v.readable_in(opener, key),
                    None => v.readable(self.at_rest.as_deref(), key),
                };
                match readable {
                    Some(bytes) => {
                        f(&bytes);
                        Ok(Some(true))
                    }
                    None => Ok(Some(false)),
                }
            }
        }
    }

    /// [`PagedSegment::visit_at_with_cursor`] PROJECTED to `props` (ledger L-2363): a value sealed at rest in chunks
    /// (ledger L-2338) is opened only in its directory's chunk and the chunks that hold `props`, and handed to `f` as
    /// those columns ([`crate::Gathered::Columns`]); any other value is handed over whole
    /// ([`crate::Gathered::Record`]), as `visit_at_with_cursor` hands it. A gather that wants a few properties of
    /// records that carry a multi-megabyte one (a bramble's `results`) opened every record whole: the
    /// projected single get ([`PagedSegment::get_projected_at`]) had no run form. The chunked open takes the ring per
    /// record; the cursor's block reuse is `visit_at_with_cursor`'s. `scan`: a run that reads its blocks once, through
    /// the cache as a span scan does ([`PagedSegment::block_in`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn visit_projected_at_with_cursor(
        &self,
        key: &LogicalKey,
        ts: u64,
        cursor: &mut Option<(usize, Block)>,
        opener: &mut Option<crate::at_rest::Opener<'_>>,
        props: &[u32],
        scan: bool,
        f: impl FnOnce(crate::Gathered<'_>),
    ) -> Result<Option<bool>, SstError> {
        let Some(bi) = self.point_block(key) else {
            return Ok(None);
        };
        let (block, from_disk) = match cursor {
            Some((at, b)) if *at == bi => {
                counted!("paged.block reused by the gather cursor");
                (Arc::clone(b), false)
            }
            _ => {
                let (b, from_disk) = self.block_in_noting(bi, scan)?;
                *cursor = Some((bi, Arc::clone(&b)));
                (b, from_disk)
            }
        };
        let Ok(row) = block.search(key) else {
            self.note_searched(false, from_disk);
            return Ok(None); // the covering block is the only candidate
        };
        self.note_searched(true, from_disk);
        let Some(v) = crate::Chain::Flat(block.entry(row).1).newest_at(ts) else {
            return Ok(None);
        };
        if let (true, Some(ct), Some(ar)) = (v.at_rest, v.value, self.at_rest.as_deref()) {
            if engram_crypto::envelope_is_chunked(ct) {
                counted!("store.projected gather opened only the chunks that hold its properties");
                return Ok(Some(match ar.open_projected(key, ct, props) {
                    Ok(Some(cols)) => {
                        // A reader finds a property among them by binary search (`Gathered::Columns`).
                        debug_assert!(
                            cols.windows(2).all(|w| w[0].0 < w[1].0),
                            "a projected open's columns are ascending by property id"
                        );
                        f(crate::Gathered::Columns(&cols));
                        true
                    }
                    // Shredded: the value no longer exists, as a whole read answers it.
                    Ok(None) => false,
                    // Refused: latched in the key view, as a whole read's is.
                    Err(e) => match crate::key_view::refuse_read(e) {
                        Some(bytes) => {
                            f(crate::Gathered::Record(&bytes));
                            true
                        }
                        None => false,
                    },
                }));
            }
        }
        let readable = match opener {
            Some(_) => v.readable_in(opener, key),
            None => v.readable(self.at_rest.as_deref(), key),
        };
        Ok(Some(match readable {
            Some(bytes) => {
                f(crate::Gathered::Record(&bytes));
                true
            }
            None => false,
        }))
    }

    /// The projected form a resident `get_projected_at` would return: `None` if
    /// this segment holds no visible version, `Some(None)` for a tombstone,
    /// `Some(Some(_))` for a value. A paged segment is row form, so a present
    /// value is the whole record (`Projected::Record`) — but for a wide record
    /// sealed in chunks, which is the `props` it holds (`Projected::Columns`),
    /// opened from the chunks that hold them and its directory (ledger
    /// L-2338): reading `status` of a 330 KB record opened all of it.
    pub(crate) fn get_projected_at(
        &self,
        key: &LogicalKey,
        ts: u64,
        props: &[u32],
    ) -> Result<Option<Option<crate::segment::Projected>>, SstError> {
        Ok(self.get_at(key, ts)?.map(|v| {
            if let (true, Some(ct), Some(ar)) = (v.at_rest, v.value.as_deref(), self.at_rest.as_deref()) {
                if engram_crypto::envelope_is_chunked(ct) {
                    return match ar.open_projected(key, ct, props) {
                        Ok(Some(cols)) => Some(crate::segment::Projected::Columns(cols)),
                        // Shredded: the value no longer exists.
                        Ok(None) => None,
                        // Refused: latched in the key view, as a whole read's is.
                        Err(e) => crate::key_view::refuse_read(e).map(|b| crate::segment::Projected::Record(b.into_owned())),
                    };
                }
            }
            v.readable(self.at_rest.as_deref(), key)
                .map(|b| crate::segment::Projected::Record(b.into_owned()))
        }))
    }

    /// Call `f(key, versions)` for every key in `[lo, hi)`, in key order —
    /// paged equivalent of `Segment::range`. Fetches only the blocks that
    /// overlap the range (they are contiguous key ranges), through the cache.
    pub(crate) fn range_for_each(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        mut f: impl FnMut(&[u8], crate::Chain<'_>),
    ) -> Result<(), SstError> {
        self.range_for_each_until_in(lo, hi, false, |k, v| {
            f(k, v);
            true
        })
        .map(|_| ())
    }

    /// [`PagedSegment::range_for_each`] for a SPAN SCAN — the same keys in the
    /// same order, fetched through the cache's scan policy so that a walk of
    /// the whole segment neither promotes what it crosses nor evicts what a
    /// reader is using (see [`BlockCache::get_scan`]).
    pub(crate) fn range_for_each_scan(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        mut f: impl FnMut(&[u8], crate::Chain<'_>),
    ) -> Result<(), SstError> {
        self.range_for_each_until_in(lo, hi, true, |k, v| {
            f(k, v);
            true
        })
        .map(|_| ())
    }

    /// [`PagedSegment::range_for_each`] with an EARLY STOP: `f` answers
    /// whether to continue, and the call answers whether the walk ran to
    /// completion. The point of the variant is what it does NOT do: once the
    /// visitor stops, no further block is fetched, verified or decoded — a
    /// budgeted reader over a span of thousands of blocks pays for the blocks
    /// up to its budget, not for the span.
    pub(crate) fn range_for_each_until(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        scan: bool,
        f: impl FnMut(&[u8], crate::Chain<'_>) -> bool,
    ) -> Result<bool, SstError> {
        self.range_for_each_until_in(lo, hi, scan, f)
    }

    fn range_for_each_until_in(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        scan: bool,
        mut f: impl FnMut(&[u8], crate::Chain<'_>) -> bool,
    ) -> Result<bool, SstError> {
        // First block that can hold a key >= lo: block 0 when lo sorts before
        // every block, else the block covering lo — and NONE when lo is above
        // the segment's max key.
        //
        // `covering_block` answers `None` for both ends, which is right for a
        // point lookup ("not here") and wrong for a range if read as one
        // answer. This read every `None` as "before the first block" and
        // started at block 0; for a span above the segment no block's first
        // key reaches `hi` either, so the walk crossed the WHOLE segment and
        // kept nothing. On the SF3 store that was a 56 MB segment per
        // adjacency scan — 24.7M block visits in bi11's first leg.
        if self.index.is_empty() {
            return Ok(true);
        }
        let start = if lo < self.index[0].first_key.as_slice() {
            0
        } else {
            match self.covering_block(lo) {
                Some(bi) => bi,
                // The only `None` left: lo is past this segment's max key, so
                // nothing here is >= lo.
                None => return Ok(true),
            }
        };
        for bi in start..self.index.len() {
            // Blocks are sorted by first key; once a block starts at/after hi,
            // no later block can contribute.
            if let Some(h) = hi {
                if self.index[bi].first_key.as_slice() >= h {
                    break;
                }
            }
            let block = self.block_in(bi, scan)?;
            for (k, versions) in block.iter() {
                if k < lo {
                    continue;
                }
                if let Some(h) = hi {
                    if k >= h {
                        return Ok(true); // sorted within and across blocks
                    }
                }
                if !f(k, crate::Chain::Flat(versions)) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Decode every block into a full `(key -> chain)` map — the compactor's
    /// input, the paged analogue of `Segment::cloned_entries`. Loads the whole
    /// segment (compaction is not a steady-state read), verifying each block.
    pub(crate) fn decode_all(&self) -> Result<BTreeMap<LogicalKey, Vec<Version>>, SstError> {
        let mut out = BTreeMap::new();
        for bi in 0..self.index.len() {
            // Copied: compaction's input outlives the blocks it is read from.
            for (k, versions) in self.block(bi)?.iter() {
                out.insert(k.to_vec(), crate::Chain::Flat(versions).to_vec());
            }
        }
        Ok(out)
    }

    /// Every block of the file, read through the cache, verified and decoded
    /// as compaction reads them, as a resident
    /// [`Segment`](crate::segment::Segment). A value sealed at rest
    /// stays sealed: a block is decoded, not opened. What the `paged_decode`
    /// fuzz target holds to the resident reader's answer for the same file.
    pub fn to_resident(&self) -> Result<crate::segment::Segment, SstError> {
        Ok(crate::segment::Segment::new(self.seq, self.decode_all()?))
    }
}

/// `why` a value at `key` did not open, naming the key generation `epoch` it is
/// sealed under: what a copy of the keys lacks.
pub(crate) fn under_what(
    key: &[u8],
    epoch: Option<engram_crypto::KeyEpoch>,
    why: crate::AtRestError,
) -> crate::AtRestError {
    match (engram_key::KeyPrefix::decode(key), epoch) {
        (Some((graph, _)), Some(epoch)) => crate::AtRestError::NoKey(format!(
            "the key of {} is not among the keys given, or is another there",
            engram_crypto::KeyId::in_namespace(graph.realm, graph.namespace, epoch)
        )),
        _ => why,
    }
}

// ── positioned reads (pread / seek_read), thread-safe on a shared handle ─────

#[cfg(unix)]
fn pread_exact(file: &File, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(windows)]
fn pread_exact(file: &File, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        let n = file.seek_read(&mut buf[done..], offset + done as u64)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "short positioned read",
            ));
        }
        done += n;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Store, StoredValue};
    use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};

    fn pfx() -> KeyPrefix {
        KeyPrefix {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: Kind::NODE,
            partition: Partition(1),
        }
    }

    /// Build a real sealed segment (its keys are FULL logical keys — the store
    /// prefixes realm/ns/kind/partition), write it to a temp file, return the
    /// resident segment plus the path.
    fn sealed_to_disk(name: &str, n: u32) -> (Store, std::path::PathBuf) {
        let s = Store::new();
        for i in 0..n {
            let k = format!("node-{i:05}").into_bytes();
            s.put(&pfx(), &k, StoredValue::Plain(vec![(i % 251) as u8; 64]))
                .expect("put");
        }
        // Multi-version chains on a few keys.
        for i in [3u32, 100, n - 1] {
            let k = format!("node-{i:05}").into_bytes();
            s.put(&pfx(), &k, StoredValue::Plain(vec![0xAA; 8]))
                .expect("overwrite");
        }
        s.seal().expect("seal");
        // The process's own: every run on the machine shares the temporary
        // directory (ledger L-1727).
        let path = std::env::temp_dir().join(format!("{}-{name}", std::process::id()));
        let segs = s.sealed_segments_for_test();
        let resident = segs[0].as_resident().expect("resident seal");
        crate::sst::write_segment_file(resident, &path).expect("write");
        (s, path)
    }

    fn touches(t: &engram_observe::Trace) -> u64 {
        ["paged.block cache hit", "paged.block cache miss"]
            .iter()
            .map(|c| t.counters().get(*c).copied().unwrap_or(0))
            .sum()
    }

    /// A WALK HOLDS AT MOST THE BLOCK IT IS IN (ledger L-2391): a block is
    /// read in place and nothing read from it points into it afterwards, so a
    /// walk across many blocks lets each go before it reads the next. Checked
    /// at every row: of the blocks the cache holds, at most one is held by
    /// anyone else, and once the walk is done none is.
    #[test]
    fn a_walk_holds_at_most_the_block_it_is_in() {
        let (_s, path) = sealed_to_disk("engram_paged_l2391_walk.seg", 3000);
        let cache = BlockCache::new(1 << 24);
        let paged = PagedSegment::open(&path, Arc::clone(&cache)).expect("open");
        assert!(paged.index.len() > 4, "the fixture: {} blocks", paged.index.len());
        let held_outside = |cache: &BlockCache| -> usize {
            cache
                .shards
                .iter()
                .map(|s| {
                    let s = s.lock().unwrap_or_else(|e| e.into_inner());
                    s.map.values().filter(|slot| Arc::strong_count(&slot.block) > 1).count()
                })
                .sum()
        };
        let (mut rows, mut most) = (0usize, 0usize);
        paged
            .range_for_each(&[], None, |_, _| {
                rows += 1;
                most = most.max(held_outside(&cache));
            })
            .expect("walk");
        assert_eq!(rows, 3000, "every row walked");
        assert!(cache.resident_bytes() > 0, "the fixture: the walk's blocks were admitted");
        assert_eq!(most, 1, "a walk held more than the block it was in");
        assert_eq!(held_outside(&cache), 0, "a block was held past the walk");
        let _ = std::fs::remove_file(&path);
    }

    /// Ledger L-2181: a file without a key filter — what every build before
    /// the filter wrote, and what this writer writes when not asked for one —
    /// opens with none, answers every key it holds, and reads the covering
    /// block for a key inside its range that it does not hold, as before.
    #[test]
    fn a_segment_without_a_key_filter_is_probed_by_its_range_as_before() {
        let (s, _) = sealed_to_disk("engram_paged_l2181_plain_src.seg", 500);
        let segs = s.sealed_segments_for_test();
        let resident = segs[0].as_resident().expect("resident");
        let mut w = crate::sst::SegmentWriter::sealing(resident.seq, None).expect("a writer");
        for (k, v) in resident.row_entries() {
            w.push(k, v).expect("push");
        }
        let path = std::env::temp_dir().join(format!("{}-engram_paged_l2181_plain.seg", std::process::id()));
        std::fs::write(&path, w.finish()).expect("write");
        let paged = PagedSegment::open(&path, BlockCache::new(1 << 20)).expect("open");
        assert!(!paged.has_key_filter(), "a file written without a filter opens with none");
        for k in resident.row_entries().keys() {
            assert_eq!(paged.get_at(k, u64::MAX).expect("read"), resident.get_at(k, u64::MAX));
        }
        let mut absent = resident.row_entries().keys().nth(10).expect("a key").clone();
        absent.push(0); // sorts after its key and before the next: in range, held by none
        let (got, t) = engram_observe::with_trace(|| paged.get_at(&absent, u64::MAX).expect("read"));
        assert_eq!(got, None);
        assert_eq!(touches(&t), 1, "an absent key in range reads its covering block, as before the filter");
        let _ = std::fs::remove_file(&path);
    }

    /// A file with one answers every key it holds through the filter, and a
    /// key inside its range that it does not hold reads no block — but for
    /// the filter's false positives, about one in a hundred.
    #[test]
    fn a_segment_with_a_key_filter_reads_no_block_for_a_key_it_does_not_hold() {
        let (s, path) = sealed_to_disk("engram_paged_l2181_filtered.seg", 500);
        let segs = s.sealed_segments_for_test();
        let resident = segs[0].as_resident().expect("resident");
        let paged = PagedSegment::open(&path, BlockCache::new(1 << 20)).expect("open");
        assert!(paged.has_key_filter(), "a spilled segment carries a filter");
        for k in resident.row_entries().keys() {
            assert_eq!(paged.get_at(k, u64::MAX).expect("read"), resident.get_at(k, u64::MAX), "no false negative");
        }
        let absent: Vec<LogicalKey> = resident
            .row_entries()
            .keys()
            .map(|k| {
                let mut a = k.clone();
                a.push(0);
                a
            })
            .collect();
        let (found, t) = engram_observe::with_trace(|| {
            absent.iter().filter(|k| paged.get_at(k, u64::MAX).expect("read").is_some()).count()
        });
        assert_eq!(found, 0);
        assert!(
            touches(&t) < 25,
            "{} of {} absent keys in range read a block through the filter",
            touches(&t),
            absent.len()
        );
        let mut cursor = None;
        let mut opener = None;
        let (seen, t) = engram_observe::with_trace(|| {
            absent
                .iter()
                .filter(|k| paged.visit_at_with_cursor(k, u64::MAX, &mut cursor, &mut opener, |_| {}).expect("visit").is_some())
                .count()
        });
        assert_eq!(seen, 0);
        assert!(touches(&t) < 25, "the gather's point reads ask the filter too");
        let _ = std::fs::remove_file(&path);
    }

    /// The format probe counter (`crate::Probe`): what a segment with a key
    /// filter and one without answered each point read, counted by kind on
    /// the reading thread, through the single get, the gather's run and the
    /// projected run. The file without a filter stands where the base past
    /// the filter's key limit stands. A key outside a segment's keys is not
    /// counted; an absent key read from a cached block counts no disk read;
    /// and what a read counted reaches the process-wide totals as the read
    /// ends, and as its thread ends. A count is
    /// `[skipped, found, false, bare found, bare empty, bare empty from disk]`.
    #[test]
    fn a_point_read_counts_what_each_segment_answered() {
        use std::sync::atomic::Ordering::Relaxed;
        let (s, path) = sealed_to_disk("engram_paged_probe_counts.seg", 500);
        let segs = s.sealed_segments_for_test();
        let resident = segs[0].as_resident().expect("resident");
        let mut w = crate::sst::SegmentWriter::sealing(resident.seq, None).expect("a writer");
        for (k, v) in resident.row_entries() {
            w.push(k, v).expect("push");
        }
        let bare_path = std::env::temp_dir().join(format!("{}-engram_paged_probe_counts_bare.seg", std::process::id()));
        std::fs::write(&bare_path, w.finish()).expect("write");
        let filtered = PagedSegment::open(&path, BlockCache::new(1 << 20)).expect("open");
        let bare = PagedSegment::open(&bare_path, BlockCache::new(1 << 20)).expect("open");
        assert!(filtered.has_key_filter(), "a spilled segment carries a filter");
        assert!(!bare.has_key_filter(), "a file written without a filter opens with none");
        let held: Vec<LogicalKey> = resident.row_entries().keys().cloned().collect();
        let n = held.len() as u64;
        // Each sorts after its key and before the next: inside the keys, held
        // by none. The last key's would sort past the greatest, outside them.
        let absent: Vec<LogicalKey> = held[..held.len() - 1]
            .iter()
            .map(|k| {
                let mut a = k.clone();
                a.push(0);
                a
            })
            .collect();
        let m = absent.len() as u64;
        let outside: [LogicalKey; 2] = [b"\x00".to_vec(), vec![0xFF; 64]];
        crate::take_probe_counts();

        // Every key: each held a row; each block came from disk once, which a
        // found key does not count.
        for k in &held {
            assert!(bare.get_at(k, u64::MAX).expect("read").is_some());
        }
        assert_eq!(crate::take_probe_counts(), [0, 0, 0, n, 0, 0]);
        // The absent keys, every block now cached: each a block searched that
        // a filter would have answered without, none read from disk.
        for k in &absent {
            assert_eq!(bare.get_at(k, u64::MAX).expect("read"), None);
        }
        assert_eq!(crate::take_probe_counts(), [0, 0, 0, 0, m, 0]);
        // Outside the keys, answered by the bounds: not counted, either file.
        for k in &outside {
            assert_eq!(bare.get_at(k, u64::MAX).expect("read"), None);
            assert_eq!(filtered.get_at(k, u64::MAX).expect("read"), None);
        }
        assert_eq!(crate::take_probe_counts(), [0; 6]);

        // An absent key over a cold cache: its block from disk, then, asked
        // again, from the cache.
        let cold = PagedSegment::open(&bare_path, BlockCache::new(1 << 20)).expect("open");
        assert_eq!(cold.get_at(&absent[0], u64::MAX).expect("read"), None);
        assert_eq!(crate::take_probe_counts(), [0, 0, 0, 0, 1, 1]);
        assert_eq!(cold.get_at(&absent[0], u64::MAX).expect("read"), None);
        assert_eq!(crate::take_probe_counts(), [0, 0, 0, 0, 1, 0]);

        // The filtered file: every key found; of the absent keys, the filter
        // rules out every one it does not let through.
        for k in &held {
            assert!(filtered.get_at(k, u64::MAX).expect("read").is_some());
        }
        assert_eq!(crate::take_probe_counts(), [0, n, 0, 0, 0, 0]);
        let filter = filtered.filter.as_ref().expect("a filter");
        let through = absent.iter().filter(|k| filter.may_contain(k)).count() as u64;
        for k in &absent {
            assert_eq!(filtered.get_at(k, u64::MAX).expect("read"), None);
        }
        assert_eq!(crate::take_probe_counts(), [m - through, 0, through, 0, 0, 0]);

        // The gather's run over a cold cache, its cursor keeping the block it
        // fetched: each block from disk for the first absent key it covers,
        // from the cursor for the rest.
        let cold = PagedSegment::open(&bare_path, BlockCache::new(1 << 20)).expect("open");
        let mut blocks: Vec<usize> = absent.iter().map(|k| cold.block_at_or_below(k)).collect();
        blocks.dedup();
        assert!(blocks.len() > 1, "the keys fill more than one block");
        let (mut cursor, mut opener) = (None, None);
        for k in &absent {
            let seen = cold.visit_at_with_cursor(k, u64::MAX, &mut cursor, &mut opener, |_| {}).expect("visit");
            assert_eq!(seen, None);
        }
        assert_eq!(crate::take_probe_counts(), [0, 0, 0, 0, m, blocks.len() as u64]);
        // The projected run: every key found.
        let (mut cursor, mut opener) = (None, None);
        for k in &held {
            let seen = cold
                .visit_projected_at_with_cursor(k, u64::MAX, &mut cursor, &mut opener, &[], false, |_| {})
                .expect("visit");
            assert_eq!(seen, Some(true));
        }
        assert_eq!(crate::take_probe_counts(), [0, 0, 0, n, 0, 0]);

        // A read's end adds what this thread counted to the totals, and leaves
        // none of it behind. Other tests' reads only add to the totals.
        let unflushed = || crate::PROBE_TALLY.with(|t| t.counts.iter().map(std::cell::Cell::get).collect::<Vec<u64>>());
        let before = crate::SEGMENT_PROBES_BARE_FOUND.load(Relaxed);
        let waiting = unflushed()[3];
        assert!(waiting >= 2 * n, "this thread's bare reads wait in its tally until a read ends");
        drop(crate::ProbeFlush);
        assert_eq!(unflushed(), vec![0; 6], "a read's end leaves nothing in the tally");
        assert!(crate::SEGMENT_PROBES_BARE_FOUND.load(Relaxed) - before >= waiting);
        // A thread that ends with counts no read's end added adds them.
        let before = crate::SEGMENT_PROBES_BARE_FOUND.load(Relaxed);
        std::thread::scope(|sc| {
            sc.spawn(|| {
                for k in &held {
                    assert!(bare.get_at(k, u64::MAX).expect("read").is_some());
                }
            })
            .join()
            .expect("the reading thread");
        });
        assert!(crate::SEGMENT_PROBES_BARE_FOUND.load(Relaxed) - before >= n, "an ending thread adds its tally");
        crate::take_probe_counts();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&bare_path);
    }

    /// The M1 gate at segment granularity: a real sealed segment read
    /// block-by-block through a cache SMALLER than the data answers `get_at`
    /// identically to the resident segment — proving fault-in, eviction,
    /// re-fetch and BLAKE3 verification all preserve results. Queried with the
    /// REAL logical keys (from the resident segment), so it is not vacuous.
    #[test]
    fn paged_get_at_equals_resident_under_a_small_cache() {
        let (s, path) = sealed_to_disk("engram_paged_m1_roundtrip.seg", 500);
        let segs = s.sealed_segments_for_test();
        let resident = segs[0].as_resident().expect("resident");
        let entries: Vec<(LogicalKey, Vec<Version>)> = resident
            .row_entries()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        // ~40 KiB of data; an 8 KiB cache forces eviction and re-fetch.
        let cache = BlockCache::new(8 * 1024);
        let (_, trace) = engram_observe::with_trace(|| {
            let paged = PagedSegment::open(&path, cache).expect("open paged");
            assert_eq!(paged.seq(), resident.seq);

            let mut any_some = false;
            for (k, versions) in &entries {
                for v in versions {
                    for probe in [v.commit_ts.saturating_sub(1), v.commit_ts, v.commit_ts + 1] {
                        let got = paged.get_at(k, probe).expect("paged read");
                        assert_eq!(got, resident.get_at(k, probe), "paged vs resident disagree");
                    }
                }
                let hi = paged.get_at(k, u64::MAX).expect("paged read");
                assert_eq!(hi, resident.get_at(k, u64::MAX));
                any_some |= hi.is_some();
            }
            // Not vacuous: the real keys actually resolve to values.
            assert!(any_some, "test is vacuous — no key returned a value");
            // A key sorting before every block, and one after the last: absent.
            assert_eq!(paged.get_at(&b"\x00".to_vec(), u64::MAX).unwrap(), None);
            assert_eq!(paged.get_at(&vec![0xFFu8; 64], u64::MAX).unwrap(), None);
        });

        // The cache was actually exercised: misses (fault-ins), evictions (cache
        // < data), and at least one hit (a block re-read while still resident).
        let c = trace.counters();
        assert!(
            c.get("paged.block cache miss").copied().unwrap_or(0) > 0,
            "no misses"
        );
        assert!(
            c.get("paged.block evicted").copied().unwrap_or(0) > 0,
            "cache never evicted"
        );
        assert!(
            c.get("paged.block cache hit").copied().unwrap_or(0) > 0,
            "no cache hits"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// The rebuild-scan pin: a reader's working set is resident in a cache
    /// SMALLER than the segment; a whole-segment walk under the scan policy
    /// (what an adjacency rebuild does) runs through it; afterwards the
    /// working set's reads still hit — `paged.block cache miss` is unchanged
    /// for them — and the walk bypassed the full cache rather than churning it.
    #[test]
    fn a_rebuild_scan_leaves_the_working_set_hitting() {
        let (s, path) = sealed_to_disk("engram_paged_scan_working_set.seg", 3000);
        let segs = s.sealed_segments_for_test();
        let resident = segs[0].as_resident().expect("resident");
        let keys: Vec<LogicalKey> = resident.row_entries().keys().cloned().collect();
        // ~22 blocks of ~16 KiB behind a single-shard cache that holds five:
        // the three-block working set fits, the segment does not.
        let cache = BlockCache::with_shards(96 * 1024, 1);
        let paged = PagedSegment::open(&path, Arc::clone(&cache)).expect("open");
        // The working set: three keys far apart, each read twice (the
        // re-reference that makes them the working set).
        let ws = [&keys[10], &keys[keys.len() / 2], &keys[keys.len() - 10]];
        for _ in 0..2 {
            for k in ws {
                assert!(paged.get_at(k, u64::MAX).expect("read").is_some());
            }
        }
        let (rows, trace) = engram_observe::with_trace(|| {
            let mut rows = 0usize;
            paged
                .range_for_each_scan(&[], None, |_, _| rows += 1)
                .expect("scan");
            rows
        });
        assert_eq!(rows, keys.len(), "the scan must visit every row");
        let c = trace.counters();
        assert!(
            c.get("paged.block scan bypassed the cache")
                .copied()
                .unwrap_or(0)
                > 0,
            "vacuous: the cache was not smaller than the segment: {c:?}"
        );
        let (_, trace) = engram_observe::with_trace(|| {
            for k in ws {
                assert!(paged.get_at(k, u64::MAX).expect("read").is_some());
            }
        });
        let c = trace.counters();
        assert_eq!(
            c.get("paged.block cache miss").copied().unwrap_or(0),
            0,
            "the rebuild scan evicted a working-set block: {c:?}"
        );
        assert_eq!(c.get("paged.pread").copied().unwrap_or(0), 0);
        let _ = std::fs::remove_file(&path);
    }

    /// The 2 GB-cache pin: a walk of a segment SMALLER than the cache leaves
    /// it resident, so the next walk performs no `pread` at all. Under the old
    /// unconditional probation drain the second walk re-faulted ~90% of it.
    #[test]
    fn a_scan_under_a_cache_with_room_makes_the_next_scan_free() {
        let (_s, path) = sealed_to_disk("engram_paged_scan_room.seg", 3000);
        let cache = BlockCache::with_shards(4 << 20, 1);
        let paged = PagedSegment::open(&path, cache).expect("open");
        let (first, trace) = engram_observe::with_trace(|| {
            let mut rows = 0usize;
            paged
                .range_for_each_scan(&[], None, |_, _| rows += 1)
                .expect("scan");
            rows
        });
        let preads = trace.counters().get("paged.pread").copied().unwrap_or(0);
        assert!(preads > 1, "vacuous: a one-block segment");
        let (second, trace) = engram_observe::with_trace(|| {
            let mut rows = 0usize;
            paged
                .range_for_each_scan(&[], None, |_, _| rows += 1)
                .expect("scan");
            rows
        });
        assert_eq!(first, second);
        let c = trace.counters();
        assert_eq!(
            c.get("paged.pread").copied().unwrap_or(0),
            0,
            "the second scan re-faulted blocks the cache had room for: {c:?}"
        );
        assert_eq!(
            c.get("paged.block cache scan hit").copied().unwrap_or(0),
            preads
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A corrupt on-disk block is caught at the `pread` that faults it in — a
    /// hard error, never a silent wrong/empty answer.
    #[test]
    fn a_corrupt_block_is_caught_on_fault_in() {
        let (s, path) = sealed_to_disk("engram_paged_m1_corrupt.seg", 300);
        // The first logical key lives in the FIRST data block (byte 0's block).
        let segs = s.sealed_segments_for_test();
        let first_key = segs[0]
            .as_resident()
            .expect("resident")
            .row_entries()
            .keys()
            .next()
            .expect("a key")
            .clone();

        // Flip a byte inside the first data block (byte 0 of the file).
        let mut bytes = std::fs::read(&path).expect("read");
        bytes[0] ^= 0xFF;
        std::fs::write(&path, &bytes).expect("rewrite");

        let cache = BlockCache::new(1024 * 1024);
        let paged = PagedSegment::open(&path, cache).expect("open: footer/index still valid");
        match paged.get_at(&first_key, u64::MAX) {
            Err(SstError::HashMismatch { at }) => {
                assert_ne!(at, u64::MAX, "a block, not the footer")
            }
            other => panic!("expected a block HashMismatch, got {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    /// A sealed segment of `rows`' writes, written to a file of the
    /// process's own named `name`.
    /// A SEGMENT'S SPARSE INDEX IS COUNTED WHILE IT IS OPEN (ledger L-2281):
    /// no less than a handle and a first key for every block, added at the
    /// open and taken out at the drop, whether or not a block was read. The
    /// figure is the process's, and other tests of this binary open segments
    /// beside this one: what is held here is that this segment's own figure
    /// is what a handle and a key a block come to, and that the process's
    /// figure is no less than it while the segment is open.
    #[test]
    fn a_segments_sparse_index_is_counted_while_it_is_open() {
        let (_store, path) = sealed_to_disk("index-bytes", 20_000);
        let paged = PagedSegment::open(&path, BlockCache::new(1 << 20)).expect("open");
        let blocks = paged.index.len();
        assert!(blocks >= 8, "the premise: a segment of several blocks, not {blocks}");
        let least = blocks * std::mem::size_of::<BlockHandle>() + paged.index.iter().map(|h| h.first_key.len()).sum::<usize>();
        assert!(paged.index_bytes as usize >= least, "{} bytes counted for {blocks} blocks, {least} at least", paged.index_bytes);
        assert!(
            paged.index_bytes as usize <= 4 * least,
            "{} bytes counted for {blocks} blocks whose handles and keys are {least}",
            paged.index_bytes
        );
        let held = crate::SEGMENT_INDEX_BYTES.load(std::sync::atomic::Ordering::Relaxed);
        assert!(held >= paged.index_bytes, "the process holds {held}, this segment {}", paged.index_bytes);
        // Opened twice, counted twice: each open holds an index of its own.
        let twin = PagedSegment::open(&path, BlockCache::new(1 << 20)).expect("open the same file again");
        assert_eq!(twin.index_bytes, paged.index_bytes);
        let both = crate::SEGMENT_INDEX_BYTES.load(std::sync::atomic::Ordering::Relaxed);
        assert!(both >= 2 * paged.index_bytes, "the process holds {both}, the two {}", 2 * paged.index_bytes);
    }

    fn segment_of(name: &str, rows: impl Fn(&Store)) -> std::path::PathBuf {
        let s = Store::new();
        rows(&s);
        s.seal().expect("seal");
        let path = std::env::temp_dir().join(format!("{}-{name}", std::process::id()));
        let segs = s.sealed_segments_for_test();
        let resident = segs[0].as_resident().expect("resident seal");
        crate::sst::write_segment_file(resident, &path).expect("write");
        path
    }

    /// What every block of `paged` costs in the cache once decoded, each
    /// faulted in.
    fn every_block_decoded(paged: &PagedSegment) -> usize {
        (0..paged.index.len())
            .map(|bi| block_size(&paged.block(bi).expect("a block")))
            .sum()
    }

    /// THE DECODED BOUND IS NEVER SHORT. A cache counts as room only what
    /// its open segments' blocks can still fill (ledger L-1975's review),
    /// each segment's taken at the bound its index and footer give before a
    /// block is read: a bound short of the charge would count room short,
    /// and a derived build would be admitted past the low-water mark. Over
    /// rows of 64-byte values with overwrites, and over short keys with
    /// empty values, tombstones and chains of versions — the shape that
    /// costs most decoded for its bytes on disk — every block faulted in
    /// costs no more than the bound, and the bound is not so loose that it
    /// counts nothing: within twice the charge.
    #[test]
    fn a_segments_decoded_bound_is_never_less_than_what_its_blocks_cost_in_the_cache() {
        let wide = sealed_to_disk("engram_paged_bound_wide.seg", 2_000).1;
        let narrow = segment_of("engram_paged_bound_narrow.seg", |s| {
            for i in 0..3_000u32 {
                let k = i.to_be_bytes();
                s.put(&pfx(), &k, StoredValue::Plain(Vec::new())).expect("put");
                if i % 3 == 0 {
                    s.put(&pfx(), &k, StoredValue::Plain(vec![1])).expect("overwrite");
                }
                if i % 5 == 0 {
                    let _ = s.delete(&pfx(), &k);
                }
            }
        });
        for path in [wide, narrow] {
            let cache = BlockCache::new(64 << 20);
            let paged = PagedSegment::open(&path, Arc::clone(&cache)).expect("open paged");
            let bound = cache.fillable_bytes();
            let charged = every_block_decoded(&paged) as u64;
            let resident = cache.resident_bytes() as u64;
            drop(paged);
            let _ = std::fs::remove_file(&path);
            assert_eq!(resident, charged, "the fixture: every block is held, as charged");
            assert!(charged <= bound, "{path:?}: its blocks cost {charged} bytes decoded, past the bound of {bound}");
            assert!(bound <= 2 * charged, "{path:?}: a bound of {bound} bytes for blocks that cost {charged}");
        }
    }

    /// A CLOSED SEGMENT'S BLOCKS LEAVE THE CACHE (ledger L-2015). Eviction
    /// runs only when a shard is past its target, and the blocks are keyed
    /// by segment and offset: once a compaction replaced a segment, its
    /// decoded blocks stayed resident until eviction reached them, and in a
    /// cache under its target never did — memory held for nothing, which the
    /// memory line reported as cache. Its last open let go of, a segment's
    /// blocks go with it, and the cache's resident bytes fall by them; one
    /// still open keeps its own.
    #[test]
    fn a_closed_segments_blocks_leave_the_cache() {
        let path = sealed_to_disk("engram_paged_closed.seg", 2_000).1;
        let cache = BlockCache::new(64 << 20);
        let paged = PagedSegment::open(&path, Arc::clone(&cache)).expect("open paged");
        let twin = PagedSegment::open(&path, Arc::clone(&cache)).expect("open the same file again");
        for bi in 0..paged.index.len() {
            paged.block(bi).expect("a block");
        }
        let held = cache.resident_bytes();
        assert!(held > 0 && held < cache.target_bytes(), "the fixture: blocks held, under the target");
        drop(twin);
        assert_eq!(cache.resident_bytes(), held, "a segment still open lost its blocks when its twin closed");
        drop(paged);
        assert_eq!(cache.resident_bytes(), 0, "a closed segment's blocks stayed in a cache under its target");
        assert_eq!(cache.room_to_fill_bytes(), 0, "nothing open, nothing to fill");
        let _ = std::fs::remove_file(&path);
    }

    /// THE ROOM A CACHE COUNTS IS WHAT ITS OPEN SEGMENTS CAN STILL FAULT IN.
    /// The server judges every derived build with the room the block cache
    /// will take; a cache whose budget is more than its store's blocks
    /// decoded never reaches its target, and the room past them is memory
    /// the process will never hold. The room is the target's, as far as the
    /// blocks of the segments open against the cache that it does not hold
    /// yet go: all of a segment's at first, less each block faulted in,
    /// none of a closed segment's, whose blocks leave the cache as it
    /// closes (ledger L-2015), so it counts no room, and one open's for a
    /// segment opened twice. Under a budget smaller than the segment, the
    /// target's room.
    #[test]
    fn a_caches_room_is_what_its_open_segments_can_still_fault_in() {
        let path = sealed_to_disk("engram_paged_room.seg", 2_000).1;
        let cache = BlockCache::new(64 << 20);
        let target = cache.target_bytes();
        assert_eq!(cache.room_to_fill_bytes(), 0, "a cache no segment is open against has nothing to fill");
        let paged = PagedSegment::open(&path, Arc::clone(&cache)).expect("open paged");
        let bound = cache.fillable_bytes() as usize;
        assert!(bound > 0 && bound < target, "the fixture: a segment far smaller than the budget");
        assert_eq!(cache.room_to_fill_bytes(), bound, "nothing faulted in: the whole segment's blocks are the room");
        let half = paged.index.len() / 2;
        for bi in 0..half {
            paged.block(bi).expect("a block");
        }
        let resident = cache.resident_bytes();
        assert!(resident > 0, "the fixture: blocks faulted in");
        // Its unread blocks' share of its bound, never more than the bound
        // less what it holds (the post-RC 3o review).
        let blocks = paged.index.len();
        let room = (bound - resident).min((bound * (blocks - half)).div_ceil(blocks));
        assert_eq!(cache.room_to_fill_bytes(), room, "each block faulted in is room no longer");
        let twin = PagedSegment::open(&path, Arc::clone(&cache)).expect("open the same file again");
        assert_eq!(cache.fillable_bytes() as usize, bound, "a segment opened twice shares its blocks: counted once");
        drop(twin);
        assert_eq!(cache.room_to_fill_bytes(), room, "one open let go of, the other still counts");
        drop(paged);
        // Closed, its blocks left the cache (ledger L-2015): nothing held,
        // and nothing open to fill.
        assert_eq!(cache.resident_bytes(), 0, "a closed segment's blocks are still held");
        assert_eq!(cache.room_to_fill_bytes(), 0, "a closed segment's blocks were counted as room the cache can fill");
        // Opened again: its every block is room once more.
        let paged = PagedSegment::open(&path, Arc::clone(&cache)).expect("open again");
        assert_eq!(cache.room_to_fill_bytes(), bound, "the reopened segment's blocks are its room");
        drop(paged);
        // A budget smaller than the segment: the target's room.
        let small = BlockCache::new(128 * 1024);
        let paged = PagedSegment::open(&path, Arc::clone(&small)).expect("open under a small cache");
        assert!(small.fillable_bytes() as usize > small.target_bytes(), "the fixture: a segment past the budget");
        paged.block(0).expect("a block");
        let (target, resident) = (small.target_bytes(), small.resident_bytes());
        assert!(resident > 0 && resident < target, "the fixture: a block held, under the target");
        assert_eq!(small.room_to_fill_bytes(), target - resident);
        drop(paged);
        let _ = std::fs::remove_file(&path);
    }

    /// A SEGMENT WHOSE EVERY BLOCK IS RESIDENT LEAVES THE CACHE NO ROOM
    /// (ledger L-2065). A segment's decoded bound is an upper bound of up to
    /// twice what its blocks cost in the cache, and its room was the bound
    /// less what the cache held of it: with every block faulted in, the
    /// bound's slack stayed room for the life of the process, and builds
    /// judged with it were declined under the mark. Every block of a segment
    /// faulted in: no room.
    #[test]
    fn a_segment_whose_every_block_is_resident_leaves_the_cache_no_room() {
        let path = sealed_to_disk("engram_paged_room_full.seg", 2_000).1;
        let cache = BlockCache::new(64 << 20);
        let paged = PagedSegment::open(&path, Arc::clone(&cache)).expect("open paged");
        for bi in 0..paged.index.len() {
            paged.block(bi).expect("a block");
        }
        let resident = cache.resident_bytes() as u64;
        assert!(
            resident > 0 && resident < cache.fillable_bytes(),
            "the fixture: the segment's bound ({}) is more than its blocks cost resident ({resident})",
            cache.fillable_bytes()
        );
        assert_eq!(
            cache.room_to_fill_bytes(),
            0,
            "a segment every block of which is resident was counted as room the cache can fill: its bound's slack"
        );
        drop(paged);
        let _ = std::fs::remove_file(&path);
    }

    /// A SEGMENT WITH ALL BUT ONE BLOCK RESIDENT LEAVES THE CACHE ONE BLOCK'S
    /// ROOM (the post-RC 3o review of ledger L-2065). A partly resident
    /// segment's room was its decoded bound less what the cache held of it,
    /// so a segment one block short of resident kept nearly the whole of the
    /// bound's slack as room, and builds judged with it were declined under
    /// the mark as before. Every block but the last faulted in: the room is at
    /// most its bound's share for one block, and not nothing.
    #[test]
    fn a_segment_with_all_but_one_block_resident_leaves_the_cache_one_blocks_room() {
        let path = sealed_to_disk("engram_paged_room_all_but_one.seg", 2_000).1;
        let cache = BlockCache::new(64 << 20);
        let paged = PagedSegment::open(&path, Arc::clone(&cache)).expect("open paged");
        let blocks = paged.index.len();
        assert!(blocks >= 4, "the fixture: a segment of several blocks, not {blocks}");
        for bi in 0..blocks - 1 {
            paged.block(bi).expect("a block");
        }
        let bound = cache.fillable_bytes() as usize;
        let one = bound.div_ceil(blocks);
        let room = cache.room_to_fill_bytes();
        assert!(
            room > 0 && room <= one,
            "a segment one block short of resident left {room} bytes of room against {one} for its last block: its \
             bound less what it held ({}) kept the bound's slack",
            bound - cache.resident_bytes()
        );
        drop(paged);
        let _ = std::fs::remove_file(&path);
    }

    /// A RUN READ ONCE TURNS NO BLOCK OUT (ledger L-2708): a label's records read
    /// for a column of them go past a full cache, and a block read before is in it
    /// still. Read as point reads, the run's blocks turned it out.
    #[test]
    fn a_run_read_once_turns_no_block_out_of_a_full_cache() {
        let s = Store::new();
        let keys: Vec<Vec<u8>> = (0..8_000u32).map(|i| format!("node-{i:05}").into_bytes()).collect();
        for k in &keys {
            s.put(&pfx(), k, StoredValue::Plain(vec![7; 200])).expect("put");
        }
        let dir = std::env::temp_dir().join(format!("{}-engram_paged_read_once", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let _cache = s.into_paged(&dir, 128 * 1024).expect("paged");
        let hot = &keys[..1];
        s.get_many_projected_with(&pfx(), hot, &[1], |_, _| {});
        let mut seen = 0;
        s.get_many_projected_once_with(&pfx(), &keys, &[1], |_, _| seen += 1);
        assert_eq!(seen, keys.len(), "every record is handed over");
        let (_, t) = engram_observe::with_trace(|| s.get_many_projected_with(&pfx(), hot, &[1], |_, _| {}));
        let _ = std::fs::remove_dir_all(&dir);
        let reads = t.counters().get("paged.pread").copied().unwrap_or(0);
        assert_eq!(reads, 0, "a run read once turned blocks out of the cache");
    }
}

#[cfg(test)]
mod cache_tests {
    //! The block cache's S3-FIFO admission must be SCAN-RESISTANT: a one-shot
    //! scan of many blocks must not evict a repeatedly-used hot working set.

    use super::*;

    fn block(tag: u8) -> Block {
        Arc::new(sst::FlatBlock::of_entries(&[(vec![tag], vec![])]))
    }

    /// A hot set read once a pass, wider than probation, under a main queue a
    /// walk filled (ledger L-2173): each pass read every block once, so each
    /// re-entered probation and died there unread, and the walk's blocks kept
    /// `main`. The ghost queue remembers the keys probation let go, and a
    /// block read again while remembered goes to `main`: the set is resident
    /// from its third pass.
    #[test]
    fn a_block_read_again_after_probation_let_it_go_is_kept() {
        // One shard, budget 1000 bytes: probation ~100 bytes (2 blocks of 50).
        let cache = BlockCache::with_shards(1000, 1);
        const SZ: usize = 50;
        // A walk read 20 blocks a record at a time: each touched again while
        // in probation, so each was promoted to main as the cache filled.
        for off in 0..20u64 {
            cache.insert(2, off, block(0), SZ);
            assert!(cache.get(2, off).is_some());
        }
        let hot: Vec<u64> = (100..112).collect();
        let pass = |cache: &BlockCache| -> usize {
            let mut misses = 0;
            for &off in &hot {
                if cache.get(1, off).is_none() {
                    misses += 1;
                    cache.insert(1, off, block(off as u8), SZ);
                }
            }
            misses
        };
        assert_eq!(pass(&cache), hot.len(), "the first pass is cold");
        pass(&cache);
        for i in 0..3 {
            assert_eq!(pass(&cache), 0, "pass {} after the second missed", i + 3);
        }
        let walk_left = (0..20u64).filter(|&off| cache.get(2, off).is_some()).count();
        assert!(walk_left <= 8, "the walk's blocks held main: {walk_left} of 20 left");
    }

    /// A walk reads a block's records in a row, one read each (ledger L-2173):
    /// one reference, not one a record. Counted as re-references they
    /// promoted every block the walk crossed into `main` and displaced the
    /// working set there.
    #[test]
    fn a_walk_reading_a_blocks_records_in_a_row_does_not_promote_it() {
        let cache = BlockCache::with_shards(1000, 1);
        const SZ: usize = 50;
        let hot: Vec<u64> = (0..6).collect();
        for &off in &hot {
            cache.insert(1, off, block(off as u8), SZ);
        }
        for _ in 0..2 {
            for &off in &hot {
                assert!(cache.get(1, off).is_some());
            }
        }
        // Forty blocks of five records each: a miss, then four reads in a row.
        for off in 0..40u64 {
            cache.insert(2, off, block(0), SZ);
            for _ in 0..4 {
                assert!(cache.get(2, off).is_some());
            }
        }
        let resident = hot.iter().filter(|&&off| cache.get(1, off).is_some()).count();
        assert_eq!(resident, hot.len(), "the walk's blocks displaced the hot set");
        // The walk's blocks were never promoted: a second walk takes the room
        // the first one's last blocks held in probation, and the hot set stays.
        for off in 100..140u64 {
            cache.insert(2, off, block(0), SZ);
            for _ in 0..4 {
                assert!(cache.get(2, off).is_some());
            }
        }
        let first_left = (0..40u64).filter(|&off| cache.get(2, off).is_some()).count();
        assert_eq!(first_left, 0, "the first walk's blocks were kept past a second");
        let resident = hot.iter().filter(|&&off| cache.get(1, off).is_some()).count();
        assert_eq!(resident, hot.len(), "the second walk displaced the hot set");
    }

    /// A scan read twice, wider than the shard holds blocks, is still not the
    /// working set: its keys age out of the ghost queue before it repeats, so
    /// its second pass is not admitted to `main` and the hot set stays.
    #[test]
    fn a_scan_read_twice_wider_than_the_cache_is_not_kept() {
        let cache = BlockCache::with_shards(1000, 1);
        const SZ: usize = 50;
        let hot: Vec<u64> = (0..10).collect();
        for _ in 0..3 {
            for &off in &hot {
                if cache.get(1, off).is_none() {
                    cache.insert(1, off, block(off as u8), SZ);
                }
                assert!(cache.get(1, off).is_some());
            }
        }
        for _ in 0..2 {
            for off in 0..(4 * GHOST_MIN as u64) {
                if cache.get(3, off).is_none() {
                    cache.insert(3, off, block(0), SZ);
                }
            }
        }
        let resident = hot.iter().filter(|&&off| cache.get(1, off).is_some()).count();
        assert_eq!(resident, hot.len(), "a scan read twice displaced the hot set");
    }

    #[test]
    fn s3fifo_scan_does_not_evict_the_hot_set() {
        // One shard, budget 1000 bytes (~20 × 50), small (probation) ~100 = 2 blocks.
        let cache = BlockCache::with_shards(1000, 1);
        const SZ: usize = 50;

        // Admit a small hot working set and RE-REFERENCE each immediately (the
        // signal S3-FIFO promotes on) so it moves out of probation into main.
        for off in 0..5u64 {
            cache.insert(1, off, block(off as u8), SZ);
            assert!(cache.get(1, off).is_some(), "just-admitted hot block {off}");
        }
        // Touch them again — they are the hot working set.
        for _ in 0..2 {
            for off in 0..5u64 {
                assert!(
                    cache.get(1, off).is_some(),
                    "hot block {off} must be resident"
                );
            }
        }

        // A big one-shot scan: 60 distinct blocks, each fetched once (seq 2).
        for off in 0..60u64 {
            cache.insert(2, 1000 + off, block(0), SZ);
        }

        // The hot set survives (promoted to / kept in main), no block of it
        // evicted; the scan's blocks, each admission evicting only what it
        // needs, oldest unread first, hold no more than the room the hot set
        // leaves: fifteen of the shard's twenty (ledger L-2576's remedy).
        for off in 0..5u64 {
            assert!(
                cache.get(1, off).is_some(),
                "the scan evicted hot block {off} — cache is NOT scan-resistant"
            );
        }
        let scan_resident = (0..60u64)
            .filter(|&off| cache.get(2, 1000 + off).is_some())
            .count();
        assert!(
            scan_resident <= 15,
            "the scan holds more than the room the hot set leaves: {scan_resident} of its blocks"
        );
    }

    /// A FULL cache holding a reader's working set in `main`; a rebuild scan
    /// through the SCAN policy reads 60 blocks through it. Afterwards every
    /// working-set block still hits — `paged.block cache miss` does not move
    /// for them — and the scan admitted nothing (there was no room).
    #[test]
    fn a_scan_through_a_full_cache_bypasses_it_and_evicts_nothing() {
        let cache = BlockCache::with_shards(1000, 1);
        const SZ: usize = 50;
        // 18 hot blocks, re-referenced (hit: each read again among the
        // others, a read in a row of the block just admitted being the same
        // reference); 3 fillers push the shard over budget so the drain
        // PROMOTES the hot set into main and drops the un-hit fillers — the
        // steady state of a served graph.
        for off in 0..18u64 {
            cache.insert(1, off, block(off as u8), SZ);
        }
        for off in 0..18u64 {
            assert!(cache.get(1, off).is_some());
        }
        for off in 100..104u64 {
            cache.insert(1, off, block(0), SZ);
        }
        // Full, exactly: the hot set in main (900) + two fillers in probation.
        let (_, trace) = engram_observe::with_trace(|| {
            for off in 0..60u64 {
                if cache.get_scan(2, 1000 + off).is_none() {
                    cache.insert_scan(2, 1000 + off, block(0), SZ);
                }
            }
        });
        let c = trace.counters();
        assert_eq!(
            c.get("paged.block scan bypassed the cache")
                .copied()
                .unwrap_or(0),
            60,
            "every scan block must be read through, not admitted: {c:?}"
        );
        let (_, trace) = engram_observe::with_trace(|| {
            for off in 0..18u64 {
                assert!(
                    cache.get(1, off).is_some(),
                    "the scan evicted working-set block {off}"
                );
            }
        });
        assert_eq!(
            trace
                .counters()
                .get("paged.block cache miss")
                .copied()
                .unwrap_or(0),
            0,
            "a working-set read missed after the scan"
        );
        assert_eq!(
            (0..60u64)
                .filter(|&o| cache.get_scan(2, 1000 + o).is_some())
                .count(),
            0,
            "a scan block was admitted into a full cache"
        );
    }

    /// The 2 GB-cache case: a scan of a corpus SMALLER than the cache must
    /// leave it resident, so the next scan faults nothing. Under the old
    /// unconditional probation drain, 90% of it was dropped with the cache
    /// 90% empty.
    #[test]
    fn a_scan_with_room_leaves_the_corpus_resident() {
        let cache = BlockCache::with_shards(10_000, 1);
        for off in 0..60u64 {
            assert!(cache.get_scan(3, off).is_none());
            cache.insert_scan(3, off, block(0), 50);
        }
        let resident = (0..60u64)
            .filter(|&o| cache.get_scan(3, o).is_some())
            .count();
        assert_eq!(
            resident, 60,
            "a scan into free room must retain every block"
        );
        // And the plain path agrees: a one-touch block is not dropped while
        // there is room for it.
        for off in 0..60u64 {
            cache.insert(4, off, block(0), 50);
        }
        let resident = (0..60u64).filter(|&o| cache.get(4, o).is_some()).count();
        assert_eq!(
            resident, 60,
            "the plain admission dropped blocks with room to spare"
        );
    }

    /// A scan touch is NOT a re-reference: a probation block a scan crosses is
    /// dropped by the next drain, where the same block touched by a reader is
    /// promoted. This is the promotion pollution the scan policy exists to
    /// prevent.
    #[test]
    fn a_scan_touch_does_not_promote_a_probation_block() {
        let cache = BlockCache::with_shards(1000, 1);
        const SZ: usize = 50;
        cache.insert(1, 1, block(1), SZ); // touched by a reader below
        cache.insert(1, 2, block(2), SZ); // touched only by a scan below
        assert!(cache.get(1, 1).is_some());
        assert!(cache.get_scan(1, 2).is_some());
        // Fill past the budget so the probation queue drains.
        for off in 10..40u64 {
            cache.insert(1, off, block(0), SZ);
        }
        assert!(
            cache.get(1, 1).is_some(),
            "the reader-touched block must be promoted"
        );
        assert!(
            cache.get(1, 2).is_none(),
            "the scan-touched block must NOT be promoted"
        );
    }

    /// The bytes every block of `cache` holds, read through its shards.
    fn held(cache: &BlockCache) -> usize {
        cache.resident_bytes()
    }

    /// MEMORY PRESSURE LOWERS THE CACHE FIRST (ledger L-1976). The server's
    /// reclaim lowers a full cache's target: the blocks over it are evicted
    /// at once, and said, and the cache admits no more than the target
    /// after it, however many blocks are read. A cache that evicted only on
    /// insert, to a fixed budget, held its whole budget for the life of the
    /// process: the pod's 7,894 of 8,192 MB sat there while the governor
    /// refused every statement.
    #[test]
    fn a_lowered_target_evicts_down_to_it_and_admits_no_more_than_it() {
        let cache = BlockCache::with_shards_and_floor(1000, 1, 0);
        const SZ: usize = 50;
        for off in 0..20u64 {
            cache.insert(1, off, block(off as u8), SZ);
            assert!(cache.get(1, off).is_some());
        }
        assert_eq!(held(&cache), 1000, "the fixture: a full cache");
        let evicted = cache.set_target_bytes(400);
        assert_eq!(cache.target_bytes(), 400);
        assert!(
            held(&cache) <= 400,
            "a cache lowered to 400 bytes still holds {} (said it evicted {})",
            held(&cache),
            evicted.bytes
        );
        assert_eq!(evicted.bytes, 1000 - held(&cache), "what it says it evicted is what it let go of");
        assert_eq!(evicted.held, 0, "no reader held a block, and some were said to be held");
        for off in 100..130u64 {
            cache.insert(1, off, block(0), SZ);
            assert!(held(&cache) <= 400, "a read admitted past the lowered target: {} held", held(&cache));
        }
    }

    /// A BLOCK A READER HOLDS IS SAID APART WHEN A LOWERED TARGET EVICTS IT
    /// (ledger L-2396). It leaves the cache at once and stays readable by its
    /// reader, but the process's memory shows it only when the reader lets
    /// go of it: on a loaded server a reclaim step's 2,572 MB of evicted blocks
    /// showed 23.8 s after it. The baseline the held figure rests on: a
    /// cached block no reader holds has one reference, the cache's own slot
    /// (the queues and the ghost queue hold keys). A cache that kept a
    /// second, a readahead queue or an index of its blocks, would say every
    /// evicted block was held; this fails first.
    #[test]
    fn a_lowered_target_says_apart_the_evicted_blocks_a_reader_held() {
        let cache = BlockCache::with_shards_and_floor(1000, 1, 0);
        const SZ: usize = 50;
        for off in 0..20u64 {
            cache.insert(1, off, block(off as u8), SZ);
        }
        for off in 0..20u64 {
            let read = cache.get_scan(1, off).expect("the fixture: every block cached");
            assert_eq!(
                Arc::strong_count(&read),
                2,
                "a cached block no reader holds has a reference besides the cache's slot and this read's"
            );
        }
        // A reader holds three blocks across the cut, as a scan borrows its blocks.
        let reader: Vec<Block> = (0..3u64).map(|off| cache.get_scan(1, off).expect("cached")).collect();
        let evicted = cache.set_target_bytes(0);
        assert_eq!(held(&cache), 0, "the fixture: a target of nothing evicts every block");
        assert_eq!(evicted.bytes, 20 * SZ, "every block evicted is counted");
        assert_eq!(evicted.held, 3 * SZ, "the three blocks the reader held, and only they, are said held");
        for (tag, read) in reader.iter().enumerate() {
            assert_eq!(read.key(0), [tag as u8], "an evicted block a reader held is no longer what it read");
            assert_eq!(Arc::strong_count(read), 1, "the reader's is the evicted block's last reference");
        }
        // With no reader, nothing evicted is held.
        drop(reader);
        let _ = cache.set_target_bytes(1000);
        for off in 0..20u64 {
            cache.insert(2, off, block(0), SZ);
        }
        let evicted = cache.set_target_bytes(0);
        assert_eq!((evicted.bytes, evicted.held), (20 * SZ, 0), "with no reader, an evicted block was said held");
    }

    /// A CUT COUNTS THE CACHE'S WHOLE FALL, WHOEVER EVICTED IT (ledger
    /// L-2423). Once a lowered target is stored, a read that admits a block
    /// into a shard the cut has not reached yet evicts that shard down to the
    /// target itself. Counted shard by shard as the cut reached each, those
    /// bytes were no one's: on a loaded server a cut of 2,500 MB counted 998 MB, and
    /// the reclaim step let go of 2,508 MB of structures besides.
    #[test]
    fn a_cut_counts_what_a_read_in_a_shard_not_yet_reached_evicted() {
        let cache = two_full_shards();
        const SZ: usize = 50;
        // A block of the shard the cut reaches last, read once the lowered
        // target is stored.
        let last = cache.shards.len() - 1;
        let off = key_of_shard(&cache, 9, last, 1000);
        let reader = std::sync::Arc::clone(&cache);
        AFTER_TARGET_STORED.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || reader.insert(9, off, block(0), SZ)));
        });
        let evicted = cache.set_target_bytes(400);
        assert!(AFTER_TARGET_STORED.with(|h| h.borrow().is_none()), "the fixture: the read ran inside the cut");
        assert!(cache.get(9, off).is_some(), "the fixture: the read's block was admitted");
        assert!(held(&cache) <= 400, "lowered to 400, the cache holds {}", held(&cache));
        assert_eq!(evicted.bytes, 2000 - held(&cache), "the cut counted a part of the cache's fall");
        assert_eq!(evicted.held, 0, "no reader held a block, and some were said to be held");
    }

    /// A LOWERING GIVES WHAT ITS TARGET FELL, WHOEVER EVICTED FOR IT (ledger
    /// L-2534's third review). Reads admitting a block into every shard once
    /// the lowered target is stored evict each down to it before the
    /// lowering's loop arrives: its own loop evicts nothing, and was taken
    /// for a cache with nothing left. Counted by the target, the lowering
    /// gave all it lowered; a reader holding one of the blocks that left
    /// keeps it out of what was given.
    #[test]
    fn a_lowering_is_given_its_targets_fall_though_reads_evicted_for_it() {
        let cache = two_full_shards();
        const SZ: usize = 50;
        let offs: Vec<u64> = (0..cache.shards.len()).map(|s| key_of_shard(&cache, 9, s, 1000)).collect();
        let reader = std::sync::Arc::clone(&cache);
        AFTER_TARGET_STORED.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                for off in offs {
                    reader.insert(9, off, block(0), SZ);
                }
            }));
        });
        let (evicted, lowered) = cache.lower_target_by_counted(600);
        assert!(AFTER_TARGET_STORED.with(|h| h.borrow().is_none()), "the fixture: the reads ran inside the lowering");
        assert_eq!(lowered.own, 0, "the fixture: the lowering's own loop evicted something");
        assert!(held(&cache) <= 1400, "lowered to 1,400, the cache holds {}", held(&cache));
        assert_eq!((lowered.by, lowered.over, lowered.pinned), (600, 0, 0), "the lowering was not counted by its target");
        assert_eq!(lowered.given(), 600, "the lowering gave less than its target fell");
        assert_eq!(evicted.bytes, 2000 - held(&cache), "the cache's fall was miscounted");
        // A reader holding a block the next lowering takes out: what it
        // holds stays out of what was given.
        let kept = cache.get(1, (0..u64::MAX).find(|&o| cache.get(1, o).is_some()).expect("a block of segment 1"));
        let (_, lowered) = cache.lower_target_by_counted(1400);
        assert!(lowered.pinned >= SZ, "a held block that left was not counted pinned: {lowered:?}");
        assert_eq!(lowered.given(), lowered.by - lowered.over - lowered.pinned);
        drop(kept);
    }

    /// A cache of two shards of 1,000 bytes, each filled to its budget
    /// exactly with 20 blocks of 50 of segment 1, so nothing is evicted
    /// before a test's cut. Each block is read again once all are in, a
    /// second reference: an eviction moves it from probation to the main
    /// queue, and a cut evicts from there down to its target exactly, where
    /// blocks read once would all drain from probation.
    fn two_full_shards() -> Arc<BlockCache> {
        let cache = BlockCache::with_shards_and_floor(2000, 2, 0);
        let mut per = vec![0usize; cache.shards.len()];
        let mut offs = Vec::new();
        let mut off = 0u64;
        while per.iter().any(|&n| n < 20) {
            let i = cache.shard_index(1, off);
            if per[i] < 20 {
                cache.insert(1, off, block(off as u8), 50);
                per[i] += 1;
                offs.push(off);
            }
            off += 1;
        }
        for &off in &offs {
            assert!(cache.get(1, off).is_some(), "the fixture: block {off} cached");
        }
        assert_eq!(held(&cache), 2000, "the fixture: both shards full");
        cache
    }

    /// The first offset from `from` whose block of segment `seq` lives on
    /// shard `shard`.
    fn key_of_shard(cache: &BlockCache, seq: u64, shard: usize, from: u64) -> u64 {
        (from..u64::MAX).find(|&o| cache.shard_index(seq, o) == shard).expect("a key of the shard")
    }

    /// TWO CUTS NEVER OVERLAP (ledger L-2423). A reclaim step's cut on the
    /// maintenance thread and a build's on a statement's are serialized by
    /// nothing else. Counting the cache's fall across its own window, a cut
    /// that overlapped another would count the other's evictions as its own,
    /// and the other would count them too. Under the cut lock, a second cut
    /// asked inside the first waits for it, and the two counts sum to the
    /// cache's fall.
    #[test]
    fn a_cut_asked_inside_another_waits_for_it_and_the_two_sum_to_the_fall() {
        let cache = two_full_shards();
        let (go, asked) = std::sync::mpsc::channel::<()>();
        let (first, second) = std::thread::scope(|s| {
            let other = Arc::clone(&cache);
            let second = s.spawn(move || {
                asked.recv().expect("the second cut is asked inside the first's window");
                other.set_target_bytes(400)
            });
            let inside = Arc::clone(&cache);
            AFTER_TARGET_STORED.with(|h| {
                *h.borrow_mut() = Some(Box::new(move || {
                    assert!(
                        matches!(inside.cut.try_lock(), Err(std::sync::TryLockError::WouldBlock)),
                        "another cut could land inside a cut's window"
                    );
                    go.send(()).expect("the second cut's thread waits to be asked");
                }));
            });
            let first = cache.set_target_bytes(1000);
            (first, second.join().expect("the second cut returned"))
        });
        assert!(AFTER_TARGET_STORED.with(|h| h.borrow().is_none()), "the fixture: the second cut was asked inside the first");
        assert_eq!(held(&cache), 400, "lowered to 400, the cache holds {}", held(&cache));
        assert_eq!(first.bytes, 1000, "the first cut counted another's evictions as its own");
        assert_eq!(second.bytes, 600, "the second cut counted another's evictions as its own");
        assert_eq!(first.bytes + second.bytes, 2000 - held(&cache), "the two cuts' counts are not the cache's fall");
    }

    /// A TARGET LEFT WHERE IT WAS SAYS NOTHING EVICTED, AS A RAISE DOES
    /// (ledger L-2423). What fell across its window was a read's churn: a
    /// small block admitted into a full shard evicts a larger one. Said as
    /// the call's, a step asking a cache already at its floor would count it
    /// as a cut's. Both at the budget and at a lowered target.
    #[test]
    fn a_target_left_where_it_was_says_nothing_evicted() {
        for to in [2000, 1200] {
            let cache = two_full_shards();
            if to < 2000 {
                let _ = cache.set_target_bytes(to);
            }
            let start = held(&cache);
            let off = key_of_shard(&cache, 9, 0, 1000);
            let reader = Arc::clone(&cache);
            AFTER_TARGET_STORED.with(|h| {
                *h.borrow_mut() = Some(Box::new(move || reader.insert(9, off, block(0), 10)));
            });
            let evicted = cache.set_target_bytes(to);
            assert!(held(&cache) < start, "the fixture: a read's churn fell across the call ({} of {start})", held(&cache));
            assert_eq!(evicted, Evicted::default(), "a call to {to} that lowered nothing said it evicted");
        }
    }

    /// WHAT A CUT SAYS HELD IS NEVER MORE THAN ITS FALL (ledger L-2423). The
    /// cut evicts a block a reader holds from one shard while a read fills
    /// another under the lowered target: the cache's fall is under what the
    /// cut's own evictions held, and "N MB, M of it held" would say more held
    /// than fell.
    #[test]
    fn what_a_cut_says_held_is_never_more_than_its_fall() {
        let cache = BlockCache::with_shards_and_floor(2000, 2, 0);
        let mut off = 0u64;
        let (mut offs, mut readers) = (Vec::new(), Vec::new());
        while readers.len() < 5 {
            if cache.shard_index(1, off) == 0 {
                cache.insert(1, off, block(off as u8), 50);
                readers.push(cache.get_scan(1, off).expect("cached"));
                offs.push(off);
            }
            off += 1;
        }
        assert_eq!(held(&cache), 250, "the fixture: five blocks a reader holds in shard 0, shard 1 empty");
        let fill = Arc::clone(&cache);
        AFTER_TARGET_STORED.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                let mut o = 5000u64;
                for _ in 0..4 {
                    o = key_of_shard(&fill, 9, 1, o);
                    fill.insert(9, o, block(0), 50);
                    o += 1;
                }
            }));
        });
        let evicted = cache.set_target_bytes(400);
        // What the cut's own evictions held: every block of shard 0 it
        // evicted, each held by a reader; and the cache's fall across it.
        let kept = offs.iter().filter(|&&o| cache.get_scan(1, o).is_some()).count();
        let evicted_held = (offs.len() - kept) * 50;
        let fell = 250usize.saturating_sub(held(&cache));
        assert!(
            evicted_held > fell,
            "the fixture: the cut evicted {evicted_held} held bytes and the cache fell {fell}, holding {} after it",
            held(&cache)
        );
        assert_eq!(evicted, Evicted { bytes: fell, held: fell }, "the cut said more held than fell");
        drop(readers);
    }

    /// A CUT OF BLOCKS READ ONCE EVICTS WHAT IT ASKED, NOT PROBATION'S SHARE
    /// (ledger L-2534's second review). A cut drained the probation queue
    /// down to a tenth of the target once the shard was over its budget by
    /// anything, whatever it had freed: a cache of twenty blocks each read
    /// once, every one still in probation, lowered by 200 of its 1,000 bytes,
    /// threw out 950. It stops once the shard is within its budget: 200, the
    /// blocks readers held among them.
    #[test]
    fn a_cut_of_blocks_read_once_evicts_what_it_asked_not_probations_share() {
        let cache = BlockCache::with_shards_and_floor(1000, 1, 100);
        for off in 0..20u64 {
            cache.insert(1, off, block(off as u8), 50);
        }
        // Read once, apart from its insert: no hit is set by a first read,
        // and every block stays in probation.
        let readers: Vec<_> = (0..20u64).map(|off| cache.get_scan(1, off).expect("cached")).collect();
        assert_eq!(held(&cache), 1000, "the fixture: a full cache");
        let (evicted, own) = cache.lower_target_by_own(200);
        assert_eq!(cache.target_bytes(), 800, "the lowering was not from what the cache held");
        assert_eq!(
            (evicted.bytes, own.bytes, own.held),
            (200, 200, 200),
            "a cut of 200 evicted past what it asked: probation drained to its share"
        );
        assert_eq!(held(&cache), 800, "the cache holds other than its target after the cut");
        drop(readers);
    }

    /// A RAISE KEEPS A CUT MADE AFTER THE RESTORE READ THE TARGET (ledger
    /// L-2534). A restore read the target, a statement's sizing cut the cache,
    /// and the restore stored the target it read plus its raise: the cut was
    /// undone, and the room it lent filled again. A raise is relative, under
    /// the cut lock: the cut stands under it, and the raise never lowers the
    /// target or passes its bound.
    #[test]
    fn a_raise_keeps_a_cut_made_after_the_restore_read_the_target() {
        let cache = BlockCache::with_shards(1000, 1);
        cache.set_floor_bytes_for_test(100);
        let _ = cache.set_target_bytes(600);
        let read = cache.target_bytes();
        // The cut lands between the restore's read and its raise.
        let _ = cache.set_target_bytes(read - 200);
        assert_eq!(cache.raise_target_bytes(50, read + 50), 450, "the raise undid the cut, or did not raise");
        assert_eq!(cache.raise_target_bytes(500, 470), 470, "the raise passed its bound");
        assert_eq!(cache.raise_target_bytes(10, 300), 470, "a raise bounded under the target lowered it");
        let (evicted, own) = cache.set_target_bytes_own(470);
        assert_eq!((evicted, own), (Evicted::default(), OwnEvictions::default()), "a cut to the target evicted");
    }

    /// A LOWERING BY BYTES LOWERS FROM WHAT ANOTHER CUT LEFT, AND COUNTS WHAT
    /// READERS HELD (ledger L-2534's review). The reclaim's cut and a build's
    /// read what the cache held and its target, and then stored an absolute
    /// target: a cut that landed between the two was put back. A lowering by
    /// bytes reads and stores under the cut lock: after another cut it
    /// lowers from what that cut left, it never raises the target, and at
    /// the floor it evicts nothing. A cache holding no more than its floor —
    /// a cold one, or one cut to it and raised again — keeps its target.
    /// Every block a reader held as it was evicted is summed, by a cut and by
    /// an admission alike.
    #[test]
    fn a_lowering_by_bytes_lowers_from_what_another_cut_left_and_counts_what_readers_held() {
        let cache = BlockCache::with_shards_and_floor(1000, 1, 100);
        // Each block read again once, by a reader that keeps it: promoted out
        // of probation at the first cut, so the cut evicts down to the target
        // and no further. Read once every block is in, so no read follows its
        // own block's insert: `get` takes a read of the block last touched as
        // the same reference again, and sets no hit (`Shard::last`).
        for off in 0..20u64 {
            cache.insert(1, off, block(off as u8), 50);
        }
        let readers: Vec<_> = (0..20u64).map(|off| cache.get(1, off).expect("cached")).collect();
        assert_eq!(held(&cache), 1000, "the fixture: a full cache");
        let (evicted, own) = cache.lower_target_by_own(200);
        assert_eq!(cache.target_bytes(), 800, "the lowering was not from what the cache held");
        assert_eq!((evicted.bytes, own.bytes, own.held), (200, 200, 200), "the lowering's evictions, all held");
        assert_eq!(cache.held_evicted_bytes(), 200, "the blocks readers held were not summed as evicted");
        // Another cut lands: the next lowering is from what it left.
        let _ = cache.set_target_bytes(500);
        let _ = cache.lower_target_by_own(100);
        assert_eq!(cache.target_bytes(), 400, "the lowering put back a cut another made before it");
        assert_eq!(cache.held_evicted_bytes(), 600, "a cut's held evictions were not summed");
        let _ = cache.lower_target_by_own(1000);
        assert_eq!(cache.target_bytes(), 100, "the lowering passed the floor");
        let (evicted, own) = cache.lower_target_by_own(10);
        assert_eq!((evicted, own), (Evicted::default(), OwnEvictions::default()), "a lowering at the floor evicted");
        // Raised again, holding no more than its floor: the lowering takes
        // nothing, and the target stays where the raise left it.
        let _ = cache.set_target_bytes(1000);
        let (evicted, own) = cache.lower_target_by_own(50);
        assert_eq!((evicted, own), (Evicted::default(), OwnEvictions::default()), "a lowering at the floor evicted");
        assert_eq!(cache.target_bytes(), 1000, "a cache holding no more than its floor lost its target");
        drop(readers);
    }

    /// A COLD CACHE KEEPS ITS TARGET (ledger L-2534's review). A cache that
    /// holds no more than its floor — a server just started, its cache not
    /// yet filled — gave a build's cut nothing to evict, and the lowering by
    /// bytes still stored its floor as the target: the cache was capped
    /// there before it had held anything. A cache with a budget of 1000 and a
    /// floor of 500 holding 200: a lowering by 100 evicts and stores
    /// nothing, and the cache fills again to its budget.
    #[test]
    fn a_cold_cache_keeps_its_target() {
        let cache = BlockCache::with_shards_and_floor(1000, 1, 500);
        for off in 0..4u64 {
            cache.insert(1, off, block(off as u8), 50);
        }
        assert_eq!(held(&cache), 200, "the fixture: a cold cache");
        let (evicted, own) = cache.lower_target_by_own(100);
        assert_eq!((evicted, own), (Evicted::default(), OwnEvictions::default()), "a cold cache's lowering evicted");
        assert_eq!(cache.target_bytes(), 1000, "a cold cache's target fell to its floor");
        for off in 4..20u64 {
            cache.insert(1, off, block(off as u8), 50);
        }
        assert_eq!(held(&cache), 1000, "the cold cache did not fill to its budget");
    }

    /// The target is clamped: never under the floor, never over the budget;
    /// and a target raised again lets the cache fill to it as reads fault
    /// blocks in, so the speed a lowered cache gave up comes back once the
    /// pressure has gone.
    #[test]
    fn a_target_is_never_raised_past_the_budget_and_a_raised_one_fills_again() {
        let cache = BlockCache::with_shards_and_floor(1000, 1, 200);
        assert_eq!(cache.target_bytes(), 1000, "a new cache is held to its budget");
        cache.set_target_bytes(10);
        assert_eq!(cache.target_bytes(), 200, "a target is never lowered under the floor");
        cache.set_target_bytes(5000);
        assert_eq!(cache.target_bytes(), 1000, "a target is never raised past the budget");
        const SZ: usize = 50;
        for off in 0..20u64 {
            cache.insert(1, off, block(off as u8), SZ);
        }
        cache.set_target_bytes(300);
        assert!(held(&cache) <= 300, "lowered to 300, it holds {}", held(&cache));
        cache.set_target_bytes(1000);
        for off in 200..220u64 {
            cache.insert(1, off, block(0), SZ);
        }
        assert!(
            held(&cache) > 900,
            "raised to its budget again, the cache filled only to {} of 1000",
            held(&cache)
        );
    }

    /// A span scan admits a block only into room under the TARGET, not the
    /// budget: a lowered cache with its budget's room free would otherwise
    /// fill straight back from the next rebuild's scan.
    #[test]
    fn a_scan_admits_only_into_room_under_the_target() {
        let cache = BlockCache::with_shards_and_floor(10_000, 1, 0);
        cache.set_target_bytes(1000);
        for off in 0..60u64 {
            if cache.get_scan(3, off).is_none() {
                cache.insert_scan(3, off, block(0), 50);
            }
        }
        assert!(
            held(&cache) <= 1000,
            "a scan admitted {} bytes into a cache held to 1000",
            held(&cache)
        );
        assert_eq!(held(&cache), 1000, "and it fills the room there is");
    }

    /// A segment of rows all one size writes its blocks at offsets one frame
    /// apart, whose low bits take one, two or four values when the frame's
    /// length is even. The blocks spread over every shard of the cache all
    /// the same, and none holds more than twice its share: a shard is a lock
    /// every read of its blocks takes (ledger L-1055, where 130-byte rows put
    /// every block on one shard and twelve readers on one lock).
    #[test]
    fn the_blocks_of_a_segment_of_like_rows_spread_over_the_caches_shards() {
        use crate::{Store, StoredValue};
        use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
        let pfx = KeyPrefix {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: Kind::NODE,
            partition: Partition(1),
        };
        // 130 bytes is what a 96-byte value sealed at rest stores.
        for value_bytes in [96usize, 130, 164] {
            let s = Store::new();
            for i in 0..20_000u32 {
                let mut v = vec![0u8; value_bytes];
                v[..4].copy_from_slice(&i.to_le_bytes());
                s.put(&pfx, &i.to_be_bytes(), StoredValue::Plain(v)).expect("put");
            }
            s.seal().expect("seal");
            let path = std::env::temp_dir().join(format!(
                "engram_paged_shard_spread_{value_bytes}_{}.seg",
                std::process::id()
            ));
            let segs = s.sealed_segments_for_test();
            let resident = segs[0].as_resident().expect("resident seal");
            crate::sst::write_segment_file(resident, &path).expect("write");
            let cache = BlockCache::new(64 << 20);
            let paged = PagedSegment::open(&path, Arc::clone(&cache)).expect("open paged");
            let shards = cache.shards.len();
            let mut on = vec![0usize; shards];
            for h in &paged.index {
                on[cache.shard_index(paged.seq(), h.offset)] += 1;
            }
            let blocks = paged.index.len();
            drop(paged);
            let _ = std::fs::remove_file(&path);
            assert!(blocks >= 8 * shards, "{value_bytes}-byte rows: only {blocks} blocks, too few to judge");
            let most = *on.iter().max().expect("a shard");
            assert!(
                on.iter().all(|&n| n > 0) && most <= 2 * blocks.div_ceil(shards),
                "{value_bytes}-byte rows: {blocks} blocks over {shards} shards as {on:?}"
            );
        }
    }
}

#[cfg(test)]
mod block_returns_wiring {
    //! The cache names each sampled block's cause where it evicts it, counts
    //! a return where a read admits it again, and keeps the record's bound to
    //! its store's blocks (ledger L-2503).

    use super::*;
    use crate::block_returns::{KINDS, sampled};

    const SZ: usize = 50;

    fn block(tag: u8) -> Block {
        Arc::new(sst::FlatBlock::of_entries(&[(vec![tag], vec![])]))
    }

    /// A block whose first key begins with a prefix of `kind`.
    fn block_of(kind: engram_key::Kind) -> Block {
        let mut key = vec![0u8; engram_key::PREFIX_LEN + 4];
        key[8] = kind.byte();
        Arc::new(sst::FlatBlock::of_entries(&[(key, vec![])]))
    }

    /// The first sampled block offset of segment `seq` from `from` on.
    fn sampled_offset(seq: u64, from: u64) -> u64 {
        (from..).find(|&o| sampled(seq, o)).expect("one")
    }

    /// `n` block offsets of segment `seq` outside the sample: fillers that
    /// move no series of their own.
    fn unsampled(seq: u64, n: usize) -> Vec<u64> {
        (0..).filter(|&o| !sampled(seq, o)).take(n).collect()
    }

    fn returns(cache: &BlockCache, read: Read, cause: Cause) -> u64 {
        cache.returns().snapshot().returns[read as usize][cause as usize].iter().sum()
    }

    fn all_returns(cache: &BlockCache) -> u64 {
        cache.returns().snapshot().returns.iter().flatten().flatten().sum()
    }

    #[test]
    fn a_block_probation_dropped_unread_and_read_again_returns_under_probation() {
        let cache = BlockCache::with_shards(1000, 1);
        let k = sampled_offset(1, 0);
        cache.insert(1, k, block(1), SZ);
        // Twenty-five blocks more, none read: probation lets go of the first.
        for off in unsampled(2, 25) {
            cache.insert(2, off, block(0), SZ);
        }
        assert!(cache.get(1, k).is_none(), "probation let it go");
        cache.insert(1, k, block(1), SZ);
        assert_eq!(returns(&cache, Read::Point, Cause::Probation), 1);
        assert_eq!(all_returns(&cache), 1);
    }

    #[test]
    fn a_block_the_main_queue_let_go_and_read_again_returns_under_main() {
        let cache = BlockCache::with_shards(1000, 1);
        let k = sampled_offset(1, 0);
        cache.insert(1, k, block(1), SZ);
        cache.insert(4, 0, block(0), SZ);
        assert!(cache.get(1, k).is_some(), "read again: to main at probation's next eviction");
        // Blocks each read again while in probation fill the main queue past
        // the budget: its CLOCK reaches the block, its second chance spent at
        // its promotion.
        for off in 0..60u64 {
            cache.insert(3, off, block(0), SZ);
            if off > 0 {
                let _ = cache.get(3, off - 1);
            }
        }
        assert!(cache.get(1, k).is_none(), "the main queue let it go");
        cache.insert(1, k, block(1), SZ);
        assert_eq!(returns(&cache, Read::Point, Cause::Main), 1);
        assert_eq!(all_returns(&cache), 1);
    }

    #[test]
    fn a_block_a_cut_let_go_returns_under_the_cut_by_a_point_read_or_a_scan() {
        let cache = BlockCache::with_shards_and_floor(1000, 1, 100);
        let (k1, k2) = (sampled_offset(1, 0), sampled_offset(1, 1 << 20));
        cache.insert(1, k1, block(1), SZ);
        cache.insert(1, k2, block(1), SZ);
        for off in unsampled(2, 8) {
            cache.insert(2, off, block(0), SZ);
        }
        let cut = cache.set_target_bytes(0);
        assert!(cut.bytes > 0);
        assert!(cache.get(1, k1).is_none() && cache.get(1, k2).is_none(), "the cut let both go");
        assert_eq!(cache.returns().away_now(), 2);
        cache.insert(1, k1, block(1), SZ);
        cache.insert_scan(1, k2, block(1), SZ);
        assert_eq!(returns(&cache, Read::Point, Cause::Cut), 1);
        assert_eq!(returns(&cache, Read::Scan, Cause::Cut), 1, "a scan's read again is a return too");
        assert_eq!(all_returns(&cache), 2);
        let s = cache.returns().snapshot();
        let evicted_by_cut: u64 = s.evictions_sampled.iter().map(|e| e[Cause::Cut as usize]).sum();
        assert_eq!(evicted_by_cut, 2);
    }

    /// AN ADMISSION THAT PASSES ITS NEED BY PART OF A BLOCK COUNTS NOTHING
    /// (ledger L-2576). Whole blocks are evicted, so nearly every admission
    /// past a full shard frees more than it needs: ten blocks of 100 bytes,
    /// each read again, and one of 30 admitted needs 30 freed; the main queue
    /// evicts one block of 100, 70 past the need and less than that block.
    /// Counted, every eviction would tick, and the count would say nothing.
    #[test]
    fn an_admission_past_its_need_by_part_of_a_block_counts_nothing() {
        let cache = BlockCache::with_shards_and_floor(1000, 1, 100);
        for off in 0..10u64 {
            cache.insert(4, off, block(off as u8), 100);
            cache.insert(4, off, block(off as u8), 100);
        }
        assert_eq!(cache.resident_bytes(), 1000, "the fixture: a shard at its budget, every block read again");
        cache.insert(4, 10, block(10), 30);
        assert_eq!(cache.resident_bytes(), 930, "the fixture: the admission evicted other than one block of 100");
        assert_eq!(
            (cache.admissions_evicting_past_need(), cache.admission_evicted_past_need_bytes()),
            (0, 0),
            "an admission past its need by part of a block was counted"
        );
    }

    /// AN ADMISSION EVICTS ONLY WHAT IT NEEDS, AND THE COUNT OF DRAINS STAYS
    /// AT ZERO, A CUT AND A CLOSED SEGMENT APART (ledger L-2576's remedy). A
    /// shard of twenty blocks read once, at its budget: the twenty-first
    /// admitted needs its 50 bytes freed. Probation, drained to a tenth of the
    /// budget, evicted 950 for it; it now evicts the one block it needs, and
    /// nothing is counted past the need. A cut's evictions after it, and the
    /// blocks that leave with the segment as it closes, count nothing either.
    #[test]
    fn an_admission_evicts_only_what_it_needs_and_counts_no_drain() {
        let cache = BlockCache::with_shards_and_floor(1000, 1, 10);
        cache.segment_opened(3, 10_000, 100);
        for off in 0..20u64 {
            cache.insert(3, off, block(off as u8), 50);
        }
        assert_eq!(cache.resident_bytes(), 1000, "the fixture: a shard at its budget, every block read once");
        assert_eq!(cache.admission_evicted_past_need_bytes(), 0, "the fixture: an admission into room evicted");
        cache.insert(3, 20, block(20), 50);
        let counted = (cache.admissions_evicting_past_need(), cache.admission_evicted_past_need_bytes());
        assert_eq!(
            (cache.resident_bytes(), counted),
            (1000, (0, 0)),
            "an admission of 50 into a full shard of blocks read once drained probation past its need"
        );
        let _ = cache.set_target_bytes(50);
        assert_eq!(cache.resident_bytes(), 50, "the fixture: the cut evicted other than down to 50");
        let cut = (cache.admissions_evicting_past_need(), cache.admission_evicted_past_need_bytes());
        assert_eq!(cut, counted, "a cut's evictions were counted as an admission's");
        cache.segment_closed(3);
        assert_eq!(cache.resident_bytes(), 0, "the fixture: the closed segment's blocks stayed");
        let closed = (cache.admissions_evicting_past_need(), cache.admission_evicted_past_need_bytes());
        assert_eq!(closed, counted, "a closed segment's blocks were counted as a drain");
    }

    #[test]
    fn a_closed_segments_blocks_are_gone_with_it_and_never_return() {
        let cache = BlockCache::with_shards_and_floor(1000, 1, 100);
        cache.segment_opened(5, 10_000, 100);
        let (gone, held) = (sampled_offset(5, 0), sampled_offset(5, 1 << 20));
        cache.insert(5, gone, block(1), SZ);
        for off in unsampled(2, 8) {
            cache.insert(2, off, block(0), SZ);
        }
        cache.set_target_bytes(0);
        assert_eq!(cache.returns().away_now(), 1);
        cache.set_target_bytes(1000);
        cache.insert(5, held, block(1), SZ);
        cache.segment_closed(5);
        assert_eq!(cache.returns().away_now(), 0, "the record let go of the segment's blocks");
        let s = cache.returns().snapshot();
        let by_segment: u64 = s.evictions_sampled.iter().map(|e| e[Cause::Segment as usize]).sum();
        assert_eq!(by_segment, 1, "the block it held left with its segment");
        cache.insert(5, gone, block(1), SZ);
        cache.insert(5, held, block(1), SZ);
        assert_eq!(all_returns(&cache), 0, "a closed segment's place read again is another block");
    }

    #[test]
    fn the_records_bound_is_the_stores_blocks_not_the_caches() {
        let cache = BlockCache::with_shards(1000, 1);
        // A store of 64 x 16 x 200 blocks: the record keeps 201 a shard.
        cache.segment_opened(1, 1 << 30, 64 * 16 * 120);
        cache.segment_opened(2, 1 << 30, 64 * 16 * 80);
        cache.segment_opened(2, 1 << 30, 64 * 16 * 80);
        // Sixteen hundred sampled blocks through a cache of twenty, each let
        // go of by a later one's admission: about a hundred a shard, every
        // one kept.
        let mut from = 0;
        for _ in 0..1_600 {
            let k = sampled_offset(1, from);
            from = k + 1;
            cache.insert(1, k, block(1), SZ);
        }
        let s = cache.returns().snapshot();
        assert_eq!(s.forgotten, 0, "a record bound by the cache's twenty blocks forgets");
        assert!(s.away > 1_500, "{} away", s.away);
        // The second open of a segment is the same blocks; its last close
        // takes them from the store.
        cache.segment_closed(2);
        cache.segment_closed(2);
        cache.segment_closed(1);
        for _ in 0..64 * 16 {
            let k = sampled_offset(1, from);
            from = k + 1;
            cache.insert(1, k, block(1), SZ);
        }
        assert!(cache.returns().snapshot().forgotten > 0, "a store of no blocks: the least bound");
    }

    #[test]
    fn a_sampled_miss_and_eviction_are_named_by_their_blocks_first_key() {
        let cache = BlockCache::with_shards_and_floor(1000, 1, 100);
        let k = sampled_offset(1, 0);
        cache.insert(1, k, block_of(engram_key::Kind::INDEX_ENTRY), SZ);
        for off in unsampled(2, 8) {
            cache.insert(2, off, block(0), SZ);
        }
        cache.set_target_bytes(0);
        let at = KINDS.iter().position(|(_, l)| *l == "index_entry").expect("named");
        let s = cache.returns().snapshot();
        assert_eq!(s.misses_sampled[at], 1);
        assert_eq!(s.evictions_sampled[at][Cause::Cut as usize], 1);
    }

    #[test]
    fn hits_and_the_queues_are_counted() {
        let cache = BlockCache::with_shards(1000, 1);
        for off in 0..4u64 {
            cache.insert(1, off, block(0), SZ);
        }
        assert!(cache.get(1, 0).is_some());
        assert!(cache.get(1, 1).is_some());
        assert!(cache.get_scan(1, 2).is_some(), "a scan's hit is not counted");
        assert_eq!(cache.returns_snapshot().hits, 2);
        assert_eq!(cache.queue_blocks(), QueueBlocks { probation: 4, main: 0, ghost: 0 });
    }

    #[test]
    fn turned_off_the_cache_records_nothing() {
        let cache = BlockCache::with_shards_and_floor(1000, 1, 100);
        cache.returns().set_enabled(false);
        let k = sampled_offset(1, 0);
        cache.insert(1, k, block(1), SZ);
        for off in unsampled(2, 8) {
            cache.insert(2, off, block(0), SZ);
        }
        cache.set_target_bytes(0);
        cache.insert(1, k, block(1), SZ);
        assert!(cache.get(1, k).is_some());
        assert_eq!(cache.returns_snapshot(), crate::block_returns::BlockReturns::new().snapshot());
    }
}
