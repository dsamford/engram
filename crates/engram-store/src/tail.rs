//! The mutable tail, sharded — the write side of fine-grained latching.
//!
//! The tail held every not-yet-sealed version in one `BTreeMap` behind one
//! `RwLock`, and every write held that lock across timestamp allocation, the
//! chain-hashed log append and the map insert, while every read of a
//! non-empty tail took the same lock. Measured on disjoint keys with no disk
//! in the picture: eight threads did **half** the work of one
//! (`tests/write_scaling_probe.rs`).
//!
//! Here the tail is `TAIL_SHARDS` maps, each behind its own latch, a key's
//! shard chosen by a hash of its prefix and the first bytes of its body. A
//! write takes one shard's write latch for one map insert — microseconds
//! shorter than the section it replaces, and disjoint from every other
//! shard's. A point read takes one shard's read latch; a range read takes
//! each shard's in turn (or all at once, when it needs a sorted cursor).
//!
//! What the sharding does NOT change, and the store still guarantees around
//! it: timestamps are allocated in log order under the log's own latch;
//! visibility is a separate watermark advanced in timestamp order
//! ([`Store::now_ts`](crate::Store::now_ts) reads it), so a reader never
//! snapshots at a timestamp whose version has not reached its shard yet; and
//! a seal holds every shard's write latch across the segment publish, so a
//! chain is never absent from both the tail and the sealed set. On a store
//! that pages it moves each shard's map into the segment whole
//! ([`AllWrite::take`]), so what it does under those latches is a move a
//! shard, whatever the tail holds.
//!
//! # Why the first bytes of the body pick the shard
//!
//! A key is `<13-byte encoded prefix><body>`. Hashing only the prefix plus
//! the first [`SHARD_BODY_BYTES`] of the body keeps a NARROW range scan on
//! one shard: an adjacency row is `<tag><node id: 8><…>`, so every row of
//! one node's one side shares those bytes and a hop scan touches one latch;
//! node records are `<id: 8>`, so writes to different nodes spread. A WIDE
//! range (a whole label, a whole partition) spans every shard and is
//! merged — the same cost class as merging the tail with the segments.
//!
//! Single-threaded the result of every operation is identical to the one
//! map's (ranges are re-sorted across shards), so the determinism trace is
//! unchanged.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::segment::Shape;
use crate::{LogicalKey, Version};

/// Shards in the tail. Power of two; more than the worker count by a margin
/// so that spread writes rarely meet on a latch.
pub(crate) const TAIL_SHARDS: usize = 64;

/// Body bytes (after the 13-byte prefix) that take part in the shard choice.
pub(crate) const SHARD_BODY_BYTES: usize = 9;

/// One shard: a slice of the tail's key space, oldest-first chains per key.
pub(crate) type Shard = BTreeMap<LogicalKey, Vec<Version>>;

/// A shard behind its latch: its rows, and what a segment made of them is
/// measured as, kept as each version arrives, so a seal walks none of them
/// while it holds every writer out (ledger L-2690).
#[derive(Default)]
struct Held {
    rows: Shard,
    shape: Shape,
}

impl std::ops::Deref for Held {
    type Target = Shard;

    fn deref(&self) -> &Shard {
        &self.rows
    }
}

impl Held {
    /// Insert `v` into `key`'s chain at its timestamp's position, measured.
    fn insert_ordered(&mut self, key: LogicalKey, v: Version) {
        self.shape.version(&v);
        let chain = match self.rows.entry(key) {
            Entry::Vacant(e) => {
                self.shape.key(e.key());
                e.insert(Vec::new())
            }
            Entry::Occupied(e) => e.into_mut(),
        };
        let had = chain.capacity();
        let pos = chain.partition_point(|x| x.commit_ts <= v.commit_ts);
        chain.insert(pos, v);
        self.shape.chain_room(chain.capacity() - had);
    }
}

/// `shards`' chains in one map in key order: an insert a key, so its cost is
/// the tail's length.
pub(crate) fn merge_shards(shards: Vec<Shard>) -> Shard {
    let mut all = Shard::new();
    for shard in shards {
        all.extend(shard);
    }
    all
}

pub(crate) struct ShardedTail {
    shards: Vec<RwLock<Held>>,
    /// Versions per shard, maintained under that shard's write latch — so
    /// the write path touches no counter shared across shards. Summed (a
    /// read of each) by the adapter's seal threshold, once per batch.
    counts: Vec<std::sync::atomic::AtomicUsize>,
}

impl ShardedTail {
    pub(crate) fn new() -> Self {
        ShardedTail {
            shards: (0..TAIL_SHARDS)
                .map(|_| RwLock::new(Held::default()))
                .collect(),
            counts: (0..TAIL_SHARDS)
                .map(|_| std::sync::atomic::AtomicUsize::new(0))
                .collect(),
        }
    }

    /// Versions in the tail, summed over the shards.
    pub(crate) fn versions(&self) -> usize {
        self.counts
            .iter()
            .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
            .sum()
    }

    /// The shard a key lives in. FNV-1a over the prefix and the first
    /// [`SHARD_BODY_BYTES`] of the body — a stable, cheap hash whose choice is
    /// invisible to every caller (results are merged in key order).
    ///
    /// Finished by a Fibonacci multiply and read off its high bits. FNV-1a's
    /// low six bits depend only on the low six bits of every byte, so read off
    /// them keys alike there shared one shard's latch: sixteen bulk writers'
    /// node ids at one place in reservations of 4,096 met on four shards
    /// (ledger L-1641, the defect L-1065 found in the limiter's hash and
    /// L-1055 in the block cache's). Its high bits alone are no better, since
    /// a change in the last bytes never reaches them; the multiply carries
    /// every bit into the high ones. Sixteen ids that count up from a
    /// multiple of sixteen still take a shard each, as the low bits gave
    /// them. Longer runs share a few, though fewer than random keys would:
    /// thirty-two counting up from a multiple of thirty-two take about 31
    /// shards, and sixty-four about 57, where the low bits gave them 32 and
    /// 64 and random keys take about 25 and 41 (computed).
    pub(crate) fn shard_of(key: &[u8]) -> usize {
        let n = key.len().min(engram_key::PREFIX_LEN + SHARD_BODY_BYTES);
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in &key[..n] {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        (h.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - TAIL_SHARDS.trailing_zeros())) as usize
    }

    /// The one shard every key of `[lo, hi)` is on, where the span says so:
    /// each of its keys starts with the bytes of `lo` that pick a shard. One
    /// node's adjacency rows of a side are such a span; a label's or a
    /// partition's is not, and answers `None`.
    pub(crate) fn shard_of_span(lo: &[u8], hi: Option<&[u8]>) -> Option<usize> {
        let picks = lo.get(..engram_key::PREFIX_LEN + SHARD_BODY_BYTES)?;
        let within = match (crate::key_successor(picks), hi) {
            (Some(past), Some(hi)) => hi <= past.as_slice(),
            // No key sorts past those starting with `picks`.
            (None, _) => true,
            (Some(_), None) => false,
        };
        within.then(|| Self::shard_of(picks))
    }

    fn read(&self, i: usize) -> RwLockReadGuard<'_, Held> {
        self.shards[i].read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self, i: usize) -> RwLockWriteGuard<'_, Held> {
        self.shards[i].write().unwrap_or_else(|e| e.into_inner())
    }

    /// Add `v` to `key`'s chain at its timestamp's position. Usually an
    /// append — but NOT by construction: a writer allocates its stamp under
    /// the log latch and publishes here after releasing it, so a second
    /// writer to the same key with a later stamp can arrive first. A plain
    /// append would then leave the chain non-monotone and every reader
    /// answering the older version for ever; the ordered insert costs one
    /// binary search over a chain that is almost always short.
    pub(crate) fn push(&self, key: LogicalKey, v: Version) {
        self.insert_ordered(key, v);
    }

    /// Insert `v` into `key`'s chain at its timestamp's position — for the
    /// replay paths, whose caller may hand versions out of order.
    pub(crate) fn insert_ordered(&self, key: LogicalKey, v: Version) {
        let i = Self::shard_of(&key);
        let mut g = self.write(i);
        g.insert_ordered(key, v);
        // Under the latch still: a seal takes the shard and its count at once.
        self.counts[i].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// The newest version of `key` at or below `ts` — `Some` even for a
    /// tombstone (value `None`), so a caller can stop resolving.
    pub(crate) fn visible_at(&self, key: &LogicalKey, ts: u64) -> Option<Version> {
        let i = Self::shard_of(key);
        self.read(i)
            .get(key)
            .and_then(|c| c.iter().rev().find(|v| v.commit_ts <= ts))
            .cloned()
    }

    /// The commit timestamp of `key`'s newest version, if any.
    /// The newest version's commit timestamp, whatever kind it is. Used by
    /// this crate's tests; validation wants [`ShardedTail::newest_ts_and_kind`].
    #[cfg(test)]
    pub(crate) fn newest_ts(&self, key: &LogicalKey) -> Option<u64> {
        let i = Self::shard_of(key);
        self.read(i)
            .get(key)
            .and_then(|c| c.last())
            .map(|v| v.commit_ts)
    }

    /// The newest version's timestamp AND whether it is a put (`true`) rather
    /// than a tombstone. OCC validation needs the second half to tell a
    /// relationship touch from a node delete on a guard row.
    pub(crate) fn newest_ts_and_kind(&self, key: &LogicalKey) -> Option<(u64, bool)> {
        let i = Self::shard_of(key);
        self.read(i)
            .get(key)
            .and_then(|c| c.last())
            .map(|v| (v.commit_ts, v.value.is_some()))
    }

    /// Visit every key in `[lo, hi)` with its chain, shard by shard — NOT in
    /// key order across shards. Callers that need order collect and sort.
    pub(crate) fn for_each_in_range(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        mut f: impl FnMut(&LogicalKey, &[Version]),
    ) {
        self.for_each_in_range_until(lo, hi, |k, chain| {
            f(k, chain);
            true
        });
    }

    /// [`ShardedTail::for_each_in_range`] with an EARLY STOP: `f` answers
    /// whether to continue, and the call answers whether the visit ran to
    /// completion (`false` = stopped by the visitor). A budgeted reader uses
    /// this so that a span wider than its budget costs the budget, not the
    /// span.
    pub(crate) fn for_each_in_range_until(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        mut f: impl FnMut(&LogicalKey, &[Version]) -> bool,
    ) -> bool {
        for i in 0..TAIL_SHARDS {
            let g = self.read(i);
            let iter: Box<dyn Iterator<Item = (&LogicalKey, &Vec<Version>)>> = match hi {
                Some(h) => Box::new(g.range(lo.to_vec()..h.to_vec())),
                None => Box::new(g.range(lo.to_vec()..)),
            };
            for (k, chain) in iter {
                if !f(k, chain) {
                    return false;
                }
            }
        }
        true
    }

    /// The shards a key that starts with `lo` may be on: `lo`'s own where it
    /// is as long as the bytes that pick a shard, else every one.
    pub(crate) fn shards_under(lo: &[u8]) -> std::ops::Range<usize> {
        if lo.len() >= engram_key::PREFIX_LEN + SHARD_BODY_BYTES {
            let i = Self::shard_of(lo);
            i..i + 1
        } else {
            0..TAIL_SHARDS
        }
    }

    /// Visit every key that STARTS WITH `lo`, with its chain, until `f`
    /// answers `false`; the call answers whether the visit ran to its end.
    ///
    /// Where `lo` is at least as long as the bytes that pick a shard, every
    /// such key is on `lo`'s shard and that one's latch alone is taken: what
    /// a commit pays, under the log latch, for each range it read as it
    /// stood (`Transaction::note_read_range`) where the commit window does
    /// not reach its snapshot. A shorter `lo` is visited shard by shard, as
    /// a range is, and in no order across them.
    pub(crate) fn for_each_with_prefix_until(
        &self,
        lo: &[u8],
        mut f: impl FnMut(&LogicalKey, &[Version]) -> bool,
    ) -> bool {
        for i in Self::shards_under(lo) {
            let g = self.read(i);
            for (k, chain) in g.range::<[u8], _>((std::ops::Bound::Included(lo), std::ops::Bound::<&[u8]>::Unbounded)) {
                if !k.starts_with(lo) {
                    break;
                }
                if !f(k, chain) {
                    return false;
                }
            }
        }
        true
    }

    /// The keys that start with `lo` on shard `i`, past `from`, whose newest
    /// version is a put committed after `after`, added to `out`: at most
    /// `rows` keys looked at, under that shard's latch alone. How many were,
    /// and the last of them where there may be more.
    pub(crate) fn changed_under(
        &self,
        i: usize,
        lo: &[u8],
        from: Option<&LogicalKey>,
        after: u64,
        rows: usize,
        out: &mut Vec<LogicalKey>,
    ) -> (usize, Option<LogicalKey>) {
        let start = match from {
            Some(k) => std::ops::Bound::Excluded(k.as_slice()),
            None => std::ops::Bound::Included(lo),
        };
        let g = self.read(i);
        let mut looked = 0;
        for (k, chain) in g.range::<[u8], _>((start, std::ops::Bound::<&[u8]>::Unbounded)) {
            if !k.starts_with(lo) {
                break;
            }
            looked += 1;
            if chain.last().is_some_and(|v| v.commit_ts > after && v.value.is_some()) {
                out.push(k.clone());
            }
            if looked >= rows {
                return (looked, Some(k.clone()));
            }
        }
        (looked, None)
    }

    /// Every shard's read latch, in index order — for a merge that needs a
    /// SORTED cursor over borrowed chains. Held for the merge's duration;
    /// writers to any shard wait, as they did on the one latch, but only for
    /// the merge and only if they land on a shard it holds.
    pub(crate) fn read_all(&self) -> AllRead<'_> {
        AllRead {
            guards: (0..TAIL_SHARDS).map(|i| self.read(i)).collect(),
        }
    }

    /// Every shard's write latch, in index order — the seal's barrier. While
    /// this lives no version can enter or leave the tail.
    pub(crate) fn write_all(&self) -> AllWrite<'_> {
        AllWrite {
            guards: (0..TAIL_SHARDS).map(|i| self.write(i)).collect(),
            counts: &self.counts,
        }
    }
}

impl ShardedTail {
    /// The rows of ONE WINDOW of a span read at `ts`: those in `[lo, hi)`
    /// below the window's tail edge, each with the one version a read at `ts`
    /// takes of it — its newest at or below `ts`, a tombstone included, or
    /// none where every version of it is newer — COPIED OUT one shard at a
    /// time and sorted, at most about `rows` of them — with the edge, when
    /// the tail holds more of `[lo, hi)` at or past it (ledgers L-2095,
    /// L-2102).
    ///
    /// The copy is taken in rounds ([`Shares`]): in each, every shard that
    /// still has rows in the span gives at most its share of the room left
    /// (at least one), so a shard that holds the whole span — a label's
    /// membership rows, which a key's first body bytes put on one shard, or
    /// one node's adjacency rows — takes the room the empty shards left, and
    /// a window copies up to `rows` whatever the shards' spread. Each shard
    /// gave `rows / TAIL_SHARDS` at the most, so a walk over a span one shard
    /// held was cut into windows of 1,024 of the tail's rows at the default
    /// cap, not 65,536: 64 windows, each 64 shard descents, a reload of the
    /// sealed set and a paged block re-read at its edge, where one would do.
    /// The edge is the least first row a shard did not give: every row below
    /// it is in the copy, whichever shard holds it. It is above `lo`, a shard
    /// giving at least one row below it, so a walk that starts its next
    /// window there ends.
    ///
    /// A row's copy is its key and the handle of that one version, the value
    /// shared with the tail: a key rewritten tens of thousands of times since
    /// the last seal costs a window one version. The version is chosen after
    /// a shard gives its share, and every row it gave is kept, with a version
    /// or without: the share counts the rows the shard walked, and the next
    /// round reads it again from past the last of them, so the windows still
    /// partition the span. A row with no version at or below `ts` resolves
    /// nothing, and leaves its key to the sealed segments, as its whole chain
    /// would. Counted, the versions copied: `store.span versions copied`.
    ///
    /// The copy it replaced took the whole span or declined past its cap,
    /// and a declined copy held every shard's latch for the whole walk: on a
    /// server whose tail held more than its cap of a span, every writer
    /// waited out a partition-wide walk.
    ///
    /// # Why this exists
    ///
    /// [`ShardedTail::read_all`] takes all `TAIL_SHARDS` read latches at once and the
    /// caller holds them for the whole merge — across the paged segments'
    /// `pread`s, their BLAKE3 verification, and every visitor callback. A
    /// writer needs exactly one of those shards, so for that entire window no
    /// write can enter the tail: **every span read mutually excludes every
    /// writer**.
    ///
    /// Measured on the benchmark machine at official LDBC SF1, counting span reads that
    /// took the latches, with the two PURE profiles as the control:
    ///
    /// | profile | span reads excluding writers | rows merged under them |
    /// |---|---|---|
    /// | read-only | 0 | 0 |
    /// | write-only | 0 | 0 |
    /// | balanced | 11,681 | 6,024,535 |
    /// | write-heavy | 35,723 | 18,092,001 |
    ///
    /// Zero on both pure profiles and tens of thousands on both mixed ones,
    /// which is exactly where engram trails Neo4j 5.26 (0.63x-0.75x) while
    /// leading it everywhere else (1.49x-3.98x).
    ///
    /// This copies instead: one shard's latch is held for a `BTreeMap` range
    /// descent and released before the next is taken, so a writer waits for one
    /// descent rather than for a whole merge plus its disk I/O.
    pub(crate) fn window_copied_at(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        rows: usize,
        ts: u64,
    ) -> (Vec<(LogicalKey, Option<Version>)>, Option<LogicalKey>) {
        let mut out: Vec<(LogicalKey, Option<Version>)> = Vec::new();
        let mut copied = 0u64;
        let mut shares: Shares<LogicalKey> = Shares::new(rows);
        while let Some((i, share)) = shares.next_shard() {
            // ONE shard's latch, released before the next is taken. A shard
            // is read again in a later round from past the last row it gave:
            // a row a writer put below it meanwhile is newer than the walk's
            // point, as every write after the walk began is.
            let g = self.read(i);
            let start = match shares.given_to(i) {
                Some(k) => std::ops::Bound::Excluded(k.clone()),
                None => std::ops::Bound::Included(lo.to_vec()),
            };
            let end = hi.map_or(std::ops::Bound::Unbounded, |h| std::ops::Bound::Excluded(h.to_vec()));
            let mut it = g.range::<LogicalKey, _>((start, end));
            let before = out.len();
            out.extend(it.by_ref().take(share).map(|(k, chain)| {
                let cut = chain.iter().rev().find(|v| v.commit_ts <= ts).cloned();
                copied += u64::from(cut.is_some());
                (k.clone(), cut)
            }));
            let last = (out.len() > before).then(|| out[out.len() - 1].0.clone());
            shares.gave(i, out.len() - before, last, it.next().map(|(k, _)| k.clone()));
        }
        if copied > 0 {
            engram_observe::counted!("store.span versions copied", copied);
        }
        let edge = shares.edge();
        if let Some(e) = &edge {
            out.retain(|(k, _)| k < e);
        }
        out.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        (out, edge)
    }
}

/// The rounds of a window's copy of the tail ([`ShardedTail::window_copied_at`],
/// [`AllRead::window_sorted`]): in each, every shard that still has rows in
/// the span is asked for its share of the room the window has left, and a
/// shard that gave its share with more to give is asked again in the next,
/// until the room is spent or no shard has more. Each round gives at least a
/// row a shard, so the rounds end; a window holds at most `rows` and one row
/// a shard of the last round.
struct Shares<K> {
    /// The room left, in rows.
    room: usize,
    /// The shards asked this round, and those with more for the next.
    round: Vec<usize>,
    next: Vec<usize>,
    /// The share each shard of this round is asked for.
    share: usize,
    /// Per shard, the last row it gave, and its first row it did not.
    given: Vec<Option<K>>,
    more: Vec<Option<K>>,
}

impl<K: Clone + Ord> Shares<K> {
    fn new(rows: usize) -> Shares<K> {
        let room = rows.max(1);
        Shares {
            room,
            round: (0..TAIL_SHARDS).rev().collect(),
            next: Vec::new(),
            share: room.div_ceil(TAIL_SHARDS).max(1),
            given: vec![None; TAIL_SHARDS],
            more: vec![None; TAIL_SHARDS],
        }
    }

    /// The next shard to ask, with its share; `None` once the copy is done.
    fn next_shard(&mut self) -> Option<(usize, usize)> {
        if self.round.is_empty() {
            if self.room == 0 || self.next.is_empty() {
                return None;
            }
            self.share = self.room.div_ceil(self.next.len()).max(1);
            self.round = std::mem::take(&mut self.next);
            self.round.reverse();
        }
        self.round.pop().map(|i| (i, self.share))
    }

    /// The last row shard `i` gave, to read it again from past it.
    fn given_to(&self, i: usize) -> Option<&K> {
        self.given[i].as_ref()
    }

    /// Shard `i` gave `n` rows, the last `last`, and `more` is its first row
    /// it did not give.
    fn gave(&mut self, i: usize, n: usize, last: Option<K>, more: Option<K>) {
        self.room = self.room.saturating_sub(n);
        if last.is_some() {
            self.given[i] = last;
        }
        self.more[i] = more;
        if self.more[i].is_some() {
            self.next.push(i);
        }
    }

    /// The window's tail edge: the least first row a shard did not give.
    fn edge(&self) -> Option<K> {
        self.more.iter().flatten().min().cloned()
    }
}

/// Every shard read-latched at once.
pub(crate) struct AllRead<'a> {
    guards: Vec<RwLockReadGuard<'a, Held>>,
}

impl AllRead<'_> {
    /// The chains in `[lo, hi)` across every shard, SORTED by key, borrowed
    /// from the held latches: this module's tests' view of the whole tail.
    #[cfg(test)]
    pub(crate) fn range_sorted(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
    ) -> Vec<(&LogicalKey, &Vec<Version>)> {
        let mut out: Vec<(&LogicalKey, &Vec<Version>)> = Vec::new();
        for g in &self.guards {
            match hi {
                Some(h) => out.extend(g.range(lo.to_vec()..h.to_vec())),
                None => out.extend(g.range(lo.to_vec()..)),
            }
        }
        out.sort_unstable_by(|a, b| a.0.cmp(b.0));
        out
    }

    /// [`ShardedTail::window_copied_at`] over the held latches: the rows of
    /// one window with their whole chains, BORROWED, sorted, and the window's
    /// tail edge, taken in the same rounds ([`Shares`]).
    pub(crate) fn window_sorted(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        rows: usize,
    ) -> (Vec<(&LogicalKey, &Vec<Version>)>, Option<&LogicalKey>) {
        let mut out: Vec<(&LogicalKey, &Vec<Version>)> = Vec::new();
        let mut shares: Shares<&LogicalKey> = Shares::new(rows);
        let (lo, h) = (lo.to_vec(), hi.map(<[u8]>::to_vec));
        while let Some((i, share)) = shares.next_shard() {
            let g = &self.guards[i];
            let start = match shares.given_to(i) {
                Some(k) => std::ops::Bound::Excluded(*k),
                None => std::ops::Bound::Included(&lo),
            };
            let end = h.as_ref().map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
            let mut it = g.range::<LogicalKey, _>((start, end));
            let before = out.len();
            out.extend(it.by_ref().take(share));
            let last = (out.len() > before).then(|| out[out.len() - 1].0);
            shares.gave(i, out.len() - before, last, it.next().map(|(k, _)| k));
        }
        let edge = shares.edge();
        if let Some(e) = edge {
            out.retain(|(k, _)| *k < e);
        }
        out.sort_unstable_by(|a, b| a.0.cmp(b.0));
        (out, edge)
    }
}

/// Every shard write-latched at once.
pub(crate) struct AllWrite<'a> {
    guards: Vec<RwLockWriteGuard<'a, Held>>,
    counts: &'a [std::sync::atomic::AtomicUsize],
}

impl AllWrite<'_> {
    pub(crate) fn is_empty(&self) -> bool {
        self.guards.iter().all(|g| g.is_empty())
    }

    /// Take every chain out of the tail: each shard's map as it stands, in
    /// the shards' order, and what they hold measured together. A move a
    /// shard, no row looked at.
    pub(crate) fn take(&mut self) -> (Vec<Shard>, Shape) {
        let mut shape = Shape::default();
        let mut shards = Vec::with_capacity(self.guards.len());
        for (i, g) in self.guards.iter_mut().enumerate() {
            let held = std::mem::take(&mut **g);
            shape.add(held.shape);
            shards.push(held.rows);
            self.counts[i].store(0, std::sync::atomic::Ordering::Relaxed);
        }
        (shards, shape)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(prefix_byte: u8, body: &[u8]) -> LogicalKey {
        let mut k = vec![prefix_byte; engram_key::PREFIX_LEN];
        k.extend_from_slice(body);
        k
    }

    fn v(ts: u64) -> Version {
        Version {
            commit_ts: ts,
            value: Some(std::sync::Arc::from(&[ts as u8][..])),
            sealed: false,
            at_rest: false,
        }
    }

    #[test]
    fn a_narrow_range_lands_on_one_shard_and_a_wide_range_is_merged_sorted() {
        let t = ShardedTail::new();
        // One node's adjacency rows: same first 9 body bytes → one shard.
        let node = 7u64.to_be_bytes();
        let mut rows = Vec::new();
        for peer in 0..20u64 {
            let mut body = vec![b'O'];
            body.extend_from_slice(&node);
            body.extend_from_slice(&peer.to_be_bytes());
            rows.push(key(1, &body));
        }
        let shards: std::collections::BTreeSet<usize> =
            rows.iter().map(|k| ShardedTail::shard_of(k)).collect();
        assert_eq!(shards.len(), 1, "one node's rows share a shard");
        for (i, k) in rows.iter().enumerate() {
            t.push(k.clone(), v(i as u64 + 1));
        }
        // Wide range: many distinct nodes → many shards, merged in key order.
        for id in 0..500u64 {
            t.push(key(2, &id.to_be_bytes()), v(1000 + id));
        }
        let all = t.read_all();
        let got = all.range_sorted(&[2u8; engram_key::PREFIX_LEN], None);
        assert_eq!(got.len(), 500);
        assert!(
            got.windows(2).all(|w| w[0].0 < w[1].0),
            "sorted across shards"
        );
        drop(all);
        assert_eq!(t.newest_ts(&rows[3]), Some(4));
        assert_eq!(
            t.visible_at(&rows[3], 3),
            None,
            "nothing at or below 3 for a version stamped 4"
        );
    }

    /// The keys under a start are visited from its one shard where the start
    /// is as long as the bytes that pick a shard, and from every shard where
    /// it is shorter (ledger L-2243): the visit answers what a range over
    /// every shard answers, and stops where its visitor says.
    #[test]
    fn the_keys_under_a_start_are_visited_from_its_one_shard_or_from_every_shard() {
        let t = ShardedTail::new();
        // An adjacency row's start: its side, its node, its type and its peer.
        let pair = |from: u64, to: u64| {
            let mut b = vec![b'O'];
            b.extend_from_slice(&from.to_be_bytes());
            b.extend_from_slice(&9u32.to_be_bytes());
            b.extend_from_slice(&to.to_be_bytes());
            b
        };
        let mut ts = 0;
        for from in 0..40u64 {
            for to in 0..5u64 {
                for rel in 0..3u64 {
                    let mut b = pair(from, to);
                    b.extend_from_slice(&rel.to_be_bytes());
                    ts += 1;
                    t.push(key(1, &b), v(ts));
                }
            }
        }
        for (from, to) in [(0u64, 0u64), (7, 3), (39, 4)] {
            let lo = key(1, &pair(from, to));
            let mut seen = Vec::new();
            let ended = t.for_each_with_prefix_until(&lo, |k, chain| {
                assert_eq!(chain.len(), 1);
                seen.push(k.clone());
                true
            });
            assert!(ended, "a visit nothing stopped ran to its end");
            let mut wide = Vec::new();
            t.for_each_in_range(&lo, None, |k, _| {
                if k.starts_with(&lo) {
                    wide.push(k.clone());
                }
            });
            wide.sort();
            assert_eq!(seen, wide, "the one shard's visit of ({from}, {to}) is every shard's");
            assert_eq!(seen.len(), 3);
            let mut visits = 0;
            let ended = t.for_each_with_prefix_until(&lo, |_, _| {
                visits += 1;
                false
            });
            assert!(!ended && visits == 1, "a visit its visitor stopped went on: {visits} keys");
        }
        // No key under a start is no visit.
        let mut visits = 0;
        assert!(t.for_each_with_prefix_until(&key(1, &pair(41, 0)), |_, _| {
            visits += 1;
            true
        }));
        assert_eq!(visits, 0);
        // A start shorter than the bytes that pick a shard: every shard's keys.
        let mut visits = 0;
        assert!(t.for_each_with_prefix_until(&key(1, b"O"), |_, _| {
            visits += 1;
            true
        }));
        assert_eq!(visits, 600);
    }

    /// Keys spread over the tail's shards however their bytes differ (ledger
    /// L-1641): FNV-1a's low six bits depend only on the low six bits of every
    /// byte it hashes, so read off them the shard of keys alike there was one
    /// shard's latch. Keys whose every byte is 0x00, 0x40, 0x80 or 0xC0 all
    /// took one; and sixteen bulk writers' node ids at the same place in
    /// reservations of 4,096, whose bytes differ only above the low six bits,
    /// took four, so each of four latches had four writers.
    #[test]
    fn keys_alike_in_each_bytes_low_bits_spread_over_the_tails_shards() {
        let shards_of = |keys: &[LogicalKey]| {
            let mut held = vec![0usize; TAIL_SHARDS];
            for k in keys {
                held[ShardedTail::shard_of(k)] += 1;
            }
            held
        };
        let alike: Vec<LogicalKey> = (0..256usize)
            .map(|i| key(4, &(0..9).map(|j| (((i >> (2 * j)) & 3) << 6) as u8).collect::<Vec<u8>>()))
            .collect();
        let held = shards_of(&alike);
        let used = held.iter().filter(|n| **n > 0).count();
        let most = held.iter().copied().max().unwrap_or(0);
        assert!(
            used >= TAIL_SHARDS * 3 / 4 && most <= 3 * alike.len() / TAIL_SHARDS,
            "256 keys alike in the low six bits of every byte met on {used} of {TAIL_SHARDS} shards, \
             the busiest holding {most}: {held:?}"
        );
        let reserved: Vec<LogicalKey> = (0..16u64).map(|w| key(2, &(17 + w * 4_096).to_be_bytes())).collect();
        let met = shards_of(&reserved).iter().filter(|n| **n > 0).count();
        assert!(met >= 12, "sixteen node ids 4,096 apart met on {met} shards");
    }

    /// A WINDOW OVER A SPAN ONE SHARD HOLDS COPIES UP TO ITS CAP (the review
    /// of ledgers L-2095 and L-2102). A label's membership rows (`L`, the
    /// label, then the id) share their first body bytes and so their shard,
    /// as one node's adjacency rows do. Each shard gave at most
    /// its sixty-fourth of the cap, so a walk over such a span took windows
    /// of a sixty-fourth of the cap's rows. Copied out or borrowed, a window
    /// takes the cap's rows from the one shard that has them, every row
    /// below its edge and none past it, and a span spread over every shard
    /// is cut at the cap as it was.
    #[test]
    fn a_window_over_a_span_one_shard_holds_takes_rows_up_to_its_cap() {
        const CAP: usize = 1_024;
        let t = ShardedTail::new();
        let label = 9u32.to_be_bytes();
        let member = |id: u64| {
            let mut body = vec![b'L'];
            body.extend_from_slice(&label);
            body.extend_from_slice(&id.to_be_bytes());
            key(1, &body)
        };
        let rows: Vec<LogicalKey> = (0..4 * CAP as u64).map(member).collect();
        let shards: std::collections::BTreeSet<usize> = rows.iter().map(|k| ShardedTail::shard_of(k)).collect();
        assert_eq!(shards.len(), 1, "the premise: a label's membership rows share a shard");
        for (i, k) in rows.iter().enumerate() {
            t.push(k.clone(), v(i as u64 + 1));
        }
        let lo = key(1, b"L");
        let (copied, edge) = t.window_copied_at(&lo, None, CAP, u64::MAX);
        assert_eq!(copied.len(), CAP, "a window copied {} of the one shard's rows, at a cap of {CAP}", copied.len());
        assert_eq!(edge.as_ref(), Some(&rows[CAP]), "the copied window's edge is its first row not copied");
        assert!(copied.iter().map(|(k, _)| k).eq(rows[..CAP].iter()), "the copy is every row below its edge");
        {
            let all = t.read_all();
            let (borrowed, edge) = all.window_sorted(&lo, None, CAP);
            assert_eq!(borrowed.len(), CAP, "a borrowed window took {} of the one shard's rows", borrowed.len());
            assert_eq!(edge, Some(&rows[CAP]), "the borrowed window's edge is its first row not taken");
        }
        // Spread over every shard, the cap still bounds a window, and the
        // windows from edge to edge take every row once.
        let spread = ShardedTail::new();
        let nodes: Vec<LogicalKey> = (0..8 * CAP as u64).map(|id| key(2, &id.to_be_bytes())).collect();
        for (i, k) in nodes.iter().enumerate() {
            spread.push(k.clone(), v(i as u64 + 1));
        }
        let mut from = key(2, &[]);
        let mut seen = 0usize;
        loop {
            let (window, edge) = spread.window_copied_at(&from, None, CAP, u64::MAX);
            assert!(window.len() <= CAP + TAIL_SHARDS, "a window over every shard copied {}", window.len());
            assert!(window.iter().map(|(k, _)| k).eq(nodes[seen..seen + window.len()].iter()), "windows in key order");
            seen += window.len();
            match edge {
                Some(e) => from = e,
                None => break,
            }
        }
        assert_eq!(seen, nodes.len(), "the windows took every row once");
    }

    /// Walk the span of `t` from `lo` in windows of `cap` rows, copied out
    /// and borrowed: each window is every row of `rows` from its start to its
    /// edge, sorted, and the windows together hold every row once. How many
    /// rows the first window took.
    fn walks_every_row_once(t: &ShardedTail, lo: &[u8], cap: usize, rows: &[LogicalKey]) -> usize {
        let mut first = 0;
        for borrowed in [false, true] {
            let (mut from, mut seen, mut windows) = (lo.to_vec(), 0usize, 0usize);
            loop {
                let (keys, edge): (Vec<LogicalKey>, Option<LogicalKey>) = if borrowed {
                    let all = t.read_all();
                    let (w, e) = all.window_sorted(&from, None, cap);
                    (w.into_iter().map(|(k, _)| k.clone()).collect(), e.cloned())
                } else {
                    let (w, e) = t.window_copied_at(&from, None, cap, u64::MAX);
                    (w.into_iter().map(|(k, _)| k).collect(), e)
                };
                let below: Vec<&LogicalKey> = rows
                    .iter()
                    .filter(|k| k.as_slice() >= from.as_slice() && edge.as_ref().is_none_or(|e| *k < e))
                    .collect();
                assert!(
                    keys.iter().eq(below.iter().copied()),
                    "window {windows} (borrowed: {borrowed}) is not the sorted rows below its edge: {} rows, {} below it",
                    keys.len(),
                    below.len()
                );
                assert!(keys.len() <= cap + TAIL_SHARDS, "a window took {} rows at a cap of {cap}", keys.len());
                if windows == 0 {
                    first = keys.len();
                }
                seen += keys.len();
                windows += 1;
                match edge {
                    Some(e) => from = e,
                    None => break,
                }
            }
            assert_eq!(seen, rows.len(), "the windows (borrowed: {borrowed}) did not take every row once");
            assert!(windows > 1, "the premise: the span takes more than one window");
        }
        first
    }

    /// A WINDOW WHOSE SECOND ROUND TAKES ROWS OF SEVERAL SHARDS answers every
    /// row of its span once, in key order, copied out and borrowed (the
    /// review of the share rounds). Two shards' rows interleave in key order:
    /// one dense and one sparse over the same span, then two alike. The first
    /// round asks each for its sixty-fourth of the room, the second for the
    /// room left split between them, and the room runs out with both still
    /// holding rows: the window's edge is the lesser of their first rows not
    /// taken, the rows one gave past the other's edge are left to the next
    /// window, and each shard is read again from past the last row it gave.
    #[test]
    fn a_window_whose_second_round_takes_several_shards_rows_answers_every_row_once() {
        const CAP: usize = 256;
        let shard_a = ShardedTail::shard_of(&key(2, &0u64.to_be_bytes()));
        let shard_b = (1..4_096u64)
            .map(|id| ShardedTail::shard_of(&key(2, &id.to_be_bytes())))
            .find(|s| *s != shard_a)
            .expect("a second shard");
        for (case, sparse_every) in [("one dense, one sparse", 20u64), ("two alike", 1)] {
            let t = ShardedTail::new();
            let mut n_b = 0u64;
            let rows: Vec<LogicalKey> = (0..60_000u64)
                .map(|id| key(2, &id.to_be_bytes()))
                .filter(|k| {
                    let s = ShardedTail::shard_of(k);
                    if s == shard_b {
                        n_b += 1;
                        n_b.is_multiple_of(sparse_every)
                    } else {
                        s == shard_a
                    }
                })
                .collect();
            let (a, b) = rows.iter().fold((0, 0), |(a, b), k| if ShardedTail::shard_of(k) == shard_a { (a + 1, b) } else { (a, b + 1) });
            assert!(
                a > 2 * CAP && b > CAP.div_ceil(TAIL_SHARDS),
                "the premise ({case}): both shards hold rows past their first round's share, {a} and {b}"
            );
            for (i, k) in rows.iter().enumerate() {
                t.push(k.clone(), v(i as u64 + 1));
            }
            let first = walks_every_row_once(&t, &key(2, &[]), CAP, &rows);
            assert!(
                first > 2 * CAP.div_ceil(TAIL_SHARDS),
                "the premise ({case}): the first window took {first} rows, no more than its first round's shares"
            );
        }
    }

    /// A WINDOW CUT AT A POINT KEEPS EVERY ROW ITS SHARDS GAVE, each with the
    /// version a read at the point takes. Rows spread over every shard, half
    /// of them with only versions newer than the point, a quarter whose
    /// newest at the point is a tombstone, at a copy of a hundred rows a
    /// window: the windows from edge to edge take every row once, in key
    /// order, none past its cap, and each row's version is its chain's newest
    /// at or below the point, or none where it has none there. Cut inside a
    /// shard's share, a row skipped there would not be counted as given, and
    /// the shard would be read again from the last row kept.
    #[test]
    fn a_window_cut_at_a_point_keeps_every_row_its_shards_gave_and_its_version_there() {
        const CAP: usize = 100;
        const AT: u64 = 1_000;
        let t = ShardedTail::new();
        let tomb = |ts: u64| Version { commit_ts: ts, value: None, sealed: false, at_rest: false };
        let rows: Vec<LogicalKey> = (0..2_000u64).map(|id| key(4, &id.to_be_bytes())).collect();
        let mut chains: BTreeMap<LogicalKey, Vec<Version>> = BTreeMap::new();
        for (id, k) in rows.iter().enumerate() {
            let chain = match id % 4 {
                0 => vec![v(100 + id as u64 % 50), v(2_000)],
                1 => vec![v(10), tomb(900), v(3_000)],
                _ => vec![v(1_500), v(2_500)],
            };
            for x in &chain {
                t.push(k.clone(), x.clone());
            }
            chains.insert(k.clone(), chain);
        }
        let shards: std::collections::BTreeSet<usize> = rows.iter().map(|k| ShardedTail::shard_of(k)).collect();
        assert!(shards.len() > TAIL_SHARDS / 2, "the premise: the rows spread over the shards");
        let (mut from, mut seen, mut windows) = (key(4, &[]), 0usize, 0usize);
        loop {
            let (window, edge) = t.window_copied_at(&from, None, CAP, AT);
            assert!(window.len() <= CAP + TAIL_SHARDS, "a window took {} rows at a cap of {CAP}", window.len());
            assert!(
                window.iter().map(|(k, _)| k).eq(rows[seen..seen + window.len()].iter()),
                "window {windows} is not the next {} rows in key order",
                window.len()
            );
            for (k, cut) in &window {
                let whole = chains[k].iter().rev().find(|x| x.commit_ts <= AT).cloned();
                assert_eq!(*cut, whole, "the version of {k:?} at {AT}");
            }
            seen += window.len();
            windows += 1;
            match edge {
                Some(e) => from = e,
                None => break,
            }
        }
        assert_eq!(seen, rows.len(), "the windows took every row once");
        assert!(windows > 10, "the premise: the span takes many windows, {windows}");
    }

    #[test]
    fn insert_ordered_keeps_chains_ascending_and_a_seal_drains_every_shard() {
        let t = ShardedTail::new();
        let k = key(3, b"x");
        t.insert_ordered(k.clone(), v(5));
        t.insert_ordered(k.clone(), v(2));
        t.insert_ordered(k.clone(), v(9));
        let chain: Vec<u64> = {
            let all = t.read_all();
            all.range_sorted(&k, None)[0]
                .1
                .iter()
                .map(|x| x.commit_ts)
                .collect()
        };
        assert_eq!(chain, vec![2, 5, 9]);
        assert_eq!(t.newest_ts(&k), Some(9));
        assert_eq!(t.visible_at(&k, 6).map(|x| x.commit_ts), Some(5));
        let mut w = t.write_all();
        assert!(!w.is_empty());
        let (shards, shape) = w.take();
        assert_eq!(shards.len(), TAIL_SHARDS);
        assert_eq!((shape.versions, shape.max_commit_ts, shape.tombstones), (3, 9, 0));
        assert_eq!(merge_shards(shards).len(), 1);
        assert!(w.is_empty());
    }
}
