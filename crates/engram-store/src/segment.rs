//! Sealed segments — the LSM's immutable half.
//!
//! A segment is the memtable, frozen: every logical key's FULL version chain,
//! in memcomparable order, immutable from the moment it is sealed. Reads merge
//! the mutable tail with the sealed stack newest-segment-first, and the frozen
//! key encoding is what makes that merge a comparison of bytes.
//!
//! # Why versions seal WITH the data
//!
//! A segment keeps each key's versions rather than collapsing to the newest.
//! Two reasons, both load-bearing:
//!
//!  - **A snapshot read (`get_at`) must keep working after a flush.** Collapse
//!    on seal and every reader positioned before the flush sees the future —
//!    the exact semantics violation L3 exists to prevent, introduced by the
//!    storage layer underneath a correct MVCC.
//!  - **Version retirement is COMPACTION's decision, not sealing's.** Sealing
//!    is a memory-pressure event; what is safe to discard depends on the
//!    oldest live reader, which sealing has no business knowing.
//!
//! # The seal is a fence, not a copy of convenience
//!
//! [`crate::Store::seal`] moves the ENTIRE tail — there is no partial seal. A partial
//! seal would have to choose a boundary mid-version-chain, and a chain split
//! across tail and segment is two places for one truth.
//!
//! # Rows and blocks — two forms, one truth per key
//!
//! A compacted segment may carry part of its keys as signature-homogeneous
//! COLUMN BLOCKS (see [`crate::columnar`]) beside the row-form `entries`. The
//! two are disjoint by construction — `build_blocks` removes every blocked
//! key from the row map — so a key resolves in exactly one place within a
//! segment, and the read paths consult rows first, blocks second, purely as
//! an ordering convention. Seal-created segments never carry blocks; only
//! compaction builds them, because only compaction knows which chains have
//! collapsed to a single live version.
//!
//! # A seal's rows, in the tail's own shards
//!
//! A seal holds every writer and every reader of the tail out while it moves
//! the tail's rows here, so on a store that pages it moves the shards' maps
//! as they stand and merges none of them (ledger L-2690). The rows are the
//! same either way, and every read answers the same: a key is looked for in
//! the shard its first bytes pick, and a span over several shards is walked
//! as one, in key order. The segment's spill, which holds no latch, writes
//! them out in key order.

use std::cmp::Reverse;
use std::collections::binary_heap::PeekMut;
use std::collections::{BTreeMap, BinaryHeap, btree_map};
use std::ops::Bound;
use std::path::Path;
use std::sync::Arc;

use crate::columnar::ColumnBlock;
use crate::paged::{BlockCache, OpenError, PagedSegment};
use crate::tail::ShardedTail;
use crate::{LogicalKey, Version};

/// Row-form chains by key, each oldest first.
type Chains = BTreeMap<LogicalKey, Vec<Version>>;

/// A segment's row-form chains: in one map, or in the shards of the tail a
/// seal moved here whole, each key in the one [`ShardedTail::shard_of`] says.
#[derive(Debug)]
enum Rows {
    One(Chains),
    Shards(Vec<Chains>),
}

impl Rows {
    fn get(&self, key: &[u8]) -> Option<&Vec<Version>> {
        match self {
            Rows::One(m) => m.get(key),
            Rows::Shards(s) => s[ShardedTail::shard_of(key)].get(key),
        }
    }

    fn len(&self) -> usize {
        match self {
            Rows::One(m) => m.len(),
            Rows::Shards(s) => s.iter().map(BTreeMap::len).sum(),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Rows::One(m) => m.is_empty(),
            Rows::Shards(s) => s.iter().all(BTreeMap::is_empty),
        }
    }

    /// The chains in one map, copied; the values' bytes are shared.
    fn cloned(&self) -> Chains {
        match self {
            Rows::One(m) => m.clone(),
            Rows::Shards(s) => s.iter().flatten().map(|(k, c)| (k.clone(), c.clone())).collect(),
        }
    }

    /// The chains of `[lo, hi)`, in key order.
    fn range(&self, lo: &[u8], hi: Option<&[u8]>) -> RowRange<'_> {
        let span = (Bound::Included(lo), hi.map_or(Bound::Unbounded, Bound::Excluded));
        match self {
            Rows::One(m) => RowRange::One(m.range::<[u8], _>(span)),
            Rows::Shards(s) => match ShardedTail::shard_of_span(lo, hi) {
                Some(i) => RowRange::One(s[i].range::<[u8], _>(span)),
                None => RowRange::Merged(
                    s.iter()
                        .filter_map(|m| {
                            let mut rest = m.range::<[u8], _>(span);
                            rest.next().map(|(key, chain)| Reverse(Head { key, chain, rest }))
                        })
                        .collect(),
                ),
            },
        }
    }
}

/// A walk of a segment's row chains in key order: over one map, or over
/// several shards' by a heap of each one's next key.
enum RowRange<'a> {
    One(btree_map::Range<'a, LogicalKey, Vec<Version>>),
    Merged(BinaryHeap<Reverse<Head<'a>>>),
}

/// A shard's next row in a merged walk, and its rows after it. Ordered by its
/// key alone: a key is on one shard, so no two are equal.
struct Head<'a> {
    key: &'a LogicalKey,
    chain: &'a Vec<Version>,
    rest: btree_map::Range<'a, LogicalKey, Vec<Version>>,
}

impl Ord for Head<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.key.cmp(other.key)
    }
}

impl PartialOrd for Head<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Head<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl Eq for Head<'_> {}

impl<'a> Iterator for RowRange<'a> {
    type Item = (&'a LogicalKey, &'a Vec<Version>);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            RowRange::One(rows) => rows.next(),
            RowRange::Merged(heads) => {
                let mut top = heads.peek_mut()?;
                let row = (top.0.key, top.0.chain);
                match top.0.rest.next() {
                    // The shard's next row takes its place in the heap as
                    // `top` is let go of.
                    Some((key, chain)) => {
                        top.0.key = key;
                        top.0.chain = chain;
                    }
                    None => {
                        PeekMut::pop(top);
                    }
                }
                Some(row)
            }
        }
    }
}

/// One sealed, immutable, sorted segment.
#[derive(Debug)]
pub struct Segment {
    /// Seal order: 0 for the first seal, rising. Newer segments shadow older.
    pub seq: u64,
    /// Every logical key's version chain at seal time, oldest first (the
    /// tail's append order — readers walk from the back).
    entries: Rows,
    /// Signature-homogeneous column blocks — compaction-built, disjoint from
    /// `entries`. Empty for seal-created segments.
    blocks: Vec<ColumnBlock>,
    /// `(key hash, block)` for every blocked key, sorted by hash: a point
    /// get binary-searches this once and probes the block(s) it names,
    /// instead of probing EVERY block. Measured on the production port
    /// (278 blocks): a get walked the whole block list — a `starts_with`
    /// and a binary search each — before it found its row, ~60 µs a get,
    /// and one statement paid 9,312 of them. ~10 bytes a row.
    block_index: Vec<(u64, u16)>,
    /// The blocks in the order of their first keys, each beside the block
    /// whose last key is the greatest of those at or before it in that
    /// order: a walk finds the blocks with rows in its span in O(log blocks)
    /// and the blocks its span overlaps ([`Segment::blocks_in_range`]). A
    /// compaction builds a block a partition and signature across the whole
    /// store, and every walk asked each block of the segment for its rows in
    /// the span — beside ten thousand tenants' blocks, a one-node adjacency
    /// walk did ten thousand pairs of binary searches (ledger L-2104's
    /// review). Four bytes a block.
    block_spans: Vec<(u16, u16)>,
    /// The greatest commit timestamp any version here carries, computed ONCE
    /// at construction (see [`shape_of`]).
    ///
    /// Cached because OCC validation asks for it per validated key, per
    /// segment, INSIDE the global commit latch — and the validator's early
    /// `break` is evaluated *after* the call, so the newest segment is
    /// interrogated unconditionally on every commit. Recomputing it walked
    /// every version of every entry plus every block: at the default
    /// `seal_after_versions = 65_536` that is ~590k iterations per commit,
    /// under the one latch that cannot be parallelised.
    ///
    /// Sound to cache because a `Segment` is immutable: `entries` and `blocks`
    /// are private, written only by the two constructors, and no `&mut self`
    /// method exists.
    ///
    /// For a compaction's output, the newest commit its merge was given,
    /// the versions it purged included ([`Segment::covering`]).
    max_commit_ts: u64,
    /// Whether this is a compaction's output, `max_commit_ts` the newest
    /// commit its merge was given rather than only the newest version it
    /// kept ([`Segment::covering`]). Its spill's footer says so
    /// (`SegmentWriter::covers_to`), and an open counts the file as a
    /// compaction's output (ledger L-1949).
    covers_its_merge: bool,
    /// How many versions here are TOMBSTONES, and how many versions there are
    /// in total — computed once, for the same reason and by the same argument
    /// as `max_commit_ts`.
    ///
    /// Compaction was scheduled purely by SEGMENT COUNT, which cannot tell a
    /// segment full of live rows from one that is mostly deletions waiting to
    /// be reclaimed. A delete-heavy workload therefore accumulated tombstones
    /// that every scan, every prefix walk and every `merge_span` kept paying
    /// for, until the count threshold happened to fire.
    tombstones: u64,
    /// Total versions across row chains and column blocks — the denominator.
    versions: u64,
    /// The commit log's next sequence at the SEAL that made this segment:
    /// every logged record below it is in this segment or an older one. A
    /// spill that puts the segment on disk may checkpoint the WAL below it
    /// (`Store::checkpoint_wal`). Zero for a compaction-built segment, which
    /// never bounds a checkpoint on its own.
    log_upto: u64,
    /// The bytes the commit log had appended in all, at the seal that made
    /// this segment ([`engram_log::LogBytes::appended`]): what the log
    /// holds in memory below `log_upto` is this less what it has released
    /// ([`crate::Store::spill_holds`]). Zero beside a zero `log_upto`.
    log_bytes_upto: u64,
    /// What this segment holds in memory while resident, measured once where
    /// it is built ([`shape_of`]): the memory a spill of it gives
    /// back, which the memory line names and the reclaim counts as pending
    /// while the spill runs.
    resident_bytes: u64,
}

/// What a `BTreeMap<LogicalKey, Vec<Version>>` spends on its nodes for each
/// entry, beside the key's and the chain's own heap bytes: a leaf node holds
/// eleven key slots and eleven value slots (24 bytes each) behind a 16-byte
/// header, 544 bytes in all, and a map built by inserts keeps its leaves
/// between half full and full, about eight entries a leaf, with an internal
/// node of 640 bytes for every seven or so leaves.
const MAP_ENTRY_BYTES: u64 = 80;

/// An `Arc<[u8]>`'s header: its strong and weak counts.
const ARC_HEADER_BYTES: u64 = 16;

/// What one walk of a segment's row chains and column blocks finds, at its
/// construction ([`shape_of`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Shape {
    /// The greatest commit timestamp across row chains and column blocks.
    pub(crate) max_commit_ts: u64,
    /// How many row versions are tombstones.
    pub(crate) tombstones: u64,
    /// How many versions there are, row versions and block rows.
    pub(crate) versions: u64,
    /// What the segment holds in memory while resident, in bytes.
    pub(crate) resident_bytes: u64,
}

fn size(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// A shape is measured a part at a time, by the walk of a segment's rows
/// ([`shape_of`]) and by the tail as each version arrives.
impl Shape {
    /// A key of its own in the map: its buffer and the map's nodes for it.
    pub(crate) fn key(&mut self, key: &LogicalKey) {
        self.resident_bytes = self.resident_bytes.saturating_add(MAP_ENTRY_BYTES).saturating_add(size(key.capacity()));
    }

    /// Room for `versions` more versions in a chain's buffer.
    pub(crate) fn chain_room(&mut self, versions: usize) {
        self.resident_bytes = self.resident_bytes.saturating_add(size(versions * std::mem::size_of::<Version>()));
    }

    /// A version of a chain, and its value's bytes.
    pub(crate) fn version(&mut self, v: &Version) {
        self.versions += 1;
        self.max_commit_ts = self.max_commit_ts.max(v.commit_ts);
        match &v.value {
            Some(value) => {
                self.resident_bytes =
                    self.resident_bytes.saturating_add(ARC_HEADER_BYTES).saturating_add(size(value.len()));
            }
            None => self.tombstones += 1,
        }
    }

    /// Another part of the same segment, measured apart.
    pub(crate) fn add(&mut self, part: Shape) {
        self.max_commit_ts = self.max_commit_ts.max(part.max_commit_ts);
        self.tombstones += part.tombstones;
        self.versions += part.versions;
        self.resident_bytes = self.resident_bytes.saturating_add(part.resident_bytes);
    }
}

/// A segment's [`Shape`], measured in ONE walk of `entries` and `blocks`. A
/// seal makes no such walk: it is inside its exclusive section, and the tail
/// measured its rows by the same parts as they arrived.
///
/// - **The newest commit**: the greatest commit timestamp across row chains
///   and column blocks, the single expression of that rule. [`Segment`]
///   caches it at construction and `sst::write_segment` stamps the footer
///   from the cached field, so the in-memory value and the on-disk one cannot
///   drift apart. They used to be two independent expressions of the same
///   rule, which is exactly the shape a silent divergence hides in.
/// - **Tombstones and versions**: a column block holds only live rows by
///   construction (`build_blocks` qualifies on `v.value` being present), so
///   every block row counts toward the versions and none toward the
///   tombstones.
/// - **Resident bytes**: each key's buffer, each version chain's buffer, each
///   value with its `Arc` header, the map's nodes at [`MAP_ENTRY_BYTES`] an
///   entry, each column block's buffers, and `block_index` and
///   `block_spans`, at their capacities. A value an `Arc` shares with another
///   holder (a compaction's merge reading the segment) is counted here too:
///   it goes when its last holder does, and a compaction ends by letting go
///   of its sources.
pub(crate) fn shape_of(
    entries: &BTreeMap<LogicalKey, Vec<Version>>,
    blocks: &[ColumnBlock],
    block_index: &[(u64, u16)],
    block_spans: &[(u16, u16)],
) -> Shape {
    let mut shape = Shape { resident_bytes: size(std::mem::size_of::<Segment>()), ..Shape::default() };
    for (key, chain) in entries {
        shape.key(key);
        shape.chain_room(chain.capacity());
        for v in chain {
            shape.version(v);
        }
    }
    for b in blocks {
        shape.versions += b.commit_ts.len() as u64;
        shape.max_commit_ts = shape.max_commit_ts.max(b.commit_ts.iter().copied().max().unwrap_or(0));
        shape.resident_bytes = shape
            .resident_bytes
            .saturating_add(size(std::mem::size_of::<ColumnBlock>()))
            .saturating_add(size(b.prefix.capacity()))
            .saturating_add(size(b.signature.capacity() * std::mem::size_of::<u32>()))
            .saturating_add(size(b.keys.capacity() * std::mem::size_of::<LogicalKey>()))
            .saturating_add(b.keys.iter().map(|k| size(k.capacity())).fold(0u64, u64::saturating_add))
            .saturating_add(size(b.commit_ts.capacity() * std::mem::size_of::<u64>()))
            .saturating_add(size(b.columns.capacity() * std::mem::size_of::<crate::columnar::Column>()));
        for c in &b.columns {
            shape.resident_bytes = shape.resident_bytes.saturating_add(match c {
                crate::columnar::Column::Fixed { bytes, .. } => size(bytes.capacity()),
                crate::columnar::Column::Var { offsets, bytes } => {
                    size(offsets.capacity() * std::mem::size_of::<u32>()).saturating_add(size(bytes.capacity()))
                }
            });
        }
    }
    shape.resident_bytes = shape
        .resident_bytes
        .saturating_add(size(std::mem::size_of_val(block_index)))
        .saturating_add(size(std::mem::size_of_val(block_spans)));
    shape
}

/// [`Segment::block_spans`] of `blocks`: their places in the order of their
/// first keys, each beside the block with the greatest last key at or before
/// it in that order.
fn block_spans_of(blocks: &[ColumnBlock]) -> Vec<(u16, u16)> {
    let mut order: Vec<u16> = (0..blocks.len()).map(|b| b as u16).collect();
    order.sort_by(|&a, &b| blocks[usize::from(a)].keys.first().cmp(&blocks[usize::from(b)].keys.first()));
    let mut reach: Option<u16> = None;
    order
        .into_iter()
        .map(|b| {
            let r = match reach {
                Some(r) if blocks[usize::from(r)].keys.last() >= blocks[usize::from(b)].keys.last() => r,
                _ => b,
            };
            reach = Some(r);
            (b, r)
        })
        .collect()
}

/// The greatest commit timestamp across row chains and column blocks, by
/// [`shape_of`]'s rule: the tests' oracle for the cached field.
#[cfg(test)]
pub(crate) fn max_ts_of(entries: &BTreeMap<LogicalKey, Vec<Version>>, blocks: &[ColumnBlock]) -> u64 {
    shape_of(entries, blocks, &[], &[]).max_commit_ts
}

/// A deterministic 64-bit hash of a key — FNV-1a. Not a secret and not
/// a guard: a collision costs one extra probe, which `row_of` resolves.
pub(crate) fn key_hash(key: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// One key's record, as a point get returns it: the row's bytes, or —
/// for a block row — only the REQUESTED columns, straight from the
/// column bytes, with nothing else copied.
#[derive(Debug, Clone, PartialEq)]
pub enum Projected {
    /// A row-form record: the full encoded bytes (decode and pick).
    Record(Vec<u8>),
    /// A block row: `(property id, tagged value)` for each requested
    /// property the row carries, ascending by id.
    Columns(Vec<(u32, Vec<u8>)>),
}

impl Segment {
    pub(crate) fn new(seq: u64, entries: BTreeMap<LogicalKey, Vec<Version>>) -> Self {
        let shape = shape_of(&entries, &[], &[], &[]);
        Self::of_rows(seq, Rows::One(entries), shape)
    }

    /// The segment of a sealed tail merged into one map, `rows` its shape as
    /// the tail measured it: no version is walked.
    pub(crate) fn of_a_merged_tail(seq: u64, entries: Chains, rows: Shape) -> Self {
        Self::of_rows(seq, Rows::One(entries), Self::with_itself(rows))
    }

    /// The segment of a sealed tail in its own shards' maps, as
    /// [`crate::tail::AllWrite::take`] took them: nothing is merged or walked
    /// (ledger L-2690).
    pub(crate) fn of_a_tails_shards(seq: u64, shards: Vec<Chains>, rows: Shape) -> Self {
        assert_eq!(shards.len(), crate::tail::TAIL_SHARDS, "a key is looked for in its shard's map");
        Self::of_rows(seq, Rows::Shards(shards), Self::with_itself(rows))
    }

    /// `rows`' shape with the segment's own fields, as [`shape_of`] counts
    /// them.
    fn with_itself(mut rows: Shape) -> Shape {
        rows.resident_bytes = rows.resident_bytes.saturating_add(size(std::mem::size_of::<Segment>()));
        rows
    }

    fn of_rows(seq: u64, entries: Rows, shape: Shape) -> Self {
        let Shape { max_commit_ts, tombstones, versions, resident_bytes } = shape;
        Segment {
            seq,
            entries,
            blocks: Vec::new(),
            block_index: Vec::new(),
            block_spans: Vec::new(),
            max_commit_ts,
            covers_its_merge: false,
            tombstones,
            versions,
            log_upto: 0,
            log_bytes_upto: 0,
            resident_bytes,
        }
    }

    /// Record the commit-log boundary of the seal that made this segment.
    pub(crate) fn with_log_upto(mut self, log_upto: u64) -> Self {
        self.log_upto = log_upto;
        self
    }

    /// Record the bytes the commit log had appended in all at the seal that
    /// made this segment, at its boundary `log_upto`.
    pub(crate) fn with_log_bytes_upto(mut self, appended: u64) -> Self {
        self.log_bytes_upto = appended;
        self
    }

    /// The commit-log boundary recorded at seal (0 when unknown).
    pub(crate) fn log_upto(&self) -> u64 {
        self.log_upto
    }

    /// The bytes the commit log had appended in all at this segment's seal
    /// (0 when unknown).
    pub(crate) fn log_bytes_upto(&self) -> u64 {
        self.log_bytes_upto
    }

    /// What this segment holds in memory while resident ([`shape_of`]),
    /// measured where it was built.
    pub(crate) fn resident_bytes(&self) -> u64 {
        self.resident_bytes
    }

    /// A compaction's output, which covers every commit up to `ts` — the
    /// newest its merge was given — though it may keep no version that new:
    /// the merge purged a delete with what it deleted, or retired every
    /// version below a newer one. Its newest commit is then `ts`, and its
    /// spill's footer says it covers its merge, as a paged full compaction's
    /// output does (`SegmentWriter::covers_to`): an open sets its commit
    /// clock and its point-in-time floor from it. Spilled with the newest
    /// version it kept alone, a restart took neither past what the merge
    /// retired, and a view below it read a retired version as absent
    /// (ledger L-1949).
    pub(crate) fn covering(mut self, ts: u64) -> Self {
        self.max_commit_ts = self.max_commit_ts.max(ts);
        self.covers_its_merge = true;
        self
    }

    /// Whether this is a compaction's output ([`Segment::covering`]).
    pub(crate) fn covers_its_merge(&self) -> bool {
        self.covers_its_merge
    }

    pub(crate) fn with_blocks(
        seq: u64,
        entries: BTreeMap<LogicalKey, Vec<Version>>,
        blocks: Vec<ColumnBlock>,
    ) -> Self {
        assert!(blocks.len() <= usize::from(u16::MAX), "block index width");
        let mut block_index: Vec<(u64, u16)> =
            Vec::with_capacity(blocks.iter().map(ColumnBlock::rows).sum());
        for (bi, b) in blocks.iter().enumerate() {
            let bi = bi as u16;
            block_index.extend(b.keys.iter().map(|k| (key_hash(k), bi)));
        }
        block_index.sort_unstable();
        let block_spans = block_spans_of(&blocks);
        let Shape { max_commit_ts, tombstones, versions, resident_bytes } =
            shape_of(&entries, &blocks, &block_index, &block_spans);
        Segment {
            seq,
            entries: Rows::One(entries),
            blocks,
            block_index,
            block_spans,
            max_commit_ts,
            covers_its_merge: false,
            tombstones,
            versions,
            log_upto: 0,
            log_bytes_upto: 0,
            resident_bytes,
        }
    }

    /// The blocks that may hold `key`, by the index: usually one, more
    /// only on a hash collision. Every block named is then probed by
    /// `row_of`, which is exact.
    fn candidate_blocks(&self, key: &[u8]) -> impl Iterator<Item = usize> + '_ {
        let h = key_hash(key);
        let start = self.block_index.partition_point(|(x, _)| *x < h);
        self.block_index[start..]
            .iter()
            .take_while(move |(x, _)| *x == h)
            .map(|(_, b)| usize::from(*b))
    }

    /// The newest version at or below `ts`, PROJECTED: row-form rows as
    /// their bytes, block rows as only the requested columns. `None` when
    /// the segment holds nothing for the key; `Some(None)` for a tombstone
    /// (this segment's answer is "gone").
    pub(crate) fn get_projected_at(
        &self,
        key: &LogicalKey,
        ts: u64,
        props: &[u32],
    ) -> Option<Option<Projected>> {
        if let Some(v) = self
            .entries
            .get(key)
            .and_then(|vs| vs.iter().rev().find(|v| v.commit_ts <= ts))
        {
            // Resident rows are plaintext whenever the store has its keys.
            return Some(v.readable(None, key).map(|b| Projected::Record(b.into_owned())));
        }
        for bi in self.candidate_blocks(key) {
            let b = &self.blocks[bi];
            if !key.starts_with(&b.prefix) {
                continue; // a hash collision across partitions
            }
            engram_observe::counted!("store.block probes");
            if let Some(row) = b.row_of(key) {
                if b.commit_ts[row] > ts {
                    return None; // the block row IS this segment's only version
                }
                engram_observe::sometimes!("store.projected get served from a block", true);
                let mut out = Vec::with_capacity(props.len());
                for &pid in props {
                    if let Some(col) = b.column_of(pid) {
                        out.push((pid, b.columns[col].get(row).to_vec()));
                    }
                }
                out.sort_unstable_by_key(|(pid, _)| *pid);
                return Some(Some(Projected::Columns(out)));
            }
        }
        None
    }

    /// The newest version at or below `ts` for a key, if this segment holds
    /// one — from the row chains or reconstructed from a column block.
    pub(crate) fn get_at(&self, key: &LogicalKey, ts: u64) -> Option<Version> {
        if let Some(v) = self
            .entries
            .get(key)
            .and_then(|vs| vs.iter().rev().find(|v| v.commit_ts <= ts))
        {
            return Some(v.clone());
        }
        for bi in self.candidate_blocks(key) {
            let b = &self.blocks[bi];
            if !key.starts_with(&b.prefix) {
                continue; // a hash collision across partitions
            }
            engram_observe::counted!("store.block probes");
            if let Some(row) = b.row_of(key) {
                if b.commit_ts[row] <= ts {
                    engram_observe::sometimes!("store.columnar read served from a block", true);
                    return Some(b.version_at(row));
                }
                return None; // the block row IS this segment's only version
            }
        }
        None
    }

    /// Logical keys in this segment — row form plus blocked.
    pub fn len(&self) -> usize {
        self.entries.len() + self.blocks.iter().map(ColumnBlock::rows).sum::<usize>()
    }

    /// Whether the segment holds no keys. Sealing an empty tail is refused
    /// upstream, so this is false for every segment that exists — kept for
    /// symmetry and for the compactor, which can empty one.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.blocks.is_empty()
    }

    /// The segment's chains — the compactor's input. Blocks dissolve back into
    /// single-version chains here, so compaction's retention logic sees plain
    /// rows and re-decides the split afresh. Non-consuming (segments live behind
    /// `Arc` a reader may still hold), at the cost of cloning the row-form
    /// chains — blocks are rebuilt from their columns, not cloned.
    pub(crate) fn cloned_entries(&self) -> BTreeMap<LogicalKey, Vec<Version>> {
        let mut entries = self.entries.cloned();
        for b in &self.blocks {
            for row in 0..b.rows() {
                entries.insert(b.keys[row].clone(), vec![b.version_at(row)]);
            }
        }
        entries
    }

    /// Range over `[lo, hi)` of ROW-FORM logical keys — the scan's
    /// per-segment leg. Blocked keys are served by [`Segment::blocks`].
    pub(crate) fn range(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
    ) -> impl Iterator<Item = (&LogicalKey, &Vec<Version>)> {
        self.entries.range(lo, hi)
    }

    /// The segment's column blocks.
    pub(crate) fn blocks(&self) -> &[ColumnBlock] {
        &self.blocks
    }

    /// The blocks with rows in `[lo, hi)`, each with those rows
    /// ([`ColumnBlock::rows_in_range`]), found by the blocks' key spans
    /// ([`Segment::block_spans`]): the blocks whose first key is below `hi`,
    /// past the last whose keys all lie below `lo`. A block whose keys all
    /// fall outside the span is never asked — beside other tenants' blocks, a
    /// walk asks its own and those its span overlaps.
    pub(crate) fn blocks_in_range<'a, 'k>(
        &'a self,
        lo: &'k [u8],
        hi: Option<&'k [u8]>,
    ) -> impl Iterator<Item = (&'a ColumnBlock, std::ops::Range<usize>)> {
        let first = |b: u16| self.blocks[usize::from(b)].keys.first().map(Vec::as_slice);
        let last = |b: u16| self.blocks[usize::from(b)].keys.last().map(Vec::as_slice);
        // In first-key order, so the blocks starting below `hi` are a prefix
        // (an empty block's absent first key sorts first).
        let end = match hi {
            Some(h) => self.block_spans.partition_point(|&(b, _)| first(b).is_none_or(|k| k < h)),
            None => self.block_spans.len(),
        };
        // The greatest last key so far never falls, so the places before
        // the first whose greatest reaches `lo` are a prefix: every block
        // there ends below the span.
        let start = self.block_spans[..end].partition_point(|&(_, reach)| last(reach).is_none_or(|k| k < lo));
        self.block_spans[start..end].iter().filter_map(move |&(b, _)| {
            engram_observe::counted!("store.span blocks examined");
            let block = &self.blocks[usize::from(b)];
            let rows = block.rows_in_range(lo, hi);
            (!rows.is_empty()).then_some((block, rows))
        })
    }

    /// The greatest commit timestamp any version in this segment carries — row
    /// chains and column blocks alike.
    ///
    /// O(1): the value is computed once at construction. This is called per
    /// validated key per segment inside the global commit latch, so it must
    /// stay O(1) — see the field's doc for what it cost when it was not.
    pub(crate) fn max_commit_ts(&self) -> u64 {
        self.max_commit_ts
    }

    /// Tombstoned versions in this segment.
    pub(crate) fn tombstones(&self) -> u64 {
        self.tombstones
    }

    /// Total versions in this segment — the denominator for a tombstone ratio.
    pub(crate) fn versions(&self) -> u64 {
        self.versions
    }

    /// Recompute from scratch — the tests' oracle for the cached field, so a
    /// constructor that forgets to stamp it is caught rather than inferred.
    #[cfg(test)]
    pub(crate) fn recomputed_max_commit_ts(&self) -> u64 {
        max_ts_of(&self.entries.cloned(), &self.blocks)
    }

    /// The ROW-FORM version chains, in memcomparable key order. Used by the
    /// on-disk-format round-trip test to assert byte-identity against a real
    /// sealed segment (the writer itself takes `cloned_entries`, which also
    /// dissolves any column blocks into their canonical row form).
    #[cfg(test)]
    pub(crate) fn row_entries(&self) -> &BTreeMap<LogicalKey, Vec<Version>> {
        match &self.entries {
            Rows::One(m) => m,
            Rows::Shards(_) => panic!("a paged store's seal holds its rows by shard: read cloned_entries"),
        }
    }
}

/// A sealed segment as the store holds it: either fully **resident** in RAM
/// (today's default — direct `Segment` pointers) or **paged** — read
/// block-by-block from disk through the [`BlockCache`](crate::paged). The
/// store's read sites call these delegating methods and stay agnostic to the
/// backing; only how a block is resolved (RAM vs cache miss → `pread`) differs.
///
/// A paged read is fallible (I/O, a BLAKE3 mismatch); a resident one is not.
/// Because a failed read of a sealed segment means the durable store is corrupt
/// or unreadable — it cannot serve correct results — this enum surfaces such a
/// failure as a **fatal panic at the fetch** (the design's "hard error surfaced
/// at the fetch"), never a wrong or silently-empty answer. That keeps the read
/// API infallible so `resident` is byte-for-byte unchanged.
pub enum SealedSegment {
    /// The whole segment is in RAM (the default, today's behaviour).
    Resident(Segment),
    /// The segment lives on disk; blocks fault in through the cache.
    Paged(PagedSegment),
}

/// A paged segment's `[lo, hi)` range as a span read at one point takes it
/// ([`SealedSegment::paged_range_owned_at`]): each key in key order, owned,
/// with the one version a read at that point takes of it, or none where
/// every version the segment holds of it is newer — a paged segment's
/// contribution to a merge scan.
pub(crate) type OwnedRange = Vec<(LogicalKey, Option<Version>)>;

/// A failed paged-segment read is unrecoverable: fail loud, naming the segment
/// and the fault, rather than returning a wrong answer.
fn paged_fatal(seq: u64, e: crate::sst::SstError) -> ! {
    panic!("paged segment seq={seq}: durable read failed (corrupt, tampered with, or unreadable): {e}");
}

impl SealedSegment {
    /// Open a sealed segment from disk in PAGED mode; its blocks fault in
    /// through `cache`. Resident segments are built directly (`Resident(..)`).
    pub fn open_paged(path: &Path, cache: Arc<BlockCache>) -> Result<SealedSegment, OpenError> {
        Self::open_paged_with(path, cache, None)
    }

    /// [`SealedSegment::open_paged`], opening values sealed at rest with
    /// `at_rest` as its blocks are read.
    pub fn open_paged_with(
        path: &Path,
        cache: Arc<BlockCache>,
        at_rest: Option<Arc<crate::AtRest>>,
    ) -> Result<SealedSegment, OpenError> {
        Ok(SealedSegment::Paged(PagedSegment::open_with(path, cache, at_rest)?))
    }

    /// The seal sequence — resident and paged alike.
    pub fn seq(&self) -> u64 {
        match self {
            SealedSegment::Resident(s) => s.seq,
            SealedSegment::Paged(p) => p.seq(),
        }
    }

    /// The greatest commit timestamp any version in this segment carries, or,
    /// for a compaction's output that records it, the greatest its merge was
    /// given, purged versions included: a paged full compaction's `-full`
    /// file (`SegmentWriter::covers_to`), and a resident compaction's output
    /// and the file it is spilled to ([`Segment::covering`]). A store opened
    /// from disk advances its clock past the max over its segments.
    pub(crate) fn max_commit_ts(&self) -> u64 {
        match self {
            SealedSegment::Paged(p) => p.max_commit_ts(),
            SealedSegment::Resident(s) => s.max_commit_ts(),
        }
    }

    /// Whether this segment holds a key in `[lo, hi)`: exactly, resident or
    /// paged, so a segment answers the same before and after it is spilled
    /// ([`PagedSegment::may_hold_in`]). A paged block that cannot be read
    /// answers `true`: never is a `false` one that holds a key in it.
    pub(crate) fn may_hold_in(&self, lo: &[u8], hi: Option<&[u8]>) -> bool {
        match self {
            SealedSegment::Resident(s) => {
                s.range(lo, hi).next().is_some()
                    || s.blocks().iter().any(|b| {
                        let at = b.keys.partition_point(|k| k.as_slice() < lo);
                        b.keys.get(at).is_some_and(|k| hi.is_none_or(|h| k.as_slice() < h))
                    })
            }
            SealedSegment::Paged(p) => p.may_hold_in(lo, hi),
        }
    }

    /// Whether this segment is a file of a format an earlier build wrote,
    /// older than the one this build writes: nothing in such a file says
    /// whether it is a compaction's output, as the name of a full
    /// compaction's output says it of one this build wrote
    /// ([`crate::Store::open_paged_dir_with`]). A resident segment is no file.
    pub(crate) fn of_an_earlier_format(&self) -> bool {
        match self {
            SealedSegment::Resident(_) => false,
            SealedSegment::Paged(p) => p.format_version() < crate::sst::FORMAT_VERSION,
        }
    }

    /// Whether this segment is a file whose footer says its newest commit is
    /// the newest its compaction's merge was given, the versions it purged
    /// included, as this build writes a full compaction's `-full` output
    /// (`SegmentWriter::covers_to`) and a resident compaction's output when
    /// it is spilled ([`Segment::covering`]). A `-full` file without it is
    /// one an earlier build wrote, whose newest commit is only the newest
    /// version it kept ([`crate::Store::open_paged_dir_with`], ledger
    /// L-1948). A resident segment is no file.
    pub(crate) fn covers_its_merge(&self) -> bool {
        match self {
            SealedSegment::Resident(_) => false,
            SealedSegment::Paged(p) => p.covers_its_merge(),
        }
    }

    /// Whether this segment is a file whose hashes are keyed by its store's
    /// integrity key. A resident segment is no file: it answers `true`, as
    /// there is nothing on disk to rewrite.
    pub(crate) fn is_keyed(&self) -> bool {
        match self {
            SealedSegment::Resident(_) => true,
            SealedSegment::Paged(p) => p.is_keyed(),
        }
    }

    /// The resident segment behind this backing, if any — for the on-disk
    /// writer (which serialises a resident segment) and tests.
    pub(crate) fn as_resident(&self) -> Option<&Segment> {
        match self {
            SealedSegment::Resident(s) => Some(s),
            SealedSegment::Paged(_) => None,
        }
    }

    /// The newest version at or below `ts` for `key`, if this segment holds one.
    pub(crate) fn get_at(&self, key: &LogicalKey, ts: u64) -> Option<Version> {
        match self {
            SealedSegment::Resident(s) => s.get_at(key, ts),
            SealedSegment::Paged(p) => p
                .get_at(key, ts)
                .unwrap_or_else(|e| paged_fatal(p.seq(), e)),
        }
    }

    /// [`SealedSegment::get_at`] for a run of point reads, BORROWED: `f`
    /// sees the visible value's bytes; a paged segment answers from
    /// `cursor`'s block when the key falls in it (see
    /// [`PagedSegment::visit_at_with_cursor`]), a resident segment ignores
    /// the cursor. `Some(true)`: a value (handed to `f`); `Some(false)`: a
    /// tombstone; `None`: nothing visible here. A value still sealed at rest
    /// — a paged block's — opens through the run's `opener`.
    pub(crate) fn visit_at_with_cursor(
        &self,
        key: &LogicalKey,
        ts: u64,
        cursor: &mut Option<(usize, crate::paged::Block)>,
        opener: &mut Option<crate::at_rest::Opener<'_>>,
        f: impl FnOnce(&[u8]),
    ) -> Option<bool> {
        match self {
            SealedSegment::Resident(s) => s.get_at(key, ts).map(|v| match v.readable(None, key) {
                Some(bytes) => {
                    f(&bytes);
                    true
                }
                None => false,
            }),
            SealedSegment::Paged(p) => p
                .visit_at_with_cursor(key, ts, cursor, opener, f)
                .unwrap_or_else(|e| paged_fatal(p.seq(), e)),
        }
    }

    /// [`SealedSegment::visit_at_with_cursor`] PROJECTED to `props` (ledger L-2363): a paged value sealed in chunks
    /// opens only the chunks that hold `props` ([`PagedSegment::visit_projected_at_with_cursor`]); every other value,
    /// and every resident one (never sealed), is handed over whole.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn visit_projected_at_with_cursor(
        &self,
        key: &LogicalKey,
        ts: u64,
        cursor: &mut Option<(usize, crate::paged::Block)>,
        opener: &mut Option<crate::at_rest::Opener<'_>>,
        props: &[u32],
        scan: bool,
        f: impl FnOnce(crate::Gathered<'_>),
    ) -> Option<bool> {
        match self {
            SealedSegment::Resident(s) => s.get_at(key, ts).map(|v| match v.readable(None, key) {
                Some(bytes) => {
                    f(crate::Gathered::Record(&bytes));
                    true
                }
                None => false,
            }),
            SealedSegment::Paged(p) => p
                .visit_projected_at_with_cursor(key, ts, cursor, opener, props, scan, f)
                .unwrap_or_else(|e| paged_fatal(p.seq(), e)),
        }
    }

    /// The newest version at or below `ts`, PROJECTED (see [`Segment::get_projected_at`]).
    pub(crate) fn get_projected_at(
        &self,
        key: &LogicalKey,
        ts: u64,
        props: &[u32],
    ) -> Option<Option<Projected>> {
        match self {
            SealedSegment::Resident(s) => s.get_projected_at(key, ts, props),
            SealedSegment::Paged(p) => p
                .get_projected_at(key, ts, props)
                .unwrap_or_else(|e| paged_fatal(p.seq(), e)),
        }
    }

    /// Call `f(key, versions)` for each ROW-FORM key in `[lo, hi)`, in key
    /// order — the delegating form of [`Segment::range`] that both backings
    /// share (a resident range yields borrows from its `BTreeMap`; a paged one
    /// yields borrows into cache blocks it holds for the call).
    pub(crate) fn range_for_each(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        f: impl FnMut(&[u8], crate::Chain<'_>),
    ) {
        self.range_for_each_in(lo, hi, false, f)
    }

    /// [`SealedSegment::range_for_each`] with an EARLY STOP: `f` answers
    /// whether to continue, and the call answers whether the walk ran to
    /// completion (`false` = the visitor stopped it). A paged backing fetches
    /// no block past the stop — which is the whole point: a budgeted reader
    /// over a wide span must pay for its budget, not for the span (the
    /// production mirror's labels interleave in id space, so a 15-node
    /// label's span was the entire node partition, walked per property read).
    ///
    /// `scan` selects the block cache's scan policy, exactly as
    /// [`SealedSegment::range_for_each_scan`] does — so a caller that wants BOTH
    /// an early stop and the scan policy no longer has to give one up. Before
    /// this, `merge_span`'s single-segment fast path chose the non-stopping
    /// walk to keep the policy and then read every remaining block after its
    /// visitor had stopped.
    pub(crate) fn range_for_each_until(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        scan: bool,
        mut f: impl FnMut(&[u8], crate::Chain<'_>) -> bool,
    ) -> bool {
        match self {
            SealedSegment::Resident(s) => {
                for (k, versions) in s.range(lo, hi) {
                    if !f(k, crate::Chain::Resident(versions.as_slice())) {
                        return false;
                    }
                }
                true
            }
            SealedSegment::Paged(p) => p
                .range_for_each_until(lo, hi, scan, |k, v| f(k, v))
                .unwrap_or_else(|e| paged_fatal(p.seq(), e)),
        }
    }

    fn range_for_each_in(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        scan: bool,
        mut f: impl FnMut(&[u8], crate::Chain<'_>),
    ) {
        match self {
            SealedSegment::Resident(s) => {
                for (k, versions) in s.range(lo, hi) {
                    f(k, crate::Chain::Resident(versions.as_slice()));
                }
            }
            SealedSegment::Paged(p) if scan => p
                .range_for_each_scan(lo, hi, |k, v| f(k, v))
                .unwrap_or_else(|e| paged_fatal(p.seq(), e)),
            SealedSegment::Paged(p) => p
                .range_for_each(lo, hi, |k, v| f(k, v))
                .unwrap_or_else(|e| paged_fatal(p.seq(), e)),
        }
    }

    /// For a PAGED segment, its `[lo, hi)` range as a span read at `ts` takes
    /// it, in an owned buffer — a k-way merge scan holds every segment's
    /// cursor at once, and a paged cursor cannot yield borrows into cache
    /// blocks that outlive the merge.
    ///
    /// Of each key, the buffer holds the one version a read at `ts` takes of
    /// it ([`crate::Chain::newest_at`]): its newest at or below `ts`, a
    /// tombstone included, which resolves the key as deleted; or none, where
    /// every version this segment holds of it is newer, which leaves the key
    /// to the sources after this one as its whole chain would. The versions
    /// it does not take are read in place in their block and never copied, so
    /// a key rewritten tens of thousands of times costs a read of its span one
    /// version's copy. Every key in the range is kept, with a version or
    /// without, so the window's rows, and what its merge counts of them, are
    /// its keys. A value sealed at rest is copied sealed, for its reader to
    /// open. Counted, the versions copied: `store.span versions copied`.
    ///
    /// `None` for a RESIDENT segment, which the caller borrows in place (so
    /// the resident scan never copies). `scan` selects the block cache's scan
    /// policy (see [`SealedSegment::range_for_each_until`]).
    pub(crate) fn paged_range_owned_at(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        scan: bool,
        ts: u64,
    ) -> Option<OwnedRange> {
        match self {
            SealedSegment::Resident(_) => None,
            SealedSegment::Paged(_) => {
                let mut out = Vec::new();
                let mut copied = 0u64;
                self.range_for_each_in(lo, hi, scan, |k, v| {
                    let cut = v.newest_at(ts).map(crate::VersionRef::to_version);
                    copied += u64::from(cut.is_some());
                    out.push((k.to_vec(), cut));
                });
                if copied > 0 {
                    engram_observe::counted!("store.span versions copied", copied);
                }
                Some(out)
            }
        }
    }

    /// For a PAGED segment, where a walk from `from` has crossed `blocks` of
    /// its blocks ([`PagedSegment::window_end`]): the edge of a span walk's
    /// window, so the range it materialises ([`SealedSegment::paged_range_owned_at`])
    /// is that many blocks at most. `None` for a RESIDENT segment, which a
    /// walk borrows in place, and where nothing of the file bounds the walk.
    pub(crate) fn paged_window_end(&self, from: &[u8], blocks: usize) -> Option<&[u8]> {
        match self {
            SealedSegment::Resident(_) => None,
            SealedSegment::Paged(p) => p.window_end(from, blocks),
        }
    }

    /// The segment's column blocks — a paged segment has none (its data is row
    /// form on disk), so its columnar reads simply see an empty slice and the
    /// row-form `range_for_each`/`get_at` serve the data.
    pub(crate) fn blocks(&self) -> &[ColumnBlock] {
        match self {
            SealedSegment::Resident(s) => s.blocks(),
            SealedSegment::Paged(_) => &[],
        }
    }

    /// The column blocks with rows in `[lo, hi)`, each with those rows
    /// ([`Segment::blocks_in_range`]); a paged segment has none.
    pub(crate) fn blocks_in_range<'a, 'k>(
        &'a self,
        lo: &'k [u8],
        hi: Option<&'k [u8]>,
    ) -> impl Iterator<Item = (&'a ColumnBlock, std::ops::Range<usize>)> {
        match self {
            SealedSegment::Resident(s) => Some(s.blocks_in_range(lo, hi)),
            SealedSegment::Paged(_) => None,
        }
        .into_iter()
        .flatten()
    }

    /// The segment's chains — the compactor's input (see [`Segment::cloned_entries`]).
    pub(crate) fn cloned_entries(&self) -> BTreeMap<LogicalKey, Vec<Version>> {
        match self {
            SealedSegment::Resident(s) => s.cloned_entries(),
            SealedSegment::Paged(p) => p.decode_all().unwrap_or_else(|e| paged_fatal(p.seq(), e)),
        }
    }
}

#[cfg(test)]
mod sealed_shards_tests {
    use super::*;
    use crate::tail::merge_shards;

    fn key(prefix_byte: u8, body: &[u8]) -> LogicalKey {
        let mut k = vec![prefix_byte; engram_key::PREFIX_LEN];
        k.extend_from_slice(body);
        k
    }

    /// The start of one node's rows of a side.
    fn node_row(node: u64) -> LogicalKey {
        let mut body = vec![b'O'];
        body.extend_from_slice(&node.to_be_bytes());
        key(1, &body)
    }

    /// A tail of nodes' records, their adjacency rows and a label's members,
    /// with chains of one to four versions that arrived out of order, a
    /// tombstone among them: the same rows at every call.
    fn tail_of_rows() -> ShardedTail {
        let t = ShardedTail::new();
        let mut keys = Vec::new();
        for id in 0..400u64 {
            keys.push(key(2, &(id * 37).to_be_bytes()));
        }
        for node in 0..40u64 {
            for peer in 0..6u64 {
                let mut k = node_row(node);
                k.extend_from_slice(&3u32.to_be_bytes());
                k.extend_from_slice(&(peer * 11).to_be_bytes());
                keys.push(k);
            }
        }
        for id in 0..50u64 {
            let mut body = vec![b'L', 0, 0, 0, 9];
            body.extend_from_slice(&id.to_be_bytes());
            keys.push(key(1, &body));
        }
        for (n, k) in keys.iter().enumerate() {
            let n = n as u64;
            for at in (0..=n % 4).rev() {
                let value: Option<Arc<[u8]>> = (!(n + at).is_multiple_of(5)).then(|| vec![n as u8; (n % 30) as usize].into());
                t.push(k.clone(), Version { commit_ts: 1 + n + at * 1_000, value, sealed: false, at_rest: false });
            }
        }
        t
    }

    /// The segment a paged store's seal makes of [`tail_of_rows`], and the
    /// one its shards merged into one map make.
    fn both() -> (Segment, Segment) {
        let (shards, shape) = tail_of_rows().write_all().take();
        assert!(shards.iter().filter(|s| !s.is_empty()).count() > 32, "the premise: the rows spread over the shards");
        let (again, _) = tail_of_rows().write_all().take();
        (Segment::of_a_tails_shards(5, shards, shape), Segment::new(5, merge_shards(again)))
    }

    /// A TAIL'S SHARDS SEALED AS THEY STOOD ANSWER AS THE MERGED TAIL DOES
    /// (ledger L-2690): each key at each point, each span in key order, one
    /// shard's and many shards' alike, the rows a compaction is given, and
    /// the very bytes a spill writes.
    #[test]
    fn a_tails_shards_sealed_as_they_stood_answer_as_the_merged_tail_does() {
        let (shards, merged) = both();
        let rows = merged.cloned_entries();
        assert_eq!(shards.cloned_entries(), rows);
        assert_eq!((shards.len(), shards.is_empty()), (rows.len(), false));
        for k in rows.keys() {
            for ts in [0, 1, 500, 1_200, 2_100, 3_300, u64::MAX] {
                assert_eq!(shards.get_at(k, ts), merged.get_at(k, ts), "{k:?} at {ts}");
            }
            let mut absent = k.clone();
            absent.push(0);
            assert_eq!(shards.get_at(&absent, u64::MAX), None);
        }
        // One node's rows are one shard's; a partition's are not, nor a
        // node's with the next one's.
        let (n7, n8, n9) = (node_row(7), node_row(8), node_row(9));
        assert_eq!(ShardedTail::shard_of_span(&n7, Some(&n8)), Some(ShardedTail::shard_of(&n7)));
        assert_eq!(ShardedTail::shard_of_span(&n7, Some(&n9)), None, "two nodes' rows");
        assert_eq!(ShardedTail::shard_of_span(&n7, None), None, "every row from a node's on");
        assert_eq!(ShardedTail::shard_of_span(&key(1, b"O"), Some(&n8)), None, "a start too short to pick a shard");
        let every: Vec<&LogicalKey> = rows.keys().step_by(23).collect();
        let mut spans: Vec<(Vec<u8>, Option<Vec<u8>>)> = vec![
            (Vec::new(), None),
            (n7.clone(), Some(n8)),
            (n7.clone(), Some(n9)),
            (n7, None),
            (key(1, b"L"), Some(key(1, b"M"))),
            (key(2, &[]), Some(key(3, &[]))),
            (key(9, &[]), None),
        ];
        for (i, lo) in every.iter().enumerate() {
            spans.extend(every[i..].iter().map(|hi| (lo.to_vec(), Some(hi.to_vec()))));
        }
        for (lo, hi) in &spans {
            let got: Vec<_> = shards.range(lo, hi.as_deref()).collect();
            let want: Vec<_> = merged.range(lo, hi.as_deref()).collect();
            assert!(got == want, "[{lo:?}, {hi:?}): {} rows walked, {} held, or out of key order", got.len(), want.len());
        }
        let file = |s: &Segment| crate::sst::write_segment(s);
        assert!(file(&shards) == file(&merged), "the spill of the shards is not the file of the merged tail");
    }

    /// WHAT THE TAIL MEASURED AS ITS VERSIONS ARRIVED IS WHAT A WALK OF THEM
    /// FINDS (ledger L-2690): the newest commit, which validation passes a
    /// segment over by, the tombstones, the versions and the resident bytes,
    /// of a tail sealed by its shards and of one merged. The newest commit,
    /// the tombstones and the versions are counted here by hand too.
    #[test]
    fn a_tail_measures_its_versions_as_they_arrive_as_a_walk_of_them_does() {
        let (shards, walked) = both();
        let (again, shape) = tail_of_rows().write_all().take();
        let merged = Segment::of_a_merged_tail(5, merge_shards(again), shape);
        let rows = walked.cloned_entries();
        let versions: Vec<&Version> = rows.values().flatten().collect();
        let newest = versions.iter().map(|v| v.commit_ts).max().expect("versions");
        let dead = versions.iter().filter(|v| v.value.is_none()).count() as u64;
        assert!(dead > 0 && newest > 3_000, "the premise: tombstones, and chains of four");
        for (said, s) in [("by its shards", &shards), ("merged", &merged), ("walked", &walked)] {
            assert_eq!(s.max_commit_ts(), newest, "{said}: the newest commit");
            assert_eq!(s.tombstones(), dead, "{said}: the tombstones");
            assert_eq!(s.versions(), versions.len() as u64, "{said}: the versions");
            assert_eq!(s.resident_bytes(), walked.resident_bytes(), "{said}: the resident bytes");
        }
        // A tail emptied by a seal starts again from nothing.
        let t = tail_of_rows();
        let _ = t.write_all().take();
        t.push(key(2, b"later"), Version { commit_ts: 9_000, value: None, sealed: false, at_rest: false });
        let (_, shape) = t.write_all().take();
        assert_eq!((shape.versions, shape.tombstones, shape.max_commit_ts), (1, 1, 9_000));
    }
}

#[cfg(test)]
mod resident_measure_tests {
    use super::*;

    /// A RESIDENT SEGMENT'S MEASURE IS ITS BUFFERS, AND ITS MAP'S NODES
    /// WITHIN THE B-TREE'S FILL BOUNDS (unit B, test 4c). The figure the
    /// memory line names and a spill counts as pending is each buffer at its
    /// capacity plus [`MAP_ENTRY_BYTES`] an entry for the map's nodes. Here
    /// the buffers are summed by hand, one allocation at a time, from what
    /// the test built, never through the measure: each key's buffer, each
    /// chain's buffer at its capacity, and each value with its `Arc`'s two
    /// counts. A leaf of the map holds 5 to 11 entries in 544 bytes, and an
    /// internal node 5 to 11 in 640, so the nodes take between about 49 and
    /// 130 bytes an entry: the measure, at 80, is within 50 bytes an entry
    /// of the truth. The layouts it was written for are pinned: a field
    /// added to a version or a key breaks this test and asks for the measure
    /// again. The allocator's rounding to its size classes is outside this
    /// bound; the pod's growth probe of the same shapes measures it.
    #[test]
    fn a_resident_segments_measure_is_its_buffers_and_its_nodes_within_the_fill_bounds() {
        assert_eq!(std::mem::size_of::<Version>(), 32, "a version's layout changed: measure it again");
        assert_eq!(std::mem::size_of::<LogicalKey>(), 24, "a key's layout changed");
        assert_eq!(std::mem::size_of::<Vec<Version>>(), 24, "a chain's layout changed");
        const ARC_COUNTS: u64 = 2 * std::mem::size_of::<usize>() as u64;
        for (value_len, n) in [(16usize, 10_000u64), (4_096, 10_000)] {
            let mut entries = BTreeMap::new();
            let mut buffers = 0u64;
            for i in 0..n {
                let key = format!("k-{i:08}").into_bytes();
                buffers += key.capacity() as u64;
                let value: Arc<[u8]> = vec![7u8; value_len].into();
                buffers += ARC_COUNTS + value_len as u64;
                let chain = vec![Version { commit_ts: i + 1, value: Some(value), sealed: false, at_rest: false }];
                buffers += chain.capacity() as u64 * 32;
                entries.insert(key, chain);
            }
            let fixed = std::mem::size_of::<Segment>() as u64;
            let measured = Segment::new(1, entries).resident_bytes();
            let (fewest, most) = (buffers + fixed + 49 * n, buffers + fixed + 130 * n);
            assert!(
                (fewest..=most).contains(&measured),
                "{value_len} B values: measured {measured}, the truth between {fewest} and {most}"
            );
        }
    }

    /// ONE WALK COUNTS WHAT THE THREE DID (unit B, MUST FIX 1). A segment of
    /// row chains, with tombstones and older versions among them, and column
    /// blocks, whose newest commit is in a block: [`shape_of`]'s newest
    /// commit, tombstones and versions are each rule computed on its own, by
    /// hand, from what the test built; and the blocks add to the resident
    /// measure at least their keys' and commit stamps' buffers.
    #[test]
    fn one_walk_counts_the_newest_commit_the_tombstones_and_the_versions_of_rows_and_blocks() {
        use crate::record::{PropertyId, Record};
        use engram_key::value::Tag;
        use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
        let prefix = KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) };
        let mut entries: BTreeMap<LogicalKey, Vec<Version>> = BTreeMap::new();
        let rows = crate::columnar::COLUMNAR_MIN_ROWS as u32 + 8;
        for i in 0..rows {
            let mut r = Record::new();
            let mut id = vec![Tag::INT64.byte()];
            id.extend_from_slice(&i64::from(i).to_le_bytes());
            r.set(PropertyId(1), id);
            let commit_ts = 1_000 + u64::from(i);
            entries.insert(
                crate::Store::logical_key(&prefix, &i.to_be_bytes()),
                vec![Version { commit_ts, value: Some(r.encode().into()), sealed: false, at_rest: false }],
            );
        }
        for i in 0..40u64 {
            let value: Arc<[u8]> = vec![9u8; 24].into();
            let chain = if i % 4 == 0 {
                vec![
                    Version { commit_ts: 500 + i, value: None, sealed: false, at_rest: false },
                    Version { commit_ts: 100 + i, value: Some(value), sealed: false, at_rest: false },
                ]
            } else {
                vec![Version { commit_ts: 100 + i, value: Some(value), sealed: false, at_rest: false }]
            };
            entries.insert(format!("kv-{i:04}").into_bytes(), chain);
        }
        let blocks = crate::columnar::build_blocks(&mut entries, crate::columnar::COLUMNAR_MIN_ROWS);
        assert!(!blocks.is_empty(), "the fixture: the node rows went into a block");
        let newest = entries
            .values()
            .flatten()
            .map(|v| v.commit_ts)
            .chain(blocks.iter().flat_map(|b| b.commit_ts.iter().copied()))
            .max()
            .expect("versions");
        let dead = entries.values().flatten().filter(|v| v.value.is_none()).count() as u64;
        let versions = entries.values().map(|c| c.len() as u64).sum::<u64>()
            + blocks.iter().map(|b| b.commit_ts.len() as u64).sum::<u64>();
        assert_eq!(newest, 1_000 + u64::from(rows) - 1, "the fixture: the newest commit is a block row's");
        assert_eq!(dead, 10, "the fixture: ten tombstones");
        let block_floor: u64 = blocks
            .iter()
            .map(|b| (b.keys.capacity() * 24 + b.commit_ts.capacity() * 8) as u64)
            .sum();
        let rows_only = Segment::new(1, entries.clone()).resident_bytes();
        let segment = Segment::with_blocks(1, entries, blocks);
        assert_eq!(segment.max_commit_ts(), newest);
        assert_eq!(segment.recomputed_max_commit_ts(), newest, "the oracle reads the same rule");
        assert_eq!(segment.tombstones(), dead);
        assert_eq!(segment.versions(), versions);
        assert!(
            segment.resident_bytes() >= rows_only + block_floor,
            "the blocks' buffers are measured: {} against {} rows and {} of blocks",
            segment.resident_bytes(),
            rows_only,
            block_floor
        );
    }
}
