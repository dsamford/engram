//! Streaming compaction for the PAGED path.
//!
//! # Why this exists
//!
//! [`Store::compact`] materialises its merged output as a RESIDENT segment.
//! That is the one allocation a bigger-than-RAM store cannot make, so the
//! server never called compaction on the paged path at all — and the paged
//! path is the mode the large corpora actually serve in.
//!
//! The consequence was not merely "no compaction". Segments and their
//! TOMBSTONES accumulated for the lifetime of the process, and every
//! O(segments) path — `merge_span`, every prefix walk, every adjacency scan —
//! got monotonically slower with uptime. A create/delete workload therefore
//! decayed with nothing in the schedule able to stop it.
//!
//! Worse, the tiering loop could not even refuse safely: a paged segment is
//! sized `usize::MAX`, but `young_total.saturating_mul(2)` saturates too, so
//! on an all-paged store the comparison `sizes[j] > young_total * 2` is false
//! for every segment and the loop selects ALL of them — then tries to build one
//! resident segment out of the entire corpus.
//!
//! # How it streams
//!
//! Segments are sorted, so the merge is done in KEY-RANGE CHUNKS. Chunk
//! boundaries come from the segments' own sparse indexes (their block first
//! keys), so a chunk is a bounded number of blocks per segment — peak memory is
//! O(segments x chunk blocks), not O(corpus). Each chunk is merged, passed
//! through the SAME retention rule the resident compactor uses
//! (`Store::retain_chain`), and streamed straight into a [`SegmentWriter`].
//!
//! # Full compactions, and young merges
//!
//! A FULL compaction merges EVERY segment. That keeps the retention argument
//! simple — with nothing left untouched, `shadowing_base` is false, so a
//! tombstone at or below the watermark is always safe to purge — and it is
//! the shape a CSR-emitting compaction needs, since a partial merge could only
//! ever emit a partial derived structure.
//!
//! A YOUNG merge (ledger L-2143, [`Store::compact_paged_young`]) merges only
//! the segments sealed after the base, the newest full compaction's output,
//! and writes their size rather than the store's: on a loaded server each full
//! compaction wrote the whole store, about 27 GB, to retire a few thousand
//! versions. The base is left as it is, so a tombstone may still shadow a
//! version in it and is kept (`shadowing_base`), no dropped graph's rows go
//! (an older version of one may be in the base), and nothing is emitted. Its
//! output is named for the range of segments it supersedes
//! ([`crate::young_segment_name`]), which an open reads and removes them by.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::segment::SealedSegment;
use crate::sst::SegmentWriter;
use crate::{LogicalKey, Sealed, Store, Version};

/// Something that wants to see the merge's OUTPUT as it is produced.
///
/// # Why the store offers this at all
///
/// The graph maintains derived structures — an adjacency CSR and label
/// membership — by SCANNING the spans they derive from: `build_adj_table`
/// walks the whole adjacency span, ~32 tables, 17.26M rows at official SF1.
/// That rebuild is what the derived-refresh pass costs, and it is why every
/// headline write number so far was measured with that pass disabled.
///
/// Compaction already walks every key in the merged run, in key order. And the
/// adjacency span's key order — `tag | node | type | peer | rel` — IS a CSR:
/// `build_adj_table` does nothing but walk it in order and pack `offsets` and
/// `entries`. So the structure can be a BY-PRODUCT of work that must happen
/// anyway, at O(merged run) rather than O(corpus).
///
/// # The store stays semantics-free
///
/// This trait carries no notion of adjacency, membership or labels. The
/// observer declares which byte prefixes it wants offered and interprets them
/// itself; the store only knows how to compare bytes. That is the same line
/// `Store` holds everywhere else, and it is why the CSR logic lives in
/// `engram-graph` where the key layout is defined.
pub trait MergeObserver: Send {
    /// Key prefixes this observer wants offered. A key is offered if it starts
    /// with any of them; an empty list means every key.
    fn key_prefixes(&self) -> Vec<Vec<u8>>;

    /// One key the merge KEPT, in ascending key order, and whether its newest
    /// surviving version is LIVE (a put) rather than a tombstone.
    ///
    /// Deliberately narrow. A derived structure over a key-encoded span — the
    /// adjacency CSR, label membership — needs the KEY (which carries
    /// `node | type | peer | rel`, or `label | node`) and whether the row is
    /// still there. It does not need the record bytes, and handing them over
    /// would both leak `Version` out of this crate and invite an observer to
    /// depend on a representation the store is free to change.
    ///
    /// Only kept keys are offered: a key whose every version was retired is not
    /// part of the compacted store, so a structure built from this sees exactly
    /// what a reader of the new segment would.
    fn visit(&mut self, key: &LogicalKey, live: bool);

    /// Whether the merge offers this observer keys at all
    /// ([`MergeObserver::visit`]). One that watches only what the merge holds
    /// ([`MergeObserver::holding`]) wants none: an empty
    /// [`MergeObserver::key_prefixes`] means every key.
    fn wants_keys(&self) -> bool {
        true
    }

    /// The merge holds about `bytes` of rows now, as
    /// [`crate::COMPACTION_MERGE_HELD_BYTES`] reports it: told once the
    /// resident segments are dissolved and again as each chunk is merged
    /// (ledger L-2130), so an observer can reserve and name what it holds
    /// as it grows.
    fn holding(&mut self, _bytes: u64) {}

    /// The merge finished, and produced a segment covering everything at or
    /// below `stamp`.
    ///
    /// `stamp` is the greatest commit timestamp in the merged run. By the seal
    /// fence (see `Store::get_at`) the tail is strictly newer than every
    /// segment, and segment N+1 strictly newer than N — so everything at or
    /// below `stamp` is inside this merge, and anything above it is in a later
    /// segment or the tail, both of which post-date the sealed set this merge
    /// loaded.
    fn finish(&mut self, stamp: u64);
}

/// What reads a volume's free space in place of the volume's own, for a
/// test of a paged compaction's room guard (`set_volume_free_space_for_test`).
pub type FreeSpaceReader = fn(&std::path::Path) -> std::io::Result<u64>;

/// The reader a test installed, if one did.
#[cfg(any(test, feature = "fault-hooks-for-test"))]
static FREE_SPACE_FOR_TEST: std::sync::RwLock<Option<FreeSpaceReader>> = std::sync::RwLock::new(None);

/// Have a server judge every paged compaction's room (ledger L-2128) by
/// `reader` in place of its volume's free space; `None` restores the
/// volume's. For a test of the guard over a server, which cannot fill a real
/// volume. Only in a build with the `fault-hooks-for-test` feature: a build
/// that serves reads the volume.
#[doc(hidden)]
#[cfg(any(test, feature = "fault-hooks-for-test"))]
pub fn set_volume_free_space_for_test(reader: Option<FreeSpaceReader>) {
    *FREE_SPACE_FOR_TEST.write().unwrap_or_else(|e| e.into_inner()) = reader;
}

/// The free space of `dir`'s volume a test installed a reader for
/// (`set_volume_free_space_for_test`, a fault hook), or `None`, and the caller reads the
/// volume's own: always `None` in a build that serves.
#[must_use]
pub fn volume_free_space_installed(dir: &std::path::Path) -> Option<std::io::Result<u64>> {
    #[cfg(any(test, feature = "fault-hooks-for-test"))]
    if let Some(reader) = *FREE_SPACE_FOR_TEST.read().unwrap_or_else(|e| e.into_inner()) {
        return Some(reader(dir));
    }
    let _ = dir;
    None
}

/// Removes a path when dropped, unless disarmed (`.0 = None`): a streamed
/// merge's partial output, on any early return.
struct RemoveOnDrop(Option<std::path::PathBuf>);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// How many key-range chunks' worth of block boundaries to take at a time.
///
/// One boundary per chunk would be maximally streaming and maximally slow (a
/// pass per block); the whole key space in one chunk is `Store::compact` again.
/// 64 keeps peak memory at roughly `segments x 64 blocks` while amortising the
/// per-chunk setup.
const BOUNDARIES_PER_CHUNK: usize = 64;

/// What one chunk's merge holds, about, at most (64 MiB): past it the next
/// chunk takes fewer boundaries (ledger L-2130). A boundary is a block of
/// one segment, closed at 16 KiB, but a block holding one wide value is as
/// wide as the value, and a chunk of 64 such blocks held them all at once.
const CHUNK_BYTES: u64 = 64 << 20;

/// What a merged chain holds: its key and its versions' bytes, each with an
/// entry's fields beside it.
fn chain_bytes(key: &[u8], chain: &[Version]) -> u64 {
    const VERSION_BYTES: u64 = std::mem::size_of::<Version>() as u64;
    chain.iter().fold(key.len() as u64 + 48, |a, v| {
        a.saturating_add(VERSION_BYTES).saturating_add(v.value.as_ref().map_or(0, |b| b.len() as u64))
    })
}

/// Sets [`crate::COMPACTION_MERGE_HELD_BYTES`] back to zero when the merge
/// ends, however it ends.
struct MergeHeld;

impl MergeHeld {
    fn set(&self, bytes: u64) {
        crate::COMPACTION_MERGE_HELD_BYTES.store(bytes, std::sync::atomic::Ordering::Release);
    }
}

impl Drop for MergeHeld {
    fn drop(&mut self) {
        self.set(0);
    }
}

impl Store {
    /// Compact every sealed segment into ONE new segment FILE under `dir`,
    /// streaming, and swap the sealed set to read it through `cache`.
    ///
    /// Returns `(retired_versions, dropped_keys)` — the same accounting
    /// [`Store::compact`] returns, so the two are comparable.
    ///
    /// Online, on the same terms as the resident compactor: segments are
    /// immutable `Arc`s so the merge needs no latch; writes land in the tail,
    /// which this never touches; and a seal during the merge only APPENDS a
    /// segment, which is carried over at the swap.
    pub fn compact_paged_to_dir(
        &self,
        dir: &std::path::Path,
        cache: &Arc<crate::paged::BlockCache>,
    ) -> std::io::Result<(u64, u64)> {
        self.compact_paged_observed(dir, cache, None)
    }

    /// [`Store::compact_paged_to_dir`], offering the merge's output to an
    /// observer so a derived structure can be built as a BY-PRODUCT.
    pub fn compact_paged_observed(
        &self,
        dir: &std::path::Path,
        cache: &Arc<crate::paged::BlockCache>,
        observer: Option<&mut dyn MergeObserver>,
    ) -> std::io::Result<(u64, u64)> {
        self.compact_paged_merging(dir, cache, observer, Merging::All(2))
            .map(Option::unwrap_or_default)
    }

    /// Merge the YOUNG segments, those sealed after the base, the newest full
    /// paged compaction's output, into one segment file under `dir`, leaving
    /// the base as it is (ledger L-2143); see the module doc. `None` when
    /// there is no base, or fewer than two young segments: nothing to merge.
    /// `Some((retired_versions, dropped_keys))` otherwise, the accounting
    /// [`Store::compact_paged_to_dir`] returns.
    pub fn compact_paged_young(
        &self,
        dir: &std::path::Path,
        cache: &Arc<crate::paged::BlockCache>,
    ) -> std::io::Result<Option<(u64, u64)>> {
        self.compact_paged_merging(dir, cache, None, Merging::Young)
    }

    /// [`Store::compact_paged_observed`] for a HISTORY PURGE
    /// ([`Store::request_history_purge`]): every segment is rewritten, one as
    /// of many. A compaction of one segment is otherwise skipped as already
    /// done, and a purge of a store compacted to one segment left a dropped
    /// realm's rows, and every superseded version, in it (the R3 review of
    /// NEW-8+L10).
    pub fn compact_paged_purging(
        &self,
        dir: &std::path::Path,
        cache: &Arc<crate::paged::BlockCache>,
        observer: Option<&mut dyn MergeObserver>,
    ) -> std::io::Result<(u64, u64)> {
        self.compact_paged_merging(dir, cache, observer, Merging::All(1))
            .map(Option::unwrap_or_default)
    }

    /// Rewrite every segment file under the keys when any was written
    /// without them — the opt-in of a paged directory that holds plaintext
    /// to encryption at rest (remediation plan M20, [`crate::AtRest::set_opting_in`]).
    /// A full compaction, of one segment as of many: its output seals every
    /// value and keys every hash, and its inputs are unlinked, so after it the
    /// directory holds no file a writer without the keys could have written.
    /// Returns whether anything was rewritten.
    pub fn rewrite_unkeyed_segments(
        &self,
        dir: &std::path::Path,
        cache: &Arc<crate::paged::BlockCache>,
    ) -> std::io::Result<bool> {
        if self.inner.at_rest.is_none() || self.sealed().segments.iter().all(|s| s.is_keyed()) {
            return Ok(false);
        }
        // A file written without the keys holds no value sealed at rest: a
        // store that does not seal writes none, and an opt-in a crash
        // interrupted leaves keyed files. One that does is a sealed file
        // re-hashed without the keys, its sealed values unchanged — refused
        // by name rather than adopted (the follow-up L-1308).
        for seg in self.sealed().segments.iter().filter(|s| !s.is_keyed()) {
            let mut sealed = false;
            seg.range_for_each_until(&[], None, true, |_, versions| {
                sealed = versions.iter().any(|v| v.at_rest);
                !sealed
            });
            if sealed {
                engram_observe::counted!("store.opt-ins refused: a value sealed at rest in what they would adopt");
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "segment {} was written without the store's keys and holds a value sealed at rest, which \
                         an opt-in to encryption at rest would adopt: a store that does not seal writes none, so \
                         the directory was sealed and its files re-hashed by someone without the keys — refusing \
                         the opt-in",
                        seg.seq()
                    ),
                ));
            }
        }
        self.compact_paged_merging(dir, cache, None, Merging::All(1))?;
        engram_observe::counted!("store.segments written without keys rewritten at an opt-in");
        Ok(true)
    }

    /// The paged compaction, of what `merging` names; `None` when there was
    /// nothing to merge.
    fn compact_paged_merging(
        &self,
        dir: &std::path::Path,
        cache: &Arc<crate::paged::BlockCache>,
        mut observer: Option<&mut dyn MergeObserver>,
        merging: Merging,
    ) -> std::io::Result<Option<(u64, u64)>> {
        let young = merging == Merging::Young;
        // Compaction opens and re-seals every realm's values: the one pass
        // besides replay that runs under every realm's key view, the remote
        // keys of the realms its inputs hold resolved here.
        let _all = {
            let inputs = self.inner.sealed.load_full();
            crate::key_view::install(crate::key_view::every_realm_pass(self.inner.at_rest.as_deref(), |realm| {
                crate::segments_hold_realm(&inputs.segments, realm)
            }))
        };
        let _one = self
            .inner
            .compacting
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let (retirement, purged, seq, old, first) = {
            let retirement = self.retirement();
            // The purges owed as the retirement was read, or since: the
            // graphs whose range-index sidecars this compaction may not carry
            // (ledger L-2131). Read after it, it can only name more.
            let purged = self.purge_scope();
            // A compaction of every segment, as a purge's is: what it retires
            // against judges the pass (`Store::history_purge_done`).
            if merging == Merging::All(1) {
                self.note_full_retirement(retirement.watermark);
            }
            // Taken together under the swap latch, for the reason the resident
            // compactor documents: a seal landing between them would take a
            // LOWER seq than the merged run that ends up before it, and a
            // durable reopen (which orders by seq) would let the older merged
            // run shadow the newer seal.
            let _swap = self
                .inner
                .sealed_swap
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let old = self.inner.sealed.load_full();
            // The first segment merged: every one in a full compaction, the
            // first past the base in a young merge.
            let first = match merging {
                Merging::All(min_inputs) => {
                    if old.segments.len() < min_inputs.max(1) {
                        // Nothing to merge. Not an error — a store with one
                        // segment is already compacted, and saying so by doing
                        // nothing is cheaper than rewriting it to itself.
                        return Ok(None);
                    }
                    0
                }
                Merging::Young => match crate::young_from(&old.segments) {
                    Some(first) if old.segments.len() - first >= 2 => first,
                    // No base, or one young segment at most: nothing to merge.
                    _ => return Ok(None),
                },
            };
            let seq = self
                .inner
                .next_segment_seq
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            (retirement, purged, seq, old, first)
        };
        // What is merged: every segment, or the young ones alone.
        let inputs: &[Arc<SealedSegment>] = &old.segments[first..];

        // ── Resident segments, dissolved ONCE ──────────────────────────────
        //
        // A paged store's resident set is bounded by construction: the spill
        // runs on every storage ask, so what is resident is at most the
        // just-sealed tail. Dissolving it up front (oldest first, so chains
        // concatenate ascending) costs that bound in memory and buys a simple
        // range query per chunk, instead of re-walking a segment's row map and
        // its column blocks separately for every chunk.
        let mut resident: BTreeMap<LogicalKey, Vec<Version>> = BTreeMap::new();
        for seg in inputs.iter() {
            if let SealedSegment::Resident(r) = seg.as_ref() {
                for (key, chain) in r.cloned_entries() {
                    resident.entry(key).or_default().extend(chain);
                }
            }
        }
        // What the merge holds, told as it goes (ledger L-2130): the
        // dissolved residents, which share their values' bytes with the
        // segments they came from, and each chunk as it is merged.
        let held = MergeHeld;
        let resident_bytes = resident.iter().fold(0u64, |a, (k, c)| a.saturating_add(chain_bytes(k, c)));
        held.set(resident_bytes);
        if let Some(o) = observer.as_deref_mut() {
            o.holding(resident_bytes);
        }

        // ── Chunk boundaries, from the paged segments' sparse indexes ──────
        //
        // Only PAGED segments contribute boundaries: theirs are free (already
        // in the index) and they are the segments whose size makes chunking
        // necessary. The resident map is already in memory and is range-queried
        // per chunk, so it needs no boundaries of its own.
        let mut boundaries: Vec<LogicalKey> = Vec::new();
        for seg in inputs.iter() {
            if let SealedSegment::Paged(p) = seg.as_ref() {
                boundaries.extend(p.block_first_keys());
            }
        }
        boundaries.sort_unstable();
        boundaries.dedup();

        // The stamp the merged segment covers: the greatest commit timestamp
        // across everything being merged.
        //
        // Sound by the SEAL FENCE (`Store::get_at`'s doc): the tail is strictly
        // newer than every segment and segment N+1 strictly newer than N. So
        // every version at or below this is inside the merge, and anything
        // above it lives in a later segment or the tail — both of which
        // post-date the sealed set loaded above, and both of which a reader
        // catches up from its change log.
        let stamp = inputs
            .iter()
            .map(|seg| match seg.as_ref() {
                SealedSegment::Resident(r) => r.max_commit_ts(),
                SealedSegment::Paged(p) => p.max_commit_ts(),
            })
            .max()
            .unwrap_or(0);

        let prefixes: Vec<Vec<u8>> = observer
            .as_deref_mut()
            .map(|o| o.key_prefixes())
            .unwrap_or_default();
        let offer = observer.as_deref().is_some_and(|o| o.wants_keys());

        // The merged segment STREAMS into its file (see `sst::FileSink`): the
        // writer holds one chunk plus the sparse index, and syncs as it goes.
        // It used to hold the WHOLE output — 13.7 GB for an SF3 paged store —
        // and write it in one burst at the end, which stalled every commit
        // for as long as the volume took to absorb it. Values are sealed at
        // rest as they are written, when the store seals.
        // Named `-full`: this output supersedes every segment below `seq` —
        // all of them are its inputs, taken with `seq` under the swap latch —
        // and an open removes them unadopted on the strength of the name
        // (`Store::open_paged_dir_with`). A young merge's is named for the
        // range it supersedes, from its first input to below `seq`, the base
        // below that left as it was ([`crate::young_segment_name`]). The
        // unlinks below are housekeeping: a crash before them, a swap that
        // fails, or a spill that lands on an absorbed segment leaves files no
        // open will read.
        let path = if young {
            dir.join(crate::young_segment_name(seq, inputs[0].seq()))
        } else {
            dir.join(format!("seg-{seq:020}-full.seg"))
        };
        let tmp = path.with_extension("segtmp");
        // Synced on the store's background cadence (`crate::bulk`), so the
        // write-ahead log's sync never queues behind more than one piece of
        // the merged segment, and PACED by the store's pacer: unpaced, a
        // compaction wrote as fast as the volume took it (225 to 318 MB/s on
        // the bench), and with its pieces unsynced the kernel's writeback
        // throttle held every log sync behind it (val7, 2026-10-05). Pacing
        // and syncing change only when the bytes reach the file: every block,
        // the index and the footer are bound to `seq` and, in a store that
        // seals at rest, keyed by its integrity key, as a spill's are.
        let pacer = self.write_pacer().map(|p| -> crate::WritePacer {
            std::sync::Arc::new(move |n: u64| {
                crate::COMPACTION_PACED_BYTES.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                p(n)
            })
        });
        // The merged segment's key filter (ledger L-2181), built fresh from
        // the keys it keeps, so a row the merge drops leaves no trace in it.
        // Sized for every key its inputs hold, an upper bound: a large
        // store's base is past the cap and carries none. An input that cannot
        // say how many it holds (a format 2 file) leaves it without one.
        let expected_keys = inputs
            .iter()
            .map(|seg| match seg.as_ref() {
                SealedSegment::Resident(r) => r.len() as u64,
                SealedSegment::Paged(p) => p.tombstone_counts().map_or(u64::MAX, |(_, versions)| versions),
            })
            .fold(0u64, u64::saturating_add);
        let mut writer = SegmentWriter::to_file_synced(
            seq,
            std::fs::File::create(&tmp)?,
            self.inner_at_rest(),
            &crate::BulkWrite {
                sync_bytes: self.background_sync_bytes(),
                pacer,
            },
        )
        .map_err(std::io::Error::other)?
        .with_key_filter(expected_keys);
        // The filter is allocated whole as the writer is made, and held until
        // the merge ends: counted with what the merge holds, so the
        // compaction's reservation measures it (ledger L-2181, with L-2130).
        let filter_bytes = writer.key_filter_bytes();
        // A merge that returns early (a read error through the cache, a key
        // it cannot seal under) must not leave its partial output behind: the
        // next compaction would never see a `.segtmp`, and the volume would
        // keep it.
        let mut tmp_guard = RemoveOnDrop(Some(tmp.clone()));
        let mut retired = 0u64;
        let mut dropped_keys = 0u64;
        // Every row of a shredded realm and of a dropped namespace goes
        // (remediation plan L10, NEW-3): a full compaction leaves no older
        // segment to resurface one. A young merge leaves the base, which may
        // hold an older version of one, so it drops none (`DroppedRows::none`).
        let dropped = if young { crate::DroppedRows::none() } else { self.rows_dropped() };

        // Walk the key space in chunks of `BOUNDARIES_PER_CHUNK` boundaries.
        // `None` for the final `hi` means "to the end".
        let mut cut = 0usize;
        // Boundaries the next chunk takes: 64, or fewer once a chunk's merge
        // held past [`CHUNK_BYTES`] (ledger L-2130).
        let mut take = BOUNDARIES_PER_CHUNK;
        loop {
            // `boundaries[cut]`, NOT `boundaries[cut - 1]`.
            //
            // The previous chunk's `hi` was `boundaries[cut]` and `hi` is
            // EXCLUSIVE, so the range that continues seamlessly from it starts
            // at `boundaries[cut]`. Taking `cut - 1` re-covers
            // `[b[cut-1], b[cut])` — a range the previous chunk already merged
            // and pushed — so every key in it is pushed to the `SegmentWriter`
            // a second time.
            //
            // That violates the writer's stated invariant ("Keys MUST arrive in
            // ascending order", sst.rs:283): in a debug build its
            // `debug_assert!` fires, and in the release builds the benchmark machine
            // runs it silently writes duplicate keys into a segment that is
            // supposed to be sorted and unique, inflating `entry_count`,
            // `versions` and `tombstones` — the last two being what the
            // delete-aware compaction trigger reads.
            //
            // It went unseen because a chunk is 64 block boundaries and a block
            // closes at 16 KiB, so reaching a SECOND chunk takes about a
            // megabyte of segment. The existing suite's 600 two-byte values
            // close a handful of blocks and never advance `cut`.
            // `compact_paged_chunk_boundary.rs` is the fixture that does.
            let lo: Option<LogicalKey> = if cut == 0 {
                None
            } else {
                Some(boundaries[cut].clone())
            };
            let next = (cut + take).min(boundaries.len());
            let hi: Option<LogicalKey> = if next >= boundaries.len() {
                None
            } else {
                Some(boundaries[next].clone())
            };

            let mut merged: BTreeMap<LogicalKey, Vec<Version>> = BTreeMap::new();
            // OLDEST segment first, so chains concatenate in ascending-ts order
            // — the same order the resident compactor builds them in, and the
            // order every reader assumes.
            let lo_b: &[u8] = lo.as_deref().unwrap_or(&[]);
            let hi_b: Option<&[u8]> = hi.as_deref();
            for seg in inputs.iter() {
                if let SealedSegment::Paged(p) = seg.as_ref() {
                    // The SCAN cache policy: a full-corpus walk must not evict
                    // what live readers are using.
                    // Copied: the merge holds its chains past the block each was read from.
                    p.range_for_each_scan(lo_b, hi_b, |k, versions| {
                        merged.entry(k.to_vec()).or_default().extend(versions.to_vec());
                    })
                    .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
                }
            }
            // The resident set is NEWER than every paged segment (it was sealed
            // after them), so its versions concatenate last — the ascending-ts
            // order every reader assumes.
            let upper: Option<&[u8]> = hi_b;
            for (k, chain) in resident.range::<[u8], _>((
                std::ops::Bound::Included(lo_b),
                match upper {
                    Some(h) => std::ops::Bound::Excluded(h),
                    None => std::ops::Bound::Unbounded,
                },
            )) {
                merged.entry(k.clone()).or_default().extend(chain.clone());
            }
            let chunk_bytes = merged.iter().fold(0u64, |a, (k, c)| a.saturating_add(chain_bytes(k, c)));
            let holding = resident_bytes.saturating_add(chunk_bytes).saturating_add(filter_bytes);
            held.set(holding);
            if let Some(o) = observer.as_deref_mut() {
                o.holding(holding);
            }
            // The next chunk sized from what this one held a boundary.
            let per_boundary = chunk_bytes / (next.saturating_sub(cut).max(1) as u64);
            take = usize::try_from(CHUNK_BYTES / per_boundary.max(1))
                .unwrap_or(BOUNDARIES_PER_CHUNK)
                .clamp(1, BOUNDARIES_PER_CHUNK);

            for (key, chain) in merged {
                if dropped.drops(&key) {
                    retired += chain.len() as u64;
                    dropped_keys += 1;
                    continue;
                }
                // FULL compaction: nothing is left untouched, so no older
                // segment can resurface a key once its tombstone is purged. A
                // YOUNG merge leaves the base, where a version a tombstone
                // shadows may be: the tombstone is kept, and goes at the fold.
                let kept = Store::retain_chain(chain, retirement.of(&key), young, &mut retired);
                if kept.is_empty() {
                    dropped_keys += 1;
                } else {
                    if let Some(o) = observer.as_deref_mut().filter(|_| offer) {
                        if prefixes.is_empty() || prefixes.iter().any(|p| key.starts_with(p)) {
                            // The NEWEST surviving version decides liveness —
                            // chains are stored ascending, so that is the last.
                            let live = kept.last().is_some_and(|v| v.value.is_some());
                            o.visit(&key, live);
                        }
                    }
                    writer.push(&key, &kept).map_err(std::io::Error::other)?;
                }
            }

            if next >= boundaries.len() {
                break;
            }
            cut = next;
        }

        self.phase("compaction merged");
        // The output covers every commit the merge was given, the versions it
        // purged included. The newest of them may be a delete it purged, or a
        // row of a shredded realm, and then the newest version it KEPT is
        // below commits it retired: an open that set its commit clock and its
        // point-in-time floor from that would hand out timestamps already
        // used, and admit a view that reads a purged key's value as absent
        // (ledger L-1921).
        //
        // Nor below where this store's open put the clock for a file an
        // earlier build wrote, which does not record how far its own merge
        // went (ledger L-1948): merged here with nothing written since that
        // open, its newest version is all the stamp sees, and an output
        // covering only that would take the next open's clock back behind
        // the commits that file's merge purged, and behind every point this
        // process named. The next open skips every log record at or below
        // what this output covers, so it may cover that far only because
        // every commit up to the floor is in this merge or was purged before
        // it: in a segment file the open found, or in its log, whose records
        // the open sealed into a segment before anything could compact
        // (`Store::open_paged_dir_with_wal_with`), both in the sealed set
        // loaded above; or purged by the earlier file's merge. The clock
        // hands out every later commit above the floor.
        let floor = self
            .inner
            .unrecorded_merge_floor
            .load(std::sync::atomic::Ordering::Acquire);
        writer.covers_to(stamp.max(floor));
        // ── Publish ────────────────────────────────────────────────────────
        //
        // DURABLE before anything depends on it: the file's bytes are synced
        // (`finish_file` ends in `sync_all`), then renamed, then its directory
        // synced — the order `write_segment_file` keeps for a spill. The inputs
        // are unlinked below and the WAL was checkpointed past them when they
        // spilled, so a merged file that existed only in the page cache would
        // lose committed rows to a power failure. It used to be a plain
        // `fs::write` and `rename`.
        writer.finish_file()?;
        std::fs::rename(&tmp, &path)?;
        tmp_guard.0 = None;
        drop(held);
        // Until the swap publishes it, an early return removes the output: a
        // `-full` file supersedes its inputs at the next open, and these
        // inputs are still the live set.
        let mut out_guard = RemoveOnDrop(Some(path.clone()));
        engram_log::sync_parent_dir(&path)?;
        self.phase("compaction synced");
        let paged = SealedSegment::open_paged_with(&path, Arc::clone(cache), self.inner_at_rest())
            .map_err(|e| std::io::Error::other(format!("{e}")))?;
        self.phase("compaction opened");
        // Each graph's range-index sidecars beside it, and the set of its
        // keys this merge took (ledger L-2131): read from the inputs it
        // loaded, so a sidecar is carried only from the set it merged.
        let carry = self.plan_index_carry(dir, &old.segments, &dropped, &purged);

        let _swap = self
            .inner
            .sealed_swap
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = self.inner.sealed.load_full();
        // Carry over anything sealed DURING the merge. Its seq is above ours,
        // so it belongs after the merged run and the ordering invariant holds.
        let carried: Vec<Arc<SealedSegment>> = now
            .segments
            .iter()
            .filter(|s| s.seq() > inputs.last().map_or(0, |l| l.seq()))
            .cloned()
            .collect();
        // What a young merge leaves below its output, as the set holds it now:
        // the base. A compaction is the only change to it, and they take turns.
        let mut new_segments: Vec<Arc<SealedSegment>> =
            now.segments.iter().filter(|s| s.seq() < inputs[0].seq()).cloned().collect();
        new_segments.push(Arc::new(paged));
        new_segments.extend(carried.iter().cloned());
        let published = new_segments.clone();
        // Before the set holding the output: see `Store::sealed_set_id_within_at_open`.
        self.note_a_compaction_publishing();
        self.inner.sealed.store(Arc::new(Sealed {
            segments: new_segments,
        }));
        out_guard.0 = None;
        // The latch is held to install, and no longer: the observer, the
        // unlinks and the phase hooks run after it. A seal waits for this
        // latch while it holds the log's, so whatever ran under it — the
        // server's phase hook writes to stderr, which blocks when the pipe is
        // full — stalled every commit (the rev 275 review).
        drop(_swap);
        self.phase("compaction swapped");
        // The observer is told LAST, after the new segment is published. A
        // derived structure stamped with this must not become visible before
        // the segment it describes — the reverse order would let a reader adopt
        // a structure covering rows the store had not yet swapped in.
        if let Some(o) = observer {
            o.finish(stamp);
        }
        // The range-index sidecars carried to the set the swap published,
        // with nothing of their graph's sealed while it merged.
        self.carry_index_sets(dir, carry, &published, &carried);
        // ── Retire the inputs' FILES ────────────────────────────────────────
        // The swap dropped the merged segments from the sealed set; their files
        // stayed on disk, so every compaction left a whole generation behind —
        // 1,010 files for 50 live segments forty minutes into an SF3 load, the
        // SF1 bulk store at 7x its live size, and SF3 disk-unbounded (the load
        // was hours from ENOSPC when this was found). Only the INPUTS go: the
        // merged output is `path`, and anything sealed during the merge was
        // carried over above, not merged. A reader still holding an input keeps
        // its inode (unlink semantics); a platform that refuses to unlink an
        // open file leaves the file, which the next compaction cannot see and
        // is the one leak this does not close — best effort, counted either way.
        // A RESIDENT input has no file of its own unless a spill wrote it
        // while this merge ran (spills run beside a compaction, on the
        // maintenance thread); that file is an input too, so it is unlinked
        // like the rest. `p.exists()` skips the ones no spill reached.
        // A size-tiered merge's output an open served (ledger L-2143) is an
        // input as any segment is, its name giving the segments it merged
        // (`young_segment_name`): found by a read of the directory, once.
        let young_names: Vec<String> = std::fs::read_dir(dir)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter(|n| n.contains(crate::YOUNG_SEGMENT_INFIX) && n.ends_with(".seg"))
                    .collect()
            })
            .unwrap_or_default();
        for s in inputs.iter() {
            // Two naming forms exist for a spilled segment (zero-padded from
            // the spill and the compactor, bare from the rebind path).
            let own = format!("seg-{:020}{}", s.seq(), crate::YOUNG_SEGMENT_INFIX);
            for name in [
                format!("seg-{:020}.seg", s.seq()),
                format!("seg-{}.seg", s.seq()),
                format!("seg-{:020}-full.seg", s.seq()),
            ]
            .into_iter()
            .chain(young_names.iter().filter(|n| n.starts_with(&own)).cloned())
            {
                let p = dir.join(name);
                if p == path || !p.exists() {
                    continue;
                }
                if std::fs::remove_file(&p).is_ok() {
                    engram_observe::counted!("store.paged compaction unlinked an input segment");
                } else {
                    engram_observe::counted!(
                        "store.paged compaction could not unlink an input segment"
                    );
                }
            }
        }
        self.phase("compaction inputs unlinked");
        // What it wrote (ledger L-2129): the whole store, each time, under a
        // full compaction.
        if let Ok(meta) = std::fs::metadata(&path) {
            crate::COMPACTION_WRITTEN_BYTES.fetch_add(meta.len(), std::sync::atomic::Ordering::Relaxed);
            crate::COMPACTION_LAST_OUTPUT_BYTES.store(meta.len(), std::sync::atomic::Ordering::Relaxed);
        }
        if young {
            engram_observe::counted!("store.paged young merges");
            engram_observe::sometimes!("store.merged the young segments above the base", true);
        } else {
            engram_observe::counted!("store.paged compactions");
            engram_observe::sometimes!("store.compacted the paged set into one file", true);
        }
        Ok(Some((retired, dropped_keys)))
    }
}

/// What a paged compaction merges ([`Store::compact_paged_merging`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Merging {
    /// Every sealed segment, when there are at least this many: a full
    /// compaction.
    All(usize),
    /// The segments sealed after the base, the newest full compaction's
    /// output, when there are two or more: a young merge (ledger L-2143).
    Young,
}
