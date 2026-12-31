//! The storage tail: MVCC memtable, entity write locks, native CAS, and the
//! protected-KIND gate.
//!
//! # L3 — why READ COMMITTED with write locks, stated once more where the code is
//!
//! The plan calls this the largest single correction in the research. The
//! incumbent's guarded write is its only correct CAS, and its correctness
//! depends on **write-lock-then-read** ordering: take the lock, read the
//! CURRENT committed value, compare, write. Under snapshot isolation the read
//! returns the transaction's snapshot instead, **every contender's guard
//! passes**, and ownership/tenancy/governance writes lose updates silently —
//! no error, no log line, just the last writer winning a race nobody knew ran.
//!
//! [`Store::cas`] is therefore the supported primitive, and its read happens
//! after lock acquisition by construction — the method's body IS the ordering.
//!
//! # The protected-KIND gate
//!
//! > The storage layer rejects a plaintext put to a protected `KIND`
//! > unconditionally. The planner is advisory; **the keyspace is the gate**.
//!
//! [`StoredValue`] makes the caller PROVE which of the two states its bytes
//! are in — `Sealed` holds an [`engram_crypto::SealedBytes`], which only
//! `engram-crypto`'s sealer can mint — and [`Store::put`] refuses `Plain` for
//! any protected KIND, including KINDs this build has never heard of, because
//! `Kind::is_protected` is a range check. There is no flag to disable it and
//! no privileged caller. Before the token, `Sealed` took any `Vec<u8>`, so the
//! gate certified a claim (security plan §2.1).
//!
//! # Concurrency model
//!
//! D2 was "one shard, one thread, cooperative tasks; the store is `!Sync` on
//! purpose." It is REVISED (2026-08-25) for the concurrent-write program: the
//! store is now `Send + Sync`, because morsel-driven parallel execution and
//! MVCC-OCC require it to cross threads. The redesign (M2–M4) named three
//! replacements for single-thread simulation. What is built: result-determinism
//! (parallel operators proven byte-identical to their serial paths), and a
//! randomised real-thread contention test in `tests/txn.rs` whose invariant only
//! a serializable execution keeps. Loom was ruled out — it cannot model the
//! `arc_swap` tier — and no general serializability checker exists.
//!
//! Interior state is latched per concern — see `StoreInner`. The first
//! revision held everything in one `Arc<RwLock<State>>`, a coarse latch that
//! made the type thread-safe with no behaviour change; measured on disjoint
//! keys, eight threads did half the work of one (`tests/write_scaling_probe.rs`).
//! It is now refined: the sealed set is an atomic swap read with no latch, the
//! commit log has its own latch (timestamps are allocated inside it), the tail
//! is sharded (the `tail` module), the visible clock is an atomic, and pins,
//! entity locks, group commit and compaction each take a mutex of their own.
//!
//! Locks (the per-entity `Locks`) still exist because AWAIT POINTS interleave
//! tasks — a transaction that awaits mid-flight can be raced by another task,
//! which is precisely how the CAS test in `tests/cas.rs` runs eight contenders
//! through one lock.

#![forbid(unsafe_code)]

pub mod adjacency;
pub mod at_rest;
pub mod block_returns;
pub mod bulk;
pub mod columnar;
mod compact_paged;
pub mod dirlock;
mod held_back;
pub mod index;
mod index_carry;
pub(crate) mod key_filter;
pub mod key_view;
#[cfg(feature = "plaintext-refusal-lever")]
#[doc(hidden)]
pub mod levers;
pub mod overlay;
pub mod paged;
pub mod record;
pub mod replica;
pub mod segment;
pub mod fulltext;
pub mod term;
pub mod text;
pub mod trigram;
pub use compact_paged::{FreeSpaceReader, MergeObserver, volume_free_space_installed};
pub use index_carry::CARRY_FILE;
#[cfg(any(test, feature = "fault-hooks-for-test"))]
pub use compact_paged::set_volume_free_space_for_test;
pub mod sst;
pub(crate) mod tail;
pub mod vector;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use engram_key::{KeyPrefix, encode_key};
use engram_log::{CommitLog, Entry, Op, RoutingHeader, Wal};
use engram_observe::{Canary, Gate, Registration, Subsystem, counted, crash_point, sometimes};

pub use adjacency::{
    AdjacencyError, EdgeDir, EdgeType, NodeAt, PeerRef, add_edge, chunk_key_body, chunk_stats,
    degree, find_half_edges, neighbors, remove_edge,
};
pub use at_rest::{AtRest, AtRestError};
#[cfg(any(test, feature = "fault-hooks-for-test"))]
pub use at_rest::with_keys_presented_short_for_test;
pub use bulk::{BulkWrite, DEFAULT_BACKGROUND_SYNC_BYTES};
pub use columnar::COLUMNAR_MIN_ROWS;
pub use index::{
    BUILD_LOOK_BYTES, CHUNK_ENTRIES, FoldJob, IndexDef, IndexKey, KeyedChange, LEFT_OUT_NOT_KNOWN, RangeAnswer, RangeIndex,
    UnorderedDigest,
    ZoneTable, ZonedKey, set_unordered_digest, set_zone_table,
};
pub use key_view::{KeyView, MaintenanceView, UNVIEWED_ACCESSES_REFUSED, current_key_view, with_key_view};
pub use overlay::{
    NamespaceRegistry, NamespaceRole, OverlayError, SYSTEM_REALM, SystemTarget, SystemWrite,
    SystemWriteCap, TenantSession, system_commit, system_put, system_writes_in,
};
pub use record::{PropertyId, Record, RecordError, RecordWalk, get_property};
pub use replica::{AppliedReport, ApplyError, Replica, RestoreVerdict, recover_to, verify_restore};
pub use segment::{Projected, SealedSegment, Segment};

/// What a test runs inside a run of point reads ([`set_gather_hook_for_test`]).
#[cfg(any(test, feature = "fault-hooks-for-test"))]
pub type GatherHook = Box<dyn FnMut(usize)>;

#[cfg(any(test, feature = "fault-hooks-for-test"))]
std::thread_local! {
    static GATHER_HOOK: std::cell::RefCell<Option<GatherHook>> = const { std::cell::RefCell::new(None) };
}

/// Install (or, with `None`, remove) a hook this thread runs before each key of
/// a run of point reads, told the key's place in the run (ledger L-2717): where a
/// test seals or compacts in the middle of one. It holds nothing of the store's
/// as it runs, and a run it makes itself does not run it again.
#[doc(hidden)]
#[cfg(any(test, feature = "fault-hooks-for-test"))]
pub fn set_gather_hook_for_test(hook: Option<GatherHook>) {
    GATHER_HOOK.with(|h| *h.borrow_mut() = hook);
}

#[cfg(any(test, feature = "fault-hooks-for-test"))]
fn fire_gather_hook(i: usize) {
    let Some(mut hook) = GATHER_HOOK.with(|h| h.borrow_mut().take()) else {
        return;
    };
    hook(i);
    GATHER_HOOK.with(|h| *h.borrow_mut() = Some(hook));
}

/// One value of a gather ([`Store::get_many_projected_with`], ledger L-2363): a record's encoded bytes, whole, or
/// the requested properties of a record sealed at rest in chunks, `(property id, tagged value)` ascending by id, of
/// those the record carries.
#[derive(Debug, Clone, Copy)]
pub enum Gathered<'a> {
    /// The record's encoded bytes: pick the properties from it.
    Record(&'a [u8]),
    /// The requested properties the record carries, opened from the chunks that hold them.
    Columns(&'a [(u32, Vec<u8>)]),
}

impl<'a> Gathered<'a> {
    /// The tagged value the record has under `prop`, one of those asked for.
    pub(crate) fn property(self, prop: record::PropertyId) -> Option<std::borrow::Cow<'a, [u8]>> {
        match self {
            Gathered::Record(bytes) => record::get_property(bytes, prop).map(std::borrow::Cow::Owned),
            Gathered::Columns(cols) => {
                let at = cols.binary_search_by_key(&prop.0, |(p, _)| *p).ok()?;
                Some(std::borrow::Cow::Borrowed(cols[at].1.as_slice()))
            }
        }
    }
}
pub use index::RangeRun;
pub use vector::{SearchAnswer, VectorError, VectorIndex, encode_f32_vector};

// ─── Values, and the gate on them ───────────────────────────────────────────

/// A value as the store receives it: the caller states which of the two
/// security states the bytes are in.
///
/// An enum rather than a boolean parameter because a boolean defaults — a
/// call site that forgets it picks whatever `false` means, silently. Here a
/// caller that has not thought about encryption cannot construct the argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredValue {
    /// Plaintext. Refused for protected KINDs, unconditionally.
    Plain(Vec<u8>),
    /// Ciphertext under a tenant key. The store does not inspect it — it does
    /// not need to: an [`engram_crypto::SealedBytes`] has no constructor
    /// outside `engram-crypto`, so holding one IS the proof the bytes were
    /// sealed. Raw bytes cannot be passed off as sealed; `cargo xtask hygiene`
    /// compiles the attempt and requires it to fail.
    Sealed(engram_crypto::SealedBytes),
}

impl StoredValue {
    fn bytes(&self) -> &[u8] {
        match self {
            StoredValue::Plain(b) => b,
            StoredValue::Sealed(b) => b.as_bytes(),
        }
    }
}

/// The first bytes of the index sidecars earlier builds wrote sealed at rest:
/// before a file recorded its graph's sealed set (`ENGRIDXS`, remediation
/// plan M39, from NEW-5), before it recorded that set's parts (`ENGRIDVS`,
/// ledger L-2225), before a build of the index was published below the
/// commits it could miss (`ENGRIDVQ`, ledger L-2565), and before a build was
/// made over its label's committed members alone, whatever the transaction
/// that asked for it had buffered (`ENGRIDWQ`): the index one of those
/// persisted may lack a node of its label for good, and nothing in the file
/// says so. Adopted by no one: each is refused, and its index rebuilt from
/// the graph's records, at every start until a persist replaces it: a
/// server's settled tick writes again a declared index whose file is not one
/// a start adopts ([`index_sidecar_set`]), which a store nobody writes
/// reaches.
const EARLIER_SEALED_SIDECAR_MAGICS: [&[u8; 8]; 4] = [b"ENGRIDXS", b"ENGRIDVS", b"ENGRIDVQ", b"ENGRIDWQ"];
/// [`EARLIER_SEALED_SIDECAR_MAGICS`] for the files written in the clear and
/// bound to their names.
const EARLIER_BOUND_SIDECAR_MAGICS: [&[u8; 8]; 4] = [b"ENGRIDXN", b"ENGRIDVN", b"ENGRIDVP", b"ENGRIDWP"];

/// Whether an index sidecar's first bytes are one of `magics`.
fn starts_with_one_of(bytes: &[u8], magics: &[&[u8; 8]]) -> bool {
    magics.iter().any(|m| bytes.starts_with(m.as_slice()))
}

/// The first bytes of an index sidecar sealed at rest that records its
/// set's parts (ledger L-2225): what the store writes. The sealed set of its
/// graph it was written over follows them, eight bytes, then the parts of
/// that set ([`encode_sidecar_parts`]), then the envelope, which is bound to
/// the name, the set and the parts ([`index_sidecar_sealed_name`]). The
/// parts are the segments the set is the identity of, each by its seal
/// sequence and greatest commit timestamp, so a start can tell, as it does
/// for a derived sidecar, whether the segments of a set the graph has since
/// left still stand.
const SEALED_PARTS_SIDECAR_MAGIC: &[u8; 8] = b"ENGRIDYQ";

/// [`SEALED_PARTS_SIDECAR_MAGIC`] for an index sidecar written in the
/// clear: the set, its parts, then [`index_sidecar_binding`], which binds
/// the parts too.
const BOUND_PARTS_SIDECAR_MAGIC: &[u8; 8] = b"ENGRIDYP";

/// The most parts an index sidecar's header is read as holding: a graph's
/// sealed set is a few segments, and a count past this is a damaged file.
const SIDECAR_PARTS_MAX: usize = 1 << 20;

/// The domain an index sidecar's name binding starts with.
const SIDECAR_NAME_DOMAIN: &[u8] = b"engram-index-sidecar-name-v2\0";

/// The domain the binding of an index sidecar that records its set's parts
/// starts with ([`BOUND_PARTS_SIDECAR_MAGIC`]).
const SIDECAR_PARTS_NAME_DOMAIN: &[u8] = b"engram-index-sidecar-name-v3\0";

/// The parts of a sealed set as an index sidecar's header holds them: their
/// count, four bytes, then each part's seal sequence and greatest commit
/// timestamp, eight bytes each, all little-endian.
fn encode_sidecar_parts(parts: &[(u64, u64)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + parts.len() * 16);
    out.extend_from_slice(&(parts.len() as u32).to_le_bytes());
    for (seq, max_commit_ts) in parts {
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&max_commit_ts.to_le_bytes());
    }
    out
}

/// The body of an index sidecar that records its set's parts, after its
/// magic: the set, its parts, and what follows them. `None` for a body too
/// short to hold what its count says, or one counting past
/// [`SIDECAR_PARTS_MAX`].
/// A sidecar body split after its parts: the set, its parts as `(seq, newest)`
/// pairs, and the bytes that follow them ([`split_sidecar_parts`]).
type SplitParts<'a> = (u64, Vec<(u64, u64)>, &'a [u8]);

fn split_sidecar_parts(rest: &[u8]) -> Option<SplitParts<'_>> {
    let (set, rest) = split_sidecar_set(rest)?;
    let (count, mut rest) = rest.split_first_chunk::<4>()?;
    let count = u32::from_le_bytes(*count) as usize;
    if count > SIDECAR_PARTS_MAX || rest.len() / 16 < count {
        return None;
    }
    let mut parts = Vec::with_capacity(count);
    for _ in 0..count {
        let (seq, after) = rest.split_first_chunk::<8>()?;
        let (max_commit_ts, after) = after.split_first_chunk::<8>()?;
        parts.push((u64::from_le_bytes(*seq), u64::from_le_bytes(*max_commit_ts)));
        rest = after;
    }
    Some((set, parts, rest))
}

/// An index sidecar's body after its magic: the sealed set of its graph it
/// was written over, and what follows. `None` for a body too short to hold
/// the set.
fn split_sidecar_set(rest: &[u8]) -> Option<(u64, &[u8])> {
    let (set, rest) = rest.split_first_chunk::<8>()?;
    Some((u64::from_le_bytes(*set), rest))
}

/// What an index sidecar sealed at rest is bound to: the name it was written
/// as, and the sealed set of its graph it was written over (remediation plan
/// M39, from NEW-5). The set is beside the envelope, so a reader knows which
/// set the file claims before it opens it, and inside its binding, so a file
/// whose set was changed does not open.
///
/// With `parts`, a file that records its set's parts
/// ([`SEALED_PARTS_SIDECAR_MAGIC`], ledger L-2225): a NUL and the parts as
/// its header holds them follow the set, so a file whose parts were changed
/// does not open either.
fn index_sidecar_sealed_name(name: &str, set: u64, parts: Option<&[(u64, u64)]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 1 + 8);
    out.extend_from_slice(name.as_bytes());
    // A name is ASCII and never holds a NUL, so the set cannot be read as
    // part of it.
    out.push(0);
    out.extend_from_slice(&set.to_le_bytes());
    if let Some(parts) = parts {
        out.push(0);
        out.extend_from_slice(&encode_sidecar_parts(parts));
    }
    out
}

/// What binds an index sidecar written in the clear to the name it was
/// written as, and to its vintage (remediation plan NEW-5): BLAKE3 over the
/// name, the index's `as_of`, the sealed set of its graph the file was
/// written over (M39), and the trailing BLAKE3 the index image already
/// carries over its vintage and every entry. `None` for an image too short to
/// carry that hash.
///
/// The image's own hash covered everything but the name, and both graphs'
/// indexes are built at the one store clock, so one tenant's file renamed to
/// another's name verified, matched its vintage, and served the first
/// tenant's values to the second. Binding the image's hash rather than
/// rehashing the image keeps the check a constant cost: `from_bytes` has
/// already verified that hash against the entries it names.
///
/// Unkeyed, so it refuses a file renamed or copied into another graph's
/// place, not one whose binding was recomputed. A sealed sidecar needs none
/// of this: its envelope is bound to its name and its set, and its vintage is
/// inside it.
///
/// With `parts`, a file that records its set's parts
/// ([`BOUND_PARTS_SIDECAR_MAGIC`], ledger L-2225): under a domain of its own,
/// the parts as its header holds them are bound after the set, so a file
/// whose parts were changed is refused as one whose set was.
fn index_sidecar_binding(
    name: &str,
    as_of: u64,
    set: u64,
    parts: Option<&[(u64, u64)]>,
    image: &[u8],
) -> Option<[u8; 32]> {
    let digest = image.get(image.len().checked_sub(32)?..)?;
    let mut h = blake3::Hasher::new();
    h.update(if parts.is_some() { SIDECAR_PARTS_NAME_DOMAIN } else { SIDECAR_NAME_DOMAIN });
    h.update(&(name.len() as u32).to_le_bytes());
    h.update(name.as_bytes());
    h.update(&as_of.to_le_bytes());
    h.update(&set.to_le_bytes());
    if let Some(parts) = parts {
        h.update(&encode_sidecar_parts(parts));
    }
    h.update(digest);
    Some(*h.finalize().as_bytes())
}

/// A retrieval-sidecar record's first byte: sealed under its graph's
/// namespace key.
const RETRIEVAL_SEALED: u8 = 1;
/// A retrieval-sidecar record's first byte: in the clear, behind the hash of
/// its binding and bytes — written only by a store that does not seal.
const RETRIEVAL_CLEAR: u8 = 2;
/// The domain of a clear retrieval record's binding hash.
const RETRIEVAL_CLEAR_DOMAIN: &[u8] = b"engram-retrieval-record-clear-v1\0";

/// A clear retrieval record's binding: its binding and its bytes, hashed.
fn retrieval_clear_hash(binding: &[u8], plain: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(RETRIEVAL_CLEAR_DOMAIN);
    h.update(&(binding.len() as u64).to_le_bytes());
    h.update(binding);
    h.update(plain);
    *h.finalize().as_bytes()
}

/// A log entry's key body and its value opened — `None` for a delete — as
/// [`Store::log_entry_opened`] gives them.
pub type OpenedEntry = (Vec<u8>, Option<Vec<u8>>);

/// The keys a run of log entries opened through
/// [`Store::log_entry_opened_in`] has fetched — a change feed's read of the
/// log — kept for the rest of the run, so it asks the key ring once for each
/// key it meets (remediation plan V5). One for each read: what it keeps is
/// fetched again once the ring's keys change, so a shred recorded in the
/// middle of a run refuses the rest of it.
#[derive(Default)]
pub struct LogOpener(at_rest::RunKeys);

/// The log payload's `body_len` bit that marks its value sealed at rest.
const PAYLOAD_AT_REST: u32 = 1 << 31;

/// Transaction commits aborted by validation — the production-visible twin
/// of the thread-local `counted!("store.txn conflicts")`, on the
/// [`engram_log::FSYNCS`] pattern. Monotonic; never read by engine logic.
pub static TXN_CONFLICTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The last serial a [`Transaction`] was given (ledger L-2317).
static TXN_SERIALS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Range-index FULL BUILDS — a scan of the whole group. The expensive one:
/// at SF1 the `Message` group is ~3M rows.
///
/// The three index counters exist because §9's per-shape evidence is
/// circumstantial. `is7-replies` anchors on `Message.id`, the one property the
/// `balanced` write inserts into, and its p50 goes 0.16 -> 18 ms while reads on
/// a quiet property move 1.2-1.5x. That is a correlation between "the write
/// touches it" and "the read slows down"; it does not say WHICH of build,
/// catch-up or fold is being paid, and the arithmetic for a per-catch-up clone
/// does not obviously reach 18 ms. Counting each separately turns the question
/// into division rather than argument: against the profile's read count, these
/// give the per-read frequency of each, and frequency times known cost is the
/// answer.
pub static INDEX_BUILDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Range-index INCREMENTAL catch-ups (`with_changes`) — the cheap-per-call
/// path that clones and re-sorts `added`, bounded by `FOLD_AT`.
pub static INDEX_CATCHUPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Range-index overlay FOLDS. O(base) while body removals are pending; with
/// only keyed removals, the overlay plus the chunks it falls in.
pub static INDEX_FOLDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Keyed range-index catch-ups declined because a change named an old
/// `(key, body)` pair the index did not hold: a wrong old key upstream.
pub static INDEX_KEYED_MISSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Span reads that took ALL 64 tail shard read latches and therefore EXCLUDED
/// every writer for their duration — see the probe in `merge_span`.
///
/// The latches are taken only when the tail is NON-EMPTY, so this is zero on a
/// pure-read workload (the tail drains at the seal) and zero on a pure-write one
/// (no span reads are issued). It counts only in a MIX, which is exactly where
/// engram loses to Neo4j: 0.63x on write-heavy and 0.75x on balanced against
/// 1.49x-3.98x on the pure profiles.
pub static SPAN_READS_EXCLUDING_WRITERS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Data-block preads served from DISK, and the cache misses that caused them.
///
/// These two already existed as `counted!("paged.pread")` and
/// `counted!("paged.block cache miss")`, which are THREAD-LOCAL trace counters:
/// a `Trace` in a test sees them, and a running server never does, because its
/// periodic dump prints global atomics from its own thread. So the busiest
/// read path in a paged deployment was invisible in exactly the setting that
/// matters.
///
/// That is not hypothetical. The SNB `balanced` SF10 stall — throughput
/// collapsing to 0 every ~1,800 reads — was chased through every counter the
/// server prints, and NONE of them moved in a stall second: each was flat or
/// lower, the signature of "less work happened", not of a subsystem doing the
/// stalling. The time is in a path the dump cannot see, and a paged store's
/// block I/O is the first place to look.
pub static PAGED_PREADS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The blocks a thread read from segment files, and how long it waited for
/// them (ledger L-2782): what a slow statement's line says of the disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskReads {
    /// The blocks.
    pub blocks: u64,
    /// The time inside their reads, in microseconds by the clock given
    /// ([`set_disk_clock`]); 0 with none.
    pub micros: u64,
}

static DISK_CLOCK: std::sync::OnceLock<Box<dyn Fn() -> u64 + Send + Sync>> = std::sync::OnceLock::new();

std::thread_local! {
    /// What this thread read since it was last taken ([`take_disk_reads`]).
    static DISK_READS_HERE: std::cell::Cell<DiskReads> = const { std::cell::Cell::new(DiskReads { blocks: 0, micros: 0 }) };
}

/// Give the clock a block's read is timed by, in microseconds; the first given
/// is kept. The store reads none of its own.
pub fn set_disk_clock(clock: Box<dyn Fn() -> u64 + Send + Sync>) {
    let _ = DISK_CLOCK.set(clock);
}

/// What this thread read from segment files since this was last asked: asked
/// as a statement begins, to forget what came before it, and as it ends.
pub fn take_disk_reads() -> DiskReads {
    DISK_READS_HERE.with(std::cell::Cell::take)
}

/// Add `more` to what this thread read: what threads that worked for its
/// statement read, each of which counts its own.
pub fn add_disk_reads(more: DiskReads) {
    DISK_READS_HERE.with(|here| {
        let had = here.get();
        here.set(DiskReads {
            blocks: had.blocks.saturating_add(more.blocks),
            micros: had.micros.saturating_add(more.micros),
        });
    });
}

/// `read`, one block's read from its file, counted and timed on this thread.
/// Only a block the cache lacks comes here: two looks at the clock beside a
/// read of the file.
fn counted_block_read<T>(read: impl FnOnce() -> T) -> T {
    let from = DISK_CLOCK.get().map(|clock| clock());
    let out = read();
    let micros = from.zip(DISK_CLOCK.get()).map_or(0, |(from, clock)| clock().saturating_sub(from));
    add_disk_reads(DiskReads { blocks: 1, micros });
    out
}

/// A key a verification could not have now: the eight bytes that name its graph
/// in a stored key, and its generation.
pub type KeyNotHad = ([u8; 8], u32);

/// A backup's cut of a store ([`Store::backup_cut`], ledger L-2180): the sealed
/// set and the log's durable head at one moment, held until it is dropped.
pub struct BackupCut {
    store: Store,
    sealed: std::sync::Arc<Sealed>,
    head_seq: u64,
}

impl BackupCut {
    /// The log's durable head at the cut: every record below this sequence
    /// was on stable storage, and a backup copies the records below it.
    pub fn head_seq(&self) -> u64 {
        self.head_seq
    }

    /// The paged segments of the cut, oldest first, as the store reads them.
    pub fn paged_segments(&self) -> Vec<&paged::PagedSegment> {
        self.sealed
            .segments
            .iter()
            .filter_map(|s| match s.as_ref() {
                SealedSegment::Paged(p) => Some(p),
                SealedSegment::Resident(_) => None,
            })
            .collect()
    }

    /// How many of the cut's segments are resident, sealed and not yet
    /// spilled: their records are still in the log, from the anchor on.
    pub fn resident_segments(&self) -> usize {
        self.sealed.segments.iter().filter(|s| matches!(s.as_ref(), SealedSegment::Resident(_))).count()
    }
}

impl Drop for BackupCut {
    /// The hold ends: the next spill takes the checkpoint owed meanwhile.
    fn drop(&mut self) {
        self.store.inner.backup_holds.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Block-cache misses. The CONTROL for [`PAGED_PREADS`]: preads alone cannot
/// separate "reads are frequent" from "the cache stopped holding the working
/// set", and a stall that is eviction thrash looks like the second.
pub static PAGED_BLOCK_MISSES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Blocks EVICTED. A cache at its budget evicting what the next read wants is
/// the classic periodic collapse, and it is distinguishable from cold misses
/// only by counting both.
pub static PAGED_BLOCK_EVICTIONS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Bytes admissions evicted from the block cache past what each needed
/// (ledger L-2576), summed over the admissions past their need by more than
/// the last block they evicted: the probation queue drained to its share of
/// a shard's budget by an admission past it, the scan sink. A closed
/// segment's blocks and a cut's evictions are no part of it.
pub static PAGED_ADMISSION_EVICTED_PAST_NEED_BYTES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Admissions that evicted past what they needed by more than the last block
/// they evicted (ledger L-2576): the rule of the bytes beside it.
pub static PAGED_ADMISSIONS_EVICTING_PAST_NEED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Bytes the key filters of every open paged segment hold (ledger L-2181):
/// pinned beside each segment for as long as it is open, outside the block
/// cache (`key_filter`).
pub static SEGMENT_FILTER_BYTES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Open paged segments that carry a key filter.
pub static SEGMENT_FILTERS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// The phase a spill tells once it has planned its resident segments
/// ([`Store::phase`], unit B): from there its give-back counts
/// ([`Store::spill_holds`]). What it planned is in [`SPILL_PLANNED_SEGMENTS`],
/// [`SPILL_PLANNED_BYTES`] and [`SPILL_PLANNED_LOG_BYTES`] as it tells it.
pub const SPILL_PLANNED_PHASE: &str = "spill planned its resident segments";

/// The phase a spill tells once its install has swapped the segments it
/// converted out of the sealed set, before it returns ([`Store::phase`],
/// unit B): what it converted still counts as held there
/// ([`Store::spill_holds`]), and is given back as it returns.
pub const SPILL_INSTALLED_PHASE: &str = "spill installed its written segments";

/// The resident segments the last spill planned, as it told
/// [`SPILL_PLANNED_PHASE`]. The last spill of ANY store in the process: a
/// figure for a phase hook to read as the phase is told, not one to assert
/// on where another store may spill beside it.
pub static SPILL_PLANNED_SEGMENTS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// What they held resident, in bytes, each measured where it was built: the
/// last spill's of any store in the process, as [`SPILL_PLANNED_SEGMENTS`].
pub static SPILL_PLANNED_BYTES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// What the spilling store's commit log held in memory then, in bytes
/// ([`engram_log::LogBytes::held`]): the last spill's of any store in the
/// process, as [`SPILL_PLANNED_SEGMENTS`].
pub static SPILL_PLANNED_LOG_BYTES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Bytes the sparse indexes of every open paged segment hold (ledger
/// L-2281): one handle for every block of its file, the block's first key
/// and its place, resident for as long as the segment is open and outside
/// the block cache. A segment's open adds what its index holds and its
/// drop takes it out.
pub static SEGMENT_INDEX_BYTES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Point reads a paged segment's key filter answered without a block read:
/// each one a block the read would have fetched before L-2181. Counted on
/// the reading thread and added here as its read ends (`Probe::Skipped`).
pub static SEGMENT_FILTER_SKIPS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Point reads a paged segment that carries a key filter answered from a
/// block holding a row for the key (`Probe::Found`).
pub static SEGMENT_PROBES_FOUND: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Point reads a paged segment's key filter let through to a block that held
/// no row for the key: the filter's false positives (`Probe::False`).
pub static SEGMENT_PROBES_FALSE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Point reads a paged segment that carries no key filter answered from a
/// block holding a row for the key (`Probe::BareFound`).
pub static SEGMENT_PROBES_BARE_FOUND: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Point reads a paged segment that carries no key filter answered from a
/// block holding no row for the key (`Probe::BareEmpty`): each a block
/// searched that a filter would have answered without, all but about one in
/// a hundred.
pub static SEGMENT_PROBES_BARE_EMPTY: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Of [`SEGMENT_PROBES_BARE_EMPTY`], those whose block was read from disk,
/// not the cache (`Probe::BareEmptyFromDisk`).
pub static SEGMENT_PROBES_BARE_EMPTY_FROM_DISK: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// What a paged segment answered a point read that asked it for a key: the
/// format probe counter, which says whether the key filter the largest
/// segments go without (past [`key_filter::MAX_KEYS`] keys) costs point
/// reads anything, and whether the filter's bits let through what they
/// should. A segment whose keys do not span the key answers by its two
/// bounds and is not counted, so the counts are of the segments a read
/// searched or whose filter it asked, fewer than the segments it asked.
/// Resident segments are not counted: no file and no filter.
///
/// A read counts on its own thread ([`note_probe`]), on no line another
/// thread writes, and adds the counts to the process-wide ones as it ends
/// ([`ProbeFlush`]): a read that asked 129 segments writes at most six
/// shared lines once, not one a segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    /// The segment's key filter ruled the key out: no block read.
    Skipped,
    /// The segment carries a filter, and its block held a row for the key.
    Found,
    /// The filter let the key through, and the block held no row for it.
    False,
    /// The segment carries no filter, and its block held a row for the key.
    BareFound,
    /// The segment carries no filter, and its block held no row for the key.
    BareEmpty,
    /// Of [`Probe::BareEmpty`], one whose block was read from disk: counted
    /// beside it, not in its place.
    BareEmptyFromDisk,
}

/// How many kinds of [`Probe`] there are.
const PROBE_KINDS: usize = 6;

impl Probe {
    /// Every kind, in the order a tally keeps them.
    const ALL: [Probe; PROBE_KINDS] = [
        Probe::Skipped,
        Probe::Found,
        Probe::False,
        Probe::BareFound,
        Probe::BareEmpty,
        Probe::BareEmptyFromDisk,
    ];

    /// The process-wide count of this kind.
    fn total(self) -> &'static std::sync::atomic::AtomicU64 {
        match self {
            Probe::Skipped => &SEGMENT_FILTER_SKIPS,
            Probe::Found => &SEGMENT_PROBES_FOUND,
            Probe::False => &SEGMENT_PROBES_FALSE,
            Probe::BareFound => &SEGMENT_PROBES_BARE_FOUND,
            Probe::BareEmpty => &SEGMENT_PROBES_BARE_EMPTY,
            Probe::BareEmptyFromDisk => &SEGMENT_PROBES_BARE_EMPTY_FROM_DISK,
        }
    }
}

/// One thread's [`Probe`] counts not yet added to the process-wide ones.
struct ProbeTally {
    counts: [std::cell::Cell<u64>; PROBE_KINDS],
    /// The counts since a test last took them ([`take_probe_counts`]).
    #[cfg(test)]
    taken: [std::cell::Cell<u64>; PROBE_KINDS],
}

impl ProbeTally {
    /// Add what this thread counted to the process-wide counts.
    fn flush(&self) {
        for (c, p) in self.counts.iter().zip(Probe::ALL) {
            let n = c.replace(0);
            if n != 0 {
                p.total().fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
}

/// A thread that ends adds what it counted and no read of it added.
impl Drop for ProbeTally {
    fn drop(&mut self) {
        self.flush();
    }
}

std::thread_local! {
    static PROBE_TALLY: ProbeTally = const {
        ProbeTally {
            counts: [const { std::cell::Cell::new(0) }; PROBE_KINDS],
            #[cfg(test)]
            taken: [const { std::cell::Cell::new(0) }; PROBE_KINDS],
        }
    };
}

/// Count, on this thread, what a paged segment answered a point read.
pub(crate) fn note_probe(p: Probe) {
    let noted = PROBE_TALLY.try_with(|t| {
        let c = &t.counts[p as usize];
        c.set(c.get() + 1);
        #[cfg(test)]
        {
            let c = &t.taken[p as usize];
            c.set(c.get() + 1);
        }
    });
    if noted.is_err() {
        // The thread is ending and its tally is gone: to the total itself.
        p.total().fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Adds this thread's [`Probe`] counts to the process-wide ones when it is
/// dropped. Held by every store read that asks sealed segments for a key, so
/// what a read counted is in the totals once it returns, however it returns.
pub(crate) struct ProbeFlush;

impl Drop for ProbeFlush {
    fn drop(&mut self) {
        // Gone only while the thread ends, and then its tally added itself.
        let _ = PROBE_TALLY.try_with(ProbeTally::flush);
    }
}

/// This thread's [`Probe`] counts since the last call, in [`Probe::ALL`]'s
/// order, and start counting again: what a test of the counts reads, free
/// of the reads other threads run.
#[cfg(test)]
pub(crate) fn take_probe_counts() -> [u64; PROBE_KINDS] {
    PROBE_TALLY.with(|t| std::array::from_fn(|i| t.taken[i].replace(0)))
}

/// Change logs POISONED — cleared wholesale because a write arrived with a
/// stamp at or below where the log had already been pruned.
///
/// This is not the overflow path (which drops the oldest half and keeps
/// serving). Poisoning calls `entries.clear()` and lifts the floor to the
/// current epoch, so afterwards NO snapshot can catch up and the next reader
/// rebuilds the structure from scratch — for a label membership that is
/// O(label), on a reader's thread.
///
/// It had only a thread-local `counted!`, so a running server could not see
/// it, which is why the SNB `balanced` SF10 stall survived nine other
/// explanations: `mem_built=18` per 75 s with every printed counter flat.
/// Widening the log's cap changed nothing precisely BECAUSE this is not
/// overflow.
pub static CHANGE_LOGS_POISONED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Span reads that held no latch — the control. Without it, a high exclusion
/// count could mean "reads are frequent" rather than "reads exclude writers",
/// and the two arms are the whole point. Two kinds of read count here: one
/// streamed from the one paged segment with the tail empty
/// ([`SPAN_READS_STREAMED`]), and a merge that copied the tail's rows out
/// rather than read them under the latches. With
/// [`SPAN_READS_EXCLUDING_WRITERS`], every span read that read anything.
pub static SPAN_READS_LATCH_FREE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Of [`SPAN_READS_LATCH_FREE`], the span reads streamed block by block from
/// the store's one paged sealed segment with the write tail empty, paying
/// none of the merge's setup (ledger L-2653): no pinned point, no copy of the
/// tail's rows, no window, no heap of sources, no second look at the sealed
/// set. Every other span read pays that setup however few rows it reads, and
/// a scan of one node's adjacency row reads one or two. A write takes the
/// store off this road until the tail is sealed AND the segments are merged
/// into one; a seal or a spill alone leaves two or more segments. Against
/// every span read ([`SPAN_READS_LATCH_FREE`] plus
/// [`SPAN_READS_EXCLUDING_WRITERS`]), the share of reads that streamed.
pub static SPAN_READS_STREAMED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Runs of point reads ([`Store::get_many_with`] and its kind: a label's
/// records gathered, one run a worker) that a seal of the tail landed in, each
/// run once (ledger L-2717): what they had still to read of the tail they found
/// in the segment it moved into. Counted where the run takes the sealed set
/// again, never on a key's road. A compaction that puts a segment last is
/// counted too.
pub static GATHERS_ACROSS_A_SEAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Rows merged while those latches were held. The merge's work — and therefore
/// the window every writer waited on — is proportional to this, and rows are
/// the honest proxy for a duration the engine crates may not measure
/// (`Instant::now` is clippy-banned there).
pub static SPAN_ROWS_UNDER_LATCHES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Span merges whose visitor stopped the walk before the span ran out.
///
/// The point of the counter is the work NOT done: past the stop no further
/// block is fetched, verified or decoded. It reads 0 on a build where
/// termination does not propagate, which is what this was — the single-paged-
/// segment fast path used a non-stopping walk so that it could keep the scan
/// cache policy, and read every remaining block after its visitor had
/// finished. A fix here is invisible to answers by construction, so a counter
/// is the only thing that says it engaged.
pub static SPAN_STOPPED_EARLY: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Windows the span merge walked: a walk that reads a paged segment beside
/// the tail's versions or another segment materialises its range a window of
/// blocks at a time ([`SPAN_WINDOW_BLOCKS`]), never the whole span at once.
///
/// It copied the whole span into one buffer before it visited the first row,
/// and each value it copied kept its decoded block alive: on a server taking
/// writes the tail holds versions, so every partition-wide build, count and
/// walk of the node partition held every node record — 11 to 14 GB on
/// A loaded server, uncharged and out of reach of any stop (ledger L-2086).
pub static SPAN_WINDOWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The most rows of paged segments one window of a span walk has held at
/// once, since the process started: what a walk holds at its peak, which
/// [`SPAN_WINDOW_BLOCKS`] bounds whatever the span holds. A gauge of the
/// largest.
pub static SPAN_WINDOW_ROWS_MAX: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Windows column scans read a paged segment's range in: a column scan of a
/// store that pages reads its span [`SPAN_WINDOW_BLOCKS`] blocks of each
/// paged segment at a time, each row's one column decoded as it passes, and
/// holds the write tail's rows and one window's.
///
/// It resolved every visible row of its span, key and decrypted record
/// owned, into one map before it read the column: a scan with no budget — a
/// vector index's build, a property's statistics, over every node — held
/// the whole partition, and on a loaded server (build 1030) two or three of them
/// overlapping held 10 to 15 GB that no figure named (ledger L-2099).
pub static COLUMN_WINDOWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The most rows of paged segments one window of a column scan has held at
/// once, since the process started: what a column scan holds at its peak
/// besides the write tail's rows, however large its span. A gauge of the
/// largest.
pub static COLUMN_WINDOW_ROWS_MAX: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Blocks of each paged segment a span walk's window spans (64): the window
/// is cut where a segment's next block after that many starts, at the
/// nearest such edge across the segments, so each contributes at most this
/// many blocks to it. Large enough that a window's setup — a cursor per
/// source, a binary search of each file's index — is noise beside the
/// thousands of rows it merges, small enough that a window of 16 KiB blocks
/// holds a few megabytes a segment.
pub const SPAN_WINDOW_BLOCKS: usize = 64;

std::thread_local! {
    /// The most rows of paged segments one window of a span walk on this
    /// thread held since it was last taken ([`take_span_window_rows_peak`]).
    static SPAN_WINDOW_ROWS_PEAK_HERE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The most rows of paged segments one window of a span walk on this thread
/// has held since the last call, and start counting again: what a test of
/// what a walk holds reads, free of the walks other threads run.
#[doc(hidden)]
pub fn take_span_window_rows_peak() -> u64 {
    SPAN_WINDOW_ROWS_PEAK_HERE.with(|p| p.replace(0))
}

std::thread_local! {
    /// The most row-form records a column scan on this thread held at once
    /// since it was last taken ([`take_column_scan_rows_peak`]).
    static COLUMN_SCAN_ROWS_PEAK_HERE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The most row-form records a column scan on this thread has held at once
/// since the last call — records resolved, keys and values owned, and not
/// let go of yet — and start counting again: what a test of what a column
/// scan holds reads, free of the scans other threads run.
#[doc(hidden)]
pub fn take_column_scan_rows_peak() -> u64 {
    COLUMN_SCAN_ROWS_PEAK_HERE.with(|p| p.replace(0))
}

/// Note that a column scan on this thread holds `rows` row-form records now.
fn note_column_scan_rows(rows: u64) {
    COLUMN_SCAN_ROWS_PEAK_HERE.with(|p| p.set(p.get().max(rows)));
}

/// Entries of the commit window this validator actually walked.
///
/// The window is ts-monotone, so only the SUFFIX above a reader's snapshot can
/// contain anything it needs. This counts what was walked, so "we now walk the
/// suffix" is a number rather than an argument — and so the OFF arm's full-ring
/// scan is visible next to it.
pub static WINDOW_ENTRIES_SCANNED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Commits whose read-set validation was answered from the commit window, and
/// commits that had to fall back to a point lookup per read-set key.
///
/// PROCESS-GLOBAL on purpose. The equivalent `counted!` pairs are thread-local
/// (`engram_observe`'s `CURRENT` is a `RefCell` per thread), so a running
/// server cannot surface them and they are invisible to exactly the workload
/// that matters — many client threads committing at once.
///
/// These two are the discriminating measurement for the SF10 write-path gap.
/// `COMMIT_WINDOW_CAP` bounds the window in ENTRIES, so the span of history it
/// covers is `cap / commit rate` and a transaction outside it pays a point
/// lookup PER READ-SET KEY across the sealed segments. Measured locally
/// (`tests/validation_cost_under_the_log_latch.rs`), that fallback is 5-8x
/// DEARER than the window at a 50,000-key read set — the opposite of what
/// `COMMIT_WINDOW_CAP`'s own docstring claims — so the SHARE of commits taking
/// it, at SF10 against SF3, is the number that settles whether validation
/// accounts for the gap.
pub static VALIDATE_FROM_WINDOW: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
/// See [`VALIDATE_FROM_WINDOW`].
pub static VALIDATE_FELL_BACK: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Read-set keys walked by the FALLBACK point loop — its actual cost, not its
/// frequency. A rare fallback over an enormous read set and a frequent one over
/// a tiny read set are the same share and very different bills.
pub static VALIDATE_FALLBACK_KEYS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// The most keys one hold of the commit latch looked up that way, since the
/// process started (ledger L-2773): each a look in the tail and in every
/// segment sealed since the snapshot, bounded by nothing but what a transaction
/// may hold, and made again by each hold its commit takes.
pub static VALIDATE_FALLBACK_KEYS_MAX: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Rows of the commit delta §7's predicate pass will examine under the commit
/// latch. Where there are more they are tested in rounds before it (ledger
/// L-2770, [`PRECISION_ROUNDS_MAX`]).
///
/// Sized against what the pass COSTS, not against what it would like: each
/// accepted row is a store read plus a record decode, executed under the global
/// commit latch. 4,096 is the same order as `ADJ_REPAIR_MAX` and for the same
/// reason — it is the point past which the bounded work stops being cheaper
/// than the thing it replaces. So it bounds the rows the guard EXAMINES
/// ([`ChangeGuard::examines`]), not every key the delta holds: a key the guard
/// answers from the key alone, as engram-graph's answers every key but a node
/// record's put, costs the latch no read (ledger L-2451).
const PRECISION_MAX_DELTA: usize = 4_096;

/// The rounds a commit tests its delta in before the latch, where more was
/// committed than the latch may test (ledger L-2770). Each round tests what
/// was committed since the last, so a second has only what came while the
/// first ran; a commit still past the bound after the last is refused, and
/// its client runs it again.
pub const PRECISION_ROUNDS_MAX: u32 = 4;

/// The time one commit's validation may spend under the commit latch on the
/// point reads of rows another deleted under its range reads (ledger
/// L-2522): one millisecond. The store states no other budget of time under
/// the latch; `PRECISION_MAX_DELTA` bounds rows, not time. A millisecond
/// because every writer of the store waits on the latch while a validation
/// holds it: the bound caps the stall one commit's deletes put on all of
/// them, whatever the degree of the node whose relationships were deleted,
/// and a commit refused past it is run again by its own client, a cost only
/// the transaction that read the range pays.
///
/// The comparisons of versions read past the commit window are held to the same
/// one, with them and not beside them (ledger L-2774, `LatchReads`).
///
/// It is held by the clock the store's opener gives it ([`LatchClock`],
/// [`Store::set_latch_clock`]): the validation reads that clock at its first
/// point read and every [`RANGE_DELETE_CLOCK_EVERY`] after it, and refuses
/// the commit at the first reading past the budget.
/// [`RANGE_DELETE_POINT_READS_CAP`] backs it with a count. A store given no
/// clock reads none and applies the count alone: the budget's worth of reads
/// as they cost on a warm page cache, and no bound of time on reads that
/// cost more.
const RANGE_DELETE_LATCH_BUDGET_NS: usize = 1_000_000;

/// THE CLOCK A STORE'S COMMIT VALIDATION READS (ledger L-2522): monotonic
/// nanoseconds from an origin of its own, read to hold the point reads one
/// commit's validation makes under the commit latch, of rows another deleted
/// under its range reads and of versions it compares, to
/// [`LatchClock::BUDGET_NS`].
///
/// The store reads no clock of its own. The engine is simulated
/// deterministically, and a clock read inside the store would be invisible
/// to the simulation; so whoever opens a store gives it its clock, once
/// ([`Store::set_latch_clock`]). The server and the library give every store
/// they open the operating system's monotonic clock ([`LatchClock::monotonic`]);
/// a simulation or a test gives one it moves itself ([`LatchClock::new`]),
/// read in the order the run makes its reads. One object for each store, so
/// two stores in one process, as two tests run in parallel, never read each
/// other's clock. A store given none applies the count's cap
/// (`RANGE_DELETE_POINT_READS_CAP`, 1,553 reads) alone and never the budget
/// of time.
#[derive(Clone)]
pub struct LatchClock(Arc<dyn Fn() -> u64 + Send + Sync>);

impl LatchClock {
    /// The time a commit's validation may spend on those point reads, by its
    /// store's clock, before it refuses the commit: one millisecond, in
    /// nanoseconds (`RANGE_DELETE_LATCH_BUDGET_NS`).
    pub const BUDGET_NS: u64 = RANGE_DELETE_LATCH_BUDGET_NS as u64;

    /// The point reads the validation makes between two readings of the
    /// clock: 16 (`RANGE_DELETE_CLOCK_EVERY`). The clock is read at the first
    /// point read and at every one of them after it.
    pub const READS_BETWEEN_READINGS: usize = RANGE_DELETE_CLOCK_EVERY;

    /// A clock that answers what `read` returns, in nanoseconds, each time
    /// the validation reads it: a simulation's virtual clock, or a test's.
    /// Read only under the commit latch, at the first of a commit's point
    /// reads of deleted rows and every [`LatchClock::READS_BETWEEN_READINGS`]
    /// after it, and before and after each comparison of two versions; one given to [`Store::set_seal_clock`], at each seal's steps
    /// and never by a validation.
    pub fn new(read: impl Fn() -> u64 + Send + Sync + 'static) -> LatchClock {
        LatchClock(Arc::new(read))
    }

    /// The operating system's monotonic clock, as the nanoseconds since this
    /// clock was built: the clock the server and the library give every
    /// store they open.
    // The store's one direct clock read, allowed here and nowhere else in
    // it: the point reads it bounds cost real time under the commit latch
    // every writer waits on, so the clock that bounds them is the real one.
    // The store never builds this clock itself; its openers do, and the
    // simulation and the tests give a store a clock of their own instead.
    #[allow(clippy::disallowed_methods)]
    pub fn monotonic() -> LatchClock {
        let origin = std::time::Instant::now();
        LatchClock::new(move || u64::try_from(origin.elapsed().as_nanos()).unwrap_or(u64::MAX))
    }

    /// The clock's reading now, in nanoseconds.
    fn now_ns(&self) -> u64 {
        (self.0)()
    }
}

impl std::fmt::Debug for LatchClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LatchClock")
    }
}

/// What one such point read costs, in nanoseconds: `version_at` of a
/// deleted key at a read point below its every version, which looks in the
/// tail and then in every sealed segment. Measured by engram-bench's
/// `rangedeletecost`, a release build on musl, the median of 5 runs, 4,096
/// deleted keys among 200,000 others over 16 sealed segments: 617 ns where
/// the tail answers, 636 in sealed segments whose blocks the block cache
/// holds, and 644 in sealed segments it does not. The largest is taken. It
/// is the cost on a warm page cache, the segment files' pages held by the
/// operating system; a read that goes to a cold disk costs a disk read,
/// which no count of reads bounds, and there the clock of a store given one
/// ([`RANGE_DELETE_LATCH_BUDGET_NS`], [`LatchClock`]) is what holds.
const RANGE_DELETE_POINT_READ_NS: usize = 644;

/// The point reads one commit's validation makes of rows deleted under its
/// range reads before it refuses the commit rather than read further, the
/// clock aside: `RANGE_DELETE_LATCH_BUDGET_NS / RANGE_DELETE_POINT_READ_NS`,
/// rounded up, 1,553. The budget's worth of reads on a warm page cache, and
/// a bound that does not depend on the clock: the same reads on every run.
/// In a store given a clock, the clock refuses first wherever the reads cost
/// more than they were measured to; in a store given none, this is the
/// whole bound.
const RANGE_DELETE_POINT_READS_CAP: usize = RANGE_DELETE_LATCH_BUDGET_NS.div_ceil(RANGE_DELETE_POINT_READ_NS);

/// How many of those point reads the validation makes between two readings
/// of the clock: 16, 10.3 microseconds of reads at
/// [`RANGE_DELETE_POINT_READ_NS`], so on a warm page cache the reads overrun
/// [`RANGE_DELETE_LATCH_BUDGET_NS`] by about 1% at most before the clock
/// sees it, and the clock is read once for every 16 reads it bounds.
const RANGE_DELETE_CLOCK_EVERY: usize = 16;

/// What comparing a read's version with the newest counts as among those point
/// reads (ledger L-2774): the two versions.
const COMPARISON_POINT_READS: usize = 2;

/// THE POINT READS ONE VALIDATION MAKES UNDER THE COMMIT LATCH BEYOND ITS LOOK
/// AT EACH KEY, and the one budget they share: the comparisons of versions read
/// past the commit window (ledger L-2774) and the reads of rows deleted under
/// a range (ledger L-2522). [`RANGE_DELETE_LATCH_BUDGET_NS`] by the store's
/// clock, with [`RANGE_DELETE_POINT_READS_CAP`] behind it. Two budgets would add
/// up to a hold twice as long.
struct LatchReads<'a> {
    clock: Option<&'a LatchClock>,
    cap: usize,
    made: std::cell::Cell<usize>,
    /// What the comparisons took, each timed by itself: the looks at the keys
    /// between them are not theirs.
    compared_ns: std::cell::Cell<u64>,
    /// The clock at the first read of a deleted row, and how many reads there
    /// are to be when it is read again.
    deletes_began: std::cell::Cell<Option<u64>>,
    look_at: std::cell::Cell<usize>,
}

/// Which of the two ended a validation's point reads.
enum Spent {
    ByTheCount,
    ByTheClock,
}

impl<'a> LatchReads<'a> {
    fn new(clock: Option<&'a LatchClock>, cap: usize) -> LatchReads<'a> {
        LatchReads {
            clock,
            cap,
            made: std::cell::Cell::new(0),
            compared_ns: std::cell::Cell::new(0),
            deletes_began: std::cell::Cell::new(None),
            look_at: std::cell::Cell::new(0),
        }
    }

    /// What `compare` answers, or `None`, `compare` not called, once the budget
    /// is spent. The clock is read before and after each: two versions a disk
    /// has to give cost more than sixteen reads were measured to.
    fn comparing(&self, compare: impl FnOnce() -> ReadDemand) -> Option<ReadDemand> {
        let made = self.made.get() + COMPARISON_POINT_READS;
        if made > self.cap || self.compared_ns.get() >= RANGE_DELETE_LATCH_BUDGET_NS as u64 {
            return None;
        }
        self.made.set(made);
        let began = self.clock.map(LatchClock::now_ns);
        let changed = compare();
        if let (Some(clock), Some(began)) = (self.clock, began) {
            let took = clock.now_ns().saturating_sub(began);
            self.compared_ns.set(self.compared_ns.get().saturating_add(took));
        }
        Some(changed)
    }

    /// Whether one more deleted row may be read. The clock is read at the first
    /// and at every [`RANGE_DELETE_CLOCK_EVERY`] after it.
    fn one_more_deleted(&self) -> Result<(), Spent> {
        let n = self.made.get();
        if n >= self.cap {
            return Err(Spent::ByTheCount);
        }
        if let Some(clock) = self.clock.filter(|_| n >= self.look_at.get()) {
            let at = clock.now_ns();
            let took = at.saturating_sub(self.deletes_began.get().unwrap_or(at));
            if self.compared_ns.get().saturating_add(took) >= RANGE_DELETE_LATCH_BUDGET_NS as u64 {
                return Err(Spent::ByTheClock);
            }
            if self.deletes_began.get().is_none() {
                self.deletes_began.set(Some(at));
            }
            self.look_at.set(n + RANGE_DELETE_CLOCK_EVERY);
        }
        self.made.set(n + 1);
        Ok(())
    }
}

/// Aborts caused by §7's PREDICATE validation rather than by the read set — a
/// phantom that read-set validation could not have seen. Counted separately
/// because it is the whole measurable effect of precision locking: the two arms
/// must differ here and nowhere else.
pub static PHANTOM_CONFLICTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Commits that held a predicate guard and ran §7's predicate pass over the
/// delta, found nothing and went on (ledger L-2451).
pub static PRECISION_PASSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Commits that held a predicate guard with more rows to examine than
/// `PRECISION_MAX_DELTA`, and tested them in rounds before the commit latch
/// (ledger L-2770).
pub static PRECISION_TESTED_BEFORE_THE_LATCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Commits refused, retryable, because after their last round before the
/// commit latch there was still more to test than it may: over
/// `PRECISION_MAX_DELTA` rows (ledger L-2770), or a commit window that no
/// longer reached what the round had tested (ledger L-2773).
pub static PRECISION_REFUSED_AFTER_ROUNDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Commits that held a predicate guard with a transaction older than the
/// commit window, and walked what their guard examines for what was changed
/// since (ledger L-2773).
pub static COMMITS_THAT_WALKED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The keys those walks looked at, changed or not (ledger L-2773): what a
/// commit older than the window pays.
pub static RECORDS_WALKED_BY_COMMITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The most rows one guarded commit's delta held for its guard to examine,
/// before the latch or under it, since the process started (ledger L-2451): how near the
/// busiest commit came to `PRECISION_MAX_DELTA`.
pub static PRECISION_DELTA_MAX: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Write-write conflicts EXEMPTED because both sides were puts to a key class
/// that declares put-vs-put harmless (the adjacency guard row — see the
/// exemption in `commit_reporting`). Monotonic; the evidence that the
/// exemption is doing anything, and the number to watch if a dangling-edge
/// bug is ever suspected.
pub static PUT_PUT_EXEMPTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Reads a commit admitted that whole-record validation from the snapshot
/// would have refused (ledger L-2522): a key committed to after the
/// transaction's snapshot, where nothing was committed to it after the
/// version the read stands on, or where what was changed after it is nothing
/// the read demanded ([`ReadDemand`]). Monotonic; never read by engine logic.
pub static READS_ADMITTED_BY_PRECISION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Commits refused because the rows another deleted under their range reads
/// passed the point reads one commit's validation may make of them under the
/// commit latch (ledger L-2522, `RANGE_DELETE_POINT_READS_CAP`): each refused
/// as a delete it could not judge, reading no further. Monotonic; never read
/// by engine logic.
pub static RANGE_READS_REFUSED_PAST_THE_POINT_READ_CAP: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Commits refused because the point reads of rows another deleted under
/// their range reads ran out of the time one commit's validation may hold
/// the commit latch for them (ledger L-2522, `RANGE_DELETE_LATCH_BUDGET_NS`),
/// by the clock their store was given ([`LatchClock`]), before they reached
/// the count's cap: reads that cost more than they were measured to, as on
/// a cold disk. A store given no clock refuses none here. Each refused as a
/// delete it could not judge, reading no further. Monotonic; never read by
/// engine logic.
pub static RANGE_READS_REFUSED_PAST_THE_LATCH_BUDGET: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Commits refused because comparing the versions they had read with the newest
/// ones, past the commit window, took all the time or all the point reads one
/// commit's validation may spend under the commit latch (ledger L-2774,
/// `RANGE_DELETE_LATCH_BUDGET_NS`, `RANGE_DELETE_POINT_READS_CAP`): each refused
/// for a change it could not judge, comparing no further. Monotonic; never read
/// by engine logic.
pub static READS_REFUSED_PAST_THE_LATCH_BUDGET: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// WHAT A READ OF A RECORD DEPENDS ON, and what a commit changed of one, as
/// one 64-bit mask (ledger L-2522).
///
/// Bits 0 to 60 are property tokens, each the token modulo 61; bit 61 is the
/// record's labels; bit 62 is the record's existence, which only a create or
/// a delete changes, each of them whole; every bit set is the whole record.
/// A read entry of a
/// transaction holds a demand, and an entry of the commit window a tag of
/// the same form: a commit to a key refuses a read of it only where the
/// tag [`meets`](ReadDemand::meets) the demand. Two tokens 61 apart share a
/// bit, which can only refuse more, never admit. The store does not know a
/// property from a label: the layer above builds both masks, and a read or a
/// write it does not describe is [`ReadDemand::WHOLE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReadDemand(u64);

impl ReadDemand {
    /// The whole record: met by any change, and meeting any read.
    pub const WHOLE: ReadDemand = ReadDemand(u64::MAX);
    /// The record's labels.
    pub const LABELS: ReadDemand = ReadDemand(1 << 61);
    /// The record's existence alone: met only by a create or a delete of the
    /// record, each of which is tagged whole.
    pub const EXISTS: ReadDemand = ReadDemand(1 << 62);
    /// Nothing at all: the start of a mask built a part at a time.
    pub const NOTHING: ReadDemand = ReadDemand(0);

    /// The property of token `token`.
    #[must_use]
    pub const fn property(token: u32) -> ReadDemand {
        ReadDemand(1u64 << (token % 61))
    }

    /// This mask and `other`'s together.
    #[must_use]
    pub const fn with(self, other: ReadDemand) -> ReadDemand {
        ReadDemand(self.0 | other.0)
    }

    /// Whether a change tagged `tag` changed anything this demands.
    #[must_use]
    pub const fn meets(self, tag: ReadDemand) -> bool {
        self.0 & tag.0 != 0
    }

    /// Whether this is the whole record.
    #[must_use]
    pub const fn is_whole(self) -> bool {
        self.0 == u64::MAX
    }

    /// The mask's bits.
    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }
}

/// Re-exported so the server can print one counter surface without a direct
/// engram-log dependency.
pub use engram_log::FSYNCS;

/// What a conflicted [`Transaction::commit_reporting`] knew at the abort:
/// the first key whose committed version moved past the snapshot, and the
/// transaction's own write-set keys. The escalation path uses these to
/// decide whether a lock can help (only a write-write conflict can be
/// queued behind) and which keys to queue on.
#[derive(Debug)]
pub struct ConflictInfo {
    /// The key(s) validation found moved. Currently the first found.
    pub conflicting: Vec<LogicalKey>,
    /// Every key this transaction intended to write.
    pub write_set: Vec<LogicalKey>,
    /// Where the key was refused as a READ: the commit stamp of the version
    /// the read was validated from, the snapshot's or a later one the read
    /// stands on (ledger L-2522). `None` for a write, a range or a predicate.
    pub read_at: Option<u64>,
    /// The commit stamp that moved the key past it, where validation found
    /// one: the key's newest.
    pub moved_at: Option<u64>,
}

/// Store errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// A plaintext put to a protected KIND. There is no override.
    ProtectedKindPlaintext {
        /// The KIND that was refused.
        kind_byte: u8,
    },
    /// A KIND byte that may not appear in a key at all.
    InvalidKind(u8),
    /// The write reached the log but the log could not be made durable.
    ///
    /// Returned rather than panicked, so the caller decides what follows. The
    /// log is fail-stop: after one failed write or sync it refuses every other,
    /// and the database then follows its fatal policy — the server binary
    /// answers nothing more, stops in order and exits with status 3, and an
    /// embedded database is poisoned (the book's commit-log page). The
    /// write-set is not published, so no reader of this store ever sees it. The
    /// log may hold its records, and the next open then finds it: whether it
    /// stands is not known before.
    Durability(String),
    /// The CAS guard did not match the current committed value.
    ///
    /// Carries what WAS current, so the caller can retry against reality
    /// instead of re-reading — and so a conflict is distinguishable from a
    /// race it lost twice.
    CasMismatch {
        /// The committed value the guard was compared against.
        current: Option<Vec<u8>>,
    },
    /// An optimistic [`Transaction`] lost a conflict at commit: a key in its
    /// read-set or write-set was committed by another transaction AFTER this
    /// one's snapshot (first-committer-wins). The caller retries from a fresh
    /// snapshot — the transaction published nothing.
    Conflict,
    /// A commit's work was told to stop by the layer above
    /// ([`ChangeGuard::walks_on`], ledger L-2773): it published nothing.
    Stopped,
    /// A write through a point-in-time view ([`Store::as_of`]): the past is
    /// read-only.
    ReadOnlySnapshot {
        /// The view's timestamp.
        ts: u64,
    },
    /// A point-in-time view was asked for a timestamp the store cannot
    /// answer exactly: below what compaction may already have retired, or
    /// after the visible clock.
    SnapshotUnavailable {
        /// The timestamp asked for.
        ts: u64,
        /// The lowest timestamp the store can still answer.
        floor: u64,
        /// The visible clock.
        now: u64,
    },
    /// A value could not be sealed at rest: its realm's key was destroyed, or
    /// cannot be produced right now. Nothing was written.
    AtRest(AtRestError),
    /// A row of a realm or namespace outside the key view of the work on
    /// this thread — a statement reaching rows it was never routed to
    /// (remediation plan NEW-1). Nothing of it was read or written.
    OutsideView {
        /// The realm the row belongs to.
        realm: engram_key::Realm,
        /// Its namespace.
        namespace: engram_key::Namespace,
        /// A write, rather than a read.
        write: bool,
    },
    /// A value exists and could not be opened — its key unavailable, or its
    /// envelope refused — so the statement reading it fails rather than
    /// answering without it (remediation plan M26).
    ReadRefused(AtRestError),
    /// Work with no key view installed on its thread, once the store
    /// requires one ([`Store::require_key_views`]): a thread its server
    /// forgot to give a view. Nothing was read or written.
    NoKeyView {
        /// A write, rather than a read.
        write: bool,
    },
    /// A put that would log more than the store's bound for one value
    /// ([`MAX_RECORD_BYTES`], ledger L-2402). Nothing of it was logged or
    /// published.
    RecordTooLarge {
        /// What the put would log: `4 + body + value`.
        bytes: usize,
        /// The bound.
        bound: usize,
    },
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::ProtectedKindPlaintext { kind_byte } => write!(
                f,
                "REFUSED: plaintext put to protected KIND 0x{kind_byte:02x} — the keyspace is \
                 the gate, and there is no override"
            ),
            StoreError::InvalidKind(b) => write!(f, "KIND 0x{b:02x} is not valid in a key"),
            StoreError::AtRest(e) => write!(f, "encryption at rest refused the write: {e}"),
            StoreError::OutsideView { realm, namespace, write } => write!(
                f,
                "REFUSED: realm {}, namespace {} is outside the statement's key view — nothing of it \
                 was {}",
                realm.0,
                namespace.0,
                if *write { "written" } else { "read" }
            ),
            StoreError::ReadRefused(e) => write!(
                f,
                "a value sealed at rest was not opened, so the statement is refused rather than \
                 answered without it: {e}"
            ),
            StoreError::NoKeyView { write } => write!(
                f,
                "REFUSED: a store access with no key view once the store's boot completed — work \
                 after it runs under its statement's view or a named maintenance view; nothing was {}",
                if *write { "written" } else { "read" }
            ),
            StoreError::RecordTooLarge { bytes, bound } => write!(
                f,
                "REFUSED: a record of {bytes} bytes is past the store's bound of {bound} bytes; \
                 nothing of the write was made"
            ),
            StoreError::Durability(e) => write!(
                f,
                "write NOT made durable, and not acknowledged: the running database does not hold it, and whether \
                 it stands is known only when it is opened again ({e})"
            ),
            StoreError::CasMismatch { .. } => {
                write!(f, "CAS guard did not match the current value")
            }
            StoreError::ReadOnlySnapshot { ts } => write!(
                f,
                "REFUSED: a write through a point-in-time view at ts {ts} — the past is read-only"
            ),
            StoreError::SnapshotUnavailable { ts, floor, now } => write!(
                f,
                "no point-in-time view at ts {ts}: the store answers exactly from {floor} to \
                 {now} (compaction may have retired older versions; pin a snapshot to keep one)"
            ),
            StoreError::Conflict => {
                write!(
                    f,
                    "transaction commit lost a conflict — retry from a fresh snapshot"
                )
            }
            StoreError::Stopped => write!(f, "the commit was stopped before it published anything"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Why a recovery refused the log it was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoverError {
    /// The hash chain breaks at `seq`. Replaying past a break would silently
    /// restore a prefix and report it as the database.
    BrokenChain {
        /// First entry whose hash fails.
        seq: u64,
    },
    /// Entries are missing or reordered.
    SequenceGap {
        /// Expected sequence number.
        expected: u64,
        /// Found sequence number.
        found: u64,
    },
    /// An entry's payload does not decode as `body_len | body | value`.
    MalformedPayload {
        /// The offending entry.
        seq: u64,
    },
    /// An entry's value is sealed at rest and this store was given no keys to
    /// open it with. Replaying it as plaintext would answer from ciphertext.
    SealedWithoutKeys {
        /// The first such entry.
        seq: u64,
    },
    /// An entry's value is sealed at rest and did not open.
    AtRest {
        /// The entry.
        seq: u64,
        /// Why.
        error: AtRestError,
    },
    /// An entry holds a value in the clear, and this store seals at rest: it
    /// writes every value with something in it sealed, so a writer without
    /// its keys wrote this one (remediation plan M20). Only an entry an
    /// opt-in adopted may hold one.
    InTheClear {
        /// The entry.
        seq: u64,
    },
    /// At the open that opts a directory in to encryption at rest, a record
    /// the opt-in would adopt in the clear — one before the log's first
    /// adoption beacon, or with none any — or one no beacon covers holds a
    /// value sealed at rest (remediation plan M20, the follow-up L-1308). A
    /// store that does not seal writes none, and an opt-in a crash
    /// interrupted leaves only an adoption beacon before what it sealed: the
    /// directory was sealed, and its log rewritten without its beacons by
    /// someone without the keys.
    SealedAtOptIn {
        /// The entry.
        seq: u64,
    },
    /// A keyed beacon in the log does not authenticate the chain before it:
    /// a record before it was changed, inserted or removed by a writer
    /// without the store's keys, or the beacon was not written with them
    /// (remediation plan NEW-4).
    ForgedBeacon {
        /// The beacon's sequence number.
        seq: u64,
    },
    /// The store's integrity key, which checks the log's beacons, could not
    /// be produced.
    Integrity(AtRestError),
    /// A sealed store's whole log — its records from the first — holds
    /// records and not one beacon (remediation plan NEW-4). Every log this
    /// build writes begins with a beacon, made durable before the open
    /// returns, so a build before keyed beacons wrote it, or a writer without
    /// the keys did. Dropping every record would start the store from
    /// nothing, which would look like an empty database rather than a
    /// refused open.
    Unbeaconed {
        /// How many records the log holds.
        records: u64,
    },
    /// A record is committed at a timestamp past any a store's clock reaches
    /// ([`engram_log::COUNTER_LIMIT`]): a crafted or damaged log. The clock
    /// of a store replaying it advances past every timestamp it holds, and
    /// past that one would run off the end of a `u64`.
    PastTheClock {
        /// The record.
        seq: u64,
        /// The timestamp it carries.
        commit_ts: u64,
    },
    /// A replicated entry commits below what the replica's segments cover
    /// ([`Store::apply_replicated`], ledger L-1967): the clock its open moved
    /// past a file an earlier build wrote (ledger L-1948), or the newest
    /// commit a segment holds or a compaction's output names. Applied there,
    /// a full compaction would cover it without holding it, and the next
    /// open, which skips every log record at or below what the segments
    /// cover, would skip it.
    BelowTheSegments {
        /// The entry.
        seq: u64,
        /// The primary's timestamp it carries.
        commit_ts: u64,
        /// What the replica's segments cover.
        covered: u64,
    },
}

impl std::fmt::Display for RecoverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecoverError::BrokenChain { seq } => write!(
                f,
                "log chain broken at seq {seq} — refusing a partial replay"
            ),
            RecoverError::SequenceGap { expected, found } => {
                write!(f, "log sequence gap: expected {expected}, found {found}")
            }
            RecoverError::MalformedPayload { seq } => {
                write!(f, "malformed log payload at seq {seq}")
            }
            RecoverError::SealedWithoutKeys { seq } => write!(
                f,
                "the log holds values sealed at rest (from seq {seq}) and no key ring was \
                 configured to open them"
            ),
            RecoverError::AtRest { seq, error } => {
                write!(f, "the value logged at seq {seq} did not open: {error}")
            }
            RecoverError::InTheClear { seq } => write!(
                f,
                "the log's record at seq {seq} holds a value in the clear, which a store that \
                 seals at rest never writes: someone without its keys wrote it — refusing to \
                 replay it"
            ),
            RecoverError::SealedAtOptIn { seq } => write!(
                f,
                "the log's record at seq {seq} holds a value sealed at rest where an opt-in to encryption at \
                 rest adopts plaintext, or past its last beacon: a store that does not seal writes none, so \
                 the directory was sealed and its log rewritten without its beacons — refusing the opt-in"
            ),
            RecoverError::ForgedBeacon { seq } => write!(
                f,
                "the log's beacon at seq {seq} does not authenticate the records before it under \
                 this store's keys: they were changed by someone without the keys — refusing to \
                 replay them"
            ),
            RecoverError::Integrity(e) => {
                write!(f, "the store's integrity key, which checks the log's beacons: {e}")
            }
            RecoverError::Unbeaconed { records } => write!(
                f,
                "the log of this store sealed at rest holds {records} record(s) from its first and not \
                 one keyed beacon, where every log this build writes begins with one: a build from \
                 before beacons wrote it, or someone without the keys did — refusing rather than drop \
                 its whole history; move the log aside and start the server binary on the directory once with \
                 --accept-lost-log, which a program that embeds the database has no setting for, to take what \
                 the segments hold"
            ),
            RecoverError::PastTheClock { seq, commit_ts } => write!(
                f,
                "the log's record at seq {seq} is committed at timestamp {commit_ts}, past any a \
                 store's clock reaches: a crafted or damaged log — refusing to replay it"
            ),
            RecoverError::BelowTheSegments { seq, commit_ts, covered } => write!(
                f,
                "the replicated entry at seq {seq} commits at {commit_ts}, below what this store's segments \
                 cover ({covered}): its clock is past its primary's — moved past a segment file an earlier \
                 build wrote, or carried by a compaction since — and an entry applied there would be lost at \
                 its next open. Refusing it; seed the replica again from its primary"
            ),
        }
    }
}

impl std::error::Error for RecoverError {}

/// Opening a store from a durable WAL fails either at the disk (`Io`) or in the
/// replay of the bytes it read back (`Recover`). Kept distinct so a caller can
/// tell "the file would not open" from "the file opened but its history is
/// broken" — the second is a corruption signal, the first an environment one.
#[derive(Debug)]
pub enum OpenWalError {
    /// The WAL file could not be opened, read, or truncated.
    Io(std::io::Error),
    /// The path is not a WAL, or is a format this build cannot read. Distinct
    /// from `Io` because the file is INTACT and deliberately untouched: the
    /// operator pointed at the wrong path, and the right answer is to say so,
    /// not to overwrite it.
    Format(engram_log::WalError),
    /// The bytes replayed, but the recovered chain is broken/gapped/malformed.
    Recover(RecoverError),
}

impl From<engram_log::WalError> for OpenWalError {
    fn from(e: engram_log::WalError) -> Self {
        match e {
            engram_log::WalError::Io(io) => OpenWalError::Io(io),
            other => OpenWalError::Format(other),
        }
    }
}

/// How a paged store is opened with its log
/// ([`Store::open_paged_dir_with_wal_opts`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct PagedLogOpen {
    /// Take the segments alone when the log does not stand on the point they
    /// were checkpointed at (`--accept-lost-log`, ledger L-2188): every write
    /// committed after it is lost.
    pub accept_lost_log: bool,
}

/// What an open that took the segments alone over a lost log set aside
/// (`--accept-lost-log`, ledger L-2188).
#[derive(Debug, Clone)]
pub struct LostLog {
    /// The point the segments stand on. The lost log held every record from
    /// `point.anchor.first_seq` on: every write committed after
    /// `point.segments_upto` that was not in a segment.
    pub point: engram_log::LogPoint,
    /// The log found in its place, kept under this name; `None` when there
    /// was none, or it held no record.
    pub set_aside: Option<std::path::PathBuf>,
    /// Where the log found started.
    pub found_first_seq: u64,
    /// The records the log found held.
    pub found_records: u64,
}

/// Why a paged directory could not be opened WITH its WAL
/// ([`Store::open_paged_dir_with_wal`]).
#[derive(Debug)]
pub enum OpenPagedWalError {
    /// The segment directory could not be read or a segment file refused.
    Paged(std::io::Error),
    /// The WAL could not be opened, or its records did not replay.
    Wal(OpenWalError),
    /// The point the segments recorded in the log ([`engram_log::LogPoint`],
    /// ledger L-2188) is there and cannot be read: torn, altered, or tagged
    /// otherwise than the store's keys require.
    Point(String),
    /// The log does not stand on the point the segments were checkpointed at
    /// (ledger L-2188): another database's log, a copy from before or after
    /// the one they stand on, or a new one where the log was lost. Nothing
    /// was replayed.
    LogNotTheSegments(Box<LogMismatch>),
}

/// A log that does not stand on the point a paged store's segments were
/// checkpointed at ([`OpenPagedWalError::LogNotTheSegments`], ledger L-2188).
#[derive(Debug)]
pub struct LogMismatch {
    /// The log found.
    pub wal: std::path::PathBuf,
    /// The point the segments stand on.
    pub point: engram_log::LogPoint,
    /// The anchor of the log found, and the records it holds; `None` when
    /// there is no log at all.
    pub found: Option<(engram_log::WalAnchor, u64)>,
    /// The point's file.
    pub point_file: std::path::PathBuf,
    /// What the log directory's owner marker says: `Some(true)` this store,
    /// `Some(false)` another, `None` no marker.
    pub owner: Option<bool>,
}

impl std::fmt::Display for OpenPagedWalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenPagedWalError::Paged(e) => write!(f, "paged directory: {e}"),
            OpenPagedWalError::Wal(e) => write!(f, "paged WAL: {e}"),
            OpenPagedWalError::Point(e) => write!(f, "the log point: {e}"),
            OpenPagedWalError::LogNotTheSegments(m) => write!(
                f,
                "the log {} is not the one this directory's segments stand on: they stand on the log from \
                 record {} on, which holds every commit after commit time {}, and {}. Nothing was replayed. Put the \
                 right log in place. If it is lost, restore from a backup, or start the server binary on the \
                 directory once with --accept-lost-log, which a program that embeds the database has no setting \
                 for, to take the segments alone, losing every write committed after commit time {}",
                m.wal.display(),
                m.point.anchor.first_seq,
                m.point.segments_upto,
                match m.found {
                    None => "there is no log there: it is lost".to_string(),
                    Some((a, n)) => format!(
                        "this log starts at record {} with {n} record(s): another database's log, a copy from \
                         before or after the right one, or a new one where the log was lost{}{}",
                        a.first_seq,
                        match m.owner {
                            Some(false) => " (its directory is marked as another store's)",
                            _ => "",
                        },
                        if a.first_seq > m.point.anchor.first_seq {
                            format!(
                                ". It starts past the point: if, and only if, a build older than this one, which \
                                 records no point, has run this store since, remove {} and start again; the log is \
                                 then taken as one from before points, and a point is recorded",
                                m.point_file.display()
                            )
                        } else {
                            String::new()
                        }
                    ),
                },
                m.point.segments_upto
            ),
        }
    }
}

impl std::error::Error for OpenPagedWalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            OpenPagedWalError::Paged(e) => Some(e),
            OpenPagedWalError::Wal(e) => Some(e),
            OpenPagedWalError::Point(_) | OpenPagedWalError::LogNotTheSegments(_) => None,
        }
    }
}

impl std::fmt::Display for OpenWalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenWalError::Io(e) => write!(f, "WAL i/o error: {e}"),
            OpenWalError::Format(e) => write!(f, "{e}"),
            OpenWalError::Recover(e) => write!(f, "WAL replay failed: {e}"),
        }
    }
}

impl std::error::Error for OpenWalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            OpenWalError::Io(e) => Some(e),
            OpenWalError::Format(e) => Some(e),
            OpenWalError::Recover(e) => Some(e),
        }
    }
}

impl From<std::io::Error> for OpenWalError {
    fn from(e: std::io::Error) -> Self {
        OpenWalError::Io(e)
    }
}

impl From<RecoverError> for OpenWalError {
    fn from(e: RecoverError) -> Self {
        OpenWalError::Recover(e)
    }
}

// ─── MVCC state ─────────────────────────────────────────────────────────────

/// A logical key: everything except the commit timestamp.
pub(crate) type LogicalKey = Vec<u8>;

/// `record`, an encoded record, cut to its property `prop`: the record
/// holding that property alone, or none where it lacks it (or does not
/// decode, which a read of it answers as absent too).
fn record_cut_to(record: &[u8], prop: u32) -> Vec<u8> {
    let mut cut = Record::new();
    if let Some(value) = record::get_property(record, PropertyId(prop)) {
        cut.set(PropertyId(prop), value);
    }
    cut.encode()
}

/// A tail row as a read of column `prop` at `ts` takes it (ledger L-2116):
/// its newest version at or below `ts`, its record cut to the column — the
/// column's value alone, or no property where the record lacks it. A
/// tombstone stays one, and a value still sealed at rest is taken as it is,
/// to be opened as the read opens any; none where every version is newer
/// than `ts`, so the key resolves from what is older. What the read holds of
/// the row, and is charged for, is then the column.
fn tail_row_for_column(versions: &[Version], ts: u64, prop: u32) -> Option<Version> {
    let v = versions.iter().rev().find(|v| v.commit_ts <= ts)?;
    let Some(bytes) = v.value.as_ref().filter(|_| !v.at_rest) else {
        return Some(v.clone());
    };
    Some(Version {
        commit_ts: v.commit_ts,
        value: Some(std::sync::Arc::from(record_cut_to(bytes, prop))),
        sealed: v.sealed,
        at_rest: false,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Version {
    pub(crate) commit_ts: u64,
    /// `None` is a tombstone. A deletion is a WRITE — readers below the
    /// tombstone's timestamp still see the old value, which is what makes
    /// deletion safe under concurrent readers.
    ///
    /// Behind an `Arc` so that carrying a version around is a refcount bump
    /// rather than a copy of the record's bytes. Those bytes are produced once
    /// by `Record::encode` and were then copied twice more: into the log
    /// payload, and again into the tail. This removes the third.
    ///
    /// It also makes `Segment::get_at`'s clone free, which is a READ-path win
    /// on every sealed-segment hit, and makes the compactor's `cloned_entries`
    /// share bytes instead of duplicating a segment's worth of them.
    ///
    /// The ON-DISK bytes are unchanged: `sst::encode_entry` writes the slice
    /// either way, which is what the round-trip byte-identity test pins.
    pub(crate) value: Option<std::sync::Arc<[u8]>>,
    pub(crate) sealed: bool,
    /// The value is STILL SEALED AT REST: ciphertext as it came off disk. A
    /// paged segment's blocks are cached this way, so a reader opens only the
    /// version it actually reads — a block of a hundred rows serving one row
    /// costs one open, not a hundred (security plan P8). A keyless store (a
    /// replica verifying a stream it cannot read) holds these too, and never
    /// opens them.
    pub(crate) at_rest: bool,
}

impl Version {
    /// This version BORROWED, as a reader sees it ([`VersionRef`]).
    #[inline]
    pub(crate) fn view(&self) -> VersionRef<'_> {
        VersionRef {
            commit_ts: self.commit_ts,
            value: self.value.as_deref(),
            sealed: self.sealed,
            at_rest: self.at_rest,
        }
    }

    /// The value at `key` for a READER — opened, when it is still sealed at
    /// rest, with `at_rest`'s keys, through the thread's key view. A shredded
    /// value reads as absent. A value still sealed with no keys to open it, a
    /// key that cannot be produced, or one that does not authenticate is never
    /// answered with ciphertext: the read paths have no error to return, so
    /// the refusal is latched in the key view and the statement fails with it
    /// ([`key_view`]) — a wrong answer is worse than none.
    #[inline]
    pub(crate) fn readable(
        &self,
        at_rest: Option<&at_rest::AtRest>,
        key: &[u8],
    ) -> Option<std::borrow::Cow<'_, [u8]>> {
        self.view().readable(at_rest, key)
    }

    /// [`Version::readable`] for one value of a RUN of reads — a scan, a
    /// gather, a span walk — opened through the run's `opener`, which asks
    /// the key ring once for each key the run meets, not once for each value
    /// (remediation plan V5). `None` for a store without keys.
    #[inline]
    pub(crate) fn readable_in(
        &self,
        opener: &mut Option<at_rest::Opener<'_>>,
        key: &[u8],
    ) -> Option<std::borrow::Cow<'_, [u8]>> {
        self.view().readable_in(opener, key)
    }

    /// Whether this version is live for a walk of a run that reads NO value
    /// — a count, a derived structure's rebuild — decided without opening a
    /// value still sealed at rest when `covered`: it was read from a source
    /// whose keyed integrity check already authenticated it (a block of a
    /// keyed segment file, a resident segment, the tail), so only whether its
    /// key is destroyed is left to ask ([`at_rest::Opener::live`]; the
    /// owner's decision of 2026-10-17, item 28). Uncovered — a block of a
    /// file adopted in the clear at an opt-in — or with no keys, it is opened
    /// as [`Version::readable_in`] opens it, and refused where that refuses.
    #[inline]
    pub(crate) fn live_in(&self, opener: &mut Option<at_rest::Opener<'_>>, key: &[u8], covered: bool) -> bool {
        self.view().live_in(opener, key, covered)
    }
}

/// A version as a reader sees it, BORROWED (ledger L-2391): from a resident
/// chain's [`Version`] ([`Version::view`]), or read in place from a block of
/// the paged store's cache ([`sst::FlatVersions`]), whose bytes it does not
/// copy. Its value is the stored bytes, sealed at rest where `at_rest` says;
/// [`VersionRef::readable`] and its siblings open it as [`Version`]'s did,
/// and [`VersionRef::to_version`] copies it where it must outlive the read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VersionRef<'a> {
    pub(crate) commit_ts: u64,
    /// `None` is a tombstone.
    pub(crate) value: Option<&'a [u8]>,
    pub(crate) sealed: bool,
    /// The value is still sealed at rest, as it came off disk.
    pub(crate) at_rest: bool,
}

impl<'a> VersionRef<'a> {
    /// See [`Version::readable`].
    #[inline]
    pub(crate) fn readable(&self, at_rest: Option<&at_rest::AtRest>, key: &[u8]) -> Option<std::borrow::Cow<'a, [u8]>> {
        let v = self.value?;
        if !self.at_rest {
            return Some(std::borrow::Cow::Borrowed(v));
        }
        open_on_read(at_rest, key, v)
    }

    /// See [`Version::readable_in`].
    #[inline]
    pub(crate) fn readable_in(
        &self,
        opener: &mut Option<at_rest::Opener<'_>>,
        key: &[u8],
    ) -> Option<std::borrow::Cow<'a, [u8]>> {
        let v = self.value?;
        if !self.at_rest {
            return Some(std::borrow::Cow::Borrowed(v));
        }
        open_in_run(opener.as_mut(), key, v)
    }

    /// See [`Version::live_in`].
    #[inline]
    pub(crate) fn live_in(&self, opener: &mut Option<at_rest::Opener<'_>>, key: &[u8], covered: bool) -> bool {
        let Some(v) = self.value else {
            return false;
        };
        if !self.at_rest {
            return true;
        }
        match opener.as_mut().filter(|_| covered) {
            Some(o) => live_in_run(o, key, v),
            None => self.readable_in(opener, key).is_some(),
        }
    }

    /// This version owned: its value copied, for a reader that keeps it past
    /// the block it was read from (a point read's answer, compaction's input).
    pub(crate) fn to_version(self) -> Version {
        Version {
            commit_ts: self.commit_ts,
            value: self.value.map(std::sync::Arc::from),
            sealed: self.sealed,
            at_rest: self.at_rest,
        }
    }
}

/// One key's versions, oldest first, as a scan hands them to its caller
/// BORROWED (ledger L-2391): a resident chain, or a paged block's in place.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Chain<'a> {
    Resident(&'a [Version]),
    Flat(sst::FlatVersions<'a>),
}

impl<'a> Chain<'a> {
    /// Each version, oldest first.
    pub(crate) fn iter(&self) -> ChainIter<'a> {
        match *self {
            Chain::Resident(vs) => ChainIter::Resident(vs.iter()),
            Chain::Flat(f) => ChainIter::Flat(f.iter()),
        }
    }

    /// How many versions.
    pub(crate) fn len(&self) -> usize {
        match self {
            Chain::Resident(vs) => vs.len(),
            Chain::Flat(f) => f.len(),
        }
    }

    /// Whether there are none.
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The newest version: the last in the chain's order, read in a paged
    /// block where its index records it begins ([`sst::FlatVersions::newest`]).
    pub(crate) fn last(&self) -> Option<VersionRef<'a>> {
        match *self {
            Chain::Resident(vs) => vs.last().map(Version::view),
            Chain::Flat(f) => f.newest(),
        }
    }

    /// The newest version committed at or before `ts`: the last in the chain's
    /// order that was, as `iter().rev().find(|v| v.commit_ts <= ts)` answered
    /// over a vector.
    ///
    /// A paged block's chain whose newest version is at or below `ts` — a
    /// read at the clock of any key not written since the read took its
    /// point — answers that version where the block's index records it,
    /// stepping over none of the versions before it, however many the key
    /// holds. One whose newest is above `ts` is walked, every version: the
    /// segment's checks do not hold a chain's versions to ascend, so the walk
    /// answers the last in the chain's order at or below `ts`, as a vector's
    /// search from its end does, rather than stopping at the first above it.
    /// Counted, the versions a flat chain's answer stepped over:
    /// `store.flat versions stepped`.
    pub(crate) fn newest_at(&self, ts: u64) -> Option<VersionRef<'a>> {
        match *self {
            Chain::Resident(vs) => vs.iter().rev().find(|v| v.commit_ts <= ts).map(Version::view),
            Chain::Flat(f) => {
                let newest = f.newest()?;
                if newest.commit_ts <= ts {
                    counted!("store.flat versions stepped");
                    return Some(newest);
                }
                counted!("store.flat versions stepped", f.len() as u64);
                f.iter().filter(|v| v.commit_ts <= ts).last()
            }
        }
    }

    /// The chain owned: every value copied.
    pub(crate) fn to_vec(self) -> Vec<Version> {
        match self {
            Chain::Resident(vs) => vs.to_vec(),
            Chain::Flat(f) => f.iter().map(|v| v.to_version()).collect(),
        }
    }
}

/// See [`Chain::iter`].
#[derive(Debug, Clone)]
pub(crate) enum ChainIter<'a> {
    Resident(std::slice::Iter<'a, Version>),
    Flat(sst::FlatVersionsIter<'a>),
}

impl<'a> Iterator for ChainIter<'a> {
    type Item = VersionRef<'a>;

    fn next(&mut self) -> Option<VersionRef<'a>> {
        match self {
            ChainIter::Resident(it) => it.next().map(Version::view),
            ChainIter::Flat(it) => it.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            ChainIter::Resident(it) => it.size_hint(),
            ChainIter::Flat(it) => it.size_hint(),
        }
    }
}

/// The cold half of [`Version::live_in`].
#[cold]
#[inline(never)]
fn live_in_run(opener: &mut at_rest::Opener<'_>, key: &[u8], stored: &[u8]) -> bool {
    match opener.live(key, stored) {
        Ok(live) => live,
        Err(e) => key_view::refuse_read(e).is_some(),
    }
}

/// The cold half of [`Version::readable_in`]: [`open_on_read`] through the
/// run's opener.
#[cold]
#[inline(never)]
fn open_in_run(
    opener: Option<&mut at_rest::Opener<'_>>,
    key: &[u8],
    stored: &[u8],
) -> Option<std::borrow::Cow<'static, [u8]>> {
    let Some(opener) = opener else {
        return open_on_read(None, key, stored);
    };
    match opener.open(key, stored) {
        Ok(at_rest::Opened::Plain(p)) => Some(std::borrow::Cow::Owned(p)),
        Ok(at_rest::Opened::Shredded) => None,
        Err(e) => key_view::refuse_read(e),
    }
}

/// The cold half of [`Version::readable`]: open a value sealed at rest. A
/// value that does not open is refused through the key view, which fails the
/// statement reading it (remediation plan M26) — it never panics a statement.
#[cold]
#[inline(never)]
fn open_on_read(
    at_rest: Option<&at_rest::AtRest>,
    key: &[u8],
    stored: &[u8],
) -> Option<std::borrow::Cow<'static, [u8]>> {
    let Some(ar) = at_rest else {
        return key_view::refuse_read(AtRestError::Unavailable(
            "the store was opened without the key ring that sealed its values".into(),
        ));
    };
    match ar.open_value(key, stored) {
        Ok(Some(p)) => Some(std::borrow::Cow::Owned(p)),
        Ok(None) => None,
        Err(e) => key_view::refuse_read(e),
    }
}

#[derive(Default)]
struct Locks {
    /// Held locks, by logical key.
    held: BTreeMap<LogicalKey, ()>,
    /// FIFO waiters per key, identified — FAIRNESS IS CORRECTNESS here, not
    /// politeness: with a racy wake order the same contender can win repeatedly
    /// and the others starve, which in the incumbent's chit pattern showed up
    /// as a worker that never acquired in 25 rounds.
    ///
    /// Entries carry a waiter id, because a waiter must be able to find and
    /// REFRESH its own entry on re-poll. The first version stored bare wakers
    /// and set a `queued` flag once — so a waiter woken and then beaten to the
    /// lock (a fresh contender can BARGE between the wake and the re-poll)
    /// would see the lock held, decline to re-register, and never be woken
    /// again. A LOST WAITER: its task blocks forever and the run stalls. The
    /// canary that exposed it was "wake every waiter", where losing the
    /// re-poll race is the common case rather than the barging corner.
    waiters: BTreeMap<LogicalKey, VecDeque<(u64, Waker)>>,
    next_waiter_id: u64,
}

/// The commit clock's VISIBILITY side: which allocated timestamps have been
/// published to the tail, in order.
///
/// Timestamps are allocated under the log latch (so log order is commit
/// order) but PUBLISHED into the sharded tail by each writer on its own,
/// after the latch is released — so ts 101 can land in its shard before ts
/// 100 lands in its. A reader must not snapshot at 101 until 100 is there
/// too, or its snapshot would be judged current while missing a version it
/// covers (the derived structures stamp themselves with exactly this clock).
/// `visible_ts` is the highest ts such that EVERY ts at or below it is in the
/// tail; `pending` holds the ones published out of order, waiting for the
/// gap below them to close.
struct Visibility {
    /// One slot per in-flight timestamp, indexed `ts % VISIBILITY_RING`:
    /// holds `ts` once that timestamp's writer has published, 0 otherwise.
    /// A writer stores its own slot (one atomic write, no latch), then
    /// advances the visible clock over every consecutive published slot with
    /// a CAS — several writers may advance at once; the CAS keeps the clock
    /// monotone and the slot values keep each advance honest. The ring must
    /// be larger than the number of timestamps that can be allocated but not
    /// yet published, i.e. the number of concurrent writers; a writer that
    /// laps the ring waits for the clock to catch up first.
    ring: Vec<std::sync::atomic::AtomicU64>,
}

/// In-flight timestamps the visibility ring can hold — far more than any
/// worker pool, so a writer never waits on it in practice.
const VISIBILITY_RING: usize = 4096;

/// A commit timestamp between allocation and publish. Dropping it publishes
/// the timestamp to the visible clock — on the success path after the tail
/// insert, and on every other path too (an error return, a panic's unwind),
/// so an allocated timestamp can never hold the clock back for ever.
struct CommitSlot<'a> {
    store: &'a Store,
    ts: u64,
}

impl CommitSlot<'_> {
    /// The success path: publish, then WAIT until the visible clock has
    /// passed this timestamp — so "the write returned" means "every reader
    /// on every worker can see it", the read-your-writes every acknowledged
    /// write promises. The wait is for earlier, slower allocators only (the
    /// clock advances in order) and is normally zero iterations.
    fn finish(self) {
        use std::sync::atomic::Ordering;
        let (store, ts) = (self.store, self.ts);
        drop(self); // publishes
        let mut waited = 0u32;
        while store.inner.visible_ts.load(Ordering::Acquire) < ts {
            // SELF-HELP, not just a wait — every waiter re-drives the clock.
            // Publishers alone cannot be trusted to: publisher A can store
            // its slot, see the gap below it and return; publisher B fills
            // that gap, advances to its own stamp, and its load of A's slot
            // races A's store — misses it, returns. Both are done, the clock
            // is stuck one below A, and A's wait here would spin for ever
            // (measured: a permanent whole-server write stall). A's own slot
            // is visible to A by program order, so one advance from here
            // resolves it.
            store.advance_visible();
            backoff(&mut waited);
            stall_report(&mut waited, || {
                format!(
                    "CommitSlot::finish waiting for visible {} to reach ts {} (next_ts {})",
                    store.inner.visible_ts.load(Ordering::Relaxed),
                    ts,
                    store.inner.next_ts.load(Ordering::Relaxed),
                )
            });
        }
    }
}

/// One step of a bounded spin-then-yield wait. The waits in this file are
/// for other writers' microseconds, but a writer can be blocked behind a
/// long merge holding every shard's read latch; spinning through that would
/// burn a core for milliseconds, so past a few dozen spins the waiter yields.
fn backoff(waited: &mut u32) {
    if *waited < 64 {
        std::hint::spin_loop();
    } else {
        std::thread::yield_now();
    }
    *waited = waited.saturating_add(1);
}

/// A spin wait that has gone on for millions of iterations is a wedge, not
/// a wait — report it ONCE (per call site instance) with enough state to
/// name the stuck clock, instead of burning a core silently for ever. The
/// threshold is far above any legitimate wait (a merge holds latches for
/// milliseconds; this fires after ~tens of seconds of spinning).
fn stall_report(waited: &mut u32, msg: impl FnOnce() -> String) {
    const REPORT_AT: u32 = 30_000_000;
    if *waited == REPORT_AT {
        engram_observe::log_warn!("[engram-store] STALL: {}", msg());
    }
}

impl Drop for CommitSlot<'_> {
    fn drop(&mut self) {
        self.store.publish_ts(self.ts);
    }
}

/// The commit log and the state that must move with it.
struct LogState {
    /// The WAL rule is LOG THEN PUBLISH: an entry is appended before the
    /// version becomes visible, so after a crash the log is always a superset
    /// of the memtable and recovery is a pure REDO. The other order loses
    /// acknowledged writes — the crash tests kill at both boundaries.
    log: CommitLog,
    /// RECENT COMMITS: `(ts, key, is_put)` for the newest writes, oldest first.
    ///
    /// OCC validation asks exactly one question per key — did anyone commit to
    /// it after my snapshot — and answered it with a point lookup per key,
    /// under the global commit latch. That makes commit cost O(read set) at the
    /// one serialisation point that cannot be parallelised, which is why a
    /// statement whose MATCH materialised many rows got slower as workers were
    /// added rather than faster.
    ///
    /// Every write allocates its ts under THIS latch (`Store::allocate` returns
    /// the guard and the slot together), so a ring appended at allocation is
    /// ts-monotone and complete by construction. Validation can then answer
    /// from the window in O(window) instead of O(read set) — and the window is
    /// the number of commits since the reader's snapshot, which for a short
    /// transaction is small however much it read.
    ///
    /// Each entry carries a TAG, what the commit changed of the key, which a
    /// read is validated by (ledger L-2522, [`ReadDemand`]).
    window: std::collections::VecDeque<WindowEntry>,
    /// Entries the window may hold. Past this the oldest are dropped and
    /// `window_low` rises, which is what makes the fallback necessary.
    window_cap: usize,
    /// The oldest ts the window still describes. A transaction whose snapshot
    /// is older than this cannot be answered from the window — the entries it
    /// would need have been dropped — and falls back to the point loop.
    /// Written under this latch, and read without it by a commit that would
    /// know before it takes the latch whether it is older than the window
    /// ([`Transaction::walk_ahead`], ledger L-2773).
    window_low: Arc<std::sync::atomic::AtomicU64>,
}

impl LogState {
    /// The sync a commit pays for itself, the log latch held: nothing but a
    /// mark under group commit, which cannot fail. So an error here is this
    /// commit's own. It is told that it is not durable and is not published,
    /// though its records may be in the file and stand at the next open.
    /// NOTHING IS WRITTEN BEHIND THEM: the log is latched, whatever failed,
    /// and refuses every later write and sync until it is opened again.
    fn own_sync(&mut self) -> std::io::Result<()> {
        let synced = self.log.sync();
        if let Err(e) = &synced {
            self.log.fail_sink(&format!("a commit's own sync failed: {e}"));
        }
        synced
    }

    /// Whether the window holds everything committed after `at`. One that
    /// holds nothing never does.
    fn reaches(&self, at: u64) -> bool {
        self.window_cap > 0 && at >= self.window_low.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The window no longer describes anything at or below `ts`. Written
    /// under this latch alone, so the load and the store need be no one step.
    fn dropped_to(&self, ts: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        self.window_low.store(self.window_low.load(Relaxed).max(ts + 1), Relaxed);
    }

    /// Record a committed write in the recent-commit window.
    ///
    /// Called with the log latch HELD, at the moment the ts is allocated, so
    /// the window is ts-monotone and complete: no write can allocate between a
    /// record and the next. `tag` is what the write changed of the key, the
    /// whole of it where the writer does not say ([`ReadDemand::WHOLE`]).
    fn note_commit(&mut self, ts: u64, key: LogicalKey, is_put: bool, tag: ReadDemand) {
        if self.window_cap == 0 {
            return;
        }
        self.window.push_back(WindowEntry { ts, key, is_put, tag });
        while self.window.len() > self.window_cap {
            if let Some(dropped) = self.window.pop_front() {
                // The window no longer describes anything at or below this, so
                // a reader whose snapshot is older must take the point loop.
                self.dropped_to(dropped.ts);
            }
        }
    }

    /// What was committed to each key after `at`, which the window reaches.
    fn moves_after(&self, at: u64) -> BTreeMap<LogicalKey, KeyMoves> {
        let mut m: BTreeMap<LogicalKey, KeyMoves> = BTreeMap::new();
        for e in self.window.range(self.window.partition_point(|e| e.ts <= at)..) {
            match m.get_mut(&e.key) {
                Some(moves) => moves.add(e.ts, e.is_put, e.tag),
                None => {
                    m.insert(e.key.clone(), KeyMoves::new(e.ts, e.is_put, e.tag));
                }
            }
        }
        m
    }
}

/// One committed write in the recent-commit window ([`LogState`]).
struct WindowEntry {
    /// Its commit stamp.
    ts: u64,
    /// The key it wrote.
    key: LogicalKey,
    /// Whether it was a put rather than a tombstone.
    is_put: bool,
    /// What it changed of the key (ledger L-2522).
    tag: ReadDemand,
}

/// What the commits after a transaction's snapshot did to one key, gathered
/// from the commit window for its validation (ledger L-2522).
struct KeyMoves {
    /// The newest commit's stamp, and whether it was a put.
    newest: (u64, bool),
    /// The oldest commit's stamp and tag.
    first: (u64, ReadDemand),
    /// Every later commit's stamp and tag, oldest first: empty, and so not
    /// allocated, for a key committed to once.
    more: Vec<(u64, ReadDemand)>,
}

impl KeyMoves {
    fn new(ts: u64, is_put: bool, tag: ReadDemand) -> KeyMoves {
        KeyMoves {
            newest: (ts, is_put),
            first: (ts, tag),
            more: Vec::new(),
        }
    }

    /// Another commit to the key, later than every one held.
    fn add(&mut self, ts: u64, is_put: bool, tag: ReadDemand) {
        self.newest = (ts, is_put);
        self.more.push((ts, tag));
    }

    /// What the commits after `at` changed of the key, together.
    fn changed_after(&self, at: u64) -> ReadDemand {
        let mut tag = ReadDemand::NOTHING;
        if self.first.0 > at {
            tag = tag.with(self.first.1);
        }
        for &(ts, t) in &self.more {
            if ts > at {
                tag = tag.with(t);
            }
        }
        tag
    }
}

/// Bytes copied into a log payload — the concatenation `log_payload` performs.
///
/// Process-wide and `Relaxed`: it is an instrument for a sizing decision, not a
/// correctness signal. See `log_payload` for what it is deciding.
pub static LOG_BYTES_COPIED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Spilled segments synced, each ONCE, at its end ([`Store::spill_bulk_write`]):
/// a spill syncs no piece in between, so this rises by exactly one a segment.
pub static SPILL_SYNCS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Versions the seals of this process moved out of a write tail: over the
/// seals, how many a seal took.
pub static SEALED_VERSIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Microseconds seals waited for the log latch, by the clock their store was
/// given ([`Store::set_seal_clock`]; 0 without one): behind a commit or a
/// checkpoint that held it, before the seal held anybody out.
pub static SEAL_LOG_LATCH_WAIT_MICROS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Microseconds seals held the log latch, and so every writer, while they
/// waited for commits already in the log to reach the tail and for readers to
/// leave its shards.
pub static SEAL_DRAIN_WAIT_MICROS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Microseconds seals held every shard of the tail, and so every writer and
/// every reader of it: the moving of its rows into a segment (ledger L-2690).
pub static SEAL_MOVE_MICROS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The longest one seal held writers out, in microseconds: from its taking
/// the log latch until it let go of it.
pub static SEAL_WRITERS_HELD_MAX_MICROS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Bytes of compacted segment a paged compaction handed the write pacer
/// ([`Store::set_write_pacer`]): the whole output while a pacer is installed,
/// nothing while none is.
pub static COMPACTION_PACED_BYTES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Bytes paged compactions wrote: the size of each compacted segment file,
/// summed as each is published (ledger L-2129). A paged compaction rewrites
/// every segment, so on copy-on-write storage with snapshots each one grows
/// the disk by about the store's size: this is the figure to watch.
pub static COMPACTION_WRITTEN_BYTES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The size of the segment file the last paged compaction wrote (ledger
/// L-2129): about the store's size, under the full compaction it runs.
pub static COMPACTION_LAST_OUTPUT_BYTES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// What the paged compaction running now holds of the rows it merges: the
/// resident segments it dissolved and the chunk it is merging (ledger
/// L-2130). Zero while none runs. What the merge's observer, which reserves
/// a compaction's memory under the build budget, measures it by.
pub static COMPACTION_MERGE_HELD_BYTES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Recent commits the validator may answer from before falling back to a point
/// lookup per key.
///
/// Sized so a short transaction's window is covered while the memory stays
/// trivial: an entry is a ts, a key and a bool, and 64k of them is a few MB.
/// A long-running transaction falls back, which is correct and is exactly the
/// case where the point loop is the cheaper answer anyway.
const COMMIT_WINDOW_CAP: usize = 65_536;

/// Rows of the tail one window of a span read copies out at most (see
/// `ShardedTail::window_copied_at`): a span holding more of the tail is read in
/// windows that end where a window's copy did, so no read copies, or holds
/// the latches over, more than this many of the tail's rows at once
/// (ledgers L-2095, L-2102).
///
/// Sized against what the copy COSTS, not what it would like. A `LogicalKey`
/// plus its chain is on the order of 100 B — the versions' values are shared
/// with the tail, not copied — so 64K rows is a few megabytes per concurrent
/// span read, affordable per worker; and a window's copy takes each of the
/// 64 shard latches for a descent of at most 1,024 rows. It declined past
/// this, and the declined read held every shard's latch for its whole walk:
/// a full-span rebuild over a tail of more than this held every writer.
const TAIL_COPYOUT_CAP: usize = 65_536;

/// The most a put may log for one value: `4 + body + value`, the payload a
/// log record of it carries (ledger L-2402). A record holds every property
/// of its node or relationship, and a payload past 4 GiB wrapped its length
/// in the log's frame: the next open took the frame for a torn tail and cut
/// the log there, every write acknowledged after it lost with it. A put past
/// this is refused by name ([`StoreError::RecordTooLarge`]) before anything
/// of it is logged or published. It also keeps a key's body clear of
/// `PAYLOAD_AT_REST`, the top bit of the word that carries the body's length.
/// A record a store already holds past it is read, replayed, compacted and
/// restored as before: only a new put is refused.
pub const MAX_RECORD_BYTES: usize = 1 << 30;

/// Puts refused past [`MAX_RECORD_BYTES`] (ledger L-2402), process-wide:
/// `engram_store_records_refused_past_bound_total`.
pub static RECORDS_REFUSED_PAST_BOUND: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Bytes a row-form column read may hold in its override map before it
/// declines to the caller's per-member gather (`resolve_rows_only`). The row
/// budget is `factor × |members|`, and for a wide label that is a lot of
/// bytes: the production Basin enrichment count walked up to 1.2M rows
/// of ~2 KB records into the map — 2 to 3.8 GB per execution, the transient
/// that OOM-killed the 12Gi pod — and then declined anyway. A quarter of a
/// gigabyte is far above what any label-sized read holds and far below the
/// envelope's headroom.
const COLUMN_SCAN_BYTE_BUDGET: usize = 256 << 20;

/// A hook told the name of each phase of a paged compaction as the compaction
/// reaches it — see [`Store::set_phase_hook`].
pub type PhaseHook = Arc<dyn Fn(&'static str) + Send + Sync>;

/// What a test runs between two windows of a span walk — see
/// [`Store::set_span_window_hook`].
pub type SpanWindowHook = Arc<dyn Fn() + Send + Sync>;

/// Paces a bulk background write: told the size of each chunk as it is
/// written, it may block to hold the writer to a rate. See
/// [`Store::set_write_pacer`].
pub type WritePacer = Arc<dyn Fn(u64) + Send + Sync>;

/// One segment a spill wrote: the resident segment it came from (matched by
/// identity at install), the paged segment reading its file, the file, and
/// the WAL boundary it makes durable.
struct SpilledSegment {
    resident: std::sync::Arc<SealedSegment>,
    paged: std::sync::Arc<SealedSegment>,
    path: std::path::PathBuf,
    log_upto: u64,
}

/// What a spill did ([`Store::spill_sealed_into_report`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpillReport {
    /// The resident segments it converted to paged ones.
    pub converted: usize,
    /// The commit-log boundary it made durable: the greatest `log_upto`
    /// among the segments it converted, `None` when none carried one
    /// ([`Store::spill_sealed_into_reporting`]).
    pub durable_below: Option<u64>,
    /// What the converted segments held resident, in bytes: what the spill
    /// gives back of them as it returns ([`Store::spill_holds`]). A planned
    /// segment a compaction absorbed meanwhile is not in it: it left the
    /// sealed set at that compaction's install, and its memory leaves as the
    /// spill returns, its plan the last to hold it, which gives it back then.
    pub gave_back: u64,
    /// The bytes the commit log had appended in all at the newest converted
    /// segment's seal: what the log holds below `durable_below` is this less
    /// what it has released ([`engram_log::LogBytes::released`]). Zero when
    /// `durable_below` is `None`.
    pub log_bytes_upto: u64,
}

/// What a running spill and the pass it runs in hold, and what spills and
/// passes have given back, read as one ([`Store::take_spill_reading`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpillReading {
    /// What the running spill holds ([`Store::spill_holds`]).
    pub holds: SpillHolds,
    /// The pass under way, if one is ([`Store::log_release_pending`]).
    pub pass: Option<LogReleasePending>,
    /// The commit log's length, its next sequence number
    /// ([`engram_log::LogBytes::len`]).
    pub log_len: u64,
    /// The bytes the commit log holds in memory
    /// ([`engram_log::LogBytes::held`]).
    pub log_held: u64,
    /// The bytes the commit log has let go of from memory in all
    /// ([`engram_log::LogBytes::released`]).
    pub log_released: u64,
    /// What spills and the log's releases gave back while a pass counted,
    /// since the last reading that took it: 0 from
    /// [`Store::spill_reading`], which takes nothing.
    pub given_back: u64,
}

/// What a running spill gives back when it returns ([`Store::spill_holds`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpillHolds {
    /// What the planned segments hold resident, in bytes: held until the
    /// spill returns, whether its install converted them, a compaction
    /// absorbed them meanwhile or they are still in the sealed set. Zero
    /// while no spill runs.
    pub bytes: u64,
    /// The commit-log boundary of the newest seal among the planned segments
    /// still in the sealed set or converted by the install (the spill makes
    /// none of an absorbed segment's records durable): every logged record
    /// below it is in a planned segment or an older one.
    pub log_upto: u64,
    /// The bytes the commit log had appended in all at that boundary: what
    /// the log holds below it is this less what it has released.
    pub log_bytes_upto: u64,
}

/// A pass under way that spills and then releases the in-memory commit log
/// ([`Store::log_release_pass`]), as its owner told it.
#[derive(Debug, Default)]
struct ReleasePassState {
    counting: std::sync::atomic::AtomicBool,
    window: std::sync::atomic::AtomicU64,
    installed_ms: std::sync::atomic::AtomicU64,
    log_upto: std::sync::atomic::AtomicU64,
    log_bytes_upto: std::sync::atomic::AtomicU64,
}

/// A pass under way that spills and then releases the in-memory commit log,
/// keeping the change feed's last `window` entries
/// ([`Store::log_release_pass`]), as [`Store::log_release_pending`] reads it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LogReleasePending {
    /// The entries the release keeps: 0 releases the whole log, and
    /// `u64::MAX` none of it.
    pub window: u64,
    /// When its spill installed, in the owner's monotonic milliseconds, as
    /// it told [`LogReleasePass::installed`]; 0 until then.
    pub installed_ms: u64,
    /// The boundary its spill made durable, and the bytes the log had
    /// appended at it ([`SpillReport`]); 0 until the install, and after an
    /// install that made none durable.
    pub log_upto: u64,
    /// See `log_upto`.
    pub log_bytes_upto: u64,
}

/// A pass that spills and then releases the in-memory commit log, from just
/// before its spill until it is let go of, at its release or however it
/// ends ([`Store::log_release_pass`]). One at a time: a store has one
/// maintenance thread. While it counts, the store gives back what its
/// spill's install converted, as the spill returns, and what each release
/// of the in-memory log lets go of, as it happens: the checkpoint's and the
/// pass's own ([`Store::take_spill_reading`]).
pub struct LogReleasePass(Store);

impl LogReleasePass {
    /// Its spill returned at `at_ms`, as `report` says: installed, or failed
    /// (told with [`SpillReport::default`]). From `at_ms` the log counts for
    /// at most the reclaim's bound. The boundary the install made durable is
    /// recorded, as the spill's return recorded it already.
    pub fn installed(&self, report: &SpillReport, at_ms: u64) {
        use std::sync::atomic::Ordering::Release;
        let pass = &self.0.inner.release_pass;
        if report.durable_below.is_some() {
            pass.log_upto.store(report.durable_below.unwrap_or(0), Release);
            pass.log_bytes_upto.store(report.log_bytes_upto, Release);
        }
        pass.installed_ms.store(at_ms.max(1), Release);
    }
}

impl Drop for LogReleasePass {
    fn drop(&mut self) {
        self.0.inner.release_pass.counting.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// The running spill's plan and what spills and passes have given back,
/// under one lock ([`Store::take_spill_reading`]): a byte is held or given
/// back, never both.
#[derive(Default)]
struct SpillPlanState {
    /// The resident segments the running spill planned, until it returns.
    /// Empty while no spill runs.
    planned: Vec<std::sync::Arc<SealedSegment>>,
    /// Which of them its install converted to paged ones.
    converted: Vec<bool>,
    /// What spills let go of as they returned and the in-memory log's
    /// releases let go of while a pass counted, that the memory reclaim has
    /// not yet taken.
    given_back: u64,
    /// The log's released bytes when last noted ([`Store::note_log_released`]).
    released_noted: u64,
}

/// The running spill's plan, where [`Store::spill_holds`] reads it, from the
/// plan until the spill returns: from its install, or at its failure,
/// whichever way it returns. As it is let go of, while a pass counts
/// ([`Store::log_release_pass`]), what the install converted and what a
/// compaction absorbed meanwhile are given back, and the boundary the
/// install made durable recorded, under the plan's lock. A failed spill's
/// segments stay resident: nothing of them is given back.
struct SpillPlanned<'a>(&'a Store);

impl<'a> SpillPlanned<'a> {
    fn hold(store: &'a Store, plan: &[std::sync::Arc<SealedSegment>]) -> Self {
        let mut state = store.inner.spill_planned.lock().unwrap_or_else(|e| e.into_inner());
        state.planned = plan.to_vec();
        state.converted = vec![false; plan.len()];
        SpillPlanned(store)
    }
}

impl Drop for SpillPlanned<'_> {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering::{Acquire, Release};
        let mut state = self.0.inner.spill_planned.lock().unwrap_or_else(|e| e.into_inner());
        let pass = &self.0.inner.release_pass;
        if pass.counting.load(Acquire) {
            let sealed = self.0.sealed();
            let (mut gave_back, mut upto, mut bytes_upto) = (0u64, 0u64, 0u64);
            for (p, converted) in state.planned.iter().zip(&state.converted) {
                let Some(r) = p.as_resident() else { continue };
                if *converted {
                    gave_back = gave_back.saturating_add(r.resident_bytes());
                    upto = upto.max(r.log_upto());
                    bytes_upto = bytes_upto.max(r.log_bytes_upto());
                } else if !sealed.segments.iter().any(|s| std::sync::Arc::ptr_eq(s, p)) {
                    // Absorbed by a compaction while the spill wrote: the
                    // plan is the last to hold it, and lets go of it below.
                    // Its records are made durable by no one here.
                    gave_back = gave_back.saturating_add(r.resident_bytes());
                }
            }
            drop(sealed);
            state.given_back = state.given_back.saturating_add(gave_back);
            if upto > 0 {
                pass.log_upto.store(upto, Release);
                pass.log_bytes_upto.store(bytes_upto, Release);
            }
        }
        // Let go of out of the lock: the last holder of a segment frees it.
        let planned = std::mem::take(&mut state.planned);
        state.converted.clear();
        drop(state);
        drop(planned);
    }
}

/// The IMMUTABLE sealed segments (oldest first; reads walk them NEWEST first
/// after the tail). Swapped ATOMICALLY on seal/compact via `arc_swap`, so a
/// reader loads the whole set with no lock — the read-scaling half of the D2
/// revision. Once published, a `Sealed` is never mutated; seal/compact build a
/// fresh one and swap it in.
#[derive(Default)]
struct Sealed {
    /// `Arc<SealedSegment>` so seal/compact rebuild the set by cloning POINTERS,
    /// not the (large) segment bodies, and so a reader's loaded guard keeps its
    /// segments alive even as a concurrent seal swaps a new set in. Each element
    /// is `Resident` (in RAM, the default) or `Paged` (on disk, cache-backed) —
    /// the read sites are agnostic.
    segments: Vec<std::sync::Arc<SealedSegment>>,
}

/// The log latch held ([`Store::log_mut`]): its state, and, as it is let go
/// of, whether the log in memory is still the store's whole history noted
/// where [`Store::log_kept_whole`] reads it without the latch (ledger
/// L-2032). Every change to the log is made under the latch, so the note is
/// the log's state as of the last hold to end. A change-feed index's share
/// asked it under the latch, on paths that read no store — a lowered share
/// under the lock every LOGON takes, and every build's charge — and waited on
/// a history purge's install, which holds it through its swap.
struct LogGuard<'a> {
    held: std::sync::MutexGuard<'a, LogState>,
    whole: &'a std::sync::atomic::AtomicBool,
}

impl std::ops::Deref for LogGuard<'_> {
    type Target = LogState;
    fn deref(&self) -> &LogState {
        &self.held
    }
}

impl std::ops::DerefMut for LogGuard<'_> {
    fn deref_mut(&mut self) -> &mut LogState {
        &mut self.held
    }
}

impl Drop for LogGuard<'_> {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        // Written only when it changes: every commit lets the latch go.
        let whole = self.held.log.first_seq() == 0 && self.held.log.history_floor() == 0;
        if self.whole.load(Ordering::Relaxed) != whole {
            self.whole.store(whole, Ordering::Release);
        }
    }
}

/// The segment files a compaction's output superseded at the open of a
/// paged directory, which the open removed ([`StoreInner::superseded_at_open`]):
/// a full compaction's, whose output supersedes every file below it, or a
/// size-tiered merge's, whose output supersedes the range its name gives
/// (ledger L-2143).
struct Superseded {
    /// The seal sequence of each output whose inputs the open removed: kept
    /// out of the set as it stood before them.
    outputs: Vec<u64>,
    /// Each input, ascending by sequence.
    files: Vec<SupersededFile>,
}

/// One file a compaction's output superseded, as its footer and sparse index
/// named it.
struct SupersededFile {
    seq: u64,
    max_commit_ts: u64,
    /// Its first key; `None` for a file that held none.
    first_key: Option<LogicalKey>,
    /// Its greatest key, where its footer records one.
    max_key: Option<LogicalKey>,
    /// The graphs whose keys it held, each by the eight bytes that lead its
    /// keys, read before it was removed (`PagedSegment::coordinates_held`,
    /// ledger L-2030): `None` where they could not be read.
    coordinates: Option<Vec<LogicalKey>>,
}

impl SupersededFile {
    /// Whether the file held a key in `[lo, hi)`, the file being gone.
    ///
    /// Exactly, for a graph's span — eight bytes either end, its realm and
    /// namespace — by the graphs whose keys it held, read before it was
    /// removed (ledger L-2030): judged by its first and greatest keys alone,
    /// a file holding the keys of the tenants either side of a graph's span,
    /// and none of its own, was counted for it, so the set the open
    /// reconstructed for the graph differed from the one its sidecar names,
    /// and the start refused the file and rebuilt. A key's eight leading
    /// bytes order it against eight-byte bounds as the key itself does, and
    /// a key shorter than eight is kept whole.
    ///
    /// By the first and greatest keys otherwise: every span the file held a
    /// key in is answered `true`, as [`SealedSegment::may_hold_in`] answers
    /// it, and so may one between two of its keys that it held none in —
    /// then a set's identity holds the file where the set it was written for
    /// did not, and the two differ: a refusal, never a file taken for a set
    /// it does not describe.
    fn may_hold_in(&self, lo: &[u8], hi: Option<&[u8]>) -> bool {
        let Some(first) = self.first_key.as_deref() else {
            return false;
        };
        if let Some(held) = self.coordinates.as_deref().filter(|_| lo.len() == 8 && hi.is_none_or(|h| h.len() == 8)) {
            let from = held.partition_point(|c| c.as_slice() < lo);
            return held.get(from).is_some_and(|c| hi.is_none_or(|h| c.as_slice() < h));
        }
        hi.is_none_or(|h| first < h) && self.max_key.as_deref().is_none_or(|m| m >= lo)
    }
}

/// Persisted range indexes by `(realm, namespace, property token, scope)`,
/// each with the sealed set of its graph its file was written over and, for
/// a file that records them, that set's parts ([`SetParts`]). The scope is
/// the label token of a label-scoped index ([`scoped_index_sidecar_name`]),
/// or [`PARTITION_WIDE`] for one over every node of the graph carrying the
/// property ([`index_sidecar_name`]). See `StoreInner::persisted_indexes`
/// for why the coordinate is in the key.
type PersistedIndexes = BTreeMap<PersistedIndexKey, (Arc<crate::index::RangeIndex>, u64, SetParts)>;

/// A persisted range index's key in [`PersistedIndexes`]: its graph, its
/// property's token, and its label's or [`PARTITION_WIDE`].
type PersistedIndexKey = (engram_key::Realm, engram_key::Namespace, u32, u32);

/// The parts of the sealed set a persisted range index's file was written
/// over — each segment by its seal sequence and greatest commit timestamp,
/// as [`Store::sealed_set_parts_within`] gives them — checked at the open to
/// be the set's ([`Store::sealed_set_id_of`]); `None` for a file of a format
/// that records none (ledger L-2225).
pub type SetParts = Option<Arc<[(u64, u64)]>>;

/// The scope of a persisted range index over every node of its graph that
/// carries the property, where a label-scoped one's is its label's token:
/// `u32::MAX`, which no label is minted as.
pub const PARTITION_WIDE: u32 = u32::MAX;

/// What a size-tiered merge's segment file's name holds between its own
/// number and the first segment it supersedes ([`young_segment_name`]).
const YOUNG_SEGMENT_INFIX: &str = "-young-";

/// One sealed segment, as [`Store::segments_within`] lists it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentAt {
    /// Its seal sequence.
    pub seq: u64,
    /// Its greatest commit timestamp.
    pub max_commit_ts: u64,
    /// For a young merge's output, the first segment it supersedes: it holds
    /// what the segments numbered from there to below `seq` held.
    pub young_first: Option<u64>,
    /// Whether it is a full paged compaction's output (`seg-<seq>-full.seg`):
    /// it supersedes every segment below its number, and `max_commit_ts` is
    /// the newest commit its merge was given, whatever version it kept
    /// (`SegmentWriter::covers_to`).
    pub full_output: bool,
}

/// What a catch-up walk reads beside the tail ([`Store::newest_above_within`]).
#[derive(Clone, Copy, Debug)]
pub enum Walked<'a> {
    /// The tail alone.
    TailAlone,
    /// The segments sealed since the store's open (ledger L-1973): refused
    /// once a compaction of this process has published.
    SinceOpen,
    /// Every segment but those `.0` names by seal sequence: the ones a
    /// derived sidecar was written over, which its bases hold (ledger
    /// L-2208). Refused once the walk holds more than `.1` keys: it keeps
    /// each key it finds above the stamp until its end, and a file with
    /// more written after it than that is cheaper rebuilt than caught up.
    AllBut(&'a std::collections::BTreeSet<u64>, usize),
}

/// A paged store's tiers ([`Store::tiers`], ledger L-2143).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tiers {
    /// The base's bytes on disk: the newest full paged compaction's output
    /// and anything below it. `None` when no full compaction has written one.
    pub base_bytes: Option<u64>,
    /// The young segments: sealed after the base, or every segment with none.
    pub young: usize,
    /// Their bytes on disk; a segment not spilled yet counts none.
    pub young_bytes: u64,
}

/// Where the young segments of `segments` begin: just past the newest full
/// paged compaction's output, the base. `None` when there is no base.
pub(crate) fn young_from(segments: &[std::sync::Arc<SealedSegment>]) -> Option<usize> {
    segments
        .iter()
        .rposition(|s| matches!(s.as_ref(), SealedSegment::Paged(p) if p.is_full_output()))
        .map(|base| base + 1)
}

/// The file name of a size-tiered merge's output, numbered `seq`, which
/// supersedes the segments numbered from `first` to below `seq` and none
/// below `first` (ledger L-2143): `seg-<seq>-young-<first>.seg`, each
/// zero-padded to twenty digits, as a full compaction's `seg-<seq>-full.seg`
/// is.
///
/// A full compaction's output supersedes every segment below its number, and
/// an open removes those on the strength of the name, so a crash between the
/// output's rename and its swap is safe. A merge of the young segments alone,
/// which leaves the full output below them as it was, supersedes a range of
/// numbers instead, and its name says which. The open reads and serves such a
/// file, and removes the inputs it names, one release before any merge writes
/// one: a build rolled back from the release that writes them still opens its
/// store (the owner's answer of 2026-11-07). A build without the rule would
/// have loaded the output and its inputs both, every merged version twice.
#[must_use]
pub fn young_segment_name(seq: u64, first: u64) -> String {
    format!("seg-{seq:020}{YOUNG_SEGMENT_INFIX}{first:020}.seg")
}

/// Whether `name` is the file a paged compaction writes: a full compaction's
/// `seg-<seq>-full.seg`, or a young merge's `seg-<seq>-young-<first>.seg`
/// ([`young_segment_name`]). A spill writes `seg-<seq>.seg`, which is
/// neither. The next compaction of either kind supersedes and removes a young
/// merge's output, and a fold's stays until the next fold. So the newest such
/// file in a store's directory was written by the last compaction the store
/// finished.
#[must_use]
pub fn is_compaction_output_name(name: &str) -> bool {
    name.starts_with("seg-")
        && name.ends_with(".seg")
        && (name.ends_with("-full.seg") || name.contains(YOUNG_SEGMENT_INFIX))
}

/// What a store's open did with the range-index sidecars in its directory
/// ([`Store::index_sidecars_at_open`], ledger L-2225): how many it found by
/// name, how many it loaded, and each reason one was not loaded. A file not
/// loaded is one no graph can adopt, or refuse, at its warm: its index is
/// built again. A serving build counted none of this.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IndexSidecarsAtOpen {
    /// Files named as a range-index sidecar.
    pub found: u32,
    /// Those loaded, for their graphs to adopt or refuse.
    pub loaded: u32,
    /// Named with no coordinate by an earlier build: removed.
    pub legacy: u32,
    /// Written by an earlier build, in a format this one does not adopt: it
    /// may lack a node of its label, and says nothing of it (ledger L-2565).
    pub earlier_format: u32,
    /// In the clear, in a store that seals: refused, and removed.
    pub in_the_clear: u32,
    /// Sealed for a realm since shredded: removed.
    pub shredded: u32,
    /// Sealed, and not opened with this store's keys.
    pub sealed_unopened: u32,
    /// In the clear with no binding to its name.
    pub unbound: u32,
    /// Not read, or an image that fails its own check.
    pub unreadable: u32,
    /// Bound to another name, or to another set, than the one it was found
    /// under — or recording parts that are not its set's.
    pub other_name: u32,
    /// Why the first sealed file that was not opened was not.
    pub sealed_unopened_why: Option<String>,
    /// Of those loaded, the ones that record their set's parts and are
    /// stamped above the store's clock at its open ([`Store::clock_at_open`],
    /// ledger L-2225): kept in memory for this process's adoptions, which
    /// hold each to its set, and refuse one over a set its graph has left,
    /// the store being behind its stamp.
    pub ahead_of_the_store: u32,
    /// How far the furthest of them is stamped above that clock: the largest
    /// stamp less the clock, 0 with none.
    pub ahead_by: u64,
    /// Of those, the ones removed from the directory by
    /// [`Store::remove_index_files_ahead_of_its_clock`], the server's
    /// writable open: no later start adopts one over the commits this
    /// process stamps at or below it. An open that inspects removes none.
    pub ahead_removed: u32,
}

/// The range-index files an open loaded that were let go of before any look
/// asked for one (ledger L-2707, [`PersistedEnds::let_go`]): each index such
/// a file held is built, with no refusal counted for it.
pub static PERSISTED_INDEXES_LET_GO_UNASKED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Why a range-index file loaded left with its declaration
/// ([`Store::forget_persisted_index`]).
const PERSISTED_DROPPED: &str = "of an index dropped, or a property encrypted";

/// What became of one range-index file an open loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PersistedEnd {
    Adopted,
    /// A look asked for it and refused it, for this reason.
    Refused(&'static str),
    /// It left the map with no look having asked for it, for this reason.
    LetGo(&'static str),
}

/// What became of each range-index file of one graph that its store's open
/// loaded ([`Store::persisted_ends`], ledger L-2707): one adopted, refused,
/// let go of before a look asked for it, or still held and asked for by none.
/// The four add up to `loaded`, which is counted at the open and not from
/// them, so a file that leaves by a road that says nothing shows as the
/// difference ([`PersistedEnds::unaccounted`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersistedEnds {
    /// Loaded at the open.
    pub loaded: usize,
    /// Adopted, whether or not a look refused it first.
    pub adopted: usize,
    /// When the oldest and the newest of the adopted files were written, in
    /// milliseconds since the Unix epoch, by the files' own modification
    /// times as the open found them: a write puts a file in place whole and
    /// nothing touches it after. A copy of the directory that keeps no times
    /// says when it was copied. Not by their stamps, which count commits and
    /// tell no time. `None` where none was adopted, or no time was to be had.
    pub adopted_written: Option<(u64, u64)>,
    /// Refused by the last look that asked for it, by why.
    pub refused: BTreeMap<&'static str, usize>,
    /// Let go of before any look asked for it, by why.
    pub let_go: BTreeMap<&'static str, usize>,
    /// Held still, and asked for by no look.
    pub left: usize,
}

impl PersistedEnds {
    /// Files loaded that none of the four figures holds: 0, unless one left
    /// by a road that notes nothing.
    #[must_use]
    pub fn unaccounted(&self) -> usize {
        let told: usize = self.refused.values().chain(self.let_go.values()).sum();
        self.loaded.saturating_sub(self.adopted + told + self.left)
    }
}

impl std::fmt::Display for PersistedEnds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let by_why = |of: &BTreeMap<&'static str, usize>| -> String {
            if of.is_empty() {
                return String::new();
            }
            let each: Vec<String> = of.iter().map(|(why, n)| format!("{n} {why}")).collect();
            format!(" ({})", each.join(", "))
        };
        write!(
            f,
            "{} loaded, {} adopted, {} refused{}, {} let go of before a look asked for them{}, {} asked for by none",
            self.loaded,
            self.adopted,
            self.refused.values().sum::<usize>(),
            by_why(&self.refused),
            self.let_go.values().sum::<usize>(),
            by_why(&self.let_go),
            self.left
        )?;
        match self.unaccounted() {
            0 => Ok(()),
            n => write!(f, ", {n} UNACCOUNTED FOR"),
        }
    }
}

impl std::fmt::Display for IndexSidecarsAtOpen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} of {} loaded", self.loaded, self.found)?;
        let reasons = [
            (self.sealed_unopened, "sealed and not opened with this store's keys"),
            (self.other_name, "bound to another name or set"),
            (self.unreadable, "unreadable or failing its own check"),
            (self.earlier_format, "of an earlier format, which may lack a node: built again from the records"),
            (self.in_the_clear, "in the clear in a store that seals, removed"),
            (self.shredded, "of a shredded realm, removed"),
            (self.unbound, "in the clear with no binding"),
            (self.legacy, "named with no coordinate, removed"),
        ];
        let mut sep = "; not loaded: ";
        for (n, why) in reasons {
            if n > 0 {
                write!(f, "{sep}{n} {why}")?;
                sep = ", ";
            }
        }
        if let Some(why) = &self.sealed_unopened_why {
            write!(f, " (the first: {why})")?;
        }
        if self.ahead_of_the_store > 0 {
            write!(
                f,
                "; {} stamped above the store's clock at its open, the furthest by {}, {} removed from the directory",
                self.ahead_of_the_store, self.ahead_by, self.ahead_removed
            )?;
        }
        Ok(())
    }
}

/// The file a persisted range index lives in: `idx-<realm><ns>-<token>.idx`,
/// the realm and namespace as eight hex digits each — the same coordinate-first
/// discipline the derived-structure sidecars follow, so two graphs sharing one
/// directory cannot write, or read, each other's file.
pub fn index_sidecar_name(realm: engram_key::Realm, ns: engram_key::Namespace, token: u32) -> String {
    format!("idx-{:08x}{:08x}-{token}.idx", realm.0, ns.0)
}

/// The file a persisted LABEL-SCOPED range index lives in:
/// `idx-<realm><ns>-<token>-<label>.idx`, the property's token and then the
/// label's — the index a `CREATE INDEX … FOR (n:Label) ON (n.prop)` declares,
/// which is the one a warm builds and a seek reads. The partition-wide file
/// ([`index_sidecar_name`]) holds every node of the graph carrying the
/// property: persisting it meant building it first, a scan of every such
/// node, for an index nothing declared (ledger L-1958). A build before this
/// name existed reads none of these files as a sidecar, and adopts nothing
/// from one.
pub fn scoped_index_sidecar_name(
    realm: engram_key::Realm,
    ns: engram_key::Namespace,
    label: u32,
    token: u32,
) -> String {
    format!("idx-{:08x}{:08x}-{token}-{label}.idx", realm.0, ns.0)
}

/// Every `(label, property)` token pair of the graph `(realm, ns)` with a
/// label-scoped range-index sidecar in `dir` ([`scoped_index_sidecar_name`])
/// — or a temporary a write of one left (`.idxtmp`) — ascending: what a
/// sweep of the graph's orphaned files reads.
pub fn scoped_index_sidecars(
    dir: &std::path::Path,
    realm: engram_key::Realm,
    ns: engram_key::Namespace,
) -> Vec<(u32, u32)> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = std::collections::BTreeSet::new();
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let name = name.strip_suffix("tmp").filter(|n| n.ends_with(".idx")).unwrap_or(name);
        if let SidecarName::Scoped(r, n, t, label) = parse_index_sidecar_name(name) {
            if (r, n) == (realm, ns) {
                out.insert((label, t));
            }
        }
    }
    out.into_iter().collect()
}

/// Every property token of the graph `(realm, ns)` with a range-index sidecar
/// in `dir` — or a temporary a write of one left (`.idxtmp`) — ascending:
/// what a sweep of the graph's orphaned files reads (remediation plan L10).
pub fn index_sidecar_tokens(dir: &std::path::Path, realm: engram_key::Realm, ns: engram_key::Namespace) -> Vec<u32> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = std::collections::BTreeSet::new();
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let name = name.strip_suffix("tmp").filter(|n| n.ends_with(".idx")).unwrap_or(name);
        if let SidecarName::Coordinate(r, n, t) = parse_index_sidecar_name(name) {
            if (r, n) == (realm, ns) {
                out.insert(t);
            }
        }
    }
    out.into_iter().collect()
}

/// The sealed set of its graph that the range-index sidecar of `(realm, ns)`
/// and property `token` in `dir` says it was written over, read from its
/// header alone: `None` for a file a start does not adopt over any set — one
/// missing, unreadable or too short, or written in an earlier format, which
/// records none ([`Store::write_index_sidecar`]).
///
/// What a writer asks to tell a file the graph's set has moved past from one
/// still current (the follow-ups L-729 and L-740). Nothing is opened or
/// checked: a start that adopts the file checks it whole, so a header that
/// claims the current set costs a rebuild at worst, never a wrong answer.
pub fn index_sidecar_set(
    dir: &std::path::Path,
    realm: engram_key::Realm,
    ns: engram_key::Namespace,
    token: u32,
) -> Option<u64> {
    sidecar_set_of(&dir.join(index_sidecar_name(realm, ns, token)))
}

/// [`index_sidecar_set`] for the label-scoped sidecar of `label`'s index
/// over property `token` ([`scoped_index_sidecar_name`]).
pub fn scoped_index_sidecar_set(
    dir: &std::path::Path,
    realm: engram_key::Realm,
    ns: engram_key::Namespace,
    label: u32,
    token: u32,
) -> Option<u64> {
    sidecar_set_of(&dir.join(scoped_index_sidecar_name(realm, ns, label, token)))
}

/// The sealed set the range-index sidecar at `path` records, from its
/// header alone ([`index_sidecar_set`]): the eight bytes after its magic,
/// whether or not the file records the set's parts after them.
fn sidecar_set_of(path: &std::path::Path) -> Option<u64> {
    use std::io::Read;
    let mut head = [0u8; 16];
    std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut head)).ok()?;
    let (magic, rest) = head.split_at(8);
    if !starts_with_one_of(magic, &[SEALED_PARTS_SIDECAR_MAGIC, BOUND_PARTS_SIDECAR_MAGIC]) {
        return None;
    }
    split_sidecar_set(rest).map(|(set, _)| set)
}

/// What the files of the data directory `dir` show of encryption at rest,
/// read without its keys (remediation plan L6): the first sign that a store
/// sealed at rest wrote them, said for its operator, or `None` where they
/// show none.
///
/// The marker that says a directory was encrypted is a file anyone who can
/// write the directory can delete, and the key table records the directory
/// by the path it was encrypted at, which a move changes. What a store sealed
/// at rest writes cannot be written without its keys, nor removed without
/// what it holds: a segment file whose hashes are keyed by the store's
/// integrity key, and, in its write-ahead log, a keyed beacon or a value
/// sealed at rest. Each is told by its form alone; none is opened or
/// checked, and a store that does not seal writes none of them.
///
/// The log is the one beside the data, or where the directory's marker says
/// it is kept ([`engram_log::wal_path`]). A file that cannot be read shows
/// nothing here: the store's open refuses it, by name.
pub fn sealed_at_rest_evidence(dir: &std::path::Path) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut segments: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("seg-") && n.ends_with(".seg")))
                .collect()
        })
        .unwrap_or_default();
    segments.sort();
    // A footer's flags say whether its hashes are keyed, and a reader with no
    // key is refused such a file before any hash is checked.
    let keyless = sst::Trust::of(None).ok()?;
    for path in &segments {
        let Ok(mut f) = std::fs::File::open(path) else { continue };
        let Ok(len) = f.metadata().map(|m| m.len()) else { continue };
        let take = (sst::FOOTER_LEN as u64).min(len);
        let mut tail = vec![0u8; take as usize];
        if f.seek(SeekFrom::Start(len - take)).is_err() || f.read_exact(&mut tail).is_err() {
            continue;
        }
        if matches!(sst::read_footer(&tail, &keyless), Err(sst::SstError::Keyed)) {
            return Some(format!(
                "its segment file {} is hashed under a sealed store's integrity key",
                path.display()
            ));
        }
    }
    // The log is walked, not read: every boot of a directory that holds
    // data and carries no marker asks this — every boot of a plaintext
    // directory — and in --data-dir mode the log is the store's whole
    // history, which its open reads and verifies next anyway. A record's
    // header and its payload's first word say what it is. On a plaintext log
    // of a million records, 170 MiB in cache, the walk takes 70 ms where the
    // read whole and hashed took 990 ms (tests/the_moved_directory_probe_cost.rs).
    let wal = engram_log::wal_path(dir).ok()?;
    Wal::walk_heads(&wal, 4, |r| {
        if !Store::log_record_sealed(&r.header, r.payload_len, r.payload_head) {
            None
        } else if engram_log::is_beacon(&r.header) {
            Some(format!("its write-ahead log {} holds a keyed beacon (record {})", wal.display(), r.seq))
        } else {
            Some(format!("its write-ahead log {} holds a value sealed at rest (record {})", wal.display(), r.seq))
        }
    })
    .ok()
    .flatten()
}

/// What a directory entry is, as far as the index-sidecar loader cares.
#[derive(Debug, PartialEq, Eq)]
enum SidecarName {
    /// A sidecar attributable to exactly one graph.
    Coordinate(engram_key::Realm, engram_key::Namespace, u32),
    /// A label-scoped one: its property's token, then its label's
    /// ([`scoped_index_sidecar_name`]).
    Scoped(engram_key::Realm, engram_key::Namespace, u32, u32),
    /// `idx-<token>.idx`: written before the coordinate was part of the name.
    Legacy,
    /// Anything else in the directory.
    NotASidecar,
}

fn parse_index_sidecar_name(name: &str) -> SidecarName {
    let Some(stem) = name.strip_prefix("idx-").and_then(|n| n.strip_suffix(".idx")) else {
        return SidecarName::NotASidecar;
    };
    // Every accepted name must be the one the writer would produce for what it
    // parses to. The number parsers accept `+7`, `007` and upper-case hex, so
    // without this one coordinate would have several names — and "which of
    // these files is the graph's" is a question the loader must never face.
    let Some((coord, token)) = stem.split_once('-') else {
        return match stem.parse::<u32>() {
            Ok(t) if format!("idx-{t}.idx") == name => SidecarName::Legacy,
            _ => SidecarName::NotASidecar,
        };
    };
    let hex = |s: &str| u32::from_str_radix(s, 16).ok();
    // A label-scoped file names its label after its property. No label is
    // minted as `PARTITION_WIDE`, and a name that said so would be a second
    // name for the partition-wide file.
    if let Some((token, label)) = token.split_once('-') {
        let parsed = (
            coord.get(..8).and_then(hex),
            coord.get(8..).and_then(hex),
            token.parse::<u32>().ok(),
            label.parse::<u32>().ok().filter(|l| *l != PARTITION_WIDE),
        );
        return match parsed {
            (Some(r), Some(n), Some(t), Some(l)) => {
                let (realm, ns) = (engram_key::Realm(r), engram_key::Namespace(n));
                if scoped_index_sidecar_name(realm, ns, l, t) == name {
                    SidecarName::Scoped(realm, ns, t, l)
                } else {
                    SidecarName::NotASidecar
                }
            }
            _ => SidecarName::NotASidecar,
        };
    }
    let parsed = (
        coord.get(..8).and_then(hex),
        coord.get(8..).and_then(hex),
        token.parse::<u32>().ok(),
    );
    match parsed {
        (Some(r), Some(n), Some(t)) => {
            let (realm, ns) = (engram_key::Realm(r), engram_key::Namespace(n));
            if index_sidecar_name(realm, ns, t) == name {
                SidecarName::Coordinate(realm, ns, t)
            } else {
                SidecarName::NotASidecar
            }
        }
        _ => SidecarName::NotASidecar,
    }
}

/// The shared store body — fine-grained latches, one per concern.
///
/// The first revision put the tail, the log, the pins and the entity locks
/// behind ONE `RwLock<State>`, held by every write across timestamp
/// allocation, the chain-hashed log append and the memtable insert, and taken
/// by every read of a non-empty tail. Measured on disjoint keys with no disk:
/// eight threads did half the work of one. Now each concern has the
/// narrowest latch that keeps its own invariant, and nothing holds two of
/// them at once except where the field docs say so.
struct StoreInner {
    /// This store's id among those the process has made ([`Store::instance`]).
    instance: u64,
    sealed: arc_swap::ArcSwap<Sealed>,
    /// The commit log. Timestamps are allocated INSIDE this latch, so the log
    /// order is the commit order and the chain hash serialises exactly what it
    /// must — an allocation plus a hash plus a buffer append, microseconds.
    log: std::sync::Mutex<LogState>,
    /// The log state's `window_low`, for a look that takes no latch.
    window_low: Arc<std::sync::atomic::AtomicU64>,
    /// The mutable tail, sharded — see [`tail`].
    tail: tail::ShardedTail,
    /// The commit clock's ALLOCATION side — a monotonic counter, NOT wall time.
    /// Advanced by `fetch_add` under the log latch; never read by a query.
    next_ts: std::sync::atomic::AtomicU64,
    /// Whether OCC validation may answer from the recent-commit window instead
    /// of a point lookup per key. See `Store::set_commit_window_validation`.
    commit_window: std::sync::atomic::AtomicBool,
    /// Whether the commit-window delta is built from the ts-monotone SUFFIX
    /// above the reader's snapshot rather than by scanning the whole ring.
    /// Default ON; see `Store::set_window_suffix_scan`.
    window_suffix_scan: std::sync::atomic::AtomicBool,
    /// Whether a span read COPIES each window's tail rows out one shard at a
    /// time instead of holding all `TAIL_SHARDS` read latches for the
    /// window's merge. See `ShardedTail::window_copied_at`. Default ON.
    tail_span_copyout: std::sync::atomic::AtomicBool,
    /// Rows of the tail one window of a span read takes at most. See
    /// `Store::set_tail_copyout_cap`.
    tail_copyout_cap: std::sync::atomic::AtomicUsize,
    /// The most a put may log for one value ([`MAX_RECORD_BYTES`], or less
    /// for a test). See `Store::set_max_record_bytes`.
    max_record_bytes: std::sync::atomic::AtomicUsize,
    /// The point reads one commit's validation makes of rows deleted under
    /// its range reads before it refuses the commit
    /// ([`RANGE_DELETE_POINT_READS_CAP`], or fewer for a test).
    range_delete_point_reads_cap: std::sync::atomic::AtomicUsize,
    /// The clock that holds those point reads to
    /// [`RANGE_DELETE_LATCH_BUDGET_NS`], given once by the store's opener
    /// ([`Store::set_latch_clock`]); unset, the cap alone holds them.
    latch_clock: std::sync::OnceLock<LatchClock>,
    /// The clock seals are timed by, given once by the store's opener
    /// ([`Store::set_seal_clock`]); unset, they are not timed.
    seal_clock: std::sync::OnceLock<LatchClock>,
    /// Blocks of each paged segment one window of a span walk spans
    /// ([`SPAN_WINDOW_BLOCKS`]). See `Store::set_span_window_blocks`.
    span_window_blocks: std::sync::atomic::AtomicUsize,
    /// Bytes a row-form column read may HOLD in its override map before it
    /// declines to the caller's per-member gather — see `resolve_rows_only`.
    column_scan_byte_budget: std::sync::atomic::AtomicUsize,
    /// The commit clock's VISIBILITY side — what `now_ts` returns and what
    /// every query and every derived structure snapshots at. Lock-free to
    /// read; advanced in timestamp order through `visibility`.
    visible_ts: std::sync::atomic::AtomicU64,
    visibility: Visibility,
    /// Seal sequence allocator.
    next_segment_seq: std::sync::atomic::AtomicU64,
    /// The first seal sequence this process handed out: every segment
    /// numbered below it is a file the open of a paged directory found there
    /// ([`Store::open_paged_dir_with`]), and every segment at or above it was
    /// sealed or written by this process, from its log's replay or its own
    /// commits ([`Store::sealed_set_id_within_at_open`], ledger L-1973). 0
    /// for a store no directory's open made.
    segments_found_below: std::sync::atomic::AtomicU64,
    /// The segment files a compaction's output superseded at the open of
    /// this store's directory, which the open removed: the inputs of a
    /// compaction stopped between its output's rename and its swap, a full
    /// compaction's or a size-tiered merge's
    /// ([`Store::sealed_set_id_within_before_a_full_output`], ledgers L-1951
    /// and L-2143). Unset when the open found none, or could not read one of
    /// them.
    superseded_at_open: std::sync::OnceLock<Superseded>,
    /// Set by a compaction of this process, paged or resident, before it
    /// publishes the sealed set holding its output: a full compaction, a
    /// history purge's rewrite and an opt-in's rewrite among them. Its merge
    /// took segments out of the set, the files the open found among them
    /// once a paged one has run, and may have purged a delete with the
    /// version it deleted. So neither those files nor the segments sealed
    /// since hold what the open left in them, and the forms that answer over
    /// them answer nothing from then on ([`Store::sealed_set_id_within_at_open`],
    /// [`Store::newest_above_within`]). Never cleared.
    compacted_since_open: std::sync::atomic::AtomicBool,
    /// The highest GC watermark any compaction has retired versions below:
    /// a point-in-time view at a timestamp under it may miss a version, so
    /// [`Store::as_of`] refuses one. Seeded at an open from what an earlier
    /// process retired: a log's history floor, and a paged directory's
    /// files a compaction may have written ([`Store::open_paged_dir_with`]).
    retired_below: std::sync::atomic::AtomicU64,
    /// Where a paged directory's open put the commit clock for a file that
    /// may be a full compaction's output and does not record the newest
    /// commit its merge was given (ledger L-1948, [`UNRECORDED_MERGE_MARGIN`]),
    /// or 0. A full compaction's output covers at least this far, so the
    /// next open puts the clock past it again however little the merge was
    /// given since. It may, because every commit below it is in the sealed
    /// set: the open seals what it replays from the log beneath it
    /// ([`Store::open_paged_dir_with_wal_with`]).
    unrecorded_merge_floor: std::sync::atomic::AtomicU64,
    /// The highest watermark a compaction retired a superseded version of a
    /// tenant owed no purge below — held under the change feed's window
    /// ([`Retirement`], ledger L-1864) — and, per tenant a purge was owed
    /// to, the one its versions were retired below: a before-image a change
    /// feed reads from the store at a point under it may be lost
    /// ([`Store::before_images_retired_below`]).
    before_images: std::sync::Mutex<BeforeImagesRetired>,
    /// Serialises the two writers of `sealed` (seal and compaction) against
    /// each other, so a load-then-store of the sealed set never loses the
    /// other's publish.
    sealed_swap: std::sync::Mutex<()>,
    /// Pinned snapshot timestamps → pin count. The GC watermark is the
    /// smallest key; compaction may not retire anything a pinned reader can
    /// still ask for.
    pins: std::sync::Mutex<BTreeMap<u64, u32>>,
    /// The cooperative per-entity locks behind `cas`.
    locks: std::sync::Mutex<Locks>,
    /// Writes that bypassed the log (bulk load) — see `put_unlogged`.
    unlogged: std::sync::atomic::AtomicU64,
    /// The number of versions currently in the TAIL. Reads load it (Acquire);
    /// when it is 0 the tail is empty and a read SKIPS the hot latch entirely,
    /// resolving from the lock-free `sealed` segments alone — which is what lets
    /// concurrent reads scale. Correct because a tail version a reader could
    /// miss has `commit_ts` newer than that reader's snapshot anyway, and seal
    /// publishes the new `sealed` BEFORE zeroing this (Release), so a reader that
    /// sees 0 (Acquire) also sees the segment the drained versions moved into.
    tail_nonempty: std::sync::atomic::AtomicUsize,
    /// Property indexes loaded from disk at open (index-at-seal): `(realm,
    /// namespace, prop token) → index`. A reader consults these before
    /// rebuilding, so a store opened from disk does not pay the first-query
    /// index build. Empty for a store that was not opened with sidecar indexes.
    ///
    /// Keyed by the COORDINATE as well as the token, because a token is minted
    /// per graph: two graphs sharing this store give unrelated properties the
    /// same token number, and a map keyed by the token alone served one
    /// tenant's index — built from its values — to the other.
    persisted_indexes: arc_swap::ArcSwap<PersistedIndexes>,
    /// What the open did with the range-index sidecars it found
    /// ([`Store::index_sidecars_at_open`]).
    index_sidecars_at_open: std::sync::Mutex<IndexSidecarsAtOpen>,
    /// The range-index files the open found and did not load, by their place in
    /// `persisted_indexes`, until each is written again
    /// ([`Store::index_file_not_loaded`]).
    index_files_not_loaded: std::sync::Mutex<BTreeSet<PersistedIndexKey>>,
    /// The store's clock once the open of its directory has replayed its log
    /// ([`Store::clock_at_open`]); `u64::MAX` for a store opened from none.
    clock_at_open: std::sync::atomic::AtomicU64,
    /// The directory an open WITH ITS LOG loaded its range-index sidecars
    /// from, recorded once the log was replayed: the one directory
    /// [`Store::remove_index_files_ahead_of_its_clock`] removes from. `None`
    /// for an open without a log, which removes nothing.
    replayed_dir: std::sync::Mutex<Option<std::path::PathBuf>>,
    /// The persisted range indexes, by their place in `persisted_indexes`,
    /// that an adoption has taken ([`Store::note_persisted_adopted`]): the
    /// others nothing holds are the files held for adoption
    /// ([`Store::persisted_held_for_adoption`], ledger L-2225).
    adopted_persisted: std::sync::Mutex<std::collections::BTreeSet<(engram_key::Realm, engram_key::Namespace, u32, u32)>>,
    /// What became of each range index the open loaded, by its place in
    /// `persisted_indexes` ([`Store::persisted_ends`], ledger L-2707): an
    /// entry a file, and none once it is only held.
    persisted_ends: std::sync::Mutex<BTreeMap<PersistedIndexKey, PersistedEnd>>,
    /// When each file the open loaded was written, by its modification time,
    /// in milliseconds since the Unix epoch ([`PersistedEnds::adopted_written`]).
    persisted_written: std::sync::Mutex<BTreeMap<PersistedIndexKey, u64>>,
    /// How many the open loaded of each graph.
    persisted_loaded: std::sync::Mutex<BTreeMap<(engram_key::Realm, engram_key::Namespace), usize>>,
    /// The sets each graph's range-index sidecars are carried to by the
    /// paged compactions since they were written (ledger L-2131,
    /// [`index_carry`]): read from the directory at its open, and replaced
    /// by each full compaction once its record is written.
    index_set_carries: std::sync::RwLock<index_carry::IndexSetCarries>,
    /// Cross-worker group commit: the durable watermark and the file handle
    /// the fsync is performed on — OUTSIDE the hot lock. See
    /// [`Store::sync_pending`].
    group: std::sync::Mutex<GroupSync>,
    /// `GroupSync::synced_seq`, mirrored OUTSIDE its mutex: the log sequence up
    /// to which records are on stable storage. The mutex is held for the whole
    /// fsync, so a caller asking "is this already durable?" through it waits
    /// for a sync it may not need; this atomic answers without waiting. Only
    /// ever raised, and only after the fsync that covers it returned.
    durable_seq: std::sync::atomic::AtomicU64,
    /// Serialises compactions among themselves. The hot lock is NOT held for
    /// the merge — see [`Store::compact`] — so two compactions could otherwise
    /// both rebuild the same sealed set.
    compacting: std::sync::Mutex<()>,
    /// One spill at a time. A spill writes its files with no latch held
    /// (`Store::spill_plan`), so two overlapping spills could plan the same
    /// resident segment and write the same path; the loser of the install
    /// would then remove the winner's file. Separate from `compacting` on
    /// purpose: a spill must be able to run beside a compaction.
    spilling: std::sync::Mutex<()>,
    /// The resident segments the running spill planned, until it returns
    /// ([`Store::spill_holds`]), which its install converted, and what spills
    /// and the log's releases have given back ([`SpillPlanState`]). Taken
    /// under `sealed_swap` by a spill's install, which marks what it converts
    /// as it swaps the set; never the other way round.
    spill_planned: std::sync::Mutex<SpillPlanState>,
    /// The commit log's byte gauge ([`engram_log::LogBytes`]), read without
    /// the log latch.
    log_bytes: std::sync::Arc<engram_log::LogBytes>,
    /// The pass under way that spills and then releases the in-memory log,
    /// if one is ([`Store::log_release_pass`]).
    release_pass: ReleasePassState,
    /// Told each phase of a paged compaction as it is reached
    /// ([`Store::set_phase_hook`]). `None` — the default — costs one read.
    phase_hook: std::sync::RwLock<Option<PhaseHook>>,
    /// Run between two windows of a span walk
    /// ([`Store::set_span_window_hook`]).
    span_window_hook: std::sync::RwLock<Option<SpanWindowHook>>,
    /// Whether a span window hook is installed: the one look a walk takes
    /// between two windows when none is.
    span_window_hooked: std::sync::atomic::AtomicBool,
    /// Paces a bulk background write ([`Store::set_write_pacer`]).
    write_pacer: std::sync::RwLock<Option<WritePacer>>,
    /// How often a bulk background write is synced
    /// ([`Store::set_background_sync_bytes`]).
    background_sync_bytes: std::sync::atomic::AtomicU64,
    /// Encryption at rest, when this store has it — fixed when the store is
    /// built, before any value reaches disk. See [`at_rest`].
    at_rest: Option<Arc<at_rest::AtRest>>,
    /// Records the open of a sealed store's log found after its last beacon
    /// and dropped: no sync covered them, so nothing acknowledged them
    /// ([`Store::unbeaconed_records_dropped`]).
    unbeaconed_dropped: std::sync::atomic::AtomicU64,
    /// Records the open of a paged directory's log replayed into the store
    /// ([`Store::records_replayed_at_open`]).
    replayed_at_open: std::sync::atomic::AtomicU64,
    /// Records the open of a sealed store's log found holding a value in the
    /// clear, adopted by the open that opted its directory in
    /// ([`Store::log_records_in_the_clear`]).
    log_in_the_clear: std::sync::atomic::AtomicU64,
    /// Realms whose every row compaction drops — a range tombstone over each
    /// realm's prefix, queued by its shred ([`Store::drop_realm_rows`],
    /// remediation plan L10). Held here for a store without keys; a store
    /// sealing at rest also drops every realm its key ring holds shredded,
    /// so the drop outlives a restart with no record of its own.
    dropped_realms: std::sync::RwLock<std::collections::BTreeSet<engram_key::Realm>>,
    /// Namespaces whose every row compaction drops — a range tombstone over
    /// each graph's prefix, queued by its `DROP NAMESPACE`
    /// ([`Store::drop_namespace_rows`], remediation plan NEW-3), and kept
    /// across a restart by the key ring as a realm's is.
    dropped_namespaces: std::sync::RwLock<std::collections::BTreeSet<(engram_key::Realm, engram_key::Namespace)>>,
    /// Set when something was deleted whose every superseded version must
    /// leave the files as well — a shred ([`Store::request_history_purge`]).
    history_purge: std::sync::atomic::AtomicBool,
    /// How many times the commit log was rewritten without purged records
    /// ([`Store::purge_log_history`]): each rewrite numbers the log's
    /// records again, so a reader that walks it by sequence across two
    /// latch holds asks this first and after ([`Store::log_generation`]).
    log_generation: std::sync::atomic::AtomicU64,
    /// Whether the commit log in memory is the store's whole history: none
    /// of its records released, and no history purge's floor under it
    /// ([`Store::log_kept_whole`]). Read as the log latch is let go of
    /// (`LogGuard`), so it is answered without taking the latch.
    log_kept_whole: std::sync::atomic::AtomicBool,
    /// How many of the commit log's last entries a WAL checkpoint keeps in
    /// memory ([`Store::set_log_kept_at_checkpoint`]).
    log_kept_at_checkpoint: std::sync::atomic::AtomicU64,
    /// The boundary a WAL checkpoint failed to take the file to, `0` for
    /// none ([`Store::owed_checkpoint`]).
    checkpoint_owed: std::sync::atomic::AtomicU64,
    /// Backups holding their cut ([`Store::backup_cut`], ledger L-2180): while
    /// any does, a WAL checkpoint is owed rather than taken, so the file keeps
    /// every record from the cut's anchor until the backup has read them.
    backup_holds: std::sync::atomic::AtomicU64,
    /// The boundary of the last WAL checkpoint that took the file to it,
    /// `0` for none: the file holds the records from it on, and the entries
    /// in memory below it are only the window a checkpoint kept
    /// ([`Store::release_log_kept_at_checkpoint`]).
    checkpointed_below: std::sync::atomic::AtomicU64,
    /// Whether this store has a paged directory: opened from one, converted
    /// to one, or spilled into one. Its log is then checkpointed behind its
    /// spills, whose boundaries are log sequences, and is never rewritten
    /// ([`Store::purge_log_history`]) — whether or not a segment has been
    /// spilled yet, since one sealed before the first spill already carries
    /// its place in the log.
    paged: std::sync::atomic::AtomicBool,
    /// The record, beside the store's log, that a history purge is owed
    /// ([`Store::request_history_purge`]), so a stop before the pass that
    /// serves it does not lose it.
    purge_owed: std::sync::Mutex<PurgeOwed>,
    /// The anchor of the newest release stamps a checkpoint wrote beside the
    /// log ([`Store::checkpoint_wal`], ledger L-1713), held while they are
    /// written: two checkpoints whose writes cross never leave the older
    /// stamps over the newer file's, which its open would pass over.
    stamps_written: std::sync::Mutex<u64>,
    /// The paged directory each checkpoint records the log point in (ledger
    /// L-2188): set by an open with a log ([`Store::open_paged_dir_with_wal`]).
    log_point_dir: std::sync::OnceLock<std::path::PathBuf>,
    /// The first sequence of the newest log point written, held while one is
    /// written: two checkpoints whose writes cross never leave the older
    /// point over the newer.
    log_point_written: std::sync::Mutex<u64>,
    /// What an open that took the segments alone set aside
    /// (`--accept-lost-log`, ledger L-2188).
    lost_log: std::sync::OnceLock<LostLog>,
    /// Whether work on a thread with no key view is still served
    /// ([`Store::require_key_views`]): shared with the store's encryption at
    /// rest, which opens keys for it.
    views: Arc<key_view::ViewsRequired>,
}

/// Where a store with a log records that a history purge is owed
/// ([`history_purge_record`]), and what the record on disk says.
#[derive(Debug, Default)]
struct PurgeOwed {
    /// The record's path, beside the log; `None` for a store with no log.
    path: Option<std::path::PathBuf>,
    /// Whose history the record on disk says the purge takes; `None` while
    /// no record is on disk. A record is widened as the purges asked are,
    /// narrowed at a pass's end to the graphs it may not have covered
    /// ([`PurgeOwed::keep_owed`]), and removed once none are owed.
    recorded: Option<PurgeScope>,
    /// Whose superseded versions the purges asked and not yet served take
    /// out of the log a store holds in memory alone ([`Store::purge_log_window`]),
    /// and out of the segments past the change feed's window ([`Retirement`]).
    /// Widened by each request, and narrowed only by a pass done
    /// ([`Store::history_purge_done`]) to what it may not have served (below):
    /// a pass that gave up leaves it for the next.
    scope: PurgeScope,
    /// The graphs whose purge a caller owes ([`Store::owe_history_purge_of`])
    /// and has not asked for yet, with how many such callers each has: each
    /// is still deleting, and what it deletes after a pass's compaction cut
    /// that pass does not take (ledger L-1863). A caller's owe ends as it
    /// asks, on every way out ([`OwedPurge`]): one that failed part way kept
    /// its graph here for the life of the process, and every later compaction
    /// retired that graph against its full watermark.
    unasked: BTreeMap<(engram_key::Realm, engram_key::Namespace), usize>,
    /// How many purges have been taken ([`Store::take_history_purge`]): the
    /// pass that took the latest is numbered by it ([`PurgePass`]).
    takes: u64,
    /// Each graph `scope` names, with `takes` as it was last asked or owed:
    /// a pass serves what was asked before its take, and a graph asked
    /// since — after the pass's cut, its deletes perhaps after it too — stays
    /// named once the pass is done, whichever take came after.
    asked_at: BTreeMap<(engram_key::Realm, engram_key::Namespace), u64>,
    /// `takes` as a purge that names no graph was last asked, while one is.
    every_asked_at: Option<u64>,
    /// The clock as the newest purge was asked, or owed from before this
    /// open: every version a purge asked so far replaced or deleted was
    /// committed at or below it, as a caller asks once its deletes commit.
    /// A purge asked again for a pass that did not serve it leaves it as it
    /// was: nothing new was replaced.
    cut: u64,
    /// `cut` as the latest purge was taken ([`Store::take_history_purge`]):
    /// what the pass that serves the purges asked before that take must
    /// retire against at the least ([`PurgePass`]).
    taken_cut: u64,
    /// `takes`, and the lowest watermark, of the full compactions' — a
    /// compaction of every segment, as a purge's is — retirements since the
    /// latest take's: what a pass's compaction retired against
    /// ([`Store::history_purge_done`], [`Store::note_full_retirement`]).
    retired_full: Option<(u64, u64)>,
    /// Whether a purge of dropped rows — a shredded realm's, a dropped
    /// namespace's — was asked since the latest take, and whether the latest
    /// take took one ([`Store::history_purge_held_by_a_pin`]). Such a purge
    /// raises no cut: what it drops goes whatever the watermark.
    drops_asked: bool,
    drops_taken: bool,
}

/// The purges a storage pass serves ([`Store::history_purge_pass`]): every
/// one asked before the latest take ([`Store::take_history_purge`]) as the
/// pass begins, which its compaction cut, made after the take, covers. Handed
/// back when the pass is done ([`Store::history_purge_done`]), which then
/// leaves named what was asked after that take — though another take came
/// between, as the server's maintenance tick takes a purge before it learns
/// that a compaction is still running, and asks it again once it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgePass {
    /// `takes` as the pass began.
    takes: u64,
    /// The clock as the newest purge it serves was asked: its compaction
    /// takes every version those purges replaced only when it retires
    /// against a watermark at or past it.
    cut: u64,
}

/// A history purge a caller owes one graph ([`Store::owe_history_purge_of`]):
/// recorded beside the log before the caller's first delete commits, and
/// asked for ([`Store::request_history_purge_of`]) when this is dropped —
/// at the end of the caller's deletes ([`OwedPurge::ask`]), or on its way out
/// by any other path, an error's or a panic's. Until then the graph stays
/// owed, and no pass's end takes its record (ledger L-1863).
///
/// Asked on every way out because a caller that stops part way — a
/// statement's timeout between an `ENCRYPT`'s batches, a shred's commit that
/// lost every attempt, a reseal's catalogue commit refused, a keying refused a
/// key — has committed deletes that need the purge as surely as a caller that
/// finished. Only an ask ended an owe, and such a caller's graph stayed owed
/// for the life of the process: every pass's end kept its record, and every
/// later compaction retired its superseded versions against the full
/// watermark, whatever the change feed's window, refusing its feed's
/// consumers and lifting the floor of every tenant's point-in-time reads.
///
/// A caller that commits in batches holds one across them, and asks once: a
/// purge asked per batch would have a pass serve each.
#[must_use = "dropping what is owed asks for the purge at once: hold it until the deletes it is owed for are done"]
pub struct OwedPurge {
    /// The store the purge is owed in: a handle to it, never a view.
    store: Store,
    /// The graph whose superseded versions the purge takes.
    graph: (engram_key::Realm, engram_key::Namespace),
}

impl OwedPurge {
    /// The graph whose purge is owed.
    pub fn graph(&self) -> (engram_key::Realm, engram_key::Namespace) {
        self.graph
    }

    /// Record the purge beside the log again, if the record there does not
    /// say it — one that could not be written when the purge was owed: a
    /// caller that commits in batches calls this before each, so a stop
    /// after a batch finds the purge recorded once the record can be written.
    pub fn record_again(&self) {
        self.store
            .inner
            .purge_owed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record();
    }

    /// The caller's deletes are done: ask for the purge, which the pass that
    /// takes it serves. Dropping this asks the same.
    pub fn ask(self) {}
}

impl Drop for OwedPurge {
    fn drop(&mut self) {
        self.store.ask_owed_history_purge(self.graph);
    }
}

impl std::fmt::Debug for OwedPurge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwedPurge").field("graph", &self.graph).finish()
    }
}

/// Whose history a history purge takes out of a commit log held in memory
/// alone ([`Store::purge_log_window`]), beyond a shredded realm's records and
/// a dropped namespace's, which it always takes: the superseded versions of
/// these tenants', which its compaction retired. A column shred, an
/// `ENCRYPT`'s backfill and a reseal name the graph whose old values they
/// replaced ([`Store::request_history_purge_of`]); another tenant's
/// superseded versions are no part of what a purge drops, and stay in the
/// window as they would have without it — the change feed reads its
/// before-images from them (ledger L-1712).
///
/// The record that a purge is owed says it ([`history_purge_record`]), so a
/// purge asked again after a restart takes what it was asked to take, and
/// no other graph's history (ledger L-1805).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct PurgeScope {
    /// Every tenant's: a purge asked by a caller that names none
    /// ([`Store::request_history_purge`]), or recorded owed before this
    /// open by a record that does not say whose.
    every: bool,
    /// The tenants named.
    tenants: std::collections::BTreeSet<(engram_key::Realm, engram_key::Namespace)>,
}

impl PurgeScope {
    /// Whether the purge takes `(realm, namespace)`'s superseded versions.
    fn takes(&self, realm: engram_key::Realm, namespace: engram_key::Namespace) -> bool {
        self.every || self.tenants.contains(&(realm, namespace))
    }

    /// Every tenant's.
    fn every() -> PurgeScope {
        PurgeScope {
            every: true,
            tenants: std::collections::BTreeSet::new(),
        }
    }

    /// Whether this takes everything `other` takes.
    fn covers(&self, other: &PurgeScope) -> bool {
        self.every || (!other.every && other.tenants.is_subset(&self.tenants))
    }

    /// What this and `other` take, as a record says it: every tenant's past
    /// [`PURGE_RECORD_GRAPHS_MAX`] graphs.
    fn with(&self, other: &PurgeScope) -> PurgeScope {
        if self.every || other.every {
            return PurgeScope::every();
        }
        let tenants: std::collections::BTreeSet<_> = self.tenants.union(&other.tenants).copied().collect();
        if tenants.len() > PURGE_RECORD_GRAPHS_MAX {
            return PurgeScope::every();
        }
        PurgeScope { every: false, tenants }
    }
}

/// Where compactions retired superseded versions, for a change feed's
/// before-images (ledger L-1864): see [`Store::before_images_retired_below`].
#[derive(Debug, Default)]
struct BeforeImagesRetired {
    /// The highest watermark versions of a tenant owed no purge were retired
    /// below: held under the change feed's window, so below every record the
    /// log still holds.
    kept: u64,
    /// The highest watermark every tenant's versions were retired below by a
    /// purge that named no graph.
    every: u64,
    /// Per tenant a purge was owed to, the highest watermark its versions
    /// were retired below, the window's floor aside. One entry per tenant a
    /// purge named, as the purge's own record of whose history it took.
    purged: BTreeMap<(engram_key::Realm, engram_key::Namespace), u64>,
}

/// What a compaction retires superseded versions against
/// ([`Store::retain_chain`]; ledger L-1864).
///
/// A change feed reads an update's before-image from the store once the log
/// no longer holds the record that wrote it. A compaction whose watermark was
/// at or past the update retired that version, and the update then read as
/// a creation — and as one to a session the update's change was invisible
/// to, a write to a property withheld from it alone, which named the entity
/// and the commit of a change it may not see. So once the log has been
/// released below some record, the watermark is held below the oldest record
/// it still holds — `--cdc-retain`'s window, or the records since the last
/// checkpoint — and no version a record of the window superseded is retired:
/// the window's before-images stay exact. A version a record released from
/// the log superseded is retired as before. A tenant owed a history purge
/// ([`Store::request_history_purge_of`]) is retired against the watermark
/// itself, whatever the window: the purge takes its superseded versions out
/// of the files, and its positions before the purge are refused.
#[derive(Debug, Clone)]
pub(crate) struct Retirement {
    /// The GC watermark: the oldest pinned timestamp, or the clock.
    watermark: u64,
    /// The watermark held below the change feed's window: `watermark` when
    /// the log was never released, or holds no record.
    kept: u64,
    /// The tenants retired against `watermark` itself: those owed a purge.
    purged: PurgeScope,
}

impl Retirement {
    /// The watermark the versions of logical key `key` are retired against.
    pub(crate) fn of(&self, key: &[u8]) -> u64 {
        if self.kept == self.watermark {
            return self.watermark;
        }
        let purged = self.purged.every || key_tenant(key).is_some_and(|(r, n)| self.purged.takes(r, n));
        if purged { self.watermark } else { self.kept }
    }
}

/// The tenant a logical key belongs to: its realm and namespace, which lead
/// every key ([`engram_key::KeyPrefix::encode_into`]).
fn key_tenant(key: &[u8]) -> Option<(engram_key::Realm, engram_key::Namespace)> {
    let realm = u32::from_be_bytes(key.get(0..4)?.try_into().ok()?);
    let namespace = u32::from_be_bytes(key.get(4..8)?.try_into().ok()?);
    Some((engram_key::Realm(realm), engram_key::Namespace(namespace)))
}

/// The most graphs a record that a purge is owed names ([`history_purge_record`]);
/// past them it says every graph's. A record is rewritten, its file and its
/// directory synced, under the lock every purge asked takes, each time the
/// purges asked name a graph it does not. The start's keying of
/// unique-constraint markers in a directory just opted in to encryption owes
/// a purge for every graph whose markers it moves, before their deletes
/// commit, so at the owner's ten thousand tenants a bound of 1,024 cost
/// 1,025 synced rewrites of up to about 28 KB in one start. Sixteen bounds a
/// record at 526 bytes and the rewrites between two passes at seventeen,
/// however many graphs are owed. Past it a purge owed across a restart takes
/// every graph's superseded versions, as one that names none does; the purge
/// asked in the same process still takes only the graphs named.
const PURGE_RECORD_GRAPHS_MAX: usize = 16;

/// Records of the log in memory a window purge copies out under one hold of
/// the log latch ([`Store::purge_log_window`]): a copy of a few hundred
/// kilobytes, which no writer waits long on.
const WINDOW_PURGE_PART: u64 = 4_096;

/// How far past the newest version it keeps a paged directory's open puts
/// the commit clock and the point-in-time floor, for a segment file that may
/// be a full compaction's output and does not record the newest commit its
/// merge was given ([`Store::open_paged_dir_with`], ledger L-1948). That
/// merge may have purged commits newer than anything it kept, and nothing
/// says how many: 2^40 timestamps is more than any merge's inputs hold — at
/// a million commits a second, twelve days of them, every one purged — and a
/// sliver of the room below [`engram_log::COUNTER_LIMIT`]. The clock moves
/// once for such a file, not at every open: each open while it is in the
/// directory puts the clock at the same place, from the same newest version,
/// and the full compaction that merges it writes a file that records a
/// newest commit at least there, which the next open sets the clock from.
const UNRECORDED_MERGE_MARGIN: u64 = 1 << 40;

/// Whether a reader of a tenant's changes reads the record `h` heads — a
/// node's or a relationship's, which a change feed reports (engram-graph's
/// `cdc`): a purge that drops one refuses that tenant's positions before it,
/// and one that drops only records no feed reads refuses none
/// ([`Store::purge_log_window`]).
fn read_by_a_change_feed(h: &RoutingHeader) -> bool {
    h.kind == engram_key::Kind::NODE || h.kind == engram_key::Kind::EDGE
}

/// What the record that a history purge is owed says first, for whoever
/// finds it.
const PURGE_OWED_TEXT: &[u8] = b"engram: a history purge is owed; the next start of this directory runs it\n";

/// The record's line for a purge of every graph's history.
const PURGE_OWED_EVERY: &str = "every";

/// The record's last line: a record without it was cut short.
const PURGE_OWED_END: &str = "end";

/// The file beside the write-ahead log at `wal` that says a history purge is
/// owed (remediation plan L10): written, and synced with its directory, when
/// a purge is asked ([`Store::request_history_purge`]), and removed once the
/// pass that serves it has run ([`Store::history_purge_done`]). A store
/// opened over a log with one beside it asks for the purge again. A column
/// shred's, a reseal's or a constraint keying's deletes leave nothing a
/// start could find again — what they deleted is only history, superseded
/// versions and tombstones, which every store holds — so without it a stop
/// before the pass, or a pass that failed, would leave their records in the
/// files for good.
///
/// After its first line it says whose superseded versions the purge takes
/// out of a log held in memory alone: `every`, or a line `graph <realm>
/// <namespace>` for each graph named, at most 16 of them; then `end`.
/// Realm and namespace numbers are what the log's routing headers carry in
/// the clear. A record that does not say — an earlier build's, one
/// cut short by a crash as it was written, one that cannot be read — is read
/// as every graph's (ledger L-1805): a purge that takes too much costs
/// windowed history, and one that takes too little leaves what it was to
/// drop in memory.
pub fn history_purge_record(wal: &std::path::Path) -> std::path::PathBuf {
    wal.with_extension("wal.purge")
}

/// Put the record that a purge of `scope`'s history is owed at `path`,
/// durably: its bytes synced, then its directory.
fn write_history_purge_record(path: &std::path::Path, scope: &PurgeScope) -> std::io::Result<()> {
    use std::io::Write;
    let mut text = String::from_utf8_lossy(PURGE_OWED_TEXT).into_owned();
    if scope.every {
        text.push_str(PURGE_OWED_EVERY);
        text.push('\n');
    } else {
        for (realm, namespace) in &scope.tenants {
            text.push_str(&format!("graph {} {}\n", realm.0, namespace.0));
        }
    }
    text.push_str(PURGE_OWED_END);
    text.push('\n');
    let mut f = std::fs::File::create(path)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    engram_log::sync_parent_dir(path)
}

/// Whose history the record at `path` says its purge takes: every graph's
/// when it does not say — see [`history_purge_record`].
fn read_history_purge_record(path: &std::path::Path) -> PurgeScope {
    let said = std::fs::read(path).ok().and_then(|bytes| {
        let text = std::str::from_utf8(bytes.strip_prefix(PURGE_OWED_TEXT)?).ok()?;
        let mut lines: Vec<&str> = text.split_terminator('\n').collect();
        if lines.pop() != Some(PURGE_OWED_END) {
            return None;
        }
        if lines == [PURGE_OWED_EVERY] {
            return Some(PurgeScope::every());
        }
        let mut scope = PurgeScope::default();
        for line in lines {
            let mut words = line.strip_prefix("graph ")?.split(' ');
            let (realm, namespace) = (words.next()?.parse().ok()?, words.next()?.parse().ok()?);
            if words.next().is_some() {
                return None;
            }
            scope.tenants.insert((engram_key::Realm(realm), engram_key::Namespace(namespace)));
        }
        Some(scope)
    });
    match said {
        Some(scope) => scope,
        None => {
            counted!("store.history purge records read as every graph's: they do not say whose");
            PurgeScope::every()
        }
    }
}

impl PurgeOwed {
    /// Put the record on disk, saying whose history the purges asked take,
    /// unless one there says that already or there is nowhere to put it: a
    /// record on disk is widened to what it said and what is asked since.
    /// One that cannot be written leaves the purge asked in memory alone, or
    /// the graph asked since outside the record on disk, which a stop before
    /// its pass loses: counted, and said to the operator, naming the record
    /// and why — nothing else would tell them (the follow-up L-845). The
    /// next request writes it if it can.
    fn record(&mut self) {
        let Some(path) = self.path.as_deref() else {
            return;
        };
        let next = match &self.recorded {
            Some(on_disk) if on_disk.covers(&self.scope) => return,
            Some(on_disk) => on_disk.with(&self.scope),
            None => PurgeScope::default().with(&self.scope),
        };
        match write_history_purge_record(path, &next) {
            Ok(()) => {
                self.recorded = Some(next);
                counted!("store.history purges recorded as owed");
            }
            Err(e) => {
                counted!("store.history purges not recorded as owed: the record could not be written");
                engram_observe::log_warn!(
                    "[engram-store] a history purge is asked and could not be recorded as owed at {}: {e}. It runs \
                     in this process; a stop before it loses it, and the superseded versions it is to drop stay in \
                     the files until a later purge",
                    path.display()
                );
            }
        }
    }

    /// A pass is done, and `still` — graphs whose purge it may not have
    /// covered ([`Store::history_purge_done`], ledger L-1863), every graph's
    /// when `every` — stay owed: the purges asked are narrowed to them, and
    /// so is the record on disk, rewritten to name them alone. A record that
    /// cannot be rewritten keeps what it said, which takes more than is
    /// owed: a purge run once more costs a rewrite.
    ///
    /// The purges asked keep naming exactly those graphs, however many: the
    /// bound of [`PURGE_RECORD_GRAPHS_MAX`] is the record's alone. Narrowed
    /// to the record's form, more than sixteen graphs owed made them every
    /// graph's in memory, and every later compaction retired every tenant's
    /// superseded versions against its full watermark, whatever the change
    /// feed's window, and every later window purge took them out of memory
    /// and refused those tenants' positions.
    fn keep_owed(&mut self, every: bool, still: std::collections::BTreeSet<(engram_key::Realm, engram_key::Namespace)>) {
        counted!("store.history purge records kept: graphs owed a purge the pass may not have covered");
        self.scope = PurgeScope { every, tenants: still };
        let Some(path) = self.path.as_deref() else {
            return;
        };
        let on_disk = PurgeScope::default().with(&self.scope);
        if self.recorded.as_ref() == Some(&on_disk) {
            return;
        }
        if write_history_purge_record(path, &on_disk).is_ok() {
            self.recorded = Some(on_disk);
        }
    }
}

/// `[lo, hi)` of every key of `realm`: a logical key begins with its realm.
fn realm_span(realm: engram_key::Realm) -> (Vec<u8>, Option<Vec<u8>>) {
    let lo = realm.0.to_be_bytes().to_vec();
    let hi = realm.0.checked_add(1).map(|r| r.to_be_bytes().to_vec());
    (lo, hi)
}

/// Whether any of `segments` may hold a key of `realm`: whether a pass over
/// them meets the realm, and resolves its remote keys at its start
/// (`key_view::every_realm_pass`; remediation plan M26).
fn segments_hold_realm(segments: &[Arc<SealedSegment>], realm: engram_key::Realm) -> bool {
    let (lo, hi) = realm_span(realm);
    segments.iter().any(|s| s.may_hold_in(&lo, hi.as_deref()))
}

/// Whether `entries` name `realm`: the realms a replay of them meets, and
/// resolves the remote keys of at its start (`key_view::every_realm_pass`;
/// remediation plan M26). The set is built when it is first asked, which
/// only a store that seals while some realm's keys are remote does.
fn realms_named(entries: &[Entry]) -> impl FnMut(engram_key::Realm) -> bool + '_ {
    let mut named: Option<BTreeSet<engram_key::Realm>> = None;
    move |realm| {
        named
            .get_or_insert_with(|| entries.iter().map(|e| e.header.realm).collect())
            .contains(&realm)
    }
}

/// `[lo, hi)` of every key of the graph `(realm, ns)`: a logical key begins
/// with its realm, then its namespace.
fn namespace_span(realm: engram_key::Realm, ns: engram_key::Namespace) -> (Vec<u8>, Option<Vec<u8>>) {
    let at = |r: u32, n: u32| {
        let mut v = r.to_be_bytes().to_vec();
        v.extend_from_slice(&n.to_be_bytes());
        v
    };
    let lo = at(realm.0, ns.0);
    let hi = match ns.0.checked_add(1) {
        Some(n) => Some(at(realm.0, n)),
        None => realm.0.checked_add(1).map(|r| r.to_be_bytes().to_vec()),
    };
    (lo, hi)
}

/// The rows compaction drops: every row of a shredded realm and of a
/// dropped namespace (remediation plan L10, NEW-3).
pub(crate) struct DroppedRows {
    realms: std::collections::BTreeSet<engram_key::Realm>,
    namespaces: std::collections::BTreeSet<(engram_key::Realm, engram_key::Namespace)>,
}

impl DroppedRows {
    /// No rows: what a young merge drops (ledger L-2143). The base below it
    /// may hold older versions of a dropped graph's rows, which a row dropped
    /// from the young segments alone would let a reader find again; they all
    /// go at the next full compaction.
    pub(crate) fn none() -> DroppedRows {
        DroppedRows {
            realms: std::collections::BTreeSet::new(),
            namespaces: std::collections::BTreeSet::new(),
        }
    }

    /// Whether nothing is dropped.
    fn is_empty(&self) -> bool {
        self.realms.is_empty() && self.namespaces.is_empty()
    }

    /// Whether `key`'s row is dropped — counted, by why.
    pub(crate) fn drops(&self, key: &[u8]) -> bool {
        if self.is_empty() {
            return false;
        }
        let word = |at: usize| key.get(at..at + 4).and_then(|b| b.try_into().ok()).map(u32::from_be_bytes);
        let Some(realm) = word(0).map(engram_key::Realm) else {
            return false;
        };
        if self.realms.contains(&realm) {
            counted!("store.compaction dropped a shredded realm's row");
            return true;
        }
        if word(4).is_some_and(|n| self.namespaces.contains(&(realm, engram_key::Namespace(n)))) {
            counted!("store.compaction dropped a dropped namespace's row");
            return true;
        }
        false
    }

    /// Every span a dropped row may lie in.
    fn spans(&self) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        let mut v: Vec<_> = self.realms.iter().map(|r| realm_span(*r)).collect();
        v.extend(self.namespaces.iter().map(|(r, n)| namespace_span(*r, *n)));
        v
    }
}

/// What a purge of a data directory's log did ([`Store::purge_log_history`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogPurge {
    /// Records the rewritten log holds — beacons not counted.
    pub kept: u64,
    /// Records it no longer holds: a dropped realm's or namespace's, and
    /// every one whose version the store retired.
    pub dropped: u64,
}

/// The state one fsync is shared through.
///
/// Held for the duration of the fsync — deliberately. A worker that arrives
/// while a sync is running blocks on this mutex, and when it gets in it finds
/// either that the sync covered its records (`synced_seq >= need`, done) or
/// that it must run the next one. That is the whole group-commit protocol,
/// with the mutex doing the work a condvar and a `syncing` flag would; the hot
/// lock is NOT held here, so appends from every other worker proceed while the
/// disk works.
struct GroupSync {
    /// Log sequence up to which records are on stable storage.
    synced_seq: u64,
    /// A clone of the WAL's file handle, or `None` for an in-memory store.
    file: Option<std::fs::File>,
}

/// The in-memory store one shard owns. A cheap `Arc` handle — clone shares.
#[derive(Clone)]
pub struct Store {
    inner: Arc<StoreInner>,
    /// A point-in-time view's timestamp ([`Store::as_of`]): the visible clock
    /// this handle reads is frozen here, and writes through it are refused.
    as_of: Option<u64>,
    /// The pin that keeps a view's versions from being retired while the
    /// view lives.
    _view_pin: Option<Arc<SnapshotPin>>,
}

// The D2-revision canary. The store WAS `!Sync` "on purpose"; the concurrent-
// write program requires it to cross threads, so `Send + Sync` is now a load-
// bearing property and this fails the BUILD if a future field reintroduces an
// `Rc`/`RefCell`/`!Send` member. (A comment claiming the property is not the
// property — this is.)
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Store>();
};

impl Default for Store {
    fn default() -> Self {
        Self::new()
    }
}

/// What a span merge hands its visitor: the body, and the value when
/// values were asked for (a block row's record is assembled only then).
/// Returning `false` stops the walk.
pub type SpanVisitor<'a> = dyn FnMut(&[u8], Option<&[u8]>) -> bool + 'a;

/// What a column scan that can be stopped asks of its caller as it walks
/// ([`Store::scan_column_each`]): told the bytes of row-form records the scan
/// holds now, at each window of a paged segment's blocks it reads, every
/// [`SCAN_LOOK_ROWS`] rows it visits and every [`SCAN_LOOK_BYTES`] of values
/// it hands over, it answers whether the scan goes on. A
/// statement's look reads its stop and charges its meter; a build's reads
/// the build's stops and measures what it holds.
pub type ScanLook<'a> = dyn FnMut(u64) -> bool + 'a;

/// Rows a column scan visits between two looks at its caller ([`ScanLook`]):
/// 1,024, and at each window besides.
pub const SCAN_LOOK_ROWS: u64 = 1024;

/// The bytes of column values a scan hands over, or holds back, between two
/// looks at its caller, however few rows they are (1 MiB): counted in rows
/// alone, a column of values of a megabyte each was looked at once every
/// gigabyte, and a statement's sweep over one held 3,243 MB against a share
/// of 819 MB before its look refused it (ledger L-2056, build 1032).
pub const SCAN_LOOK_BYTES: u64 = 1 << 20;

/// How a column scan that can be declined or stopped ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ColumnScanEnd<T> {
    /// It read its whole range: what it answers.
    Done(T),
    /// Its range held more than its budget, in rows visited, bytes resolved
    /// or entries handed over: the caller's per-member path answers instead.
    Declined,
    /// Its look said stop ([`ScanLook`]): nothing it read answers anything.
    Stopped,
}

/// What a streamed column read hands over ([`Store::column_walk_streamed`]),
/// and so which of the column reads' events and counters it names.
#[derive(Debug, Clone, Copy)]
enum ColumnRead {
    /// Each entry's value.
    Values,
    /// Each key carrying the column, once.
    Presence,
}

impl ColumnRead {
    /// A block row was handed over.
    fn served_a_block_row(self) {
        match self {
            ColumnRead::Values => {
                sometimes!("store.columnar column scan served a block row", true);
            }
            ColumnRead::Presence => {
                sometimes!("store.column presence scan served a block row", true);
            }
        }
    }

    /// A row-form record's column was handed over.
    fn fell_back_to_a_row(self) {
        match self {
            ColumnRead::Values => {
                sometimes!("store.columnar column scan fell back to a row", true);
            }
            ColumnRead::Presence => {
                sometimes!("store.column presence scan fell back to a row", true);
            }
        }
    }
}

/// What a streamed column read has spent of its budgets, as the resident
/// read counts them ([`Store::column_walk_streamed`]).
#[derive(Debug, Default)]
struct ColumnWalkFigures {
    /// Row-form rows visited until their key was resolved.
    visited: usize,
    /// Record bytes resolved, keys included.
    held: usize,
    /// Entries handed over.
    handed: u64,
    /// Rows merged since the last look at the caller.
    since_look: u64,
    /// Bytes of values handed over or held back since the last look at the
    /// caller ([`SCAN_LOOK_BYTES`]).
    since_look_bytes: u64,
    /// Whether it declined on its byte budget.
    on_bytes: bool,
    /// Whether it declined on the entries it handed over.
    on_entries: bool,
}

/// A resident column read's walk of its block rows and of the row-form rows
/// it resolved, as it hands them over, and what it holds, for its look
/// ([`ScanLook`]): asked every [`SCAN_LOOK_ROWS`] rows walked, handed over or
/// not (ledger L-2099), and each [`SCAN_LOOK_BYTES`] of values handed over
/// (ledger L-2056). The look was asked only while the row-form rows were
/// resolved, so a read of a compacted resident store's block rows read no
/// stop and charged nothing.
struct ResidentWalk {
    /// Rows walked since the last look.
    since: u64,
    /// Bytes of values handed over since the last look ([`SCAN_LOOK_BYTES`]).
    since_bytes: u64,
    /// The bytes the read holds: its resolved rows, and what it keeps.
    held: u64,
}

impl ResidentWalk {
    /// A walk whose read holds `held` bytes of resolved rows.
    fn new(held: u64) -> ResidentWalk {
        ResidentWalk {
            since: 0,
            since_bytes: 0,
            held,
        }
    }

    /// The read holds `bytes` more.
    fn hold(&mut self, bytes: u64) {
        self.held = self.held.saturating_add(bytes);
    }

    /// A value of `bytes` was handed over: its caller holds it, and is
    /// looked at once a mebibyte of them has gone by, however few rows.
    fn handed(&mut self, bytes: usize) {
        self.since_bytes = self.since_bytes.saturating_add(bytes as u64);
    }

    /// One row walked: whether the read goes on.
    fn step(&mut self, look: &mut ScanLook<'_>) -> bool {
        self.since += 1;
        if self.since < SCAN_LOOK_ROWS && self.since_bytes < SCAN_LOOK_BYTES {
            return true;
        }
        self.since = 0;
        self.since_bytes = 0;
        look(self.held)
    }
}

/// Whether the resident column pass answers a read over `sealed` as a scan
/// of the records does: a set of one resident segment at most. The pass lets
/// any row-form row of a key — the tail's, or a segment's — shadow every block
/// row of it, and within one segment a key is a chain or a block row, never
/// both, while the tail is newer than any segment. Over two segments an older
/// one's row-form row can share its key with a newer one's block row, and the
/// pass answered the older (ledger L-2101): a tiered compaction of the young
/// segments, beside a base holding the key in row form, made exactly that.
/// A paged segment is never read by it: its rows are a column read's, and
/// the pass resolved every one of them into memory first (ledger L-2099).
fn resident_pass_answers(sealed: &Sealed) -> bool {
    sealed.segments.len() <= 1 && sealed.segments.iter().all(|s| s.as_resident().is_some())
}

/// Count how a streamed column read of `read` ended early, under the names
/// the resident read counts them by, and answer `end`.
fn column_walk_ended(end: ColumnScanEnd<u64>, read: ColumnRead, walk: &ColumnWalkFigures) -> ColumnScanEnd<u64> {
    match (&end, read) {
        (ColumnScanEnd::Stopped, _) => counted!("store.column scans stopped by their caller"),
        (ColumnScanEnd::Declined, ColumnRead::Values) if walk.on_entries => {
            sometimes!("store.column scan aborted on its budget in block rows", true);
        }
        (ColumnScanEnd::Declined, ColumnRead::Presence) if walk.on_entries => {
            sometimes!("store.column presence scan aborted on its budget", true);
        }
        (ColumnScanEnd::Declined, _) => {
            if walk.on_bytes {
                counted!("store.row-form span walk stopped on its byte budget");
            } else {
                counted!("store.row-form span walk stopped on its visit budget");
            }
            match read {
                ColumnRead::Values => {
                    counted!("store.column scan declined on rows visited");
                    sometimes!("store.column scan declined on its visit budget", true);
                }
                ColumnRead::Presence => counted!("store.column presence scan declined on rows visited"),
            }
        }
        (ColumnScanEnd::Done(_), _) => {}
    }
    end
}

/// A resolved span — the visible value per key (`None` for a tombstone) —
/// together with the sealed set it was resolved against, so a caller that
/// continues into the segments reads the same set the tail was merged with.
type ResolvedSpan = (
    BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    arc_swap::Guard<std::sync::Arc<Sealed>>,
);

impl Store {
    /// The log latch. Every latch in this store is poison-TOLERANT on purpose:
    /// a panic under a latch is a crash, and this store's crash-consistency
    /// is the WAL's guarantee (log THEN publish, so the memtable is never left
    /// half-published), not the latch's. std's poisoning would convert a
    /// recoverable crash into an unrecoverable one — exactly what
    /// `tests/recovery.rs` asserts must NOT happen: after a crash injected
    /// mid-write, the surviving store still answers reads and recovery
    /// replays the log.
    fn log_mut(&self) -> LogGuard<'_> {
        LogGuard {
            held: self.inner.log.lock().unwrap_or_else(|e| e.into_inner()),
            whole: &self.inner.log_kept_whole,
        }
    }

    fn pins_mut(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, u32>> {
        self.inner.pins.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn locks_mut(&self) -> std::sync::MutexGuard<'_, Locks> {
        self.inner.locks.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Mark `ts` published to the tail and advance the visible clock over
    /// every consecutive published timestamp. Called by the [`CommitSlot`]
    /// guard, on every path out of a write — including a panic's unwind, so
    /// a writer that dies between allocation and publish cannot hold the
    /// clock back for ever (its version is in the log; recovery replays it).
    /// Lock-free: one store into the ring, then a CAS loop shared with every
    /// other publisher.
    fn publish_ts(&self, ts: u64) {
        use std::sync::atomic::Ordering;
        let ring = &self.inner.visibility.ring;
        let n = ring.len() as u64;
        // A slot is reused every `n` timestamps. Before claiming ours, the
        // clock must have passed the stamp that last used it — otherwise a
        // slow writer's unpublished stamp would be overwritten and skipped.
        let mut waited = 0u32;
        while self.inner.visible_ts.load(Ordering::Acquire) + n <= ts {
            self.advance_visible(); // waiters drive the clock — see `finish`
            backoff(&mut waited);
            stall_report(&mut waited, || {
                format!(
                    "publish_ts ring-lap wait: visible {} + {n} <= ts {ts} (next_ts {})",
                    self.inner.visible_ts.load(Ordering::Relaxed),
                    self.inner.next_ts.load(Ordering::Relaxed),
                )
            });
        }
        ring[(ts % n) as usize].store(ts, Ordering::Release);
        self.advance_visible();
    }

    /// Advance the visible clock over every consecutive published slot.
    fn advance_visible(&self) {
        use std::sync::atomic::Ordering;
        let ring = &self.inner.visibility.ring;
        let n = ring.len() as u64;
        loop {
            let cur = self.inner.visible_ts.load(Ordering::Acquire);
            let next = cur + 1;
            if ring[(next % n) as usize].load(Ordering::Acquire) != next {
                return; // the gap below is still in flight
            }
            // Another publisher may advance past us meanwhile; a lost CAS
            // just means the clock already moved, and the loop re-reads it.
            let _ = self.inner.visible_ts.compare_exchange(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
    }

    /// Force the visible clock to at least `ts` — the replay paths, which
    /// publish in log order themselves and may carry gaps (a bulk-loaded
    /// primary allocated timestamps its log never saw). Single-writer by
    /// construction (recovery, replication, open), so a plain max suffices.
    fn advance_visible_to(&self, ts: u64) {
        self.inner
            .visible_ts
            .fetch_max(ts, std::sync::atomic::Ordering::AcqRel);
        self.advance_visible();
    }

    /// Allocate a commit timestamp under the log latch and hand back the
    /// guard that publishes it. The caller appends to the log through the
    /// same guard, then releases the latch BEFORE it touches the tail.
    fn allocate(&self) -> (LogGuard<'_>, CommitSlot<'_>) {
        let lg = self.log_mut();
        let ts = self.bump_ts();
        (lg, CommitSlot { store: self, ts })
    }

    /// CUT A BACKUP (ledger L-2180): the sealed set and the log's durable head
    /// at one moment, and a hold that keeps the log's file whole from its
    /// anchor until the cut is let go of.
    ///
    /// Taken in the group-commit order, the group mutex then the log latch,
    /// as [`Store::checkpoint_wal`] takes them, and nothing else is done under
    /// them: the set is an `Arc` taken, the head a number read. While the cut
    /// lives, every checkpoint is owed rather than taken, so the file keeps
    /// every record from the anchor it had at the cut; seals, spills and
    /// compactions go on. The set held keeps each paged segment, and its
    /// open file, alive: a compaction that finishes meanwhile unlinks its
    /// inputs, and a copy reading through the segments' own handles
    /// ([`paged::PagedSegment::copy_verified_to`]) reads them whole.
    pub fn backup_cut(&self) -> BackupCut {
        let _g = self.inner.group.lock().unwrap_or_else(|e| e.into_inner());
        let _lg = self.log_mut();
        self.inner.backup_holds.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let sealed = self.inner.sealed.load_full();
        let head_seq = self.inner.durable_seq.load(std::sync::atomic::Ordering::Acquire);
        counted!("store.backup cut");
        BackupCut {
            store: self.clone(),
            sealed,
            head_seq,
        }
    }

    /// Backups holding their cut now ([`Store::backup_cut`]).
    pub fn backup_holds(&self) -> u64 {
        self.inner.backup_holds.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The immutable sealed segments — loaded WITHOUT a lock. Hold the returned
    /// guard only as long as the read needs; a seal/compact swaps a fresh set in.
    ///
    /// A reader asks the tail for its key FIRST and loads the set AFTER that look:
    /// a seal moves the tail's versions into a new set, so one loaded before the
    /// look may lack what the look then no longer finds. A set held over several
    /// keys is compared with the one that stands after each look
    /// ([`Store::gather_at`], ledger L-2717).
    fn sealed(&self) -> arc_swap::Guard<std::sync::Arc<Sealed>> {
        self.inner.sealed.load()
    }

    /// Whether the tail currently holds any versions. When false, a read may
    /// resolve from `sealed` alone and never touch a shard latch. `Acquire`
    /// pairs with the `Release` in the write/seal paths.
    fn tail_has_versions(&self) -> bool {
        self.inner
            .tail_nonempty
            .load(std::sync::atomic::Ordering::Acquire)
            != 0
    }

    /// Versions in the tail — for the adapter that decides when to seal.
    /// Summed over the shards' own counters (each maintained under its shard
    /// latch), so the hot write path touches no shared counter.
    pub fn tail_versions(&self) -> usize {
        self.inner.tail.versions()
    }

    /// Record that the tail gained versions. A FLAG, not a count, and set
    /// only on the empty→non-empty transition: a store to a line every core
    /// reads invalidates it for all of them, so an unconditional store here
    /// was one more shared write per write. The per-shard counts are what
    /// `tail_versions` sums.
    fn tail_added(&self) {
        use std::sync::atomic::Ordering;
        if self.inner.tail_nonempty.load(Ordering::Relaxed) == 0 {
            self.inner.tail_nonempty.store(1, Ordering::Release);
        }
    }

    /// Publish that the tail is empty (seal drained it). `Release` so a reader
    /// seeing 0 also sees the freshly-swapped `sealed`.
    fn tail_cleared(&self) {
        self.inner
            .tail_nonempty
            .store(0, std::sync::atomic::Ordering::Release);
    }

    /// Reserve the next commit ts, returning it and advancing. Called under the
    /// log latch, so the stamps are handed out in log order.
    fn bump_ts(&self) -> u64 {
        self.inner
            .next_ts
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
    }

    /// This store's id: one no other store the process has made shares, and
    /// every handle on it — a clone, a point-in-time view — answers the same.
    /// What a count kept per database rather than per process is keyed by,
    /// since a process may hold several databases, each a store of its own.
    #[must_use]
    pub fn instance(&self) -> u64 {
        self.inner.instance
    }

    /// Advance the allocation clock to at least `ts` — recovery replays
    /// stamped entries and must not later re-mint a ts the log already used.
    fn advance_ts_to(&self, ts: u64) {
        self.inner
            .next_ts
            .fetch_max(ts, std::sync::atomic::Ordering::AcqRel);
    }

    /// Where the clock goes past a replayed record: one past its commit
    /// timestamp. Refused for a timestamp past any a store's clock reaches,
    /// which only a crafted or damaged log carries — one past the last there
    /// is was arithmetic off the end of a `u64`.
    fn past_commit_of(e: &Entry) -> Result<u64, RecoverError> {
        let commit_ts = e.header.commit_ts;
        if commit_ts >= engram_log::COUNTER_LIMIT {
            return Err(RecoverError::PastTheClock { seq: e.seq, commit_ts });
        }
        Ok(commit_ts + 1)
    }

    /// An empty store. `next_ts` starts at 1 so ts 0 can mean "before
    /// everything" in reads.
    pub fn new() -> Self {
        /// The next store's id: one sequence for the process.
        static NEXT_INSTANCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let log = CommitLog::new();
        let log_bytes = log.bytes();
        let window_low = Arc::new(std::sync::atomic::AtomicU64::new(0));
        Store {
            inner: Arc::new(StoreInner {
                instance: NEXT_INSTANCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                sealed: arc_swap::ArcSwap::from_pointee(Sealed::default()),
                log: std::sync::Mutex::new(LogState {
                    log,
                    window: std::collections::VecDeque::new(),
                    window_cap: COMMIT_WINDOW_CAP,
                    window_low: Arc::clone(&window_low),
                }),
                window_low,
                tail: tail::ShardedTail::new(),
                next_ts: std::sync::atomic::AtomicU64::new(1),
                commit_window: std::sync::atomic::AtomicBool::new(true),
                window_suffix_scan: std::sync::atomic::AtomicBool::new(true),
                tail_span_copyout: std::sync::atomic::AtomicBool::new(true),
                tail_copyout_cap: std::sync::atomic::AtomicUsize::new(TAIL_COPYOUT_CAP),
                max_record_bytes: std::sync::atomic::AtomicUsize::new(MAX_RECORD_BYTES),
                range_delete_point_reads_cap: std::sync::atomic::AtomicUsize::new(RANGE_DELETE_POINT_READS_CAP),
                latch_clock: std::sync::OnceLock::new(),
                seal_clock: std::sync::OnceLock::new(),
                span_window_blocks: std::sync::atomic::AtomicUsize::new(SPAN_WINDOW_BLOCKS),
                column_scan_byte_budget: std::sync::atomic::AtomicUsize::new(
                    COLUMN_SCAN_BYTE_BUDGET,
                ),
                visible_ts: std::sync::atomic::AtomicU64::new(0),
                visibility: Visibility {
                    ring: (0..VISIBILITY_RING)
                        .map(|_| std::sync::atomic::AtomicU64::new(0))
                        .collect(),
                },
                next_segment_seq: std::sync::atomic::AtomicU64::new(0),
                segments_found_below: std::sync::atomic::AtomicU64::new(0),
                superseded_at_open: std::sync::OnceLock::new(),
                compacted_since_open: std::sync::atomic::AtomicBool::new(false),
                retired_below: std::sync::atomic::AtomicU64::new(0),
                unrecorded_merge_floor: std::sync::atomic::AtomicU64::new(0),
                before_images: std::sync::Mutex::new(BeforeImagesRetired::default()),
                sealed_swap: std::sync::Mutex::new(()),
                pins: std::sync::Mutex::new(BTreeMap::new()),
                locks: std::sync::Mutex::new(Locks::default()),
                unlogged: std::sync::atomic::AtomicU64::new(0),
                tail_nonempty: std::sync::atomic::AtomicUsize::new(0),
                persisted_indexes: arc_swap::ArcSwap::from_pointee(BTreeMap::new()),
                index_sidecars_at_open: std::sync::Mutex::new(IndexSidecarsAtOpen::default()),
                index_files_not_loaded: std::sync::Mutex::new(BTreeSet::new()),
                clock_at_open: std::sync::atomic::AtomicU64::new(u64::MAX),
                replayed_dir: std::sync::Mutex::new(None),
                adopted_persisted: std::sync::Mutex::new(std::collections::BTreeSet::new()),
                persisted_ends: std::sync::Mutex::new(BTreeMap::new()),
                persisted_written: std::sync::Mutex::new(BTreeMap::new()),
                persisted_loaded: std::sync::Mutex::new(BTreeMap::new()),
                index_set_carries: std::sync::RwLock::new(BTreeMap::new()),
                group: std::sync::Mutex::new(GroupSync {
                    synced_seq: 0,
                    file: None,
                }),
                durable_seq: std::sync::atomic::AtomicU64::new(0),
                compacting: std::sync::Mutex::new(()),
                spilling: std::sync::Mutex::new(()),
                spill_planned: std::sync::Mutex::new(SpillPlanState::default()),
                log_bytes,
                release_pass: ReleasePassState::default(),
                phase_hook: std::sync::RwLock::new(None),
                span_window_hook: std::sync::RwLock::new(None),
                span_window_hooked: std::sync::atomic::AtomicBool::new(false),
                write_pacer: std::sync::RwLock::new(None),
                background_sync_bytes: std::sync::atomic::AtomicU64::new(bulk::DEFAULT_BACKGROUND_SYNC_BYTES),
                at_rest: None,
                unbeaconed_dropped: std::sync::atomic::AtomicU64::new(0),
                replayed_at_open: std::sync::atomic::AtomicU64::new(0),
                log_in_the_clear: std::sync::atomic::AtomicU64::new(0),
                dropped_realms: std::sync::RwLock::new(std::collections::BTreeSet::new()),
                dropped_namespaces: std::sync::RwLock::new(std::collections::BTreeSet::new()),
                history_purge: std::sync::atomic::AtomicBool::new(false),
                log_generation: std::sync::atomic::AtomicU64::new(0),
                log_kept_whole: std::sync::atomic::AtomicBool::new(true),
                log_kept_at_checkpoint: std::sync::atomic::AtomicU64::new(0),
                checkpoint_owed: std::sync::atomic::AtomicU64::new(0),
                backup_holds: std::sync::atomic::AtomicU64::new(0),
                checkpointed_below: std::sync::atomic::AtomicU64::new(0),
                paged: std::sync::atomic::AtomicBool::new(false),
                purge_owed: std::sync::Mutex::new(PurgeOwed::default()),
                stamps_written: std::sync::Mutex::new(0),
                log_point_dir: std::sync::OnceLock::new(),
                log_point_written: std::sync::Mutex::new(0),
                lost_log: std::sync::OnceLock::new(),
                views: Arc::new(key_view::ViewsRequired::default()),
            }),
            as_of: None,
            _view_pin: None,
        }
    }

    /// An empty store whose values are sealed at rest under `at_rest`'s keys:
    /// in its WAL and in every segment file it writes.
    pub fn with_at_rest(at_rest: Arc<at_rest::AtRest>) -> Self {
        Self::built_with(Some(at_rest))
    }

    fn built_with(at_rest: Option<Arc<at_rest::AtRest>>) -> Self {
        let mut s = Self::new();
        let inner = Arc::get_mut(&mut s.inner).expect("a store just built has one handle");
        if let Some(ar) = &at_rest {
            // One flag for the store and the keys it opens.
            inner.views = Arc::clone(ar.views());
        }
        inner.at_rest = at_rest;
        s
    }

    /// From now on, refuse work on a thread with no key view installed
    /// (remediation plan NEW-1's follow-up): a read, a write or a key open
    /// of this store's rows is refused by name, [`StoreError::NoKeyView`],
    /// and counted. A server's boot calls it once it completes: before it,
    /// the store's open, replay, loaders and tools work with no view, as a
    /// test of the store itself does; after it, every thread's work runs
    /// under its statement's view or a named [`MaintenanceView`], and a
    /// thread its server forgot to give one fails closed instead of reading
    /// every tenant's rows. Once: nothing turns it off. A read has no error
    /// to return and a delete none either, so each of those is refused by a
    /// panic naming the refusal — answered as absent, a catalogue read
    /// could drop a DENY — and a write returns it. The flag is its
    /// encryption at rest's too: another store built over the same keys
    /// ([`Store::with_at_rest`]) opens nothing under them for work with no
    /// view either.
    pub fn require_key_views(&self) {
        self.inner.views.require();
    }

    /// Whether [`Store::require_key_views`] was called.
    pub fn key_views_required(&self) -> bool {
        self.inner.views.required()
    }

    /// Asked before work opens a key of this store's key ring that the
    /// store does not open for it — a column key, which the engine fetches
    /// from the ring itself: with no key view where the store requires one
    /// ([`Store::require_key_views`]), refused as [`StoreError::NoKeyView`]
    /// and counted, as a key the store opens would be, so no key is
    /// unwrapped — at a remote custodian or here — for a thread its server
    /// forgot to give a view. Work under a view is held to it where the key
    /// is fetched ([`KeyView::key_for`]).
    pub fn admit_key_open(&self) -> Result<(), StoreError> {
        key_view::admit_unviewed(self.views(), false).map_err(|_| StoreError::NoKeyView { write: false })
    }

    /// What decides whether work with no key view is served.
    #[inline]
    fn views(&self) -> &key_view::ViewsRequired {
        &self.inner.views
    }

    /// This store's encryption at rest, if it has it.
    pub fn at_rest(&self) -> Option<&Arc<at_rest::AtRest>> {
        self.inner.at_rest.as_ref()
    }

    pub(crate) fn inner_at_rest(&self) -> Option<Arc<at_rest::AtRest>> {
        self.inner.at_rest.clone()
    }

    /// The log payload for a put: the value sealed at rest when this store
    /// seals and the value is plaintext with something in it, else as given.
    /// A value the caller sealed is not sealed twice; an empty one holds
    /// nothing to hide. The envelope is sealed straight into the payload.
    fn logged_payload(
        &self,
        prefix: &KeyPrefix,
        key: &[u8],
        body: &[u8],
        value: &StoredValue,
    ) -> Result<Vec<u8>, StoreError> {
        match (&self.inner.at_rest, value) {
            (Some(ar), StoredValue::Plain(b)) if !b.is_empty() => {
                let mut out =
                    Vec::with_capacity(4 + body.len() + b.len() + engram_crypto::ENVELOPE_OVERHEAD);
                out.extend_from_slice(&(body.len() as u32 | PAYLOAD_AT_REST).to_be_bytes());
                out.extend_from_slice(body);
                ar.seal_into(prefix.realm, prefix.namespace, key, b, &mut out).map_err(StoreError::AtRest)?;
                LOG_BYTES_COPIED.fetch_add(out.len() as u64, std::sync::atomic::Ordering::Relaxed);
                Ok(out)
            }
            _ => Ok(Self::log_payload(body, Some(value.bytes()), false)),
        }
    }

    /// The version a replayed log record becomes. A record sealed at rest is
    /// opened with this store's keys; a shredded one replays as absent. With no
    /// keys it is refused — unless `keyless` (a replica that verifies a stream
    /// it cannot read), which keeps the ciphertext and refuses any read of it.
    ///
    /// In a store that seals, a record holding a value in the clear is refused
    /// unless `clear_ok` — an entry an opt-in adopted — or its KIND's writer
    /// seals it, or it is a structural row's empty value (remediation plan
    /// M20).
    ///
    /// `opener` is the replay's, over this store's keys — `None` when it has
    /// none — carried from record to record, so a replay asks the key ring
    /// once per key it meets (remediation plan V5).
    ///
    /// With `defer` — a store's own log replayed as it opens, or a replica's
    /// batch applied — a record whose key cannot be had now (its tenant's
    /// key manager down, or a remote key the replay's or the batch's start
    /// could not resolve) is kept sealed, as a paged block is cached, and
    /// opened where it is read (L-1530, L-1676): refused it there, the open
    /// refused every tenant of the store, and the batch every tenant's
    /// entries after it, until that one key manager answered. Its value is
    /// authenticated by its envelope where a read opens it; a store's own
    /// log by its beacons besides.
    #[allow(clippy::too_many_arguments)]
    fn replayed(
        &self,
        prefix: &KeyPrefix,
        key: &[u8],
        e: &Entry,
        value: &[u8],
        at_rest: bool,
        keyless: bool,
        clear_ok: bool,
        defer: bool,
        opener: &mut Option<at_rest::Opener<'_>>,
    ) -> Result<Version, RecoverError> {
        let ts = e.header.commit_ts;
        let tombstone = Version {
            commit_ts: ts,
            value: None,
            sealed: false,
            at_rest: false,
        };
        if e.header.op == Op::Delete {
            return Ok(tombstone);
        }
        if !at_rest
            && !clear_ok
            && !value.is_empty()
            && self.inner.at_rest.is_some()
            && prefix.kind.at_rest_class() == engram_key::AtRestClass::SealedByTheStore
        {
            counted!("store.log records in the clear refused in a sealed store");
            sometimes!("store.a value in the clear was refused by a store that seals", true);
            return Err(RecoverError::InTheClear { seq: e.seq });
        }
        if !at_rest {
            return Ok(Version {
                commit_ts: ts,
                value: Some(value.into()),
                sealed: prefix.kind.is_protected(),
                at_rest: false,
            });
        }
        match opener {
            Some(o) => match o.open(key, value) {
                Ok(at_rest::Opened::Plain(p)) => Ok(Version {
                    commit_ts: ts,
                    value: Some(p.into()),
                    sealed: false,
                    at_rest: false,
                }),
                Ok(at_rest::Opened::Shredded) => Ok(tombstone),
                Err(AtRestError::Unavailable(_)) if defer => {
                    counted!("store.log records replayed sealed: their key could not be had");
                    Ok(Version {
                        commit_ts: ts,
                        value: Some(value.into()),
                        sealed: false,
                        at_rest: true,
                    })
                }
                Err(error) => Err(RecoverError::AtRest { seq: e.seq, error }),
            },
            None if keyless => Ok(Version {
                commit_ts: ts,
                value: Some(value.into()),
                sealed: false,
                at_rest: true,
            }),
            None => Err(RecoverError::SealedWithoutKeys { seq: e.seq }),
        }
    }

    fn logical_key(prefix: &KeyPrefix, body: &[u8]) -> LogicalKey {
        // The full key minus the timestamp: encode with ts 0 and strip it.
        let mut k = encode_key(prefix, body, 0);
        k.truncate(k.len() - engram_key::COMMIT_TS_LEN);
        k
    }

    /// How long the logical key of `body` under `prefix` is: with an empty
    /// body, where the body of every key under the prefix starts (ledger
    /// L-2256's filter reads an adjacency row's body from there).
    pub fn logical_key_len(prefix: &KeyPrefix, body: &[u8]) -> usize {
        Store::logical_key(prefix, body).len()
    }

    fn check_kind(prefix: &KeyPrefix, value: &StoredValue) -> Result<bool, StoreError> {
        if !prefix.kind.is_valid() {
            return Err(StoreError::InvalidKind(prefix.kind.byte()));
        }
        let sealed = matches!(value, StoredValue::Sealed(_));
        if prefix.kind.is_protected() && !sealed {
            // The one unconditional refusal in the store. A silent downgrade
            // from encrypted to plaintext is the dominant defect class in its
            // worst form; this is the physical impossibility the plan asks for.
            return Err(StoreError::ProtectedKindPlaintext {
                kind_byte: prefix.kind.byte(),
            });
        }
        Ok(sealed)
    }

    /// Encode a log payload: `body_len:u32 BE | body | value` (value absent
    /// for a delete). The BODY rides in the payload, not the routing header —
    /// the header is the plaintext side of the split and stays the closed
    /// structural set; under L8 the payload (body included) is ciphertext.
    fn log_payload(body: &[u8], value: Option<&[u8]>, at_rest: bool) -> Vec<u8> {
        // The third copy of every record's bytes: `rec.encode()` produced them,
        // this concatenates them with the body into a fresh allocation, and the
        // tail then copies them again.
        //
        // COUNTED before deciding whether to remove it. Two changes already
        // shrink this term — volatile guard rows keep two of six rows per edge
        // out of the log entirely, and the log is released at a seal rather
        // than retained for the process lifetime — so the honest order is to
        // measure what is left, not to assume. Removing the concatenation means
        // hashing the parts incrementally and writing from an `IoSlice`, which
        // is cleverness in the WAL path, and that is the last place to put it
        // on an assumption.
        LOG_BYTES_COPIED.fetch_add(
            (4 + body.len() + value.map_or(0, <[u8]>::len)) as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        let mut out = Vec::with_capacity(4 + body.len() + value.map_or(0, <[u8]>::len));
        // The body length's top bit says the value is sealed at rest. A body
        // is a key's tail, never 2 GiB, and a log written before this bit
        // existed reads it clear — plaintext, which is what it held.
        let len = body.len() as u32 | if at_rest { PAYLOAD_AT_REST } else { 0 };
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(body);
        if let Some(v) = value {
            out.extend_from_slice(v);
        }
        out
    }

    fn decode_log_payload(payload: &[u8]) -> Option<(&[u8], &[u8], bool)> {
        let word = u32::from_be_bytes(payload.get(0..4)?.try_into().ok()?);
        let at_rest = word & PAYLOAD_AT_REST != 0;
        let len = (word & !PAYLOAD_AT_REST) as usize;
        let body = payload.get(4..4 + len)?;
        let value = payload.get(4 + len..)?;
        Some((body, value, at_rest))
    }

    /// Write a value. Assigns the commit timestamp at publish.
    pub fn put(
        &self,
        prefix: &KeyPrefix,
        body: &[u8],
        value: StoredValue,
    ) -> Result<u64, StoreError> {
        self.put_noting(prefix, body, value, |_| {})
    }

    /// [`Store::put`], telling `allocated` the write's commit timestamp
    /// before any reader can see it: once nothing can refuse the write, and
    /// before its version is in the tail.
    ///
    /// For whoever names points of the store's clock to readers. The visible
    /// clock passes a timestamp when every earlier one is published, which
    /// can be while this writer still waits for it (`CommitSlot::finish`),
    /// so what the write returns is too late to name a point a reader has
    /// already seen.
    pub fn put_noting(
        &self,
        prefix: &KeyPrefix,
        body: &[u8],
        value: StoredValue,
        allocated: impl FnOnce(u64),
    ) -> Result<u64, StoreError> {
        self.refuse_if_view()?;
        key_view::admit_write(self.views(), prefix)?;
        let sealed = Self::check_kind(prefix, &value)?;
        self.admit_record(body.len(), value.bytes().len())?;
        let key = Self::logical_key(prefix, body);
        // The payload and its digest are built OUTSIDE the log latch — the
        // hash over the record bytes is the bulk of an append's work, and a
        // seal at rest is the rest of it.
        let payload = self.logged_payload(prefix, &key, body, &value)?;
        let digest = engram_log::payload_digest(&payload);
        let slot = {
            let (mut lg, slot) = self.allocate();
            crash_point("store.before_log_append");
            lg.log.append_prehashed(
                RoutingHeader {
                    realm: prefix.realm,
                    namespace: prefix.namespace,
                    kind: prefix.kind,
                    partition: prefix.partition,
                    op: Op::Put,
                    commit_ts: slot.ts,
                    continues: false,
                },
                payload,
                &digest,
            );
            // Durability point: the record must be on stable storage before
            // this write is acknowledged. A no-op for the default in-memory
            // log; an `fsync` for a WAL-backed store (`open_wal`) — or, under
            // group commit, a mark the adapter pays off per batch. A failure
            // here is a durability failure — panic rather than ack a write the
            // disk never took, the same contract as the log append above.
            lg.own_sync()
                .unwrap_or_else(|e| panic!("WAL fsync failed (durability): {e}"));
            lg.note_commit(slot.ts, key.clone(), true, ReadDemand::WHOLE);
            slot
        };
        // The boundary the WAL rule is about. A crash HERE leaves the entry in
        // the log and nothing in the memtable — recovery REDOES it. Publishing
        // first would invert that into a write the memtable acknowledged and
        // the log never heard of, which no recovery can get back.
        crash_point("store.between_log_and_publish");

        // APPEND — the chain is stored oldest-first and readers walk it from
        // the back. The first shape ever measured against the full production
        // load found the previous `insert(0)` the hard way: `next_id` writes
        // one counter row per created node, so that single hot key's chain
        // grew by one per node and every insert memmoved the whole chain —
        // O(n²) across the load, ~2.5 ms per 116-byte node by 200k nodes.
        // The log latch is NOT held here: one shard's latch, one insert.
        let ts = slot.ts;
        allocated(ts);
        self.inner.tail.push(
            key,
            Version {
                commit_ts: ts,
                value: Some(value.bytes().into()),
                sealed,
                at_rest: false,
            },
        );
        self.tail_added();
        slot.finish(); // publishes `ts` and waits until it is visible
        counted!("store.puts");
        Ok(ts)
    }

    /// Write a value WITHOUT a log entry — the bulk-load contract.
    ///
    /// The WAL rule ("log then publish") exists so recovery is a pure redo;
    /// this put deliberately opts out: the row exists in the memtable (and
    /// in segments after a seal) but the log never hears of it, so a
    /// replay-based recovery will NOT restore it. That is the same contract
    /// every serious bulk importer offers — durability by re-ingest, not by
    /// log — and it removes the per-row chain hash and log allocation that
    /// dominated the measured ingest cost (28M log entries hashed and then
    /// truncated unread on the full production port). The store counts
    /// every unlogged write so nothing about the trade is silent.
    pub fn put_unlogged(
        &self,
        prefix: &KeyPrefix,
        body: &[u8],
        value: StoredValue,
    ) -> Result<u64, StoreError> {
        self.put_unlogged_noting(prefix, body, value, |_| {})
    }

    /// [`Store::put_unlogged`], telling `allocated` the write's commit
    /// timestamp before any reader can see it — see [`Store::put_noting`].
    pub fn put_unlogged_noting(
        &self,
        prefix: &KeyPrefix,
        body: &[u8],
        value: StoredValue,
        allocated: impl FnOnce(u64),
    ) -> Result<u64, StoreError> {
        self.refuse_if_view()?;
        key_view::admit_write(self.views(), prefix)?;
        let sealed = Self::check_kind(prefix, &value)?;
        self.admit_record(body.len(), value.bytes().len())?;
        let key = Self::logical_key(prefix, body);
        // No log record, but the allocation still happens UNDER the log latch:
        // the seal and the commit path rely on "no stamp can be allocated
        // while I hold it" to know that waiting for the visible clock drains
        // every in-flight writer.
        let slot = {
            let (mut lg, slot) = self.allocate();
            // An unlogged write is still a COMMITTED write: it reaches the tail
            // and `current_commit_ts` sees it. If the window did not, the two
            // validators would disagree — the window arm would miss a conflict
            // the point loop catches, which is a lost update.
            lg.note_commit(slot.ts, key.clone(), true, ReadDemand::WHOLE);
            slot
        };
        let ts = slot.ts;
        allocated(ts);
        self.inner.tail.push(
            key,
            Version {
                commit_ts: ts,
                value: Some(value.bytes().into()),
                sealed,
                at_rest: false,
            },
        );
        self.tail_added();
        slot.finish();
        self.inner
            .unlogged
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        counted!("store.unlogged puts");
        sometimes!("store.bulk put skipped the log", true);
        Ok(ts)
    }

    /// Whether OCC validation answers from the recent-commit window instead of
    /// a point lookup per key, under the global commit latch.
    ///
    /// Off restores the point loop and is the differential arm. The two must
    /// return the SAME verdict and name the same conflicting key — the window
    /// is a cheaper way to compute the identical predicate, not a different
    /// one.
    pub fn set_commit_window_validation(&self, on: bool) {
        self.inner
            .commit_window
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether a span read COPIES each window's tail rows out one shard at a
    /// time (default ON) or holds every shard's read latch for each window's
    /// merge.
    ///
    /// OFF restores the borrow path exactly and is the differential arm. The
    /// two must visit BYTE-IDENTICAL rows in the same order — the copy changes
    /// who waits, never what is answered.
    ///
    /// The differential's bar is an ASYMMETRY, not a speedup: `read-only` and
    /// `write-only` must move by less than noise, because the tail is empty in
    /// the first and no span read is issued in the second, while `balanced` and
    /// `write-heavy` move materially. A uniform improvement would mean
    /// something other than writer-exclusion was measured.
    pub fn set_tail_span_copyout(&self, on: bool) {
        self.inner
            .tail_span_copyout
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Rows of the tail one window of a span read copies out (or, with the
    /// copy-out off, borrows under the latches) at most: a span holding more
    /// of the tail is read in more windows, each ending where its copy did.
    ///
    /// The bound exists because copying is O(rows) in memory and a full-span
    /// walk over SF1's adjacency is 17.26M rows — the one allocation a
    /// bigger-than-RAM store cannot make. A copy past it was declined, and the
    /// declined read held every shard's latch for its whole walk (ledger
    /// L-2095); a window answers the same rows, and no writer waits on it.
    pub fn set_tail_copyout_cap(&self, n: usize) {
        self.inner
            .tail_copyout_cap
            .store(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// The most a put may log for one value, for a test that reaches the
    /// bound without allocating a gibibyte: the lesser of `n` and
    /// [`MAX_RECORD_BYTES`], so no caller raises the bound.
    #[doc(hidden)]
    pub fn set_max_record_bytes(&self, n: usize) {
        self.inner
            .max_record_bytes
            .store(n.min(MAX_RECORD_BYTES), std::sync::atomic::Ordering::Relaxed);
    }

    /// The most a put may log for one value now: [`MAX_RECORD_BYTES`], unless
    /// a test lowered it.
    pub fn max_record_bytes(&self) -> usize {
        self.inner.max_record_bytes.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The point reads one commit's validation makes of rows deleted under
    /// its range reads before it refuses the commit (ledger L-2522):
    /// [`RANGE_DELETE_POINT_READS_CAP`], unless a test lowered it.
    fn range_delete_point_reads_cap(&self) -> usize {
        self.inner
            .range_delete_point_reads_cap
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Lower the point reads one commit's validation makes of rows deleted
    /// under its range reads before it refuses the commit to the lesser of
    /// `n` and the cap (ledger L-2522), so a test passes it with a few
    /// rows. Only in a build with the `fault-hooks-for-test` feature.
    #[doc(hidden)]
    #[cfg(any(test, feature = "fault-hooks-for-test"))]
    pub fn set_range_delete_point_reads_cap_for_test(&self, n: usize) {
        self.inner
            .range_delete_point_reads_cap
            .store(n.min(RANGE_DELETE_POINT_READS_CAP), std::sync::atomic::Ordering::Relaxed);
    }

    /// Give the store the clock its commit validation reads to hold the
    /// point reads of rows deleted under a commit's range reads to the
    /// commit latch's budget of time (ledger L-2522, [`LatchClock`]). Given
    /// once, by the store's opener, before the store validates a commit: the
    /// first clock given is kept, and a later one is handed back as the
    /// error. A store given none applies the count's cap alone.
    pub fn set_latch_clock(&self, clock: LatchClock) -> Result<(), LatchClock> {
        self.inner.latch_clock.set(clock)
    }

    /// Give the store the clock its seals are timed by ([`SEAL_MOVE_MICROS`]
    /// and the counters beside it, ledger L-2690): apart from the clock of
    /// [`Store::set_latch_clock`], whose readings a test counts. The first
    /// clock given is kept, and a later one is handed back as the error.
    pub fn set_seal_clock(&self, clock: LatchClock) -> Result<(), LatchClock> {
        self.inner.seal_clock.set(clock)
    }

    /// Raise the floor no point-in-time view is taken below
    /// ([`Store::view_floor`]) to `ts`, as a compaction that retired the
    /// versions below it would (ledger L-2522), so a test reaches a commit
    /// whose range was read at a point beneath it, which no pinned
    /// transaction meets. Only in a build with the `fault-hooks-for-test`
    /// feature.
    #[doc(hidden)]
    #[cfg(any(test, feature = "fault-hooks-for-test"))]
    pub fn raise_view_floor_for_test(&self, ts: u64) {
        self.inner
            .retired_below
            .fetch_max(ts, std::sync::atomic::Ordering::AcqRel);
    }

    /// The point read a commit's validation makes, under the commit latch,
    /// of each row another deleted under its range reads (ledger L-2522),
    /// made of each of `keys`, logical keys, at `ts`: the tail, then the
    /// sealed segments newest first. How many held a version at `ts`. For
    /// engram-bench's `rangedeletecost`, which times it; the engine does not
    /// call it. Under the commit latch no seal lands between the sealed set
    /// and the tail; here the latch is held for the same reason (ledger L-2717).
    #[doc(hidden)]
    pub fn point_versions_at(&self, keys: &[Vec<u8>], ts: u64) -> usize {
        let _no_seal = self.log_mut();
        let sealed = self.sealed();
        keys.iter()
            .filter(|k| version_at(&self.inner.tail, &sealed, k, ts).is_some())
            .count()
    }

    /// Refuse a put that would log `4 + body + value` bytes past the store's
    /// bound ([`MAX_RECORD_BYTES`], ledger L-2402), by name and counted: the
    /// value as given, before sealing, so under encryption at rest the log
    /// carries an envelope's overhead more, far inside a frame's four bytes
    /// of length. Each of the four puts asks before anything of it is logged
    /// or published; a writer that writes rows beside a record (an index's,
    /// a constraint's) asks first with the record's lengths, so a refusal
    /// leaves none of them behind where no transaction would undo them. The
    /// edge that remains: a declared composite index's row carries several
    /// of the record's values in its key, so in principle it can pass the
    /// bound, near a gibibyte, where its record does not; its own put
    /// refuses it, and under bulk ingest only after the rows written before
    /// it.
    pub fn admit_record(&self, body: usize, value: usize) -> Result<(), StoreError> {
        let bound = self.max_record_bytes();
        let bytes = 4usize.saturating_add(body).saturating_add(value);
        if bytes > bound {
            counted!("store.a record past the bound was refused");
            RECORDS_REFUSED_PAST_BOUND.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Err(StoreError::RecordTooLarge { bytes, bound });
        }
        Ok(())
    }

    /// Blocks of each paged segment one window of a span walk spans
    /// ([`SPAN_WINDOW_BLOCKS`]; at least one): what lets a test cross many
    /// window edges over a few thousand rows. The rows a walk answers are the
    /// same at any width.
    #[doc(hidden)]
    pub fn set_span_window_blocks(&self, n: usize) {
        self.inner
            .span_window_blocks
            .store(n.max(1), std::sync::atomic::Ordering::Relaxed);
    }

    /// Install (or, with `None`, remove) a hook run on the walking thread
    /// between two windows of a span walk ([`SPAN_WINDOW_BLOCKS`]): where a
    /// test stops a walk part way, or reads what a build or a statement holds
    /// while it walks. A window edge is no phase of the store's: the phase
    /// hook a server installs logs every phase it is told, and a walk beside
    /// the tail's versions crosses an edge every 64 blocks.
    ///
    /// No window's rows and no tail latch are held when it runs: each window
    /// takes its own part of the tail (ledger L-2095), and a seal, a
    /// compaction or a write the hook makes is read by the windows after it.
    #[doc(hidden)]
    pub fn set_span_window_hook(&self, hook: Option<SpanWindowHook>) {
        let mut held = self.inner.span_window_hook.write().unwrap_or_else(|e| e.into_inner());
        self.inner
            .span_window_hooked
            .store(hook.is_some(), std::sync::atomic::Ordering::Release);
        *held = hook;
    }

    /// Run the span window hook, if one is installed: a look at a flag when
    /// none is.
    fn span_window_edge(&self) {
        if !self.inner.span_window_hooked.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let hook = self.inner.span_window_hook.read().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(h) = hook {
            h();
        }
    }

    /// Entries the recent-commit window may hold. `0` disables it. Test-facing:
    /// shrinking it is how the FALLBACK path gets exercised deliberately.
    /// Whether the commit-window delta is built from the ts-monotone SUFFIX
    /// above the reader's snapshot (default ON) or by scanning the whole ring.
    ///
    /// OFF restores the scan exactly and is the differential arm. The two must
    /// produce an IDENTICAL map — same keys, same `(ts, is_put)` — because the
    /// entries below the snapshot were filtered out one by one and contributed
    /// nothing. This is not a relaxation of any rule; it is the same predicate
    /// computed without touching the entries that cannot affect it.
    pub fn set_window_suffix_scan(&self, on: bool) {
        self.inner
            .window_suffix_scan
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Entries the recent-commit window may hold. `0` disables it. Test-facing:
    /// shrinking it is how the FALLBACK path gets exercised deliberately.
    pub fn set_commit_window_capacity(&self, n: usize) {
        let mut lg = self.log_mut();
        lg.window_cap = n;
        while lg.window.len() > n {
            if let Some(dropped) = lg.window.pop_front() {
                lg.dropped_to(dropped.ts);
            }
        }
    }

    /// How many writes bypassed the log — nonzero means log replay is NOT
    /// a complete recovery of this store.
    pub fn unlogged_count(&self) -> u64 {
        self.inner
            .unlogged
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Delete: writes a tombstone version. Readers below it still see the old
    /// value; a reader at or above it sees absence. A delete outside the
    /// thread's key view writes nothing, and fails the statement through the
    /// view; the clock it answers is then the store's, unmoved.
    pub fn delete(&self, prefix: &KeyPrefix, body: &[u8]) -> u64 {
        self.delete_noting(prefix, body, |_| {})
    }

    /// [`Store::delete`], telling `allocated` the tombstone's commit
    /// timestamp before any reader can see it — see [`Store::put_noting`].
    /// A delete the key view refuses allocates nothing, and tells it nothing.
    pub fn delete_noting(&self, prefix: &KeyPrefix, body: &[u8], allocated: impl FnOnce(u64)) -> u64 {
        // A point-in-time view is read-only. Every other write path returns
        // `ReadOnlySnapshot`; this one has no error to return, and the graph
        // refuses a writing statement on a view before any write starts, so
        // reaching here through a view is a programming error.
        assert!(
            self.as_of.is_none(),
            "a delete through a point-in-time view (the graph gate should have refused it)"
        );
        if !key_view::admit_delete(self.views(), prefix) {
            return self.now_ts();
        }
        let key = Self::logical_key(prefix, body);
        let payload = Self::log_payload(body, None, false);
        let digest = engram_log::payload_digest(&payload);
        let slot = {
            let (mut lg, slot) = self.allocate();
            crash_point("store.before_log_append");
            lg.log.append_prehashed(
                RoutingHeader {
                    realm: prefix.realm,
                    namespace: prefix.namespace,
                    kind: prefix.kind,
                    partition: prefix.partition,
                    op: Op::Delete,
                    commit_ts: slot.ts,
                    continues: false,
                },
                payload,
                &digest,
            );
            // Durability point — see `put`. A no-op for the in-memory log; an
            // `fsync` for a WAL-backed store, before the delete is acknowledged.
            lg.own_sync()
                .unwrap_or_else(|e| panic!("WAL fsync failed (durability): {e}"));
            lg.note_commit(slot.ts, key.clone(), false, ReadDemand::WHOLE);
            slot
        };
        crash_point("store.between_log_and_publish");

        let ts = slot.ts;
        allocated(ts);
        self.inner.tail.push(
            key,
            Version {
                commit_ts: ts,
                value: None,
                sealed: false,
                at_rest: false,
            },
        );
        self.tail_added();
        slot.finish();
        counted!("store.deletes");
        ts
    }

    /// READ COMMITTED: the newest committed value, whatever it is right now —
    /// where "committed" is the VISIBLE clock: a transaction publishing its
    /// write-set one shard at a time is not committed until its stamp is
    /// visible, and a reader here sees all of it or none of it.
    pub fn get(&self, prefix: &KeyPrefix, body: &[u8]) -> Option<Vec<u8>> {
        self.get_at(prefix, body, self.now_ts())
    }

    /// [`Store::get`] WITHOUT the copy: `f` sees the newest visible value's
    /// bytes as a borrow of the version the store holds (a cached block's row,
    /// a tail entry) and returns what it needs from them. A gather over a
    /// label of wide records — email bodies, embeddings — paid a memcpy of
    /// every record to read one property from each; this reads the property
    /// off the borrowed bytes and copies only that. Resolution is exactly
    /// `get`'s: tail, then segments newest first, at the visible clock.
    pub fn get_with<R>(
        &self,
        prefix: &KeyPrefix,
        body: &[u8],
        f: impl FnOnce(&[u8]) -> R,
    ) -> Option<R> {
        if !key_view::admit_read(self.views(), prefix) {
            return None;
        }
        let ts = self.now_ts();
        let key = Self::logical_key(prefix, body);
        counted!("store.gets");
        if self.tail_has_versions() {
            if let Some(v) = self.inner.tail.visible_at(&key, ts) {
                return v.readable(self.inner.at_rest.as_deref(), &key).map(|b| f(&b));
            }
        }
        // What this read counts of the segments it asks goes to the totals
        // as it returns (the format probe counter, `Probe`).
        let _probes = ProbeFlush;
        let sealed = self.sealed();
        for seg in sealed.segments.iter().rev() {
            if let Some(v) = seg.get_at(&key, ts) {
                sometimes!("store.read served from a sealed segment", true);
                return v.readable(self.inner.at_rest.as_deref(), &key).map(|b| f(&b));
            }
        }
        None
    }

    /// [`Store::get_with`] for a RUN of keys — `f(index, bytes)` for each
    /// key that has a visible value, in the order given, resolved exactly
    /// as `get_with` resolves one (the tail, then the sealed segments newest
    /// first, at the visible clock). A paged segment keeps the last block
    /// it fetched per run, so keys that fall in one block (a sorted id set
    /// reads a block's rows in a row) cost one cache touch instead of one
    /// each: the MENTIONS aggregate's 37,270-id gather on the mirror paid
    /// ~7 µs a get, most of it the touch. Unsorted keys are answered the
    /// same, only without the reuse.
    pub fn get_many_with(
        &self,
        prefix: &KeyPrefix,
        bodies: impl IntoIterator<Item = impl AsRef<[u8]>>,
        f: impl FnMut(usize, &[u8]),
    ) {
        self.get_many_at_with(prefix, bodies, u64::MAX, f);
    }

    /// [`Store::get_many_with`] as of `ts`, held to the visible clock: what
    /// a build that reads its rows at one stamp gathers them by (ledger
    /// L-2224), each key resolved as [`Store::get_at`] resolves one.
    pub fn get_many_at_with(
        &self,
        prefix: &KeyPrefix,
        bodies: impl IntoIterator<Item = impl AsRef<[u8]>>,
        ts: u64,
        mut f: impl FnMut(usize, &[u8]),
    ) {
        self.gather_at(prefix, bodies, ts, None, false, |i, g| {
            if let Gathered::Record(b) = g {
                f(i, b);
            }
        });
    }

    /// [`Store::get_many_with`] PROJECTED to `props` (ledger L-2363): a value a paged segment holds sealed at rest in
    /// chunks (`--seal-wide-records-in-chunks`, ledger L-2338) opens only its directory's chunk and the chunks that
    /// hold `props`, and comes to `f` as those properties ([`Gathered::Columns`]); every other value comes whole
    /// ([`Gathered::Record`]), as `get_many_with` hands it, and the caller picks `props` from it. Resolution is
    /// `get_many_with`'s. A column's gather of a few properties over records that each carry a multi-megabyte one
    /// opened every record whole.
    pub fn get_many_projected_with(
        &self,
        prefix: &KeyPrefix,
        bodies: impl IntoIterator<Item = impl AsRef<[u8]>>,
        props: &[u32],
        f: impl FnMut(usize, Gathered<'_>),
    ) {
        self.gather_at(prefix, bodies, u64::MAX, Some(props), false, f);
    }

    /// [`Store::get_projected`] for a RUN of keys: read as
    /// [`Store::get_many_projected_with`] reads them, and counted as so many
    /// projected gets, which they stand in for (ledger L-2779).
    pub fn get_each_projected_with(
        &self,
        prefix: &KeyPrefix,
        bodies: impl IntoIterator<Item = impl AsRef<[u8]>>,
        props: &[u32],
        f: impl FnMut(usize, Gathered<'_>),
    ) {
        let bodies = bodies.into_iter().inspect(|_| counted!("store.projected gets"));
        self.gather_at(prefix, bodies, u64::MAX, Some(props), false, f);
    }

    /// [`Store::get_many_projected_with`] for a run that reads each block once and
    /// is not read again (ledger L-2708): a label's records read whole to keep a
    /// column of them. Its blocks go through the cache as a span scan's do. One
    /// the cache holds is read there; one it does not is kept only where there is
    /// room, displaces nothing, and is let go of by the run that read it. Read
    /// as point reads, a label of wide records went through a full cache whole,
    /// each block turning another out, for a property of a few bytes a record.
    pub fn get_many_projected_once_with(
        &self,
        prefix: &KeyPrefix,
        bodies: impl IntoIterator<Item = impl AsRef<[u8]>>,
        props: &[u32],
        f: impl FnMut(usize, Gathered<'_>),
    ) {
        self.gather_at(prefix, bodies, u64::MAX, Some(props), true, f);
    }

    /// [`Store::get_many_projected_once_with`] as of `ts`, held to the visible clock: what a build that reads a
    /// label's records at one stamp reads them by, each key resolved as [`Store::get_at`] resolves one.
    pub fn get_many_projected_once_at_with(
        &self,
        prefix: &KeyPrefix,
        bodies: impl IntoIterator<Item = impl AsRef<[u8]>>,
        props: &[u32],
        ts: u64,
        f: impl FnMut(usize, Gathered<'_>),
    ) {
        self.gather_at(prefix, bodies, ts, Some(props), true, f);
    }

    /// The run of point reads behind [`Store::get_many_at_with`] and [`Store::get_many_projected_with`]: projected to
    /// `props` where given.
    ///
    /// ONE POINT FOR THE WHOLE RUN, WHATEVER MOVES MEANWHILE (ledger L-2717). The tail is asked key by key, and a seal
    /// moves the whole of it into a segment: beside the sealed set the run began with, every key after the seal was
    /// read as it stood at the seal before. A made row was absent and a written one had its old values, in one part of
    /// a label's gather or another, and a column kept from it answered so until it was let go of. Two things hold it:
    ///
    /// - A KEY THE TAIL DOES NOT HOLD IS LOOKED FOR IN A SET LOADED AFTER THAT LOOK. A seal publishes its segment with
    ///   every shard's latch held, so a look at a shard after it finds the set moved. The set is compared by its
    ///   pointer, which cannot be reused while the run holds it, at every such key: a second seal is met as the first.
    /// - THE POINT IS PINNED ([`Store::pin_walk`]), before any set is loaded. A set loaded later may be a compaction's,
    ///   which retires what a newer version shadows: a key written again since the point had lost the version the point
    ///   takes. The pin alone mends no seal. The tail itself lets go of no version but by a seal.
    ///
    /// Neither is asked where the tail is empty as the run begins: every version at or below the point is then in the
    /// set loaded next, which the run keeps, and what the tail takes later is above it.
    ///
    /// What it costs: a load of the set's pointer for each key the tail does not hold, and the pins' latch twice a run.
    ///
    /// What a long run holds back, a gather of a million wide records taking half a minute and more: no write, no seal,
    /// no spill, and no compaction, which merges every segment beside it as beside none. A compaction that takes its
    /// watermark meanwhile keeps, of a key written since the run began, the versions written since and the one the point
    /// takes, where it would have kept the newest alone: at most what was written while the run read, and the next
    /// compaction retires it. A history purge stays owed, as beside a span walk, which pins for as long as an index is
    /// built. So a run is not cut into parts with a point each: a statement's answer would then hold half a commit.
    fn gather_at(
        &self,
        prefix: &KeyPrefix,
        bodies: impl IntoIterator<Item = impl AsRef<[u8]>>,
        ts: u64,
        props: Option<&[u32]>,
        scan: bool,
        mut f: impl FnMut(usize, Gathered<'_>),
    ) {
        if !key_view::admit_read(self.views(), prefix) {
            return;
        }
        // Clamped to the visible clock: a stamp above it is a write-set
        // still being published, which no reader may see half of. Read before
        // the tail is asked whether it holds anything.
        let clock = ts.min(self.now_ts());
        let tail_versions = self.tail_has_versions();
        let (ts, _pin) = if tail_versions { self.pin_walk(ts) } else { (clock, None) };
        // What this run of reads counts of the segments it asks goes to the totals
        // once, as it returns (the format probe counter, `Probe`).
        let _probes = ProbeFlush;
        let mut sealed = self.inner.sealed.load_full();
        let mut crossed = false;
        let mut cursors: Vec<Option<(usize, paged::Block)>> =
            (0..sealed.segments.len()).map(|_| None).collect();
        // One opener for the gather: the ring is asked once per key it meets.
        let mut opener = self.inner.at_rest.as_deref().map(at_rest::AtRest::opener);
        for (i, body) in bodies.into_iter().enumerate() {
            #[cfg(any(test, feature = "fault-hooks-for-test"))]
            fire_gather_hook(i);
            let key = Self::logical_key(prefix, body.as_ref());
            counted!("store.gets");
            if tail_versions {
                if let Some(v) = self.inner.tail.visible_at(&key, ts) {
                    if let Some(b) = v.readable_in(&mut opener, &key) {
                        f(i, Gathered::Record(&b));
                    }
                    continue;
                }
                // THE TAIL FIRST, THEN A SET LOADED AFTER THAT LOOK, where the
                // tail lacks the key. A seal empties the tail and publishes the segment it
                // moved into with every shard's latch held, so either this look
                // came before the seal, and found what the tail held, or it
                // waited for the seal, and the set read now holds the segment.
                // A set read before the look may be the one without it.
                if !std::sync::Arc::ptr_eq(&sealed, &self.sealed()) {
                    counted!("store.a run of reads took the sealed set again: it had moved");
                    let held = sealed.segments.last().map(|s| s.seq());
                    sealed = self.inner.sealed.load_full();
                    // A spill's file has its segment's number; a seal's segment has a new one.
                    if !crossed && sealed.segments.last().map(|s| s.seq()) != held {
                        crossed = true;
                        GATHERS_ACROSS_A_SEAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    cursors = (0..sealed.segments.len()).map(|_| None).collect();
                }
            }
            for (si, seg) in sealed.segments.iter().enumerate().rev() {
                let found = match props {
                    None => seg.visit_at_with_cursor(&key, ts, &mut cursors[si], &mut opener, |b| {
                        f(i, Gathered::Record(b));
                    }),
                    Some(props) => seg.visit_projected_at_with_cursor(
                        &key,
                        ts,
                        &mut cursors[si],
                        &mut opener,
                        props,
                        scan,
                        |g| f(i, g),
                    ),
                };
                if found.is_some() {
                    sometimes!("store.read served from a sealed segment", true);
                    break;
                }
            }
        }
    }

    /// [`Store::get`] PROJECTED to `props`: a row-form record comes back
    /// as its bytes; a block row comes back as only the requested
    /// columns, read from the column bytes — the record is never
    /// assembled. A projection over a row with a multi-kilobyte property
    /// the caller did not ask for costs nothing for it. Resolution is
    /// exactly `get`'s: tail, then segments newest first.
    pub fn get_projected(
        &self,
        prefix: &KeyPrefix,
        body: &[u8],
        props: &[u32],
    ) -> Option<Projected> {
        if !key_view::admit_read(self.views(), prefix) {
            return None;
        }
        let key = Self::logical_key(prefix, body);
        counted!("store.gets");
        counted!("store.projected gets");
        let now = self.now_ts();
        if self.tail_has_versions() {
            if let Some(v) = self.inner.tail.visible_at(&key, now) {
                return v
                    .readable(self.inner.at_rest.as_deref(), &key)
                    .map(|b| Projected::Record(b.into_owned()));
            }
        }
        // What this read counts of the segments it asks goes to the totals
        // as it returns (the format probe counter, `Probe`).
        let _probes = ProbeFlush;
        let sealed = self.sealed();
        for seg in sealed.segments.iter().rev() {
            if let Some(v) = seg.get_projected_at(&key, now, props) {
                sometimes!("store.read served from a sealed segment", true);
                return v;
            }
        }
        None
    }

    /// Whether the CURRENT version of a key is sealed ciphertext.
    ///
    /// `None` when the key is absent or tombstoned. A reader that must route
    /// through decryption asks this rather than sniffing the bytes — ciphertext
    /// has no reliable magic, and a sniffer that guesses wrong feeds ciphertext
    /// to a decoder, which reports it as corruption somewhere else entirely.
    pub fn is_sealed(&self, prefix: &KeyPrefix, body: &[u8]) -> Option<bool> {
        if !key_view::admit_read(self.views(), prefix) {
            return None;
        }
        let key = Self::logical_key(prefix, body);
        let now = self.now_ts();
        let tail_head = if self.tail_has_versions() {
            self.inner.tail.visible_at(&key, now)
        } else {
            None
        };
        // What this read counts of the segments it asks goes to the totals
        // as it returns (the format probe counter, `Probe`).
        let _probes = ProbeFlush;
        let sealed = self.sealed();
        let head = tail_head.or_else(|| {
            sealed
                .segments
                .iter()
                .rev()
                .find_map(|s| s.get_at(&key, now))
        })?;
        head.value.as_ref()?;
        Some(head.sealed)
    }

    /// Snapshot read, opt-in: the newest version at or below `ts`.
    ///
    /// The opt-in direction matters. Snapshot semantics as the DEFAULT is the
    /// bug L3 exists to prevent; as an explicit request it is a feature.
    ///
    /// Consults the tail first, then sealed segments NEWEST first, and stops at
    /// the first version that satisfies `ts`. The stop is correct because the
    /// tail is strictly newer than every segment and segment N+1 strictly newer
    /// than N — a seal is a fence, so version chains never straddle two places
    /// with interleaved timestamps.
    pub fn get_at(&self, prefix: &KeyPrefix, body: &[u8], ts: u64) -> Option<Vec<u8>> {
        self.get_at_versioned(prefix, body, ts).map(|(bytes, _)| bytes)
    }

    /// [`Store::get`] with the commit stamp of the version it read.
    pub fn get_versioned(&self, prefix: &KeyPrefix, body: &[u8]) -> Option<(Vec<u8>, u64)> {
        self.get_at_versioned(prefix, body, self.now_ts())
    }

    /// [`Store::get_at`] with the commit stamp of the version it read: what a
    /// write records as the version it replaced, so that a structure derived
    /// from its change log can tell whether an earlier write to the same row
    /// is still to be logged.
    pub fn get_at_versioned(&self, prefix: &KeyPrefix, body: &[u8], ts: u64) -> Option<(Vec<u8>, u64)> {
        if !key_view::admit_read(self.views(), prefix) {
            return None;
        }
        // Clamped to the visible clock: a stamp above it is a write-set
        // still being published, which no reader may see half of.
        let ts = ts.min(self.now_ts());
        let key = Self::logical_key(prefix, body);
        counted!("store.gets");
        if self.tail_has_versions() {
            if let Some(v) = self.inner.tail.visible_at(&key, ts) {
                let at = v.commit_ts;
                return v
                    .readable(self.inner.at_rest.as_deref(), &key)
                    .map(|b| (b.into_owned(), at));
            }
        }
        // What this read counts of the segments it asks goes to the totals
        // as it returns (the format probe counter, `Probe`).
        let _probes = ProbeFlush;
        let sealed = self.sealed();
        for seg in sealed.segments.iter().rev() {
            if let Some(v) = seg.get_at(&key, ts) {
                sometimes!("store.read served from a sealed segment", true);
                let at = v.commit_ts;
                return v
                    .readable(self.inner.at_rest.as_deref(), &key)
                    .map(|b| (b.into_owned(), at));
            }
        }
        None
    }

    /// Drop retained log entries below `seq` — the SHIPPED boundary.
    ///
    /// A retention statement (see [`engram_log::CommitLog::truncate_below`]):
    /// the caller asserts everything below `seq` is replicated or archived,
    /// so this process stops holding those payload bytes. Recovery below the
    /// boundary becomes the archive's job, and `Store::recover` over this
    /// store's own suffix correctly REFUSES. Returns entries dropped.
    ///
    /// While a pass counts, what it released is given back
    /// ([`Store::take_spill_reading`]).
    pub fn truncate_log_below(&self, seq: u64) -> u64 {
        let dropped = self.log_mut().log.truncate_below(seq);
        self.note_log_released();
        dropped
    }

    /// The current commit clock — the ts a snapshot read taken now would use.
    pub fn now_ts(&self) -> u64 {
        // The VISIBLE clock, not the allocation clock: every version stamped
        // at or below this has reached the tail. A reader that snapshots here
        // and scans sees everything it covers, which is what lets a derived
        // structure stamp itself with this and be judged current by it.
        let visible = self
            .inner
            .visible_ts
            .load(std::sync::atomic::Ordering::Acquire);
        // A point-in-time view's clock is frozen: EVERY read path clamps to
        // this clock (`get_at`, `merge_span`, `scan_span`, the column scans),
        // so freezing it here is what makes every read, and every derived
        // structure a graph builds over the view, answer as of the view.
        match self.as_of {
            Some(ts) => visible.min(ts),
            None => visible,
        }
    }

    /// A point-in-time VIEW of this store at `ts`: every read through it
    /// answers as of `ts`, and every write is refused. The view pins `ts`
    /// for as long as it lives, so compaction cannot retire what it reads.
    ///
    /// Refused when `ts` is after the visible clock, or below the highest
    /// watermark a compaction has already retired versions under — there a
    /// version the view needs may be gone, and an answer would be wrong
    /// rather than old. After a restart that line is where the open put it:
    /// for a paged directory, the newest commit a full compaction's output
    /// names, the deletes its merge purged included, or the newest version of
    /// a file of an earlier format. A snapshot pinned when it was taken
    /// ([`Store::pin_snapshot`]) is never below that line.
    ///
    /// Nor below the cut of a history purge asked and not yet served: the
    /// clock as its callers had committed what it is to drop — an
    /// `ENCRYPT`'s old plaintext, a shredded column's values. The pass that
    /// serves it raises the line to the cut, and waits meanwhile for every
    /// pin below the cut to be let go of
    /// ([`Store::history_purge_held_by_a_pin`]); a view taken beneath it
    /// after the ask would hold the pass back for as long as it lived, and
    /// one view after another, any tenant's, for ever. Refused from the ask,
    /// the pass waits only on the pins taken before it.
    pub fn as_of(&self, ts: u64) -> Result<Store, StoreError> {
        use std::sync::atomic::Ordering;
        // Under the pins latch, as compaction takes its watermark: the check
        // and the pin are one step with respect to it. The purges' lock is
        // taken under it here and nowhere the other way round.
        let mut pins = self.pins_mut();
        let now = self.now_ts();
        let cut = self.inner.purge_owed.lock().unwrap_or_else(|e| e.into_inner()).cut;
        let floor = self.inner.retired_below.load(Ordering::Acquire).max(cut);
        if ts > now || ts < floor {
            return Err(StoreError::SnapshotUnavailable { ts, floor, now });
        }
        *pins.entry(ts).or_insert(0) += 1;
        drop(pins);
        counted!("store.point-in-time views");
        let base = Store {
            inner: Arc::clone(&self.inner),
            as_of: None,
            _view_pin: None,
        };
        Ok(Store {
            inner: Arc::clone(&self.inner),
            as_of: Some(ts),
            _view_pin: Some(Arc::new(SnapshotPin { store: base, ts })),
        })
    }

    /// The view's timestamp, when this handle is a point-in-time view.
    pub fn view_ts(&self) -> Option<u64> {
        self.as_of
    }

    /// Whether this thread's key view admits a read of `prefix`'s rows, judged as [`Store::get`] judges it (a refusal
    /// latched on the view as a refused read latches it). For a reader that serves a row it read before from memory
    /// (`engram-graph`'s identity resolver cache, ledger L-2362): what the store would refuse, it must refuse too.
    pub fn admits_read(&self, prefix: &KeyPrefix) -> bool {
        key_view::admit_read(self.views(), prefix)
    }

    /// The lowest timestamp a point-in-time view can be taken at: what no
    /// compaction has yet retired versions below.
    pub fn view_floor(&self) -> u64 {
        self.inner
            .retired_below
            .load(std::sync::atomic::Ordering::Acquire)
    }

    fn refuse_if_view(&self) -> Result<(), StoreError> {
        match self.as_of {
            Some(ts) => Err(StoreError::ReadOnlySnapshot { ts }),
            None => Ok(()),
        }
    }

    /// What a compaction retires versions against ([`Retirement`]),
    /// RECORDED so a point-in-time view is never taken beneath it, and a
    /// change feed knows below what a before-image may be gone
    /// ([`Store::before_images_retired_below`]) — before any version is
    /// retired, so a feed that reads the floor after its before-image reads
    /// one at least as high as any compaction that took the version.
    fn retirement(&self) -> Retirement {
        // Read before the pins latch: the window's floor under the log's,
        // which no path holds with that one, and the purges asked under
        // their own. Read earlier, each is only more conservative — the
        // window's floor lower, a purge asked since not yet in it.
        let window = self.change_feed_floor();
        let purged = self.purge_scope();
        let pins = self.pins_mut();
        let watermark = pins.keys().next().copied().unwrap_or_else(|| self.now_ts());
        let kept = window.map_or(watermark, |floor| watermark.min(floor));
        let lifted = kept < watermark && (purged.every || !purged.tenants.is_empty());
        self.inner
            .retired_below
            .fetch_max(if lifted { watermark } else { kept }, std::sync::atomic::Ordering::AcqRel);
        {
            let mut b = self.inner.before_images.lock().unwrap_or_else(|e| e.into_inner());
            b.kept = b.kept.max(kept);
            if lifted {
                if purged.every {
                    b.every = b.every.max(watermark);
                }
                for t in &purged.tenants {
                    let at = b.purged.entry(*t).or_insert(0);
                    *at = (*at).max(watermark);
                }
            }
        }
        drop(pins);
        if kept < watermark {
            counted!("store.compactions held below the change feed's window");
        }
        Retirement { watermark, kept, purged }
    }

    /// The floor a compaction's watermark is held at so the change feed's
    /// window keeps its before-images ([`Retirement`]): one below the oldest
    /// record the log holds, once the log has been released below it. `None`
    /// for a log never released, whose before-images the feed reads from the
    /// log itself, and for one that holds no record.
    fn change_feed_floor(&self) -> Option<u64> {
        let lg = self.log_mut();
        let first = lg.log.first_seq();
        if first == 0 {
            return None;
        }
        lg.log
            .range(first, first.saturating_add(1))
            .first()
            .map(|e| e.header.commit_ts.saturating_sub(1))
    }

    /// The commit timestamp at or below which a version of `(realm,
    /// namespace)`'s rows that a later write superseded may have been
    /// retired by a compaction (ledger L-1864): a change feed reading the
    /// before-image of a write committed at or below it from the store may
    /// read it as absent — the update as a creation — or as an older
    /// version. Below every record the log holds, while the log keeps them —
    /// once the log has been released, a compaction's watermark is held one
    /// below its oldest record, so no version a record it still holds
    /// superseded is retired — and past them, for a tenant a history purge
    /// took, up to the purge's watermark, below which its positions are
    /// refused; at the open of a paged directory, up to its segments' newest
    /// commit, which an earlier process may have compacted. Read
    /// after the before-image: a compaction records its watermark here
    /// before it retires anything.
    pub fn before_images_retired_below(&self, realm: engram_key::Realm, namespace: engram_key::Namespace) -> u64 {
        let b = self.inner.before_images.lock().unwrap_or_else(|e| e.into_inner());
        b.kept.max(b.every).max(b.purged.get(&(realm, namespace)).copied().unwrap_or(0))
    }

    /// Record that this store's sealed segments may hold no version a
    /// compaction retired above `ts`, as an open of segments a compaction of
    /// an earlier process wrote does: nothing says which before-images it
    /// took ([`Store::before_images_retired_below`]).
    fn before_images_retired_to(&self, ts: u64) {
        let mut b = self.inner.before_images.lock().unwrap_or_else(|e| e.into_inner());
        b.kept = b.kept.max(ts);
    }

    /// Wait until every ALLOCATED timestamp is visible — for a caller that
    /// holds the log latch (so no new allocation can happen) and needs the
    /// tail to reflect every write that allocated before it. Bounded by
    /// construction: every allocated stamp is published on every path out of
    /// its writer, including a panic's unwind.
    fn wait_for_allocated_to_publish(&self) {
        use std::sync::atomic::Ordering;
        let mut waited = 0u32;
        loop {
            let allocated = self.inner.next_ts.load(Ordering::Acquire) - 1;
            if self.inner.visible_ts.load(Ordering::Acquire) >= allocated {
                return;
            }
            self.advance_visible(); // waiters drive the clock — see `finish`
            backoff(&mut waited);
            stall_report(&mut waited, || {
                let v = self.inner.visible_ts.load(Ordering::Relaxed);
                let ring = &self.inner.visibility.ring;
                let gap = v + 1;
                format!(
                    "wait_for_allocated_to_publish: visible {v} < allocated {allocated}; \
                     ring[{}] holds {} (want {gap})",
                    gap % ring.len() as u64,
                    ring[(gap % ring.len() as u64) as usize].load(Ordering::Relaxed),
                )
            });
        }
    }

    /// Seal the tail into an immutable segment. Returns the segment seq, or
    /// `None` when the tail is empty — sealing nothing would mint a segment
    /// that exists only to be walked past on every read.
    ///
    /// The WHOLE tail moves: a partial seal would split a version chain across
    /// tail and segment, two places for one truth. Values are untouched — a
    /// seal is a memory event, and version retirement belongs to compaction,
    /// which knows the oldest live reader. Sealing does not.
    ///
    /// While it runs no commit can enter the log, and from the shard latches
    /// on no reader of the tail gets an answer. So on a store that pages it
    /// moves the tail's shards into the segment as they stand, and what is
    /// left under the latches does not grow with the tail (ledger L-2690):
    /// the merge into key order is the spill's, which holds none of them. A
    /// store that does not page reads its segments in memory until a
    /// compaction, and its seal merges them here once.
    pub fn seal(&self) -> Option<u64> {
        let clock = self.inner.seal_clock.get();
        let micros = || clock.map_or(0, |c| c.now_ns() / 1_000);
        let asked = micros();
        // Close allocation FIRST (the log latch), then wait for every stamp
        // already allocated to reach its shard. Without this, a writer that
        // allocated an OLDER stamp before the seal and pushed after it would
        // land in the fresh tail below a NEWER version of its key already in
        // the segment — the "tail is strictly newer than every segment" fence
        // readers stop on would be false, and compaction would then retire
        // the newer version. Lock order: log → shard latches → sealed_swap.
        let lg = self.log_mut();
        let holding = micros();
        self.wait_for_allocated_to_publish();
        // The commit log's next sequence, read under the log latch: every
        // record below it is in the tail being sealed or an older segment,
        // so a spill of this segment may checkpoint the WAL below it.
        let log_upto = lg.log.len();
        // And the bytes the log had appended by then: what it holds below
        // the boundary is this less what it has released (`spill_holds`).
        let log_bytes_upto = self.inner.log_bytes.appended();
        // Every shard's write latch, held across the publish. While they are
        // held no version enters or leaves the tail, and a reader blocked on
        // a shard latch finds, when it gets in, either the tail as it was or
        // the segment the drained versions moved into — never neither.
        let mut all = self.inner.tail.write_all();
        if all.is_empty() {
            return None;
        }
        let drained = micros();
        let (shards, shape) = all.take();
        // Build a fresh Sealed (current segments + the new one) and PUBLISH it,
        // then clear the tail counter (Release) — so a lock-free reader that sees
        // the empty tail also sees the segment the drained versions moved into.
        // `sealed_swap` keeps compaction's load-then-store from racing this one,
        // and the seq is taken INSIDE it so segment order and seq order agree.
        let swap = self
            .inner
            .sealed_swap
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let seq = self
            .inner
            .next_segment_seq
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let segment = if self.inner.paged.load(std::sync::atomic::Ordering::Acquire) {
            counted!("store.seal moved the tail's shards as they stood");
            Segment::of_a_tails_shards(seq, shards, shape)
        } else {
            counted!("store.seal merged the tail's shards under its latches");
            Segment::of_a_merged_tail(seq, tail::merge_shards(shards), shape)
        };
        let mut segments = self.sealed().segments.clone();
        segments.push(std::sync::Arc::new(SealedSegment::Resident(
            segment.with_log_upto(log_upto).with_log_bytes_upto(log_bytes_upto),
        )));
        self.inner
            .sealed
            .store(std::sync::Arc::new(Sealed { segments }));
        self.tail_cleared();
        drop(swap);
        drop(all);
        drop(lg);
        {
            use std::sync::atomic::Ordering::Relaxed;
            let done = micros();
            SEALED_VERSIONS.fetch_add(shape.versions, Relaxed);
            SEAL_LOG_LATCH_WAIT_MICROS.fetch_add(holding.saturating_sub(asked), Relaxed);
            SEAL_DRAIN_WAIT_MICROS.fetch_add(drained.saturating_sub(holding), Relaxed);
            SEAL_MOVE_MICROS.fetch_add(done.saturating_sub(drained), Relaxed);
            SEAL_WRITERS_HELD_MAX_MICROS.fetch_max(done.saturating_sub(holding), Relaxed);
        }
        counted!("store.seals");
        sometimes!("store.sealed a segment", true);
        Some(seq)
    }

    /// Total block count across the PAGED sealed segments — the number of
    /// chunk boundaries `compact_paged_observed` walks.
    ///
    /// Exposed for tests that must show a fixture actually spans more than one
    /// chunk. Without that check a compaction test passes on a single-chunk
    /// corpus and proves nothing about the chunk loop, which is exactly how the
    /// `boundaries[cut - 1]` re-cover survived the existing suite.
    pub fn paged_block_count_for_test(&self) -> usize {
        self.sealed()
            .segments
            .iter()
            .filter_map(|s| match s.as_ref() {
                SealedSegment::Paged(p) => Some(p.block_first_keys().len()),
                SealedSegment::Resident(_) => None,
            })
            .sum()
    }

    /// Close every segment file the store holds open — a paged store's —
    /// for an owner that has stopped everything that reads or writes it: an
    /// embedded database's close, once every thread of it is joined (the
    /// follow-up L-1310). Returns how many it closed.
    ///
    /// A closed database held its store, and with it each segment file
    /// open, for as long as its handle lived. On Windows a directory holding
    /// a file open anywhere in the process cannot be renamed or deleted, so
    /// the data directory of a database closed and still held could not be
    /// moved. Nothing reads a block of the store after this: one not cached
    /// is read from no file, and a read of it fails loud, naming the store as
    /// closed ([`sst::SstError::Closed`]).
    pub fn let_go_of_files(&self) -> usize {
        self.inner
            .sealed
            .load()
            .segments
            .iter()
            .filter(|s| match &***s {
                SealedSegment::Paged(p) => p.let_go_of_file(),
                SealedSegment::Resident(_) => false,
            })
            .count()
    }

    /// Sealed segment count.
    pub fn segment_count(&self) -> usize {
        self.sealed().segments.len()
    }

    /// The paged store's TIERS (ledger L-2143): the base, the newest full
    /// paged compaction's output, and the young segments sealed after it,
    /// which a young merge takes ([`Store::compact_paged_young`]). A store no
    /// full compaction has written has no base, and every segment is young.
    pub fn tiers(&self) -> Tiers {
        let sealed = self.sealed();
        let first = young_from(&sealed.segments);
        let base_bytes = first.map(|first| {
            sealed.segments[..first]
                .iter()
                .map(|s| match s.as_ref() {
                    SealedSegment::Paged(p) => p.file_bytes(),
                    SealedSegment::Resident(_) => 0,
                })
                .sum()
        });
        let young = &sealed.segments[first.unwrap_or(0)..];
        Tiers {
            base_bytes,
            young: young.len(),
            young_bytes: young
                .iter()
                .map(|s| match s.as_ref() {
                    SealedSegment::Paged(p) => p.file_bytes(),
                    SealedSegment::Resident(_) => 0,
                })
                .sum(),
        }
    }

    /// Sealed segments that are still RESIDENT — sealed but not yet spilled
    /// to a paged file, so a crash loses them exactly as it loses the
    /// unsealed tail. Zero, together with a zero tail, is what "everything
    /// this store holds is on disk" means for a paged store; a checkpoint
    /// reports it rather than assuming its own spill left nothing behind.
    pub fn resident_segment_count(&self) -> usize {
        self.sealed()
            .segments
            .iter()
            .filter(|s| matches!(s.as_ref(), SealedSegment::Resident(_)))
            .count()
    }

    /// The IDENTITY of the current sealed set: a hash over every segment's
    /// `(seq, max_commit_ts)`, in the set's own order.
    ///
    /// This exists because a derived structure persisted to disk needs a
    /// vintage, and **a timestamp is not one**. A stamp says "these rows were
    /// current at T"; it cannot distinguish that set of segments from one with
    /// a segment added, removed, or re-merged underneath it — all of which
    /// leave the clock exactly where it was and all of which make a persisted
    /// CSR describe rows the store no longer holds. That failure is silent and
    /// checksums clean, which is why the vintage is the set and not the clock.
    ///
    /// `max_commit_ts` is included as well as `seq` so that a segment REWRITTEN
    /// under the same seq — which compaction does not do today, but which a
    /// future tiering could — still changes the identity.
    pub fn sealed_set_id(&self) -> u64 {
        let sealed = self.sealed();
        let mut h = blake3::Hasher::new();
        h.update(&(sealed.segments.len() as u64).to_le_bytes());
        for seg in sealed.segments.iter() {
            h.update(&seg.seq().to_le_bytes());
            h.update(&seg.max_commit_ts().to_le_bytes());
        }
        u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().expect("8"))
    }

    /// [`Store::sealed_set_id`] over only the segments that may hold a key in
    /// `[lo, hi)` — one graph's keys, for the vintage of the derived sidecar
    /// it persists (remediation plan NEW-5, from M39).
    ///
    /// The whole set's identity moves with every tenant's seal and every
    /// tenant's compaction, so a sidecar vintaged by it was refused, and
    /// rewritten, for another tenant's writes. A graph's keys are one
    /// contiguous span (realm, then namespace, lead every key), so a segment
    /// another tenant's write sealed holds none of them and leaves this
    /// identity as it was. A segment is named by its seal sequence and
    /// greatest commit timestamp, which a paged segment's footer records, so
    /// the identity of the same files is the same after a restart.
    ///
    /// A segment is judged exactly, resident or paged, so spilling one does
    /// not move the identity: a file holding the keys of the tenants either
    /// side of a graph's holds none of the graph's. A paged block that cannot
    /// be read counts as holding the span: the safe direction, a refusal and
    /// a rebuild, never a segment holding the graph's keys left out.
    pub fn sealed_set_id_within(&self, lo: &[u8], hi: Option<&[u8]>) -> u64 {
        let sealed = self.sealed();
        Self::set_id_of(sealed.segments.iter().filter(|s| s.may_hold_in(lo, hi)).collect())
    }

    /// [`Store::sealed_set_id_within`] and the segments it is the identity
    /// of, each by its seal sequence and greatest commit timestamp, read from
    /// one sealed set: what a derived sidecar records of the set it was
    /// written over, so that a later start can tell that set from what
    /// followed it (ledger L-2208, [`Store::sealed_set_id_of`]).
    pub fn sealed_set_parts_within(&self, lo: &[u8], hi: Option<&[u8]>) -> (u64, Vec<(u64, u64)>) {
        let sealed = self.sealed();
        let parts: Vec<(u64, u64)> = sealed
            .segments
            .iter()
            .filter(|s| s.may_hold_in(lo, hi))
            .map(|s| (s.seq(), s.max_commit_ts()))
            .collect();
        (Self::set_id_of_parts(parts.clone()), parts)
    }

    /// [`Store::sealed_set_parts_within`]'s parts, of the segments that are
    /// files already: one sealed and not spilled is gone with the process,
    /// its rows replayed from the log.
    pub fn sealed_parts_on_disk_within(&self, lo: &[u8], hi: Option<&[u8]>) -> Vec<(u64, u64)> {
        self.sealed()
            .segments
            .iter()
            .filter(|s| matches!(s.as_ref(), SealedSegment::Paged(_)) && s.may_hold_in(lo, hi))
            .map(|s| (s.seq(), s.max_commit_ts()))
            .collect()
    }

    /// The identity [`Store::sealed_set_id_within`] gives the segments
    /// `parts` names, each by its seal sequence and greatest commit
    /// timestamp: a file that records a set's segments is checked against
    /// the identity it names with it.
    #[must_use]
    pub fn sealed_set_id_of(parts: &[(u64, u64)]) -> u64 {
        Self::set_id_of_parts(parts.to_vec())
    }

    /// The sealed segments that may hold a key in `[lo, hi)`, as
    /// [`Store::sealed_set_id_within`] judges them, in seal order: each
    /// one's seal sequence, its greatest commit timestamp and, for a young
    /// merge's output, the first segment it supersedes (ledger L-2208).
    pub fn segments_within(&self, lo: &[u8], hi: Option<&[u8]>) -> Vec<SegmentAt> {
        let sealed = self.sealed();
        sealed
            .segments
            .iter()
            .filter(|s| s.may_hold_in(lo, hi))
            .map(|s| SegmentAt {
                seq: s.seq(),
                max_commit_ts: s.max_commit_ts(),
                young_first: match s.as_ref() {
                    SealedSegment::Paged(p) => p.young_first(),
                    SealedSegment::Resident(_) => None,
                },
                full_output: matches!(s.as_ref(), SealedSegment::Paged(p) if p.is_full_output()),
            })
            .collect()
    }

    /// [`Store::sealed_set_id_within`] as the open of this store's directory
    /// found it: over only the segment files it adopted that hold a key in
    /// `[lo, hi)`, leaving out every segment this process sealed or wrote
    /// since — the seal of what the open replayed from its log among them
    /// (ledger L-1973). The same set's identity as a process that wrote a
    /// derived sidecar over those files named it, so a start that replayed
    /// commits after an unclean stop, and sealed them, still recognises the
    /// file. A store no directory's open made found none.
    ///
    /// `None` once a compaction of this process has published: the files
    /// the open found are merged away, or may be, and the set they formed no
    /// longer stands. Read from the files still in the set it was again the
    /// empty set's identity, or another subset's, and a file named for that
    /// set matched it. A compaction notes itself before it publishes, and
    /// the note is read here after the set is, so a set read holding a
    /// compaction's output is never answered.
    pub fn sealed_set_id_within_at_open(&self, lo: &[u8], hi: Option<&[u8]>) -> Option<u64> {
        let below = self.inner.segments_found_below.load(std::sync::atomic::Ordering::Acquire);
        let sealed = self.sealed();
        if self.compacted_since_open() {
            return None;
        }
        Some(Self::set_id_of(
            sealed.segments.iter().filter(|s| s.seq() < below && s.may_hold_in(lo, hi)).collect(),
        ))
    }

    /// Whether a compaction of this process has published since the store
    /// opened ([`StoreInner::compacted_since_open`]).
    fn compacted_since_open(&self) -> bool {
        self.inner.compacted_since_open.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Note that a compaction is about to publish its output: called under
    /// the swap latch, before the sealed set holding the output is stored,
    /// so a reader that loads that set and then reads the note sees it.
    pub(crate) fn note_a_compaction_publishing(&self) {
        self.inner.compacted_since_open.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// [`Store::sealed_set_id_within_at_open`] for the set as it stood before
    /// the compaction whose output the open found beside its inputs: the
    /// files that output superseded, which the open removed, in place of the
    /// output, and every other segment file the open found — those sealed
    /// while it merged, and, for a size-tiered merge's output, the base and
    /// the segments below the range its name gives, which it left as they
    /// were (ledgers L-1951 and L-2143). The vintage a derived sidecar
    /// written before that compaction's stop names — a stop between its
    /// output's rename and its swap, the output in place and its inputs still
    /// beside it — which the start can adopt: the output holds what its
    /// inputs held. A full compaction's output and a young merge's are read
    /// alike, so the release that first writes a young merge's file can be
    /// rolled back from to one that adopts the sidecars named before it.
    ///
    /// `None` when the open found no such output, or could not read one of
    /// the files it superseded, and once a compaction of this process has
    /// published. A superseded file is judged by the graphs whose keys it
    /// held, read before the open removed it (`SupersededFile::may_hold_in`,
    /// ledger L-2030), so a file holding the keys of the tenants either side
    /// of the span and none of its own is not counted; where they could not
    /// be read, by its first and greatest keys, and such a file is counted:
    /// the identity then differs from the one the sidecar was named for — a
    /// refusal, the safe direction.
    pub fn sealed_set_id_within_before_a_full_output(&self, lo: &[u8], hi: Option<&[u8]>) -> Option<u64> {
        let found = self.inner.superseded_at_open.get()?;
        let below = self.inner.segments_found_below.load(std::sync::atomic::Ordering::Acquire);
        let sealed = self.sealed();
        if self.compacted_since_open() {
            return None;
        }
        let inputs = found
            .files
            .iter()
            .filter(|f| f.may_hold_in(lo, hi))
            .map(|f| (f.seq, f.max_commit_ts));
        let carried = sealed
            .segments
            .iter()
            .filter(|s| !found.outputs.contains(&s.seq()) && s.seq() < below && s.may_hold_in(lo, hi))
            .map(|s| (s.seq(), s.max_commit_ts()));
        // In seal order, as the set was: a young merge's inputs lie between
        // the base below them and the segments sealed while it merged.
        let mut parts: Vec<(u64, u64)> = inputs.chain(carried).collect();
        parts.sort_unstable();
        Some(Self::set_id_of_parts(parts))
    }

    /// [`Store::sealed_newest_within_at_open`] over the set
    /// [`Store::sealed_set_id_within_before_a_full_output`] names: the greatest
    /// commit timestamp of the superseded inputs that held a key in
    /// `[lo, hi)`, and of the other segment files the open found but the
    /// outputs. What a derived sidecar named for that set is
    /// held to at its stamp (ledger L-2030). The output holds what its
    /// inputs held, so the graph's rows in it are no newer than those; the
    /// output's own greatest timestamp is over every tenant's rows it merged,
    /// and a tenant beside the graph that wrote after the sidecar refused it
    /// as a store newer than its stamp. `None` as that set's identity is.
    pub fn sealed_newest_within_before_a_full_output(&self, lo: &[u8], hi: Option<&[u8]>) -> Option<Option<u64>> {
        let found = self.inner.superseded_at_open.get()?;
        let below = self.inner.segments_found_below.load(std::sync::atomic::Ordering::Acquire);
        let sealed = self.sealed();
        if self.compacted_since_open() {
            return None;
        }
        let inputs = found.files.iter().filter(|f| f.may_hold_in(lo, hi)).map(|f| f.max_commit_ts);
        let carried = sealed
            .segments
            .iter()
            .filter(|s| !found.outputs.contains(&s.seq()) && s.seq() < below && s.may_hold_in(lo, hi))
            .map(|s| s.max_commit_ts());
        Some(inputs.chain(carried).max())
    }

    /// The identity of `held`, a sealed set's segments in its own order: what
    /// [`Store::sealed_set_id_within`] hashes.
    fn set_id_of(held: Vec<&std::sync::Arc<SealedSegment>>) -> u64 {
        Self::set_id_of_parts(held.iter().map(|seg| (seg.seq(), seg.max_commit_ts())).collect())
    }

    /// [`Store::set_id_of`] over each segment's `(seq, max_commit_ts)`.
    fn set_id_of_parts(held: Vec<(u64, u64)>) -> u64 {
        let mut h = blake3::Hasher::new();
        h.update(b"engram-sealed-set-within-v1");
        h.update(&(held.len() as u64).to_le_bytes());
        for (seq, max_commit_ts) in held {
            h.update(&seq.to_le_bytes());
            h.update(&max_commit_ts.to_le_bytes());
        }
        u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().expect("8"))
    }

    /// The greatest commit timestamp of the sealed segments that hold a key
    /// in `[lo, hi)` — [`Store::sealed_set_id_within`]'s segments — or `None`
    /// when none does: what a structure persisted from one graph's segments
    /// at a stamp is checked against at open, beside
    /// [`Store::tail_newest_within`] (remediation plan NEW-5).
    ///
    /// A segment's set identity says which segments a file was written from,
    /// not that they held nothing above its stamp: a compaction emits at the
    /// stamp of what it merged, and a segment sealed while it merged is
    /// carried into the set it publishes. A segment's greatest timestamp is
    /// over every row it holds, other tenants' too, so this bounds the
    /// graph's own from above — a refusal it causes may be one a row-exact
    /// answer would not make, the safe direction. A paged segment's footer
    /// records it, so the answer over the same files is the same after a
    /// restart.
    pub fn sealed_newest_within(&self, lo: &[u8], hi: Option<&[u8]>) -> Option<u64> {
        self.sealed()
            .segments
            .iter()
            .filter(|s| s.may_hold_in(lo, hi))
            .map(|s| s.max_commit_ts())
            .max()
    }

    /// [`Store::sealed_newest_within`] over the segment files the open of
    /// this store's directory found ([`Store::sealed_set_id_within_at_open`]):
    /// what a derived sidecar named for them is held to at its stamp, the
    /// segments sealed since being walked row by row instead
    /// ([`Store::newest_above_within`]). Over the ones still in the sealed
    /// set: read beside [`Store::sealed_set_id_within_at_open`], which says
    /// whether they all are.
    pub fn sealed_newest_within_at_open(&self, lo: &[u8], hi: Option<&[u8]>) -> Option<u64> {
        let below = self.inner.segments_found_below.load(std::sync::atomic::Ordering::Acquire);
        self.sealed()
            .segments
            .iter()
            .filter(|s| s.seq() < below && s.may_hold_in(lo, hi))
            .map(|s| s.max_commit_ts())
            .max()
    }

    /// The newest version of each key in `[lo, hi)` committed above `above`,
    /// as `f(key, commit_ts, live)` in key order, from the TAIL and, with
    /// `sealed_since_open`, from every segment this process sealed or wrote
    /// since its open — every segment but the files the open of its
    /// directory found ([`Store::sealed_set_id_within_at_open`]). `live` is
    /// whether that version is a value rather than a tombstone.
    ///
    /// What a derived sidecar's adoption catches up from (ledger L-1973):
    /// at a start that follows an unclean stop, the commits its open
    /// replayed from the log, sealed into a segment by then or still in the
    /// tail. So it is a walk of the span's rows in those places, for a start,
    /// not for a read path.
    ///
    /// Whether it answered. With `sealed_since_open` it is refused — `f` is
    /// never called — once a compaction of this process has published
    /// ([`Store::sealed_set_id_within_at_open`]): its output holds the rows
    /// of the files the open found beside the replayed ones, and its merge
    /// may have purged a replayed delete with the version it deleted, which
    /// a walk of it then never meets. The note is read after the set is, so
    /// a walk of a set holding a compaction's output is refused.
    ///
    /// The tail first: a seal publishes its segment before it lets go of the
    /// tail, so a version the tail's walk missed is in a segment the walk of
    /// the segments sees. A version both walks meet is the same version.
    pub fn newest_above_within(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        above: u64,
        walked: Walked<'_>,
        mut f: impl FnMut(&[u8], u64, bool),
    ) -> bool {
        let mut newest: BTreeMap<LogicalKey, (u64, bool)> = BTreeMap::new();
        // The keys held, counted beside the map the closure holds.
        let held = std::cell::Cell::new(0usize);
        let mut note = |key: &[u8], ts: u64, live: bool| {
            if ts <= above {
                return;
            }
            let at = newest.entry(key.to_vec()).or_insert_with(|| {
                held.set(held.get() + 1);
                (ts, live)
            });
            if ts >= at.0 {
                *at = (ts, live);
            }
        };
        self.inner.tail.for_each_in_range(lo, hi, |key, chain| {
            // A chain is oldest first (`ShardedTail::insert_ordered`).
            if let Some(v) = chain.last() {
                note(key, v.commit_ts, v.value.is_some());
            }
        });
        // The segments walked, read once the tail has been: a row a seal moved
        // out of the tail meanwhile is in a segment of this set.
        let sealed = self.sealed();
        let walk: Box<dyn Fn(&SealedSegment) -> bool + '_> = match walked {
            Walked::TailAlone => Box::new(|_| false),
            Walked::SinceOpen => {
                let below = self.inner.segments_found_below.load(std::sync::atomic::Ordering::Acquire);
                if self.compacted_since_open() {
                    return false;
                }
                Box::new(move |s| s.seq() >= below)
            }
            Walked::AllBut(named, _) => Box::new(move |s| !named.contains(&s.seq())),
        };
        let at_most = match walked {
            Walked::AllBut(_, at_most) => at_most,
            _ => usize::MAX,
        };
        {
            // A segment whose newest commit is not above the mark holds
            // nothing the walk would note, and is not read: a full
            // compaction's output that stands in for the segments a derived
            // sidecar names (ledger L-2257) is the store's whole base.
            for seg in sealed
                .segments
                .iter()
                .filter(|s| walk(s) && s.max_commit_ts() > above && s.may_hold_in(lo, hi))
            {
                seg.range_for_each(lo, hi, |key, versions| {
                    if let Some(v) = versions.last() {
                        note(key, v.commit_ts, v.value.is_some());
                    }
                });
                // A resident segment's column blocks, which its row walk
                // does not visit: one live version each.
                for b in seg.blocks() {
                    let from = b.keys.partition_point(|k| k.as_slice() < lo);
                    for (key, &ts) in b.keys[from..].iter().zip(&b.commit_ts[from..]) {
                        if hi.is_some_and(|h| key.as_slice() >= h) {
                            break;
                        }
                        note(key, ts, true);
                    }
                }
                if held.get() > at_most {
                    return false;
                }
            }
        }
        for (key, (ts, live)) in newest {
            f(&key, ts, live);
        }
        true
    }

    /// Each key the TAIL holds a version of in `[lo, hi)`, as `f(key)`, until
    /// `f` answers `false`: whether the walk ran to its end. Each shard's
    /// keys ascending, the shards one after another, so the keys are not in
    /// one order. What a range index adopted from its file is caught up over
    /// at each adoption, beside the keys of the segments sealed since the
    /// open ([`Store::keys_sealed_since_open_within`], ledger L-2084): read
    /// FIRST, as [`Store::newest_above_within`] reads it, so a version a seal
    /// moved out of the tail meanwhile is in a segment that walk then meets.
    pub fn tail_keys_within(&self, lo: &[u8], hi: Option<&[u8]>, mut f: impl FnMut(&[u8]) -> bool) -> bool {
        self.inner.tail.for_each_in_range_until(lo, hi, |key, chain| chain.is_empty() || f(key))
    }

    /// Each key the segments sealed since the store's open hold a version of
    /// in `[lo, hi)` — [`Store::newest_above_within`]'s segments — as
    /// `f(key)` until `f` answers `false`, each segment's keys ascending, a
    /// key two segments hold met twice; a segment `walked` names is passed
    /// over. Read through the block cache's SCAN policy, which neither
    /// promotes what it crosses nor evicts what a reader is using (the review
    /// of ledger L-2084): the catch-up of a range index adopted from its file
    /// read these segments at every adoption of the warm through the
    /// promoting policy, while the warm's cache evicted about every block it
    /// read. Answers the segments sealed since the open that hold a key in
    /// the span, walked or passed over, and whether `f` let the walk run to
    /// its end; `None` — `f` never called — once a compaction of this process
    /// has published, as [`Store::newest_above_within`] is refused then. A
    /// segment is immutable, so one walked once need not be walked again
    /// while it stands.
    pub fn keys_sealed_since_open_within(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        walked: &std::collections::BTreeSet<u64>,
        mut f: impl FnMut(&[u8]) -> bool,
    ) -> Option<(std::collections::BTreeSet<u64>, bool)> {
        let below = self.inner.segments_found_below.load(std::sync::atomic::Ordering::Acquire);
        let sealed = self.sealed();
        if self.compacted_since_open() {
            return None;
        }
        let mut seqs = std::collections::BTreeSet::new();
        let mut whole = true;
        for seg in sealed.segments.iter().filter(|s| s.seq() >= below && s.may_hold_in(lo, hi)) {
            seqs.insert(seg.seq());
            if !whole || walked.contains(&seg.seq()) {
                continue;
            }
            whole = seg.range_for_each_until(lo, hi, true, |key, versions| versions.is_empty() || f(key));
            // A resident segment's column blocks, which its row walk does
            // not visit: one live version each.
            for b in seg.blocks() {
                if !whole {
                    break;
                }
                let from = b.keys.partition_point(|k| k.as_slice() < lo);
                for key in &b.keys[from..] {
                    if hi.is_some_and(|h| key.as_slice() >= h) {
                        break;
                    }
                    if !f(key) {
                        whole = false;
                        break;
                    }
                }
            }
        }
        Some((seqs, whole))
    }

    /// The newest commit timestamp of any version the TAIL holds in
    /// `[lo, hi)`, or `None` when it holds none there — what of one graph's
    /// rows is not yet in a sealed segment ([`Store::sealed_set_id_within`]).
    /// Walks the tail's rows in the span, so it is for an open's checks, not
    /// for a read path.
    pub fn tail_newest_within(&self, lo: &[u8], hi: Option<&[u8]>) -> Option<u64> {
        let mut newest = None;
        self.inner.tail.for_each_in_range(lo, hi, |_, chain| {
            // A chain is oldest first (`ShardedTail::insert_ordered`).
            if let Some(v) = chain.last() {
                newest = newest.max(Some(v.commit_ts));
            }
        });
        newest
    }

    /// Whether the TAIL holds any version in `[lo, hi)`:
    /// [`Store::tail_newest_within`] asked only whether there is one, so the
    /// walk stops at the first. A range-index sidecar's persist and its
    /// adoption on a query's path ask this of one graph's span, and each
    /// tail shard's read latch, which that shard's writers wait on whatever
    /// tenant they write for, is held only until its first row there.
    pub fn tail_holds_within(&self, lo: &[u8], hi: Option<&[u8]>) -> bool {
        !self.inner.tail.for_each_in_range_until(lo, hi, |_, chain| chain.is_empty())
    }

    /// The fraction of versions across the RESIDENT sealed segments that are
    /// tombstones, and the total version count they were measured over.
    ///
    /// Compaction was scheduled purely by segment COUNT, which cannot tell a
    /// segment of live rows from one that is mostly deletions waiting to be
    /// reclaimed. Under a create/delete churn the tombstones accumulate and
    /// every scan, every prefix walk and every `merge_span` keeps paying for
    /// them until the count threshold happens to fire.
    ///
    /// Resident segments only: a paged segment's tombstone count lives in its
    /// footer, which is a FORMAT change, and until it is written a paged
    /// segment simply does not contribute. The ratio is therefore a FLOOR over
    /// what the store holds, never an overstatement — a trigger built on it
    /// fires late rather than spuriously.
    pub fn tombstone_ratio(&self) -> (f64, u64) {
        let sealed = self.sealed();
        let mut dead = 0u64;
        let mut total = 0u64;
        for seg in sealed.segments.iter() {
            match seg.as_ref() {
                SealedSegment::Resident(r) => {
                    dead += r.tombstones();
                    total += r.versions();
                }
                // A v3 file carries the counts in its footer, so a paged
                // segment contributes without being opened. A v2 file says
                // nothing and is skipped — which keeps the ratio a FLOOR over
                // a mixed store rather than a guess.
                SealedSegment::Paged(p) => {
                    if let Some((t, v)) = p.tombstone_counts() {
                        dead += t;
                        total += v;
                    }
                }
            }
        }
        if total == 0 {
            return (0.0, 0);
        }
        (dead as f64 / total as f64, total)
    }

    /// Convert this store to **paged** storage: seal the tail, write every
    /// resident sealed segment to a file under `dir`, and swap the sealed set to
    /// `Paged` backings that read those files block-by-block through a shared
    /// [`BlockCache`](crate::paged::BlockCache) of `cache_bytes`. After this the
    /// resident segment bodies are dropped (their `Arc`s released once no reader
    /// holds them) and steady-state memory is bounded by the cache + the small
    /// per-segment anchors — the point of `paged` mode. Reads answer identically
    /// (Track B M1 differential); only block resolution changes. Idempotent for
    /// already-paged segments (kept as-is). The returned `Arc` is the live cache
    /// (share it, inspect its budget, keep it alive).
    pub fn into_paged(
        &self,
        dir: &std::path::Path,
        cache_bytes: usize,
    ) -> std::io::Result<std::sync::Arc<crate::paged::BlockCache>> {
        // A rewrite of every realm's rows, under the swap latch: compaction's
        // view, the remote keys of the realms the tail and the segments hold
        // resolved before the latch is taken.
        let _all = key_view::install(key_view::every_realm_pass(self.inner.at_rest.as_deref(), |realm| {
            let (lo, hi) = realm_span(realm);
            self.tail_holds_within(&lo, hi.as_deref()) || segments_hold_realm(&self.sealed().segments, realm)
        }));
        self.inner.paged.store(true, std::sync::atomic::Ordering::Release);
        self.seal(); // drain any tail into a segment first (None if already empty)
        let cache = crate::paged::BlockCache::new(cache_bytes);
        // Under the swap latch: a seal completing between this load and the
        // store below would otherwise be dropped from the set.
        let _swap = self
            .inner
            .sealed_swap
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let sealed = self.sealed();
        let mut new_segs: Vec<std::sync::Arc<SealedSegment>> =
            Vec::with_capacity(sealed.segments.len());
        for seg in &sealed.segments {
            match seg.as_resident() {
                Some(resident) => {
                    let path = dir.join(format!("seg-{:020}.seg", resident.seq));
                    crate::sst::write_segment_file_with(resident, &path, self.inner_at_rest())?;
                    let paged = SealedSegment::open_paged_with(
                        &path,
                        std::sync::Arc::clone(&cache),
                        self.inner_at_rest(),
                    )
                    .map_err(|e| std::io::Error::other(format!("{e}")))?;
                    new_segs.push(std::sync::Arc::new(paged));
                }
                // Already paged (a re-invocation): keep the existing backing.
                None => new_segs.push(std::sync::Arc::clone(seg)),
            }
        }
        drop(sealed);
        self.inner
            .sealed
            .store(std::sync::Arc::new(Sealed { segments: new_segs }));
        counted!("store.converted to paged");
        Ok(cache)
    }

    /// Write every RESIDENT sealed segment to a file under `dir` and swap it to
    /// a `Paged` backing reading through the CALLER's `cache` — the repeatable
    /// spill behind bigger-than-RAM serving. Unlike [`Store::into_paged`] this
    /// does not seal (seal policy belongs to the caller) and does not mint a
    /// cache per call: every spill over a server's lifetime must share ONE
    /// budget, or N spills would carry N budgets and the bound the cache exists
    /// for would grow with uptime. Returns the number of segments converted —
    /// 0 when everything sealed is already paged.
    pub fn spill_sealed_into(
        &self,
        dir: &std::path::Path,
        cache: &std::sync::Arc<crate::paged::BlockCache>,
    ) -> std::io::Result<usize> {
        self.spill_sealed_into_reporting(dir, cache).map(|(n, _)| n)
    }

    /// [`Store::spill_sealed_into`], also reporting the commit-log boundary
    /// the spill made durable: the greatest `log_upto` among the segments it
    /// wrote (every logged record below it now lives in a segment file), or
    /// `None` when nothing was converted or no converted segment carried one.
    /// The caller may [`Store::checkpoint_wal`] below that boundary.
    pub fn spill_sealed_into_reporting(
        &self,
        dir: &std::path::Path,
        cache: &std::sync::Arc<crate::paged::BlockCache>,
    ) -> std::io::Result<(usize, Option<u64>)> {
        self.spill_sealed_into_report(dir, cache).map(|r| (r.converted, r.durable_below))
    }

    /// [`Store::spill_sealed_into_reporting`], also reporting what the
    /// converted segments held resident and the log's appended bytes at the
    /// newest of their seals ([`SpillReport`]). From its plan until it
    /// returns, [`Store::spill_holds`] says what it will give back.
    pub fn spill_sealed_into_report(
        &self,
        dir: &std::path::Path,
        cache: &std::sync::Arc<crate::paged::BlockCache>,
    ) -> std::io::Result<SpillReport> {
        let _one = self
            .inner
            .spilling
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.inner.paged.store(true, std::sync::atomic::Ordering::Release);
        let plan = self.spill_plan();
        let _planned = SpillPlanned::hold(self, &plan);
        if !plan.is_empty() {
            // Where the spill's give-back starts to count (`spill_holds`): a
            // paged server stamps it in its log with what was planned, and a
            // test may hold the spill here.
            use std::sync::atomic::Ordering::Release;
            let bytes = plan
                .iter()
                .filter_map(|s| s.as_resident())
                .fold(0u64, |b, r| b.saturating_add(r.resident_bytes()));
            SPILL_PLANNED_SEGMENTS.store(plan.len() as u64, Release);
            SPILL_PLANNED_BYTES.store(bytes, Release);
            SPILL_PLANNED_LOG_BYTES.store(self.inner.log_bytes.held(), Release);
            self.phase(SPILL_PLANNED_PHASE);
        }
        // A rewrite of every realm's rows: compaction's view, on the thread
        // that writes the files, the remote keys of the realms the plan holds
        // resolved here — no other tenant's key manager is asked.
        let _all = key_view::install(key_view::every_realm_pass(self.inner.at_rest.as_deref(), |realm| {
            segments_hold_realm(&plan, realm)
        }));
        let written = Self::spill_write(&plan, dir, cache, self.inner_at_rest(), &self.spill_bulk_write())?;
        let report = self.spill_install(written);
        if !plan.is_empty() {
            // What the install converted is out of the set and still counts
            // as held: it is given back as the spill returns, its plan let
            // go of. A test may hold the spill here.
            self.phase(SPILL_INSTALLED_PHASE);
        }
        Ok(report)
    }

    /// The resident segments a spill will write, taken under the swap latch
    /// so the set it reads is one consistent set.
    ///
    /// # Why the latch is not held for the writes
    ///
    /// A spill used to hold `sealed_swap` while it wrote EVERY resident
    /// segment. A seal takes the log latch, then the shard latches, then
    /// `sealed_swap` — so a seal arriving mid-spill held every writer out for
    /// as long as the spill took. On the bench (2026-09-29) a spill of 47
    /// backed-up segments took 7.7 s, and a seal landing in it would have
    /// waited all of that. (It was not what stalled that soak: throughput held
    /// up through those 7.7 s, and fell with the compaction's own write
    /// burst.) The segments are immutable
    /// `Arc`s, so they can be written with the latch released; only the swap
    /// needs it ([`Store::spill_install`]).
    fn spill_plan(&self) -> Vec<std::sync::Arc<SealedSegment>> {
        let _swap = self
            .inner
            .sealed_swap
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.sealed()
            .segments
            .iter()
            .filter(|s| s.as_resident().is_some())
            .cloned()
            .collect()
    }

    /// Write and open each planned segment, with NO latch held: fsynced files
    /// sealed at rest when the store seals (`write_segment_file_bulk`), and
    /// the paged segments reading them. Each file is a bulk background write
    /// ([`crate::bulk`]): handed over in pieces synced and paced by `bulk`, so
    /// the write-ahead log's sync never queues behind a whole segment.
    fn spill_write(
        plan: &[std::sync::Arc<SealedSegment>],
        dir: &std::path::Path,
        cache: &std::sync::Arc<crate::paged::BlockCache>,
        at_rest: Option<Arc<at_rest::AtRest>>,
        bulk: &BulkWrite,
    ) -> std::io::Result<Vec<SpilledSegment>> {
        let mut out = Vec::with_capacity(plan.len());
        for seg in plan {
            let resident = seg.as_resident().expect("planned segments are resident");
            let path = dir.join(format!("seg-{:020}.seg", resident.seq));
            crate::sst::write_segment_file_bulk(resident, &path, at_rest.clone(), bulk)?;
            // Its one sync, at its end (`write_segment_file_bulk`'s `sync_all`).
            engram_observe::counted!("store.spill synced a segment once, at its end");
            SPILL_SYNCS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let paged = SealedSegment::open_paged_with(&path, std::sync::Arc::clone(cache), at_rest.clone())
                .map_err(|e| std::io::Error::other(format!("{e}")))?;
            out.push(SpilledSegment {
                resident: std::sync::Arc::clone(seg),
                paged: std::sync::Arc::new(paged),
                path,
                log_upto: resident.log_upto(),
            });
        }
        Ok(out)
    }

    /// Swap each written segment in for the resident one it was written from,
    /// under the swap latch, matching by IDENTITY (`Arc::ptr_eq`). A resident
    /// segment no longer in the set was absorbed by a compaction that ran
    /// while the files were being written: its rows are in the merged
    /// segment, so its file is an orphan and is removed, and it contributes
    /// nothing to the WAL boundary, nor to what the install reports it
    /// converted. Its memory leaves as the spill returns, its plan the last
    /// to hold it, and is given back then.
    ///
    /// What it converts is marked in the running spill's plan as the set is
    /// swapped, under the plan's lock: a reading finds each converted
    /// segment in the set or marked, and counts it held until the spill
    /// returns ([`Store::spill_holds`]).
    fn spill_install(&self, written: Vec<SpilledSegment>) -> SpillReport {
        if written.is_empty() {
            return SpillReport::default();
        }
        let _swap = self
            .inner
            .sealed_swap
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let sealed = self.sealed();
        let mut new_segs: Vec<std::sync::Arc<SealedSegment>> =
            Vec::with_capacity(sealed.segments.len());
        let mut used = vec![false; written.len()];
        let mut converted = 0usize;
        let mut durable_below: Option<u64> = None;
        let (mut gave_back, mut log_bytes_upto) = (0u64, 0u64);
        for seg in &sealed.segments {
            match written
                .iter()
                .position(|w| std::sync::Arc::ptr_eq(&w.resident, seg))
            {
                Some(i) => {
                    new_segs.push(std::sync::Arc::clone(&written[i].paged));
                    used[i] = true;
                    converted += 1;
                    if let Some(r) = written[i].resident.as_resident() {
                        gave_back = gave_back.saturating_add(r.resident_bytes());
                        log_bytes_upto = log_bytes_upto.max(r.log_bytes_upto());
                    }
                    if written[i].log_upto > 0 {
                        durable_below = Some(
                            durable_below.map_or(written[i].log_upto, |d| d.max(written[i].log_upto)),
                        );
                    }
                }
                None => new_segs.push(std::sync::Arc::clone(seg)),
            }
        }
        drop(sealed);
        if converted > 0 {
            let mut state = self.inner.spill_planned.lock().unwrap_or_else(|e| e.into_inner());
            for (w, _) in written.iter().zip(&used).filter(|(_, used)| **used) {
                if let Some(j) = state.planned.iter().position(|p| std::sync::Arc::ptr_eq(p, &w.resident)) {
                    state.converted[j] = true;
                }
            }
            self.inner
                .sealed
                .store(std::sync::Arc::new(Sealed { segments: new_segs }));
            drop(state);
            counted!("store.spilled sealed to paged");
        }
        for (w, used) in written.iter().zip(used) {
            if !used {
                let _ = std::fs::remove_file(&w.path);
                counted!("store.spill found its segment compacted away");
            }
        }
        SpillReport {
            converted,
            durable_below,
            gave_back,
            log_bytes_upto: if durable_below.is_some() { log_bytes_upto } else { 0 },
        }
    }

    /// What the running spill gives back when it returns, read with no
    /// latch: every planned segment's resident bytes, and the boundary and
    /// the log's appended bytes at the newest seal among the planned
    /// segments still in the sealed set, matched by identity as the install
    /// matches them, or converted by its install ([`SpillHolds`]). A planned
    /// segment a compaction absorbed while the spill wrote leaves the set at
    /// that compaction's install, but its memory stays until the spill
    /// returns, its plan the last to hold it: its bytes count until then and
    /// are given back as it returns, and its boundary counts not at all, the
    /// spill making none of its records durable. A spill that fails keeps
    /// its segments resident and gives nothing back. Zero while no spill runs.
    pub fn spill_holds(&self) -> SpillHolds {
        let state = self.inner.spill_planned.lock().unwrap_or_else(|e| e.into_inner());
        self.holds_of(&state)
    }

    /// [`Store::spill_holds`] of the plan's `state`, its lock held.
    fn holds_of(&self, state: &SpillPlanState) -> SpillHolds {
        if state.planned.is_empty() {
            return SpillHolds::default();
        }
        let sealed = self.sealed();
        let mut holds = SpillHolds::default();
        for (p, converted) in state.planned.iter().zip(&state.converted) {
            let Some(r) = p.as_resident() else { continue };
            holds.bytes = holds.bytes.saturating_add(r.resident_bytes());
            if (*converted || sealed.segments.iter().any(|s| std::sync::Arc::ptr_eq(s, p)))
                && r.log_upto() >= holds.log_upto
            {
                holds.log_upto = r.log_upto();
                holds.log_bytes_upto = r.log_bytes_upto();
            }
        }
        holds
    }

    /// The commit log's byte gauge: what it holds in memory and what it has
    /// appended, read with no latch ([`engram_log::LogBytes`]).
    pub fn log_bytes(&self) -> &engram_log::LogBytes {
        &self.inner.log_bytes
    }

    /// Begin a pass that spills and then releases the in-memory commit log,
    /// keeping its last `window` entries (0: none; `u64::MAX`: every one, a
    /// log kept whole, of which the pass counts nothing), from just before its
    /// spill: until the pass is let go of, [`Store::log_release_pending`]
    /// says one is under way, and what it gives back is told through it.
    pub fn log_release_pass(&self, window: u64) -> LogReleasePass {
        use std::sync::atomic::Ordering::Release;
        {
            // The pass gives back only the log's releases from here on.
            let mut state = self.inner.spill_planned.lock().unwrap_or_else(|e| e.into_inner());
            state.released_noted = state.released_noted.max(self.inner.log_bytes.released());
        }
        let pass = &self.inner.release_pass;
        pass.window.store(window, Release);
        pass.installed_ms.store(0, Release);
        pass.log_upto.store(0, Release);
        pass.log_bytes_upto.store(0, Release);
        pass.counting.store(true, Release);
        LogReleasePass(self.clone())
    }

    /// The pass under way that spills and then releases the in-memory
    /// commit log, if one is ([`Store::log_release_pass`]).
    pub fn log_release_pending(&self) -> Option<LogReleasePending> {
        use std::sync::atomic::Ordering::Acquire;
        let pass = &self.inner.release_pass;
        pass.counting.load(Acquire).then(|| LogReleasePending {
            window: pass.window.load(Acquire),
            installed_ms: pass.installed_ms.load(Acquire),
            log_upto: pass.log_upto.load(Acquire),
            log_bytes_upto: pass.log_bytes_upto.load(Acquire),
        })
    }

    /// What a running spill and its pass hold, and what spills and passes
    /// gave back since this was last asked, taken: read as one under the
    /// plan's lock, which a spill's return and each release of the log give
    /// back under, so a byte is counted held or given back, never both. A
    /// release of the log lets its bytes go before it gives them back: a
    /// reading between the two counts them in neither, once, and the next
    /// reading takes them.
    pub fn take_spill_reading(&self) -> SpillReading {
        let mut state = self.inner.spill_planned.lock().unwrap_or_else(|e| e.into_inner());
        let mut reading = self.reading_of(&state);
        reading.given_back = std::mem::take(&mut state.given_back);
        reading
    }

    /// [`Store::take_spill_reading`], what was given back left to be taken:
    /// its `given_back` is 0.
    pub fn spill_reading(&self) -> SpillReading {
        let state = self.inner.spill_planned.lock().unwrap_or_else(|e| e.into_inner());
        self.reading_of(&state)
    }

    /// A reading of the plan's `state`, its lock held, with nothing taken.
    fn reading_of(&self, state: &SpillPlanState) -> SpillReading {
        let log = &self.inner.log_bytes;
        SpillReading {
            holds: self.holds_of(state),
            pass: self.log_release_pending(),
            log_len: log.len(),
            log_held: log.held(),
            log_released: log.released(),
            given_back: 0,
        }
    }

    /// Give back, while a pass counts, what the in-memory log has released
    /// since this was last noted ([`engram_log::LogBytes::released`]): run
    /// after each release of the log, its latches let go, under the plan's
    /// lock ([`Store::take_spill_reading`]). Noted against the figure last
    /// noted, so releases that overlap give back each byte once, and one no
    /// note followed is given back by the next.
    fn note_log_released(&self) {
        let mut state = self.inner.spill_planned.lock().unwrap_or_else(|e| e.into_inner());
        let now = self.inner.log_bytes.released();
        let since = now.saturating_sub(state.released_noted);
        state.released_noted = state.released_noted.max(now);
        if self.inner.release_pass.counting.load(std::sync::atomic::Ordering::Acquire) {
            state.given_back = state.given_back.saturating_add(since);
        }
    }

    /// How many sealed segments are resident, and what they hold in memory
    /// in bytes, each measured once where it was built: what the memory line
    /// names as resident segments.
    pub fn resident_segment_bytes(&self) -> (usize, u64) {
        self.sealed()
            .segments
            .iter()
            .filter_map(|s| s.as_resident())
            .fold((0usize, 0u64), |(n, b), r| (n + 1, b.saturating_add(r.resident_bytes())))
    }

    /// CHECKPOINT the WAL below `seq`: every logged record below it is in a
    /// sealed segment ON DISK (the caller took `seq` from
    /// [`Store::spill_sealed_into_reporting`]), so the WAL file is rotated
    /// to hold only the records from `seq` on, anchored at the chain hash
    /// before it, and the retained entries below `seq` are dropped from
    /// memory. A store with no WAL only drops the retained entries. Returns
    /// the entries dropped.
    ///
    /// Taken in the group-commit order (the group mutex, then the log
    /// latch), so the fsync handle is swapped to the new file in the same
    /// critical section as the sink: a group commit that races this either
    /// fsyncs the old file before the rotation (its records are in the
    /// successor too) or the new file after it — never the old handle for
    /// records that only the new file holds.
    ///
    /// The entries in memory are kept from where
    /// [`Store::set_log_kept_at_checkpoint`] says, when that is lower: a
    /// change-feed consumer's window across the checkpoint.
    ///
    /// A checkpoint that fails is owed ([`Store::owed_checkpoint`]): the
    /// file keeps the records below the boundary, which a spill that writes
    /// nothing new no longer names.
    ///
    /// While a pass counts, what it released of the log in memory is given
    /// back ([`Store::take_spill_reading`]).
    pub fn checkpoint_wal(&self, seq: u64) -> std::io::Result<u64> {
        // The point the segments stand on first (ledger L-2188): recorded
        // durably before the log is rotated to it, and with no latch held, so
        // no commit waits on the segments' volume. Everything appended is
        // made durable first, so the log on disk runs through the point; a
        // crash between the point and the rotation leaves that log, which an
        // open takes. A point that cannot be recorded leaves the checkpoint
        // owed: the log is never rotated past the point its segments name.
        if let Some(dir) = self.inner.log_point_dir.get() {
            if self.inner.backup_holds.load(std::sync::atomic::Ordering::Acquire) == 0 {
                self.sync_pending()?;
                let anchor = self.log_mut().log.checkpoint_anchor(seq);
                // Tagged as the open tags the point it records, and reads
                // it: under the store's beacon key when it seals at rest. A
                // key that cannot be had leaves the checkpoint owed: a point
                // hashed in a store that seals at rest would be refused at
                // the next open, with no way forward.
                let mac = match self.inner.at_rest.as_deref().map(at_rest::AtRest::beacon_mac).transpose() {
                    Ok(mac) => mac,
                    Err(e) => {
                        self.inner.checkpoint_owed.fetch_max(seq, std::sync::atomic::Ordering::AcqRel);
                        counted!("store.wal checkpoint owed: the log point could not be recorded");
                        return Err(std::io::Error::other(format!(
                            "the log point's MAC: the store's beacon key cannot be had: {e}"
                        )));
                    }
                };
                // A boundary the rotation refuses is refused below, as before.
                if let Ok(anchor) = anchor {
                    let mut written = self.inner.log_point_written.lock().unwrap_or_else(|e| e.into_inner());
                    if anchor.first_seq > *written {
                        let point = engram_log::LogPoint {
                            anchor,
                            segments_upto: self.segments_on_disk_upto(),
                        };
                        if let Err(e) = point.write(dir, mac.as_ref()) {
                            self.inner.checkpoint_owed.fetch_max(seq, std::sync::atomic::Ordering::AcqRel);
                            counted!("store.wal checkpoint owed: the log point could not be recorded");
                            return Err(e);
                        }
                        *written = anchor.first_seq;
                    }
                }
            }
        }
        let mut g = self.inner.group.lock().unwrap_or_else(|e| e.into_inner());
        let mut lg = self.log_mut();
        // A backup holds its cut (ledger L-2180): the file keeps its records
        // until the backup has read them, and the checkpoint is owed, taken by
        // the first spill after the backup lets go. Read under both latches,
        // which the cut takes too, so no checkpoint rotates past a cut taken
        // before it.
        if self.inner.backup_holds.load(std::sync::atomic::Ordering::Acquire) > 0 {
            self.inner.checkpoint_owed.fetch_max(seq, std::sync::atomic::Ordering::AcqRel);
            counted!("store.wal checkpoint owed while a backup holds its cut");
            return Ok(0);
        }
        let kept = self.inner.log_kept_at_checkpoint.load(std::sync::atomic::Ordering::Relaxed);
        let keep_from = lg.log.len().saturating_sub(kept);
        let dropped = match lg.log.rotate_sink_below_keeping(seq, keep_from) {
            Ok(n) => {
                // Owed below this boundary no more: the file starts at it.
                let _ = self.inner.checkpoint_owed.fetch_update(
                    std::sync::atomic::Ordering::AcqRel,
                    std::sync::atomic::Ordering::Acquire,
                    |owed| (owed <= seq).then_some(0),
                );
                self.inner.checkpointed_below.fetch_max(seq, std::sync::atomic::Ordering::AcqRel);
                n
            }
            Err(e) => {
                if e.kind() != std::io::ErrorKind::InvalidInput {
                    self.inner.checkpoint_owed.fetch_max(seq, std::sync::atomic::Ordering::AcqRel);
                }
                return Err(e);
            }
        };
        // The successor's sync handle, taken before its rename: a clone taken
        // now could fail and leave the group commit fsyncing the replaced file
        // (the review of #28).
        match lg.log.take_sync_handoff() {
            Some(handle) => {
                counted!("store.wal checkpoint installed the rotation's own sync handle");
                g.file = Some(handle);
            }
            None => {
                if let Some(handle) = lg.log.sync_handle() {
                    g.file = Some(handle?);
                }
            }
        }
        // Whose records now lie below the file's first record, for the next
        // open of the file (ledger L-1713): read under the latch, a lookup a
        // tenant, and written once both latches are let go, so no commit
        // waits on its write.
        let stamps = lg
            .log
            .release_stamps()
            .filter(|s| s.anchor.first_seq > 0)
            .zip(lg.log.sink_path().map(std::path::Path::to_path_buf))
            .map(|(s, path)| (s, path, lg.log.beacon_mac()));
        drop(lg);
        drop(g);
        self.note_log_released();
        if let Some((mut stamps, path, mac)) = stamps {
            let mut written = self.inner.stamps_written.lock().unwrap_or_else(|e| e.into_inner());
            // A later checkpoint's, written already, is left in place.
            if stamps.anchor.first_seq >= *written {
                self.leave_out_retired_tenants(&mut stamps);
                // One not written leaves the next open counting what lies
                // below the file every tenant's, as it did before the
                // stamps: never a position answered short.
                match stamps.write(&path, mac.as_ref()) {
                    Ok(()) => *written = stamps.anchor.first_seq,
                    Err(_) => {
                        counted!("store.release stamps not written: the next open counts the records below its log every tenant's");
                    }
                }
            }
        }
        counted!("store.wal checkpointed");
        Ok(dropped)
    }

    /// Leave out of release stamps a checkpoint is about to write
    /// ([`Store::checkpoint_wal`], ledger L-1713) the tenants whose realm was
    /// shredded or whose namespace was dropped, and forget their releases in
    /// the log in memory: those numbers are retired, no feed of them is
    /// served again, and kept, every tenant that ever wrote would stay in the
    /// stamps file, and in the copy of them each checkpoint takes under the
    /// log latch, for good. Read with no latch held; the log latch is taken
    /// again only when there is something to forget.
    fn leave_out_retired_tenants(&self, stamps: &mut engram_log::ReleaseStamps) {
        if stamps.by_tenant.is_empty() {
            return;
        }
        let dropped = self.rows_dropped();
        if dropped.is_empty() {
            return;
        }
        let retired = |realm: engram_key::Realm, namespace: engram_key::Namespace| {
            dropped.realms.contains(&realm) || dropped.namespaces.contains(&(realm, namespace))
        };
        let before = stamps.by_tenant.len();
        stamps.by_tenant.retain(|(realm, namespace), _| !retired(*realm, *namespace));
        if stamps.by_tenant.len() < before {
            let forgot = self.log_mut().log.forget_released(retired);
            counted!("store.release stamps' retired tenants left out", (before - stamps.by_tenant.len()) as u64);
            counted!("store.retired tenants' releases forgotten in memory", forgot as u64);
        }
    }

    /// Whether the directory of the log at `wal_path` is marked as the paged
    /// directory `dir`'s by its owner marker ([`engram_log::WAL_OWNER_MARKER`],
    /// which [`engram_log::place_wal`] writes): `None` when it carries none —
    /// a log beside the data, or a store from before markers — and
    /// `Some(false)` for one naming another directory, or one that cannot be
    /// read or resolved.
    fn log_dir_owned_by(wal_path: &std::path::Path, dir: &std::path::Path) -> Option<bool> {
        let marker = wal_path.parent()?.join(engram_log::WAL_OWNER_MARKER);
        let named = match std::fs::read_to_string(&marker) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(_) => return Some(false),
        };
        let named = std::path::PathBuf::from(named.trim_end_matches(['\n', '\r']));
        Some(match (std::fs::canonicalize(&named), std::fs::canonicalize(dir)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        })
    }

    /// The newest commit the store's segments on disk hold: what a log point
    /// records beside the anchor (ledger L-2188).
    fn segments_on_disk_upto(&self) -> u64 {
        self.sealed()
            .segments
            .iter()
            .filter_map(|s| match s.as_ref() {
                SealedSegment::Paged(p) => Some(p.max_commit_ts()),
                SealedSegment::Resident(_) => None,
            })
            .max()
            .unwrap_or(0)
    }

    /// What the open took the segments alone over (`--accept-lost-log`,
    /// ledger L-2188): `None` when its log stood on their point.
    pub fn lost_log(&self) -> Option<&LostLog> {
        self.inner.lost_log.get()
    }

    /// The boundary a WAL checkpoint failed to take the file to
    /// ([`Store::checkpoint_wal`]), while no checkpoint since has reached it:
    /// what a spill that writes nothing new tries again, since only a spill
    /// that writes a segment names a boundary. `None` when nothing is owed.
    pub fn owed_checkpoint(&self) -> Option<u64> {
        Some(self.inner.checkpoint_owed.load(std::sync::atomic::Ordering::Acquire)).filter(|b| *b > 0)
    }

    /// Keep the last `entries` of the commit log in memory across a WAL
    /// checkpoint ([`Store::checkpoint_wal`]) — `u64::MAX` for all of it —
    /// rather than dropping every entry the checkpoint leaves out of the
    /// file: the change feed's window on a store whose log is checkpointed
    /// behind its spills (`--keep-full-log`, `--cdc-retain N` on a paged
    /// server). `0`, the default, keeps none. The window is in memory: a
    /// restart rebuilds the log from the file.
    pub fn set_log_kept_at_checkpoint(&self, entries: u64) {
        self.inner.log_kept_at_checkpoint.store(entries, std::sync::atomic::Ordering::Relaxed);
    }

    /// Drop from memory the commit log's entries a WAL checkpoint kept there
    /// though the file no longer holds them — the change feed's window
    /// across checkpoints ([`Store::set_log_kept_at_checkpoint`]) — for a
    /// history purge ([`Store::request_history_purge`]). Returns the entries
    /// dropped.
    ///
    /// A paged store's log is purged by its checkpoint and compaction, never
    /// rewritten ([`Store::purge_log_history`]), and the checkpoint was what
    /// took the purged records out of memory too. With the window kept, the
    /// log in memory still held what the purge was to drop — a shredded
    /// realm's records, a dropped namespace's, a shredded column's values and
    /// blind rows — for the life of the process under `--keep-full-log`, and
    /// [`Store::log_tail`] served them (the review of the follow-up L-1278).
    /// The purge's pass calls this once its spill has checkpointed the file:
    /// the window is lost with what it held, as a data directory's rewrite
    /// loses what it drops, and is kept again from there on.
    pub fn release_log_kept_at_checkpoint(&self) -> u64 {
        let below = self.inner.checkpointed_below.load(std::sync::atomic::Ordering::Acquire);
        if below == 0 {
            return 0;
        }
        let dropped = self.log_mut().log.truncate_below(below);
        self.note_log_released();
        counted!("store.log entries a purge took from the window kept in memory", dropped);
        dropped
    }

    /// Drop from memory the whole commit log of a store that keeps it in
    /// memory alone, with no write-ahead log behind it, for a history purge
    /// ([`Store::request_history_purge`]). Returns the entries dropped; a
    /// store with a log file drops none here.
    ///
    /// Such a log has no file for the purge to rewrite
    /// ([`Store::purge_log_history`] answers `Ok(None)`), and no checkpoint
    /// cuts it, so the change feed's window kept in it (`--keep-full-log`,
    /// `--cdc-retain N`) still held what the purge was to drop — a shredded
    /// realm's records, their row keys in the clear, a dropped namespace's
    /// and a shredded column's — for as long as the window kept them, and
    /// [`Store::log_tail`] served them (ledger L-1582). Memory is no
    /// recovery source for such a log, so the purge's pass lets the window
    /// go with what it held, as a checkpointed log's pass lets go of the
    /// window below its checkpoint ([`Store::release_log_kept_at_checkpoint`]),
    /// and it is kept again from there on. A change-feed position of a
    /// tenant whose records went is refused as released; one of a tenant
    /// that had none there is not.
    pub fn release_log_with_no_file(&self) -> u64 {
        let mut lg = self.log_mut();
        if lg.log.has_sink() {
            return 0;
        }
        let len = lg.log.len();
        let dropped = lg.log.truncate_below(len);
        drop(lg);
        self.note_log_released();
        counted!("store.log entries a purge took from a log with no file", dropped);
        dropped
    }

    /// PURGE the commit log this store holds in memory alone of what the
    /// store no longer holds (ledger L-1712): a paged store's change-feed
    /// window below its checkpoint (`--keep-full-log`, `--cdc-retain` on a
    /// paged server), or the whole log of a store with no file. Run by a
    /// history purge's pass after its compaction, as a data directory's
    /// file is rewritten after its ([`Store::purge_log_history`]). It drops
    /// what the purge targets, and nothing else: every record of a shredded
    /// realm and of a dropped namespace, and, of the graphs the purges asked
    /// name ([`Store::request_history_purge_of`]; every graph, for one that
    /// names none), each version the compaction retired — a shredded column's
    /// values, an `ENCRYPT`'s old plaintext, a reseal's old generations among
    /// them. Every other graph's records stay, those of versions its
    /// compaction retired included, as the window held them before.
    ///
    /// The pass let the whole window go
    /// ([`Store::release_log_kept_at_checkpoint`],
    /// [`Store::release_log_with_no_file`], which stay its fallback when the
    /// compaction did not run): what it was to drop went with it, and so did
    /// every other tenant's windowed history. Now the window is rewritten in
    /// memory ([`engram_log::WindowRewrite`]): what the purge does not take
    /// is kept, numbered and chained again up to the window's end, so the
    /// records from there on — those the file holds — keep their numbers. A
    /// graph that loses a node's or a relationship's record has its
    /// change-feed positions refused ([`Store::log_released_after`]) up to
    /// the compaction's watermark, as a data directory's purge refuses them
    /// below its history floor: past a version the purge took, the feed could
    /// not tell the change that superseded it from a creation. A graph that
    /// loses none, or only records no feed reads, keeps its window.
    ///
    /// # Concurrency
    ///
    /// The window is copied out a part at a time under the log latch and
    /// judged against the store with no latch held, as a data directory's
    /// rewrite reads its file back with none; the kept records are numbered
    /// and chained again, and each tenant's index worked out, with none held
    /// either. The latch is taken once more to move the kept records into
    /// place: one pass over the window's records, and one shift of those
    /// after it ([`engram_log::CommitLog::install_window_rewrite`]). A release
    /// of the window's oldest records meanwhile takes them as it would have;
    /// a rewrite of the log meanwhile gives this one up. No compaction runs
    /// while it does, as none runs under a data directory's rewrite. Readers
    /// that walk the log by sequence across latch holds read
    /// [`Store::log_generation`] before and after, as they do across a data
    /// directory's rewrite.
    ///
    /// Returns the records dropped.
    pub fn purge_log_window(&self) -> u64 {
        let _one = self
            .inner
            .compacting
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match self.rewrite_log_window() {
            Some(installed) => {
                counted!("store.log records a purge took from the window in memory", installed.dropped);
                counted!("store.log records a purge kept in the window in memory", installed.kept);
                // What it dropped is let go of here, with no latch held.
                installed.dropped
            }
            // A rewrite of the log under it, or a window it was not offered
            // whole: the window goes whole, as the pass let it go before,
            // and is kept again from here on. What the purge drops never
            // stays in memory past its pass.
            None => {
                counted!("store.window purges given up: the window let go whole");
                self.release_log_kept_at_checkpoint() + self.release_log_with_no_file()
            }
        }
    }

    /// [`Store::purge_log_window`]'s rewrite: what it kept and dropped, or
    /// `None` when it gave up, every latch let go.
    fn rewrite_log_window(&self) -> Option<engram_log::WindowInstalled> {
        use std::sync::atomic::Ordering;
        let (mut rw, generation) = {
            let lg = self.log_mut();
            // Every allocated commit published first, so a record whose
            // version is still on its way to the tail is never taken for one
            // the store dropped.
            self.wait_for_allocated_to_publish();
            match lg.log.begin_window_rewrite() {
                Some(rw) => (rw, self.log_generation()),
                None => return Some(engram_log::WindowInstalled::default()),
            }
        };
        let dropped = self.rows_dropped();
        let scope = self.purge_scope();
        // Every version a compaction retired lay below its watermark, and the
        // version that superseded it at or below it: no compaction runs while
        // this does, so none retired one above this.
        let floor = self.view_floor();
        while rw.next_due() < rw.upto() {
            let chunk: Vec<Entry> = {
                let lg = self.log_mut();
                if self.log_generation() != generation {
                    return None;
                }
                rw.released_to(lg.log.first_seq());
                let from = rw.next_due();
                lg.log.range(from, from.saturating_add(WINDOW_PURGE_PART).min(rw.upto())).to_vec()
            };
            for e in &chunk {
                let (keep, noted_at) = self.window_keeps(e, &dropped, &scope, floor);
                rw.offer(e, keep, noted_at).ok()?;
            }
        }
        rw.finish().ok()?;
        // Judged, numbered and chained with no latch held: from here to
        // "installed" is how long a writer could wait on the install.
        self.phase("log window rewrite judged");
        let installed = {
            let mut lg = self.log_mut();
            if self.log_generation() != generation {
                return None;
            }
            let installed = lg.log.install_window_rewrite(rw).ok()?;
            if installed.dropped > 0 {
                self.inner.log_generation.fetch_add(1, Ordering::AcqRel);
            }
            installed
        };
        self.phase("log window rewrite installed");
        Some(installed)
    }

    /// Whether a window purge keeps logged record `e`
    /// ([`Store::purge_log_window`]), and, dropped, where its tenant's
    /// purge is noted. Never a beacon, nor a record of a shredded realm or
    /// a dropped namespace. A record of a tenant the purge names (`scope`)
    /// is kept when the store holds the version it wrote, as a data
    /// directory's rewrite keeps one ([`Store::holds_logged`]); one of any
    /// other tenant is kept whatever its compaction retired, since the purge
    /// targets none of its history and the window held it before.
    ///
    /// A node's or a relationship's record that goes — a version a newer one
    /// superseded, retired by a compaction whose watermark `floor` is at or
    /// above that newer one — is noted purged at `floor`: the feed could
    /// no longer read the newer change's before-image, so read again, the
    /// commit would describe its changes differently — an update as a
    /// creation, a write of the same value again as a change — and number
    /// their `seq` differently. Ids count records, and do not move. A
    /// position before `floor`, or inside its commit,
    /// is refused ([`Store::log_purged_after`]), as a data directory's purge
    /// refuses one below its history floor. A dropped realm's or namespace's
    /// record is noted at its own commit.
    fn window_keeps(&self, e: &Entry, dropped: &DroppedRows, scope: &PurgeScope, floor: u64) -> (bool, Option<u64>) {
        let h = &e.header;
        if engram_log::is_beacon(h) {
            return (false, None);
        }
        let gone = dropped.realms.contains(&h.realm) || dropped.namespaces.contains(&(h.realm, h.namespace));
        let keep = !gone && (!scope.takes(h.realm, h.namespace) || self.holds_logged(e, dropped));
        let noted_at = (!keep && read_by_a_change_feed(h)).then(|| if gone { h.commit_ts } else { h.commit_ts.max(floor) });
        (keep, noted_at)
    }

    /// Whether this store's commit log has a durable sink (a WAL).
    pub fn has_wal(&self) -> bool {
        self.log_mut().log.has_sink()
    }

    /// PURGE a data directory's log of what its store no longer holds
    /// (remediation plan L10): rewrite the write-ahead log of a store with a
    /// log and no paged directory — its whole history, which no checkpoint
    /// ever cuts — keeping only the records of the versions the store still
    /// holds, and none of a shredded realm or a dropped namespace. Run after
    /// the compaction a history purge asks for ([`Store::compact_all`]): a
    /// shred's rows, a shredded column's values, its blind rows and every
    /// version the compaction retired then leave the file as they left
    /// memory, and a restart rebuilds the store the purge left.
    ///
    /// # What it keeps
    ///
    /// A record is kept when the store holds the version it wrote — its key
    /// at its commit timestamp, a tombstone included — and its realm and
    /// namespace are not dropped. A kept record keeps its payload byte for
    /// byte, so a value sealed at rest stays sealed under the key it was
    /// sealed with; the records are numbered and chained again
    /// ([`engram_log::LogRewrite`]), so the log's head is a new one. What the
    /// compaction retired lay below its watermark, so the rewritten header
    /// says that watermark as the log's HISTORY FLOOR, and a point-in-time
    /// view beneath it is refused after a restart as it is before one
    /// ([`Store::as_of`]).
    ///
    /// # Concurrency
    ///
    /// Two phases, so writers wait only for the second. The bulk — every
    /// record in the file when the purge begins — is read back from it,
    /// sorted and written to the successor with no latch held, and checked
    /// against this store's own chain: a file that is not the log this store
    /// replayed and appended to is refused, never laundered under new
    /// beacons. Then, under the group-commit mutex and the log latch, in the
    /// order a checkpoint takes them, the records appended meanwhile are
    /// sorted from memory and the successor is put in place, with the group
    /// commit's fsync handle and its watermark: everything the successor
    /// holds is synced, and the numbering is new, so the watermark is set to
    /// it — a write after the purge is never taken for one already covered.
    /// Before each phase sorts, every allocated commit is published, so a
    /// record whose version is still on its way to the tail is never taken
    /// for one the store dropped. A reader that walks the log by sequence
    /// across latch holds asks [`Store::log_generation`] before and after.
    ///
    /// No compaction runs while it does: the floor its header says is the
    /// store's when it begins, and keep or drop is decided against the store
    /// as it goes, so a version a compaction retired meanwhile would leave
    /// the log beneath no floor that says so (the lane review of NEW-8+L10).
    /// A compaction asked meanwhile — another thread's — waits for it.
    ///
    /// `Ok(None)` for a store with no log, a log that holds nothing to drop
    /// (left byte for byte as it was), or one whose records were released
    /// from memory meanwhile, which a later purge reaches — so the purge is
    /// asked again ([`Store::request_history_purge_again`], stamped at the
    /// current take, which keeps the record at this pass's end); otherwise
    /// how many records were kept and dropped. A failure leaves the log as it was,
    /// unless it came after the successor's rename: the log is then latched
    /// failed, as after any failed write.
    pub fn purge_log_history(&self) -> std::io::Result<Option<LogPurge>> {
        use std::sync::atomic::Ordering;
        let _one = self
            .inner
            .compacting
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Under the latch, briefly: every record appended so far published
        // and in the file, and the head the file must reproduce.
        let (upto, head, path, mut rw) = {
            let mut lg = self.log_mut();
            let Some(path) = lg.log.sink_path().map(std::path::Path::to_path_buf) else {
                return Ok(None);
            };
            // A paged store's log is checkpointed behind its spills, whose
            // boundaries are log sequences a renumbering would move: it is
            // purged by its checkpoint and compaction, never rewritten —
            // from its open, before any segment is spilled, as after.
            if self.inner.paged.load(Ordering::Acquire) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "a paged store's log is purged by its checkpoint, not rewritten",
                ));
            }
            self.wait_for_allocated_to_publish();
            lg.log.flush_sink()?;
            let rw = lg.log.begin_rewrite(self.view_floor())?;
            (lg.log.len(), lg.log.head(), path, rw)
        };
        self.phase("log rewrite begun");
        let dropped = self.rows_dropped();
        let read = engram_log::Wal::read_records(&path, upto, &mut |e| {
            let keep = self.holds_logged(&e, &dropped);
            rw.offer(&e, keep)
        });
        let refused = match read {
            Ok(h) if h == head => None,
            Ok(_) => Some("its chain does not end where this store's log does: it is not the log this store wrote".to_string()),
            // Reading the log, or writing its successor: no verdict on the file.
            Err(engram_log::WalError::Io(e)) => {
                rw.abandon();
                return Err(e);
            }
            Err(e) => Some(e.to_string()),
        };
        if let Some(why) = refused {
            rw.abandon();
            counted!("store.log rewrites refused: the file is not the store's log");
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("the write-ahead log {} was not rewritten: {why}", path.display()),
            ));
        }
        if let Err(e) = rw.sync() {
            rw.abandon();
            return Err(e);
        }
        // The bulk is written and synced, and no latch is held: the second
        // phase, which writers wait for, begins at the group mutex below.
        self.phase("log rewrite's bulk synced");
        // The records appended meanwhile, and the swap.
        let mut g = self.inner.group.lock().unwrap_or_else(|e| e.into_inner());
        let mut lg = self.log_mut();
        self.wait_for_allocated_to_publish();
        if lg.log.first_seq() > upto {
            drop(lg);
            drop(g);
            rw.abandon();
            counted!("store.log rewrites given up: its records were released meanwhile");
            // The log still holds what the purge was to drop: owed still.
            self.request_history_purge_again();
            return Ok(None);
        }
        let meanwhile = lg.log.tail(upto);
        counted!("store.log records a rewrite took from memory", meanwhile.len() as u64);
        let offered = meanwhile
            .iter()
            .try_for_each(|e| rw.offer(e, self.holds_logged(e, &dropped)));
        if let Err(e) = offered {
            rw.abandon();
            return Err(e);
        }
        if rw.dropped() == 0 {
            rw.abandon();
            counted!("store.log rewrites given up: nothing to drop");
            return Ok(None);
        }
        let (kept, gone) = (rw.kept(), rw.dropped());
        let len = lg.log.install_rewrite(rw)?;
        if let Some(handle) = lg.log.take_sync_handoff() {
            g.file = Some(handle);
        }
        g.synced_seq = len;
        self.inner.durable_seq.store(len, Ordering::Release);
        self.inner.log_generation.fetch_add(1, Ordering::AcqRel);
        drop(lg);
        drop(g);
        // Both latches let go: from the bulk's sync to here is how long a
        // writer could wait on the second phase (`purgecost`, engram-bench).
        self.phase("log rewrite installed");
        counted!("store.log rewrites installed");
        counted!("store.log records a rewrite dropped", gone);
        Ok(Some(LogPurge { kept, dropped: gone }))
    }

    /// How many times this store's log was rewritten without purged records
    /// ([`Store::purge_log_history`]). A rewrite numbers the records again,
    /// so a reader that walks the log by sequence across more than one
    /// latch hold — a change-feed query — reads this before and after, and
    /// reads again when it moved.
    pub fn log_generation(&self) -> u64 {
        self.inner
            .log_generation
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// The commit timestamp at and below which this store's log is not its
    /// whole history: zero but for a data directory's log a history purge
    /// rewrote ([`Store::purge_log_history`]), which keeps there only the
    /// versions a compaction left — the newest of each key, no superseded
    /// one. Above it the log holds every change. A change feed answers no
    /// position at or below it.
    pub fn log_history_floor(&self) -> u64 {
        self.log_mut().log.history_floor()
    }

    /// Whether a purge's rewrite keeps logged record `e`
    /// ([`Store::purge_log_history`]): a row whose realm and namespace are
    /// not dropped, and whose version — its key at its commit timestamp —
    /// the store still holds. A beacon is the rewrite's own to write again;
    /// a record whose payload does not decode is kept, as nothing here can
    /// say what it was.
    fn holds_logged(&self, e: &Entry, dropped: &DroppedRows) -> bool {
        let h = &e.header;
        if engram_log::is_beacon(h) {
            return false;
        }
        if dropped.realms.contains(&h.realm) || dropped.namespaces.contains(&(h.realm, h.namespace)) {
            return false;
        }
        let Some((body, _, _)) = Self::decode_log_payload(&e.payload) else {
            return true;
        };
        let prefix = KeyPrefix {
            realm: h.realm,
            namespace: h.namespace,
            kind: h.kind,
            partition: h.partition,
        };
        self.holds_version(&Self::logical_key(&prefix, body), h.commit_ts)
    }

    /// Whether the store holds `key`'s version written at exactly `ts` — a
    /// value or a tombstone — in its tail or a sealed segment. One key's
    /// versions are newest in the tail, then segment by segment, newest
    /// first, so the first place holding one at or below `ts` answers.
    fn holds_version(&self, key: &LogicalKey, ts: u64) -> bool {
        if let Some(v) = self.inner.tail.visible_at(key, ts) {
            return v.commit_ts == ts;
        }
        // What this read counts of the segments it asks goes to the totals
        // as it returns (the format probe counter, `Probe`).
        let _probes = ProbeFlush;
        let sealed = self.sealed();
        for s in sealed.segments.iter().rev() {
            if let Some(v) = s.get_at(key, ts) {
                return v.commit_ts == ts;
            }
        }
        false
    }

    /// [`Store::open_paged_dir`] with a WAL FRONTING THE TAIL — the durable
    /// paged open. The sealed segments come from `dir` as before; the WAL at
    /// `wal_path` (created if absent) holds every acknowledged write since
    /// the last checkpoint and is replayed into the tail, then attached so
    /// every later logged write is appended and `fsync`'d before it is
    /// acknowledged. Bigger-than-RAM AND durable, which the two open paths
    /// used to trade against each other: a paged store lost its unsealed
    /// tail on every crash, and a WAL-backed store had to hold its whole
    /// history resident.
    ///
    /// Replay is ANCHORED: a rotated WAL's records verify against the
    /// header's `(first_seq, prev_hash)`, and the commit log resumes its
    /// sequence there. A record whose commit timestamp is at or below the
    /// segments' newest is already in a segment (a crash landed between a
    /// spill and its checkpoint) and is appended to the log for the chain but
    /// not to the tail.
    pub fn open_paged_dir_with_wal(
        dir: &std::path::Path,
        cache_bytes: usize,
        wal_path: &std::path::Path,
    ) -> Result<(Store, std::sync::Arc<crate::paged::BlockCache>), OpenPagedWalError> {
        Self::open_paged_dir_with_wal_with(dir, cache_bytes, wal_path, None)
    }

    /// [`Store::open_paged_dir_with_wal`] for a store that seals at rest.
    pub fn open_paged_dir_with_wal_with(
        dir: &std::path::Path,
        cache_bytes: usize,
        wal_path: &std::path::Path,
        at_rest: Option<Arc<at_rest::AtRest>>,
    ) -> Result<(Store, std::sync::Arc<crate::paged::BlockCache>), OpenPagedWalError> {
        Self::open_paged_dir_with_wal_opts(dir, cache_bytes, wal_path, at_rest, PagedLogOpen::default())
    }

    /// [`Store::open_paged_dir_with_wal_with`], as `opts` says.
    ///
    /// The log is taken only when it stands on the point the segments were
    /// checkpointed at ([`engram_log::LogPoint`], ledger L-2188), checked
    /// before a record is replayed; otherwise the open is refused
    /// ([`OpenPagedWalError::LogNotTheSegments`]). A directory with no point
    /// — one written before points were recorded — takes its log as it is,
    /// and records one at once. A log that starts past the point, beside
    /// segments newer than the point names, was checkpointed by a build that
    /// recorded no points: taken, said, and the point recorded again.
    ///
    /// With `opts.accept_lost_log`, a log that does not stand on the point is
    /// set aside under a name of its own and replaced by an empty one
    /// anchored at the point: the segments alone are taken, every write
    /// committed after the point's is lost, and [`Store::lost_log`] says so.
    pub fn open_paged_dir_with_wal_opts(
        dir: &std::path::Path,
        cache_bytes: usize,
        wal_path: &std::path::Path,
        at_rest: Option<Arc<at_rest::AtRest>>,
        opts: PagedLogOpen,
    ) -> Result<(Store, std::sync::Arc<crate::paged::BlockCache>), OpenPagedWalError> {
        // Settled once the log is replayed, below: the clock its sidecars are
        // judged by is the one the replay leaves.
        let (store, cache) =
            Self::open_paged_dir_unsettled(dir, cache_bytes, at_rest).map_err(OpenPagedWalError::Paged)?;
        // The point the segments stand on (ledger L-2188), read before the
        // log is opened. Tagged as the release stamps are: under the beacon
        // key in a store that seals at rest, hashed in one that does not or
        // that is being opted in, whose point was hashed.
        let (read_mac, write_mac) = match store.inner.at_rest.as_deref() {
            None => (None, None),
            Some(ar) if ar.opting_in() => (None, ar.beacon_mac().ok()),
            Some(ar) => {
                let mac = ar.beacon_mac().map_err(|e| {
                    OpenPagedWalError::Point(format!("the store's beacon key, which its log point is MACed under: {e}"))
                })?;
                (Some(mac.clone()), Some(mac))
            }
        };
        let point =
            engram_log::LogPoint::read(dir, read_mac.as_ref()).map_err(|e| OpenPagedWalError::Point(e.to_string()))?;
        // A point with no log at all: the log is lost, whatever the point. A
        // store that never checkpointed has the genesis point, on which a new
        // empty log would stand. Refused before an open makes one.
        let missing = point.is_some() && !wal_path.exists();
        if let Some(p) = point.filter(|_| missing && !opts.accept_lost_log) {
            return Err(OpenPagedWalError::LogNotTheSegments(Box::new(LogMismatch {
                wal: wal_path.to_path_buf(),
                point: p,
                found: None,
                point_file: engram_log::log_point_path(dir),
                owner: Self::log_dir_owned_by(wal_path, dir),
            })));
        }
        let wal_was_there = wal_path.exists();
        let (mut anchor, mut entries, mut wal) =
            Wal::open_anchored(wal_path).map_err(|e| OpenPagedWalError::Wal(e.into()))?;
        // The replay is a pass over every realm the log names (remediation
        // plan M26, and its review's follow-up): their remote keys resolved
        // here, before the log's latch is taken, and nothing fetched in the
        // middle of it. The directory's opening let go of its own view when
        // it returned. Let go of before an opt-in rewrites the segments,
        // which is a pass of its own over every realm the files hold.
        let replay = key_view::install(key_view::every_realm_pass(store.inner.at_rest.as_deref(), realms_named(&entries)));
        match CommitLog::verify_entries_from(anchor, &entries) {
            engram_log::ChainVerify::Intact { .. } => {}
            engram_log::ChainVerify::Broken { seq } => {
                return Err(OpenPagedWalError::Wal(OpenWalError::Recover(
                    RecoverError::BrokenChain { seq },
                )));
            }
            engram_log::ChainVerify::SequenceGap { expected, found } => {
                return Err(OpenPagedWalError::Wal(OpenWalError::Recover(
                    RecoverError::SequenceGap { expected, found },
                )));
            }
        }
        // The point checked before a record is replayed.
        let on_disk_upto = store.segments_on_disk_upto();
        // Recorded again at once: none yet, a log taken past an earlier
        // build's checkpoint, or a hashed point under new keys.
        let mut record = match point {
            None => true,
            Some(_) => store.inner.at_rest.as_deref().is_some_and(at_rest::AtRest::opting_in),
        };
        // A log that does not stand on the point is refused, whatever it is:
        // one that starts past the point included, which a build that
        // records no point leaves after a rollback, and which another store's
        // log can look like too. That case's way forward is one deliberate
        // step the refusal names: the point file removed.
        if let Some(p) = point.filter(|p| missing || !p.stands_on(anchor, &entries)) {
            if opts.accept_lost_log {
                let records = entries.len() as u64;
                let found_first_seq = anchor.first_seq;
                // Set aside under a name of its own, never removed: a hard
                // link the replacement's rename leaves holding it.
                let set_aside = if wal_was_there && records > 0 {
                    let aside = (1u32..)
                        .map(|n| match n {
                            1 => wal_path.with_extension(format!("wal.set-aside-from-{found_first_seq}")),
                            n => wal_path.with_extension(format!("wal.set-aside-from-{found_first_seq}-{n}")),
                        })
                        .find(|p| !p.exists())
                        .expect("an unused name");
                    std::fs::hard_link(wal_path, &aside)
                        .map_err(|e| OpenPagedWalError::Wal(OpenWalError::Io(e)))?;
                    engram_log::sync_parent_dir(&aside).map_err(|e| OpenPagedWalError::Wal(OpenWalError::Io(e)))?;
                    Some(aside)
                } else {
                    None
                };
                drop(wal);
                {
                    let (_, _, mut w) =
                        Wal::open_anchored(wal_path).map_err(|e| OpenPagedWalError::Wal(e.into()))?;
                    w.rotate(p.anchor, &[]).map_err(|e| OpenPagedWalError::Wal(OpenWalError::Io(e)))?;
                }
                let reopened = Wal::open_anchored(wal_path).map_err(|e| OpenPagedWalError::Wal(e.into()))?;
                (anchor, entries, wal) = reopened;
                if anchor != p.anchor || !entries.is_empty() {
                    return Err(OpenPagedWalError::Wal(OpenWalError::Io(std::io::Error::other(
                        "the empty log put in place of a lost one does not stand on the segments' point",
                    ))));
                }
                let _ = store.inner.lost_log.set(LostLog {
                    point: p,
                    set_aside,
                    found_first_seq,
                    found_records: records,
                });
                counted!("store.paged open took the segments alone over a lost log (--accept-lost-log)");
                record = true;
            } else {
                return Err(OpenPagedWalError::LogNotTheSegments(Box::new(LogMismatch {
                    wal: wal_path.to_path_buf(),
                    point: p,
                    found: Some((anchor, entries.len() as u64)),
                    point_file: engram_log::log_point_path(dir),
                    owner: Self::log_dir_owned_by(wal_path, dir),
                })));
            }
        }
        if record {
            let now = engram_log::LogPoint {
                anchor,
                segments_upto: on_disk_upto,
            };
            now.write(dir, write_mac.as_ref())
                .map_err(|e| OpenPagedWalError::Wal(OpenWalError::Io(e)))?;
            *store.inner.log_point_written.lock().unwrap_or_else(|e| e.into_inner()) = anchor.first_seq;
        }
        let _ = store.inner.log_point_dir.set(dir.to_path_buf());
        let (clear_until, dropped) =
            Self::authenticate_log(store.inner.at_rest.as_deref(), anchor, &mut entries, &mut wal)
                .map_err(OpenPagedWalError::Wal)?;
        store
            .inner
            .unbeaconed_dropped
            .store(dropped, std::sync::atomic::Ordering::Relaxed);
        if store.inner.at_rest.is_some() {
            store
                .inner
                .log_in_the_clear
                .store(Self::values_in_the_clear(&entries, clear_until), std::sync::atomic::Ordering::Relaxed);
        }
        // A purge asked before a stop, and not finished, is asked again.
        store.adopt_history_purge_record(wal_path);
        let sealed_upto = store
            .sealed()
            .segments
            .iter()
            .map(|s| s.max_commit_ts())
            .max()
            .unwrap_or(0);
        let mut replayed = 0usize;
        let mut skipped = 0usize;
        // Whose records lie below the file's first record, as the checkpoint
        // that anchored it wrote beside it (ledger L-1713): MACed under the
        // beacon key in a store that seals at rest, hashed in one that does
        // not. A store being opted in reads none: its stamps were hashed, and
        // a hash is not trusted under keys. None read, every record below the
        // anchor counts every tenant's, as before.
        let stamps = match store.inner.at_rest.as_deref() {
            None => engram_log::ReleaseStamps::read(wal_path, anchor, None),
            Some(ar) if !ar.opting_in() => {
                ar.beacon_mac().ok().and_then(|mac| engram_log::ReleaseStamps::read(wal_path, anchor, Some(&mac)))
            }
            Some(_) => None,
        };
        {
            let mut lg = store.log_mut();
            lg.log.seed_anchor_released(anchor, stamps);
            let mut newest = 0u64;
            // One opener for the replay: the ring is asked once per key.
            let mut opener = store.inner.at_rest.as_deref().map(at_rest::AtRest::opener);
            for (i, e) in entries.iter().enumerate() {
                // A beacon is part of the chain and no row: kept in the log,
                // never replayed into the tail.
                if engram_log::is_beacon(&e.header) {
                    lg.log.append(e.header, e.payload.clone());
                    continue;
                }
                let (body, value, at_rest) =
                    Self::decode_log_payload(&e.payload).ok_or(OpenPagedWalError::Wal(
                        OpenWalError::Recover(RecoverError::MalformedPayload { seq: e.seq }),
                    ))?;
                let prefix = KeyPrefix {
                    realm: e.header.realm,
                    namespace: e.header.namespace,
                    kind: e.header.kind,
                    partition: e.header.partition,
                };
                let key = Self::logical_key(&prefix, body);
                let ts = e.header.commit_ts;
                // The chain continues through every record, replayed or not.
                lg.log.append(e.header, e.payload.clone());
                if ts <= sealed_upto && sealed_upto > 0 {
                    skipped += 1;
                    continue;
                }
                store.advance_ts_to(
                    Self::past_commit_of(e).map_err(|r| OpenPagedWalError::Wal(OpenWalError::Recover(r)))?,
                );
                let version = store
                    .replayed(&prefix, &key, e, value, at_rest, false, i < clear_until, true, &mut opener)
                    .map_err(|r| OpenPagedWalError::Wal(OpenWalError::Recover(r)))?;
                store.inner.tail.insert_ordered(key, version);
                store.tail_added();
                newest = newest.max(ts);
                replayed += 1;
            }
            if newest > 0 {
                store.advance_visible_to(newest);
            }
            lg.log.attach_sink(wal);
            store
                .start_beacons(&mut lg)
                .map_err(|e| OpenPagedWalError::Wal(OpenWalError::Recover(e)))?;
            let handle = lg.log.sync_handle();
            if let Some(handle) = handle {
                let file = handle.map_err(|e| OpenPagedWalError::Wal(OpenWalError::Io(e)))?;
                store
                    .inner
                    .group
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .file = Some(file);
            }
        }
        if replayed > 0 {
            counted!("store.paged open replayed the WAL into the tail");
        }
        store
            .inner
            .replayed_at_open
            .store(replayed as u64, std::sync::atomic::Ordering::Relaxed);
        if skipped > 0 {
            counted!("store.paged open skipped WAL records a segment already holds");
        }
        drop(replay);
        // A file that does not record where its merge ended put the clock
        // past any commit that merge could have purged (ledger L-1948), and
        // what was just replayed may be below it. A full compaction's output
        // says it covers every commit up to that floor
        // (`compact_paged_merging`), and the next open skips every log record
        // at or below what the segments cover: left in the tail, which no
        // merge reads, those commits would be lost to the first full
        // compaction that no spill and checkpoint followed — the opt-in's
        // rewrite below, or a caller's compaction before its first seal.
        // Sealed here, before either can run, they are in every full
        // compaction's inputs, and the tail holds only commits above the
        // floor, where the clock now hands them out.
        if replayed > 0
            && store
                .inner
                .unrecorded_merge_floor
                .load(std::sync::atomic::Ordering::Acquire)
                > 0
        {
            store.seal();
            counted!("store.paged open sealed what it replayed below a moved clock");
        }
        // The clock the replay left, before anything is committed: what the
        // range-index sidecars the open loaded are judged by (ledger L-2225).
        // Only here, the log replayed whole, is the directory recorded for the
        // removal of the files stamped above it.
        store.settle_index_sidecars_at_open(dir, true);
        // An opt-in rewrites every segment file written without the keys
        // before the store serves, after the log's adoption is durable: the
        // next open admits no unkeyed file (remediation plan M20).
        if store.inner.at_rest.as_ref().is_some_and(|a| a.opting_in()) {
            store.rewrite_unkeyed_segments(dir, &cache).map_err(OpenPagedWalError::Paged)?;
        }
        Ok((store, cache))
    }

    /// Check a sealed store's log, `entries` as its file holds them from
    /// `anchor`, against its keyed beacons (remediation plan NEW-4), before a
    /// record of it is replayed; and say up to which record a value in the
    /// clear is admitted — those an opt-in adopted (M20).
    ///
    /// - A beacon that does not authenticate refuses the open, by name: a
    ///   record before it was changed by a writer without the keys.
    /// - Records after the last beacon are ones no sync covered — a sync
    ///   appends its beacon before it makes anything durable — so none was
    ///   acknowledged: they are dropped, and the file is cut after the last
    ///   beacon, as a torn tail is. Counted, and said by
    ///   [`Store::unbeaconed_records_dropped`]. A whole history no beacon
    ///   covers at all is refused instead ([`RecoverError::Unbeaconed`]).
    /// - At the open that opts a directory in, everything it holds is
    ///   adopted, and [`Store::start_beacons`] closes it off with an adoption
    ///   beacon. A plaintext store's log holds no beacon: one there under
    ///   these keys is an earlier opt-in's, a crash having interrupted it
    ///   after its adoption beacon, and one that does not authenticate under
    ///   them refuses the open, by name. No record the opt-in adopts in the
    ///   clear — one before the first adoption beacon, or with none, any —
    ///   and none no beacon covers may hold a value sealed at rest (the
    ///   follow-up L-1308): only records an earlier opt-in's beacons cover
    ///   were sealed by this store.
    ///
    /// A store that does not seal checks nothing and admits everything.
    ///
    /// Returns how many records, from the first, may hold a value in the
    /// clear, and how many were dropped.
    fn authenticate_log(
        at_rest: Option<&at_rest::AtRest>,
        anchor: engram_log::WalAnchor,
        entries: &mut Vec<Entry>,
        wal: &mut Wal,
    ) -> Result<(usize, u64), OpenWalError> {
        let Some(ar) = at_rest.filter(|ar| !ar.opting_in()) else {
            // An opt-in adopts in the clear what it finds before the first
            // adoption beacon — all of it, with none — and none of that may
            // hold a value sealed at rest. Between that beacon and the last
            // that authenticates, what is sealed was sealed by this store.
            // Every beacon is checked under the keys first: a beacon's header
            // alone once ended the check, so a writer without the keys who
            // put one first had every sealed record after it adopted (the
            // review of the follow-up L-1308).
            if let Some(ar) = at_rest {
                let walk = Self::walk_beacons(anchor, entries, ar).map_err(OpenWalError::Recover)?;
                let adopted = if walk.first_adopted > 0 { walk.first_adopted } else { entries.len() };
                let unproven = entries.iter().enumerate().find(|(i, e)| {
                    (*i < adopted || *i >= walk.covered)
                        && Self::decode_log_payload(&e.payload).is_some_and(|(_, _, sealed)| sealed)
                });
                if let Some((_, e)) = unproven {
                    counted!("store.opt-ins refused: a value sealed at rest in what they would adopt");
                    return Err(OpenWalError::Recover(RecoverError::SealedAtOptIn { seq: e.seq }));
                }
            }
            return Ok((entries.len(), 0));
        };
        let walk = Self::walk_beacons(anchor, entries, ar).map_err(OpenWalError::Recover)?;
        // A log from its first record that no beacon covers at all is not a
        // batch a crash cut short behind a sync: every log this build writes
        // begins with a beacon (`start_beacons`), so this one predates
        // beacons, or a writer without the keys wrote it. Its whole history
        // is refused, by name, rather than dropped. (A rotated log is another matter: a
        // checkpoint can keep only records not yet synced, and those, cut
        // short by a crash, were never acknowledged.)
        if anchor.first_seq == 0 && walk.covered == 0 && !entries.is_empty() {
            counted!("store.sealed logs holding no beacon refused");
            return Err(OpenWalError::Recover(RecoverError::Unbeaconed {
                records: entries.len() as u64,
            }));
        }
        let mut dropped = 0;
        if walk.covered < entries.len() {
            dropped = (entries.len() - walk.covered) as u64;
            wal.keep_first(entries, walk.covered).map_err(OpenWalError::Io)?;
            entries.truncate(walk.covered);
            counted!("store.log records no beacon covered were dropped", dropped);
        }
        Ok((walk.adopted, dropped))
    }

    /// The beacons among `entries`, a run from `anchor` whose chain is
    /// verified here first (ledger L-2045), checked under `ar`'s integrity
    /// key.
    fn walk_beacons(
        anchor: engram_log::WalAnchor,
        entries: &[Entry],
        ar: &at_rest::AtRest,
    ) -> Result<engram_log::BeaconWalk, RecoverError> {
        let run = engram_log::VerifiedRun::verify(anchor, entries).map_err(|fault| match fault {
            engram_log::ChainFault::Broken { seq } => RecoverError::BrokenChain { seq },
            engram_log::ChainFault::SequenceGap { expected, found } => RecoverError::SequenceGap { expected, found },
        })?;
        let mac = ar.beacon_mac().map_err(RecoverError::Integrity)?;
        engram_log::walk_beacons(&run, &*mac).map_err(|f| {
            counted!("store.log beacons that did not authenticate");
            RecoverError::ForgedBeacon { seq: f.seq }
        })
    }

    /// Have a sealed store's log write keyed beacons from here on, now that
    /// its sink is attached; at an opt-in, first close off what the log holds
    /// with an adoption beacon, made durable before the open returns — the
    /// directory's marker is written after it (remediation plan M20, NEW-4).
    ///
    /// A log empty from its first record is begun with a beacon over its
    /// empty chain, made durable the same way. Without it, a crash in the
    /// store's first batch — whose bytes can reach the file before any sync:
    /// the sink writes a record larger than its buffer straight through —
    /// would leave records from the first and no beacon, which
    /// [`Store::authenticate_log`] refuses as a log from before beacons, at
    /// every later boot. With it, every log this build writes holds a beacon
    /// from its start, so an unbeaconed tail is always a batch no sync
    /// covered, dropped as any is.
    fn start_beacons(&self, lg: &mut LogState) -> Result<(), RecoverError> {
        let Some(ar) = self.inner.at_rest.as_deref() else {
            return Ok(());
        };
        if !lg.log.has_sink() {
            return Ok(());
        }
        lg.log.set_beacons(ar.beacon_mac().map_err(RecoverError::Integrity)?);
        let (kind, what) = if ar.opting_in() {
            (engram_log::BeaconKind::Adoption, "the adoption beacon")
        } else if lg.log.is_empty() {
            (engram_log::BeaconKind::Batch, "the beacon that begins the log")
        } else {
            return Ok(());
        };
        lg.log
            .try_append_beacon(kind)
            .and_then(|_| lg.log.sync_now())
            .map_err(|e| RecoverError::Integrity(AtRestError::Unavailable(format!("{what}: {e}"))))?;
        if ar.opting_in() {
            counted!("store.opt-ins adopted what the directory held");
        }
        Ok(())
    }

    /// How many records the open of this store's log dropped because no
    /// beacon covered them (remediation plan NEW-4): written after the last
    /// sync, so never acknowledged — a crash mid-batch leaves some, and so
    /// does a writer without the keys who appended to the file. Zero for a
    /// store that does not seal.
    pub fn unbeaconed_records_dropped(&self) -> u64 {
        self.inner
            .unbeaconed_dropped
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// How many records of its log the open of a paged directory replayed
    /// into the store ([`Store::open_paged_dir_with_wal`]): those no segment
    /// held, which a boot reports as replayed. The tail's count
    /// ([`Store::tail_versions`]) says so only while nothing has sealed
    /// them, and an open that moved the clock past a file that does not
    /// record its merge's newest commit seals them before it returns (ledger
    /// L-1948). Zero for any other open.
    pub fn records_replayed_at_open(&self) -> u64 {
        self.inner
            .replayed_at_open
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// How many records this store's log held, as it was opened, with a
    /// value in the clear that the store seals (ledger L-798): records from
    /// before its directory was switched to encryption at rest, which the
    /// open that opted it in adopted ([`at_rest::AtRest::set_opting_in`]) —
    /// at that open, everything the log held. A sealed store seals what it
    /// writes, so no other record holds one. They stay in the file until a
    /// rewrite drops them: a paged store's checkpoint behind its next spill,
    /// or a purge's rewrite of a store with no paged directory, which drops
    /// only superseded versions — such a log is never checkpointed, so the
    /// rest stay for good. Zero for a store that does not seal, whose every
    /// value is in the clear.
    pub fn log_records_in_the_clear(&self) -> u64 {
        self.inner
            .log_in_the_clear
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// How many of `entries` hold a value in the clear among the first
    /// `clear_until`, the records an opt-in adopted
    /// ([`Store::authenticate_log`]): each that the replay admits in the
    /// clear only because it was adopted ([`Store::replayed`]) — a written
    /// value, not sealed at rest, of a kind whose values the store seals.
    fn values_in_the_clear(entries: &[Entry], clear_until: usize) -> u64 {
        entries
            .iter()
            .take(clear_until)
            .filter(|e| !engram_log::is_beacon(&e.header) && e.header.op != Op::Delete)
            .filter(|e| e.header.kind.at_rest_class() == engram_key::AtRestClass::SealedByTheStore)
            .filter(|e| Self::decode_log_payload(&e.payload).is_some_and(|(_, value, sealed)| !sealed && !value.is_empty()))
            .count() as u64
    }

    /// Open a store whose sealed segments are read PAGED from the `seg-<seq>.seg`
    /// files in `dir` (as [`Store::into_paged`] writes them) — the durable open
    /// path. Unlike `into_paged`, this **never loads the graph resident**: each
    /// segment's open `pread`s only its footer + index anchors, and block bytes
    /// fault in on demand through the shared cache. So opening a graph larger
    /// than RAM costs only the anchors + the cache budget — the bigger-than-RAM
    /// property. The store starts with an EMPTY tail (all data is in the sealed
    /// segments); a caller may resume writes on top, and `next_segment_seq`
    /// continues past the highest seq on disk.
    pub fn open_paged_dir(
        dir: &std::path::Path,
        cache_bytes: usize,
    ) -> std::io::Result<(Store, std::sync::Arc<crate::paged::BlockCache>)> {
        Self::open_paged_dir_with(dir, cache_bytes, None)
    }

    /// [`Store::open_paged_dir`] for a store that seals at rest: its segment
    /// files are opened with these keys as their blocks are read.
    pub fn open_paged_dir_with(
        dir: &std::path::Path,
        cache_bytes: usize,
        at_rest: Option<Arc<at_rest::AtRest>>,
    ) -> std::io::Result<(Store, std::sync::Arc<crate::paged::BlockCache>)> {
        let (store, cache) = Self::open_paged_dir_unsettled(dir, cache_bytes, at_rest)?;
        store.settle_index_sidecars_at_open(dir, false);
        Ok((store, cache))
    }

    /// The clock this store's open of its directory left it at, once its log
    /// was replayed and before anything was committed ([`Store::now_ts`]
    /// then); `None` for a store opened from no directory (ledger L-2225).
    /// What a range index persisted in an earlier life of the store is held
    /// to at its stamp, as a derived sidecar is held to the clock its store
    /// opened at: one stamped above it describes commits this directory no
    /// longer holds, and each commit this process stamps at or below it is
    /// one it never met.
    #[must_use]
    pub fn clock_at_open(&self) -> Option<u64> {
        match self.inner.clock_at_open.load(std::sync::atomic::Ordering::Acquire) {
            u64::MAX => None,
            clock => Some(clock),
        }
    }

    /// Record the clock the open of `dir` leaves this store at
    /// ([`Store::clock_at_open`]), and count the range-index sidecars the
    /// open loaded that record their set's parts and are stamped above it
    /// (ledger L-2225). Run before anything is committed. With `replayed`,
    /// the open's log replayed whole, `dir` is recorded as the directory
    /// [`Store::remove_index_files_ahead_of_its_clock`] removes them from;
    /// an open without a log removes nothing.
    fn settle_index_sidecars_at_open(&self, dir: &std::path::Path, replayed: bool) {
        let clock = self.now_ts();
        self.inner.clock_at_open.store(clock, std::sync::atomic::Ordering::Release);
        let loaded = self.inner.persisted_indexes.load();
        let (mut ahead, mut by) = (0u32, 0u64);
        for (idx, _, parts) in loaded.values() {
            if parts.is_some() && idx.as_of() > clock {
                ahead += 1;
                by = by.max(idx.as_of() - clock);
            }
        }
        if ahead > 0 {
            let mut said = self.inner.index_sidecars_at_open.lock().unwrap_or_else(|e| e.into_inner());
            said.ahead_of_the_store = ahead;
            said.ahead_by = by;
        }
        if replayed {
            *self.inner.replayed_dir.lock().unwrap_or_else(|e| e.into_inner()) = Some(dir.to_path_buf());
        }
    }

    /// Remove from the directory this store's open loaded them from each
    /// range-index sidecar that records its set's parts and is stamped above
    /// the clock the open's replay of its log left ([`Store::clock_at_open`],
    /// ledger L-2225), keeping its index in memory; how many it removed.
    /// The server's writable open, and a library's, call it once the open
    /// has returned and before they commit anything. An open without a log
    /// — a tool's, a check's — records no directory, and this removes
    /// nothing: those files are refused at their adoption alone.
    ///
    /// A file that records its parts is adopted, once its graph has left its
    /// set, over what is above its stamp outside the segments it names. This
    /// process stamps commits at or below the stamp, and seals them in
    /// segments the file does not name: left in place, a later start whose
    /// clock had passed the stamp would adopt it over those commits unread.
    /// Its index stays in memory for this process, whose adoptions refuse it
    /// over a set its graph has left, the store being behind its stamp; the
    /// next persist of its slot writes the file again, stamped at or above
    /// every commit it holds.
    ///
    /// Only a file under the exact name the store writes for that index, in
    /// that directory, a regular file carrying the magic of a file that
    /// records its parts, is removed; each is counted, and the removal is
    /// logged with how many and how far the furthest was stamped above the
    /// clock. One that cannot be removed is logged as an error.
    pub fn remove_index_files_ahead_of_its_clock(&self) -> u32 {
        let Some(dir) = self.inner.replayed_dir.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return 0;
        };
        let Some(clock) = self.clock_at_open() else {
            return 0;
        };
        let loaded = self.inner.persisted_indexes.load();
        let (mut removed, mut by) = (0u32, 0u64);
        for ((realm, ns, token, scope), (idx, _, parts)) in loaded.iter() {
            if parts.is_none() || idx.as_of() <= clock {
                continue;
            }
            let (name, named) = if *scope == PARTITION_WIDE {
                let name = index_sidecar_name(*realm, *ns, *token);
                let named = parse_index_sidecar_name(&name) == SidecarName::Coordinate(*realm, *ns, *token);
                (name, named)
            } else {
                let name = scoped_index_sidecar_name(*realm, *ns, *scope, *token);
                let named = parse_index_sidecar_name(&name) == SidecarName::Scoped(*realm, *ns, *token, *scope);
                (name, named)
            };
            let path = dir.join(&name);
            let regular = std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file());
            let magic = || {
                use std::io::Read as _;
                let mut head = [0u8; 8];
                std::fs::File::open(&path)
                    .and_then(|mut f| f.read_exact(&mut head))
                    .is_ok_and(|()| &head == BOUND_PARTS_SIDECAR_MAGIC || &head == SEALED_PARTS_SIDECAR_MAGIC)
            };
            if !named || !regular || !magic() {
                continue;
            }
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    counted!("store.index sidecar stamped above the store's clock removed");
                    removed += 1;
                    by = by.max(idx.as_of() - clock);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => engram_observe::log_error!(
                    "[engram-store] range-index sidecar {} is stamped {} above the clock {clock} its store's open \
                     recovered, and could not be removed ({e}): remove it before the next start, which could \
                     otherwise adopt it over the commits this process stamps at or below it",
                    path.display(),
                    idx.as_of() - clock
                ),
            }
        }
        if removed > 0 {
            engram_observe::log_warn!(
                "[engram-store] removed {removed} range-index sidecar(s) from {} stamped above the clock {clock} its \
                 open recovered, the furthest by {by}: each index stays in memory, and the next persist of its slot \
                 writes its file again",
                dir.display()
            );
            self.inner.index_sidecars_at_open.lock().unwrap_or_else(|e| e.into_inner()).ahead_removed += removed;
        }
        removed
    }

    /// [`Store::open_paged_dir_with`] up to its log's replay: the clock the
    /// open leaves the store at is not read yet
    /// ([`Store::settle_index_sidecars_at_open`]).
    fn open_paged_dir_unsettled(
        dir: &std::path::Path,
        cache_bytes: usize,
        at_rest: Option<Arc<at_rest::AtRest>>,
    ) -> std::io::Result<(Store, std::sync::Arc<crate::paged::BlockCache>)> {
        // Opening a directory adopts every graph's files — its sidecars
        // included — so it runs under every realm's view, every remote
        // realm's keys resolved at its start: which realms the files hold is
        // known only once they are open.
        let _all = key_view::install(key_view::every_realm_pass(at_rest.as_deref(), |_| true));
        let store = Store::built_with(at_rest);
        store.inner.paged.store(true, std::sync::atomic::Ordering::Release);
        let cache = crate::paged::BlockCache::new(cache_bytes);
        // Collect the segment files, ordered by seq (oldest first, as sealed).
        // A full compaction's output (`seg-<S>-full.seg`) supersedes every
        // segment below `S`: those are removed below, never adopted. A
        // size-tiered merge's (`seg-<S>-young-<L>.seg`, [`young_segment_name`])
        // supersedes the segments numbered from `L` up to `S`, not those below
        // `L`: those are removed after the full outputs' rule (ledger L-2143).
        let mut files: Vec<(u64, std::path::PathBuf, bool, Option<u64>)> = Vec::new();
        let mut full_from = 0u64;
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            // A `seg-*.segtmp` (a compaction's streamed output) or `seg-*.tmp`
            // (a spill's, `sst::write_segment_file`) is a segment that was
            // never published — publishing is its rename — left by a crash
            // mid-write. Its inputs are still here, so
            // it holds nothing the store needs, and nothing else would ever
            // remove it (a compaction's output is ~the corpus in size).
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| {
                    n.starts_with("seg-") && (n.ends_with(".segtmp") || n.ends_with(".tmp"))
                })
            {
                let _ = std::fs::remove_file(&path);
                counted!("store.open removed an unpublished segment file");
                continue;
            }
            let Some(stem) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix("seg-"))
                .and_then(|n| n.strip_suffix(".seg"))
            else {
                continue; // not a segment file — ignore
            };
            let (stem, full) = match stem.strip_suffix("-full") {
                Some(s) => (s, true),
                None => (stem, false),
            };
            // A size-tiered merge's output names the first segment it
            // supersedes. One whose range cannot be read, or is empty, names
            // segments it cannot say: refused by its name, before any segment
            // is removed.
            let (stem, young) = match stem.split_once(YOUNG_SEGMENT_INFIX) {
                Some((s, lo)) => match (s.parse::<u64>(), lo.parse::<u64>()) {
                    (Ok(seq), Ok(lo)) if lo < seq => (s, Some(lo)),
                    _ => {
                        return Err(std::io::Error::other(format!(
                            "{}: a size-tiered merge's segment whose name does not say which segments it supersedes \
                             (seg-<seq>-young-<first>.seg, the first below the seq) — refusing it",
                            path.display()
                        )));
                    }
                },
                None => (stem, None),
            };
            let Ok(seq) = stem.parse::<u64>() else {
                continue;
            };
            // Numbered by its file's name, which anyone who can write the
            // directory chooses: past any a store writes, the next would be
            // numbered past the end of a `u64`. Refused here, by its name,
            // before it can supersede a segment and the sweep below removes
            // one: a refusal leaves the directory's segments as it found them.
            if seq >= engram_log::COUNTER_LIMIT {
                return Err(std::io::Error::other(format!(
                    "{}: a segment numbered past any a store writes — refusing it",
                    path.display()
                )));
            }
            if full {
                full_from = full_from.max(seq);
            }
            files.push((seq, path, full, young));
        }
        // A file below the newest full compaction's output is one of its
        // inputs (or a spill of one): what it holds is merged there, with the
        // deletes the merge purged gone — adopted, it would bring them back.
        //
        // What each was is kept before it goes: such inputs are left by a
        // compaction stopped between its output's rename and its swap, and a
        // derived sidecar written before that stop names the set they formed
        // (ledger L-1951). The output holds what they held, so a sidecar
        // named for them is still one the next start can adopt
        // ([`Store::sealed_set_id_within_before_a_full_output`]). One that
        // cannot be read leaves nothing kept: the set it formed is unknown.
        let mut superseded = 0usize;
        let mut inputs: Option<Vec<SupersededFile>> = Some(Vec::new());
        // What a superseded file was, read before it goes; `inputs` is left
        // `None` once one cannot be read.
        let keep = |path: &std::path::Path, inputs: &mut Option<Vec<SupersededFile>>| {
            let read = SealedSegment::open_paged_with(path, std::sync::Arc::clone(&cache), store.inner_at_rest());
            match (read, inputs.as_mut()) {
                (Ok(SealedSegment::Paged(p)), Some(kept)) => kept.push(SupersededFile {
                    seq: p.seq(),
                    max_commit_ts: p.max_commit_ts(),
                    first_key: p.first_key().map(<[u8]>::to_vec),
                    max_key: p.max_key().map(<[u8]>::to_vec),
                    coordinates: p.coordinates_held(),
                }),
                _ => *inputs = None,
            }
        };
        let mut outputs: Vec<u64> = Vec::new();
        files.retain(|(seq, path, _, _)| {
            if *seq >= full_from {
                return true;
            }
            keep(path, &mut inputs);
            if !outputs.contains(&full_from) {
                outputs.push(full_from);
            }
            if std::fs::remove_file(path).is_ok() {
                superseded += 1;
            }
            counted!("store.open removed a segment a full compaction superseded");
            false
        });
        // A size-tiered merge's inputs, the segments numbered within the range
        // its output's name gives, below its own number: merged there, as a
        // full compaction's inputs are merged into its output, and left by a
        // merge stopped between its output's rename and its swap. Every
        // output's range counts, one a later merge took in among them, so a
        // merge of merges leaves no input of the first behind it (ledger
        // L-2143). Nothing below a range's first segment is touched: the base
        // a young merge leaves is the full output below it.
        //
        // What each input was is kept before it goes, as a full output's
        // inputs are (the review of ledger L-2143): a derived sidecar written
        // before the merge's stop names the set they formed, and the output
        // holds what they held.
        let ranges: Vec<(u64, u64)> = files.iter().filter_map(|(seq, _, _, young)| young.map(|lo| (lo, *seq))).collect();
        files.retain(|(seq, path, _, _)| {
            let Some(&(_, out)) = ranges.iter().find(|&&(lo, out)| *seq >= lo && *seq < out) else {
                return true;
            };
            keep(path, &mut inputs);
            if !outputs.contains(&out) {
                outputs.push(out);
            }
            if std::fs::remove_file(path).is_ok() {
                superseded += 1;
            }
            counted!("store.open removed a segment a size-tiered merge superseded");
            false
        });
        if let Some(mut files) = inputs.filter(|f| !f.is_empty()) {
            files.sort_by_key(|f| f.seq);
            let _ = store.inner.superseded_at_open.set(Superseded { outputs, files });
        }
        if superseded > 0 {
            engram_log::sync_parent_dir(&dir.join("seg-0.seg"))?;
        }
        files.sort();
        let mut segs: Vec<std::sync::Arc<SealedSegment>> = Vec::with_capacity(files.len());
        let mut next_seq = 0u64;
        let mut max_commit_ts = 0u64;
        // The newest commit a file a compaction may have written names.
        let mut compacted_to = 0u64;
        // The newest version a file kept that may be a full compaction's
        // output and does not say it names the newest commit its merge was
        // given: a `-full` file an earlier build of this release wrote, under
        // this format and name, or a file of an earlier format (ledger
        // L-1948).
        let mut unrecorded: Option<u64> = None;
        for (seq, path, full, young) in files {
            // A size-tiered merge's output is a compaction's as a full one's
            // is: what it retired lies at or below where its merge ended.
            let full = full || young.is_some();
            let seg = SealedSegment::open_paged_with(
                &path,
                std::sync::Arc::clone(&cache),
                store.inner_at_rest(),
            )
            .map_err(|e| std::io::Error::other(format!("{e}")))?;
            next_seq = next_seq.max(seq + 1);
            max_commit_ts = max_commit_ts.max(seg.max_commit_ts());
            // A plain-named file whose footer says it covers its merge is a
            // resident compaction's output, spilled (ledger L-1949).
            if full || seg.covers_its_merge() || seg.of_an_earlier_format() {
                compacted_to = compacted_to.max(seg.max_commit_ts());
            }
            if (full && !seg.covers_its_merge()) || seg.of_an_earlier_format() {
                unrecorded = Some(unrecorded.unwrap_or(0).max(seg.max_commit_ts()));
            }
            segs.push(std::sync::Arc::new(seg));
        }
        // Such a file's merge may have purged commits newer than anything it
        // kept — deletes, a shredded realm's or a dropped namespace's rows —
        // and with the log checkpointed behind it nothing else on disk
        // records them: the clock set from its newest version would hand out
        // their timestamps again, and a view between that version and a
        // purged delete would read the deleted key as absent where it was
        // there. So the clock goes past any commit such a merge could have
        // purged, and the point-in-time floor with it: no view from before
        // this start is served, and a change feed takes every before-image
        // below it as one that may be gone. The full compaction that merges
        // such a file says its output covers at least this far
        // (`compact_paged_merging`), so the next open sets both from that
        // output.
        let unrecorded_floor = unrecorded.map(|newest| {
            newest
                .saturating_add(UNRECORDED_MERGE_MARGIN)
                .min(engram_log::COUNTER_LIMIT - 2)
        });
        if let (Some(newest), Some(floor)) = (unrecorded, unrecorded_floor) {
            counted!("store.open moved the clock past a file that does not record its merge's newest commit");
            engram_observe::log_warn!(
                "[engram-store] a segment file in {} may be a full compaction's output that records only the \
                 newest version its merge kept, {newest}, not the newest commit it merged: written by an earlier \
                 build. The commit clock is moved past any commit that merge could have purged, to {floor}, and \
                 no point-in-time view from before this start is served. The next full compaction of this \
                 directory records where its commits end again.",
                dir.display()
            );
            store
                .inner
                .unrecorded_merge_floor
                .store(floor, std::sync::atomic::Ordering::Release);
            max_commit_ts = max_commit_ts.max(floor);
            compacted_to = compacted_to.max(floor);
        }
        store
            .inner
            .sealed
            .store(std::sync::Arc::new(Sealed { segments: segs }));
        store
            .inner
            .next_segment_seq
            .store(next_seq, std::sync::atomic::Ordering::Release);
        // Every segment numbered below this is one of the files just adopted;
        // the replay's seal, and every later one, is numbered from it.
        store
            .inner
            .segments_found_below
            .store(next_seq, std::sync::atomic::Ordering::Release);
        // Advance the commit clock PAST the segments' newest commit, so every
        // snapshot read at `now_ts` sees the on-disk data (a fresh store starts
        // its clock at 0, below every real commit — without this, traversals and
        // index builds read an empty graph). A full compaction's output names
        // the newest commit its merge was given, a delete it purged included
        // (`SegmentWriter::covers_to`): with the log checkpointed behind the
        // spills, nothing else on disk may hold it, and a clock set from the
        // newest version kept would reuse timestamps already handed out.
        store.advance_ts_to(max_commit_ts + 1);
        store.advance_visible_to(max_commit_ts);
        // Whatever compactions of an earlier process retired in them lies at
        // or below their newest commit, and nothing says which before-images
        // it took: a change feed treats every one below it as one that may be
        // gone (ledger L-1864).
        store.before_images_retired_to(max_commit_ts);
        // Nor is a point-in-time view taken below what those compactions
        // retired versions under (ledger L-1921). There a view could read a
        // version one of them took as absent, or an older one in its place:
        // an answer wrong rather than old, which `Store::as_of` refuses in
        // the process that compacted, and which a bookmark from before the
        // restart would otherwise be answered with. A full compaction's
        // output, whose inputs are every segment below it, names the newest
        // commit its merge was given (`SegmentWriter::covers_to`): every
        // version it retired was superseded, or purged with a delete, at or
        // below it, so a view at or above it reads what the compaction kept
        // exactly. So does a resident compaction's output once spilled, under
        // a plain name, whose footer says it covers its merge
        // (`Segment::covering`, ledger L-1949). That line can be above where
        // the compaction retired versions in its own process, when a pinned
        // reader or the change feed's window held its watermark lower: a
        // point between the two is
        // read before the restart and refused after it. A file of an earlier
        // format, which nothing says is not a compaction's output, and a
        // `-full` file an earlier build wrote, which does not say where its
        // merge ended, count as retiring up to the floor above, past any
        // commit their merge could have purged. A spilled seal holds every
        // version it was sealed with, so a point no compaction passed is read
        // after a restart as before it.
        store
            .inner
            .retired_below
            .fetch_max(compacted_to, std::sync::atomic::Ordering::AcqRel);
        // Load any persisted property indexes (`idx-<coordinate>-<token>.idx`)
        // so the first query need not rebuild them (index-at-seal). A
        // corrupt/foreign file is skipped — the store rebuilds that index on
        // demand as usual.
        let mut loaded = PersistedIndexes::new();
        let mut written = BTreeMap::new();
        let mut seen = IndexSidecarsAtOpen::default();
        // Every file found, less those loaded.
        let mut not_loaded: BTreeSet<PersistedIndexKey> = BTreeSet::new();
        if let Ok(rd) = std::fs::read_dir(dir) {
            for entry in rd.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let (realm, ns, token, scope) = match parse_index_sidecar_name(name) {
                    SidecarName::Coordinate(realm, ns, token) => (realm, ns, token, PARTITION_WIDE),
                    SidecarName::Scoped(realm, ns, token, label) => (realm, ns, token, label),
                    // Written by a build before the coordinate was in the name.
                    // It names no graph, so it cannot be attributed to one, and
                    // guessing is exactly the defect this naming closes. One
                    // rebuild is the whole cost. And it is removed: no
                    // catalogue can claim it, so no DROP INDEX, ENCRYPT, shred
                    // or sweep would — a property's values in sorted order,
                    // perhaps in the clear, for as long as the directory
                    // lives (the R3 review of NEW-8+L10).
                    SidecarName::Legacy => {
                        counted!("store.legacy index sidecar not adopted");
                        seen.found += 1;
                        seen.legacy += 1;
                        if std::fs::remove_file(&path).is_ok() {
                            counted!("store.legacy index sidecar removed");
                        }
                        continue;
                    }
                    SidecarName::NotASidecar => continue,
                };
                seen.found += 1;
                not_loaded.insert((realm, ns, token, scope));
                if let Ok(bytes) = std::fs::read(&path) {
                    // Sealed by an earlier build, whose file this one does
                    // not adopt. Sealed, so nothing of it is in the clear: it
                    // is kept, and refused at every start until a persist
                    // replaces it (`EARLIER_SEALED_SIDECAR_MAGICS`).
                    if starts_with_one_of(&bytes, &EARLIER_SEALED_SIDECAR_MAGICS) {
                        counted!("store.index sidecar of an earlier format not adopted");
                        seen.earlier_format += 1;
                        continue;
                    }
                    // In a store that seals at rest, a sidecar in the clear is
                    // one a writer without the keys could have written: its
                    // binding, when it carries one, is a hash anyone can
                    // compute. It is refused, and deleted — a range index in
                    // the clear is a property's values in sorted order, which
                    // must not stay beside sealed data — and the index is
                    // rebuilt from the graph's rows on its first use
                    // (remediation plan M20).
                    if store.inner.at_rest.is_some() && !bytes.starts_with(SEALED_PARTS_SIDECAR_MAGIC) {
                        counted!("store.index sidecar in the clear refused by a store that seals");
                        seen.in_the_clear += 1;
                        if std::fs::remove_file(&path).is_ok() {
                            counted!("store.index sidecar in the clear removed");
                        }
                        continue;
                    }
                    // The header: the set, the set's parts (ledger L-2225),
                    // and what follows.
                    let sealed = bytes
                        .strip_prefix(SEALED_PARTS_SIDECAR_MAGIC)
                        .and_then(split_sidecar_parts)
                        .map(|(set, parts, ct)| (set, Some(parts), ct));
                    let bound = bytes
                        .strip_prefix(BOUND_PARTS_SIDECAR_MAGIC)
                        .and_then(split_sidecar_parts)
                        .map(|(set, parts, rest)| (set, Some(parts), rest))
                        .filter(|(_, _, rest)| rest.len() >= 32);
                    // Parts that are not the set's — a part changed, added or
                    // left out — are refused before anything is opened: the
                    // set is what the file is held to, and the parts are what
                    // an adoption of an older set reads its segments by.
                    let parts_of_another_set = |set: u64, parts: &Option<Vec<(u64, u64)>>| {
                        parts.as_deref().is_some_and(|p| Self::sealed_set_id_of(p) != set)
                    };
                    // The image, the sealed set of its graph the file says it
                    // was written over, and — for a file in the clear — the
                    // binding it must carry for the name it was found under.
                    // The set is what a reader holds the graph's set to
                    // before it serves the index (remediation plan M39).
                    type Found<'b> = (Option<std::borrow::Cow<'b, [u8]>>, Option<&'b [u8]>, u64, Option<Vec<(u64, u64)>>);
                    let (plain, binding, set, parts): Found<'_> =
                        if let Some((set, parts, ct)) = sealed {
                            if parts_of_another_set(set, &parts) {
                                counted!("store.index sidecar whose parts are not its set's not adopted");
                                seen.other_name += 1;
                                continue;
                            }
                            // Sealed: opened with this store's keys, bound to
                            // the name it was found under, the set it claims
                            // and the parts it records. Without keys,
                            // shredded, or refused, it is not adopted — the
                            // index rebuilds.
                            let opened = match store.inner_at_rest() {
                                // A sealed file in a store opened with no keys.
                                None => {
                                    seen.sealed_unopened += 1;
                                    seen.sealed_unopened_why.get_or_insert_with(|| "the store was opened with no keys".to_string());
                                    // Not written again in the clear over it.
                                    not_loaded.remove(&(realm, ns, token, scope));
                                    None
                                }
                                Some(ar) => match ar.open_sidecar(realm, ns, &index_sidecar_sealed_name(name, set, parts.as_deref()), ct) {
                                    Ok(Some(p)) => Some(p),
                                    // Its realm was shredded: nothing will
                                    // open it again, and its name still says
                                    // whose rows it described (L10).
                                    Ok(None) => {
                                        seen.shredded += 1;
                                        if std::fs::remove_file(&path).is_ok() {
                                            counted!("store.index sidecar of a shredded realm removed");
                                        }
                                        None
                                    }
                                    Err(e) => {
                                        counted!("store.sealed index sidecar not adopted");
                                        seen.sealed_unopened += 1;
                                        seen.sealed_unopened_why.get_or_insert_with(|| format!("{e:?}"));
                                        None
                                    }
                                },
                            };
                            (opened.map(std::borrow::Cow::Owned), None, set, parts)
                        } else if let Some((set, parts, rest)) = bound {
                            if parts_of_another_set(set, &parts) {
                                counted!("store.index sidecar whose parts are not its set's not adopted");
                                seen.other_name += 1;
                                continue;
                            }
                            let (binding, image) = rest.split_at(32);
                            (Some(std::borrow::Cow::Borrowed(image)), Some(binding), set, parts)
                        } else if starts_with_one_of(&bytes, &EARLIER_BOUND_SIDECAR_MAGICS) {
                            // Bound to its name by an earlier build, whose
                            // file this one does not adopt.
                            counted!("store.index sidecar of an earlier format not adopted");
                            seen.earlier_format += 1;
                            continue;
                        } else {
                            // In the clear with no binding: written before the
                            // name was bound, so nothing says which graph it
                            // is — the same answer as a legacy name. One
                            // rebuild is the whole cost.
                            counted!("store.unbound index sidecar not adopted");
                            seen.unbound += 1;
                            continue;
                        };
                    let def = crate::index::IndexDef::new(token, crate::record::PropertyId(token));
                    let Some(image) = plain else {
                        continue;
                    };
                    debug_assert!(
                        !crate::index::awaits_a_zone_table(&image),
                        "a directory is opened before the store is given its zone table: {name} is refused for it at every start"
                    );
                    let Some(idx) = crate::index::RangeIndex::from_bytes(&image, def) else {
                        seen.unreadable += 1;
                        continue;
                    };
                    // Checked after the image verified its own hash, since
                    // the binding covers that hash: a file another graph
                    // wrote, renamed or copied to this name, or one whose set
                    // or parts were changed, is refused here.
                    if let Some(binding) = binding {
                        if index_sidecar_binding(name, idx.as_of(), set, parts.as_deref(), &image).as_ref().map(|b| &b[..])
                            != Some(binding)
                        {
                            counted!("store.index sidecar under another name not adopted");
                            seen.other_name += 1;
                            continue;
                        }
                    }
                    loaded.insert((realm, ns, token, scope), (Arc::new(idx), set, parts.map(Arc::<[(u64, u64)]>::from)));
                    let at = std::fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
                    if let Some(at) = at {
                        written.insert((realm, ns, token, scope), u64::try_from(at.as_millis()).unwrap_or(u64::MAX));
                    }
                    seen.loaded += 1;
                    not_loaded.remove(&(realm, ns, token, scope));
                } else {
                    seen.unreadable += 1;
                }
            }
        }
        *store.inner.index_sidecars_at_open.lock().unwrap_or_else(|e| e.into_inner()) = seen;
        *store.inner.index_files_not_loaded.lock().unwrap_or_else(|e| e.into_inner()) = not_loaded;
        if !loaded.is_empty() {
            counted!("store.loaded persisted indexes");
            let mut each = store.inner.persisted_loaded.lock().unwrap_or_else(|e| e.into_inner());
            for (realm, ns, _, _) in loaded.keys() {
                *each.entry((*realm, *ns)).or_default() += 1;
            }
            drop(each);
            *store.inner.persisted_written.lock().unwrap_or_else(|e| e.into_inner()) = written;
            store.inner.persisted_indexes.store(Arc::new(loaded));
        }
        // The sets the compactions of earlier processes carried the sidecars
        // to (ledger L-2131): a sidecar named for the set a compaction
        // merged is held to the set its output left.
        store.install_index_set_carries(index_carry::load(dir, store.inner.at_rest.as_deref()));
        counted!("store.opened paged from disk");
        Ok((store, cache))
    }

    /// Queue a range tombstone over `realm`'s whole prefix (remediation plan
    /// L10): from the next compaction on, every version of every row of the
    /// realm — values, structural rows, superseded versions — is dropped, as
    /// if nothing of it had ever been written. A shred queues it: the realm's
    /// values open for no one, and what is left of it on disk is its
    /// topology, its row keys and their history. The tail and the log are
    /// untouched; a seal moves the tail's rows into a segment and a checkpoint
    /// truncates the log past them (`Store::checkpoint_wal`), or, for a data
    /// directory's log, which no checkpoint cuts, the purge's rewrite drops
    /// them ([`Store::purge_log_history`]).
    ///
    /// A purge of the store's history is asked only while a row of the realm
    /// may still be held, in the tail or a sealed segment: every start
    /// re-runs each past shred's completion, and a purge is a rewrite of
    /// every segment — minutes, and the corpus's size in writes, on a large
    /// store — which a realm whose rows a purge already dropped does not need
    /// (the R3 review of NEW-8+L10).
    pub fn drop_realm_rows(&self, realm: engram_key::Realm) {
        if self
            .inner
            .dropped_realms
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(realm)
        {
            counted!("store.realms queued for their rows to be dropped");
        }
        let (lo, hi) = realm_span(realm);
        self.purge_if_held(&lo, hi.as_deref());
    }

    /// Queue a range tombstone over the graph `(realm, ns)`'s whole prefix —
    /// `DROP NAMESPACE` (remediation plan NEW-3), as [`Store::drop_realm_rows`]
    /// is for a shred: from the next compaction on, every version of every
    /// row of the namespace is dropped, and a purge of its history is asked
    /// while a row of it may still be held. The tail and the log are
    /// untouched until a seal and a checkpoint, or a data directory's log
    /// until the purge's rewrite.
    pub fn drop_namespace_rows(&self, realm: engram_key::Realm, ns: engram_key::Namespace) {
        self.queue_namespace_rows(realm, ns);
        let (lo, hi) = namespace_span(realm, ns);
        self.purge_if_held(&lo, hi.as_deref());
    }

    /// The range tombstone of [`Store::drop_namespace_rows`] with no purge
    /// asked: the rows go with whatever compaction comes, or with the purge
    /// their caller asks for them later ([`Store::purge_dropped_rows`]).
    pub fn queue_namespace_rows(&self, realm: engram_key::Realm, ns: engram_key::Namespace) {
        if self
            .inner
            .dropped_namespaces
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert((realm, ns))
        {
            counted!("store.namespaces queued for their rows to be dropped");
        }
    }

    /// Ask for one purge that takes every row queued to be dropped, whoever's
    /// it was.
    pub fn purge_dropped_rows(&self) {
        self.ask_history_purge(false, |owed| owed.drops_asked = true);
    }

    /// Whether a purge that takes dropped rows is asked and not done yet: what
    /// is held of them until then says nothing of what it leaves.
    pub fn owes_purge_of_dropped_rows(&self) -> bool {
        let owed = self.inner.purge_owed.lock().unwrap_or_else(|e| e.into_inner());
        owed.drops_asked || owed.drops_taken
    }

    /// Whether a purge of the store's history is owed: asked, or taken by a
    /// pass that has not served it, whatever became of the pass. `None` while
    /// that is being changed: its record is written to the disk meanwhile, and
    /// whoever asks here is not made to wait for it.
    pub fn owes_history_purge(&self) -> Option<bool> {
        let owed = match self.inner.purge_owed.try_lock() {
            Ok(owed) => owed,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        Some(owed.drops_asked || owed.drops_taken || owed.scope.every || !owed.scope.tenants.is_empty())
    }

    /// [`Store::owes_history_purge`] of what somebody has asked for: a graph
    /// whose caller still works ([`Store::owe_history_purge_of`]) is not due,
    /// however long that takes. The caller asks as it ends, by whatever way
    /// ([`OwedPurge`]), and from then on its graph is due like any other.
    pub fn owes_a_history_purge_that_is_due(&self) -> Option<bool> {
        let owed = match self.inner.purge_owed.try_lock() {
            Ok(owed) => owed,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        let due = |graph: &(engram_key::Realm, engram_key::Namespace)| !owed.unasked.contains_key(graph);
        Some(owed.drops_asked || owed.drops_taken || owed.scope.every || owed.scope.tenants.iter().any(due))
    }

    /// Whether a purge is asked that no pass has taken yet
    /// ([`Store::take_history_purge`]).
    pub fn history_purge_asked(&self) -> bool {
        self.inner.history_purge.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Ask for a purge of the store's history when a row in `[lo, hi)` may
    /// still be held.
    fn purge_if_held(&self, lo: &[u8], hi: Option<&[u8]>) {
        if self.may_hold_span(lo, hi) {
            // What it drops are the dropped rows themselves, which every
            // purge takes: no tenant's superseded versions with them, and
            // whatever the watermark it retires against: it raises no cut,
            // and no pin holds its pass back.
            self.ask_history_purge(false, |owed| owed.drops_asked = true);
        } else {
            counted!("store.no purge asked: nothing of the dropped rows is held");
        }
    }

    /// Whether any version of a row of the graph `(realm, ns)` may still be
    /// held, superseded and deleted ones among them: asked before a number is
    /// given to a new database, which must find nothing under it. It opens no
    /// value, so it needs no key and no key view, and a block that cannot be
    /// read answers yes.
    pub fn may_hold_namespace(&self, realm: engram_key::Realm, ns: engram_key::Namespace) -> bool {
        let (lo, hi) = namespace_span(realm, ns);
        self.may_hold_span(&lo, hi.as_deref())
    }

    /// Whether any version of a row in `[lo, hi)` — a value, a tombstone, a
    /// superseded version — may still be held: in the tail, or in a sealed
    /// segment, resident or paged. Exact, at no more than one block read per
    /// segment (`SealedSegment::may_hold_in`), and a block that cannot be
    /// read answers yes. What a `--paged-dir` log holds beyond its last
    /// checkpoint was replayed into the tail at its open, and a `--data-dir`
    /// log is replayed whole, so a start answers for both. Within a process,
    /// a data directory's log keeps the rows a compaction dropped until the
    /// purge's rewrite of it, or past a rewrite that failed: the purge is
    /// owed, and recorded, meanwhile ([`history_purge_record`]).
    fn may_hold_span(&self, lo: &[u8], hi: Option<&[u8]>) -> bool {
        let tail_clear = self.inner.tail.for_each_in_range_until(lo, hi, |_, _| false);
        !tail_clear || self.sealed().segments.iter().any(|s| s.may_hold_in(lo, hi))
    }

    /// The namespaces whose rows the next compaction drops: those queued
    /// ([`Store::drop_namespace_rows`]) and, in a store sealing at rest, every
    /// namespace its key ring holds dropped — so a restart keeps the drop. A
    /// key table that cannot answer leaves the queued ones only.
    pub fn namespaces_dropped(&self) -> std::collections::BTreeSet<(engram_key::Realm, engram_key::Namespace)> {
        let mut out = self
            .inner
            .dropped_namespaces
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(ar) = self.inner.at_rest.as_ref() {
            if let Ok(dropped) = ar.ring().dropped_namespaces() {
                out.extend(dropped);
            }
        }
        out
    }

    /// Every row compaction drops: shredded realms' and dropped namespaces'.
    pub(crate) fn rows_dropped(&self) -> DroppedRows {
        DroppedRows {
            realms: self.realms_dropped(),
            namespaces: self.namespaces_dropped(),
        }
    }

    /// Ask this store's owner for a HISTORY PURGE (remediation plan L10):
    /// something was deleted that must not stay in any version on disk — a
    /// shredded realm's rows, a shredded column's values left in the clear,
    /// its blind-index rows, whose keys are never sealed and say which
    /// entities shared a value. A delete only writes a tombstone; the
    /// versions under it stay in the segments and the log until a
    /// compaction retires them, and a checkpoint truncates the log past them
    /// or, for a store with a log and no paged directory, the log is
    /// rewritten without them. The engine runs no thread, so it asks: the
    /// server's maintenance pass takes the request
    /// ([`Store::take_history_purge`]). For a paged store it seals, spills
    /// and checkpoints the log, then rewrites every segment
    /// ([`Store::compact_paged_purging`], one as of many); for a data
    /// directory it compacts every segment ([`Store::compact_all`]) and then
    /// rewrites the log ([`Store::purge_log_history`]).
    ///
    /// A store with a log records the request beside it, durably, before
    /// this returns ([`history_purge_record`]): a stop before the pass, or a
    /// pass that failed, leaves it for the next open to ask again, until the
    /// pass that serves it says it is done ([`Store::history_purge_done`]).
    ///
    /// Asked this way, naming no graph, the purge takes every tenant's
    /// superseded versions out of a log held in memory alone
    /// ([`Store::purge_log_window`]), as a data directory's rewrite takes
    /// them out of its file. A caller that replaced one graph's values asks
    /// [`Store::request_history_purge_of`], and every other graph keeps its
    /// change-feed window.
    pub fn request_history_purge(&self) {
        self.ask_history_purge(true, |owed| {
            owed.scope.every = true;
            owed.every_asked_at = Some(owed.takes);
        });
    }

    /// [`Store::request_history_purge`] for what one graph, `(realm,
    /// namespace)`, replaced: a shredded column's values, an `ENCRYPT`'s old
    /// plaintext, a reseal's old generations, its blind rows. A log held in
    /// memory alone loses that graph's superseded versions, and no other
    /// tenant's (ledger L-1712).
    ///
    /// A caller that owed the graph's purge ([`Store::owe_history_purge_of`])
    /// asks through what it owes ([`OwedPurge::ask`]), which ends its owe;
    /// this ends none.
    pub fn request_history_purge_of(&self, realm: engram_key::Realm, namespace: engram_key::Namespace) {
        self.ask_history_purge(true, |owed| {
            owed.scope.tenants.insert((realm, namespace));
            owed.asked_at.insert((realm, namespace), owed.takes);
        });
    }

    /// Ask again for a purge a pass took and did not serve — its compaction
    /// did not start, another was running, a close began, or its log's
    /// records were released under its rewrite — for whatever it was asked
    /// for: the graphs it was to purge are still named, until a pass is done
    /// ([`Store::history_purge_done`]) that took a purge after this — not
    /// the pass that gave up, which still reaches its end when its rewrite
    /// gave up, nor one that was running as it took its purge.
    pub fn request_history_purge_again(&self) {
        self.ask_history_purge(false, |owed| {
            let takes = owed.takes;
            for at in owed.asked_at.values_mut() {
                *at = takes;
            }
            if owed.scope.every {
                owed.every_asked_at = Some(takes);
            }
        });
    }

    /// Ask for a purge, widening whose superseded versions it takes as
    /// `widen` says. A purge of what its caller replaced or deleted (`cut`)
    /// raises the cut its pass retires against to the clock: the caller's
    /// commits are at or below it.
    fn ask_history_purge(&self, cut: bool, widen: impl FnOnce(&mut PurgeOwed)) {
        let mut owed = self.inner.purge_owed.lock().unwrap_or_else(|e| e.into_inner());
        widen(&mut owed);
        if cut {
            owed.cut = owed.cut.max(self.inner.visible_ts.load(std::sync::atomic::Ordering::Acquire));
        }
        self.inner
            .history_purge
            .store(true, std::sync::atomic::Ordering::Release);
        counted!("store.history purges asked");
        owed.record();
    }

    /// Whose superseded versions the purges asked and not yet served take
    /// out of a log held in memory alone.
    fn purge_scope(&self) -> PurgeScope {
        self.inner.purge_owed.lock().unwrap_or_else(|e| e.into_inner()).scope.clone()
    }

    /// Record beside the log that a history purge of what the graph
    /// `(realm, namespace)` replaced is owed, without asking for it yet
    /// ([`Store::request_history_purge_of`]): for a caller that deletes in
    /// many steps and asks once, at their end — a column shred, an
    /// `ENCRYPT`'s backfill, a reseal, the start's keying of
    /// unique-constraint markers — so a stop before the end does not lose
    /// the purge. The record names the graph, so a purge asked again after a
    /// restart takes its superseded versions and no other graph's (ledger
    /// L-1805) — while it names sixteen graphs or fewer, and every graph's
    /// past them ([`history_purge_record`]); a pass that runs before the ask
    /// takes them too. A store with no log records nothing.
    ///
    /// The graph stays owed until the caller asks, through the [`OwedPurge`]
    /// this returns: a pass that ends meanwhile keeps the record naming it
    /// ([`Store::history_purge_done`]), since the caller's deletes may commit
    /// after that pass's compaction cut (ledger L-1863). The caller asks on
    /// every way out, the [`OwedPurge`] asking as it is dropped: one that
    /// stops or fails part way — a statement's timeout between batches, a
    /// commit that lost every attempt, a catalogue commit refused — has
    /// committed deletes that need the purge as surely, and a graph owed for
    /// the life of the process kept its record, and had every later
    /// compaction retire its superseded versions against the full watermark,
    /// whatever the change feed's window, lifting the floor of every
    /// tenant's point-in-time reads with it.
    pub fn owe_history_purge_of(&self, realm: engram_key::Realm, namespace: engram_key::Namespace) -> OwedPurge {
        let mut owed = self.inner.purge_owed.lock().unwrap_or_else(|e| e.into_inner());
        owed.scope.tenants.insert((realm, namespace));
        let takes = owed.takes;
        owed.asked_at.insert((realm, namespace), takes);
        *owed.unasked.entry((realm, namespace)).or_insert(0) += 1;
        owed.record();
        OwedPurge {
            store: Store {
                inner: Arc::clone(&self.inner),
                as_of: None,
                _view_pin: None,
            },
            graph: (realm, namespace),
        }
    }

    /// The caller that owed `graph`'s purge ([`Store::owe_history_purge_of`])
    /// asks for it, by any way out ([`OwedPurge`]): its owe ends, and the
    /// pass that takes the purge serves it.
    fn ask_owed_history_purge(&self, graph: (engram_key::Realm, engram_key::Namespace)) {
        self.ask_history_purge(true, |owed| {
            owed.scope.tenants.insert(graph);
            owed.asked_at.insert(graph, owed.takes);
            if let Some(callers) = owed.unasked.get_mut(&graph) {
                *callers = callers.saturating_sub(1);
                if *callers == 0 {
                    owed.unasked.remove(&graph);
                }
            }
        });
    }

    /// Take a [`Store::request_history_purge`]: whether one was asked since
    /// the last take. The purge stays recorded as owed until the pass that
    /// serves it is done ([`Store::history_purge_done`]), handed the
    /// [`Store::history_purge_pass`] it took after this.
    pub fn take_history_purge(&self) -> bool {
        // Under the lock every ask and owe takes: one is either before this
        // take, and the pass's cut, made after it, covers it, or after it,
        // and the pass's end leaves it named.
        let mut owed = self.inner.purge_owed.lock().unwrap_or_else(|e| e.into_inner());
        let taken = self
            .inner
            .history_purge
            .swap(false, std::sync::atomic::Ordering::AcqRel);
        if taken {
            owed.takes += 1;
            owed.taken_cut = owed.cut;
            // Kept until a pass reaches its end: one held back, or given up
            // before its compaction, still owes the rows.
            owed.drops_taken |= std::mem::take(&mut owed.drops_asked);
        }
        taken
    }

    /// The purges a storage pass that cuts from now on serves: every one
    /// asked before the latest take ([`Store::take_history_purge`]). Taken
    /// right after the take — or, for a pass sent once a failed one's wait is
    /// over, in its place — and before the pass seals what its compaction
    /// rewrites, and handed back when the pass is done
    /// ([`Store::history_purge_done`]).
    pub fn history_purge_pass(&self) -> PurgePass {
        let owed = self.inner.purge_owed.lock().unwrap_or_else(|e| e.into_inner());
        PurgePass { takes: owed.takes, cut: owed.taken_cut }
    }

    /// Whether a pass that served the purges taken so far would be held below
    /// their cut ([`Store::history_purge_done`]): a snapshot, a view or a
    /// walk pins a point below the clock the newest of them was asked at. A
    /// pass run now would rewrite every segment and keep, as the newest
    /// version at or below the pinned point, the very versions those purges
    /// were asked to take; its caller waits for the pin to be let go of
    /// instead.
    ///
    /// Not while a purge of dropped rows is taken and not yet served — a
    /// shredded realm's, a dropped namespace's — which drops them whatever
    /// the watermark: those rows, which no key sealed, would wait in the
    /// files behind another graph's reader. The pass runs; what it serves of
    /// the purges with a cut its end judges ([`Store::history_purge_done`]),
    /// leaving the rest owed. A view cannot be taken beneath a cut once it is
    /// asked ([`Store::as_of`]), so the wait is for the pins taken before it.
    pub fn history_purge_held_by_a_pin(&self) -> bool {
        let (cut, drops) = {
            let owed = self.inner.purge_owed.lock().unwrap_or_else(|e| e.into_inner());
            (owed.taken_cut, owed.drops_taken)
        };
        !drops && self.gc_watermark() < cut
    }

    /// A compaction of every segment — a purge's — retired against
    /// `watermark` ([`Retirement`]): noted for [`Store::history_purge_done`]
    /// to judge the pass by.
    ///
    /// The LOWEST of a take's, not the highest. A compaction is noted under
    /// the take current as its retirement runs, which need not be the take
    /// of the pass it serves: an earlier pass's compaction that loaded its
    /// input before the next take's seal, and retires after that take, is
    /// noted under it with a watermark at or above the new cut, though its
    /// input lacks what the new purge's callers wrote. Kept as the highest,
    /// it vouched for the pass a pin held below its cut, which then removed
    /// the record with the old plaintext still in the files. Kept as the
    /// lowest, any full compaction held below the cut since the take leaves
    /// the pass owed, at the cost of one more pass.
    pub(crate) fn note_full_retirement(&self, watermark: u64) {
        let mut owed = self.inner.purge_owed.lock().unwrap_or_else(|e| e.into_inner());
        let takes = owed.takes;
        owed.retired_full = Some(match owed.retired_full {
            Some((t, w)) if t == takes => (t, w.min(watermark)),
            _ => (takes, watermark),
        });
    }

    /// The pass `pass` ([`Store::history_purge_pass`]) has run to its end:
    /// nothing it was to drop is left in the files, so the record that a
    /// purge is owed is removed ([`history_purge_record`]). A record that
    /// cannot be removed only has the next open run the purge once more.
    /// Whether the pass served what it took; `false` leaves it owed.
    ///
    /// Not when the pass's compaction retired below the purges' cut (the
    /// review of ledgers L-2095 and L-2102): a reader that pinned a point
    /// before the purges' callers committed — a transaction's snapshot, a
    /// view, a span walk or a column read standing between its windows —
    /// held the compaction's watermark below it, and the newest version at
    /// or below that point is kept: an `ENCRYPT`'s old plaintext, a
    /// shredded column's values. The purges stay owed and asked, recorded
    /// beside the log, for a pass once the pin is let go of; nothing is
    /// narrowed. A pass judged by no compaction of every segment since its
    /// take — its caller's own steps — is taken at its word.
    ///
    /// Not while a graph is owed a purge that the pass may not have covered
    /// (ledger L-1863): one asked or owed after the pass's take, whose
    /// deletes may have committed after the pass's compaction cut — however
    /// many takes came since, as a maintenance tick takes a purge before it
    /// learns that this pass still runs, and asks it again after — and one
    /// whose caller owed it and has not asked yet, which is still deleting.
    /// The purges asked, and the record, are narrowed to those graphs: they
    /// stay owed, a stop before they are served leaves the purge to the next
    /// start, and a later pass takes them. A purge that names no graph,
    /// asked since the take, keeps it every graph's.
    pub fn history_purge_done(&self, pass: PurgePass) -> bool {
        let mut owed = self.inner.purge_owed.lock().unwrap_or_else(|e| e.into_inner());
        // The dropped rows went with its compaction, whatever it retired
        // against.
        owed.drops_taken = false;
        if owed
            .retired_full
            .is_some_and(|(takes, watermark)| takes >= pass.takes && watermark < pass.cut)
        {
            self.inner
                .history_purge
                .store(true, std::sync::atomic::Ordering::Release);
            counted!("store.history purges held below their cut by a pin: owed still");
            return false;
        }
        // Whose versions it took is served, but for the graphs asked since
        // its take and those still owed, which it may not have covered.
        let since = |at: u64| at >= pass.takes;
        let every = owed.every_asked_at.is_some_and(since);
        let unasked = owed.unasked.clone();
        owed.asked_at.retain(|g, at| since(*at) || unasked.contains_key(g));
        if !every {
            owed.every_asked_at = None;
        }
        let still: std::collections::BTreeSet<_> = owed.asked_at.keys().copied().collect();
        if every || !still.is_empty() {
            owed.keep_owed(every, still);
            return true;
        }
        owed.scope = PurgeScope::default();
        let Some(path) = owed.path.clone().filter(|_| owed.recorded.is_some()) else {
            return true;
        };
        let removed = match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => engram_log::sync_parent_dir(&path),
        };
        match removed {
            Ok(()) => {
                owed.recorded = None;
                counted!("store.history purge records removed: the pass is done");
            }
            Err(_) => counted!("store.history purge records not removed: the next open purges again"),
        }
        true
    }

    /// Take up the record beside the log at `wal` that a history purge is
    /// owed ([`history_purge_record`]): from this open on, a purge asked is
    /// recorded there, and one recorded before it — asked, and not served
    /// before a stop or a crash, or served by a pass that failed — is asked
    /// again, of the graphs the record names (ledger L-1805). A record whose
    /// presence cannot be told counts as there, and one that does not say
    /// whose history its purge takes as every graph's: a purge run once more
    /// costs a rewrite, one lost leaves what it was to drop in the files.
    fn adopt_history_purge_record(&self, wal: &std::path::Path) {
        let path = history_purge_record(wal);
        let found = path.try_exists().unwrap_or(true);
        let scope = found.then(|| read_history_purge_record(&path));
        let mut owed = self.inner.purge_owed.lock().unwrap_or_else(|e| e.into_inner());
        owed.path = Some(path);
        owed.recorded = scope.clone();
        if let Some(scope) = scope {
            // Exactly what the record says, and what was asked before it was
            // read: the bound on the graphs named is the record's alone.
            owed.scope.every |= scope.every;
            owed.scope.tenants.extend(scope.tenants.iter().copied());
            let takes = owed.takes;
            if scope.every {
                owed.every_asked_at = Some(takes);
            }
            for t in &scope.tenants {
                owed.asked_at.insert(*t, takes);
            }
            // Its callers committed before this open: at or below its clock.
            owed.cut = owed.cut.max(self.inner.visible_ts.load(std::sync::atomic::Ordering::Acquire));
            self.inner
                .history_purge
                .store(true, std::sync::atomic::Ordering::Release);
            counted!("store.history purges owed from before this open");
        }
    }

    /// The realms whose rows the next compaction drops: those queued
    /// ([`Store::drop_realm_rows`]) and, in a store sealing at rest, every
    /// realm its key ring holds shredded — so a restart keeps the drop. A key
    /// table that cannot answer leaves the queued ones only: dropping rows is
    /// never done on a guess.
    pub fn realms_dropped(&self) -> std::collections::BTreeSet<engram_key::Realm> {
        let mut out = self
            .inner
            .dropped_realms
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(ar) = self.inner.at_rest.as_ref() {
            if let Ok(shredded) = ar.ring().shredded_realms() {
                out.extend(shredded);
            }
        }
        out
    }

    /// Forget what this store holds in memory of `realm` (remediation plan
    /// L10): every persisted range index loaded from one of its sidecars —
    /// decrypted, in a store sealing at rest — so a shredded realm's indexes
    /// are not kept, or served, from memory. Returns how many went.
    pub fn forget_realm(&self, realm: engram_key::Realm) -> usize {
        self.forget_persisted_indexes(|(r, _, _, _)| (*r == realm).then_some("of a tenant forgotten"))
    }

    /// [`Store::forget_realm`] for one graph: every persisted range index of
    /// `(realm, ns)` loaded from its sidecars — a `DROP NAMESPACE`
    /// (remediation plan NEW-3), or a graph that has committed since the
    /// open, which no adoption can serve them to again. Returns how many
    /// went.
    pub fn forget_namespace(&self, realm: engram_key::Realm, ns: engram_key::Namespace) -> usize {
        self.forget_persisted_indexes(|(r, n, _, _)| (*r == realm && *n == ns).then_some("of a namespace forgotten"))
    }

    /// [`Store::forget_namespace`] for the persisted range indexes of
    /// `(realm, ns)` that `goes` names a reason for, asked of each one's property
    /// token, its scope — a label's token, or [`PARTITION_WIDE`] — and the
    /// sealed set its file was written over, as the compactions since carried
    /// it ([`Store::carried_index_set`], ledger L-2131): what no adoption can
    /// take. Asked as the set was written, a file a compaction carried to the
    /// graph's set was let go of before the adoption it was carried for.
    /// Asked too of the parts of the set the file was written over, where it
    /// records them, and the index's stamp: what an adoption of a set the
    /// graph has since left is held to (ledger L-2225).
    /// The map is copied only when one goes. Returns how many went.
    pub fn forget_persisted_unless(
        &self,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
        goes: impl Fn(u32, u32, u64, Option<&[(u64, u64)]>, u64) -> Option<&'static str>,
    ) -> usize {
        let gone: BTreeMap<PersistedIndexKey, &'static str> = self
            .inner
            .persisted_indexes
            .load()
            .range((realm, ns, 0, 0)..=(realm, ns, u32::MAX, u32::MAX))
            .filter_map(|(k, (idx, set, parts))| {
                let (_, _, token, scope) = *k;
                goes(token, scope, self.carried_index_set(realm, ns, *set), parts.as_deref(), idx.as_of())
                    .map(|why| (*k, why))
            })
            .collect();
        if gone.is_empty() {
            return 0;
        }
        self.forget_persisted_indexes(|k| gone.get(k).copied())
    }

    /// Whether this store holds a persisted range index of `(realm, ns)` it
    /// loaded from one of the graph's sidecars.
    pub fn holds_persisted_indexes_of(&self, realm: engram_key::Realm, ns: engram_key::Namespace) -> bool {
        self.inner
            .persisted_indexes
            .load()
            .range((realm, ns, 0, 0)..=(realm, ns, u32::MAX, u32::MAX))
            .next()
            .is_some()
    }

    /// Forget every persisted range index of property `token` in the graph
    /// `(realm, ns)` that was loaded, partition-wide and label-scoped alike —
    /// its last index was dropped, or its property encrypted. Whether one
    /// went.
    pub fn forget_persisted_index(&self, realm: engram_key::Realm, ns: engram_key::Namespace, token: u32) -> bool {
        self.forget_persisted_indexes(|(r, n, t, _)| ((*r, *n, *t) == (realm, ns, token)).then_some(PERSISTED_DROPPED)) > 0
    }

    /// Forget the persisted label-scoped range index of `label` over
    /// property `token` in the graph `(realm, ns)`, if one was loaded: its
    /// declaration was dropped while another still covers the property.
    /// Whether one went.
    pub fn forget_persisted_scoped_index(
        &self,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
        label: u32,
        token: u32,
    ) -> bool {
        self.forget_persisted_indexes(|c| (*c == (realm, ns, token, label)).then_some(PERSISTED_DROPPED)) > 0
    }

    /// Forget the persisted partition-wide range index of property `token`
    /// in the graph `(realm, ns)` ([`index_sidecar_name`]), if one was
    /// loaded, and none of the label-scoped ones over it: its file was
    /// retired once each declared label over the property had a file of its
    /// own. Whether one went.
    pub fn forget_persisted_partition_wide_index(
        &self,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
        token: u32,
    ) -> bool {
        self.forget_persisted_indexes(|c| {
            (*c == (realm, ns, token, PARTITION_WIDE)).then_some("over every label, retired for its labels' own files")
        }) > 0
    }

    /// Whether the persisted range index of `label` over property `token` in
    /// the graph `(realm, ns)` — `label` [`PARTITION_WIDE`] for the
    /// partition-wide one — is `idx` itself: a graph's slot that adopted the
    /// store's copy whole shares it with this map, and letting the slot go
    /// frees nothing while the map keeps it (ledger L-1976). Reads no file
    /// and clones nothing.
    pub fn persisted_index_is(
        &self,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
        label: u32,
        token: u32,
        idx: &Arc<crate::index::RangeIndex>,
    ) -> bool {
        self.inner
            .persisted_indexes
            .load()
            .get(&(realm, ns, token, label))
            .is_some_and(|(held, _, _)| Arc::ptr_eq(held, idx))
    }

    /// Forget the persisted range index of `label` over property `token` in
    /// the graph `(realm, ns)` if it is `idx` itself
    /// ([`Store::persisted_index_is`]): the memory reclaim lets go of a slot
    /// that adopted it, and the copy goes with it. Whether it went. The file
    /// stays, for the next open.
    pub fn forget_persisted_index_if(
        &self,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
        label: u32,
        token: u32,
        idx: &Arc<crate::index::RangeIndex>,
    ) -> bool {
        if !self.persisted_index_is(realm, ns, label, token, idx) {
            return false;
        }
        let key = (realm, ns, token, label);
        let mut removed = false;
        self.inner.persisted_indexes.rcu(|cur| {
            removed = cur.get(&key).is_some_and(|(held, _, _)| Arc::ptr_eq(held, idx));
            let mut next = (**cur).clone();
            if removed {
                next.remove(&key);
            }
            next
        });
        if removed {
            counted!("store.persisted indexes forgotten", 1);
        }
        removed
    }

    /// The persisted range indexes of `(realm, ns)` that nothing but this
    /// store holds — loaded from the graph's sidecars at open and adopted by
    /// no slot since, or left behind by a slot that took a copy of its own
    /// — each with its label (or [`PARTITION_WIDE`]), its property and an
    /// estimate of its bytes, in key order. They serve no seek until one
    /// adopts them: what the memory reclaim may let go of before anything a
    /// statement reads (ledger L-1976). A copy a slot or a statement holds
    /// is not among them. Reads no file and clones no index.
    pub fn persisted_unheld(&self, realm: engram_key::Realm, ns: engram_key::Namespace) -> Vec<(u32, u32, u64)> {
        let map = self.inner.persisted_indexes.load();
        map.range((realm, ns, 0, 0)..=(realm, ns, u32::MAX, u32::MAX))
            .filter(|(_, (idx, _, _))| Arc::strong_count(idx) == 1)
            .map(|((_, _, token, label), (idx, _, _))| (*label, *token, idx.approx_bytes() as u64))
            .collect()
    }

    /// [`Store::persisted_unheld`] for every graph at once: each graph that
    /// has such copies, with how many and their bytes, in coordinate order.
    ///
    /// An open loads every graph's sidecars in its directory, whether or not
    /// anything opens the graph, so the copies of a tenant not opened since,
    /// or of one whose graph its server has let go of, serve no seek and are
    /// found by no graph's own look: the memory reclaim asks here, before
    /// anything a statement reads (ledger L-1976's review), copy by copy
    /// ([`Store::persisted_unheld_copies`]), and the memory line says what
    /// this sums. One pass over the map, reading no file and cloning no
    /// index: at thousands of tenants (owner item 48), a walk of an ordered
    /// map of a few entries each.
    pub fn persisted_unheld_by_graph(&self) -> Vec<(engram_key::Realm, engram_key::Namespace, usize, u64)> {
        let map = self.inner.persisted_indexes.load();
        let mut out: Vec<(engram_key::Realm, engram_key::Namespace, usize, u64)> = Vec::new();
        for ((realm, ns, _, _), (idx, _, _)) in map.iter() {
            if Arc::strong_count(idx) != 1 {
                continue;
            }
            let bytes = idx.approx_bytes() as u64;
            match out.last_mut() {
                Some((r, n, count, held)) if (*r, *n) == (*realm, *ns) => {
                    *count += 1;
                    *held = held.saturating_add(bytes);
                }
                _ => out.push((*realm, *ns, 1, bytes)),
            }
        }
        out
    }

    /// Note that an adoption took the persisted range index of `(realm,
    /// ns)` over property `token` in `scope` (a label's token, or
    /// [`PARTITION_WIDE`]): taken, it is not held for adoption
    /// ([`Store::persisted_held_for_adoption`], ledger L-2225).
    pub fn note_persisted_adopted(&self, realm: engram_key::Realm, ns: engram_key::Namespace, token: u32, scope: u32) {
        self.inner
            .adopted_persisted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((realm, ns, token, scope));
        self.inner
            .persisted_ends
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((realm, ns, token, scope), PersistedEnd::Adopted);
    }

    /// The range-index files this store loaded that are held for adoption —
    /// neither taken by an adoption ([`Store::note_persisted_adopted`]) nor
    /// let go of, and held by nothing else — every graph's: how many, and
    /// an estimate of their bytes (ledger L-2225). A part of
    /// [`Store::persisted_unheld_by_graph`]'s, which the memory line names as
    /// its own figure; the memory reclaim lets them go with the other copies
    /// nothing holds ([`Store::forget_persisted_unheld_in`]). One pass over
    /// the map, reading no file.
    #[must_use]
    pub fn persisted_held_for_adoption(&self) -> (usize, u64) {
        let map = self.inner.persisted_indexes.load();
        let adopted = self.inner.adopted_persisted.lock().unwrap_or_else(|e| e.into_inner());
        map.iter()
            .filter(|(key, (idx, _, _))| Arc::strong_count(idx) == 1 && !adopted.contains(*key))
            .fold((0usize, 0u64), |(n, b), (_, (idx, _, _))| (n + 1, b.saturating_add(idx.approx_bytes() as u64)))
    }

    /// [`Store::persisted_unheld`] for every graph at once, copy by copy:
    /// each persisted range index nothing but this store holds, with its
    /// graph, its label (or [`PARTITION_WIDE`]), its property and an
    /// estimate of its bytes, in key order. What the memory reclaim plans
    /// its store-wide take over, every tenant's whether or not its graph is
    /// open, before it lets the copies it picks go in one call
    /// ([`Store::forget_persisted_unheld_in`], ledger L-1976). One pass over
    /// the map, reading no file and cloning no index.
    pub fn persisted_unheld_copies(&self) -> Vec<(engram_key::Realm, engram_key::Namespace, u32, u32, u64)> {
        let map = self.inner.persisted_indexes.load();
        map.iter()
            .filter(|(_, (idx, _, _))| Arc::strong_count(idx) == 1)
            .map(|((realm, ns, token, label), (idx, _, _))| (*realm, *ns, *label, *token, idx.approx_bytes() as u64))
            .collect()
    }

    /// Forget the persisted range indexes of `(realm, ns)` that nothing but
    /// this store holds ([`Store::persisted_unheld`]), in key order, until
    /// `bytes` of them have gone: how many went, and their bytes. One that
    /// holds nothing frees nothing, and is kept. Under memory pressure
    /// (ledger L-1976); the files stay, and the next open loads them again.
    /// One a slot adopted meanwhile is kept.
    pub fn forget_persisted_unheld(&self, realm: engram_key::Realm, ns: engram_key::Namespace, bytes: u64) -> (usize, u64) {
        let mut picked: Vec<(engram_key::Realm, engram_key::Namespace, u32, u32)> = Vec::new();
        let mut sized = 0u64;
        for (label, token, held) in self.persisted_unheld(realm, ns) {
            if sized >= bytes {
                break;
            }
            if held > 0 {
                sized = sized.saturating_add(held);
                picked.push((realm, ns, label, token));
            }
        }
        self.forget_persisted_unheld_in(&picked)
    }

    /// Forget each of the persisted range indexes `keys` names — its graph,
    /// its label (or [`PARTITION_WIDE`]) and its property — that nothing but
    /// this store holds still: how many went, and their bytes. All of them
    /// in one swap of the map, so the map is copied once whatever the keys
    /// name: the memory reclaim's store-wide take names thousands of
    /// tenants' copies at once (owner item 48), and a swap for each graph
    /// was a copy of every tenant's copies for each tenant, seconds of work
    /// on the reclaim's thread at 10,000 (ledger L-1976's second review).
    /// One a slot adopted meanwhile is kept. Under memory pressure; the
    /// files stay, and the next open loads them again.
    pub fn forget_persisted_unheld_in(
        &self,
        keys: &[(engram_key::Realm, engram_key::Namespace, u32, u32)],
    ) -> (usize, u64) {
        // As the map keys them: the property before the label.
        let keys: BTreeSet<(engram_key::Realm, engram_key::Namespace, u32, u32)> =
            keys.iter().map(|(realm, ns, label, token)| (*realm, *ns, *token, *label)).collect();
        let unheld = |map: &PersistedIndexes| {
            keys.iter()
                .filter_map(|key| map.get_key_value(key))
                .filter(|(_, (idx, _, _))| Arc::strong_count(idx) == 1)
                .map(|(key, (idx, _, _))| (*key, idx.approx_bytes() as u64))
                .collect::<BTreeMap<_, u64>>()
        };
        // Nothing named to go: the map is not copied to remove nothing.
        if unheld(&self.inner.persisted_indexes.load()).is_empty() {
            return (0, 0);
        }
        let (mut n, mut freed) = (0usize, 0u64);
        let mut went = Vec::new();
        self.inner.persisted_indexes.rcu(|cur| {
            // Judged on the map as it stands, before the copy below counts
            // each index it keeps once more: one a slot took since is kept.
            let gone = unheld(cur);
            n = gone.len();
            went = gone.keys().map(|key| (*key, "for want of memory")).collect();
            freed = gone.values().fold(0u64, |a, b| a.saturating_add(*b));
            cur.iter()
                .filter(|(key, _)| !gone.contains_key(key))
                .map(|(key, held)| (*key, held.clone()))
                .collect::<PersistedIndexes>()
        });
        if n > 0 {
            counted!("store.persisted indexes forgotten", n as u64);
            self.note_persisted_let_go(&went);
        }
        (n, freed)
    }

    /// Hold `loaded` beside the persisted range indexes this store holds, as
    /// an open holds those it loaded from its graphs' sidecars: each keyed by
    /// its graph, its label (or [`PARTITION_WIDE`]) and its property, in that
    /// order, and written over the sealed set 0. For the memory reclaim's
    /// test at 10,000 tenants (owner item 48, ledger L-1976), whose copies a
    /// directory of sidecars would take tens of thousands of synced files to
    /// make. Only in a build with the `fault-hooks-for-test` feature: a build
    /// that serves holds only what it loaded from a file its seal or its
    /// binding vouched for.
    #[doc(hidden)]
    #[cfg(any(test, feature = "fault-hooks-for-test"))]
    pub fn load_persisted_indexes_for_test(
        &self,
        loaded: Vec<((engram_key::Realm, engram_key::Namespace, u32, u32), crate::index::RangeIndex)>,
    ) {
        let loaded: Vec<_> = loaded
            .into_iter()
            .map(|((realm, ns, label, token), idx)| ((realm, ns, token, label), Arc::new(idx)))
            .collect();
        self.inner.persisted_indexes.rcu(|cur| {
            let mut next = (**cur).clone();
            for (key, idx) in &loaded {
                next.insert(*key, (Arc::clone(idx), 0, None));
            }
            next
        });
        // Each loaded is held for adoption, as an open's.
        let mut adopted = self.inner.adopted_persisted.lock().unwrap_or_else(|e| e.into_inner());
        for (key, _) in &loaded {
            adopted.remove(key);
        }
        drop(adopted);
        let mut each = self.inner.persisted_loaded.lock().unwrap_or_else(|e| e.into_inner());
        for ((realm, ns, _, _), _) in &loaded {
            *each.entry((*realm, *ns)).or_default() += 1;
        }
    }

    fn forget_persisted_indexes(
        &self,
        gone: impl Fn(&(engram_key::Realm, engram_key::Namespace, u32, u32)) -> Option<&'static str>,
    ) -> usize {
        let mut removed = Vec::new();
        self.inner.persisted_indexes.rcu(|cur| {
            // Taken again from the start where another swap came between.
            removed.clear();
            let mut next = (**cur).clone();
            next.retain(|k, _| match gone(k) {
                Some(why) => {
                    removed.push((*k, why));
                    false
                }
                None => true,
            });
            next
        });
        if !removed.is_empty() {
            counted!("store.persisted indexes forgotten", removed.len() as u64);
            self.note_persisted_let_go(&removed);
        }
        removed.len()
    }

    /// Note that a look asked for the persisted range index of `(realm, ns)`
    /// over property `token` in `scope` (a label's token, or
    /// [`PARTITION_WIDE`]) and refused it, saying `why`
    /// ([`Store::persisted_ends`]). One adopted since, or before, stays so.
    pub fn note_persisted_refused(
        &self,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
        token: u32,
        scope: u32,
        why: &'static str,
    ) {
        let mut ends = self.inner.persisted_ends.lock().unwrap_or_else(|e| e.into_inner());
        let end = ends.entry((realm, ns, token, scope)).or_insert(PersistedEnd::Refused(why));
        if *end != PersistedEnd::Adopted {
            *end = PersistedEnd::Refused(why);
        }
    }

    /// Note, of the persisted range indexes `gone`, which left the map, those
    /// no look had asked for ([`Store::persisted_ends`]).
    fn note_persisted_let_go(&self, gone: &[(PersistedIndexKey, &'static str)]) {
        let mut ends = self.inner.persisted_ends.lock().unwrap_or_else(|e| e.into_inner());
        let mut unasked = 0u64;
        for (key, why) in gone {
            ends.entry(*key).or_insert_with(|| {
                unasked += 1;
                PersistedEnd::LetGo(why)
            });
        }
        drop(ends);
        if unasked > 0 {
            counted!("store.persisted indexes let go of before a look asked for them", unasked);
            PERSISTED_INDEXES_LET_GO_UNASKED.fetch_add(unasked, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// What became of each range-index file of `(realm, ns)` this store's
    /// open loaded (ledger L-2707). Reads no file.
    #[must_use]
    pub fn persisted_ends(&self, realm: engram_key::Realm, ns: engram_key::Namespace) -> PersistedEnds {
        let span = (realm, ns, 0, 0)..=(realm, ns, u32::MAX, u32::MAX);
        let mut out = PersistedEnds {
            loaded: self
                .inner
                .persisted_loaded
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&(realm, ns))
                .copied()
                .unwrap_or(0),
            ..PersistedEnds::default()
        };
        // The map before the ends: one that leaves it between the two reads
        // is told once, by its end.
        let map = self.inner.persisted_indexes.load();
        let ends = self.inner.persisted_ends.lock().unwrap_or_else(|e| e.into_inner());
        let written = self.inner.persisted_written.lock().unwrap_or_else(|e| e.into_inner());
        for (key, end) in ends.range(span.clone()) {
            match end {
                PersistedEnd::Adopted => {
                    out.adopted += 1;
                    if let Some(&at) = written.get(key) {
                        let (oldest, newest) = out.adopted_written.unwrap_or((at, at));
                        out.adopted_written = Some((oldest.min(at), newest.max(at)));
                    }
                }
                PersistedEnd::Refused(why) => *out.refused.entry(why).or_default() += 1,
                PersistedEnd::LetGo(why) => *out.let_go.entry(why).or_default() += 1,
            }
        }
        out.left = map.range(span).filter(|(key, _)| !ends.contains_key(*key)).count();
        out
    }

    /// What this store's open did with the range-index sidecars in its
    /// directory (ledger L-2225): all zero for a store opened from none.
    pub fn index_sidecars_at_open(&self) -> IndexSidecarsAtOpen {
        self.inner.index_sidecars_at_open.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Whether the open found the file of `label`'s range index over property
    /// `token` in the graph `(realm, ns)` and did not load it, and it was not
    /// written since. Its header may name the graph's sealed set all the same,
    /// so a persist that asks only that takes it for one a start adopts, and
    /// each start builds the index again ([`scoped_index_sidecar_set`]).
    pub fn index_file_not_loaded(&self, realm: engram_key::Realm, ns: engram_key::Namespace, label: u32, token: u32) -> bool {
        self.inner.index_files_not_loaded.lock().unwrap_or_else(|e| e.into_inner()).contains(&(realm, ns, token, label))
    }

    /// The file [`Store::index_file_not_loaded`] says was not loaded is written
    /// again.
    pub fn note_index_file_written(&self, realm: engram_key::Realm, ns: engram_key::Namespace, label: u32, token: u32) {
        self.inner.index_files_not_loaded.lock().unwrap_or_else(|e| e.into_inner()).remove(&(realm, ns, token, label));
    }

    /// A property index persisted at open (index-at-seal), if any — a reader
    /// consults this before rebuilding, through
    /// [`Store::persisted_index_with_set`], and holds it to the set its file
    /// was written over.
    ///
    /// `token` is the caller's OWN property token, which is only meaningful
    /// inside `(realm, ns)`: the same number names an unrelated property in
    /// another graph, so the coordinate is part of the lookup, not a filter
    /// applied after it.
    pub fn persisted_index(
        &self,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
        token: u32,
    ) -> Option<Arc<crate::index::RangeIndex>> {
        self.persisted_index_with_set(realm, ns, token).map(|(idx, _)| idx)
    }

    /// [`Store::persisted_index`], with the sealed set of its graph its file
    /// was written over: what [`Store::sealed_set_id_within`] said of the
    /// graph's span when it was persisted, with none of the graph's rows in
    /// the tail (remediation plan M39, from NEW-5), or the set the
    /// compactions since carried it to ([`Store::carried_index_set`], ledger
    /// L-2131). The index describes the graph while that is the graph's set
    /// still and the tail holds none of its rows; another tenant's writes
    /// move neither.
    pub fn persisted_index_with_set(
        &self,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
        token: u32,
    ) -> Option<(Arc<crate::index::RangeIndex>, u64)> {
        if !key_view::admit_read_at(self.views(), realm, ns) {
            return None;
        }
        self.inner
            .persisted_indexes
            .load()
            .get(&(realm, ns, token, PARTITION_WIDE))
            .map(|(idx, set, _)| (Arc::clone(idx), self.carried_index_set(realm, ns, *set)))
    }

    /// [`Store::persisted_index_with_set`] for the label-scoped index of
    /// `label` over property `token` ([`scoped_index_sidecar_name`]): the
    /// index a declaration names, persisted as the warm built it, served to
    /// its label's slot as it is.
    pub fn persisted_scoped_index_with_set(
        &self,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
        label: u32,
        token: u32,
    ) -> Option<(Arc<crate::index::RangeIndex>, u64)> {
        if !key_view::admit_read_at(self.views(), realm, ns) {
            return None;
        }
        self.inner
            .persisted_indexes
            .load()
            .get(&(realm, ns, token, label))
            .map(|(idx, set, _)| (Arc::clone(idx), self.carried_index_set(realm, ns, *set)))
    }

    /// The parts of the sealed set the file of the persisted range index of
    /// `label` (or [`PARTITION_WIDE`]) over property `token` in the graph
    /// `(realm, ns)` was written over, as the open read and checked them
    /// ([`SetParts`], ledger L-2225): what a graph's adoption reads the
    /// segments of a set it has since left by. `None` where no such index is
    /// held, or its file records no parts.
    pub fn persisted_index_parts(
        &self,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
        label: u32,
        token: u32,
    ) -> SetParts {
        if !key_view::admit_read_at(self.views(), realm, ns) {
            return None;
        }
        self.inner
            .persisted_indexes
            .load()
            .get(&(realm, ns, token, label))
            .and_then(|(_, _, parts)| parts.clone())
    }

    /// Write a property index to `dir/idx-<realm><ns>-<token>.idx` (atomic
    /// tmp+rename), so a later [`Store::open_paged_dir`] loads it instead of
    /// rebuilding. The coordinate and the token together name the file — the
    /// token alone is not unique across the graphs that share one directory;
    /// the index carries its own vintage + BLAKE3.
    ///
    /// `parts` are the segments of the graph's sealed set the index
    /// describes, each by its seal sequence and greatest commit timestamp:
    /// what [`Store::sealed_set_parts_within`] says of the graph's span while
    /// none of its rows is in the tail. The file records the set they are
    /// the identity of ([`Store::sealed_set_id_of`]) and the parts beside it
    /// (ledger L-2225), and a reader serves the index whole while that set
    /// is the graph's set still (remediation plan M39, from NEW-5): the
    /// store's clock, which was the vintage, moves with every tenant's write.
    /// Once the graph has left the set, the parts are what tells a start
    /// whether its segments still stand, so that the index can be caught up
    /// over what followed them.
    ///
    /// With `at_rest`, the file is sealed under its graph's namespace key and
    /// bound to its own name, its set and the set's parts: a range index is
    /// its property's values IN SORTED ORDER, which is exactly what
    /// encryption at rest must not leave on a disk. Its vintage is inside the
    /// envelope, so the name, the set, the parts and the vintage are
    /// authenticated together.
    ///
    /// Without it, the file is written in the clear, and its name is bound
    /// to its vintage, its set, the set's parts and its entries by
    /// `index_sidecar_binding` — so a file renamed or copied to another
    /// graph's name, which may carry the same vintage and set, is refused
    /// rather than served to that graph (remediation plan NEW-5).
    #[allow(clippy::too_many_arguments)]
    pub fn write_index_sidecar(
        dir: &std::path::Path,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
        token: u32,
        idx: &crate::index::RangeIndex,
        parts: &[(u64, u64)],
        at_rest: Option<&at_rest::AtRest>,
        bulk: &BulkWrite,
    ) -> std::io::Result<()> {
        Self::write_index_sidecar_named(dir, &index_sidecar_name(realm, ns, token), realm, ns, idx, parts, at_rest, bulk)
    }

    /// [`Store::write_index_sidecar`] for the label-scoped index of `label`
    /// over property `token`, under its own name
    /// ([`scoped_index_sidecar_name`]): sealed, or bound, to that name as
    /// the partition-wide file is to its own, so a file renamed to another
    /// label's or property's name is refused.
    #[allow(clippy::too_many_arguments)]
    pub fn write_scoped_index_sidecar(
        dir: &std::path::Path,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
        label: u32,
        token: u32,
        idx: &crate::index::RangeIndex,
        parts: &[(u64, u64)],
        at_rest: Option<&at_rest::AtRest>,
        bulk: &BulkWrite,
    ) -> std::io::Result<()> {
        let name = scoped_index_sidecar_name(realm, ns, label, token);
        Self::write_index_sidecar_named(dir, &name, realm, ns, idx, parts, at_rest, bulk)
    }

    /// Write a range-index sidecar under `name`, which binds it, over the
    /// sealed set `parts` are the segments of: its magic, the set, the
    /// parts, then the binding and the image, or the envelope.
    #[allow(clippy::too_many_arguments)]
    fn write_index_sidecar_named(
        dir: &std::path::Path,
        name: &str,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
        idx: &crate::index::RangeIndex,
        parts: &[(u64, u64)],
        at_rest: Option<&at_rest::AtRest>,
        bulk: &BulkWrite,
    ) -> std::io::Result<()> {
        let path = dir.join(name);
        let tmp = path.with_extension("idxtmp");
        let plain = idx.to_bytes();
        let set = Self::sealed_set_id_of(parts);
        let header = encode_sidecar_parts(parts);
        let bytes = match at_rest {
            None => {
                let binding = index_sidecar_binding(name, idx.as_of(), set, Some(parts), &plain).ok_or_else(|| {
                    std::io::Error::other("a range index image too short to carry its own hash")
                })?;
                let mut out =
                    Vec::with_capacity(BOUND_PARTS_SIDECAR_MAGIC.len() + 8 + header.len() + binding.len() + plain.len());
                out.extend_from_slice(BOUND_PARTS_SIDECAR_MAGIC);
                out.extend_from_slice(&set.to_le_bytes());
                out.extend_from_slice(&header);
                out.extend_from_slice(&binding);
                out.extend_from_slice(&plain);
                out
            }
            Some(ar) => {
                let ct = ar
                    .seal_sidecar(realm, ns, &index_sidecar_sealed_name(name, set, Some(parts)), &plain)
                    .map_err(std::io::Error::other)?;
                let mut out = SEALED_PARTS_SIDECAR_MAGIC.to_vec();
                out.extend_from_slice(&set.to_le_bytes());
                out.extend_from_slice(&header);
                out.extend_from_slice(&ct);
                out
            }
        };
        // A bulk background write (`crate::bulk`): an index image is its
        // property's every value, hundreds of megabytes on a large graph. Its
        // pieces are the sealed (or bound) bytes above: pacing changes when
        // they reach the file, never what they are. The last piece is synced
        // with the file, BEFORE the rename, as a spilled segment's bytes are
        // (`sst::write_segment_file_with`): a rename can reach the disk ahead
        // of the data it names, and a power loss between them would leave a
        // torn file under the sidecar's name — refused by its binding or its
        // seal, but rebuilt where nothing needed rebuilding.
        {
            let mut f = std::fs::File::create(&tmp)?;
            bulk.write_all(&mut f, &bytes)?;
            f.sync_all()?;
        }
        counted!("store.index sidecar temporary synced");
        crash_point("store.between_index_sidecar_sync_and_rename");
        std::fs::rename(&tmp, &path)?;
        // Synced after the rename, as every rename is (remediation plan M18).
        engram_log::sync_parent_dir(&path)
    }

    /// The sealed segments, for the on-disk-format round-trip test (M0). Not a
    /// public read path — segments are an implementation detail of the LSM.
    #[cfg(test)]
    pub(crate) fn sealed_segments_for_test(&self) -> Vec<std::sync::Arc<SealedSegment>> {
        self.sealed().segments.clone()
    }

    /// Rewrite every sealed segment to a file in `dir` and swap the sealed set
    /// to PAGED backings reading those files through `cache` — the M1.1
    /// differential harness. After this, the SAME public read API serves from
    /// disk-via-cache; results must equal the resident answers.
    #[cfg(test)]
    pub(crate) fn rebind_sealed_paged(
        &self,
        dir: &std::path::Path,
        cache: std::sync::Arc<crate::paged::BlockCache>,
    ) {
        let sealed = self.sealed();
        let mut new_segs: Vec<std::sync::Arc<SealedSegment>> = Vec::new();
        for seg in &sealed.segments {
            let resident = seg.as_resident().expect("rebind expects resident segments");
            let path = dir.join(format!("seg-{}.seg", resident.seq));
            crate::sst::write_segment_file_with(resident, &path, self.inner_at_rest())
                .expect("write segment to disk");
            new_segs.push(std::sync::Arc::new(
                SealedSegment::open_paged_with(&path, std::sync::Arc::clone(&cache), self.inner_at_rest())
                    .expect("open paged"),
            ));
        }
        drop(sealed);
        self.inner
            .sealed
            .store(std::sync::Arc::new(Sealed { segments: new_segs }));
    }

    /// Pin the current commit timestamp for a long-lived snapshot reader.
    ///
    /// While the guard lives, compaction may not retire any version the reader
    /// could ask for at this timestamp. This is the plan's named contention
    /// scenario — "a long-running reader pinning the GC watermark" — made a
    /// first-class object instead of an accident: the pin is explicit, counted,
    /// and released by Drop, so a leaked reader is a visible pin rather than an
    /// invisible correctness dependency.
    pub fn pin_snapshot(&self) -> SnapshotPin {
        // The clock is read UNDER the pins latch. Read before it, a commit
        // and a compaction could both land in between: the compaction's
        // watermark (taken under the same latch, with no pin yet) would sit
        // ABOVE this pin's timestamp, and retire the very versions the pinned
        // reader is about to ask for.
        let mut pins = self.pins_mut();
        let ts = self.now_ts();
        *pins.entry(ts).or_insert(0) += 1;
        drop(pins);
        SnapshotPin {
            store: self.clone(),
            ts,
        }
    }

    /// Pin a span walk's point, `ts` or the clock if that is sooner, for as
    /// long as the guard lives: the point, and the guard (ledger L-2095's
    /// review). A walk that reads a window at a time reads the sealed set
    /// again whenever a seal or a compaction moves it, and with nothing
    /// pinned a compaction retires at the clock: a version at or below the
    /// walk's point that a newer one shadows is gone from the set the walk
    /// reads next. Pinned, no compaction's watermark passes the point, and
    /// the walk answers as a scan at its point does.
    ///
    /// The clock is read and the pin taken UNDER the pins latch, as
    /// [`Store::pin_snapshot`] takes it, and against the floor of what
    /// compactions have retired, as [`Store::as_of`] checks it: a point
    /// below that floor is not pinned — what the walk would read there may
    /// already be gone, as it was before — and is counted.
    ///
    /// Every windowed span walk and every streamed column read pins, for as
    /// long as it runs: a warm's builds for thousands of seconds. A pin holds
    /// a history purge's compaction below it as a transaction's snapshot
    /// does, and the purge is then left owed rather than recorded as done
    /// ([`Store::history_purge_done`]), and waits for the pin to be let go of
    /// ([`Store::history_purge_held_by_a_pin`]).
    fn pin_walk(&self, ts: u64) -> (u64, Option<WalkPin<'_>>) {
        let mut pins = self.pins_mut();
        let ts = ts.min(self.now_ts());
        if ts < self.inner.retired_below.load(std::sync::atomic::Ordering::Acquire) {
            drop(pins);
            counted!("store.span walk unpinned: its point is below the retired floor");
            return (ts, None);
        }
        *pins.entry(ts).or_insert(0) += 1;
        (ts, Some(WalkPin { store: self, ts }))
    }

    /// The GC watermark: the oldest pinned timestamp, or the current clock
    /// when nothing is pinned. Everything strictly reachable only by readers
    /// BELOW the watermark is retirable.
    pub fn gc_watermark(&self) -> u64 {
        self.pins_mut()
            .keys()
            .next()
            .copied()
            .unwrap_or_else(|| self.now_ts())
    }

    /// What survives compaction for ONE key, in ascending-ts order.
    ///
    /// Extracted so the resident compactor and the streaming paged one cannot
    /// diverge: the rule that decides what a reader can still reach is the one
    /// place where a difference between them would be a silent wrong answer
    /// rather than a performance difference.
    ///
    /// `shadowing_base` says whether an UNTOUCHED older segment still holds
    /// this key. It is always false for a FULL compaction (nothing is left
    /// untouched), which is why the streaming path can pass `false`.
    fn retain_chain(
        chain: Vec<Version>,
        watermark: u64,
        shadowing_base: bool,
        retired: &mut u64,
    ) -> Vec<Version> {
        let mut kept: Vec<Version> = Vec::new();
        let mut newest_at_or_below: Option<Version> = None;
        // Walk newest -> oldest (the chain is stored ascending).
        for v in chain.into_iter().rev() {
            if v.commit_ts > watermark {
                kept.push(v);
            } else if newest_at_or_below.is_none() {
                newest_at_or_below = Some(v);
            } else {
                *retired += 1;
                sometimes!("store.compaction retired a version", true);
            }
        }
        if let Some(v) = newest_at_or_below {
            if v.value.is_none() {
                if shadowing_base {
                    sometimes!("store.compaction kept a tombstone over the base", true);
                    kept.push(v);
                } else {
                    *retired += 1;
                    sometimes!("store.compaction purged a tombstone", true);
                }
            } else {
                kept.push(v);
            }
        }
        kept.reverse(); // collected newest -> oldest; stored ascending
        kept
    }

    /// Merge every sealed segment into one, retiring versions no reader can
    /// reach. The tail and the log are untouched: compaction is a SEGMENT
    /// LAYOUT event — the log stays the full durable history, which is what
    /// keeps PITR able to reach states compaction has retired from the live
    /// tree.
    ///
    /// Retention per key, against the watermark W:
    ///
    ///  - every version with `ts > W` is kept — a current reader may ask;
    ///  - the NEWEST version with `ts <= W` is kept, because a reader pinned
    ///    exactly at W still resolves to it;
    ///  - …unless that version is a TOMBSTONE: with every older version
    ///    already retired, absence-by-missing and absence-by-tombstone answer
    ///    identically for every reachable timestamp, so the tombstone itself
    ///    retires — whether or not newer versions survive above it. (The first
    ///    version additionally required "nothing newer survives"; a canary
    ///    showed that condition distinguishes NOTHING a reader can observe,
    ///    and an unobservable branch is dead logic wearing a safety look.)
    ///    This is the only place a tombstone dies, and it is gated on the same
    ///    watermark as everything else.
    ///
    /// Returns (versions retired, keys dropped entirely).
    ///
    /// # Online
    ///
    /// The merge runs WITHOUT the hot lock. Segments are immutable `Arc`s, so
    /// reading them needs no latch; writes meanwhile land in the tail, which
    /// this never touches; and a seal meanwhile only APPENDS a segment, which
    /// is carried over at the swap. The lock is held twice, briefly: to take
    /// the watermark, the segment seq and the sealed set at the start, and to
    /// swap the compacted set in at the end. The first version held it for
    /// the whole merge — every reader and writer stalled for the duration of
    /// an O(corpus) rewrite, which is why nothing called it in production.
    ///
    /// The watermark taken at the start stays safe for the whole merge: a
    /// reader pins at the clock of the moment it pins, which is at or past the
    /// watermark, and the newest version at or below the watermark is kept.
    /// The seq taken at the start keeps segments ascending: everything merged
    /// is older than any segment sealed during the merge.
    pub fn compact(&self) -> (u64, u64) {
        self.compact_tiered(false)
    }

    /// [`Store::compact`] of EVERY resident segment, whatever its tier — the
    /// base included: what a history purge needs (remediation plan L10), as
    /// a dominant base kept untouched would keep every superseded version in
    /// it. A paged segment is still never merged here; a paged store purges
    /// with [`Store::compact_paged_purging`], which rewrites every segment.
    pub fn compact_all(&self) -> (u64, u64) {
        self.compact_tiered(true)
    }

    fn compact_tiered(&self, full: bool) -> (u64, u64) {
        let _one = self
            .inner
            .compacting
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (retirement, seq, old) = {
            let retirement = self.retirement();
            // A purge's compaction: what it retires against judges the pass
            // (`Store::history_purge_done`).
            if full {
                self.note_full_retirement(retirement.watermark);
            }
            // The sealed set and the seq are taken together under the swap
            // latch: a seal landing between them would take a LOWER seq than
            // the merged run that ends up before it, and a durable reopen
            // (which orders segments by seq) would then let the older merged
            // run shadow the newer seal.
            let _swap = self
                .inner
                .sealed_swap
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let old = self.inner.sealed.load_full();
            if old.segments.is_empty() {
                return (0, 0);
            }
            let seq = self
                .inner
                .next_segment_seq
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            (retirement, seq, old)
        };

        // ── Tiering: merge the YOUNG run, keep a dominant base ──────────────
        //
        // The first version merged every segment every time: O(corpus) per
        // compaction, and under a write load a seal landed every few seconds,
        // so the merge was re-triggered before it finished — 22 s rewrites,
        // back to back, of a corpus that had changed by 1%. Walking from the
        // newest segment, the young run grows until the next-older segment is
        // more than TWICE everything younger combined; that segment and
        // everything below it is the base and is left alone. The base is merged
        // only when the young run reaches half its size — amortised O(n log n)
        // over a store's life, the classic size-tiered shape at ratio 2. A
        // paged (on-disk) segment counts as infinitely large, so it is always
        // base.
        let sizes: Vec<usize> = old
            .segments
            .iter()
            .map(|s| s.as_resident().map_or(usize::MAX, Segment::len))
            .collect();
        let mut young_from = old.segments.len();
        let mut young_total = 0usize;
        while young_from > 0 {
            let j = young_from - 1;
            if young_from < old.segments.len() && sizes[j] > young_total.saturating_mul(2) {
                break;
            }
            young_total = young_total.saturating_add(sizes[j]);
            young_from = j;
        }
        // A shredded realm's rows are dropped at compaction (remediation plan
        // L10), and a base left untouched would keep them — and resurface
        // older versions of a key the merge dropped. So a resident base that
        // holds a dropped realm's rows is merged too, once: after it, the
        // base holds none.
        let dropped = self.rows_dropped();
        if young_from > 0
            && !dropped.is_empty()
            && old.segments[..young_from].iter().all(|s| s.as_resident().is_some())
            && old.segments[..young_from].iter().any(|s| {
                dropped
                    .spans()
                    .iter()
                    .any(|(lo, hi)| s.may_hold_in(lo, hi.as_deref()))
            })
        {
            counted!("store.compaction merged its base to drop shredded rows");
            young_from = 0;
        }
        if full && old.segments[..young_from].iter().all(|s| s.as_resident().is_some()) {
            young_from = 0;
        }
        let base: Vec<std::sync::Arc<SealedSegment>> = old.segments[..young_from].to_vec();
        if !base.is_empty() {
            sometimes!("store.compaction kept a base tier", true);
        }

        // The newest commit the merge is given: what its output covers, the
        // versions it purges included (`Segment::covering`).
        let stamp = old.segments[young_from..]
            .iter()
            .map(|seg| seg.max_commit_ts())
            .max()
            .unwrap_or(0);

        // Merge the young segments OLDEST first so chains concatenate in the
        // ascending-ts order the store keeps everywhere (segment N+1 is
        // strictly newer than N). Clone (not consume): a reader may still hold
        // these `Arc<Segment>`s.
        let mut merged: BTreeMap<LogicalKey, Vec<Version>> = BTreeMap::new();
        for seg in &old.segments[young_from..] {
            for (key, chain) in seg.cloned_entries() {
                merged.entry(key).or_default().extend(chain);
            }
        }

        let mut retired = 0u64;
        let mut dropped_keys = 0u64;
        let mut out: BTreeMap<LogicalKey, Vec<Version>> = BTreeMap::new();
        // What the base's reads below count of its segments goes to the
        // totals as the merge's keys are done (the format probe counter,
        // `Probe`): a filter on the base would answer them as it answers a
        // statement's.
        let probes = ProbeFlush;
        for (key, chain) in merged {
            if dropped.drops(&key) {
                retired += chain.len() as u64;
                dropped_keys += 1;
                continue;
            }
            // Absence-by-missing == absence-by-tombstone for every reachable ts
            // — PROVIDED nothing older survives anywhere. Within the young run
            // every older version is retired below; the base is untouched, so a
            // version there would resurface the moment the tombstone went.
            let shadowing_base = base
                .iter()
                .rev()
                .any(|b| b.get_at(&key, u64::MAX).is_some());
            let kept = Self::retain_chain(chain, retirement.of(&key), shadowing_base, &mut retired);
            if kept.is_empty() {
                dropped_keys += 1;
            } else {
                out.insert(key, kept);
            }
        }
        drop(probes);

        // The base stays in front, untouched; the merged young run follows it
        // (its seq was taken after every young segment's, so order holds).
        //
        // It covers the newest commit it was given, not only the newest
        // version it kept (ledger L-1949). In a store that spills, it goes to
        // a file the log is checkpointed behind, and a restart sets its clock
        // and its point-in-time floor from what the files say: from the
        // newest version kept, a view below what this merge retired was
        // taken after a restart, and read a retired version as absent. So a
        // merge that kept nothing still leaves a segment there, empty, that
        // names its newest commit, as a paged full compaction's empty output
        // does. A store that never spills keeps its log whole, and needs none.
        let mut new_segments: Vec<std::sync::Arc<SealedSegment>> = base;
        let spills = self.inner.paged.load(std::sync::atomic::Ordering::Acquire);
        if !out.is_empty() || spills {
            // The census's head/tail split, applied where the LSM rewrites
            // for reads anyway: signature groups big enough to matter become
            // column blocks; the tail of rare signatures, multi-version
            // chains and sealed values stays in row form.
            let blocks = columnar::build_blocks(&mut out, columnar::COLUMNAR_MIN_ROWS);
            new_segments.push(std::sync::Arc::new(SealedSegment::Resident(
                Segment::with_blocks(seq, out, blocks).covering(stamp),
            )));
        }
        // Swap: the compacted segment replaces exactly the segments merged,
        // and any segment sealed DURING the merge — appended after them, and
        // newer than all of them — is carried over behind it. The old
        // `Arc<Segment>`s stay alive for any reader still holding a guard.
        let _swap = self
            .inner
            .sealed_swap
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current = self.inner.sealed.load_full();
        let merged_n = old.segments.len();
        let prefix_intact = current.segments.len() >= merged_n
            && current.segments[..merged_n]
                .iter()
                .zip(&old.segments)
                .all(|(a, b)| std::sync::Arc::ptr_eq(a, b));
        if !prefix_intact {
            // Cannot happen — seals only append and compactions are serialised
            // — but a wrong assumption here would drop data, so it refuses
            // rather than trusts.
            counted!("store.compaction abandoned: sealed set changed underneath");
            return (0, 0);
        }
        if current.segments.len() > merged_n {
            sometimes!(
                "store.compaction carried over a segment sealed meanwhile",
                true
            );
            new_segments.extend(current.segments[merged_n..].iter().cloned());
        }
        self.note_a_compaction_publishing();
        self.inner.sealed.store(std::sync::Arc::new(Sealed {
            segments: new_segments,
        }));
        counted!("store.compactions");
        if self.pins_mut().keys().next().is_some() {
            sometimes!("store.compaction ran under a pinned reader", true);
        }
        (retired, dropped_keys)
    }

    /// Committed log entries — a CDC consumer's read, from a cursor. Every
    /// tenant's: with no key view once the store requires one
    /// ([`Store::require_key_views`]), refused by a panic, as any read with
    /// no view is; replay and replication read before it, or under every
    /// realm's view. Under any other view the entries are held to it: an
    /// entry of a coordinate the view does not name is refused — latched,
    /// the work under the view failing with it — and the read hands out
    /// nothing.
    pub fn log_tail(&self, from_seq: u64) -> Vec<Entry> {
        key_view::admit_unviewed_read(self.views());
        let entries = self.log_mut().log.tail(from_seq).to_vec();
        self.held_to_view(entries)
    }

    /// `entries` of the log, read whole or by position, held to this
    /// thread's key view. The log is every tenant's writes in order, and on a
    /// store that does not seal at rest an entry carries its value in the
    /// clear, so under a view of one statement's coordinates, or one graph's,
    /// an entry of a coordinate the view does not name is refused — latched,
    /// the work under the view failing with it — and the read hands out
    /// nothing, as a range of one tenant's outside the view is
    /// ([`Store::log_range_of`]). A beacon is the store's own record, of no
    /// tenant's row. Under every realm's view — a replica's batch, a replay —
    /// and with no view before the store requires one, every entry is read.
    fn held_to_view(&self, entries: Vec<Entry>) -> Vec<Entry> {
        let Some(view) = key_view::current_key_view() else {
            return entries;
        };
        if view.realms().is_none() {
            return entries;
        }
        let outside = entries.iter().any(|e| {
            !engram_log::is_beacon(&e.header) && !key_view::admit_read_at(self.views(), e.header.realm, e.header.namespace)
        });
        if outside {
            counted!("store.log reads refused outside the key view");
            return Vec::new();
        }
        entries
    }

    /// Whether the commit log in memory is the store's whole history — no
    /// record released ([`Store::log_earliest`] is zero) and no history
    /// purge's floor under it ([`Store::log_history_floor`] is zero) — as of
    /// the last hold of the log latch to end, answered without taking it
    /// (ledger L-2032): what the change feed's index of a graph's log asks on
    /// paths that read no store. A change made under a hold still running is
    /// answered once that hold ends.
    pub fn log_kept_whole(&self) -> bool {
        self.inner.log_kept_whole.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Run `f` while this thread holds the store's log latch, as a history
    /// purge's install holds it through its swap: what a test that a path
    /// does not wait on the latch holds it with, on a thread of its own —
    /// a lowered derived-index share, a graph's count of what its indexes
    /// hold (ledger L-2032). Only in a build with the `fault-hooks-for-test`
    /// feature: a build that serves holds the latch only where the store
    /// takes it.
    #[doc(hidden)]
    #[cfg(any(test, feature = "fault-hooks-for-test"))]
    pub fn with_log_latch_held_for_test<R>(&self, f: impl FnOnce() -> R) -> R {
        let _held = self.log_mut();
        f()
    }

    /// Log length.
    pub fn log_len(&self) -> u64 {
        self.log_mut().log.len()
    }

    /// The first log sequence number still held in memory; entries below it
    /// were released once durable elsewhere (`truncate_log_below`). A change
    /// feed can answer from here on, and not before.
    pub fn log_earliest(&self) -> u64 {
        self.log_mut().log.first_seq()
    }

    /// See [`engram_log::CommitLog::seq_at_ts`].
    pub fn log_seq_at_ts(&self, ts: u64) -> u64 {
        self.log_mut().log.seq_at_ts(ts)
    }

    /// The commit timestamp of the first log record still held in memory.
    pub fn log_first_ts(&self) -> Option<u64> {
        self.log_mut().log.first_ts()
    }

    /// Whether the log in memory released a record of `realm`'s namespace
    /// `namespace` committed after the change-feed position `(ts, seen)`
    /// ([`engram_log::CommitLog::released_after`]): the feed of that graph
    /// can no longer answer from it. Records are released by tenant, so a
    /// release that took only another tenant's took nothing of this one's.
    pub fn log_released_after(
        &self,
        realm: engram_key::Realm,
        namespace: engram_key::Namespace,
        ts: u64,
        seen: u64,
    ) -> bool {
        self.log_mut().log.released_after(realm, namespace, ts, seen)
    }

    /// Whether a history purge of the log held in memory alone
    /// ([`Store::purge_log_window`]) took a record of the graph's whose going
    /// changes what its change feed reads after the position `(ts, seen)`
    /// ([`engram_log::CommitLog::purged_after`]). Counted in
    /// [`Store::log_released_after`] too; told apart because a purge leaves a
    /// commit's records in place and takes what they superseded, so a
    /// position inside the commit it noted is refused, even one after the
    /// last change of the commit its session saw, which the feed reading the
    /// commit again could hand changes it never had. A release takes whole
    /// commits, and nothing reads a commit it took again: a position after
    /// the last change of it the session saw is taken for one past it.
    pub fn log_purged_after(&self, realm: engram_key::Realm, namespace: engram_key::Namespace, ts: u64, seen: u64) -> bool {
        self.log_mut().log.purged_after(realm, namespace, ts, seen)
    }

    /// [`Store::log_range_of`], oldest first, with what the log released of
    /// that tenant's records ([`engram_log::CommitLog::released_for`]), both
    /// read in one latch hold: for a reader that asks of each entry it reads
    /// whether its position is one the feed can still answer, which then
    /// asks the copy rather than taking the latch every commit takes once an
    /// entry. `None` for the release when the read is refused, and no entry.
    pub fn log_range_of_and_released(
        &self,
        prefix: &KeyPrefix,
        from: u64,
        to: u64,
        max: usize,
    ) -> (Vec<Entry>, Option<engram_log::Released>) {
        // A read of that tenant's rows, held to the key view as a scan is.
        if !key_view::admit_read(self.views(), prefix) {
            return (Vec::new(), None);
        }
        let lg = self.log_mut();
        let entries = lg
            .log
            .range_of(prefix.realm, prefix.namespace, from, to, max, false)
            .into_iter()
            .cloned()
            .collect();
        (entries, Some(lg.log.released_for(prefix.realm, prefix.namespace)))
    }

    /// A log entry's `(body, value)`, as [`Store::log_entry_parts`] gives
    /// them, with the value OPENED. On a store that seals at rest a logged
    /// value is its tenant's envelope, bound to its row; it is opened here
    /// through the running statement's key view (NEW-1), as any read opens
    /// one — a row outside the view is refused, and one whose realm was
    /// shredded reads as absent. An entry in the clear is held to the view
    /// the same way, and so is one with no view once the store requires one
    /// ([`StoreError::NoKeyView`]). `Ok(None)`: not a store payload.
    pub fn log_entry_opened(&self, e: &Entry) -> Result<Option<OpenedEntry>, StoreError> {
        self.log_entry_open(e, None)
    }

    /// [`Store::log_entry_opened`] for one entry of a run of them — a change
    /// feed's read of the log — whose keys `run` carries from one entry to
    /// the next, so the run asks the key ring once for each key it meets
    /// rather than once for each entry (remediation plan V5). The key view is
    /// asked for every entry, as there.
    pub fn log_entry_opened_in(&self, e: &Entry, run: &mut LogOpener) -> Result<Option<OpenedEntry>, StoreError> {
        self.log_entry_open(e, Some(run))
    }

    fn log_entry_open(&self, e: &Entry, run: Option<&mut LogOpener>) -> Result<Option<OpenedEntry>, StoreError> {
        let Some((body, value, at_rest)) = Self::decode_log_payload(&e.payload) else {
            return Ok(None);
        };
        let prefix = KeyPrefix {
            realm: e.header.realm,
            namespace: e.header.namespace,
            kind: e.header.kind,
            partition: e.header.partition,
        };
        // Every entry is a tenant's row — its key, and its value sealed or in
        // the clear — held to the view as a read of the row is.
        key_view::admit_entry(self.views(), &prefix)?;
        let value = match e.header.op {
            engram_log::Op::Delete => None,
            engram_log::Op::Put if !at_rest => Some(value.to_vec()),
            engram_log::Op::Put => {
                let Some(ar) = self.inner.at_rest.as_deref() else {
                    return Err(StoreError::ReadRefused(AtRestError::Unavailable(
                        "the store was opened without the key ring that sealed its values".into(),
                    )));
                };
                let key = Self::logical_key(&prefix, body);
                let opened = match run {
                    Some(run) => ar.open_value_in(&mut run.0, &key, value),
                    None => ar.open_value(&key, value),
                };
                match opened {
                    Ok(p) => p,
                    Err(AtRestError::OutsideView { realm, namespace }) => {
                        return Err(StoreError::OutsideView { realm, namespace, write: false });
                    }
                    Err(e) => return Err(StoreError::ReadRefused(e)),
                }
            }
        };
        Ok(Some((body.to_vec(), value)))
    }

    /// One record of a retrieval sidecar — a persisted vector or sparse index
    /// (remediation plan NEW-6) — as it is written: sealed through
    /// [`AtRest::seal_sidecar`] under the namespace `ns`'s key, bound to `binding` (the
    /// rule's `realm ‖ ns ‖ index name ‖ token ‖ format version ‖ record index
    /// ‖ vintage`), when the store seals at rest; in the clear otherwise,
    /// behind a hash of the same binding and the bytes, so it is bound to the
    /// same fields.
    pub fn seal_retrieval_record(
        &self,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
        binding: &[u8],
        plain: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        match self.inner.at_rest.as_deref() {
            Some(ar) => {
                let envelope = ar.seal_sidecar(realm, ns, binding, plain).map_err(StoreError::AtRest)?;
                let mut out = Vec::with_capacity(1 + envelope.len());
                out.push(RETRIEVAL_SEALED);
                out.extend_from_slice(&envelope);
                Ok(out)
            }
            None => {
                let mut out = Vec::with_capacity(33 + plain.len());
                out.push(RETRIEVAL_CLEAR);
                out.extend_from_slice(&retrieval_clear_hash(binding, plain));
                out.extend_from_slice(plain);
                Ok(out)
            }
        }
    }

    /// Open a record [`Store::seal_retrieval_record`] wrote, of the graph
    /// `(realm, ns)`, under the running work's key view. `Ok(None)`: its realm
    /// was shredded, and the file is garbage. Refused — never read as
    /// plaintext — when it does not open under `binding` (moved to another
    /// graph, index, property or place in its file, of another build or
    /// format, tampered), when its graph is outside the key view, and, in a
    /// store that seals, when it is in the clear.
    pub fn open_retrieval_record(
        &self,
        realm: engram_key::Realm,
        ns: engram_key::Namespace,
        binding: &[u8],
        record: &[u8],
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let refused = || StoreError::ReadRefused(AtRestError::Refused);
        match (record.split_first(), self.inner.at_rest.as_deref()) {
            (Some((&RETRIEVAL_SEALED, envelope)), Some(ar)) => match ar.open_sidecar(realm, ns, binding, envelope) {
                Ok(plain) => Ok(plain),
                Err(AtRestError::OutsideView { realm, namespace }) => {
                    Err(StoreError::OutsideView { realm, namespace, write: false })
                }
                Err(e) => Err(StoreError::ReadRefused(e)),
            },
            (Some((&RETRIEVAL_CLEAR, rest)), None) if rest.len() >= 32 => {
                let (hash, plain) = rest.split_at(32);
                if hash == retrieval_clear_hash(binding, plain) {
                    Ok(Some(plain.to_vec()))
                } else {
                    Err(refused())
                }
            }
            // A clear record in a store that seals, a sealed one in a store
            // without keys, or nothing a writer wrote.
            _ => Err(refused()),
        }
    }

    /// Committed log entries with `from <= seq < to` — a bounded CDC read,
    /// so a consumer paging through the feed never copies the whole log.
    pub fn log_range(&self, from: u64, to: u64) -> Vec<Entry> {
        // Every tenant's, as the tail is, and held to the view as it is
        // (`Store::log_tail`).
        key_view::admit_unviewed_read(self.views());
        let entries = self.log_mut().log.range(from, to).to_vec();
        self.held_to_view(entries)
    }

    /// [`Store::log_range`] of one tenant's entries — those written under
    /// `prefix`'s realm and namespace, of any kind — at most `max` of them,
    /// oldest first or (`newest_first`) from `to` down. The latch is held to
    /// copy that tenant's entries alone, so neither its hold nor the reader's
    /// time grows with another tenant's commits (the rev 275 review). A read
    /// of that tenant's rows: outside the key view it is refused, latched, and
    /// empty, and with no view once the store requires one, refused by a
    /// panic, as a scan is.
    pub fn log_range_of(&self, prefix: &KeyPrefix, from: u64, to: u64, max: usize, newest_first: bool) -> Vec<Entry> {
        // A read of that tenant's rows, held to the key view as a scan is.
        if !key_view::admit_read(self.views(), prefix) {
            return Vec::new();
        }
        let lg = self.log_mut();
        lg.log
            .range_of(prefix.realm, prefix.namespace, from, to, max, newest_first)
            .into_iter()
            .cloned()
            .collect()
    }

    /// [`Store::log_range_of`], oldest first, as each entry's sequence, its
    /// routing header and its key's body alone: what an index of a tenant's
    /// log by key reads (ledger L-1923). The latch is held to copy the keys,
    /// never a value, so its hold follows the keys' bytes and not the
    /// payloads'. Every entry of the range is answered, one whose payload
    /// does not decode with no body, so fewer than `max` says the tenant has
    /// none left below `to`. Held to the key view as [`Store::log_range_of`]
    /// is.
    pub fn log_keys_of(
        &self,
        prefix: &KeyPrefix,
        from: u64,
        to: u64,
        max: usize,
    ) -> Vec<(u64, RoutingHeader, Option<Vec<u8>>)> {
        if !key_view::admit_read(self.views(), prefix) {
            return Vec::new();
        }
        let lg = self.log_mut();
        lg.log
            .range_of(prefix.realm, prefix.namespace, from, to, max, false)
            .into_iter()
            .map(|e| {
                let body = Self::decode_log_payload(&e.payload).map(|(body, _, _)| body.to_vec());
                (e.seq, e.header, body)
            })
            .collect()
    }

    /// How many entries [`Store::log_range_of`] holds of `prefix`'s tenant
    /// with `from <= seq < to`, read from the log's index of each tenant's
    /// sequence numbers ([`engram_log::CommitLog::count_of`]), no entry
    /// copied: what a reader sizes an index of a tenant's log by before it
    /// reads one (ledger L-1923's re-review). Held to the key view as
    /// [`Store::log_range_of`] is, and 0 where it refuses the read.
    pub fn log_count_of(&self, prefix: &KeyPrefix, from: u64, to: u64) -> u64 {
        if !key_view::admit_read(self.views(), prefix) {
            return 0;
        }
        self.log_mut().log.count_of(prefix.realm, prefix.namespace, from, to)
    }

    /// [`Store::log_range_of`], oldest first, for a reader that walks one
    /// tenant's entries forward across latch holds — a change feed's read —
    /// and has read the tenant's entries below `from`, up to the position
    /// `reached` (a commit timestamp, and `u64::MAX` once all of that commit
    /// is read). `None` when the log in memory has released one it had still
    /// to read: a release passed `from`, and took a record of the tenant's
    /// committed after `reached` ([`Store::log_released_after`]). The look
    /// and the copy are one latch hold, so the entries copied are exactly
    /// what the log held when it was asked, and a release after the copy is
    /// the walk's next step's to judge. Read apart, a release between the
    /// two was judged a loss even of the entries the copy already held, and
    /// a release before the copy that the look missed lost what it took
    /// without a word, as the walk read on from past it.
    pub fn log_range_of_unreleased(
        &self,
        prefix: &KeyPrefix,
        from: u64,
        to: u64,
        max: usize,
        reached: (u64, u64),
    ) -> Option<Vec<Entry>> {
        // A read of that tenant's rows, held to the key view as a scan is.
        if !key_view::admit_read(self.views(), prefix) {
            return Some(Vec::new());
        }
        let lg = self.log_mut();
        if lg.log.first_seq() > from && lg.log.released_after(prefix.realm, prefix.namespace, reached.0, reached.1) {
            return None;
        }
        Some(
            lg.log
                .range_of(prefix.realm, prefix.namespace, from, to, max, false)
                .into_iter()
                .cloned()
                .collect(),
        )
    }

    /// Whether a log entry was written by a store that seals at rest: its
    /// value is a tenant's envelope, or it is one of the keyed beacons only
    /// such a store's log carries. Read from the payload's own flag and the
    /// routing header, with no key — so a copy of a log (a backup) can say it
    /// needs keys before anything is written from it.
    #[must_use]
    pub fn log_entry_sealed(e: &Entry) -> bool {
        Self::log_record_sealed(&e.header, e.payload.len(), &e.payload)
    }

    /// [`Store::log_entry_sealed`] for a record of which its header, its
    /// payload's length and the payload's first bytes are at hand — a log
    /// walked rather than read ([`engram_log::Wal::walk_heads`]): the one
    /// definition of a record a store sealing at rest wrote. The payload's
    /// first word is its flag and its key body's length, and a payload too
    /// short for the body it names is no store payload, as
    /// [`Store::decode_log_payload`] reads it.
    fn log_record_sealed(header: &RoutingHeader, payload_len: usize, payload_head: &[u8]) -> bool {
        if engram_log::is_beacon(header) {
            return true;
        }
        let Some(word) = payload_head.get(0..4).and_then(|w| <[u8; 4]>::try_from(w).ok()).map(u32::from_be_bytes) else {
            return false;
        };
        word & PAYLOAD_AT_REST != 0 && 4 + (word & !PAYLOAD_AT_REST) as usize <= payload_len
    }

    /// Whether the keys of `at_rest` open what `entries` hold sealed: the first
    /// value under each key generation of each graph is opened, as
    /// [`paged::PagedSegment::sealed_values_open`] opens a segment's, and returns
    /// what that does. A generation made since the last segment stands in the log
    /// alone.
    pub fn log_values_open(
        entries: &[Entry],
        at_rest: &AtRest,
    ) -> Result<std::collections::BTreeSet<KeyNotHad>, AtRestError> {
        let mut not_had = std::collections::BTreeSet::new();
        let _pass = key_view::install(key_view::every_realm_pass(Some(at_rest), |_| true));
        let mut met = std::collections::BTreeSet::new();
        for e in entries.iter().filter(|e| matches!(e.header.op, engram_log::Op::Put)) {
            let Some((body, value, true)) = Self::decode_log_payload(&e.payload) else {
                continue;
            };
            let graph = (e.header.realm, e.header.namespace);
            if let Some(epoch) = engram_crypto::envelope_key_epoch(value) {
                if !met.insert((graph, epoch)) {
                    continue;
                }
            }
            let prefix = KeyPrefix {
                realm: e.header.realm,
                namespace: e.header.namespace,
                kind: e.header.kind,
                partition: e.header.partition,
            };
            let key = Self::logical_key(&prefix, body);
            match at_rest.open_value(&key, value) {
                Ok(_) | Err(AtRestError::Shredded(_)) => {}
                Err(AtRestError::Unavailable(_)) => {
                    let graph = key.get(..8).and_then(|g| <[u8; 8]>::try_from(g).ok()).unwrap_or_default();
                    not_had.insert((graph, engram_crypto::envelope_key_epoch(value).map_or(0, |e| e.0)));
                }
                Err(e) => return Err(paged::under_what(&key, engram_crypto::envelope_key_epoch(value), e)),
            }
        }
        Ok(not_had)
    }

    /// A log entry's `(body, value)`: the key body and the value written,
    /// `None` for a delete. `None` when the payload is not a store payload.
    #[must_use]
    ///
    /// A value the store sealed at rest comes back as it was logged, sealed:
    /// a reader of these bytes checks [`Store::seals_at_rest`] first.
    pub fn log_entry_parts(e: &Entry) -> Option<(&[u8], Option<&[u8]>)> {
        let (body, value, _sealed) = Self::decode_log_payload(&e.payload)?;
        Some((
            body,
            match e.header.op {
                engram_log::Op::Put => Some(value),
                engram_log::Op::Delete => None,
            },
        ))
    }

    /// Install (or, with `None`, remove) a hook told each phase of a paged
    /// compaction as it is reached: `compaction merged`, `… synced`,
    /// `… opened`, `… swapped`, `… inputs unlinked`, then, from the graph
    /// that emitted bases, `… bases published`, `… logs pruned` and
    /// `… sidecar persisted`. A purge of a data directory's log tells it
    /// `log rewrite begun` once it has read where the file ends and let go of
    /// the log latch, before it reads the file back; `log rewrite's bulk
    /// synced` once that bulk is written to the successor and synced, before
    /// it asks for the group-commit mutex and the log latch; and `log rewrite
    /// installed` once the successor is in place and both are let go, so the
    /// last two bracket the phase writers wait for. Compactions wait for the
    /// purge meanwhile ([`Store::purge_log_history`]).
    ///
    /// The engine reads no clock, so it cannot time its own phases; the
    /// server's hook stamps each with the time it was told. It exists because
    /// a stall at the end of a compaction was guessed at three times, and
    /// wrong each time, before anyone timed the phases.
    pub fn set_phase_hook(&self, hook: Option<PhaseHook>) {
        *self.inner.phase_hook.write().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    /// Install (or, with `None`, remove) the pacer for bulk background writes
    /// over this store: a spilled segment, a compacted segment, and the
    /// derived sidecar a compaction persists.
    ///
    /// # Why
    ///
    /// Measured on the bench (2026-09-30, SF3 paged, 32 writing clients): the
    /// volume ran at ~85% utilisation in steady state, and the 4.9 GB sidecar
    /// written at a compaction's end took it to 100% at 230–310 MB/s for 20 s.
    /// Every commit's WAL `fdatasync` queued behind it, and throughput fell to
    /// near zero for most of those seconds — the one stall the streamed
    /// compaction left. The engine reads no clock and cannot sleep, so the
    /// pace is the server's: its pacer blocks the writer to a byte rate.
    pub fn set_write_pacer(&self, pacer: Option<WritePacer>) {
        *self.inner.write_pacer.write().unwrap_or_else(|e| e.into_inner()) = pacer;
    }

    /// The installed write pacer, for a writer to take along.
    pub fn write_pacer(&self) -> Option<WritePacer> {
        self.inner.write_pacer.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Sync a bulk background write of this store — a spilled or compacted
    /// segment, a persisted sidecar — every `bytes` it writes, so the
    /// write-ahead log's sync, which every commit waits on, never finds more
    /// than that much of it queued ahead (see [`bulk`]). `0` leaves each such
    /// file synced only at its end. [`DEFAULT_BACKGROUND_SYNC_BYTES`] unless
    /// set.
    pub fn set_background_sync_bytes(&self, bytes: u64) {
        self.inner
            .background_sync_bytes
            .store(bytes, std::sync::atomic::Ordering::Relaxed);
    }

    /// See [`Store::set_background_sync_bytes`].
    pub fn background_sync_bytes(&self) -> u64 {
        self.inner
            .background_sync_bytes
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// How a SPILLED segment reaches the device: paced like every bulk write,
    /// and synced once, at its end, never in pieces.
    ///
    /// A spilled segment is small (a sealed tail: tens of thousands of
    /// records), and each piece's sync is a device flush the write-ahead log's
    /// own sync queues behind. On the bench volume (val7, 2026-10-05), with
    /// bulk writes synced once at their end rather than every 32 MiB, the
    /// log's slow syncs at 32 writing clients fell from 72 to 90 a level to 8
    /// to 15, and statements a second rose 40 to 85%; at 64 clients the same
    /// setting let the unpaced compaction flood the volume. So a spill syncs
    /// once, and a compacted segment keeps its pieces and is paced
    /// ([`Store::bulk_write`]).
    pub fn spill_bulk_write(&self) -> BulkWrite {
        BulkWrite {
            sync_bytes: 0,
            pacer: self.write_pacer(),
        }
    }

    /// How a bulk background write of this store reaches the device: synced
    /// on [`Store::background_sync_bytes`] and paced by [`Store::write_pacer`].
    /// A spill is the exception ([`Store::spill_bulk_write`]).
    pub fn bulk_write(&self) -> BulkWrite {
        BulkWrite {
            sync_bytes: self.background_sync_bytes(),
            pacer: self.write_pacer(),
        }
    }

    /// Tell the phase hook, if one is installed, that `phase` was reached.
    /// The hook runs with no store lock held.
    pub fn phase(&self, phase: &'static str) {
        let hook = self.inner.phase_hook.read().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(h) = hook {
            h(phase);
        }
    }

    /// Whether this store seals values at rest — then a logged value is
    /// ciphertext, and only the store's own reads open it.
    pub fn seals_at_rest(&self) -> bool {
        self.inner.at_rest.is_some()
    }

    /// The log's chain head — the value the root beacon publishes.
    pub fn log_head(&self) -> [u8; 32] {
        self.log_mut().log.head()
    }

    /// Verify the log's hash chain.
    pub fn verify_log(&self) -> engram_log::ChainVerify {
        self.log_mut().log.verify()
    }

    /// Scan every live row under a full prefix, at READ COMMITTED.
    pub fn scan(&self, prefix: &KeyPrefix) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.scan_at(prefix, u64::MAX)
    }

    /// Scan every live row under a full prefix at or below `ts`, bodies
    /// ascending — the contiguous range scan the key layout was designed for.
    ///
    /// The range is the encoded prefix as a BYTE PREFIX of the logical key:
    /// partition sits before the body in the tuple, so one partition's rows
    /// are one contiguous run and the scan never visits another partition's
    /// keys, another kind's, or another tenant's. That containment is the
    /// L2 property, exercised through the read path rather than asserted
    /// about the encoding in isolation.
    ///
    /// Tombstones are resolved per key BEFORE the row is emitted: a key whose
    /// newest visible version is a delete is absent from the result, not
    /// present-with-empty-value.
    pub fn scan_at(&self, prefix: &KeyPrefix, ts: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.scan_span(prefix, &[], ts)
    }

    /// Scan live rows whose BODY starts with `body_prefix` — the O(matches)
    /// read the adjacency and membership row shapes were designed for. The
    /// bench harness found the difference the hard way: a per-call full-
    /// partition scan made every 1-hop step O(total rows), and 20k steps
    /// over a 10k-node graph visited billions of rows. Bodies come back
    /// FULL (prefix included).
    pub fn scan_body_prefix(
        &self,
        prefix: &KeyPrefix,
        body_prefix: &[u8],
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.scan_span(prefix, body_prefix, u64::MAX)
    }

    fn scan_span(
        &self,
        prefix: &KeyPrefix,
        body_prefix: &[u8],
        ts: u64,
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        if !key_view::admit_read(self.views(), prefix) {
            return Vec::new();
        }
        let mut lo = Vec::with_capacity(engram_key::PREFIX_LEN + body_prefix.len());
        prefix.encode_into(&mut lo);
        let strip = lo.len();
        lo.extend_from_slice(body_prefix);
        // The exclusive upper bound: the prefix with its last byte run
        // incremented, carrying into earlier bytes. All-0xFF (impossible for
        // a 13-byte encoded prefix ending in a partition, but handled anyway)
        // means "to the end of the keyspace".
        let hi = {
            let mut h = lo.clone();
            let mut i = h.len();
            loop {
                if i == 0 {
                    break None;
                }
                i -= 1;
                if h[i] != 0xFF {
                    h[i] += 1;
                    h.truncate(i + 1);
                    break Some(h);
                }
            }
        };

        // Tail-gate: only touch the shard latches when the tail actually holds
        // versions. After a seal (the entire read benchmark) the tail is empty,
        // so span scans go lock-free over the immutable segments — the same gate
        // the point reads use, extended to the scan path (adjacency expansion
        // and column scans), whose ungated lock was the concurrent complex-join
        // collapse. The sealed set is loaded AFTER the tail is read (inside
        // `resolve_span`): loaded before, a seal landing in between would
        // drain the tail into a segment this scan does not hold.
        let ts = ts.min(self.now_ts());
        let tail = self.tail_has_versions().then_some(&self.inner.tail);
        let (out, _sealed) = self.resolve_span(tail, &lo, hi.as_deref(), ts);

        counted!("store.scans");
        // The rows the scan resolved into memory at once: a scan of a whole
        // partition is every one of its records (ledger L-2081).
        counted!("store.scan rows resolved", out.len() as u64);
        out.into_iter()
            .filter_map(|(k, v)| v.map(|value| (k[strip..].to_vec(), value)))
            .collect()
    }

    /// Resolve every key in `[lo, hi)` to its newest version at or below
    /// `ts` — tail first, then segments newest first, rows and blocks alike.
    /// Tombstones come back as `None` values: the CALLER decides whether a
    /// suppressed key matters (a plain scan drops it; the column scan needs
    /// it to keep a deleted key from resurrecting out of a block).
    fn resolve_span(
        &self,
        tail: Option<&tail::ShardedTail>,
        lo: &[u8],
        hi: Option<&[u8]>,
        ts: u64,
    ) -> ResolvedSpan {
        let mut out: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        // One opener for the span: the ring is asked once per key it meets.
        let mut opener = self.inner.at_rest.as_deref().map(at_rest::AtRest::opener);
        let mut visible = |k: &[u8], versions: Chain<'_>| -> Option<Option<Vec<u8>>> {
            versions
                .newest_at(ts)
                // One copy at the PUBLIC boundary: `ResolvedSpan` hands owned
                // bytes to callers outside this crate. Internally the version
                // is now carried by refcount.
                .map(|v| v.readable_in(&mut opener, k).map(|b| b.into_owned()))
        };

        // Tail first: the newest generation wins, so a key resolved here is
        // final and segment hits for it are skipped below. Skipped entirely
        // when the tail is empty — the caller passes None and never touched
        // a shard latch, so the segments below are the whole answer. The
        // shards arrive in shard order; `out` is a map, so key order holds.
        if let Some(t) = tail {
            t.for_each_in_range(lo, hi, |k, versions| {
                debug_assert!(k.starts_with(lo));
                if let Some(v) = visible(k, Chain::Resident(versions)) {
                    out.insert(k.clone(), v);
                }
            });
        }
        // The sealed set, loaded AFTER the tail: a seal that landed while the
        // tail was read moved versions into a segment this load holds.
        let sealed = self.sealed();

        // Segments, newest first; first resolution per key wins. Within one
        // segment, rows and blocks are disjoint, so their relative order is
        // a convention rather than a correctness point.
        for seg in sealed.segments.iter().rev() {
            seg.range_for_each(lo, hi, |k, versions| {
                if out.contains_key(k) {
                    return;
                }
                if let Some(v) = visible(k, versions) {
                    out.insert(k.to_vec(), v);
                }
            });
            // The blocks with rows in the span alone, by their key spans.
            for (b, rows) in seg.blocks_in_range(lo, hi) {
                for row in rows {
                    let k = &b.keys[row];
                    if out.contains_key(k) || b.commit_ts[row] > ts {
                        continue;
                    }
                    sometimes!("store.columnar scan served a block row", true);
                    out.insert(k.clone(), Some(b.value_at(row)));
                }
            }
        }
        (out, sealed)
    }

    /// Project ONE property across live rows whose body starts with
    /// `body_prefix` — the no-transpose read the head/tail layout exists
    /// for. Rows sitting in a column block are served from that column's
    /// bytes alone (no record decode, counted); rows still in row form fall
    /// back to a record decode (also counted). Rows lacking the property are
    /// absent from the result, exactly as a `n.prop` projection would treat
    /// them. Returns `(full body, tagged value bytes)` pairs in key order.
    pub fn scan_column_at(
        &self,
        prefix: &KeyPrefix,
        body_prefix: &[u8],
        prop: u32,
        ts: u64,
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        if !key_view::admit_read(self.views(), prefix) {
            return Vec::new();
        }
        let mut lo = Vec::with_capacity(engram_key::PREFIX_LEN + body_prefix.len());
        prefix.encode_into(&mut lo);
        let strip = lo.len();
        lo.extend_from_slice(body_prefix);
        let hi = key_successor(&lo);
        self.column_scan_in(&lo, hi.as_deref(), strip, prop, ts, usize::MAX)
            .expect("an unbounded budget never aborts")
    }

    /// [`Store::scan_column_at`] restricted to bodies in `[lo_body, hi_body)`
    /// (`None` = to the end of the partition) and ABORTED past `budget`
    /// entries: `None` means the column holds more rows in that range than
    /// the caller was willing to read. A columnar aggregate over a label
    /// reads each demanded property as a column; a property shared by the
    /// whole graph (`id`, `name`, `status`) is 1.79M entries however small
    /// the label — measured as nine statements going from ~0 ms to 0.4–3.2 s
    /// on the production port. The range bounds the read to the label's id
    /// span (tight for bulk-loaded labels), and the budget bounds the waste
    /// when the span is wide: the caller declines to its per-id path.
    pub fn scan_column_range_at(
        &self,
        prefix: &KeyPrefix,
        lo_body: &[u8],
        hi_body: Option<&[u8]>,
        prop: u32,
        ts: u64,
        budget: usize,
    ) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
        if !key_view::admit_read(self.views(), prefix) {
            return Some(Vec::new());
        }
        let mut lo = Vec::with_capacity(engram_key::PREFIX_LEN + lo_body.len());
        prefix.encode_into(&mut lo);
        let strip = lo.len();
        let hi = match hi_body {
            Some(h) => {
                let mut k = lo.clone();
                k.extend_from_slice(h);
                Some(k)
            }
            None => key_successor(&lo),
        };
        lo.extend_from_slice(lo_body);
        self.column_scan_in(&lo, hi.as_deref(), strip, prop, ts, budget)
    }

    /// [`Store::scan_column_range_at`] for PRESENCE only: the bodies that
    /// carry the property in `[lo_body, hi_body)`, no value copied, no
    /// value decoded — `WHERE n.content IS NOT NULL` over 1.79M nodes
    /// copied and decoded 1.79M strings to test whether each existed.
    /// `None` past `budget` entries, as for the value scan.
    pub fn scan_column_presence_at(
        &self,
        prefix: &KeyPrefix,
        lo_body: &[u8],
        hi_body: Option<&[u8]>,
        prop: u32,
        ts: u64,
        budget: usize,
    ) -> Option<Vec<Vec<u8>>> {
        match self.scan_column_presence_until(prefix, lo_body, hi_body, prop, ts, budget, &mut |_| true) {
            ColumnScanEnd::Done(keys) => Some(keys),
            ColumnScanEnd::Declined | ColumnScanEnd::Stopped => None,
        }
    }

    /// [`Store::scan_column_presence_at`] that its caller can stop, as
    /// [`Store::scan_column_range_with_until`] is.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_column_presence_until(
        &self,
        prefix: &KeyPrefix,
        lo_body: &[u8],
        hi_body: Option<&[u8]>,
        prop: u32,
        ts: u64,
        budget: usize,
        look: &mut ScanLook<'_>,
    ) -> ColumnScanEnd<Vec<Vec<u8>>> {
        if !key_view::admit_read(self.views(), prefix) {
            return ColumnScanEnd::Done(Vec::new());
        }
        let mut lo = Vec::with_capacity(engram_key::PREFIX_LEN + lo_body.len());
        prefix.encode_into(&mut lo);
        let strip = lo.len();
        let hi = match hi_body {
            Some(h) => {
                let mut k = lo.clone();
                k.extend_from_slice(h);
                Some(k)
            }
            None => key_successor(&lo),
        };
        lo.extend_from_slice(lo_body);
        // The point the streamed read is handed as asked: it clamps it to
        // the clock and pins it in one step ([`Store::pin_walk`]).
        let asked = ts;
        let ts = ts.min(self.now_ts());
        let tail = self.tail_has_versions().then_some(&self.inner.tail);
        counted!("store.column presence scans");
        if !self.reads_resident_pass() {
            // Streamed, a window of a paged segment at a time (ledger
            // L-2099), and over two resident segments or more, where a row
            // of an older one may share its key with a newer one's block
            // (ledger L-2101): each key once, in key order, so the keys handed
            // over are the set the walk below collects, and its budget counts
            // them as that set does.
            return self.column_presence_streamed((&lo, hi.as_deref()), strip, prop, asked, budget, look);
        }
        // The row-form walk is budgeted on rows VISITED (see
        // `resolve_rows_only`): a span wider than the budget declines here,
        // before any presence is tested, exactly as it declines below once
        // the hits exceed it — the caller's per-id path answers either way.
        let mut resolved_bytes = 0u64;
        let (overrides, sealed) =
            match self.resolve_rows_only(tail, &lo, hi.as_deref(), ts, prop, budget, look, &mut resolved_bytes) {
                ColumnScanEnd::Done(resolved) => resolved,
                ColumnScanEnd::Declined => {
                    counted!("store.column presence scan declined on rows visited");
                    return ColumnScanEnd::Declined;
                }
                ColumnScanEnd::Stopped => {
                    counted!("store.column scans stopped by their caller");
                    return ColumnScanEnd::Stopped;
                }
            };
        // A seal or a compaction since the store was looked at: the set
        // the rows were resolved against holds two segments, and the
        // streamed read answers it.
        if !resident_pass_answers(&sealed) {
            drop(overrides);
            return self.column_presence_streamed((&lo, hi.as_deref()), strip, prop, asked, budget, look);
        }
        let mut out: BTreeSet<Vec<u8>> = BTreeSet::new();
        // The look asked every [`SCAN_LOOK_ROWS`] rows of the block walk and
        // the hand-over too, told what the resolved rows and the keys kept
        // hold (ledger L-2099): it was asked only while the row-form rows
        // were resolved, so a read of block rows read no stop.
        let mut walked = ResidentWalk::new(resolved_bytes);
        for seg in sealed.segments.iter().rev() {
            // The blocks with rows in the span alone, found by their key
            // spans, as the streamed read finds them: a store compacted to
            // one segment holds a block of every tenant's partition and
            // signature, and every block of it was asked for its rows in the
            // span, for every tenant's read (the review of ledger L-2104).
            for (b, rows) in seg.blocks_in_range(&lo, hi.as_deref()) {
                counted!("store.resident column read blocks asked");
                let Some(col) = b.column_of(prop) else {
                    continue;
                };
                let _ = col; // the column's presence is the row's presence
                for row in rows {
                    if !walked.step(look) {
                        counted!("store.column scans stopped by their caller");
                        return ColumnScanEnd::Stopped;
                    }
                    let k = &b.keys[row];
                    if overrides.contains_key(k) || out.contains(k) || b.commit_ts[row] > ts {
                        continue;
                    }
                    sometimes!("store.column presence scan served a block row", true);
                    walked.hold(k.len() as u64);
                    out.insert(k.clone());
                    if out.len() > budget {
                        sometimes!("store.column presence scan aborted on its budget", true);
                        return ColumnScanEnd::Declined;
                    }
                }
            }
        }
        for (k, v) in overrides {
            if !walked.step(look) {
                counted!("store.column scans stopped by their caller");
                return ColumnScanEnd::Stopped;
            }
            let Some(bytes) = v else { continue }; // tombstone — stays gone
            let Ok(rec) = Record::decode(&bytes) else {
                continue;
            };
            if rec.get(PropertyId(prop)).is_some() {
                sometimes!("store.column presence scan fell back to a row", true);
                out.insert(k);
                if out.len() > budget {
                    sometimes!("store.column presence scan aborted on its budget", true);
                    return ColumnScanEnd::Declined;
                }
            }
        }
        ColumnScanEnd::Done(out.into_iter().map(|k| k[strip..].to_vec()).collect())
    }

    /// The column read as a VISITOR: every live `(body, tagged value)`
    /// in `[lo_body, hi_body)` carrying `prop` is handed to `f` as
    /// BORROWED slices — block rows straight from the column's bytes,
    /// row-form rows from one record decode — with no map, no key clone
    /// and no value clone per entry. A key blocked in two segments is handed
    /// over twice, newest first: a caller wanting one value per key keeps
    /// the first it sees. Over a store of one resident segment at most,
    /// block rows arrive block by block (key order within a block; blocks
    /// newest segment first) and the row-form rows follow them; over any
    /// other, every row arrives in key order, once. `None` past `budget`
    /// entries.
    ///
    /// `scan_column_range_at` served the same entries through a
    /// `BTreeMap<Vec<u8>, Vec<u8>>`: a key clone, a value clone, two map
    /// probes and a second key clone on the way out — 3.4 µs an entry,
    /// and 1.67 s of a 1.7 s statement that read three 163k-row string
    /// columns (the pod bisect, rev 69).
    #[allow(clippy::too_many_arguments)]
    pub fn scan_column_range_with(
        &self,
        prefix: &KeyPrefix,
        lo_body: &[u8],
        hi_body: Option<&[u8]>,
        prop: u32,
        ts: u64,
        budget: usize,
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Option<u64> {
        match self.scan_column_range_with_until(prefix, lo_body, hi_body, prop, ts, budget, &mut |_| true, f) {
            ColumnScanEnd::Done(n) => Some(n),
            ColumnScanEnd::Declined | ColumnScanEnd::Stopped => None,
        }
    }

    /// [`Store::scan_column_range_with`] that its caller can stop: `look` is
    /// asked as the scan walks ([`ScanLook`]), and a scan it stops ends there,
    /// [`ColumnScanEnd::Stopped`]. A statement's read of a column, whose stop
    /// ends it within a window of the span.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_column_range_with_until(
        &self,
        prefix: &KeyPrefix,
        lo_body: &[u8],
        hi_body: Option<&[u8]>,
        prop: u32,
        ts: u64,
        budget: usize,
        look: &mut ScanLook<'_>,
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> ColumnScanEnd<u64> {
        if !key_view::admit_read(self.views(), prefix) {
            return ColumnScanEnd::Done(0);
        }
        let mut lo = Vec::with_capacity(engram_key::PREFIX_LEN + lo_body.len());
        prefix.encode_into(&mut lo);
        let strip = lo.len();
        let hi = match hi_body {
            Some(h) => {
                let mut k = lo.clone();
                k.extend_from_slice(h);
                Some(k)
            }
            None => key_successor(&lo),
        };
        lo.extend_from_slice(lo_body);
        self.column_walk(&lo, hi.as_deref(), strip, prop, ts, budget, false, look, f)
    }

    /// [`Store::scan_column_at`] as a visitor its caller can stop: each live
    /// `(body, tagged value)` carrying `prop` under `body_prefix` handed to
    /// `f` once, the newest generation's, in key order, and `look` asked as
    /// the scan walks ([`ScanLook`]). `false` when `look` stopped it, and
    /// then what `f` was handed answers nothing. Never declined. A build over
    /// a whole partition — a vector index, a property's statistics — reads
    /// its column through this, and holds what it builds, not the column:
    /// the scan itself holds the write tail's rows of the span and, over a
    /// store that pages, a window of each paged segment's; a resident
    /// segment's rows and blocks are read in place. `look` is asked before
    /// each window and every [`SCAN_LOOK_ROWS`] rows, whatever the store.
    pub fn scan_column_each(
        &self,
        prefix: &KeyPrefix,
        body_prefix: &[u8],
        prop: u32,
        ts: u64,
        look: &mut ScanLook<'_>,
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> bool {
        if !key_view::admit_read(self.views(), prefix) {
            return true;
        }
        let mut lo = Vec::with_capacity(engram_key::PREFIX_LEN + body_prefix.len());
        prefix.encode_into(&mut lo);
        let strip = lo.len();
        lo.extend_from_slice(body_prefix);
        let hi = key_successor(&lo);
        !matches!(
            self.column_walk(&lo, hi.as_deref(), strip, prop, ts, usize::MAX, true, look, f),
            ColumnScanEnd::Stopped
        )
    }

    /// [`Store::scan_column_each`] over the bodies in `[lo_body, hi_body)`
    /// (`None` — to the end of the partition): each live entry of `prop`
    /// there handed to `f` once, in key order, and `look` asked as the scan
    /// walks. `false` when `look` stopped it. Never declined. What a label's
    /// statistics read over the label's id span, not the whole partition
    /// (ledger L-2087).
    #[allow(clippy::too_many_arguments)]
    pub fn scan_column_range_each(
        &self,
        prefix: &KeyPrefix,
        lo_body: &[u8],
        hi_body: Option<&[u8]>,
        prop: u32,
        ts: u64,
        look: &mut ScanLook<'_>,
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> bool {
        if !key_view::admit_read(self.views(), prefix) {
            return true;
        }
        let mut lo = Vec::with_capacity(engram_key::PREFIX_LEN + lo_body.len());
        prefix.encode_into(&mut lo);
        let strip = lo.len();
        let hi = match hi_body {
            Some(h) => {
                let mut k = lo.clone();
                k.extend_from_slice(h);
                Some(k)
            }
            None => key_successor(&lo),
        };
        lo.extend_from_slice(lo_body);
        !matches!(
            self.column_walk(&lo, hi.as_deref(), strip, prop, ts, usize::MAX, true, look, f),
            ColumnScanEnd::Stopped
        )
    }

    /// The collecting form of [`Store::column_visit_in`]: one entry per
    /// key in key order, the newest generation winning.
    fn column_scan_in(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        strip: usize,
        prop: u32,
        ts: u64,
        budget: usize,
    ) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        self.column_visit_in(lo, hi, strip, prop, ts, budget, &mut |k, v| {
            out.push((k.to_vec(), v.to_vec()));
        })?;
        // Stable: the visitor hands a key's newest block row first.
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out.dedup_by(|later, first| later.0 == first.0);
        Some(out)
    }

    /// [`Store::column_walk`] that nothing stops: `None` past `budget`.
    #[allow(clippy::too_many_arguments)]
    fn column_visit_in(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        strip: usize,
        prop: u32,
        ts: u64,
        budget: usize,
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Option<u64> {
        match self.column_walk(lo, hi, strip, prop, ts, budget, false, &mut |_| true, f) {
            ColumnScanEnd::Done(n) => Some(n),
            ColumnScanEnd::Declined | ColumnScanEnd::Stopped => None,
        }
    }

    /// Whether a walk of a column over `[lo_body, hi_body)` under `prefix`
    /// ([`Store::scan_column_range_with_until`]) reads more of this store's
    /// segment files than it may hold before it declines: the walk would read
    /// that much, and its caller then read again what it wanted. By the blocks'
    /// places in the files, with nothing of them read (ledger L-2779). An
    /// estimate: the write tail is not counted, and a row that stands in two
    /// files is counted in both. `None` where no segment is in a file.
    pub fn a_span_passes_the_walks_bytes(&self, prefix: &KeyPrefix, lo_body: &[u8], hi_body: Option<&[u8]>) -> Option<bool> {
        if !key_view::admit_read(self.views(), prefix) {
            return None;
        }
        let mut lo = Vec::with_capacity(engram_key::PREFIX_LEN + lo_body.len());
        prefix.encode_into(&mut lo);
        let hi = match hi_body {
            Some(h) => {
                let mut k = lo.clone();
                k.extend_from_slice(h);
                Some(k)
            }
            None => key_successor(&lo),
        };
        lo.extend_from_slice(lo_body);
        let mut in_files = false;
        let mut bytes = 0u64;
        for seg in &self.sealed().segments {
            if let SealedSegment::Paged(p) = seg.as_ref() {
                in_files = true;
                bytes = bytes.saturating_add(p.span_file_bytes(&lo, hi.as_deref()));
            }
        }
        let holds = self.inner.column_scan_byte_budget.load(std::sync::atomic::Ordering::Relaxed);
        in_files.then_some(bytes > u64::try_from(holds).unwrap_or(u64::MAX))
    }

    /// Whether the resident column pass answers a read of this store
    /// ([`resident_pass_answers`]); otherwise its column reads are streamed
    /// ([`Store::column_walk_streamed`]). Asked before the walk, and the
    /// resident pass asks again of the set it resolved its rows against.
    fn reads_resident_pass(&self) -> bool {
        resident_pass_answers(&self.sealed())
    }

    /// [`Store::scan_column_presence_until`] streamed: the keys carrying
    /// `prop`, each once, in key order.
    #[allow(clippy::too_many_arguments)]
    fn column_presence_streamed(
        &self,
        (lo, hi): (&[u8], Option<&[u8]>),
        strip: usize,
        prop: u32,
        ts: u64,
        budget: usize,
        look: &mut ScanLook<'_>,
    ) -> ColumnScanEnd<Vec<Vec<u8>>> {
        counted!("store.column scans streamed past a paged segment");
        let mut out: Vec<Vec<u8>> = Vec::new();
        let end = self.column_walk_streamed((lo, hi), strip, prop, ts, budget, ColumnRead::Presence, look, &mut |body, _| {
            out.push(body.to_vec())
        });
        match end {
            ColumnScanEnd::Done(_) => ColumnScanEnd::Done(out),
            ColumnScanEnd::Declined => ColumnScanEnd::Declined,
            ColumnScanEnd::Stopped => ColumnScanEnd::Stopped,
        }
    }

    /// The one pass behind the column reads, by value: each live entry of
    /// `prop` in `[lo, hi)` handed to `f`, and, when `ordered`, each key
    /// once and in key order. Over a store of one resident segment at most
    /// ([`resident_pass_answers`]), an unordered read takes the resident pass
    /// ([`Store::column_walk_resident`]); every other read the streamed pass
    /// ([`Store::column_walk_streamed`]), which hands each key once and in key
    /// order.
    ///
    /// An ordered read over a store none of whose segments is paged — a
    /// vector index's build, a property's statistics over a `--data-dir`
    /// server or the library's in-memory and durable stores — collected
    /// every entry of the column, and every row-form record of the span into
    /// the resident pass's overrides, and handed them over only once the
    /// walk had ended: it held the column and the span's records whole, and
    /// its look was asked only while the records were resolved (ledger
    /// L-2099). Streamed, it holds a window of the write tail's rows, reads a
    /// resident segment's rows and blocks in place, and hands each entry over
    /// as it is merged.
    #[allow(clippy::too_many_arguments)]
    fn column_walk(
        &self,
        lo: &[u8],
        hi: Option<&[u8]>,
        strip: usize,
        prop: u32,
        ts: u64,
        budget: usize,
        ordered: bool,
        look: &mut ScanLook<'_>,
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> ColumnScanEnd<u64> {
        // `ts` as asked: each pass clamps it to the clock, the streamed one
        // as it pins it ([`Store::pin_walk`]).
        let tail = self.tail_has_versions().then_some(&self.inner.tail);
        counted!("store.column scans");
        let resident = self.reads_resident_pass();
        if !resident {
            counted!("store.column scans streamed past a paged segment");
        }
        if !resident || ordered {
            return self.column_walk_streamed((lo, hi), strip, prop, ts, budget, ColumnRead::Values, look, f);
        }
        self.column_walk_resident(tail, lo, hi, strip, prop, ts, budget, look, f)
    }

    /// The column read over a store of one resident segment at most
    /// ([`resident_pass_answers`]): the
    /// row-form resolutions (tail and segment entries) OVERRIDE block rows —
    /// any later write, tombstones included, lands there — and both sides
    /// ascend within a block's range, so one cursor over the overrides
    /// resolves every block row in O(1) amortised instead of a map probe
    /// each. Rows lacking the property are absent, exactly as a `n.prop`
    /// projection treats them. Block rows are handed over block by block,
    /// newest segment first, then the row-form rows. `look` is asked every
    /// [`SCAN_LOOK_ROWS`] rows of the whole walk and each
    /// [`SCAN_LOOK_BYTES`] of values handed over, told the bytes of the
    /// resolved rows it holds ([`ResidentWalk`]). Only the blocks with rows
    /// in the span are asked, found by their key spans. Needs no pin: the
    /// rows are read from the one set it loads, held whatever a compaction
    /// publishes meanwhile.
    #[allow(clippy::too_many_arguments)]
    fn column_walk_resident(
        &self,
        tail: Option<&tail::ShardedTail>,
        lo: &[u8],
        hi: Option<&[u8]>,
        strip: usize,
        prop: u32,
        ts: u64,
        budget: usize,
        look: &mut ScanLook<'_>,
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> ColumnScanEnd<u64> {
        // Budgeted on rows VISITED, not only on entries handed over: the
        // override set is the column read of every row not in a block, and a
        // sparse population's span can hold millions of rows that carry
        // nothing — see `resolve_rows_only`.
        let asked = ts;
        let ts = ts.min(self.now_ts());
        let mut resolved_bytes = 0u64;
        let (overrides, sealed) = match self.resolve_rows_only(tail, lo, hi, ts, prop, budget, look, &mut resolved_bytes) {
            ColumnScanEnd::Done(resolved) => resolved,
            ColumnScanEnd::Declined => {
                counted!("store.column scan declined on rows visited");
                // The state the sweep must reach: a population sparse in its
                // span declines here, BEFORE any row is decoded. This replaced
                // the row-form budget abort below as the declared state — that
                // abort can no longer trip on its own (a row-form hit is a
                // visited row, and the visits were within budget), only after
                // block rows have used most of the budget first.
                sometimes!("store.column scan declined on its visit budget", true);
                return ColumnScanEnd::Declined;
            }
            ColumnScanEnd::Stopped => {
                counted!("store.column scans stopped by their caller");
                return ColumnScanEnd::Stopped;
            }
        };
        // A seal or a compaction since the store was looked at: the set the
        // rows were resolved against is one the resident pass does not answer.
        if !resident_pass_answers(&sealed) {
            drop(overrides);
            counted!("store.column scans streamed past a paged segment");
            return self.column_walk_streamed((lo, hi), strip, prop, asked, budget, ColumnRead::Values, look, f);
        }
        let mut visited = 0u64;
        let mut walked = ResidentWalk::new(resolved_bytes);
        for seg in sealed.segments.iter().rev() {
            // The blocks with rows in the span alone (the review of ledger
            // L-2104): over a store compacted to one segment, which holds a
            // block of every tenant's partition and signature, every tenant's
            // unordered columnar read asked every block of the store.
            for (b, rows) in seg.blocks_in_range(lo, hi) {
                counted!("store.resident column read blocks asked");
                let Some(col) = b.column_of(prop) else {
                    continue;
                };
                let first = b.keys[rows.start].as_slice();
                let mut ov = overrides
                    .range::<[u8], _>((
                        std::ops::Bound::Included(first),
                        std::ops::Bound::Unbounded,
                    ))
                    .peekable();
                for row in rows {
                    if !walked.step(look) {
                        counted!("store.column scans stopped by their caller");
                        return ColumnScanEnd::Stopped;
                    }
                    let k = b.keys[row].as_slice();
                    while ov.peek().is_some_and(|(ok, _)| ok.as_slice() < k) {
                        ov.next();
                    }
                    if ov.peek().is_some_and(|(ok, _)| ok.as_slice() == k) || b.commit_ts[row] > ts
                    {
                        continue;
                    }
                    sometimes!("store.columnar column scan served a block row", true);
                    visited += 1;
                    if visited as usize > budget {
                        sometimes!(
                            "store.column scan aborted on its budget in block rows",
                            true
                        );
                        return ColumnScanEnd::Declined;
                    }
                    let val = b.columns[col].get(row);
                    walked.handed(val.len());
                    f(&k[strip..], val);
                }
            }
        }
        for (k, v) in &overrides {
            if !walked.step(look) {
                counted!("store.column scans stopped by their caller");
                return ColumnScanEnd::Stopped;
            }
            let Some(bytes) = v else { continue }; // tombstone — stays gone
            let Ok(rec) = Record::decode(bytes) else {
                continue;
            };
            if let Some(val) = rec.get(PropertyId(prop)) {
                sometimes!("store.columnar column scan fell back to a row", true);
                visited += 1;
                if visited as usize > budget {
                    // Reachable only when block rows spent most of the budget
                    // first (the row-form visits alone are within it — see
                    // `resolve_rows_only`), so it shares the block arm's
                    // declared name rather than claiming a state of its own.
                    sometimes!(
                        "store.column scan aborted on its budget in block rows",
                        true
                    );
                    return ColumnScanEnd::Declined;
                }
                walked.handed(val.len());
                f(&k[strip..], val);
            }
        }
        ColumnScanEnd::Done(visited)
    }

    /// The column read over a store that PAGES (ledger L-2099), streamed: a
    /// paged segment's rows are read a window of its blocks at a time — one
    /// block first, then twice the last, up to [`SPAN_WINDOW_BLOCKS`] — each
    /// row's one column decoded as it passes and the window let go of before
    /// the next is read. A read that can decline (a finite `budget`) hands its
    /// entries over once its walk has ended within budget, as the resident
    /// pass did, and holds their column values (a read of presence, their
    /// keys) until then. An ordered read, and a read over a store holding two
    /// segments or more, is read here over any store ([`Store::column_walk`]),
    /// a store none of whose segments is paged its span one window, every
    /// resident segment's rows and blocks read in place.
    ///
    /// The write tail's rows are read a window at a time as well, as
    /// [`Store::merge_range`] reads them (ledgers L-2095, L-2102): copied out
    /// beside the sealed set the walk reads and checked against it, or with
    /// the copy-out lever off borrowed under the latches for the window
    /// alone, at most about the copy-out cap of them, a window whose span
    /// holds more ending where its copy did. A copy of a chain is its
    /// versions' handles, and each is opened as its key is merged. The read
    /// resolved every tail row of its span, decrypted and owned, into one map
    /// before it read a segment: a tail that never sealed — a loaded server's, in
    /// every a build run — held every node version written since the start,
    /// once a read over the node partition.
    ///
    /// The sources are merged by a heap of their next keys, and a resident
    /// block is a source of a window only when it has rows there: a key costs
    /// O(log sources), and a block with no row in the span costs nothing.
    ///
    /// A paged segment carries no column blocks, so its rows ARE a column
    /// read, and the resident pass resolved every visible one of them, key
    /// and decrypted record owned, into its override map before reading the
    /// column from it. A read with no budget — a vector index's build, a
    /// property's statistics — held the whole partition that way, out of
    /// reach of any stop: on a loaded server (build 1030) two or three of them
    /// overlapping held 10 to 15 GB with their statements' meters at 0 MB,
    /// until the kernel killed the server.
    ///
    /// Each key is answered as a scan of the records answers it
    /// ([`Store::scan_at`]), one entry a key, in key order: the windows cut
    /// `[lo, hi)`, every source — the tail's rows, a resident segment's
    /// chains and its blocks, a paged segment's window — is cut at the same
    /// edges, and the first source in precedence (the tail, then the segments
    /// newest first, a segment's chains before its blocks) holding a version
    /// of the key at or below `ts` resolves it: a record to its column, a
    /// block row to its block's column, a tombstone, or a row lacking the
    /// property, to nothing. The budgets count as the resident pass counts
    /// them: a row-form row visited until its key is resolved, the tail's
    /// rows every one, the record bytes resolved (the byte budget, for a
    /// budgeted read only), and the entries handed over; past one the read
    /// declines, as it did.
    ///
    /// The resident pass lets any row-form row shadow every block row of its
    /// key, so beside a newer segment's block row of a key it answered an
    /// older segment's row (ledger L-2101): it reads only a store of one
    /// sealed segment at most, where no row-form row is older than a block
    /// row of its key. This read answers the newer.
    ///
    /// `look` is asked before each window is read, once it is read, every
    /// [`SCAN_LOOK_ROWS`] rows and every [`SCAN_LOOK_BYTES`] of values handed
    /// over or held back, told the bytes of records the walk holds: the
    /// window's, and what holding back takes, whole (ledger L-2722). Between
    /// two windows the span
    /// window hook runs (`Store::set_span_window_hook`), no window's rows
    /// held and no latch.
    #[allow(clippy::too_many_arguments)]
    fn column_walk_streamed(
        &self,
        (lo, hi): (&[u8], Option<&[u8]>),
        strip: usize,
        prop: u32,
        ts: u64,
        budget: usize,
        read: ColumnRead,
        look: &mut ScanLook<'_>,
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> ColumnScanEnd<u64> {
        // One opener for the walk: the ring is asked once per key it meets.
        let mut opener = self.inner.at_rest.as_deref().map(at_rest::AtRest::opener);
        // As `resolve_rows_only`: the byte budget binds a budgeted read
        // alone; one with no budget has no decline path.
        let byte_budget = if budget == usize::MAX {
            usize::MAX
        } else {
            self.inner
                .column_scan_byte_budget
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let mut walk = ColumnWalkFigures::default();
        let mut ended: Option<ColumnScanEnd<u64>> = None;
        // A read that can decline hands nothing over until it knows it will
        // not: its caller decodes, and counts the reads of an encrypted
        // column, as it is handed each entry, and a declined read is read
        // again by the caller's per-member path. Held until the walk ends:
        // the entries' column values, bounded by the budget's entries and
        // its record bytes, or for a read of presence the keys alone, one
        // behind another in pieces ([`held_back::HeldBack`]). A read
        // with no budget cannot decline, and hands each entry over at once.
        let declinable = budget != usize::MAX;
        let keep_value = !matches!(read, ColumnRead::Presence);
        let mut held_back = held_back::HeldBack::default();
        let copyout = self
            .inner
            .tail_span_copyout
            .load(std::sync::atomic::Ordering::Relaxed);
        let tail_rows = self
            .inner
            .tail_copyout_cap
            .load(std::sync::atomic::Ordering::Relaxed)
            .max(1);
        let window_blocks = self
            .inner
            .span_window_blocks
            .load(std::sync::atomic::Ordering::Relaxed)
            .max(1);
        enum Src<'a> {
            /// A row-form chain: the tail's, or a segment's.
            Chain(&'a [Version]),
            /// A resident block's row, with the column's index in the block.
            Block(&'a crate::columnar::ColumnBlock, Option<usize>, usize),
        }
        /// What resolved a key.
        enum Resolved<'a> {
            /// A row-form version: its bytes, or a tombstone.
            Row(Option<std::borrow::Cow<'a, [u8]>>),
            /// A row-form version sealed at rest in chunks, opened in its directory's chunk and the one that holds
            /// the column alone (ledger L-2363): the column's tagged value, or `None` where the record lacks it.
            Prop(Option<Vec<u8>>),
            /// A block row, with the column's index in its block.
            Block(&'a crate::columnar::ColumnBlock, Option<usize>, usize),
        }
        /// A source of the window and its precedence: lower first.
        type Cursor<'a> = (usize, std::iter::Peekable<Box<dyn Iterator<Item = (&'a [u8], Src<'a>)> + 'a>>);
        // The read's point, clamped to the clock and PINNED for the read in
        // one step under the pins latch, as `merge_range`'s walk takes it
        // ([`Store::pin_walk`]): its windows read the sealed set again
        // whenever a seal or a compaction moves it, and a compaction that
        // retired past the point would take a version at or below it that a
        // newer one shadows. Every read pins, one of the newest versions as
        // much as one at a past point: the newest is read at the clock as it
        // starts, which the clock passes as soon as another commit lands. A
        // pin holds a history purge's compaction below it, and the purge
        // stays owed until a pass after it (`Store::history_purge_done`).
        let (ts, _pin) = self.pin_walk(ts);
        let mut sealed: std::sync::Arc<Sealed> = self.inner.sealed.load_full();
        let mut window_lo: Vec<u8> = lo.to_vec();
        let (mut windows, mut peak) = (0u64, 0u64);
        'epoch: loop {
            // One sealed set, until a seal or a compaction moves it.
            let epoch = std::sync::Arc::clone(&sealed);
            let segs: Vec<&std::sync::Arc<SealedSegment>> = epoch.segments.iter().rev().collect();
            // Each resident block with rows from where the walk stands to the
            // span's end — the column's index in it (none when its rows lack
            // the property), its rows not read yet, and its precedence — and a
            // heap of them by the next key each has to read: a window takes,
            // from the blocks whose next key is below its end, their rows
            // below it. A block row without the column still resolves its
            // key, to nothing, over an older generation's.
            //
            // Only blocks with rows in the span, and only those a window
            // reaches, are read (ledger L-2099's review): a compaction builds
            // one block per partition and signature across the whole store, so
            // a young compacted segment beside the paged base holds blocks of
            // every tenant, and every window boxed a cursor over each of them
            // and every key peeked at each — O(the store's blocks) a key, for
            // every tenant's column read.
            type BlockRows<'a> = (&'a crate::columnar::ColumnBlock, Option<usize>, std::ops::Range<usize>, usize);
            let mut blocks: Vec<BlockRows<'_>> = Vec::new();
            let mut next_block: std::collections::BinaryHeap<std::cmp::Reverse<(&[u8], usize)>> =
                std::collections::BinaryHeap::new();
            for (i, s) in segs.iter().enumerate() {
                // Found by the blocks' key spans, as `merge_range` finds them.
                for (b, rows) in s.blocks_in_range(&window_lo, hi) {
                    next_block.push(std::cmp::Reverse((b.keys[rows.start].as_slice(), blocks.len())));
                    // A segment's blocks come after its chains in precedence.
                    blocks.push((b, b.column_of(prop), rows, 2 + 2 * i));
                }
            }
            loop {
                // Where the paged segments end the window, as `merge_range`
                // cuts it: the nearest edge a paged segment puts `width` of its
                // blocks past where the window starts, or the span's end. The
                // first window is one block, each next twice the last up to
                // `window_blocks`: a budgeted read that declines after a few
                // rows fetches a block or two, as the row-at-a-time walk did,
                // not a whole window. A store none of whose segments is paged
                // reads its span as one window — the tail's edge apart — in
                // place.
                let width = window_blocks.min(1usize << windows.min(16));
                let paged_hi: Option<Vec<u8>> = segs
                    .iter()
                    .filter_map(|s| s.paged_window_end(&window_lo, width))
                    .filter(|edge| hi.is_none_or(|h| *edge < h))
                    .min()
                    .map(<[u8]>::to_vec);
                let bound: Option<&[u8]> = paged_hi.as_deref().or(hi);
                // A look before each window is read.
                walk.since_look = 0;
                if !look(held_back.bytes()) {
                    ended = Some(ColumnScanEnd::Stopped);
                    break 'epoch;
                }
                // The window's tail rows, beside `epoch`, as `merge_range`
                // takes them — each cut to what this read answers: its
                // newest version at or below `ts`, its record cut to the
                // column (ledger L-2116). So the window holds, and tells its
                // look, the column of one version of each row, not every
                // property of every version: a read of one small column over
                // wide records still in the tail is charged the column. The
                // copy-out takes that one version of each row before the
                // record is cut, and none of the row's others. The window's
                // bound on the rows it takes is kept.
                let mut copy: Vec<(LogicalKey, Option<Version>)> = Vec::new();
                let mut tail_edge: Option<Vec<u8>> = None;
                if self.tail_has_versions() {
                    if copyout {
                        let (rows, edge) = self.inner.tail.window_copied_at(&window_lo, bound, tail_rows, ts);
                        if !std::sync::Arc::ptr_eq(&epoch, &self.sealed()) {
                            counted!("store.span copy-out discarded: a seal landed inside it");
                            sealed = self.inner.sealed.load_full();
                            continue 'epoch;
                        }
                        copy = rows
                            .into_iter()
                            .map(|(k, version)| {
                                let cut = tail_row_for_column(version.as_slice(), ts, prop);
                                (k, cut)
                            })
                            .collect();
                        tail_edge = edge;
                    } else {
                        let g = self.inner.tail.read_all();
                        let now = self.inner.sealed.load_full();
                        if !std::sync::Arc::ptr_eq(&epoch, &now) {
                            drop(g);
                            sealed = now;
                            continue 'epoch;
                        }
                        // Cut under the latch, from the borrowed rows; held
                        // cut, the window needs the latch no longer.
                        let (rows, edge) = g.window_sorted(&window_lo, bound, tail_rows);
                        tail_edge = edge.cloned();
                        copy = rows
                            .into_iter()
                            .map(|(k, versions)| (k.clone(), tail_row_for_column(versions, ts, prop)))
                            .collect();
                        drop(g);
                    }
                } else if !std::sync::Arc::ptr_eq(&epoch, &self.sealed()) {
                    sealed = self.inner.sealed.load_full();
                    continue 'epoch;
                }
                let tail_part: Vec<(&LogicalKey, &[Version])> = copy.iter().map(|(k, v)| (k, v.as_slice())).collect();
                let window_hi: Option<Vec<u8>> = tail_edge.or(paged_hi);
                let w_hi: Option<&[u8]> = window_hi.as_deref().or(hi);
                windows += 1;
                // One owned buffer per PAGED segment (None for resident), the
                // window's rows alone, each with the one version a read at
                // `ts` takes of it ([`SealedSegment::paged_range_owned_at`]).
                let paged_owned: Vec<Option<segment::OwnedRange>> = segs
                    .iter()
                    .map(|s| s.paged_range_owned_at(&window_lo, w_hi, false, ts))
                    .collect();
                let window_rows: u64 = paged_owned.iter().flatten().map(|r| r.len() as u64).sum();
                // What the window holds: each row's key and the value of the
                // version it holds of the row, where it holds one.
                let chain_bytes = |k: &[u8], versions: &[Version]| -> u64 {
                    let values: usize = versions.iter().map(|v| v.value.as_ref().map_or(0, |b| b.len())).sum();
                    (k.len() + values) as u64
                };
                let window_bytes: u64 = paged_owned
                    .iter()
                    .flatten()
                    .flatten()
                    .map(|(k, version)| chain_bytes(k, version.as_slice()))
                    .sum::<u64>()
                    + tail_part.iter().map(|&(k, versions)| chain_bytes(k, versions)).sum::<u64>();
                peak = peak.max(window_rows);
                note_column_scan_rows(tail_part.len() as u64 + window_rows);
                // A look once the window is read, told what it holds (ledger
                // L-2108): told it only every 1,024 keys, a window of fewer
                // — wide records, or one cut at the tail's edge — was read,
                // held and let go of with its statement's meter never told.
                walk.since_look = 0;
                walk.since_look_bytes = 0;
                if !look(window_bytes + held_back.bytes()) {
                    ended = Some(ColumnScanEnd::Stopped);
                    break 'epoch;
                }

                // Sources with their PRECEDENCE: the tail's rows (0), then each
                // segment newest first (the i-th from the newest), its chains
                // (1 + 2i) and then its blocks (2 + 2i).
                let mut sources: Vec<Cursor<'_>> = Vec::new();
                let it: Box<dyn Iterator<Item = (&[u8], Src)>> =
                    Box::new(tail_part.iter().map(|&(k, v)| (k.as_slice(), Src::Chain(v))));
                sources.push((0, it.peekable()));
                for (i, seg) in segs.iter().enumerate() {
                    let it: Box<dyn Iterator<Item = (&[u8], Src)>> = match seg.as_resident() {
                        // Resident: borrow the chains in place, no copy.
                        Some(s) => Box::new(
                            s.range(&window_lo, w_hi)
                                .map(|(k, v)| (k.as_slice(), Src::Chain(v.as_slice()))),
                        ),
                        // Paged: the window's owned buffer, a version a row
                        // at most: a row without one resolves nothing here,
                        // and is still a row visited, as every row is.
                        None => Box::new(
                            paged_owned[i]
                                .as_ref()
                                .expect("a paged segment has a buffer")
                                .iter()
                                .map(|(k, v)| (k.as_slice(), Src::Chain(v.as_slice()))),
                        ),
                    };
                    sources.push((1 + 2 * i, it.peekable()));
                }
                // The blocks whose next key is in the window, each a cursor
                // over its rows below the window's end; one with rows past it
                // waits in the heap for the window that reaches them.
                while let Some(std::cmp::Reverse((next, bi))) = next_block.peek().copied() {
                    if w_hi.is_some_and(|h| next >= h) {
                        break;
                    }
                    next_block.pop();
                    let (b, col, prec) = (blocks[bi].0, blocks[bi].1, blocks[bi].3);
                    let rows = &mut blocks[bi].2;
                    let end = match w_hi {
                        Some(h) => rows.start + b.keys[rows.clone()].partition_point(|k| k.as_slice() < h),
                        None => rows.end,
                    };
                    let range = rows.start..end;
                    rows.start = end;
                    if rows.start < rows.end {
                        next_block.push(std::cmp::Reverse((b.keys[rows.start].as_slice(), bi)));
                    }
                    counted!("store.column read block cursors");
                    let it: Box<dyn Iterator<Item = (&[u8], Src)>> =
                        Box::new(range.map(move |row| (b.keys[row].as_slice(), Src::Block(b, col, row))));
                    sources.push((prec, it.peekable()));
                }

                // The window's keys in order, by a heap of each source's next
                // key and its precedence: a key's versions come off it source
                // by source, the first in precedence first.
                let mut heads: std::collections::BinaryHeap<std::cmp::Reverse<(&[u8], usize, usize)>> = sources
                    .iter_mut()
                    .enumerate()
                    .filter_map(|(c, (prec, src))| src.peek().map(|(k, _)| std::cmp::Reverse((*k, *prec, c))))
                    .collect();
                'keys: while let Some(std::cmp::Reverse((key, _, _))) = heads.peek().copied() {
                    // The key's resolution, from the first source in precedence
                    // that holds a version of it at or below `ts`.
                    let mut resolved: Option<Resolved<'_>> = None;
                    while let Some(std::cmp::Reverse((k, _, c))) = heads.peek().copied() {
                        if k != key {
                            break;
                        }
                        heads.pop();
                        let (prec, src) = &mut sources[c];
                        let (_, item) = src.next().expect("peeked");
                        if let Some((next, _)) = src.peek() {
                            heads.push(std::cmp::Reverse((*next, *prec, c)));
                        }
                        // A key resolved already is shadowed here, and an older
                        // row of it is not a visit: as the resident pass skips a
                        // key its map holds.
                        if resolved.is_some() {
                            continue;
                        }
                        match item {
                            // A row of the tail, every one a visit, or a
                            // segment's row until its key is resolved.
                            Src::Chain(versions) => {
                                walk.visited += 1;
                                if walk.visited > budget {
                                    ended = Some(ColumnScanEnd::Declined);
                                    break 'keys;
                                }
                                if let Some(v) = versions.iter().rev().find(|v| v.commit_ts <= ts) {
                                    // A record sealed in chunks opens only the chunk that holds the column (ledger
                                    // L-2363): a column scan of a label whose records carry a multi-megabyte
                                    // property opened every record whole, chunks and all.
                                    let chunked = match (v.at_rest, v.value.as_deref(), self.inner.at_rest.as_deref()) {
                                        (true, Some(ct), Some(ar)) if engram_crypto::envelope_is_chunked(ct) => {
                                            counted!("store.column scan opened only the chunk that holds its column");
                                            Some(match ar.open_projected(key, ct, &[prop]) {
                                                Ok(Some(cols)) => Resolved::Prop(
                                                    cols.into_iter().find(|(p, _)| *p == prop).map(|(_, b)| b),
                                                ),
                                                // Shredded: the value no longer exists, as a whole read answers it.
                                                Ok(None) => Resolved::Row(None),
                                                // Refused: latched in the key view, as a whole read's is.
                                                Err(e) => Resolved::Row(key_view::refuse_read(e)),
                                            })
                                        }
                                        _ => None,
                                    };
                                    let r = match chunked {
                                        Some(r) => r,
                                        None => Resolved::Row(v.readable_in(&mut opener, key)),
                                    };
                                    walk.held += key.len()
                                        + match &r {
                                            Resolved::Row(b) => b.as_ref().map_or(0, |b| b.len()),
                                            Resolved::Prop(b) => b.as_ref().map_or(0, Vec::len),
                                            Resolved::Block(..) => 0,
                                        };
                                    if walk.held > byte_budget {
                                        walk.on_bytes = true;
                                        ended = Some(ColumnScanEnd::Declined);
                                        break 'keys;
                                    }
                                    resolved = Some(r);
                                }
                            }
                            Src::Block(b, col, r) => {
                                if b.commit_ts[r] <= ts {
                                    resolved = Some(Resolved::Block(b, col, r));
                                }
                            }
                        }
                    }
                    // Its entry: a record's column, decoded from the record
                    // alone, or a block row's, read from the column's bytes.
                    let decoded;
                    let val: Option<&[u8]> = match &resolved {
                        Some(Resolved::Row(Some(bytes))) => {
                            decoded = Record::decode(bytes).ok();
                            let val = decoded.as_ref().and_then(|rec| rec.get(PropertyId(prop)));
                            if val.is_some() {
                                read.fell_back_to_a_row();
                            }
                            val
                        }
                        Some(Resolved::Prop(p)) => {
                            if p.is_some() {
                                read.fell_back_to_a_row();
                            }
                            p.as_deref()
                        }
                        Some(Resolved::Block(b, Some(col), r)) => {
                            read.served_a_block_row();
                            Some(b.columns[*col].get(*r))
                        }
                        // A tombstone stays gone; a block row lacking the
                        // column, or a key no version at or below `ts`
                        // resolves, is absent.
                        Some(Resolved::Row(None) | Resolved::Block(_, None, _)) | None => None,
                    };
                    if let Some(val) = val {
                        walk.handed += 1;
                        if walk.handed > budget as u64 {
                            walk.on_entries = true;
                            ended = Some(ColumnScanEnd::Declined);
                            break 'keys;
                        }
                        if declinable {
                            held_back.push(&key[strip..], if keep_value { val } else { &[] });
                        } else {
                            f(&key[strip..], val);
                        }
                        walk.since_look_bytes += (key.len() - strip + val.len()) as u64;
                    }
                    walk.since_look += 1;
                    // Every 1,024 keys, and every mebibyte of values however
                    // few keys they are (ledger L-2056).
                    if walk.since_look >= SCAN_LOOK_ROWS || walk.since_look_bytes >= SCAN_LOOK_BYTES {
                        walk.since_look = 0;
                        walk.since_look_bytes = 0;
                        if !look(window_bytes + held_back.bytes()) {
                            ended = Some(ColumnScanEnd::Stopped);
                            break 'keys;
                        }
                    }
                }
                // What the window held is let go of before the next is read.
                drop(heads);
                drop(sources);
                drop(paged_owned);
                drop(tail_part);
                drop(copy);
                if ended.is_some() {
                    break 'epoch;
                }
                match window_hi {
                    Some(next) => {
                        // Between two windows, no window's rows held and no
                        // latch: where a test's hook stands
                        // (`Store::set_span_window_hook`).
                        self.span_window_edge();
                        window_lo = next;
                    }
                    None => break 'epoch,
                }
            }
        }
        // Counted only where a paged segment's rows were read or the span was
        // cut, as the span walks' windows are; the largest looked at first.
        if peak > 0 || windows > 1 {
            COLUMN_WINDOWS.fetch_add(windows, std::sync::atomic::Ordering::Relaxed);
            if peak > COLUMN_WINDOW_ROWS_MAX.load(std::sync::atomic::Ordering::Relaxed) {
                COLUMN_WINDOW_ROWS_MAX.fetch_max(peak, std::sync::atomic::Ordering::Relaxed);
            }
        }
        match ended {
            Some(end) => {
                // Nothing of it is handed over, and it is let go of before
                // the caller's other path reads.
                drop(held_back);
                column_walk_ended(end, read, &walk)
            }
            None => {
                held_back.hand_over(f);
                ColumnScanEnd::Done(walk.handed)
            }
        }
    }

    /// Visit every live row in `[prefix + body_prefix …]` in key order,
    /// WITHOUT materialising the result set — the k-way merge the scans
    /// always implied, surfaced as an API. The visitor sees the full body
    /// and the resolved value; returning `false` stops the walk. Row-form
    /// sources hand the visitor borrowed bytes; block rows assemble their
    /// record (columns are their storage — that assembly IS the read).
    ///
    /// Resolution is identical to `scan_at`: tail over segments (newest
    /// first), newest version at or below `ts` per key, tombstones skip.
    pub fn for_each_span(
        &self,
        prefix: &KeyPrefix,
        body_prefix: &[u8],
        ts: u64,
        f: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> u64 {
        self.merge_span(prefix, body_prefix, ts, true, false, &mut |k, v| {
            f(k, v.expect("values requested"))
        })
    }

    /// [`Store::for_each_span`] for KEYS only: the visitor sees each live
    /// body and no value, and a block row's record is never assembled.
    /// Counting 1.79M blocked nodes through the value visitor assembled
    /// every record — property blobs included — to throw each away; a
    /// fresh Graph over the production export spent most of its 18.5 s
    /// first-count rebuild there.
    pub fn for_each_key_span(
        &self,
        prefix: &KeyPrefix,
        body_prefix: &[u8],
        ts: u64,
        f: &mut dyn FnMut(&[u8]) -> bool,
    ) -> u64 {
        self.merge_span(prefix, body_prefix, ts, false, false, &mut |k, _| f(k))
    }

    /// [`Store::for_each_key_span`] for a BULK WALK of a span — a derived
    /// structure's rebuild, which reads every row once and never again. Same
    /// rows, same order, same resolution; the only difference is what a PAGED
    /// segment's block cache remembers about the touch: a scan neither promotes
    /// the blocks it crosses nor evicts what a reader is using, and admits into
    /// free room only (see [`crate::paged::BlockCache`]). A rebuild of one
    /// adjacency table over a 17M-row span used to re-fault every block and
    /// cycle the working set through the eviction loop; a resident store is
    /// byte-for-byte the plain walk.
    pub fn for_each_key_span_scan(
        &self,
        prefix: &KeyPrefix,
        body_prefix: &[u8],
        ts: u64,
        f: &mut dyn FnMut(&[u8]) -> bool,
    ) -> u64 {
        counted!("store.scan-policy span walks");
        self.merge_span(prefix, body_prefix, ts, false, true, &mut |k, _| f(k))
    }

    /// [`Store::for_each_key_span`] over PART of the span: the bodies under
    /// `body_prefix` from `from` (inclusive) to `to` (exclusive; `None` — to
    /// the span's end), in key order. A body outside the span bounds nothing:
    /// a `from` below it starts at the span's first row, a `to` past it ends
    /// at its last. The walk a caller resumes where an earlier one stopped —
    /// an export walking a label's membership a chunk of ids at a time — and
    /// bounds where it ends, so each part pays for the rows in it rather than
    /// for the rest of the span: a span walk reads the tail's range before it
    /// visits a row, and a paged segment's a window of blocks at a time.
    pub fn for_each_key_range(
        &self,
        prefix: &KeyPrefix,
        body_prefix: &[u8],
        from: &[u8],
        to: Option<&[u8]>,
        ts: u64,
        f: &mut dyn FnMut(&[u8]) -> bool,
    ) -> u64 {
        self.merge_range(prefix, body_prefix, (from, to), ts, false, false, &mut |k, _| f(k))
    }

    /// [`Store::for_each_span`] over PART of the span, as
    /// [`Store::for_each_key_range`] bounds it: each live body under
    /// `body_prefix` from `from` (inclusive) to `to` (exclusive; `None` — to
    /// the span's end) with its resolved value, in key order. The walk a
    /// caller ends after a part of the span and resumes where it stopped,
    /// doing between two parts what it must not do inside a span walk — read
    /// the store again — as the relationship endpoint check reads the nodes
    /// a part's relationships name (ledger L-2099).
    pub fn for_each_range(
        &self,
        prefix: &KeyPrefix,
        body_prefix: &[u8],
        from: &[u8],
        to: Option<&[u8]>,
        ts: u64,
        f: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> u64 {
        self.merge_range(prefix, body_prefix, (from, to), ts, true, false, &mut |k, v| {
            f(k, v.expect("values requested"))
        })
    }

    /// Live bodies under `body_prefix`, one clone each, no value touched —
    /// for the index rows (membership, adjacency) whose value is empty by
    /// construction and whose READERS only ever wanted the key.
    pub fn scan_bodies_prefix(&self, prefix: &KeyPrefix, body_prefix: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.for_each_key_span(prefix, body_prefix, u64::MAX, &mut |body| {
            // The whole body (the `body_prefix` included), exactly as
            // `scan_body_prefix` returns it, so the call sites' offsets hold.
            out.push(body.to_vec());
            true
        });
        // How many bodies a caller held at once: what a walk that counts as
        // rows pass holds none of.
        counted!("store.bodies gathered whole from a span", out.len() as u64);
        out
    }

    /// The k-way merge behind the span visitors. `values` false hands the
    /// visitor `None` for block rows instead of assembling their records;
    /// `scan` reads paged segments under the block cache's scan policy (see
    /// [`Store::for_each_key_span_scan`]) — it changes no row the visitor sees.
    fn merge_span(
        &self,
        prefix: &KeyPrefix,
        body_prefix: &[u8],
        ts: u64,
        values: bool,
        scan: bool,
        f: &mut SpanVisitor<'_>,
    ) -> u64 {
        self.merge_range(prefix, body_prefix, (&[], None), ts, values, scan, f)
    }

    /// [`Store::merge_span`] over the part `(from, to)` of the span, as
    /// [`Store::for_each_key_range`] bounds it.
    #[allow(clippy::too_many_arguments)]
    fn merge_range(
        &self,
        prefix: &KeyPrefix,
        body_prefix: &[u8],
        (from, to): (&[u8], Option<&[u8]>),
        ts: u64,
        values: bool,
        scan: bool,
        f: &mut SpanVisitor<'_>,
    ) -> u64 {
        if !key_view::admit_read(self.views(), prefix) {
            return 0;
        }
        // One opener for the walk: the ring is asked once per key it meets.
        let mut opener = self.inner.at_rest.as_deref().map(at_rest::AtRest::opener);
        let mut lo = Vec::with_capacity(engram_key::PREFIX_LEN + body_prefix.len());
        prefix.encode_into(&mut lo);
        let strip = lo.len();
        lo.extend_from_slice(body_prefix);
        let hi = {
            let mut h = lo.clone();
            let mut i = h.len();
            loop {
                if i == 0 {
                    break None;
                }
                i -= 1;
                if h[i] != 0xFF {
                    h[i] += 1;
                    h.truncate(i + 1);
                    break Some(h);
                }
            }
        };
        // A part of the span, narrowed within it: never below its first key,
        // never past its end. The whole span — every caller but a ranged
        // walk — allocates nothing more here.
        let (lo, hi) = if from.is_empty() && to.is_none() {
            (lo, hi)
        } else {
            let at = |body: &[u8]| {
                let mut k = lo[..strip].to_vec();
                k.extend_from_slice(body);
                k
            };
            let start = (!from.is_empty()).then(|| at(from));
            let end = to.map(&at);
            let lo = match start {
                Some(s) if s > lo => s,
                _ => lo,
            };
            let hi = match (end, hi) {
                (Some(t), Some(h)) => Some(t.min(h)),
                (t, h) => t.or(h),
            };
            // An empty part: a range whose start is past its end is one no
            // ordered map below may be asked for.
            if hi.as_ref().is_some_and(|h| lo >= *h) {
                return 0;
            }
            (lo, hi)
        };
        let asked = ts;
        let ts = ts.min(self.now_ts());
        // STREAMING FAST PATH — no tail versions and a SINGLE PAGED sealed segment
        // (the `open_paged_dir` steady state): stream it row-by-row (block-by-block
        // via `range_for_each`, bounded to one block + the cache) instead of
        // materialising its range a window at a time. A paged segment is all row
        // form (no columnar blocks), one source, keys already in order, and the
        // SAME version resolution as the merge's chain arm below (latest version
        // <= ts, tombstone skipped) — so it is byte-identical to the merge over
        // one segment. Resident segments keep the general path (their data also
        // lives in columnar blocks, which `range_for_each` does not walk).
        //
        // The tail is read empty BEFORE the sealed set is loaded: a seal
        // publishes its segment and only then clears the tail's flag
        // (`Release`), so a reader that sees the flag clear (`Acquire`) sees
        // the segment the drained versions moved into. Loaded the other way
        // round, a seal landing between the two left the walk a set without
        // its segment and a tail without its versions.
        if !self.tail_has_versions() {
            let sealed = self.sealed();
            if sealed.segments.len() == 1 && sealed.segments[0].as_resident().is_none() {
                counted!("store.visitor scans");
                SPAN_READS_LATCH_FREE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                SPAN_READS_STREAMED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                // TERMINATION PROPAGATES. This used a NON-stopping walk with a
                // local `stop` flag: once the visitor said stop, the closure
                // returned early per row while the walk kept fetching, verifying
                // and decoding every remaining block in the span. A budgeted
                // reader paid for the span, not for its budget — which is exactly
                // what `range_for_each_until` exists to prevent, and it was not
                // used here only because it could not carry the scan policy.
                // It can now.
                let mut visited = 0u64;
                // A walk that reads no value asks only whether each row is live,
                // where the file's keyed check covers its values.
                let covered = sealed.segments[0].is_keyed();
                let complete = sealed.segments[0].range_for_each_until(
                    &lo,
                    hi.as_deref(),
                    scan,
                    |k: &[u8], versions: Chain<'_>| {
                        if let Some(v) = versions.newest_at(ts) {
                            if !values {
                                if v.live_in(&mut opener, k, covered) {
                                    visited += 1;
                                    return f(&k[strip..], None);
                                }
                                return true;
                            }
                            if let Some(bytes) = v.readable_in(&mut opener, k) {
                                visited += 1;
                                return f(&k[strip..], Some(&bytes[..]));
                            }
                        }
                        true
                    },
                );
                if !complete {
                    SPAN_STOPPED_EARLY.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                return visited;
            }
        }
        counted!("store.visitor scans");
        // The walk's point, PINNED for the walk ([`Store::pin_walk`]): its
        // windows read the sealed set again whenever a seal or a compaction
        // moves it.
        let (ts, _pin) = self.pin_walk(asked);

        // THE WALK, A WINDOW AT A TIME (ledgers L-2086, L-2095, L-2102). A
        // PAGED segment's range is materialised into an owned buffer — a
        // k-way merge holds every cursor at once, and a paged cursor cannot
        // borrow into transient cache blocks — each key, and the one version
        // of it the walk's point takes, copied out of its block (ledger
        // L-2391; `SealedSegment::paged_range_owned_at`), the key's other
        // versions read in place and left there. Materialised for
        // the whole span, a walk of the node partition held every node record
        // before it visited one row: on a loaded server every partition-wide build,
        // count and walk held 11 to 14 GB, uncharged and out of reach of any
        // stop. So the span is cut into windows, each paged segment
        // contributing at most `window_blocks` blocks to one, and a window's
        // ranges are materialised, merged and let go of before the next is
        // read.
        //
        // THE TAIL'S ROWS, A WINDOW AT A TIME too. They were read once for the
        // whole walk: copied out, or past the copy's cap borrowed under every
        // shard's read latch, held until the walk returned — so a walk with
        // more of the tail in its span than the cap held every writer for its
        // whole length, and a walk that copied held every tail row of its span
        // at once. Now each window copies out (or, with the copy-out lever
        // off, borrows under the latches it then holds for that window alone)
        // at most about `tail_rows` of the tail's rows, and a window whose
        // span holds more of the tail ends where the copy did
        // ([`tail::ShardedTail::window_copied_at`]): the window's end is the
        // nearest of a paged segment's block edge and the tail's.
        //
        // THE CONSISTENCY a copy must earn. The tail and the sealed set are
        // read separately, and a seal moves versions from one to the other: a
        // copy taken one shard latch at a time, beside a sealed set loaded on
        // the other side of a seal, holds a version twice or not at all —
        // `adjacency_repair_differential.rs` caught that once as a live
        // relationship count of 23,976 against a true 23,975. So each
        // window's tail rows are taken beside the sealed set the walk reads,
        // and that set is read again after them: the same set (by pointer)
        // means no seal completed across the copy, and the window's two
        // sources are one picture. A different set — a seal or a compaction
        // landed — reads the window again over the new set, whose block edges
        // the window is cut at. On the borrow path the set is read under the
        // latches, where no seal can complete. Each key is resolved within one
        // window, from one picture, and the windows partition `[lo, hi)` in
        // key order: the walk answers as the whole-span merge did.
        //
        // THE NEW SET MUST STILL HOLD THE WALK'S POINT (ledger L-2095's
        // review). A compaction retires every version a newer one at or below
        // its watermark shadows, and with no reader pinned the watermark is
        // the clock: a key the walk had yet to reach, written again after the
        // walk's point and merged, kept only its newer version, and the
        // windows after the merge answered the base's older value of it, a row
        // it deleted as live, or a row it added as absent. A walk held one
        // sealed set for its whole length, and could not meet that. So the
        // walk pins its point, as a transaction's snapshot does, and no
        // compaction retires what it reads.
        //
        // The sources of a window — the tail's rows, each segment's chains, a
        // resident segment's blocks, a paged segment's buffer — are merged by
        // a heap of their next keys and their precedence (ledger L-2104): a
        // key costs O(log sources), and a resident block is a source only of
        // a window where it has rows. A compaction builds one block a
        // partition and signature across the whole store, so beside a young
        // compacted segment of ten thousand tenants' blocks every window boxed
        // a cursor for each and every key peeked at each.
        let copyout = self
            .inner
            .tail_span_copyout
            .load(std::sync::atomic::Ordering::Relaxed);
        let tail_rows = self
            .inner
            .tail_copyout_cap
            .load(std::sync::atomic::Ordering::Relaxed)
            .max(1);
        let window_blocks = self
            .inner
            .span_window_blocks
            .load(std::sync::atomic::Ordering::Relaxed)
            .max(1);
        enum Item<'a> {
            Chain(&'a [Version]),
            Block(&'a crate::columnar::ColumnBlock, usize),
        }
        /// A source of a window, with its precedence (lower first) and
        /// whether its values are authenticated without an open.
        type Cursor<'a> = (usize, bool, std::iter::Peekable<Box<dyn Iterator<Item = (&'a [u8], Item<'a>)> + 'a>>);
        let mut sealed: std::sync::Arc<Sealed> = self.inner.sealed.load_full();
        let mut window_lo: Vec<u8> = lo.clone();
        let (mut visited, mut windows, mut peak, mut paged_peak) = (0u64, 0u64, 0u64, 0u64);
        let (mut latched, mut under_latches) = (false, 0u64);
        'epoch: loop {
            // One sealed set, until a seal or a compaction moves it: its
            // segments newest first, and each resident block with rows from
            // where the walk stands to the span's end, by the next key each
            // has to give.
            let epoch = std::sync::Arc::clone(&sealed);
            let segs: Vec<&std::sync::Arc<SealedSegment>> = epoch.segments.iter().rev().collect();
            let mut blocks: Vec<(&crate::columnar::ColumnBlock, std::ops::Range<usize>, usize)> = Vec::new();
            let mut next_block: std::collections::BinaryHeap<std::cmp::Reverse<(&[u8], usize)>> =
                std::collections::BinaryHeap::new();
            for (i, s) in segs.iter().enumerate() {
                // Found by the blocks' key spans (ledger L-2104's review):
                // asked of every block, a short walk beside ten thousand
                // tenants' blocks did ten thousand pairs of binary searches.
                for (b, rows) in s.blocks_in_range(&window_lo, hi.as_deref()) {
                    next_block.push(std::cmp::Reverse((b.keys[rows.start].as_slice(), blocks.len())));
                    // A segment's blocks come after its chains in precedence.
                    blocks.push((b, rows, 2 + 2 * i));
                }
            }
            loop {
                // Where the paged segments end the window: the nearest edge a
                // paged segment puts `window_blocks` of its blocks past where
                // the window starts, or the span's end. Each edge is above
                // `window_lo`, so a walk ends.
                let paged_hi: Option<Vec<u8>> = segs
                    .iter()
                    .filter_map(|s| s.paged_window_end(&window_lo, window_blocks))
                    .filter(|edge| hi.as_deref().is_none_or(|h| *edge < h))
                    .min()
                    .map(<[u8]>::to_vec);
                let bound: Option<&[u8]> = paged_hi.as_deref().or(hi.as_deref());
                // The window's tail rows: copied out, or borrowed under the
                // latches held for this window alone — beside `epoch`.
                // A copied row holds the one version the walk's point takes
                // of it, or none; a borrowed one, its whole chain.
                let mut copy: Vec<(LogicalKey, Option<Version>)> = Vec::new();
                let mut latch: Option<tail::AllRead<'_>> = None;
                let mut tail_edge: Option<Vec<u8>> = None;
                if self.tail_has_versions() {
                    if copyout {
                        let (rows, edge) = self.inner.tail.window_copied_at(&window_lo, bound, tail_rows, ts);
                        if !std::sync::Arc::ptr_eq(&epoch, &self.sealed()) {
                            // A seal landed inside the copy: this window again,
                            // over the set it moved the versions into.
                            counted!("store.span copy-out discarded: a seal landed inside it");
                            sometimes!("store.a seal landed inside a span copy-out", true);
                            sealed = self.inner.sealed.load_full();
                            continue 'epoch;
                        }
                        counted!("store.span copied the tail out per shard");
                        copy = rows;
                        tail_edge = edge;
                    } else {
                        let g = self.inner.tail.read_all();
                        // Read UNDER the latches: no seal completes while they
                        // are held, so this pairing is one picture.
                        let now = self.inner.sealed.load_full();
                        if !std::sync::Arc::ptr_eq(&epoch, &now) {
                            drop(g);
                            sealed = now;
                            continue 'epoch;
                        }
                        counted!("store.span window borrowed the tail under its latches");
                        latch = Some(g);
                    }
                } else if !std::sync::Arc::ptr_eq(&epoch, &self.sealed()) {
                    // The tail drained since the set was read: a seal moved
                    // its versions into a segment this set does not hold.
                    sealed = self.inner.sealed.load_full();
                    continue 'epoch;
                }
                let tail_part: Vec<(&LogicalKey, &[Version])> = match latch.as_ref() {
                    Some(g) => {
                        let (rows, edge) = g.window_sorted(&window_lo, bound, tail_rows);
                        tail_edge = edge.cloned();
                        rows.into_iter().map(|(k, v)| (k, v.as_slice())).collect()
                    }
                    None => copy.iter().map(|(k, v)| (k, v.as_slice())).collect(),
                };
                // The window ends at the tail's edge where the tail holds more
                // of it than a window takes (always below the paged edge),
                // else at the paged edge, else at the span's end.
                if tail_edge.is_some() {
                    counted!("store.span window ended at the tail's edge");
                }
                let window_hi: Option<Vec<u8>> = tail_edge.or(paged_hi);
                let w_hi: Option<&[u8]> = window_hi.as_deref().or(hi.as_deref());
                windows += 1;
                // One owned buffer per PAGED segment (None for resident), the
                // window's rows alone, each with the one version the walk's
                // point takes of it, or none: a row without one resolves
                // nothing, and leaves its key to the sources after it.
                // Materialised before the sources so it outlives the cursors
                // that borrow it.
                let paged_owned: Vec<Option<segment::OwnedRange>> = segs
                    .iter()
                    .map(|s| s.paged_range_owned_at(&window_lo, w_hi, scan, ts))
                    .collect();
                let paged_rows: u64 = paged_owned.iter().flatten().map(|r| r.len() as u64).sum();
                paged_peak = paged_peak.max(paged_rows);
                peak = peak.max(paged_rows + tail_part.len() as u64);

                // Sources with their PRECEDENCE: the tail's rows (0), then each
                // segment newest first (the i-th from the newest), its chains
                // (1 + 2i) and then its blocks (2 + 2i) — disjoint within one
                // segment, so the order between those two is convention.
                let mut sources: Vec<Cursor<'_>> = Vec::new();
                let it: Box<dyn Iterator<Item = (&[u8], Item)>> =
                    Box::new(tail_part.iter().map(|&(k, v)| (k.as_slice(), Item::Chain(v))));
                sources.push((0, true, it.peekable()));
                for (i, seg) in segs.iter().enumerate() {
                    let it: Box<dyn Iterator<Item = (&[u8], Item)>> = match seg.as_resident() {
                        // Resident: borrow the chains in place, no copy.
                        Some(s) => Box::new(
                            s.range(&window_lo, w_hi)
                                .map(|(k, v)| (k.as_slice(), Item::Chain(v.as_slice()))),
                        ),
                        // Paged: iterate the window's owned buffer.
                        None => Box::new(
                            paged_owned[i]
                                .as_ref()
                                .expect("a paged segment has a buffer")
                                .iter()
                                .map(|(k, v)| (k.as_slice(), Item::Chain(v.as_slice()))),
                        ),
                    };
                    sources.push((1 + 2 * i, seg.is_keyed(), it.peekable()));
                }
                // The blocks whose next key is in the window, each a cursor
                // over its rows below the window's end; one with rows past it
                // waits in the heap for the window that reaches them.
                while let Some(std::cmp::Reverse((next, bi))) = next_block.peek().copied() {
                    if w_hi.is_some_and(|h| next >= h) {
                        break;
                    }
                    next_block.pop();
                    let (b, prec) = (blocks[bi].0, blocks[bi].2);
                    let rows = &mut blocks[bi].1;
                    let end = match w_hi {
                        Some(h) => rows.start + b.keys[rows.clone()].partition_point(|k| k.as_slice() < h),
                        None => rows.end,
                    };
                    let range = rows.start..end;
                    rows.start = end;
                    if rows.start < rows.end {
                        next_block.push(std::cmp::Reverse((b.keys[rows.start].as_slice(), bi)));
                    }
                    counted!("store.span block cursors");
                    let it: Box<dyn Iterator<Item = (&[u8], Item)>> =
                        Box::new(range.map(move |row| (b.keys[row].as_slice(), Item::Block(b, row))));
                    // A block's values are authenticated with its segment.
                    sources.push((prec, true, it.peekable()));
                }

                // The window's keys in order, by a heap of each source's next
                // key and its precedence: a key's versions come off it source by
                // source, the first in precedence first, which resolves it.
                let mut heads: std::collections::BinaryHeap<std::cmp::Reverse<(&[u8], usize, usize)>> = sources
                    .iter_mut()
                    .enumerate()
                    .filter_map(|(c, (prec, _, src))| src.peek().map(|(k, _)| std::cmp::Reverse((*k, *prec, c))))
                    .collect();
                let mut stop = false;
                let visited_before = visited;
                while let Some(std::cmp::Reverse((key, _, _))) = heads.peek().copied() {
                    let mut resolved = false;
                    while let Some(std::cmp::Reverse((k, _, c))) = heads.peek().copied() {
                        if k != key {
                            break;
                        }
                        heads.pop();
                        let (prec, covered, src) = &mut sources[c];
                        let (_, item) = src.next().expect("peeked");
                        if let Some((next, _)) = src.peek() {
                            heads.push(std::cmp::Reverse((*next, *prec, c)));
                        }
                        if resolved || stop {
                            continue; // shadowed by a newer generation
                        }
                        match item {
                            Item::Chain(versions) => {
                                if let Some(v) = versions.iter().rev().find(|v| v.commit_ts <= ts) {
                                    resolved = true;
                                    if !values {
                                        if v.live_in(&mut opener, key, *covered) {
                                            visited += 1;
                                            stop = !f(&key[strip..], None);
                                        }
                                    } else if let Some(bytes) = v.readable_in(&mut opener, key) {
                                        visited += 1;
                                        stop = !f(&key[strip..], Some(&bytes));
                                    }
                                }
                            }
                            Item::Block(b, row) => {
                                if b.commit_ts[row] <= ts {
                                    resolved = true;
                                    visited += 1;
                                    let keep = if values {
                                        counted!("store.block rows assembled");
                                        let bytes = b.value_at(row);
                                        f(&key[strip..], Some(&bytes))
                                    } else {
                                        f(&key[strip..], None)
                                    };
                                    stop = !keep;
                                }
                            }
                        }
                    }
                    if stop {
                        break;
                    }
                }
                if latch.is_some() {
                    latched = true;
                    under_latches += visited - visited_before;
                }
                // What the window held is let go of before the next is read —
                // and the latches of a borrowed window with it.
                drop(heads);
                drop(sources);
                drop(paged_owned);
                drop(tail_part);
                drop(latch);
                drop(copy);
                if stop {
                    break 'epoch;
                }
                match window_hi {
                    Some(next) => {
                        // Between two windows, no window's rows held and no
                        // latch: where a test's hook stands
                        // (`Store::set_span_window_hook`).
                        self.span_window_edge();
                        window_lo = next;
                    }
                    None => break 'epoch,
                }
            }
        }
        // THE WRITER-EXCLUSION PROBE, one count a walk: whether a window of it
        // held every shard's read latch (the copy-out lever off), and the
        // rows merged under them — the size of what every writer waited on.
        // Rows rather than nanoseconds: `Instant::now` is clippy-banned in
        // the engine crates, and the merge's work is proportional to them.
        if latched {
            SPAN_READS_EXCLUDING_WRITERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            SPAN_ROWS_UNDER_LATCHES.fetch_add(under_latches, std::sync::atomic::Ordering::Relaxed);
        } else {
            SPAN_READS_LATCH_FREE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        // Counted only where a paged segment's rows were read or the span was
        // cut: a walk over a little of the tail and resident segments alone is
        // one window, the span, and copies no record. The largest looked at
        // first, so a walk that does not move it writes no line every walk
        // shares.
        if paged_peak > 0 || windows > 1 {
            SPAN_WINDOWS.fetch_add(windows, std::sync::atomic::Ordering::Relaxed);
            if peak > SPAN_WINDOW_ROWS_MAX.load(std::sync::atomic::Ordering::Relaxed) {
                SPAN_WINDOW_ROWS_MAX.fetch_max(peak, std::sync::atomic::Ordering::Relaxed);
            }
            SPAN_WINDOW_ROWS_PEAK_HERE.with(|p| p.set(p.get().max(peak)));
        }
        visited
    }

    /// Count live rows whose body starts with `body_prefix` — the read a
    /// bare `count()` needs, WITHOUT cloning a single value. The general
    /// scan clones every record it returns; counting 1.8M nodes through it
    /// materialises the database to throw it away (the port benchmark paid
    /// that in full). MVCC and tombstones resolve exactly as in scans.
    pub fn count_at(&self, prefix: &KeyPrefix, body_prefix: &[u8], ts: u64) -> u64 {
        counted!("store.count scans");
        self.for_each_key_span(prefix, body_prefix, ts, &mut |_| true)
    }

    /// Row-form half of [`Store::resolve_span`]: tail + segment entries,
    /// NO blocks. The resident column read uses it as its override set
    /// ([`Store::column_walk_resident`]); a store that pages never builds
    /// one for its segments' rows ([`Store::column_walk_streamed`]).
    ///
    /// `visit_budget` bounds the ROWS this walk may visit (distinct keys,
    /// carrying the property or not); past it the walk STOPS and answers
    /// [`ColumnScanEnd::Declined`], and the caller declines to its per-id
    /// path. The bound is on visits rather than on hits because the visit is
    /// the cost: each row is a record resolved and a value cloned. The
    /// production mirror's labels interleave in id space, so the `[lo, hi)`
    /// of a 15-node label spanned the whole node partition and one property
    /// read walked ~5M rows (6 s, gigabytes of transient) to find 15 that
    /// carried it — and a budget that counted only hits never fired. `look`
    /// is asked before the walk and every [`SCAN_LOOK_ROWS`] rows it visits,
    /// told the bytes it holds; a look that says stop ends it,
    /// [`ColumnScanEnd::Stopped`]. `held` is set to the bytes the resolved
    /// rows hold, keys included: what the caller's walk of them tells its
    /// looks.
    #[allow(clippy::too_many_arguments)]
    fn resolve_rows_only(
        &self,
        tail: Option<&tail::ShardedTail>,
        lo: &[u8],
        hi: Option<&[u8]>,
        ts: u64,
        prop: u32,
        visit_budget: usize,
        look: &mut ScanLook<'_>,
        held_out: &mut u64,
    ) -> ColumnScanEnd<ResolvedSpan> {
        let mut out: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        // One opener for the walk: the ring is asked once per key it meets.
        let mut opener = self.inner.at_rest.as_deref().map(at_rest::AtRest::opener);
        // Each row resolved as the read of column `prop` needs it: its
        // record cut to the column (ledger L-2116). Held whole, a read of one
        // small column over wide records held, and was charged, the records:
        // past its share it declined to the per-member gather at a fraction
        // of it.
        let mut visible = |k: &[u8], versions: Chain<'_>| -> Option<Option<Vec<u8>>> {
            versions
                .newest_at(ts)
                .map(|v| v.readable_in(&mut opener, k).map(|b| record_cut_to(&b, prop)))
        };
        let mut visited = 0usize;
        // BYTES held, beside rows visited. The row budget is `factor ×
        // |members|`, and for a wide label that is a lot of rows: the
        // production Basin enrichment count (150k members, ~2 KB
        // records) walked up to 1.2M rows of the interleaved span into this
        // map — 2 to 3.8 GB of resident set per execution, reported by the
        // Bolt layer, and the transient that OOM-killed the 12Gi pod — and
        // then declined anyway. Past the byte budget the walk stops and the
        // caller's per-member gather answers, exactly as past the row budget.
        //
        // ONLY for a BUDGETED read. An unbounded read (`visit_budget ==
        // usize::MAX`: `scan_column_at`, the index build) has no decline
        // path — its caller `expect`s completion — and v88 applied the byte
        // budget to it anyway: eight production statements panicked a worker
        // ("an unbounded budget never aborts") and had their connections
        // closed. A read that cannot decline is not bounded here; the bytes
        // it holds are its caller's contract to keep small.
        let byte_budget = if visit_budget == usize::MAX {
            usize::MAX
        } else {
            self.inner
                .column_scan_byte_budget
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let mut held = 0usize;
        let mut stopped_on_bytes = false;
        let mut stopped_by_look = false;
        if !look(0) {
            return ColumnScanEnd::Stopped;
        }
        // Skipped when the tail is empty (None) — see resolve_span.
        if let Some(t) = tail {
            let complete = t.for_each_in_range_until(lo, hi, |k, versions| {
                visited += 1;
                if visited > visit_budget {
                    return false;
                }
                if let Some(v) = visible(k, Chain::Resident(versions)) {
                    held += k.len() + v.as_ref().map_or(0, |b| b.len());
                    out.insert(k.clone(), v);
                    if held > byte_budget {
                        stopped_on_bytes = true;
                        return false;
                    }
                }
                if (visited as u64).is_multiple_of(SCAN_LOOK_ROWS) && !look(held as u64) {
                    stopped_by_look = true;
                    return false;
                }
                true
            });
            if !complete {
                note_column_scan_rows(out.len() as u64);
                if stopped_by_look {
                    return ColumnScanEnd::Stopped;
                }
                if stopped_on_bytes {
                    counted!("store.row-form span walk stopped on its byte budget");
                } else {
                    counted!("store.row-form span walk stopped on its visit budget");
                }
                return ColumnScanEnd::Declined;
            }
        }
        // Loaded AFTER the tail — see resolve_span. Returned so the caller's
        // block walk uses the same set the overrides were resolved against.
        let sealed = self.sealed();
        for seg in sealed.segments.iter().rev() {
            let complete = seg.range_for_each_until(lo, hi, false, |k, versions| {
                if out.contains_key(k) {
                    return true;
                }
                visited += 1;
                if visited > visit_budget {
                    return false;
                }
                if let Some(v) = visible(k, versions) {
                    held += k.len() + v.as_ref().map_or(0, |b| b.len());
                    out.insert(k.to_vec(), v);
                    if held > byte_budget {
                        stopped_on_bytes = true;
                        return false;
                    }
                }
                if (visited as u64).is_multiple_of(SCAN_LOOK_ROWS) && !look(held as u64) {
                    stopped_by_look = true;
                    return false;
                }
                true
            });
            if !complete {
                note_column_scan_rows(out.len() as u64);
                if stopped_by_look {
                    return ColumnScanEnd::Stopped;
                }
                if stopped_on_bytes {
                    counted!("store.row-form span walk stopped on its byte budget");
                } else {
                    counted!("store.row-form span walk stopped on its visit budget");
                }
                return ColumnScanEnd::Declined;
            }
        }
        note_column_scan_rows(out.len() as u64);
        *held_out = held as u64;
        ColumnScanEnd::Done((out, sealed))
    }

    /// The bytes a row-form column read may hold before it declines
    /// (default 256 MB). A test lowers it to reach the byte decline with a
    /// small store; production keeps the default, which bounds the transient
    /// of a wide-label read to a quarter of a gigabyte where it used to be
    /// the label's whole row budget in record bytes.
    pub fn set_column_scan_byte_budget(&self, bytes: usize) {
        self.inner
            .column_scan_byte_budget
            .store(bytes.max(1), std::sync::atomic::Ordering::Relaxed);
    }

    /// `(blocks, rows held in blocks)` across every sealed segment — the
    /// head/tail split, observable.
    pub fn columnar_stats(&self) -> (usize, usize) {
        let sealed = self.sealed();
        let mut blocks = 0usize;
        let mut rows = 0usize;
        for seg in &sealed.segments {
            for b in seg.blocks() {
                blocks += 1;
                rows += b.rows();
            }
        }
        (blocks, rows)
    }

    /// Rebuild a store from a log — recovery and PITR in one function.
    ///
    /// The chain is VERIFIED first and a broken one is refused outright:
    /// replaying entries up to a break would silently restore a prefix and
    /// report it as the database. A partial recovery that says so beats a
    /// complete-looking one that is not.
    ///
    /// The rebuilt store re-appends every entry through its own write path, so
    /// its log carries the same entries — recover-from-recovered works, and the
    /// chain heads match if and only if the content does.
    /// Apply ONE replicated entry, preserving the primary's commit timestamp
    /// and re-appending to this store's own log (whose chain, being
    /// deterministic, reproduces the primary's hash byte for byte). The
    /// REPLICA layer owns sequence and chain verification; this is the
    /// publish half only.
    ///
    /// Refused, with nothing of it applied, when the entry commits below what
    /// the store's segments cover ([`RecoverError::BelowTheSegments`], ledger
    /// L-1967): at or below the clock an open moved past a file that does not
    /// record where its merge ended (ledger L-1948), or below the newest
    /// commit a sealed segment holds or names. The primary's timestamps are
    /// kept, so there such an entry would go to the tail below commits the
    /// files cover: a full compaction covers it without holding it, and the
    /// next open skips every log record at or below what the segments cover.
    /// An entry of the commit the newest segment ends with is applied: a
    /// seal may land between a commit's records.
    pub fn apply_replicated(&self, e: &Entry) -> Result<(), RecoverError> {
        self.apply_replicated_admitting(e, false)
    }

    /// [`Store::apply_replicated`], admitting a value in the clear in a store
    /// that seals when `clear_ok`: an entry an authentic adoption beacon of
    /// the stream covers, which the replica has checked (remediation plan
    /// M20, L-1855), as a store's open admits the records its log's adoption
    /// beacon covers.
    pub(crate) fn apply_replicated_admitting(&self, e: &Entry, clear_ok: bool) -> Result<(), RecoverError> {
        let ts = e.header.commit_ts;
        let floor = self
            .inner
            .unrecorded_merge_floor
            .load(std::sync::atomic::Ordering::Acquire);
        let sealed = self
            .sealed()
            .segments
            .iter()
            .map(|s| s.max_commit_ts())
            .max()
            .unwrap_or(0);
        if (floor > 0 && ts <= floor) || ts < sealed {
            counted!("store.replicated entries refused below what the segments cover");
            return Err(RecoverError::BelowTheSegments {
                seq: e.seq,
                commit_ts: ts,
                covered: floor.max(sealed),
            });
        }
        // Replay: whatever realm the stream names. Inside a replica's batch,
        // the batch's view, whose start resolved the entry's keys.
        let _all = key_view::install(key_view::every_realm_pass(self.inner.at_rest.as_deref(), |realm| {
            realm == e.header.realm
        }));
        // A beacon is part of the primary's chain and no row: kept, so this
        // log's chain stays the primary's, and never applied. A keyless
        // replica cannot check it, and verifies the chain as before.
        if engram_log::is_beacon(&e.header) {
            self.log_mut().log.append(e.header, e.payload.clone());
            return Ok(());
        }
        let (body, value, at_rest) = Self::decode_log_payload(&e.payload)
            .ok_or(RecoverError::MalformedPayload { seq: e.seq })?;
        let prefix = KeyPrefix {
            realm: e.header.realm,
            namespace: e.header.namespace,
            kind: e.header.kind,
            partition: e.header.partition,
        };
        let key = Self::logical_key(&prefix, body);
        let past = Self::past_commit_of(e)?;
        // Opened BEFORE the append, so a value that does not open leaves the
        // log as it was. A replica without keys keeps the ciphertext: it
        // verifies and applies a stream it cannot read. One with the keys
        // keeps it too where the key cannot be had now — its tenant's key
        // manager down — and opens it where it is read (L-1676): refused
        // here, the batch stopped at it, and every tenant's entries after it
        // waited for that one key manager.
        let version = self.replayed(
            &prefix,
            &key,
            e,
            value,
            at_rest,
            true,
            clear_ok,
            true,
            &mut self.inner.at_rest.as_deref().map(at_rest::AtRest::opener),
        )?;
        // Kept sealed: by a replica with no keys, or, by one holding them,
        // a value whose key cannot be had now — each told apart, so neither
        // stands for the other's coverage.
        if version.at_rest {
            if self.inner.at_rest.is_none() {
                sometimes!("store.a keyless replica applied a value sealed at rest", true);
            } else {
                counted!("store.replicated records applied sealed: their key could not be had");
            }
        }
        {
            let mut lg = self.log_mut();
            self.advance_ts_to(past);
            crash_point("replica.between_verify_and_apply");
            lg.log.append(e.header, e.payload.clone());
        }
        // The chain is stored OLDEST-FIRST (see `put`: "the chain is stored
        // oldest-first and readers walk it from the back"), so the insertion
        // point is the first version NEWER than this one — `insert_ordered`.
        //
        // The predicate behind it was once `v.commit_ts > ts`, which is the
        // reverse. On an ascending chain that test is false at the head, so
        // `partition_point` returned 0 for every entry and each replicated
        // version was inserted at the OLDEST position regardless of its
        // timestamp — a reader walking from the back would then find an older
        // version first and answer with it. Wrong answers, not a crash.
        self.inner.tail.insert_ordered(key, version);
        self.tail_added();
        // A commit becomes visible with its LAST record: a reader of the
        // replica never sees half of one.
        if !e.header.continues {
            self.advance_visible_to(ts);
        }
        Ok(())
    }

    /// Rebuild a store from a verified entry stream — recovery is pure REDO
    /// under the WAL rule, and the primary's commit timestamps are preserved.
    pub fn recover(entries: &[Entry]) -> Result<Store, RecoverError> {
        Self::recover_with(entries, None)
    }

    /// [`Store::recover`] into a store that seals at rest under `at_rest` — and
    /// opens, with its keys, every value the log holds sealed. One whose key
    /// cannot be had now — its tenant's key manager down — is refused at the
    /// replay, by name ([`RecoverError::AtRest`]): a store's own log replayed
    /// as it opens (L-1530) and a replica's batch
    /// ([`Store::apply_replicated`], L-1676) keep such a record sealed, to be
    /// opened where it is read, and a recovery from entries does not, since a
    /// caller of this may read under no key view.
    pub fn recover_with(
        entries: &[Entry],
        at_rest: Option<Arc<at_rest::AtRest>>,
    ) -> Result<Store, RecoverError> {
        Self::recover_entries(entries, at_rest, None, false)
    }

    /// [`Store::recover_with`], told how many entries, from the first, may
    /// hold a value in the clear when the caller checked the log's beacons
    /// itself — `None`: they are checked here — and whether a record whose
    /// key cannot be had now is kept sealed (`defer`: a store's own log, as
    /// it opens) or refuses the recovery.
    fn recover_entries(
        entries: &[Entry],
        at_rest: Option<Arc<at_rest::AtRest>>,
        clear_until: Option<usize>,
        defer: bool,
    ) -> Result<Store, RecoverError> {
        // Replay: whatever realm the log names, each one's remote keys
        // resolved before the first entry is.
        let _all = key_view::install(key_view::every_realm_pass(at_rest.as_deref(), realms_named(entries)));
        match CommitLog::verify_entries(entries) {
            engram_log::ChainVerify::Intact { .. } => {}
            engram_log::ChainVerify::Broken { seq } => {
                return Err(RecoverError::BrokenChain { seq });
            }
            engram_log::ChainVerify::SequenceGap { expected, found } => {
                return Err(RecoverError::SequenceGap { expected, found });
            }
        }
        // A log that ends inside a commit — a crash between two of its
        // appends — ends before it: that commit was never acknowledged.
        let complete = engram_log::complete_prefix(entries);
        if complete < entries.len() {
            sometimes!("store.recovery dropped a commit a crash cut short", true);
        }
        let entries = &entries[..complete];
        // The beacons a stream carries are checked, when the store seals: a
        // stream is a log's records as another holder sent them. A stream
        // from a log that kept none — an in-memory primary's — carries none,
        // and its tail is not dropped: only a FILE's records after its last
        // beacon are known never to have been acknowledged.
        let clear_until = match (clear_until, at_rest.as_deref()) {
            (Some(n), _) => n,
            (None, Some(ar)) if !ar.opting_in() => {
                Self::walk_beacons(engram_log::WalAnchor::genesis(), entries, ar)?.adopted
            }
            (None, _) => entries.len(),
        };
        let store = Store::built_with(at_rest);
        {
            let mut lg = store.log_mut();
            let mut newest = 0u64;
            // One opener for the replay: the ring is asked once per key.
            let mut opener = store.inner.at_rest.as_deref().map(at_rest::AtRest::opener);
            for (i, e) in entries.iter().enumerate() {
                if engram_log::is_beacon(&e.header) {
                    lg.log.append(e.header, e.payload.clone());
                    continue;
                }
                let (body, value, at_rest) = Self::decode_log_payload(&e.payload)
                    .ok_or(RecoverError::MalformedPayload { seq: e.seq })?;
                let prefix = KeyPrefix {
                    realm: e.header.realm,
                    namespace: e.header.namespace,
                    kind: e.header.kind,
                    partition: e.header.partition,
                };
                let key = Self::logical_key(&prefix, body);
                // Timestamps come FROM the log — reassigning them would give
                // the replica a different history than the primary, and every
                // snapshot read would disagree across the pair.
                let ts = e.header.commit_ts;
                store.advance_ts_to(Self::past_commit_of(e)?);
                let version = store.replayed(&prefix, &key, e, value, at_rest, false, i < clear_until, defer, &mut opener)?;
                lg.log.append(e.header, e.payload.clone());
                // Ascending chain order — the log replays in seq order, so
                // this is an append in practice; `insert_ordered` keeps it
                // correct even for an out-of-order caller.
                store.inner.tail.insert_ordered(key, version);
                store.tail_added();
                newest = newest.max(ts);
            }
            store.advance_visible_to(newest);
        }
        Ok(store)
    }

    /// Open a store whose commit log is DURABLE — backed by the WAL file at
    /// `path`, created if absent.
    ///
    /// Recovery is the same pure REDO as [`Store::recover`], fed from the
    /// COMPLETE, chain-valid records on disk; a torn tail (a commit that was
    /// buffered but never `fsync`'d before a crash) is discarded by
    /// [`Wal::open`], which is correct — that commit was never acknowledged.
    /// The returned store appends every subsequent logged write to the same
    /// file and `fsync`s it before acknowledging, so a committed autocommit
    /// write survives a crash. (Multi-write [`Transaction`] atomic durability
    /// rides on the commit-framing added with the transaction bridge; the
    /// autocommit `put`/`delete` path is single-record and fully durable here.)
    pub fn open_wal(path: &std::path::Path) -> Result<Store, OpenWalError> {
        Self::open_wal_with(path, None)
    }

    /// [`Store::open_wal`] for a store that seals at rest under `at_rest`.
    pub fn open_wal_with(
        path: &std::path::Path,
        at_rest: Option<Arc<at_rest::AtRest>>,
    ) -> Result<Store, OpenWalError> {
        let (mut entries, mut wal) = Wal::open(path)?;
        // A sealed store's log is checked against its beacons BEFORE replay,
        // and what no beacon covers is dropped from the file (see
        // `authenticate_log`).
        let (clear_until, dropped) =
            Self::authenticate_log(at_rest.as_deref(), engram_log::WalAnchor::genesis(), &mut entries, &mut wal)?;
        // `recover` builds a fresh, SINK-LESS log and replays `entries` into it,
        // so replay does NOT write the already-on-disk records back to the file.
        let store = Store::recover_entries(&entries, at_rest, Some(clear_until), true)?;
        store
            .inner
            .unbeaconed_dropped
            .store(dropped, std::sync::atomic::Ordering::Relaxed);
        if store.inner.at_rest.is_some() {
            store
                .inner
                .log_in_the_clear
                .store(Self::values_in_the_clear(&entries, clear_until), std::sync::atomic::Ordering::Relaxed);
        }
        // A log a history purge rewrote holds no version the store retired
        // below its floor: a view beneath it is refused, as it was before the
        // restart (`Store::purge_log_history`).
        store
            .inner
            .retired_below
            .fetch_max(wal.history_floor(), std::sync::atomic::Ordering::AcqRel);
        store.before_images_retired_to(wal.history_floor());
        // And a purge asked before a stop, and not finished, is asked again.
        store.adopt_history_purge_record(path);
        // Seal the replayed history. `recover` replays the WHOLE log into the
        // tail, and every read of a store with a non-empty tail takes the hot
        // latch the writers hold — so a recovered server served its entire
        // corpus from behind the write lock, ~1,000 latch acquisitions per
        // statement under a balanced load. Sealed, the corpus is read
        // lock-free; only what is written after this lands in the tail, and
        // the adapter seals that on a threshold.
        store.seal();
        // The sink is positioned by `Wal::open` at end-of-file, after the last
        // good record — new appends land after the recovered history.
        {
            let mut lg = store.log_mut();
            lg.log.attach_sink(wal);
            store.start_beacons(&mut lg)?;
        }
        // A second handle to the same file, for the group-commit fsync that
        // runs OUTSIDE the log latch. Taken here, once, so `sync_pending` never
        // has to reach into the log — and so an in-memory store, which has no
        // sink, keeps `None` and never touches a disk.
        let handle = store.log_mut().log.sync_handle();
        if let Some(handle) = handle {
            let file = handle.map_err(|e| OpenWalError::Format(engram_log::WalError::Io(e)))?;
            store
                .inner
                .group
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .file = Some(file);
        }
        Ok(store)
    }

    // ── Group commit ────────────────────────────────────────────────────────
    //
    // Every logged write (`put`, `delete`, `Transaction::commit`) calls
    // `st.log.sync()` — an fsync — WHILE HOLDING THE STORE LOCK. So a durable
    // write costs one serialised fsync, and write throughput cannot rise with
    // the number of writers: measured flat at 375 → 380 ops/s from 1 to 8
    // clients, against an incumbent that scaled 517 → 2,671 on the same corpus
    // and hardware by fsyncing once per batch of concurrent transactions.
    //
    // The three methods below let an adapter that processes requests in
    // batches (the server's engine thread) defer the fsync, append every write
    // in the batch, pay ONE fsync, and only then acknowledge. The durability
    // promise — nothing is acknowledged before it is on disk — moves from
    // inside each write to the end of the batch, and is otherwise unchanged.

    /// Defer every write's fsync until [`Store::sync_pending`]. Off by default.
    ///
    /// A caller that turns this on has taken responsibility for calling
    /// `sync_pending` before acknowledging any write it made — a `put` that
    /// returned `Ok` under this mode is NOT yet durable.
    pub fn set_group_commit(&self, on: bool) {
        self.log_mut().log.set_deferred_sync(on);
    }

    /// Make everything appended so far durable, sharing the fsync with every
    /// other worker that flushed before it. Returns whether THIS call performed
    /// an fsync (`Ok(false)`: already covered, or nothing owed).
    ///
    /// # The protocol — one syncer flushes for everyone, fsyncs outside the hot lock
    ///
    /// 1. Read `need`: the log's tail, at or past this caller's last append.
    /// 2. Take the group mutex. If `synced_seq >= need`, another worker's
    ///    fsync already covered these records — return, no disk work.
    /// 3. Otherwise this worker is the syncer: under the hot lock, briefly,
    ///    flush EVERY buffered record to the OS (`write`, microseconds) and
    ///    take the sequence that flush reached; release the hot lock; `fsync`
    ///    once; publish that sequence as `synced_seq`.
    ///
    /// An fsync covers every write issued to the file before it was called,
    /// from any thread. Because the syncer flushes everyone's records before
    /// its fsync, every worker that appended before that flush is covered, and
    /// finds so when it takes the group mutex next. Six workers pay one fsync
    /// between them instead of six in a row. A worker whose append landed
    /// after the flush finds `synced_seq < need` and becomes the next syncer.
    ///
    /// The hot lock is NOT held during the fsync — appends from every other
    /// worker proceed while the disk works. The first version held it, which
    /// serialised every worker's appends behind every other worker's disk
    /// wait: `--workers 6` collapsed to 326 write ops/s against 4,009 at one
    /// worker. Same convoy as the per-write fsync it replaced, one level up.
    ///
    /// The coverage sequence is taken at the flush, BEFORE the fsync, never
    /// after: records flushed while the fsync runs are not guaranteed by it,
    /// and claiming them would be the one lie this function must not tell.
    pub fn sync_pending(&self) -> std::io::Result<bool> {
        use std::sync::atomic::Ordering;
        // What THIS caller needs durable: the log's tail right now, which is
        // at or past its own last append. A read only — no flush yet.
        let need = self.log_mut().log.len();
        let mut g = self.inner.group.lock().unwrap_or_else(|e| e.into_inner());
        if g.synced_seq >= need {
            counted!("store.group commit covered by another worker");
            return Ok(false);
        }
        let Some(file) = g.file.as_ref() else {
            // A log that was abandoned has no handle either, and it is not
            // an in-memory store: nothing more of it is durable, and saying
            // otherwise would acknowledge records it discarded.
            if let Some(why) = self.log_mut().log.sink_failed() {
                return Err(std::io::Error::other(format!(
                    "the log refuses every sync after it failed ({why}): nothing after it may be acknowledged"
                )));
            }
            // In-memory store: nothing to fsync. Record the watermark so the
            // comparison above stays cheap and truthful.
            g.synced_seq = need;
            self.inner.durable_seq.fetch_max(need, Ordering::AcqRel);
            return Ok(false);
        };
        // We are the syncer. Flush EVERYTHING appended so far — every worker's
        // records, not only ours — and take the sequence that flush reached.
        // That is the sequence the fsync below will cover, stated before the
        // fsync, never after.
        //
        // The first cut of this protocol had each worker flush its own records
        // BEFORE taking the group mutex, and the syncer read the watermark on
        // acquiring it. The other workers' flushes then landed in the gap
        // between that read and the fsync — physically covered, but unclaimed
        // — so every one of them fsynced again: 329 fsyncs for 320 statements
        // across six workers, no sharing at all. Flushing on behalf of everyone
        // from inside the mutex closes that gap by construction: anything
        // appended before this flush is claimed, anything after it is the next
        // syncer's.
        let covers = self.log_mut().log.flush_to_os()?;
        engram_log::FSYNCS.fetch_add(1, Ordering::Relaxed);
        // A DATA sync: the records sit in zero-filled space the WAL wrote and
        // synced ahead of them (`engram_log::Wal`), so there is no metadata to
        // journal — the cost that made a commit ~5.6 ms at one client on the
        // bench volume against PostgreSQL's ~2.4 ms. Linux's fdatasync still
        // flushes a size change if an append outran that space.
        //
        // ONE THAT FAILED IS THE LAST (ledger L-2707). The system reports a
        // failed write-back once, and may drop the pages it could not write:
        // the next sync of the same file succeeds, over a hole. Whoever ran
        // this one may only log it (a maintenance pass that writes an index
        // file), so the log itself refuses every later write and sync, and the
        // thread that acknowledges finds it.
        if let Err(e) = file.sync_data() {
            self.log_mut().log.fail_sink(&format!("a sync failed: {e}"));
            return Err(e);
        }
        g.synced_seq = g.synced_seq.max(covers);
        self.inner.durable_seq.fetch_max(g.synced_seq, Ordering::AcqRel);
        counted!("store.group commits");
        Ok(true)
    }

    /// The log sequence up to which records are known to be on stable
    /// storage, read WITHOUT the group mutex (which a running fsync holds).
    ///
    /// A caller that finds `durable_seq() >= log_len()` — read in that order —
    /// knows everything appended before its read is durable, and can
    /// acknowledge without calling [`Store::sync_pending`]; one that finds it
    /// lower must have a sync run for it. Conservative: it can only lag
    /// `synced_seq`, never lead it.
    pub fn durable_seq(&self) -> u64 {
        self.inner
            .durable_seq
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Why the store can no longer make anything durable, once its
    /// write-ahead log has refused a write: the first failure in its own
    /// words. `None` while the log is taking writes, and for an in-memory
    /// store.
    ///
    /// The log is fail-stop: after one failed write or sync it refuses every
    /// other. A caller that caught a refused write asks this to learn
    /// whether the failure was that statement alone or the whole database.
    pub fn durability_lost(&self) -> Option<String> {
        self.log_mut().log.sink_failed().map(str::to_string)
    }

    /// Declare durability lost, for `why`: the write-ahead log refuses every
    /// later write and sync, as it does after one the disk refused
    /// ([`Store::durability_lost`] then answers `why`). `false` for an
    /// in-memory store, which has no log to refuse anything.
    ///
    /// One-way. The store is opened again to recover its durable prefix.
    pub fn declare_durability_lost(&self, why: &str) -> bool {
        self.log_mut().log.fail_sink(why)
    }

    /// Give the write-ahead log up, for `why`: durability is declared lost
    /// ([`Store::declare_durability_lost`]), the log's file is closed, every
    /// record still in its buffer is discarded unwritten, and the group
    /// commit's second handle on the file is dropped. `false` for an
    /// in-memory store.
    ///
    /// Called by an owner that is done with the store while handles to it
    /// may live on — a database closing, with a session still in scope
    /// somewhere — and BEFORE it releases the directory. A store that
    /// outlives its close would otherwise still hold the log's buffered
    /// writer, and a buffered writer writes what it holds when it is
    /// dropped: after the directory was opened again, that is unacknowledged
    /// records written over acknowledged ones, at the old writer's offset.
    /// After this the store holds nothing that can reach the file.
    pub fn abandon_log(&self, why: &str) -> bool {
        // The group mutex first, as `sync_pending` takes them: a sync that is
        // running finishes on the handle it holds before that handle goes.
        let mut g = self.inner.group.lock().unwrap_or_else(|e| e.into_inner());
        g.file = None;
        self.log_mut().log.abandon_sink(why)
    }

    /// Whether a deferred fsync is owed.
    pub fn has_unsynced(&self) -> bool {
        self.log_mut().log.is_dirty()
    }

    /// Acquire the entity write lock for a key, waiting FIFO if held.
    pub fn lock(&self, prefix: &KeyPrefix, body: &[u8]) -> LockFuture {
        LockFuture {
            store: self.clone(),
            key: Self::logical_key(prefix, body),
            waiter_id: None,
        }
    }

    /// Acquire the entity write lock for a LOGICAL key, synchronously — the
    /// escalation lane of the Bolt retry loop (W2.2). Polls the FIFO future
    /// with a noop waker and a yield between polls: FAIRNESS comes from the
    /// waiter queue (the anti-barging rule in `LockFuture::poll`), not from
    /// wakes — a wake aimed at the noop waker is harmless because this
    /// poller re-polls on its own schedule. Sorted-order acquisition across
    /// multiple keys is the CALLER's obligation.
    pub fn lock_key_sync(&self, key: LogicalKey) -> LockGuard {
        use std::task::{Context, Poll, Waker};
        let mut fut = LockFuture {
            store: self.clone(),
            key,
            waiter_id: None,
        };
        let mut cx = Context::from_waker(Waker::noop());
        let mut waited = 0u32;
        loop {
            match std::pin::Pin::new(&mut fut).poll(&mut cx) {
                Poll::Ready(g) => return g,
                Poll::Pending => {
                    backoff(&mut waited);
                    stall_report(&mut waited, || {
                        "lock_key_sync waiting on the FIFO entity lock".to_string()
                    });
                }
            }
        }
    }

    fn unlock(&self, key: &LogicalKey) {
        let mut st = self.locks_mut();
        st.held.remove(key);
        // Wake exactly ONE waiter — the eldest — and wake it WITHOUT removing
        // its entry. The entry is the waiter's claim to its place in line; it
        // is removed by the waiter itself when it acquires. Popping here would
        // reopen the lost-waiter hole: woken, barged, entry gone, never woken
        // again. (Waking all waiters would be semantically equivalent under
        // this executor's FIFO ready queue, but the winner would then be
        // decided by poll order — a scheduler property — rather than by this
        // queue, and the fairness gate wants the queue to be the authority.)
        if let Some(q) = st.waiters.get(key) {
            if let Some((_, w)) = q.front() {
                w.wake_by_ref();
            }
        }
    }

    /// Native compare-and-set: the supported replacement for the incumbent's
    /// guarded-write workaround.
    ///
    /// The body is the L3 ordering, in order:
    ///
    ///  1. **lock** the entity (FIFO, awaits if held);
    ///  2. **read the CURRENT committed value** — never a snapshot;
    ///  3. compare with `expect` (`None` = "must not exist");
    ///  4. write and publish, or return [`StoreError::CasMismatch`] carrying
    ///     what was actually current.
    ///
    /// The lock is released on every path, including the error paths — a CAS
    /// that leaks its lock on mismatch converts every retry loop into a
    /// deadlock that presents as a hang, the worst failure a harness has.
    pub async fn cas(
        &self,
        prefix: &KeyPrefix,
        body: &[u8],
        expect: Option<&[u8]>,
        value: StoredValue,
    ) -> Result<u64, StoreError> {
        // The kind check happens BEFORE the lock: a refusal that cannot
        // succeed must not queue behind writers, and must not wake one.
        let _ = Self::check_kind(prefix, &value)?;

        let guard = self.lock(prefix, body).await;
        // 2. Current committed, read UNDER the lock. This read is the whole
        // point: after lock acquisition, no other writer can commit between
        // this read and our write, so the compare is against reality.
        let current = self.get(prefix, body);

        let matched = match (expect, &current) {
            (None, None) => true,
            (Some(e), Some(c)) => e == c.as_slice(),
            _ => false,
        };

        if !matched {
            sometimes!("store.cas lost the race", true);
            drop(guard);
            return Err(StoreError::CasMismatch { current });
        }

        // ── The durability suspension point ─────────────────────────────
        //
        // This is where the WAL append will await. It exists NOW, before any
        // WAL does, because without an await inside the critical section the
        // lock can never be held across a suspension — one poll acquires,
        // reads, writes and releases, so no interleaving can contend and the
        // entire lock mechanism is an unfired guard. Its own test caught
        // exactly that: eight contenders, and `store.lock contended` never
        // fired. Landing the suspension point first means the lock semantics
        // are exercised under real interleaving from day one, and swapping
        // this yield for the WAL append changes durability, not semantics.
        SuspensionPoint { polled: false }.await;

        let ts = self.put(prefix, body, value)?;
        counted!("store.cas commits");
        drop(guard);
        Ok(ts)
    }
}

/// One deliberate yield — the placeholder for the WAL append inside `cas`'s
/// critical section. See the comment at its await site.
struct SuspensionPoint {
    polled: bool,
}

impl Future for SuspensionPoint {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if this.polled {
            return Poll::Ready(());
        }
        this.polled = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// A span walk's pin at its point ([`Store::pin_walk`]), let go of when the
/// walk returns.
struct WalkPin<'a> {
    store: &'a Store,
    ts: u64,
}

impl Drop for WalkPin<'_> {
    fn drop(&mut self) {
        let mut pins = self.store.pins_mut();
        if let Some(n) = pins.get_mut(&self.ts) {
            *n -= 1;
            if *n == 0 {
                pins.remove(&self.ts);
            }
        }
    }
}

/// A pinned snapshot: while it lives, the GC watermark cannot pass its ts.
pub struct SnapshotPin {
    store: Store,
    ts: u64,
}

impl SnapshotPin {
    /// The pinned timestamp — pass it to [`Store::get_at`].
    pub fn ts(&self) -> u64 {
        self.ts
    }
}

impl Drop for SnapshotPin {
    fn drop(&mut self) {
        let mut pins = self.store.pins_mut();
        if let Some(n) = pins.get_mut(&self.ts) {
            *n -= 1;
            if *n == 0 {
                pins.remove(&self.ts);
            }
        }
    }
}

// ─── The lock future ────────────────────────────────────────────────────────

/// Pending acquisition of an entity write lock.
pub struct LockFuture {
    store: Store,
    key: LogicalKey,
    /// This future's place in line, once queued.
    waiter_id: Option<u64>,
}

impl Future for LockFuture {
    type Output = LockGuard;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut st = this.store.locks_mut();

        let eldest = st
            .waiters
            .get(&this.key)
            .and_then(|q| q.front())
            .map(|(id, _)| *id);
        let free = !st.held.contains_key(&this.key);
        // Acquire only when the lock is free AND we are the eldest waiter (or
        // nobody waits). The second half is the anti-barging rule: a fresh
        // contender arriving while others queue must not slip past them just
        // because it polled at the right moment.
        let ours = eldest.is_none() || eldest == this.waiter_id;
        if free && ours {
            if let Some(id) = this.waiter_id.take() {
                let q = st.waiters.get_mut(&this.key).expect("our entry exists");
                let front = q.pop_front();
                debug_assert_eq!(front.map(|(i, _)| i), Some(id));
                if q.is_empty() {
                    st.waiters.remove(&this.key);
                }
            }
            st.held.insert(this.key.clone(), ());
            drop(st);
            return Poll::Ready(LockGuard {
                store: this.store.clone(),
                key: this.key.clone(),
            });
        }

        sometimes!("store.lock contended", true);
        match this.waiter_id {
            None => {
                let id = st.next_waiter_id;
                st.next_waiter_id += 1;
                st.waiters
                    .entry(this.key.clone())
                    .or_default()
                    .push_back((id, cx.waker().clone()));
                this.waiter_id = Some(id);
            }
            Some(id) => {
                // Re-poll while still waiting: REFRESH the stored waker. A
                // stale waker wakes the wrong incarnation of this task, which
                // is indistinguishable from not being woken at all.
                if let Some(q) = st.waiters.get_mut(&this.key) {
                    if let Some(slot) = q.iter_mut().find(|(i, _)| *i == id) {
                        slot.1 = cx.waker().clone();
                    }
                }
            }
        }
        Poll::Pending
    }
}

impl Drop for LockFuture {
    fn drop(&mut self) {
        // A cancelled waiter must leave the line, and if it was the eldest the
        // NEXT waiter must be woken — otherwise the wake that was aimed at us
        // dies with us and everyone behind waits forever.
        if let Some(id) = self.waiter_id {
            let mut st = self.store.locks_mut();
            if let Some(q) = st.waiters.get_mut(&self.key) {
                let was_front = q.front().map(|(i, _)| *i) == Some(id);
                q.retain(|(i, _)| *i != id);
                if was_front {
                    if let Some((_, w)) = q.front() {
                        w.wake_by_ref();
                    }
                }
                if q.is_empty() {
                    st.waiters.remove(&self.key);
                }
            }
        }
    }
}

/// Holds the entity write lock; releases on drop.
///
/// Drop-based release so no code path — early return, `?`, panic-unwind under
/// a test — can exit while still holding the lock.
pub struct LockGuard {
    store: Store,
    key: LogicalKey,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        self.store.unlock(&self.key);
    }
}

// ─── D3 registration ────────────────────────────────────────────────────────

impl Subsystem for Store {
    const NAME: &'static str = "store";

    fn register() -> Registration {
        Registration::new()
            .crash_point("store.before_log_append")
            .crash_point("store.between_log_and_publish")
            .crash_point("store.between_a_commits_records")
            .sometimes("store.recovery dropped a commit a crash cut short")
            .counter("store.legacy index sidecar not adopted")
            .counter("store.legacy index sidecar removed")
            .counter("store.unbound index sidecar not adopted")
            .counter("store.index sidecar under another name not adopted")
            .counter("store.index sidecar of an earlier format not adopted")
            .crash_point("store.between_index_sidecar_sync_and_rename")
            .counter("store.index sidecar temporary synced")
            .gate(
                Gate::new(
                    "a persisted index is served only to the graph whose coordinate names it",
                    Canary::new("g3-a-persisted-index-is-found-by-its-token-alone"),
                ),
            )
            .sometimes("store.cas lost the race")
            .sometimes("store.lock contended")
            .counter("store.term index built")
            .counter("store.term index caught up")
            .counter("store.term index documents walked for those gone")
            .counter("store.term index queries")
            .sometimes("fulltext.document field was not a string")
            .counter("store.trigram index built")
            .counter("store.trigram postings intersected")
            .sometimes("trigram.row was not a string")
            .counter("trigram.overlay folded")
            .counter("fulltext.overlay folded")
            .sometimes("trigram.probe declined over an unindexable row")
            .sometimes("trigram.probe declined over the cap")
            // The graph's interpreter fires it too, and GraphLayer declares
            // it there; this is the index's own answer to a match-all query.
            .sometimes("trigram.query analysis returned match-all")
            .counter("store.puts")
            .counter("store.gets")
            .counter("store.deletes")
            .counter("store.cas commits")
            .counter("store.seals")
            .counter("store.seal moved the tail's shards as they stood")
            .counter("store.seal merged the tail's shards under its latches")
            .counter("store.scans")
            .counter("store.scan rows resolved")
            .counter("store.compactions")
            .sometimes("store.sealed a segment")
            .sometimes("store.read served from a sealed segment")
            .sometimes("store.compaction retired a version")
            .sometimes("store.compaction purged a tombstone")
            .sometimes("store.compaction ran under a pinned reader")
            // Tiered compaction keeps a dominant base, and a tombstone over
            // a version in it; a paged store's full compaction is one file.
            .sometimes("store.compaction kept a base tier")
            .sometimes("store.compaction kept a tombstone over the base")
            .sometimes("store.compacted the paged set into one file")
            // A paged store's young merge leaves the base as it is (ledger
            // L-2143).
            .sometimes("store.merged the young segments above the base")
            // Validation from the recent-commit window, and precision
            // locking's verdicts over it.
            .sometimes("store.commit window did not reach the snapshot")
            .sometimes("store.a predicate matched a row committed after the snapshot")
            .sometimes("store.precision locking tested an oversized delta before the latch")
            .sometimes("store.a commit older than the window walked the store")
            .sometimes("overlay.undeclared namespace refused")
            .sometimes("overlay.foreign overlay refused")
            .sometimes("overlay.tenant write to system refused")
            .sometimes("overlay.second system-cap mint refused")
            .sometimes("overlay.redeclaration refused")
            .crash_point("adjacency.between_out_and_in")
            .sometimes("adjacency.chunk rolled over")
            .sometimes("adjacency.cas retried")
            .sometimes("adjacency.half edge found")
            .sometimes("index.row not orderable by this index")
            .counter("index.builds")
            .counter("index.builds stopped part way")
            .counter("index.range queries")
            .counter("index.entries walked to count a range under an overlay")
            .counter("index.restricted to a label")
            .counter("index.overlay removal buckets merged")
            .sometimes("vector.row not indexable")
            .counter("vector.builds")
            .counter("vector.searches")
            .counter("store.columnar blocks built")
            .counter("store.columnar rows blocked")
            .counter("store.columnar kept a group out of a block: a column past 4 GiB")
            .counter("store.a record past the bound was refused")
            .counter("store.segment writer refused a block past 4 GiB")
            .counter("store.column scans")
            .counter("store.column presence scans")
            // A column read of a store that pages, a window at a time
            // (ledger L-2099), and one its caller's look stopped.
            .counter("store.column scans streamed past a paged segment")
            .counter("store.column scans stopped by their caller")
            // A resident block a streamed column read took rows of in one of
            // its windows: none for a block with no row in the span (ledger
            // L-2099's review).
            .counter("store.column read block cursors")
            .counter("store.count scans")
            .counter("store.visitor scans")
            .counter("store.unlogged puts")
            .sometimes("store.bulk put skipped the log")
            .sometimes("store.columnar built a head block")
            .sometimes("store.columnar kept a non-canonical row out of a block")
            .sometimes("store.columnar read served from a block")
            .sometimes("store.columnar scan served a block row")
            .sometimes("store.columnar column scan served a block row")
            .sometimes("store.column scan aborted on its budget in block rows")
            .sometimes("store.projected get served from a block")
            .counter("store.block probes")
            .counter("store.projected gets")
            .counter("store.projected gather opened only the chunks that hold its properties")
            .counter("store.column scan opened only the chunk that holds its column")
            .counter("store.block rows assembled")
            .sometimes("store.column scan declined on its visit budget")
            .counter("store.column scan declined on rows visited")
            .counter("store.row-form span walk stopped on its byte budget")
            .counter("store.column presence scan declined on rows visited")
            .counter("store.row-form span walk stopped on its visit budget")
            .sometimes("store.column presence scan served a block row")
            .sometimes("store.column presence scan fell back to a row")
            .sometimes("store.column presence scan aborted on its budget")
            .sometimes("store.columnar column scan fell back to a row")
            .counter("store.values sealed at rest")
            // A race of a sealer's making with a change of keys (L-1579):
            // the sweep makes no sealer while another thread changes keys.
            .counter("store.sealers made again because sealers were forgotten while they were made")
            .counter("store.values opened at rest")
            // A wide record sealed in chunks, and read from them (L-2338).
            .counter("store.wide records sealed in chunks with their directory")
            .counter("store.projected reads served from the chunks they read")
            .counter("store.chunks a projected read left sealed")
            .counter("store.schema names hashed")
            .counter("store.values found shredded")
            .counter("store.shredded values dropped as a segment was written")
            .sometimes("store.a value sealed at rest was found shredded")
            .sometimes("store.a value sealed at rest was refused")
            .sometimes("store.a keyless replica applied a value sealed at rest")
            .counter("store.rows refused outside the key view")
            .counter("store.accesses refused with no key view")
            .counter("store.reads refused because a value did not open")
            .counter("store.statements whose keys were resolved at their start")
            .counter("store.passes over every realm whose keys were resolved at their start")
            .sometimes("store.a row outside the key view was refused")
            .sometimes("store.a key of a namespace outside the view was refused")
            .sometimes("store.a read whose value did not open failed its statement")
            // No path makes it; the simulation reaches it through this
            // crate's fault hook (`with_keys_presented_short_for_test`).
            .sometimes("store.a sealed value whose key names no realm was refused")
            .counter("store.log records in the clear refused in a sealed store")
            .counter("store.log records replayed sealed: their key could not be had")
            .counter("store.replicated records applied sealed: their key could not be had")
            .counter("store.values written sealed as they were: their key could not be had")
            .counter("store.values in the clear refused in a sealed segment")
            .counter("store.index sidecar in the clear refused by a store that seals")
            .counter("store.index sidecar in the clear removed")
            // Ledger L-2225: a file that records its set's parts.
            .counter("store.index sidecar whose parts are not its set's not adopted")
            .counter("store.index sidecar stamped above the store's clock removed")
            .counter("store.realms queued for their rows to be dropped")
            .counter("store.no purge asked: nothing of the dropped rows is held")
            .counter("store.history purges asked")
            .counter("store.history purges recorded as owed")
            .counter("store.history purges not recorded as owed: the record could not be written")
            .counter("store.history purge records removed: the pass is done")
            .counter("store.history purge records not removed: the next open purges again")
            .counter("store.history purges owed from before this open")
            .counter("store.history purge records read as every graph's: they do not say whose")
            .counter("store.history purge records kept: graphs owed a purge the pass may not have covered")
            .counter("store.history purges held below their cut by a pin: owed still")
            .counter("store.compactions held below the change feed's window")
            .counter("store.log records a rewrite took from memory")
            .counter("store.log rewrites installed")
            .counter("store.log records a rewrite dropped")
            .counter("store.log rewrites given up: nothing to drop")
            .counter("store.log rewrites given up: its records were released meanwhile")
            .counter("store.log rewrites refused: the file is not the store's log")
            .counter("store.persisted indexes forgotten")
            .counter("store.compaction merged its base to drop shredded rows")
            .counter("store.compaction dropped a shredded realm's row")
            .counter("store.compaction dropped a dropped namespace's row")
            .counter("store.namespaces queued for their rows to be dropped")
            .counter("store.index sidecar of a shredded realm removed")
            .counter("store.log records no beacon covered were dropped")
            .counter("store.log beacons that did not authenticate")
            .counter("store.sealed logs holding no beacon refused")
            .counter("store.opt-ins adopted what the directory held")
            .counter("store.segments written without keys rewritten at an opt-in")
            // Counted in bulk.rs.
            .counter("store.bulk write synced a piece")
            // Counted in compact_paged.rs.
            .counter("store.opt-ins refused: a value sealed at rest in what they would adopt")
            .counter("store.paged compaction unlinked an input segment")
            .counter("store.paged compaction could not unlink an input segment")
            .counter("store.paged compactions")
            .counter("store.paged young merges")
            // Counted in index_carry.rs (ledger L-2131).
            .counter("store.range index set carries in the clear refused by a store that seals")
            .counter("store.range index set carries refused: not a record this store reads")
            .counter("store.range index set carries of a graph not adopted")
            .counter("store.range index set carries loaded")
            .counter("store.range index sidecars not carried: their graph's rows were purged or dropped")
            .counter("store.range index sidecars not carried: their graph sealed rows while the merge ran")
            .counter("store.graphs whose range index sidecars a compaction carried")
            .counter("store.range index set carries not written")
            .counter("store.range index set carries of a graph not sealed")
            // Counted in index.rs.
            .counter("index.overlay folds")
            .counter("index.label-scoped builds")
            .counter("index.incremental updates")
            .counter("index.keyed change named a key the index does not hold")
            .counter("index.keyed change adds a pair the index already holds")
            .counter("index.keyed change withdrew a value the index had left out")
            .counter("index.overlay keyed removals merged")
            .counter("index.keyed incremental updates")
            .counter("index.entries counted by a walk of the base")
            .counter("index.desc scans")
            // Counted in lib.rs.
            .counter("store.point-in-time views")
            .counter("store.converted to paged")
            .counter("store.spill synced a segment once, at its end")
            .counter("store.spilled sealed to paged")
            .counter("store.spill found its segment compacted away")
            .counter("store.wal checkpoint installed the rotation's own sync handle")
            .counter("store.wal checkpointed")
            .counter("store.wal checkpoint owed: the log point could not be recorded")
            .counter("store.paged open took the segments alone over a lost log (--accept-lost-log)")
            .counter("store.backup cut")
            .counter("store.wal checkpoint owed while a backup holds its cut")
            .counter("store.a segment past the key filter's cap carries none")
            .counter("store.log entries a purge took from the window kept in memory")
            .counter("store.log entries a purge took from a log with no file")
            .counter("store.log records a purge took from the window in memory")
            .counter("store.log records a purge kept in the window in memory")
            .counter("store.window purges given up: the window let go whole")
            .counter("store.release stamps not written: the next open counts the records below its log every tenant's")
            .counter("store.release stamps' retired tenants left out")
            .counter("store.retired tenants' releases forgotten in memory")
            .counter("store.paged open replayed the WAL into the tail")
            .counter("store.paged open skipped WAL records a segment already holds")
            .counter("store.open removed an unpublished segment file")
            .counter("store.open removed a segment a full compaction superseded")
            .counter("store.open removed a segment a size-tiered merge superseded")
            .counter("store.replicated entries refused below what the segments cover")
            .counter("store.open moved the clock past a file that does not record its merge's newest commit")
            .counter("store.paged open sealed what it replayed below a moved clock")
            .counter("store.sealed index sidecar not adopted")
            .counter("store.loaded persisted indexes")
            .counter("store.opened paged from disk")
            .counter("store.compaction abandoned: sealed set changed underneath")
            .counter("store.log reads refused outside the key view")
            .counter("store.scan-policy span walks")
            .counter("store.span block cursors")
            .counter("store.span blocks examined")
            .counter("store.bodies gathered whole from a span")
            .counter("store.resident column read blocks asked")
            .counter("store.span window ended at the tail's edge")
            .counter("store.span walk unpinned: its point is below the retired floor")
            .counter("store.span window borrowed the tail under its latches")
            .counter("store.span copy-out discarded: a seal landed inside it")
            .counter("store.span copied the tail out per shard")
            // The versions the span reads' windows copied, of the tail's rows
            // and of paged segments' rows: one a row at most, the version the
            // read's point takes.
            .counter("store.span versions copied")
            // The versions a paged block's chain stepped over to answer a
            // read's point: one where the point is at or past its newest.
            .counter("store.flat versions stepped")
            .counter("store.group commit covered by another worker")
            .counter("store.group commits")
            .counter("store.validate skipped the sealed prefix")
            .counter("store.txn readonly commits")
            .counter("store.validate answered from the commit window")
            .counter("store.validate fell back to the point loop")
            .counter("store.txn put-vs-put conflict exempted")
            // A read validated from the version it read, by what it read
            // (ledger L-2522).
            .counter("store.a read admitted: nothing was committed to it after the version it read")
            .counter("store.a read admitted: the commit after it changed nothing it read")
            .counter("store.a read refused by what it read")
            .counter("store.validate compared a read's version with the newest")
            .counter("store.validate took a comparison made before the latch")
            .counter("store.a read's version was compared with the newest before the latch")
            .counter("store.a read was refused: the comparisons ran out of the latch's budget")
            .counter("store.a range read was refused by a delete of a row it read")
            .counter("store.a range read was refused: the history at its read point was retired")
            .counter("store.a range read was refused: a delete from before its snapshot may have been retired")
            .counter("store.a range read's deleted row was read at its read point")
            .counter("store.a range read was refused: its deletes passed the point reads one commit makes")
            .counter("store.a range read was refused: its deletes' point reads ran out of the latch's budget of time")
            .counter("store.txn conflicts on a range read")
            .counter("store.validate walked a range read's span")
            .counter("store.txn conflicts on a filtered range read")
            .counter("store.validate asked a filtered range read of a row")
            .counter("store.txn conflicts")
            .counter("store.precision locking tested a delta over the cap before the latch")
            .counter("store.a commit was refused: more was committed in each round than the latch may test")
            .counter("store.txn phantom conflicts")
            .counter("store.validate ran a predicate over the delta")
            .counter("store.a commit older than the window walked the store for what was changed since")
            .counter("store.txn durability failures")
            .counter("store.txn commits")
            // Counted in paged.rs.
            .counter("paged.block cache hit")
            .counter("paged.block cache miss")
            .counter("paged.block cache scan hit")
            .counter("paged.a segment copied whole, verified, beside the cache")
            .counter("paged.point read ruled out by the segment's key filter")
            // A segment's sparse index searched for a key's block: a point
            // read searches it only past the bounds and the filter (ledger
            // L-2344).
            .counter("paged.a segment's block index searched")
            .counter("paged.block cache scan miss")
            .counter("paged.block scan bypassed the cache")
            .counter("paged.block scan admitted into free room")
            .counter("paged.block evicted")
            .counter("paged.an admission evicted past what it needed")
            .counter("paged.block read again after probation admitted to main")
            .counter("paged.block read again in a row: one reference")
            // The memory reclaim lowering the cache's target (ledger L-1976).
            .counter("paged.block cache evicted down to a lowered target")
            // Of it, blocks a reader held, which leave memory when it ends
            // (ledger L-2396).
            .counter("paged.block evicted down to a lowered target while a reader held it")
            // A closed segment's blocks dropped with it (ledger L-2015), and
            // a build its caller stopped part way (ledger L-2055).
            .counter("paged.a closed segment's blocks left the block cache")
            .counter("paged.segment pruned above its max key")
            .counter("paged.pread")
            .counter("paged.block reused by the gather cursor")
            // Counted in sst.rs.
            .counter("store.streamed segment synced a chunk")
            // Counted only in a build with the `plaintext-refusal-lever`
            // feature, which tells the measurement arm's block decodes from
            // the served path's: `levers` names them.
            .counter("store.blocks of a sealed store decoded refusing a value in the clear")
            .counter("store.blocks of a sealed store decoded without the plaintext refusal, a measurement arm")
            // Counted in term.rs.
            .counter("store.term index top-k queries")
            .counter("store.a run of reads took the sealed set again: it had moved")
            .counter("store.persisted indexes let go of before a look asked for them")
            // Counted in trigram.rs.
            .counter("interp.trigram probe declined")
            .counter("graph.trigram index caught up")
            .sometimes("store.a value in the clear was refused by a store that seals")
            .gate(Gate::new(
                "a thread knows how many blocks it read from segment files, and how long it waited for them \
                 (ledger L-2782)",
                Canary::new("d3-l2782-a-blocks-read-is-not-counted"),
            ))
            .gate(
                // Gate G6 (remediation plan §2, decision D4): the integrity
                // model, proven against the files by engram-graph's
                // `a_keyless_file_writer_cannot_make_the_server_accept_what_it_did_not_write`
                // and engram-server's `a_grant_row_planted_in_the_files_is_not_applied`;
                // the derived sidecar beside the store by engram-graph's
                // `a_derived_sidecar_renamed_to_another_graph_is_refused::a_store_sealed_at_rest`
                // (remediation plan NEW-5, the MAC).
                Gate::new(
                    "a writer who can change a sealed directory's files but holds no key cannot make the \
                     store accept a value, row, index or grant it did not write",
                    Canary::new("g6-a-value-in-the-clear-is-replayed"),
                )
                .and_canary(Canary::new("g6-a-sealed-segment-is-hashed-without-its-key"))
                .and_canary(Canary::new("g6-the-log-is-opened-without-its-beacons"))
                .and_canary(Canary::new("g6-the-index-region-is-not-checked"))
                .and_canary(Canary::new("g6-a-sidecar-in-the-clear-is-adopted-in-a-sealed-store"))
                .and_canary(Canary::new("g6-a-derived-sidecars-toc-is-hashed-without-the-key"))
                .and_canary(Canary::new("g6-a-blind-rows-marker-is-not-checked"))
                .and_canary(Canary::new("g6-a-settled-catalogue-is-taken-for-an-unsettled-one"))
                .and_canary(Canary::new("g6-a-sealed-log-with-no-beacon-opens-empty"))
                .and_canary(Canary::new("g6-a-keyed-segments-clear-value-is-decoded")),
            )
            .gate(
                Gate::new(
                    "a statement reads, writes and opens keys only within its key view",
                    Canary::new("g3-the-store-reads-a-prefix-outside-the-key-view"),
                )
                .and_canary(Canary::new("g3-a-key-is-opened-outside-the-key-view")),
            )
            .gate(Gate::new(
                "a value that does not open fails its statement and never panics it",
                Canary::new("d3-a-value-that-does-not-open-reads-as-absent"),
            ))
            .gate(
                Gate::new(
                    "a store that seals at rest writes no plaintext value to any file",
                    Canary::new("d3-a-segment-is-written-in-the-clear"),
                )
                .and_canary(Canary::new("d3-the-log-is-written-in-the-clear")),
            )
            .gate(
                Gate::new(
                    "a sealed value is never answered from ciphertext",
                    Canary::new("d3-a-sealed-log-replays-with-no-keys"),
                ),
            )
            .gate(
                Gate::new(
                    "a shredded realm opens as absent and its neighbour is untouched",
                    Canary::new("d3-a-shredded-value-reads-as-its-stored-bytes"),
                ),
            )
            .gate(
                Gate::new(
                    "a cut of the block cache, and an admission to it, evict down to its target and no further, \
                     probation first (ledger L-2534's second review, L-2576's remedy)",
                    Canary::new("d3-a-cut-drains-probation-to-its-share"),
                )
                .and_canary(Canary::new("d3-an-admission-drains-probation-to-its-share")),
            )
            .gate(
                Gate::new(
                    "an admission is counted past its need only past it by more than the last block it evicted, \
                     its bytes by the same rule (ledger L-2576)",
                    Canary::new("d3-every-overshoot-of-an-admission-is-counted"),
                ),
            )
            .gate(
                Gate::new(
                    "a dropped namespace's rows go at compaction, from every file its purge rewrites",
                    Canary::new("d3-compaction-keeps-a-dropped-namespaces-rows"),
                ),
            )
            .gate(
                // Remediation plan M26: a pass is waited on under its latches,
                // so a key manager it asked in its middle would hold up every
                // tenant waiting on them.
                Gate::new(
                    "a pass over every realm resolves at its start the remote keys of the realms it may meet, and \
                     of no other, and its view is made only by beginning the pass",
                    Canary::new("d3-every-realm-pass-resolves-nothing-at-its-start"),
                )
                .and_canary(Canary::new("d3-a-spill-resolves-every-remote-realm"))
                .and_canary(Canary::new("d3-a-spill-installs-a-bare-every-realm-view")),
            )
            .gate(
                Gate::new(
                    "a row's bytes survive the column round-trip IDENTICALLY",
                    Canary::new("d3-a-column-byte-changes-at-reconstruction"),
                )
                .and_canary(Canary::new("d3-a-non-canonical-record-is-blocked")),
            )
            .gate(
                Gate::new(
                    "a later write or delete always shadows a block row",
                    Canary::new("d3-a-tail-tombstone-does-not-shadow-a-block-row"),
                ))
            .gate(
                Gate::new(
                    "a plaintext put to a protected KIND is refused unconditionally",
                    Canary::new("d3-a-plaintext-put-to-a-protected-kind-lands"),
                )
                .and_canary(Canary::new("d3-an-unknown-protected-kind-takes-plaintext")),
            )
            .gate(
                Gate::new(
                    "cas reads the CURRENT committed value, never a snapshot",
                    Canary::new("d3-cas-reads-before-its-lock"),
                )
                .and_canary(Canary::new("d3-cas-releases-its-lock-before-its-write")),
            )
            .gate(Gate::new(
                "exactly one contender wins a CAS race",
                Canary::new("d3-a-contender-takes-a-held-lock"),
            ))
            .gate(
                Gate::new(
                    "a seal changes WHERE data lives, never WHAT a reader sees",
                    Canary::new("d3-a-seal-keeps-only-the-newest-version"),
                )
                .and_canary(Canary::new("d3-a-seal-drops-its-tombstones"))
                .and_canary(Canary::new("d3-l2717-a-run-of-reads-keeps-the-set-it-began-with"))
                .and_canary(Canary::new("d3-l2717-a-run-of-reads-does-not-pin-its-point")),
            )
            .gate(
                Gate::new(
                    "a paged store's seal does the same work under the latches whatever the tail holds, and its \
                     segment answers as the merged one does (ledger L-2690)",
                    Canary::new("d3-a-paged-stores-seal-merges-under-its-latches"),
                )
                .and_canary(Canary::new("d3-a-sealed-tails-shards-are-walked-out-of-order"))
                .and_canary(Canary::new("d3-a-span-over-shards-is-read-from-one"))
                .and_canary(Canary::new("d3-l2722-a-declined-read-hands-over-what-it-held"))
                .and_canary(Canary::new("d3-l2722-a-piece-grows-with-what-is-held"))
                .and_canary(Canary::new("d3-l2722-a-read-is-told-its-entries-not-what-they-take"))
                .and_canary(Canary::new("d3-l2722-values-apart-come-back-last-first"))
                .and_canary(Canary::new("d3-a-tail-does-not-measure-its-versions"))
                .and_canary(Canary::new("d3-an-and-marks-the-word-after-it-alone"))
                .and_canary(Canary::new("d3-a-question-of-nothing-but-nots-finds-the-rest"))
                .and_canary(Canary::new("d3-a-field-the-index-lacks-is-every-field"))
                .and_canary(Canary::new("d3-a-phrases-words-stand-in-any-order"))
                .and_canary(Canary::new("d3-a-beginning-is-gathered-untold"))
                .and_canary(Canary::new("d3-a-view-reads-a-question-as-the-graph-does-not"))
                .and_canary(Canary::new("d3-a-full-text-questions-words-are-on-no-meter"))
                .and_canary(Canary::new("d3-a-full-text-search-tells-nothing-of-its-steps"))
                .and_canary(Canary::new("d3-a-full-text-search-does-not-ask-for-its-stop"))
                .and_canary(Canary::new("d3-a-repeated-word-is-summed-last-place-first"))
                .and_canary(Canary::new("d3-the-full-text-procedure-takes-any-number-of-words"))
                .and_canary(Canary::new("d3-the-search-clause-takes-any-number-of-words"))
                .and_canary(Canary::new("d3-a-full-text-search-passes-removed-postings-untold"))
                .and_canary(Canary::new("d3-a-library-full-text-search-is-held-to-neo4js-words"))
                .and_canary(Canary::new("d3-a-relationship-without-a-word-is-counted"))
                .and_canary(Canary::new("d3-a-forced-decrypt-tells-no-log-of-a-relationship"))
                .and_canary(Canary::new("d3-an-index-built-under-a-forced-decrypt-is-kept"))
                .and_canary(Canary::new("d3-a-view-builds-the-relationships-text-index-again"))
                .and_canary(Canary::new("d3-a-log-is-pruned-of-what-a-view-has-yet-to-carry"))
                .and_canary(Canary::new("d3-each-document-gone-walks-them-all"))
                .and_canary(Canary::new("d3-the-relationship-log-is-pruned-past-its-text-reader"))
                .and_canary(Canary::new("d3-a-transaction-finds-none-of-its-own-relationships"))
                .and_canary(Canary::new("d3-the-first-relationship-of-a-type-is-lost-to-a-build-beside-it"))
                .and_canary(Canary::new("d3-a-searched-relationship-is-bound-as-a-node"))
                .and_canary(Canary::new("d3-a-searched-relationship-is-of-every-type-its-pattern-names"))
                .and_canary(Canary::new("d3-a-search-says-nothing-of-the-ends-it-was-given"))
                .and_canary(Canary::new("d3-a-full-text-index-is-carried-on-by-the-default-analyzer"))
                .and_canary(Canary::new("d3-a-relationship-text-index-is-carried-on-by-the-default-analyzer"))
                .and_canary(Canary::new("d3-a-transactions-own-texts-are-read-by-the-default-analyzer"))
                .and_canary(Canary::new("d3-a-full-text-index-is-kept-without-its-analyzer"))
                .and_canary(Canary::new("d3-a-full-text-indexes-row-names-no-analyzer"))
                .and_canary(Canary::new("d3-a-stop-word-in-a-phrase-leaves-no-place"))
                .and_canary(Canary::new("d3-a-stem-needs-two-syllables-before-a-double-suffix"))
                .and_canary(Canary::new("d3-a-full-text-questions-analyzer-is-passed-over"))
                .and_canary(Canary::new("d3-a-views-texts-are-read-by-the-default-analyzer"))
                .and_canary(Canary::new("d3-a-scan-reads-its-texts-by-the-default-analyzer")),
            )
            .gate(
                Gate::new(
                    "compaction never retires what a pinned reader can reach",
                    Canary::new("d3-compaction-ignores-the-pins"),
                )
                .and_canary(Canary::new("d3-compaction-purges-a-tombstone-above-the-watermark")),
            )
            .gate(
                // Gate G4 (remediation plan V6, security plan P8): a merge
                // over the cap holds every shard's read latch for its length,
                // so an open it need not make lengthens every writer's wait,
                // every tenant's. Proven by
                // `an_early_stopping_span_read_opens_no_value_it_does_not_return`;
                // the executed canaries are in xtask/canaries/v6-span-read-opens.toml.
                Gate::new(
                    "a span read opens only the values it returns: a paged segment's rows are merged sealed and \
                     opened as the visitor takes them, and a walk stops opening when its visitor stops",
                    Canary::new("g4-a-span-merge-opens-what-it-materialises"),
                )
                .and_canary(Canary::new("g4-a-stopped-walk-of-one-segment-opens-on")),
            )
            .gate(Gate::new(
                "a sealed log an older revision wrote opens with its keys: its envelopes' counters start at 0, \
                 where a ring's sealer now draws its start (ledger L-2613)",
                Canary::new("d3-a-sealed-log-whose-counters-start-at-zero-is-refused"),
            ))
            .gate(Gate::new(
                "a span read that streams from the store's one paged segment, its tail empty, is counted as \
                 streamed, and no other is (ledger L-2653)",
                Canary::new("d3-a-streamed-span-read-is-not-counted"),
            ))
            .gate(
                Gate::new(
                    "a commit that was told its own sync failed is the log's last until it is opened again, and a \
                     sync that failed where nobody was told is asked again",
                    Canary::new("d3-a-commit-is-taken-behind-one-told-it-failed"),
                )
                .and_canary(Canary::new("d3-a-groups-failed-growth-ends-the-database")),
            )
    }
}

#[cfg(test)]
mod registration {
    use engram_observe::register;

    use super::Store;

    /// V6's rule (remediation plan V6, security plan P8), that a span read
    /// opens only the values it returns, is a gate of the store, and the two
    /// executed entries that break it (xtask/canaries/v6-span-read-opens.toml)
    /// are that gate's canaries, as KeyRingSeam's gate is V5's (ledger L-1652).
    #[test]
    fn the_store_declares_that_a_span_read_opens_only_what_it_returns() {
        let v6 = [
            "g4-a-span-merge-opens-what-it-materialises",
            "g4-a-stopped-walk-of-one-segment-opens-on",
        ];
        let registration = register::<Store>();
        let declared: Vec<Vec<&str>> = registration
            .gates()
            .iter()
            .map(|g| g.canaries().iter().map(|c| c.name()).collect())
            .collect();
        assert!(
            declared.iter().any(|names| names[..] == v6[..]),
            "no gate of the store declares V6's rule, that a span read opens only the values it returns, so its \
             executed entries {v6:?} are the canaries of no gate: {declared:?}"
        );
    }
}

/// The first key above every key that starts with `k` — `None` when `k`
/// is all 0xFF (nothing is above it).
fn key_successor(k: &[u8]) -> Option<Vec<u8>> {
    let mut h = k.to_vec();
    let mut i = h.len();
    loop {
        if i == 0 {
            break None;
        }
        i -= 1;
        if h[i] != 0xFF {
            h[i] += 1;
            h.truncate(i + 1);
            break Some(h);
        }
    }
}

// ─── Optimistic transactions (M3: MVCC-OCC concurrent writes) ────────────────

/// The commit_ts of the CURRENT latest version of `key` — the value a fresh
/// `get` would resolve — or `None` if absent/never-written. Mirrors `get_at`'s
/// resolution: the tail is newest for any key (seal moves OLD versions into a
/// segment and new writes append to a fresh tail), so a tail version wins; only
/// a key absent from the tail consults segments, newest-first. This is the
/// primitive the OCC validator asks: "was this key committed after my snapshot?"
/// Has `key` been written since `snapshot_ts`? Returns the newest commit
/// timestamp when there is one that could possibly exceed the snapshot, and
/// `None` when the key provably has not moved.
///
/// # Why the snapshot bound is not an optimisation detail
///
/// OCC validation asks one question — did anyone commit to this key AFTER my
/// snapshot — and a sealed segment answers it before it is opened. A segment's
/// footer records `max_commit_ts`, the greatest commit timestamp any version
/// in it carries, so a segment whose maximum is at or below the snapshot
/// cannot hold a conflicting version. Segments are sealed in timestamp order
/// and iterated newest-first, so the first one that fails the test ends the
/// walk: every remaining segment is older still.
///
/// Without the bound this walked EVERY sealed segment for every read-set and
/// write-set key, under the global commit latch — and a newly minted node id
/// is never rejected early by `covering_block` (it sorts above every existing
/// NODE key but below the segment's EDGE region), so each segment cost a
/// block-cache shard acquisition and possibly a `pread` + BLAKE3. Measured on
/// official SF1: the latch was held 34.8% of wall on `rel-hub` at 16 clients
/// and 61.5% on `write-only`, at ~46 us of validation per commit, against a
/// segment set that GROWS without bound on the paged path (spill converts
/// 1:1 and never compacts). That is RC2 of `docs/write-concurrency-ceiling.md`.
///
/// The bound is exact rather than heuristic: it never skips a segment that
/// could hold a conflict, so validation refuses exactly the transactions it
/// refused before.
fn current_commit_ts(
    tail: &tail::ShardedTail,
    sealed: &Sealed,
    key: &LogicalKey,
    snapshot_ts: u64,
) -> Option<(u64, bool)> {
    if let Some((ts, is_put)) = tail.newest_ts_and_kind(key) {
        return Some((ts, is_put));
    }
    for seg in sealed.segments.iter().rev() {
        if seg.max_commit_ts() <= snapshot_ts {
            // This segment and every older one were sealed at or before the
            // snapshot; none can carry a version newer than it.
            counted!("store.validate skipped the sealed prefix");
            break;
        }
        if let Some(v) = seg.get_at(key, u64::MAX) {
            return Some((v.commit_ts, v.value.is_some()));
        }
    }
    None
}

/// The newest version of `key` at or below `ts`: its commit stamp, and
/// whether it is a row rather than a delete (ledger L-2522). Looked for where
/// a read at `ts` looks: the tail, then the sealed segments newest first.
fn version_at(tail: &tail::ShardedTail, sealed: &Sealed, key: &LogicalKey, ts: u64) -> Option<(u64, bool)> {
    if let Some(v) = tail.visible_at(key, ts) {
        return Some((v.commit_ts, v.value.is_some()));
    }
    for seg in sealed.segments.iter().rev() {
        if let Some(v) = seg.get_at(key, ts) {
            return Some((v.commit_ts, v.value.is_some()));
        }
    }
    None
}

/// What a range read as it stood ([`Transaction::note_read_range`]) is
/// validated by where the commit window does not reach the snapshot: the
/// first key starting with `lo` whose NEWEST version was committed after
/// `snapshot_ts`, is not one of `writes`, the committing transaction's own,
/// and that `counts` takes: a put, or a delete that `deleted` takes (ledger
/// L-2522).
///
/// Walked where [`current_commit_ts`] looks and bounded as it is: the tail,
/// then the segments sealed since the snapshot, newest first, each key
/// answered by the first place that holds it. The tail's part is one shard's
/// for a range as long as the bytes that pick a shard, which the range
/// between two nodes of an adjacency row is.
fn put_in_range_since(
    tail: &tail::ShardedTail,
    sealed: &Sealed,
    lo: &[u8],
    snapshot_ts: u64,
    writes: &BTreeMap<LogicalKey, WriteIntent>,
    counts: &mut dyn FnMut(&LogicalKey) -> bool,
    deleted: &mut dyn FnMut(&LogicalKey) -> bool,
) -> Option<LogicalKey> {
    counted!("store.validate walked a range read's span");
    // The keys a newer place has answered for: an older version of one of
    // them is not its newest.
    let mut answered: BTreeSet<LogicalKey> = BTreeSet::new();
    // Whether `k`, met first here, is another's put or delete since the
    // snapshot that `counts` (a filtered range's filter; any row for a plain
    // range): a put, or a delete of a row the read could have seen.
    let mut is_moved = |k: &[u8], ts: u64, is_put: bool| {
        if answered.contains(k) {
            return false;
        }
        let k = k.to_vec();
        let moved = ts > snapshot_ts && !writes.contains_key(&k) && counts(&k) && (is_put || deleted(&k));
        answered.insert(k);
        moved
    };
    let mut moved: Option<LogicalKey> = None;
    tail.for_each_with_prefix_until(lo, |k, chain| {
        if chain.last().is_some_and(|v| is_moved(k, v.commit_ts, v.value.is_some())) {
            moved = Some(k.clone());
        }
        moved.is_none()
    });
    if moved.is_some() {
        return moved;
    }
    let hi = key_successor(lo);
    for seg in sealed.segments.iter().rev() {
        if seg.max_commit_ts() <= snapshot_ts {
            // Sealed at or before the snapshot, as every older one was.
            break;
        }
        seg.range_for_each_until(lo, hi.as_deref(), false, |k, versions| {
            if versions.last().is_some_and(|v| is_moved(k, v.commit_ts, v.value.is_some())) {
                moved = Some(k.to_vec());
            }
            moved.is_none()
        });
        if moved.is_some() {
            return moved;
        }
        // A column block's rows are live rows, one version each.
        for (b, rows) in seg.blocks_in_range(lo, hi.as_deref()) {
            for row in rows {
                if is_moved(&b.keys[row], b.commit_ts[row], true) {
                    return Some(b.keys[row].clone());
                }
            }
        }
    }
    None
}

/// A buffered write held by a [`Transaction`] until commit.
struct WriteIntent {
    prefix: KeyPrefix,
    body: Vec<u8>,
    /// `Some` = put, `None` = delete (tombstone).
    value: Option<StoredValue>,
    /// The sealed-ciphertext flag, computed by `check_kind` at buffer time so
    /// commit need not re-derive it — and so a protected-kind refusal happens
    /// at `put`, not deep inside `commit`.
    sealed: bool,
    /// VOLATILE: publish to the tail and validate exactly as a put, but do not
    /// append to the commit log.
    ///
    /// For a row whose only purpose is to make a CONFLICT happen and whose
    /// content is never read — the adjacency guard row is the whole of that
    /// class. It needs VISIBILITY (a concurrent validator must see it) but not
    /// DURABILITY: after recovery there are no in-flight transactions, and an
    /// absent guard is indistinguishable from a present one.
    ///
    /// See `Transaction::put_volatile` for the argument in full, including the
    /// line that must not be crossed: a node delete's guard TOMBSTONE stays
    /// logged, because RC1's soundness depends on the second committer seeing a
    /// non-put.
    volatile: bool,
}

impl Store {
    /// Whether the commit window reaches back to `at`, by a look that takes no
    /// latch: it may have moved past `at` by the time the answer is read, so a
    /// commit asks again under the latch.
    fn window_may_reach(&self, at: u64) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        self.inner.commit_window.load(Relaxed) && at >= self.inner.window_low.load(Relaxed)
    }

    /// WHAT WAS CHANGED SINCE `tested_to` AND MATCHES THE GUARD'S PREDICATES,
    /// READ FROM THE STORE ITSELF (ledger L-2773): the first such key, for a
    /// commit whose transaction the commit window no longer reaches. Every key
    /// under [`ChangeGuard::examines_under`] whose newest version is a put
    /// after `tested_to`, and not one of `writes`, the transaction's own, is
    /// asked of the guard. Called with no latch held.
    ///
    /// NONE COMMITTED UP TO THE CLOCK AT THE CALL IS MISSED. The tail is
    /// walked first, shard by shard and a part at a time, and the sealed set is
    /// loaded only after the LAST of it: a seal empties the tail and publishes
    /// the segment it became with every shard's latch held, so a row a part
    /// did not find because it had been sealed is in a set loaded later. Loaded
    /// before the walk ended, the set may lack it and the tail no longer have
    /// it. The set is then held to the end: a compaction or a spill beside the
    /// walk makes another and leaves this one's segments readable. What is
    /// committed as it walks may be seen or not: its stamp is above the point
    /// the caller takes as tested, and the caller asks for it again.
    ///
    /// NO GUARD IS ASKED UNDER A LATCH: it reads the store. The keys of a part
    /// of a shard, [`WALK_LOOK_KEYS`] at most, are copied under its latch and
    /// asked once it is let go of. That part is all the walk holds, whatever
    /// the namespace holds. A key met in the tail and again in a segment is
    /// asked twice, to the same answer: the guard reads it as it stands.
    ///
    /// A key that matches is refused only for what changed of it since
    /// `snapshot_ts` ([`ChangeGuard::changed_since`]), as the window's tags
    /// would have told: one that matched there already, with nothing its
    /// reader read of it changed, is no phantom.
    fn changed_against(
        &self,
        guard: &dyn ChangeGuard,
        snapshot_ts: u64,
        tested_to: u64,
        writes: &BTreeMap<LogicalKey, WriteIntent>,
    ) -> Result<Option<LogicalKey>, StoreError> {
        let _turn = guard.walk_turn()?;
        let lo = guard.examines_under();
        let mut walked = WalkTally::default();
        // What the walk's reads count of the segments they ask goes to the
        // totals as it returns (the format probe counter, `Probe`).
        let _probes = ProbeFlush;
        let refuses = |k: &[u8]| -> bool {
            !writes.contains_key(k)
                && guard.examines(k, true)
                && guard.conflicts_changed(self, k, true, ReadDemand::WHOLE)
                && guard.conflicts_changed(self, k, true, guard.changed_since(self, k, snapshot_ts))
        };
        let mut changed: Vec<LogicalKey> = Vec::new();
        for shard in tail::ShardedTail::shards_under(lo) {
            let mut from: Option<LogicalKey> = None;
            loop {
                guard.walks_on()?;
                changed.clear();
                let (looked, more) =
                    self.inner.tail.changed_under(shard, lo, from.as_ref(), tested_to, WALK_LOOK_KEYS, &mut changed);
                walked.0 += looked as u64;
                if let Some(k) = changed.iter().find(|k| refuses(k)) {
                    return Ok(Some(k.clone()));
                }
                self.span_window_edge();
                match more {
                    Some(k) => from = Some(k),
                    None => break,
                }
            }
        }
        let sealed = self.inner.sealed.load_full();
        let hi = key_successor(lo);
        let mut found: Option<LogicalKey> = None;
        for seg in sealed.segments.iter().rev() {
            if seg.max_commit_ts() <= tested_to {
                continue;
            }
            self.span_window_edge();
            guard.walks_on()?;
            let mut stopped: Option<StoreError> = None;
            seg.range_for_each_until(lo, hi.as_deref(), true, |k, versions| {
                walked.0 += 1;
                if walked.0.is_multiple_of(WALK_LOOK_KEYS as u64) {
                    stopped = guard.walks_on().err();
                }
                if stopped.is_none()
                    && versions.last().is_some_and(|v| v.commit_ts > tested_to && v.value.is_some())
                    && refuses(k)
                {
                    found = Some(k.to_vec());
                }
                stopped.is_none() && found.is_none()
            });
            if let Some(e) = stopped {
                return Err(e);
            }
            if found.is_some() {
                return Ok(found);
            }
            // A column block's rows are live rows, one version each.
            for (b, rows) in seg.blocks_in_range(lo, hi.as_deref()) {
                for row in rows {
                    walked.0 += 1;
                    if walked.0.is_multiple_of(WALK_LOOK_KEYS as u64) {
                        guard.walks_on()?;
                    }
                    if b.commit_ts[row] > tested_to && refuses(&b.keys[row]) {
                        return Ok(Some(b.keys[row].clone()));
                    }
                }
            }
        }
        Ok(None)
    }
}

/// What one entry of a transaction's read or write set holds besides its key
/// and its row: its share of the tree's node and the entry's own fields, an
/// estimate from their layout ([`Transaction::held_bytes`]).
const TXN_ENTRY_BYTES: u64 = 64;

/// What a read entry holds beside that: the version's stamp and the demand
/// ([`ReadEntry`]).
const READ_ENTRY_BYTES: u64 = 16;

/// What a comparison made ahead holds beside its key and its share of the tree
/// ([`Compared`]).
const COMPARED_BYTES: u64 = 24;

/// One key of a transaction's read set (ledger L-2522): the commit stamp of
/// the version the read stands on, below the snapshot only for one told from a
/// structure and not read ([`Transaction::note_told`]), and what the read demanded
/// of the record.
///
/// A commit refuses the read only where another's commit to the key after
/// `at` changed something `demand` names. A key read twice keeps the OLDER
/// stamp and both demands, so either read alone would refuse it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReadEntry {
    at: u64,
    demand: ReadDemand,
}

impl ReadEntry {
    /// Whether a commit after it may have changed nothing it read, past the
    /// window, where that is told by comparing two versions: not a delete, nor
    /// anything to a read of the whole record.
    fn may_stand(&self, is_put: bool) -> bool {
        is_put && !self.demand.is_whole()
    }

    /// What was changed of `key` since the version it stands on, which the
    /// transaction's pin keeps (ledger L-2774).
    fn changed(&self, guard: &dyn ChangeGuard, store: &Store, key: &LogicalKey) -> ReadDemand {
        guard.changed_since(store, key, self.at)
    }
}

/// A read's version compared with the newest before the commit latch (ledger
/// L-2774): with the version committed at `newest`, from the one at `from`. It
/// speaks for that pair alone: a key committed to again has another newest, and
/// is compared again.
struct Compared {
    newest: u64,
    from: u64,
    changed: ReadDemand,
}

impl WriteIntent {
    /// What it holds beside the key it is filed under: its body, its row,
    /// and the entry's own fields.
    fn held_bytes(&self) -> u64 {
        (self.body.len() + self.value.as_ref().map_or(0, |v| v.bytes().len())) as u64 + TXN_ENTRY_BYTES
    }
}

/// How many keys a commit's walk ([`Store::changed_against`]) looks at between
/// two looks at whether it is to go on, and the most of them it reads under
/// one shard's latch: a stated bound. A look costs a load or two, and a
/// thousand keys a fraction of a millisecond, which is how late it stops.
const WALK_LOOK_KEYS: usize = 1_024;

/// Keys a commit's walk has looked at, told to
/// [`RECORDS_WALKED_BY_COMMITS`] however the walk ends.
#[derive(Default)]
struct WalkTally(u64);

impl Drop for WalkTally {
    fn drop(&mut self) {
        RECORDS_WALKED_BY_COMMITS.fetch_add(self.0, std::sync::atomic::Ordering::Relaxed);
    }
}

/// A predicate over a full logical key: `true` when two PUTs to it are not a
/// real conflict. See [`Transaction::set_exempt_put_put`].
pub type ExemptPutPut = std::sync::Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// §7 — PRECISION LOCKING. The predicate half of validation.
///
/// Read-set validation asks "did anyone touch a row I MATERIALISED?". That
/// cannot see a PHANTOM: a row committed after our snapshot that our MATCH
/// would have returned had it existed. We never read it, so it is not in the
/// read set, so nothing aborts — and `docs/concurrency-direction.md` records
/// that as a known limitation.
///
/// Neumann/Muhlbauer/Kemper (SIGMOD 2015) invert the question: iterate the rows
/// CHANGED since the snapshot and test each against the reader's PREDICATES.
/// The cost becomes O(delta x predicates), independent of how much was read —
/// which is also the last O(read set) term in the commit path.
///
/// The store deliberately cannot evaluate a predicate: it does not know a label
/// from a property. So this is the seam, and `engram-graph` supplies the
/// implementation, exactly as it supplies `ExemptPutPut` and `MergeObserver`.
///
/// # The contract
///
/// `conflicts` is called under the COMMIT LATCH, once per key committed
/// strictly after our snapshot, and is lent the store the commit validates
/// against. It may read it (`get_at` takes no log latch — it is the same
/// class of read `current_commit_ts` already performs here) but must not
/// write, must not begin a transaction, and must be cheap: it runs at the one
/// serialisation point that cannot be parallelised. Lent rather than kept: a
/// guard holding its own clone of the store's handle wrote a count every
/// worker's writes write at each commit it was built for (ledger L-1648).
///
/// Returning `true` ABORTS. A guard that cannot represent the reader's
/// predicate must therefore return `false` and let read-set validation stand —
/// declining is always sound, because it can only ever admit the anomaly the
/// engine already admits today.
pub trait ChangeGuard: Send + Sync {
    /// A key committed strictly after our snapshot, and whether that commit was
    /// a PUT rather than a tombstone, to be read in `store`, the committing
    /// transaction's. `true` aborts.
    fn conflicts(&self, store: &Store, key: &[u8], is_put: bool) -> bool;

    /// [`ChangeGuard::conflicts`], told also what the commits to the key
    /// since our snapshot changed of it, all of them together, as the commit
    /// window's tags say ([`ReadDemand`], ledger L-2522): a guard may answer
    /// `false` for a row whose changes touched nothing its predicates, or
    /// the statements that registered them, read of it. The commit asks this
    /// one; by default the tag is not read.
    fn conflicts_changed(&self, store: &Store, key: &[u8], is_put: bool, changed: ReadDemand) -> bool {
        let _ = changed;
        self.conflicts(store, key, is_put)
    }

    /// Whether [`ChangeGuard::conflicts`] could answer `true` for this key,
    /// told from the key alone: `false` only where it answers `false` without
    /// reading the store. The predicate pass's bound (`PRECISION_MAX_DELTA`)
    /// counts the rows a guard examines (ledger L-2451). `true` by default: a
    /// guard that cannot tell has every key counted.
    fn examines(&self, key: &[u8], is_put: bool) -> bool {
        let _ = (key, is_put);
        true
    }

    /// What every key it examines starts with: what a commit older than the
    /// commit window walks (ledger L-2773). Every key by default.
    fn examines_under(&self) -> &[u8] {
        &[]
    }

    /// What the commits after `at` changed of `key`, a key whose newest version
    /// is a put after it, told from the two versions (ledger L-2773): what the
    /// commit window's tags say where it reaches. The whole of it by default,
    /// and wherever the version at `at` is not there to compare.
    fn changed_since(&self, store: &Store, key: &[u8], at: u64) -> ReadDemand {
        let _ = (store, key, at);
        ReadDemand::WHOLE
    }

    /// Asked before a commit older than the window walks, with no latch held
    /// (ledger L-2773): waits for its turn, and what it hands back is held for
    /// as long as the walk runs. [`StoreError::Stopped`] where the wait was
    /// told to stop, and [`StoreError::Conflict`] where it is not to wait: the
    /// commit is refused with either. No waiting by default.
    fn walk_turn(&self) -> Result<Box<dyn std::any::Any>, StoreError> {
        Ok(Box::new(()))
    }

    /// Asked every so many keys of a walk whether it is to go on:
    /// [`StoreError::Stopped`] ends it, and the commit. Goes on by default.
    fn walks_on(&self) -> Result<(), StoreError> {
        Ok(())
    }

    /// Asked from here on in the commit's hold `n`, counted from 0: each round
    /// before the commit latch and each hold of it is one (ledger L-2770). The
    /// rows of two holds are not of one moment, so what a guard looked up in
    /// one is not to be kept for the next. Nothing to do by default.
    fn in_hold(&self, n: usize) {
        let _ = n;
    }
}

/// What decides whether another's put under a range read as it stood
/// ([`Transaction::note_read_range_where`]), committed after the snapshot, is
/// a row the read would have answered (ledger L-2256). A MERGE that created
/// one end of its relationship read the other end's adjacency rows of the
/// type and found none to an end its pattern matches; another's relationship
/// of the type from that node to some other end is no such row. The commit
/// lends it the store it holds under its latch, as it lends a
/// [`ChangeGuard`]. `false` lets the put stand: a filter that cannot tell must
/// answer `true`.
pub trait RangeFilter: Send + Sync {
    /// Whether the put at `key`, a logical key under the range, is a row the
    /// read would have answered, read in `store`, the committing
    /// transaction's.
    fn admits(&self, store: &Store, key: &[u8]) -> bool;

    /// Whether another's delete under the range, of a row the filter admits
    /// that was there at the range's read point, refuses the commit (ledger
    /// L-2522). A reader that recorded in its read set each row of the range
    /// it read leaves their deletes to the read set, which refuses a delete
    /// of a row read and no other: its range answers for the rows it never
    /// read, which only a put can add. A filter that cannot tell answers
    /// `true`, as the default does.
    fn refuses_deletes(&self) -> bool {
        true
    }

    /// [`ChangeGuard::in_hold`], of a filter: it is asked under the latch
    /// alone, and again in each hold of it.
    fn in_hold(&self, n: usize) {
        let _ = n;
    }
}

/// What [`Transaction::validate`] found of a commit it did not refuse.
enum Validated {
    /// It stands. `gathered`: what the window held of the keys committed since
    /// the snapshot, handed back so that its freeing, a few allocations a key,
    /// is not done under the latch.
    Stands { gathered: Option<BTreeMap<LogicalKey, KeyMoves>> },
    /// More rows than one hold of the latch may test ([`PRECISION_MAX_DELTA`])
    /// were committed up to `up_to`, and those changed since the last round are
    /// untested: every key's moves, as the window held them.
    TestFirst { moves: BTreeMap<LogicalKey, KeyMoves>, up_to: u64 },
    /// The commit window does not reach what has been tested, so what was
    /// committed since, up to `up_to`, is to be found in the store itself
    /// ([`Store::changed_against`], ledger L-2773).
    WalkFirst { up_to: u64 },
}

/// An optimistic (OCC) transaction over a consistent MVCC snapshot.
///
/// The BODY runs lock-free: reads resolve as of the snapshot (with
/// read-your-writes) and record their key; writes buffer locally. Only
/// [`Transaction::commit`] takes the store latch, and only briefly — it
/// VALIDATES (any write-set key committed after the snapshot loses,
/// first-committer-wins; a read-set key loses to a commit after the version
/// the read stands on that changed what the read demanded, ledger L-2522)
/// then PUBLISHES the whole write-set under ONE commit ts,
/// atomically. So N transactions run their bodies concurrently and serialize
/// only at the short commit critical section — the group-commit shape that turns
/// the single-writer chokepoint into concurrent write throughput.
///
/// This is the M3 core. The commit latch is the store's coarse write lock for
/// now; a later step refines it to a dedicated commit latch + fine-grained index
/// latches so validation of disjoint key-sets need not serialize at all.
pub struct Transaction {
    store: Store,
    snapshot_ts: u64,
    /// Holds the GC watermark at/below the snapshot for the transaction's life.
    _pin: SnapshotPin,
    /// The READ SET: each key read, with the version the read stands on and
    /// what it demanded of the record (ledger L-2522, `ReadEntry`).
    reads: BTreeMap<LogicalKey, ReadEntry>,
    /// What each buffered write changes of its key, where the layer above
    /// said ([`Transaction::tag_write`]): noted with the write in the commit
    /// window. A write with no tag is the whole key.
    write_tags: BTreeMap<LogicalKey, ReadDemand>,
    /// The commit stamp of the version each key was read at through
    /// [`Transaction::get_versioned`], kept so that a later read of the same
    /// key from this transaction's own write still names the committed
    /// version the write stands on.
    read_versions: BTreeMap<LogicalKey, u64>,
    writes: BTreeMap<LogicalKey, WriteIntent>,
    /// Key classes where two PUTs do not conflict with each other, while
    /// anything involving a DELETE still does. Set by the layer that knows
    /// what a key MEANS — the store deliberately does not. See the exemption
    /// in [`Transaction::commit_reporting_noting`] for the soundness argument.
    exempt_put_put: Option<ExemptPutPut>,
    /// §7's predicate validator, when the layer above could represent this
    /// transaction's predicates. `None` leaves read-set validation as the only
    /// rule — today's behaviour, and the fallback for every predicate the
    /// extractor cannot express.
    change_guard: Option<std::sync::Arc<dyn ChangeGuard>>,
    /// The RANGES this transaction read as they stood
    /// ([`Transaction::note_read_range`]): of each, the start every key of
    /// the range shares, and its read point, a stamp at or after every read
    /// of it (ledger L-2522).
    read_ranges: BTreeMap<LogicalKey, u64>,
    /// The ranges it read as they stood whose rows a filter decides
    /// ([`Transaction::note_read_range_where`]), each with its read point.
    read_ranges_where: Vec<(LogicalKey, u64, std::sync::Arc<dyn RangeFilter>)>,
    /// What its read and write sets hold, kept as they grow
    /// ([`Transaction::held_bytes`]).
    held: u64,
    /// Every key [`Transaction::buffer`] was handed, in the order it was
    /// handed, a key written twice named twice (ledger L-2317): what a
    /// reader that keeps an overlay of this transaction's writes folds
    /// forward from where it last stopped, instead of walking every write.
    journal: Vec<LogicalKey>,
    /// This transaction's number, unique among the process's transactions,
    /// for such a reader to know its overlay is this transaction's.
    serial: u64,
    /// Where what it holds by a predicate or a range begins: every commit after
    /// this stamp is tested against them. The snapshot, or a stamp below it
    /// ([`Transaction::hold_from`]).
    held_from: u64,
    /// What its predicates have been tested up to, `held_from` at first; the
    /// rounds that took before the commit latch; and whether one of them walked
    /// the store ([`Transaction::walk_ahead`], ledger L-2773).
    tested_to: u64,
    rounds: u32,
    walked: bool,
    /// What [`Transaction::walk_ahead`] compared of the reads whose keys had
    /// moved, none of it reason to refuse (ledger L-2774).
    compared: BTreeMap<LogicalKey, Compared>,
}

impl Store {
    /// Begin an optimistic transaction over a consistent snapshot of the store
    /// as of now. See [`Transaction`].
    pub fn begin(&self) -> Transaction {
        let pin = self.pin_snapshot();
        let snapshot_ts = pin.ts();
        Transaction {
            store: self.clone(),
            snapshot_ts,
            _pin: pin,
            reads: BTreeMap::new(),
            write_tags: BTreeMap::new(),
            read_versions: BTreeMap::new(),
            writes: BTreeMap::new(),
            exempt_put_put: None,
            change_guard: None,
            read_ranges: BTreeMap::new(),
            read_ranges_where: Vec::new(),
            held: 0,
            journal: Vec::new(),
            serial: TXN_SERIALS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1,
            held_from: snapshot_ts,
            tested_to: snapshot_ts,
            rounds: 0,
            walked: false,
            compared: BTreeMap::new(),
        }
    }
}

impl Transaction {
    /// Hold what this transaction reads by a predicate ([`ChangeGuard`]) or a
    /// range ([`Transaction::note_read_range`]) against every commit after `at`,
    /// where that is below its snapshot; above it, nothing changes. Said as it
    /// begins, before it reads anything.
    ///
    /// For a layer that answers a read from structures it brings up to date
    /// AFTER a commit is visible: a commit the snapshot covers, and those
    /// structures did not hold yet, was not in the answer, and nothing committed
    /// after the snapshot says so. `at` is then a stamp below every such commit.
    /// A commit the answer did hold is tested with them, and may refuse one that
    /// could have stood.
    ///
    /// The keys it reads and writes are validated from the snapshot, or the
    /// version a read stands on, as they were: those are read in the store.
    pub fn hold_from(&mut self, at: u64) {
        self.held_from = at.min(self.snapshot_ts);
        self.tested_to = self.held_from;
    }

    /// The snapshot this transaction reads as of.
    pub fn snapshot_ts(&self) -> u64 {
        self.snapshot_ts
    }

    /// Read as of the snapshot, with READ-YOUR-WRITES (a buffered put/delete in
    /// this transaction shadows the snapshot). Records the key in the read-set,
    /// so a value read here that another transaction later overwrites aborts
    /// this one at commit rather than letting it commit on stale data.
    pub fn get(&mut self, prefix: &KeyPrefix, body: &[u8]) -> Option<Vec<u8>> {
        if !key_view::admit_read(self.store.views(), prefix) {
            return None;
        }
        let key = Store::logical_key(prefix, body);
        if let Some(w) = self.writes.get(&key) {
            // read-your-writes: a buffered delete reads as absent.
            return w.value.as_ref().map(|v| v.bytes().to_vec());
        }
        self.note_read_key(key);
        self.store.get_at(prefix, body, self.snapshot_ts)
    }

    /// What the transaction holds in memory, in bytes: an estimate of its
    /// buffered writes — their keys, bodies and rows — and its read set's
    /// keys, each with its entry's share of the tree, and the comparisons made
    /// ahead of its commit, kept as they grow, so it is read in O(1). What a server's memory reclaim weighs an open
    /// transaction by between its statements (ledger L-2056).
    pub fn held_bytes(&self) -> u64 {
        self.held
    }

    /// Record `key` in the read set, counted once: read at the snapshot, the
    /// whole record.
    fn note_read_key(&mut self, key: LogicalKey) {
        self.note_read_entry(key, self.snapshot_ts, ReadDemand::WHOLE);
    }

    /// Record `key` in the read set as read at the version committed at `at`
    /// or before it, demanding `demand` of it (ledger L-2522), counted once.
    /// `at` is held at the snapshot or after it, and a demand of nothing is
    /// the whole record. A key read before keeps the older stamp and both
    /// demands.
    fn note_read_entry(&mut self, key: LogicalKey, at: u64, demand: ReadDemand) {
        let entry = ReadEntry {
            at: at.max(self.snapshot_ts),
            demand: if demand == ReadDemand::NOTHING { ReadDemand::WHOLE } else { demand },
        };
        match self.reads.entry(key) {
            std::collections::btree_map::Entry::Occupied(mut o) => {
                let held = o.get_mut();
                held.at = held.at.min(entry.at);
                held.demand = held.demand.with(entry.demand);
            }
            std::collections::btree_map::Entry::Vacant(v) => {
                let n = v.key().len() as u64;
                v.insert(entry);
                self.held = self.held.saturating_add(n + TXN_ENTRY_BYTES + READ_ENTRY_BYTES);
            }
        }
    }

    /// [`Transaction::note_read`] for a read made at the committed state as
    /// it stood at `at` or later, of which the reader depends on `demand`
    /// alone (ledger L-2522): its commit is refused only by another's commit
    /// to the key after `at` that changed something `demand` names.
    ///
    /// `at` must be a stamp at or before every version the reader read of
    /// the key, and the reader must have read nothing of it older than `at`:
    /// the store's visible clock taken before a read of the newest committed
    /// state is one. A stamp below the snapshot is held at the snapshot,
    /// which is [`Transaction::note_read`]'s rule.
    pub fn note_read_at(&mut self, prefix: &KeyPrefix, body: &[u8], at: u64, demand: ReadDemand) {
        self.note_read_entry(Store::logical_key(prefix, body), at, demand);
    }

    /// [`Transaction::get`], demanding `demand` of the row read (ledger
    /// L-2522): read at the snapshot, read-your-writes as `get`.
    pub fn get_demanded(&mut self, prefix: &KeyPrefix, body: &[u8], demand: ReadDemand) -> Option<Vec<u8>> {
        if !key_view::admit_read(self.store.views(), prefix) {
            return None;
        }
        let key = Store::logical_key(prefix, body);
        if let Some(w) = self.writes.get(&key) {
            return w.value.as_ref().map(|v| v.bytes().to_vec());
        }
        let at = self.snapshot_ts;
        self.note_read_entry(key, at, demand);
        self.store.get_at(prefix, body, self.snapshot_ts)
    }

    /// Say what this transaction's buffered write of a key changes of it
    /// (ledger L-2522): `tag`, noted with the write in the commit window,
    /// which another's read of the key is validated by. A write with no tag
    /// changes the whole key; a tag given for a key not written is never
    /// read, and the last one given for a key holds.
    pub fn tag_write(&mut self, prefix: &KeyPrefix, body: &[u8], tag: ReadDemand) {
        self.write_tags.insert(Store::logical_key(prefix, body), tag);
    }

    /// Buffer `intent` under `key`, what it holds counted in place of what
    /// it replaces.
    fn buffer(&mut self, key: LogicalKey, intent: WriteIntent) {
        let n = key.len() as u64;
        // The journal's copy of the key, held as long as the transaction.
        self.held = self.held.saturating_add(n);
        self.journal.push(key.clone());
        let adds = intent.held_bytes().saturating_add(n);
        match self.writes.insert(key, intent) {
            Some(old) => {
                self.held = self.held.saturating_sub(old.held_bytes().saturating_add(n)).saturating_add(adds);
            }
            None => self.held = self.held.saturating_add(adds),
        }
    }

    /// [`Transaction::get`] with the commit stamp of the COMMITTED version
    /// the read stands on: the version read from the snapshot, or, for a key
    /// this transaction has already written, the version it read before
    /// writing it (`u64::MAX` when it wrote the key without reading it
    /// through here first). The read is in the read set, so a commit
    /// succeeds only while that version is still the key's newest: it is
    /// the version the commit replaces.
    pub fn get_versioned(&mut self, prefix: &KeyPrefix, body: &[u8]) -> Option<(Vec<u8>, u64)> {
        if !key_view::admit_read(self.store.views(), prefix) {
            return None;
        }
        let key = Store::logical_key(prefix, body);
        if let Some(w) = self.writes.get(&key) {
            let read = self.read_versions.get(&key).copied().unwrap_or(u64::MAX);
            return w.value.as_ref().map(|v| (v.bytes().to_vec(), read));
        }
        let got = self.store.get_at_versioned(prefix, body, self.snapshot_ts);
        if let Some((_, at)) = &got {
            if self.read_versions.insert(key.clone(), *at).is_none() {
                self.held = self.held.saturating_add(key.len() as u64 + TXN_ENTRY_BYTES);
            }
        }
        self.note_read_key(key);
        got
    }

    /// This transaction's OWN buffered write for a key, LENT to `f` and not
    /// copied, without recording a read: `None` where the key was not written
    /// in this transaction or the thread's view does not admit its rows, and
    /// otherwise `f(Some(bytes))` for a put of plaintext, `f(None)` for a
    /// delete. A put of sealed bytes is lent as nothing at all (`None`): its
    /// bytes say nothing a caller may read. What a commit takes a few
    /// properties from before it commits (ledger L-2340), where a record may
    /// be hundreds of kilobytes.
    pub fn peek_with<R>(&self, prefix: &KeyPrefix, body: &[u8], f: impl FnOnce(Option<&[u8]>) -> R) -> Option<R> {
        if !key_view::admit_read(self.store.views(), prefix) {
            return None;
        }
        let key = Store::logical_key(prefix, body);
        let w = self.writes.get(&key)?;
        match &w.value {
            None => Some(f(None)),
            Some(StoredValue::Plain(b)) => Some(f(Some(b.as_slice()))),
            Some(StoredValue::Sealed(_)) => None,
        }
    }

    /// Peek this transaction's OWN buffered write for a key WITHOUT recording a
    /// read: `None` = not written in this transaction (the caller should read
    /// the committed store), `Some(Some(bytes))` = a buffered put,
    /// `Some(None)` = a buffered delete (tombstone). Used by the general read
    /// accessors so a just-created entity materialises inside its own
    /// transaction; pair it with [`Transaction::note_read`] when the read may
    /// feed a write.
    pub fn peek(&self, prefix: &KeyPrefix, body: &[u8]) -> Option<Option<Vec<u8>>> {
        if !key_view::admit_read(self.store.views(), prefix) {
            // Read as a buffered delete: the committed store is not asked
            // either, and the refusal fails the statement.
            return Some(None);
        }
        let key = Store::logical_key(prefix, body);
        self.writes
            .get(&key)
            .map(|w| w.value.as_ref().map(|v| v.bytes().to_vec()))
    }

    /// Declare a key class whose PUT-vs-PUT write-write conflicts are not
    /// real. The predicate receives the full logical key. A conflict is
    /// exempted only when the committed version AND this transaction's intent
    /// are both puts and the key is not in the read set — see the argument at
    /// the exemption site.
    pub fn set_exempt_put_put(&mut self, pred: ExemptPutPut) {
        self.exempt_put_put = Some(pred);
    }

    /// Install §7's predicate validator for this transaction.
    ///
    /// Additive to read-set validation, never a replacement: the read-set loop
    /// runs first and unchanged, and this runs after it on the same delta. So
    /// the guard can only ever abort MORE, which is an isolation improvement
    /// (it closes phantoms) and never a weakening.
    ///
    /// A guard covers a SUBSET of the transaction's predicates, and that is
    /// deliberate. Coverage is incremental: a predicate the layer above can
    /// represent is checked here, and one it cannot is simply absent from the
    /// guard and keeps today's read-set-only rule. Absent coverage can only
    /// ever admit the anomaly the engine already admits, so partial coverage is
    /// sound — it is never a claim that the uncovered predicates were checked.
    pub fn set_change_guard(&mut self, guard: std::sync::Arc<dyn ChangeGuard>) {
        self.change_guard = Some(guard);
    }

    /// Record that this transaction READ a key it resolved elsewhere (a
    /// `peek` miss served by the committed store). Validation at commit then
    /// covers it: if it moves before this transaction commits a WRITE, the
    /// commit aborts. A transaction that never writes never validates, so
    /// recording every read costs a read-only statement nothing.
    pub fn note_read(&mut self, prefix: &KeyPrefix, body: &[u8]) {
        self.note_read_key(Store::logical_key(prefix, body));
    }

    /// [`Transaction::note_read`] of a key whose row was NOT read, but told from a
    /// structure brought up to date after a commit is visible: held from where such looks
    /// are ([`Transaction::hold_from`]), below the snapshot where a commit it covers may not
    /// have been in the structure.
    pub fn note_told(&mut self, prefix: &KeyPrefix, body: &[u8]) {
        self.note_told_demanding(prefix, body, ReadDemand::WHOLE);
    }

    /// [`Transaction::note_told`] of a key of which the look depends on `demand`
    /// alone: another's commit to it that changed nothing `demand` names refuses
    /// nothing.
    pub fn note_told_demanding(&mut self, prefix: &KeyPrefix, body: &[u8], demand: ReadDemand) {
        let key = Store::logical_key(prefix, body);
        self.note_read_entry(key.clone(), self.snapshot_ts, demand);
        if let Some(held) = self.reads.get_mut(&key) {
            held.at = held.at.min(self.held_from);
        }
    }

    /// Record that this transaction READ A RANGE AS IT STOOD at its snapshot:
    /// every key under `prefix` whose body starts with `body_prefix`, the
    /// ones that were not there with the ones that were (ledger L-2243).
    ///
    /// A key the transaction read is in its read set and answers for itself.
    /// What no key of a read set can name is the row that was NOT there, and
    /// that is this rule's: validation at commit refuses the transaction
    /// where another's PUT under the range was committed after the snapshot
    /// and stands as its key's newest version, a row the read would have
    /// answered. Another's delete under it, committed after the snapshot and
    /// standing as its key's newest version, refuses the transaction where
    /// the row was there when the range was read (ledger L-2522,
    /// [`Transaction::note_read_range_at`]); here the read point is the
    /// snapshot. A key put and deleted again since leaves the range as it was
    /// read and refuses nothing. The transaction's own writes are not held
    /// against it.
    ///
    /// Not coverage that can lapse, as the change guard's is. Where the
    /// commit window reaches the snapshot a range costs one lookup in it;
    /// where it does not, a walk of the range in the tail (one shard's, for
    /// a range as long as the bytes that pick a shard) and in the segments
    /// sealed since the snapshot, the bound the point loop keeps. Like every
    /// read, it costs a transaction that writes nothing nothing.
    pub fn note_read_range(&mut self, prefix: &KeyPrefix, body_prefix: &[u8]) {
        let at = self.snapshot_ts;
        self.note_read_range_at(prefix, body_prefix, at);
    }

    /// [`Transaction::note_read_range`] for a range read at the committed
    /// state as it stood after the snapshot (ledger L-2522). `at` is its
    /// READ POINT: a stamp at or after every read of the range, held at the
    /// snapshot or later; `u64::MAX` is the commit's own clock, for a reader
    /// that cannot say when it read. A range noted twice keeps the later
    /// point.
    ///
    /// Another's delete under the range, committed after the snapshot and
    /// standing as its key's newest version, refuses the commit where the
    /// read could have seen the row: where the key's version at the read
    /// point is a row, or a delete committed after the snapshot, since the
    /// row was there after the snapshot and the read may have met it before
    /// it went. A key made and deleted again wholly after the read point
    /// refuses nothing. Where the store no longer holds the history at the
    /// read point, the delete refuses.
    pub fn note_read_range_at(&mut self, prefix: &KeyPrefix, body_prefix: &[u8], at: u64) {
        let key = Store::logical_key(prefix, body_prefix);
        let n = key.len() as u64;
        let at = at.max(self.snapshot_ts);
        match self.read_ranges.entry(key) {
            std::collections::btree_map::Entry::Occupied(mut o) => {
                let held = o.get_mut();
                *held = (*held).max(at);
            }
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(at);
                self.held = self.held.saturating_add(n + TXN_ENTRY_BYTES);
            }
        }
    }

    /// [`Transaction::note_read_range`], where another's put under the range
    /// refuses the commit only if `filter` admits it (ledger L-2256): a range
    /// of a node's adjacency rows whose rows to some ends the read would not
    /// have answered. One walk of the range, each moved key asked of the
    /// filter until one is admitted.
    pub fn note_read_range_where(
        &mut self,
        prefix: &KeyPrefix,
        body_prefix: &[u8],
        filter: std::sync::Arc<dyn RangeFilter>,
    ) {
        let at = self.snapshot_ts;
        self.note_read_range_where_at(prefix, body_prefix, at, filter);
    }

    /// [`Transaction::note_read_range_where`] for a range read at the point
    /// `at`, as [`Transaction::note_read_range_at`] reads one (ledger
    /// L-2522): a delete under it refuses only where the filter admits its
    /// row too.
    pub fn note_read_range_where_at(
        &mut self,
        prefix: &KeyPrefix,
        body_prefix: &[u8],
        at: u64,
        filter: std::sync::Arc<dyn RangeFilter>,
    ) {
        let key = Store::logical_key(prefix, body_prefix);
        self.held = self.held.saturating_add(key.len() as u64 + TXN_ENTRY_BYTES);
        let at = at.max(self.snapshot_ts);
        self.read_ranges_where.push((key, at, filter));
    }

    /// How many distinct ranges this transaction read as they stood
    /// ([`Transaction::note_read_range`]): for a test that holds what a
    /// statement recorded.
    pub fn read_range_count(&self) -> usize {
        self.read_ranges.len()
    }

    /// Whether this transaction has buffered any write.
    pub fn has_writes(&self) -> bool {
        !self.writes.is_empty()
    }

    /// Whether this transaction has buffered at least one write and every
    /// key it buffered one for satisfies `f`, given the key's logical form:
    /// the fixed prefix (`engram_key::PREFIX_LEN` bytes), then the body
    /// (ledger L-2352: a commit that wrote nothing a cached column is read
    /// from carries the columns past it).
    pub fn writes_all(&self, f: impl Fn(&[u8]) -> bool) -> bool {
        !self.writes.is_empty() && self.writes.keys().all(|k| f(k))
    }

    /// How many distinct keys are in this transaction's READ SET.
    ///
    /// For tests that need to compare read sets directly. A behavioural probe
    /// — "does a concurrent write abort us" — cannot isolate ONE binding's
    /// contribution, because any other read of the same entity aborts the
    /// commit just as well; a count can.
    pub fn read_set_len(&self) -> usize {
        self.reads.len()
    }

    /// This transaction's buffered writes under `prefix` whose body starts
    /// with `body_prefix`, in key order: `(full body, value)` with `None` for
    /// a buffered delete. The overlay a reader applies over the committed
    /// store to see its own writes through a scan.
    pub fn pending_body_prefix(
        &self,
        prefix: &KeyPrefix,
        body_prefix: &[u8],
    ) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        if !key_view::admit_read(self.store.views(), prefix) {
            return Vec::new();
        }
        let lo = Store::logical_key(prefix, body_prefix);
        let strip = engram_key::PREFIX_LEN;
        self.writes
            .range(lo.clone()..)
            .take_while(|(k, _)| k.starts_with(&lo))
            .map(|(k, w)| {
                (
                    k[strip..].to_vec(),
                    w.value.as_ref().map(|v| v.bytes().to_vec()),
                )
            })
            .collect()
    }

    /// [`Self::pending_body_prefix`] without the values: `(body, put?)`.
    /// The overlays that only add or remove KEYS (memberships, adjacency
    /// rows, counts, index candidates) go through this — cloning every
    /// buffered VALUE per overlay read made an UNWIND of k writes cost
    /// O(k²) bytes across its own probes.
    pub fn pending_body_prefix_present(
        &self,
        prefix: &KeyPrefix,
        body_prefix: &[u8],
    ) -> Vec<(Vec<u8>, bool)> {
        if !key_view::admit_read(self.store.views(), prefix) {
            return Vec::new();
        }
        let lo = Store::logical_key(prefix, body_prefix);
        let strip = engram_key::PREFIX_LEN;
        self.writes
            .range(lo.clone()..)
            .take_while(|(k, _)| k.starts_with(&lo))
            .map(|(k, w)| (k[strip..].to_vec(), w.value.is_some()))
            .collect()
    }

    /// Whether this transaction has buffered any write under
    /// `prefix`/`body_prefix`: the first is looked for, and none is copied
    /// (ledger L-2680). `false` where the thread's key view does not admit
    /// `prefix`, as [`Self::pending_body_prefix_present`] hands nothing.
    pub fn has_pending_body_prefix(&self, prefix: &KeyPrefix, body_prefix: &[u8]) -> bool {
        if !key_view::admit_read(self.store.views(), prefix) {
            return false;
        }
        let lo = Store::logical_key(prefix, body_prefix);
        self.writes.range(lo.clone()..).next().is_some_and(|(k, _)| k.starts_with(&lo))
    }

    /// This transaction's number, unique among the process's transactions
    /// (ledger L-2317).
    pub fn serial(&self) -> u64 {
        self.serial
    }

    /// How many writes this transaction has buffered, a key written twice
    /// counted twice (ledger L-2317): the mark
    /// [`Transaction::for_each_pending_since`] folds forward from.
    pub fn journal_len(&self) -> usize {
        self.journal.len()
    }

    /// The keys under `prefix` this transaction buffered from its `mark`th
    /// write on, in the order it buffered them, each handed to `f` with its
    /// body and the value the transaction leaves it at NOW (`None` for a
    /// delete); a key buffered twice since `mark` is handed twice (ledger
    /// L-2317). Returns the mark to fold from next time: [`journal_len`].
    /// Where the thread's key view does not admit `prefix`, nothing is
    /// handed and `mark` is returned as it came.
    ///
    /// [`journal_len`]: Transaction::journal_len
    pub fn for_each_pending_since(&self, prefix: &KeyPrefix, mark: usize, mut f: impl FnMut(&[u8], Option<&[u8]>)) -> usize {
        if !key_view::admit_read(self.store.views(), prefix) {
            return mark;
        }
        let lo = Store::logical_key(prefix, &[]);
        let strip = engram_key::PREFIX_LEN;
        for key in self.journal.get(mark..).unwrap_or(&[]) {
            if !key.starts_with(&lo) {
                continue;
            }
            if let Some(w) = self.writes.get(key) {
                f(&key[strip..], w.value.as_ref().map(|v| v.bytes()));
            }
        }
        self.journal.len()
    }

    /// This transaction's buffered writes under `prefix`, in key order, each
    /// handed to `f` with its body, the row as it stood at the transaction's
    /// snapshot, and the row as the transaction leaves it — `None` for a row
    /// absent at the snapshot and for a buffered delete — without a copy of
    /// what the transaction buffered. What a `COMMIT` that decides its writes
    /// again walks (remediation plan M1): what the writes change is read from
    /// the writes themselves, and nothing is noted while they are made.
    ///
    /// `Err` — the thread's key view does not admit `prefix`'s rows — hands
    /// `f` nothing. A row at the snapshot the view refuses to open is handed
    /// as absent and latched in the view, as every refused read is, for the
    /// caller to refuse by. Stops at `f`'s first error, which is the inner
    /// `Err`.
    pub fn for_each_pending_since_snapshot<E>(
        &self,
        prefix: &KeyPrefix,
        mut f: impl FnMut(&[u8], Option<Vec<u8>>, Option<&[u8]>) -> Result<(), E>,
    ) -> Result<Result<(), E>, StoreError> {
        if !key_view::admit_read(self.store.views(), prefix) {
            return Err(StoreError::OutsideView {
                realm: prefix.realm,
                namespace: prefix.namespace,
                write: false,
            });
        }
        let lo = Store::logical_key(prefix, &[]);
        let strip = engram_key::PREFIX_LEN;
        for (k, w) in self.writes.range(lo.clone()..).take_while(|(k, _)| k.starts_with(&lo)) {
            let body = &k[strip..];
            let before = self.store.get_at(prefix, body, self.snapshot_ts);
            if let Err(e) = f(body, before, w.value.as_ref().map(|v| v.bytes())) {
                return Ok(Err(e));
            }
        }
        Ok(Ok(()))
    }

    /// Buffer a put until commit — visible to this transaction via
    /// read-your-writes, to no one else until it commits. A protected-kind
    /// plaintext put is refused HERE, exactly as [`Store::put`], and so is a
    /// put outside the thread's key view.
    pub fn put(
        &mut self,
        prefix: &KeyPrefix,
        body: &[u8],
        value: StoredValue,
    ) -> Result<(), StoreError> {
        key_view::admit_write(self.store.views(), prefix)?;
        let sealed = Store::check_kind(prefix, &value)?;
        self.store.admit_record(body.len(), value.bytes().len())?;
        let key = Store::logical_key(prefix, body);
        self.buffer(
            key,
            WriteIntent {
                prefix: *prefix,
                body: body.to_vec(),
                value: Some(value),
                sealed,
                volatile: false,
            },
        );
        Ok(())
    }

    /// Buffer a put that is VISIBLE but not DURABLE: it publishes to the tail
    /// and validates exactly as [`Transaction::put`], but is not appended to
    /// the commit log.
    ///
    /// # What this is for, and why it is sound
    ///
    /// A row whose only purpose is to make a CONFLICT happen and whose content
    /// is never read. The adjacency guard row (`'G' | node id`) is the whole of
    /// that class: it exists so that a relationship write and a node DELETE are
    /// a write-write conflict in either commit order.
    ///
    /// Such a row needs VISIBILITY — a concurrent validator must see it, which
    /// means it must reach the tail — but not DURABILITY. After recovery there
    /// are no in-flight transactions to conflict with, and an absent guard is
    /// indistinguishable from a present one: the next `create_rel` puts it, and
    /// the next `delete_node` tombstones a key that may not exist, which is
    /// harmless.
    ///
    /// # The line that must not be crossed
    ///
    /// A node delete's guard write must stay a REAL, LOGGED tombstone. RC1's
    /// put-vs-put exemption is sound only because the second committer sees a
    /// non-put and aborts; make that volatile too and the dangling-edge
    /// guarantee is traded for a number.
    ///
    /// Volatile writes are counted separately from `unlogged_count`, which
    /// means "log replay is NOT a complete recovery of this store". Folding
    /// them together would turn a durability alarm into noise.
    pub fn put_volatile(
        &mut self,
        prefix: &KeyPrefix,
        body: &[u8],
        value: StoredValue,
    ) -> Result<(), StoreError> {
        key_view::admit_write(self.store.views(), prefix)?;
        let sealed = Store::check_kind(prefix, &value)?;
        self.store.admit_record(body.len(), value.bytes().len())?;
        let key = Store::logical_key(prefix, body);
        self.buffer(
            key,
            WriteIntent {
                prefix: *prefix,
                body: body.to_vec(),
                value: Some(value),
                sealed,
                volatile: true,
            },
        );
        Ok(())
    }

    /// Buffer a delete (tombstone) until commit. One outside the thread's
    /// key view buffers nothing, and fails the statement through the view.
    pub fn delete(&mut self, prefix: &KeyPrefix, body: &[u8]) {
        if !key_view::admit_delete(self.store.views(), prefix) {
            return;
        }
        let key = Store::logical_key(prefix, body);
        self.buffer(
            key,
            WriteIntent {
                prefix: *prefix,
                body: body.to_vec(),
                value: None,
                sealed: false,
                // A tombstone is NEVER volatile: RC1's exemption is sound only
                // because a delete is durable and visible as a non-put.
                volatile: false,
            },
        );
    }

    /// Validate and publish. Returns the commit ts on success, or
    /// [`StoreError::Conflict`] when a write-set key was committed by another
    /// transaction after this one's snapshot, or a read-set key after the
    /// version the read stands on, changing what the read demanded
    /// ([`Transaction::note_read_at`]) — in which case NOTHING is published
    /// and the caller retries from a fresh [`Store::begin`].
    ///
    /// The WAL rule holds per write exactly as in [`Store::put`] (log then
    /// publish), and the whole write-set shares ONE commit ts, so a reader sees
    /// either all of the transaction or none of it.
    pub fn commit(self) -> Result<u64, StoreError> {
        self.commit_reporting().map_err(|(e, _)| e)
    }

    /// As [`Transaction::commit`], but a conflict also reports WHAT
    /// conflicted (see [`ConflictInfo`]) — the success path is unchanged and
    /// pays nothing for the reporting.
    pub fn commit_reporting(self) -> Result<u64, (StoreError, Option<ConflictInfo>)> {
        self.commit_reporting_noting(|_| {})
    }

    /// TEST THE PREDICATES OF A TRANSACTION OLDER THAN THE COMMIT WINDOW BEFORE
    /// ITS COMMIT BEGINS (ledger L-2773): a walk of the store
    /// (`Store::changed_against`), which can take seconds, made while the layer
    /// above has told nobody yet that it commits. What is committed as it walks
    /// is the commit's own to test, from the window. A store this is never
    /// called on is tested the same: the commit makes the walk itself.
    ///
    /// One a window reaches is asked no more than that, by a look that takes no
    /// latch. Refused as a commit is, and then it is not to be committed.
    pub fn walk_ahead(&mut self) -> Result<(), (StoreError, Option<ConflictInfo>)> {
        if self.change_guard.is_none() || self.writes.is_empty() || self.store.window_may_reach(self.tested_to) {
            return Ok(());
        }
        let Some(guard) = self.change_guard.clone() else {
            return Ok(());
        };
        // The last round is left to the commit, for what comes meanwhile.
        while self.rounds + 1 < PRECISION_ROUNDS_MAX && !self.store.window_may_reach(self.tested_to) {
            // Taken as a commit takes it: under the latch, once every stamp
            // allocated has published. A stamp taken any other way may be
            // above a row that is still on its way to the tail.
            let up_to = {
                let _latch = self.store.log_mut();
                self.store.wait_for_allocated_to_publish();
                self.store.now_ts()
            };
            if up_to == self.tested_to {
                break;
            }
            self.rounds += 1;
            let hold = 2 * self.rounds as usize;
            guard.in_hold(hold - 1);
            Self::walk(&self.store, guard.as_ref(), self.held_from, self.tested_to, &self.writes, &mut self.walked)?;
            self.tested_to = up_to;
            guard.in_hold(hold);
            for (_, _, filter) in &self.read_ranges_where {
                filter.in_hold(hold);
            }
            self.compare_ahead(guard.as_ref())?;
        }
        Ok(())
    }

    /// Compare what this transaction read with the newest version of it, for
    /// each key that has moved, before the commit latch (ledger L-2774): after
    /// the walk, whose seconds are when most of it moved. Under the latch only
    /// what has moved since is left. Refused here for what would refuse there.
    ///
    /// NOTHING RESTS ON A LOOK MADE HERE. The latch looks at every key again and
    /// takes a comparison only for the very version it was made with. A key a
    /// seal hid from this look is compared there. No latch is held.
    fn compare_ahead(&mut self, guard: &dyn ChangeGuard) -> Result<(), (StoreError, Option<ConflictInfo>)> {
        let store = &self.store;
        let _probes = ProbeFlush;
        let mut sealed = store.sealed();
        for (i, (key, read)) in self.reads.iter().enumerate() {
            if i.is_multiple_of(WALK_LOOK_KEYS) {
                guard.walks_on().map_err(|e| (e, None))?;
                sealed = store.sealed();
            }
            let newest = current_commit_ts(&store.inner.tail, &sealed, key, read.at).filter(|(ts, _)| *ts > read.at);
            let Some((ts, is_put)) = newest else {
                continue;
            };
            // One still on its way to its readers would be compared without
            // being seen.
            let known = self.compared.get(key).is_some_and(|c| (c.newest, c.from) == (ts, read.at));
            if known || ts > store.now_ts() {
                continue;
            }
            let changed = if read.may_stand(is_put) {
                counted!("store.a read's version was compared with the newest before the latch");
                read.changed(guard, store, key)
            } else {
                ReadDemand::WHOLE
            };
            if read.demand.meets(changed) {
                let (e, mut info) = Self::refused_ahead(&self.writes, vec![key.clone()]);
                if let Some(info) = info.as_mut() {
                    (info.read_at, info.moved_at) = (Some(read.at), Some(ts));
                }
                return Err((e, info));
            }
            let from = read.at;
            if self.compared.insert(key.clone(), Compared { newest: ts, from, changed }).is_none() {
                self.held = self.held.saturating_add(key.len() as u64 + TXN_ENTRY_BYTES + COMPARED_BYTES);
            }
        }
        Ok(())
    }

    /// One walk of the store for a commit's predicates, refused for what it
    /// finds. No latch is held.
    fn walk(
        store: &Store,
        guard: &dyn ChangeGuard,
        snapshot_ts: u64,
        tested_to: u64,
        writes: &BTreeMap<LogicalKey, WriteIntent>,
        walked: &mut bool,
    ) -> Result<(), (StoreError, Option<ConflictInfo>)> {
        counted!("store.a commit older than the window walked the store for what was changed since");
        sometimes!("store.a commit older than the window walked the store", true);
        if !std::mem::replace(walked, true) {
            COMMITS_THAT_WALKED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        match store.changed_against(guard, snapshot_ts, tested_to, writes) {
            Ok(None) => Ok(()),
            Ok(Some(key)) => {
                counted!("store.txn phantom conflicts");
                PHANTOM_CONFLICTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                sometimes!("store.a predicate matched a row committed after the snapshot", true);
                Err(Self::refused_ahead(writes, vec![key]))
            }
            Err(StoreError::Conflict) => Err(Self::refused_ahead(writes, Vec::new())),
            Err(e) => Err((e, None)),
        }
    }

    /// A commit refused before the latch, as a conflict.
    fn refused_ahead(
        writes: &BTreeMap<LogicalKey, WriteIntent>,
        conflicting: Vec<LogicalKey>,
    ) -> (StoreError, Option<ConflictInfo>) {
        counted!("store.txn conflicts");
        TXN_CONFLICTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let info = ConflictInfo {
            conflicting,
            write_set: writes.keys().cloned().collect(),
            read_at: None,
            moved_at: None,
        };
        (StoreError::Conflict, Some(info))
    }

    /// As [`Transaction::commit_reporting`], telling `allocated` the commit
    /// timestamp before any reader can see the write-set: once the commit is
    /// validated and durable, so nothing can refuse it any more, and before
    /// the first of its versions is in the tail — see [`Store::put_noting`]
    /// for why its return is too late. A transaction that wrote nothing
    /// commits at its snapshot, allocates nothing, and tells it nothing.
    pub fn commit_reporting_noting(
        self,
        allocated: impl FnOnce(u64),
    ) -> Result<u64, (StoreError, Option<ConflictInfo>)> {
        let Transaction {
            store,
            snapshot_ts,
            _pin,
            reads,
            write_tags,
            read_versions: _,
            writes,
            exempt_put_put,
            change_guard,
            read_ranges,
            read_ranges_where,
            held: _,
            journal: _,
            serial: _,
            held_from,
            mut tested_to,
            mut rounds,
            mut walked,
            compared,
        } = self;
        if !writes.is_empty() {
            store.refuse_if_view().map_err(|e| (e, None))?;
        }
        if writes.is_empty() {
            // A transaction that wrote nothing commits without validating,
            // and NEVER aborts: validation exists to protect a write from a
            // stale read, and with nothing written there is nothing to
            // protect. Its reads through this transaction saw one consistent
            // instant of the store, its snapshot. A graph statement's counts
            // and indexes are not read through it: they are read committed
            // (`Graph::visible_point`, in engram-graph), so a statement that
            // runs beside a commit can see part of it, unless the statement
            // reads at an explicit transaction's snapshot (one that has
            // written nothing: `SnapshotAt`). This is what lets every read
            // record itself for free.
            counted!("store.txn readonly commits");
            return Ok(snapshot_ts);
        }
        // Payloads and their digests are built OUTSIDE the latch: the hash
        // over every record's bytes is the bulk of the commit's work.
        // A VOLATILE write is skipped here, which is where its whole saving
        // lives: no `log_payload` concatenation and no BLAKE3 over it. It still
        // validates (it is in `writes`) and it still publishes to the tail
        // below — only the durable record is elided.
        let mut prepared: Vec<(&LogicalKey, &WriteIntent, Vec<u8>, [u8; 32])> =
            Vec::with_capacity(writes.len());
        for (key, w) in writes.iter().filter(|(_, w)| !w.volatile) {
            let payload = match w.value.as_ref() {
                Some(v) => match store.logged_payload(&w.prefix, key, &w.body, v) {
                    Ok(p) => p,
                    Err(e) => return Err((e, None)),
                },
                None => Store::log_payload(&w.body, None, false),
            };
            let digest = engram_log::payload_digest(&payload);
            prepared.push((key, w, payload, digest));
        }
        // The commit critical section is the LOG latch — the allocation
        // latch — so no other commit and no autocommit write can allocate a
        // stamp between this validation and this publish.
        //
        // ROUNDS BEFORE THE LATCH (ledger L-2770). A commit beside more node
        // records than one hold of the latch may test lets go of it and tests
        // them there. A row is tested as the store holds it then: one changed
        // again after `up_to` is among the next hold's, whatever its test
        // found, and so is every row committed since. So the rows left for
        // the latch are the ones no round has seen as they stand, and none is
        // between the two. A commit under the bound takes the latch once and
        // makes no round.
        //
        // One whose transaction the commit window does not reach walks the
        // store in a round instead (ledger L-2773), where
        // [`Transaction::walk_ahead`] has not already, or more was committed
        // since than the window keeps. None is committed untested: past the
        // last round it is refused.
        let mut tested_ahead = false;
        let (mut lg, gathered) = loop {
            let lg = store.log_mut();
            // A write that allocated BEFORE this latch was taken may not have
            // reached its shard yet; validating against a tail that is missing
            // it would miss the conflict. Allocation is closed while the latch
            // is held, so waiting for the visible clock to catch the allocation
            // clock drains in microseconds — and cannot wait for ever, because
            // every allocated stamp is published on every path out of its
            // writer.
            store.wait_for_allocated_to_publish();
            let (moves, up_to) = match Self::validate(
                &store,
                &lg,
                snapshot_ts,
                held_from,
                tested_to,
                &reads,
                &compared,
                &writes,
                &exempt_put_put,
                &change_guard,
                &read_ranges,
                &read_ranges_where,
            )? {
                Validated::Stands { gathered } => break (lg, gathered),
                Validated::TestFirst { moves, up_to } => (Some(moves), up_to),
                Validated::WalkFirst { up_to } => (None, up_to),
            };
            drop(lg);
            if rounds == PRECISION_ROUNDS_MAX {
                counted!("store.a commit was refused: more was committed in each round than the latch may test");
                PRECISION_REFUSED_AFTER_ROUNDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Err(Self::refused_ahead(&writes, Vec::new()));
            }
            if moves.is_some() && !std::mem::replace(&mut tested_ahead, true) {
                PRECISION_TESTED_BEFORE_THE_LATCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            rounds += 1;
            // The latch's first hold was 0; a round and the hold after it.
            let hold = 2 * rounds as usize;
            if let Some(guard) = change_guard.as_ref() {
                guard.in_hold(hold - 1);
                if moves.is_none() {
                    Self::walk(&store, guard.as_ref(), held_from, tested_to, &writes, &mut walked)?;
                }
                for (key, moves) in moves.iter().flatten() {
                    let (ts, is_put) = moves.newest;
                    if ts <= tested_to || !guard.examines(key, is_put) || writes.contains_key(key) {
                        continue;
                    }
                    if guard.conflicts_changed(&store, key, is_put, moves.changed_after(held_from)) {
                        counted!("store.txn phantom conflicts");
                        PHANTOM_CONFLICTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        sometimes!("store.a predicate matched a row committed after the snapshot", true);
                        return Err(Self::refused_ahead(&writes, vec![key.clone()]));
                    }
                }
            }
            tested_to = up_to;
            if let Some(guard) = change_guard.as_ref() {
                guard.in_hold(hold);
            }
            for (_, _, filter) in &read_ranges_where {
                filter.in_hold(hold);
            }
        };
        // ── LOG ──────────────────────────────────────────────────────────
        // One commit ts for the entire write-set: the atomic visibility point.
        let slot = CommitSlot {
            store: &store,
            ts: store.bump_ts(),
        };
        let ts = slot.ts;
        // Record the WHOLE write-set in the window, volatile writes included:
        // they publish to the tail and `current_commit_ts` sees them, so the
        // window must too or the two validators disagree.
        // Each with what it changed of its key, where the writer said
        // (`Transaction::tag_write`), and whole where it did not (ledger
        // L-2522).
        for (key, w) in writes.iter() {
            let tag = write_tags.get(key).copied().filter(|t| *t != ReadDemand::NOTHING).unwrap_or(ReadDemand::WHOLE);
            lg.note_commit(ts, key.clone(), w.value.is_some(), tag);
        }
        // Every record but the last says more of this commit follow it, so a
        // crash between two appends cannot leave a prefix that recovery
        // would replay as the whole commit (see `engram_log::complete_prefix`).
        let records = prepared.len();
        for (i, (_, w, payload, digest)) in prepared.into_iter().enumerate() {
            let op = if w.value.is_some() {
                Op::Put
            } else {
                Op::Delete
            };
            crash_point("store.before_log_append");
            lg.log.append_prehashed(
                RoutingHeader {
                    realm: w.prefix.realm,
                    namespace: w.prefix.namespace,
                    kind: w.prefix.kind,
                    partition: w.prefix.partition,
                    op,
                    commit_ts: ts,
                    continues: i + 1 < records,
                },
                payload,
                &digest,
            );
            if i + 1 < records {
                // A kill here leaves a prefix of the commit in the log —
                // what `engram_log::complete_prefix` exists to drop.
                crash_point("store.between_a_commits_records");
            }
        }
        // ── DURABILITY POINT ─────────────────────────────────────────────
        //
        // ONE fsync for the whole write-set, after every record is appended:
        // group commit by construction. It was once missing entirely — a
        // multi-write transaction could be acknowledged, be visible, and be
        // lost on power failure — and it now sits BEFORE the publish, so a
        // failed fsync has nothing to unwind: the write-set never reached
        // the tail, and a caller that handles the error sees no trace of it.
        // (The log may carry the records; a later recovery replaying them is
        // the WAL rule's superset, the same as a crash between log and
        // publish.) A no-op for the default in-memory log; an `fsync` for a
        // WAL-backed store, or a mark the adapter pays off under group commit.
        if let Err(e) = lg.own_sync() {
            counted!("store.txn durability failures");
            return Err((StoreError::Durability(e.to_string()), None));
        }
        drop(lg);

        // ── PUBLISH ──────────────────────────────────────────────────────
        // Outside the log latch: one shard latch per write, and the visible
        // clock advances past `ts` only when `slot` drops, after the last of
        // them — so a reader sees the whole write-set or none of it.
        crash_point("store.between_log_and_publish");
        allocated(ts);
        for (key, w) in writes {
            store.inner.tail.push(
                key,
                Version {
                    commit_ts: ts,
                    value: w.value.as_ref().map(|v| v.bytes().into()),
                    sealed: w.sealed,
                    at_rest: false,
                },
            );
        }
        store.tail_added();
        slot.finish();
        drop(gathered);
        counted!("store.txn commits");
        Ok(ts)
    }

    /// Validate a commit under the latch `lg`, held by the caller, with every
    /// stamp allocated before it published: refused, or whether it stands.
    /// What the predicates' guard examines and was last changed at or before
    /// `tested_to` was tested before the latch.
    #[allow(clippy::too_many_arguments)]
    fn validate(
        store: &Store,
        lg: &LogState,
        snapshot_ts: u64,
        held_from: u64,
        tested_to: u64,
        reads: &BTreeMap<LogicalKey, ReadEntry>,
        compared: &BTreeMap<LogicalKey, Compared>,
        writes: &BTreeMap<LogicalKey, WriteIntent>,
        exempt_put_put: &Option<ExemptPutPut>,
        change_guard: &Option<std::sync::Arc<dyn ChangeGuard>>,
        read_ranges: &BTreeMap<LogicalKey, u64>,
        read_ranges_where: &[(LogicalKey, u64, std::sync::Arc<dyn RangeFilter>)],
    ) -> Result<Validated, (StoreError, Option<ConflictInfo>)> {
        let sealed = store.sealed();

        // ── VALIDATE ─────────────────────────────────────────────────────
        // Every key we WROTE must not have moved since our snapshot, and
        // every key we READ not since the version the read stands on, in
        // what the read demanded of it (ledger L-2522).
        // Validating the read-set too — not only the writes — is what lifts
        // this above bare snapshot isolation toward serializability: a stale
        // READ that fed a decision aborts rather than commits.
        // ── The COMMIT WINDOW, when it reaches back to our snapshot ──────
        //
        // Validation asks one question per key: did anyone commit to it after
        // my snapshot? It answered with a point lookup per key, under this
        // latch, making commit O(read set) at the one serialisation point that
        // cannot be parallelised.
        //
        // Every write allocates its ts under this same latch, so the window is
        // ts-monotone and complete. Iterating the suffix above `held_from`
        // and keeping the LAST entry per key gives exactly what the point loop
        // would find — the newest committed version — because every older one
        // has a lower ts and is overwritten in the map.
        //
        // The window is bounded, so a transaction older than `window_low`
        // cannot be answered from it and falls back. That is also the case
        // where the point loop is the better answer: a long-running
        // transaction's window would be enormous.
        let window_view: Option<BTreeMap<LogicalKey, KeyMoves>> = if store
            .inner
            .commit_window
            .load(std::sync::atomic::Ordering::Relaxed)
            && lg.reaches(held_from)
        {
            // THE SUFFIX, by binary search — not a scan of the whole ring.
            //
            // The window is ts-MONOTONE by construction: every entry is
            // appended by `note_commit` with the log latch held, at the
            // moment the ts is allocated, and `bump_ts` has no other caller.
            // So the entries at or below `held_from` form a prefix, and
            // the ones this validator wants are exactly the suffix after it.
            //
            // The first cut iterated the ENTIRE deque and filtered — up to
            // `COMMIT_WINDOW_CAP` (65,536) entries, roughly 2.6 MB touched
            // per commit, INSIDE the one latch that cannot be parallelised,
            // to build a map from the handful of entries a short statement
            // actually needs. The prose describing this path said "suffix"
            // (see the comment above and docs/write-path-phase0.md); the
            // code said `.iter()`. This makes them agree.
            //
            // Equal-ts runs — a multi-key transaction commits every write at
            // one ts — are excluded by `<=`, exactly as the `>` filter
            // excluded them, so the map is IDENTICAL and not merely
            // equivalent.
            //
            // EVERY ENTRY OF A KEY IS KEPT, with its tag, not only the last
            // (ledger L-2522): a read stands on a version that may be later
            // than the snapshot, and is refused only by what was committed
            // after that version, all of it together. The newest entry is
            // what the point loop would find, as before.
            let mut m: BTreeMap<LogicalKey, KeyMoves> = BTreeMap::new();
            let start = if store
                .inner
                .window_suffix_scan
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                lg.window.partition_point(|e| e.ts <= held_from)
            } else {
                0
            };
            for e in lg.window.range(start..) {
                debug_assert!(
                    e.ts > held_from || start == 0,
                    "the suffix must start above where the holds begin"
                );
                if e.ts > held_from {
                    match m.get_mut(&e.key) {
                        Some(moves) => moves.add(e.ts, e.is_put, e.tag),
                        None => {
                            m.insert(e.key.clone(), KeyMoves::new(e.ts, e.is_put, e.tag));
                        }
                    }
                }
            }
            WINDOW_ENTRIES_SCANNED.fetch_add(
                (lg.window.len() - start) as u64,
                std::sync::atomic::Ordering::Relaxed,
            );
            counted!("store.validate answered from the commit window");
            VALIDATE_FROM_WINDOW.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(m)
        } else {
            counted!("store.validate fell back to the point loop");
            VALIDATE_FELL_BACK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            sometimes!("store.commit window did not reach the snapshot", true);
            None
        };

        if window_view.is_none() {
            // The fallback's BILL, not its frequency: one point lookup across
            // the sealed segments per key below.
            let keys = (reads.len() + writes.len()) as u64;
            VALIDATE_FALLBACK_KEYS.fetch_add(keys, std::sync::atomic::Ordering::Relaxed);
            VALIDATE_FALLBACK_KEYS_MAX.fetch_max(keys, std::sync::atomic::Ordering::Relaxed);
        }
        // What the fallback's reads count of the segments they ask goes to
        // the totals as validation is done (the format probe counter,
        // `Probe`).
        let _probes = ProbeFlush;
        // ── READS: from the version each stands on, by what it demanded ──
        //
        // A read is refused only by a commit to its key AFTER the version it
        // read (ledger L-2522), not after the snapshot: a read of the newest
        // committed state stands on a version the snapshot may not hold, and
        // at the commit point every value read is still the newest committed,
        // which is backward validation's condition. Rows NOT read are the
        // ranges' and the predicates' below, as they were.
        //
        // And only where what was committed after it, every tag of the key
        // since that version together, meets what the read demanded. The
        // point loop has no tags: the guard compares the version the read
        // stands on with the newest ([`ChangeGuard::changed_since`], ledger
        // L-2774). The NET change decides as well as every change together: a
        // value set and set back is the value that was read, still the newest at
        // the commit. Most of it was compared before the latch
        // (`Transaction::compare_ahead`); what has moved since is compared here,
        // within the one budget the point reads below share. Past it a key that
        // moved has moved whole, and refuses.
        let latch = LatchReads::new(store.inner.latch_clock.get(), store.range_delete_point_reads_cap());
        let changed_after = |key: &LogicalKey, read: &ReadEntry, ts: u64, is_put: bool| {
            let Some(guard) = change_guard.as_ref().filter(|_| read.may_stand(is_put)) else {
                return ReadDemand::WHOLE;
            };
            if let Some(c) = compared.get(key).filter(|c| c.newest == ts && c.from == read.at) {
                counted!("store.validate took a comparison made before the latch");
                return c.changed;
            }
            let changed = latch.comparing(|| {
                counted!("store.validate compared a read's version with the newest");
                read.changed(guard.as_ref(), store, key)
            });
            changed.unwrap_or_else(|| {
                counted!("store.a read was refused: the comparisons ran out of the latch's budget");
                READS_REFUSED_PAST_THE_LATCH_BUDGET.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                ReadDemand::WHOLE
            })
        };
        for (key, read) in reads.iter() {
            let moved: Option<(u64, ReadDemand)> = match &window_view {
                Some(m) => m
                    .get(key)
                    .filter(|moves| moves.newest.0 > read.at)
                    .map(|moves| (moves.newest.0, moves.changed_after(read.at))),
                None => current_commit_ts(&store.inner.tail, &sealed, key, read.at)
                    .filter(|(ts, _)| *ts > read.at)
                    .map(|(ts, is_put)| (ts, changed_after(key, read, ts, is_put))),
            };
            let Some((ts, changed)) = moved else {
                // Whole-record validation from the snapshot would have
                // refused a key committed to after it, which the read stands
                // past.
                let since_the_snapshot =
                    |m: &BTreeMap<LogicalKey, KeyMoves>| m.get(key).is_some_and(|moves| moves.newest.0 > snapshot_ts);
                if read.at > snapshot_ts && window_view.as_ref().is_some_and(since_the_snapshot) {
                    counted!("store.a read admitted: nothing was committed to it after the version it read");
                    READS_ADMITTED_BY_PRECISION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                continue;
            };
            if !read.demand.meets(changed) {
                counted!("store.a read admitted: the commit after it changed nothing it read");
                READS_ADMITTED_BY_PRECISION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                continue;
            }
            if !read.demand.is_whole() {
                counted!("store.a read refused by what it read");
            }
            counted!("store.txn conflicts");
            TXN_CONFLICTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let info = ConflictInfo {
                conflicting: vec![key.clone()],
                write_set: writes.keys().cloned().collect(),
                read_at: Some(read.at),
                moved_at: Some(ts),
            };
            return Err((StoreError::Conflict, Some(info)));
        }
        // ── WRITES: from the snapshot, whole ─────────────────────────────
        for key in writes.keys() {
            let found = match &window_view {
                Some(m) => m.get(key).map(|moves| moves.newest),
                None => current_commit_ts(&store.inner.tail, &sealed, key, snapshot_ts),
            };
            if let Some((ts, committed_is_put)) = found {
                if ts > snapshot_ts {
                    // ── THE PUT-VS-PUT EXEMPTION (RC1 / O3) ──────────────
                    //
                    // A key class may declare that two PUTs to it do not
                    // conflict with each other, while anything involving a
                    // DELETE still does. The graph declares exactly one such
                    // class: the adjacency GUARD row, whose whole purpose is
                    // to make a relationship write and a node delete a
                    // write-write conflict in either commit order. Two
                    // relationship writes touching one node both PUT that
                    // guard and so abort each other — measured as ~48% of the
                    // re-runs on the `rel-hub` shape (O0's counter), and
                    // semantically nothing: both creates are valid.
                    //
                    // SOUNDNESS. The exemption applies only when the
                    // committed version is a put AND our own intent is a put.
                    // A node delete writes a TOMBSTONE, so whichever side
                    // commits second sees a value that fails one of the two
                    // tests and aborts — in either order, which is the
                    // property the guard exists for. It is never applied to a
                    // READ-set key: a read that moved is stale whatever wrote
                    // it, and a guard's content is never read.
                    let ours_is_put = writes.get(key).is_some_and(|w| w.value.is_some());
                    let exempt = committed_is_put
                        && ours_is_put
                        && !reads.contains_key(key)
                        && exempt_put_put.as_ref().is_some_and(|p| p(key));
                    if exempt {
                        counted!("store.txn put-vs-put conflict exempted");
                        PUT_PUT_EXEMPTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        continue;
                    }
                    counted!("store.txn conflicts");
                    TXN_CONFLICTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let info = ConflictInfo {
                        conflicting: vec![key.clone()],
                        write_set: writes.keys().cloned().collect(),
                        read_at: None,
                        moved_at: Some(ts),
                    };
                    return Err((StoreError::Conflict, Some(info)));
                }
            }
        }

        // RANGE READS
        //
        // The loop above answered for every key we read or wrote. A range
        // read as it stood (`Transaction::note_read_range`) is also the rows
        // that were NOT there, which no key of ours names: another's put
        // under it, committed after our snapshot and still its key's newest
        // version, is a row our read would have answered. The window holds
        // the newest entry of every key committed since the snapshot, so
        // there a range is one lookup; without the window it is walked where
        // `current_commit_ts` looks, in the tail and the segments sealed
        // since. Never skipped: this is what refuses the second of two MERGEs
        // of one relationship, and a refusal that lapsed under load would be
        // a duplicate.
        //
        // And another's DELETE under it (ledger L-2522), standing as its
        // key's newest version, where the read could have seen the row: the
        // key's version at the range's read point is a row, or a delete
        // committed after our snapshot (the row was there after it, and the
        // read may have met it before it went). One point read of the key at
        // the point. A row made and deleted again wholly after the point
        // refuses nothing. The point is held at the clock now, which every
        // read of ours came before; where the store no longer holds history
        // that far back, the delete refuses rather than guess.
        //
        // Each such read is made under the commit latch, and a node's
        // DETACH DELETE deletes every row of its relationships: once the
        // reads have taken `RANGE_DELETE_LATCH_BUDGET_NS`, by the clock the
        // store was given (`LatchClock`), read at the first and every
        // `RANGE_DELETE_CLOCK_EVERY` after it, or past
        // `RANGE_DELETE_POINT_READS_CAP` reads in one validation, the commit
        // refuses rather than read further. A store given no clock reads
        // none, and the cap alone holds the reads. What the comparisons above
        // took of either is gone from it (`LatchReads`).
        let now = store.now_ts();
        let floor = store.view_floor();
        // WHERE THE HOLDS BEGIN BELOW THE SNAPSHOT nothing pins the history between
        // the two: the snapshot's pin stands above it. A put made there is its key's
        // newest version still, or a newer one is, and a walk finds it. A DELETE made
        // there may be gone with the row it took once a compaction has retired up to
        // it, and a range whose reader still told the row (a count from totals that
        // had not heard of the delete) would stand on it. The window says it where
        // it reaches; where it does not, the commit refuses rather than guess, and
        // its re-run begins at a later mark.
        //
        // NEVER WHERE THE HOLDS BEGIN AT THE SNAPSHOT, however old: its pin keeps
        // the history. The floor is read here, under the commit latch, and after the
        // sealed set the ranges are walked in: a compaction raises it before the set
        // it wrote is in place, so what that set lacks the floor says.
        //
        // A KEY TOLD AND NOT READ ([`Transaction::note_told`]) is held from there too: a
        // row written again keeps its newest version and its stamp, which the loop above
        // met, and one deleted may have left nothing for it to meet.
        let told = || reads.values().any(|read| read.at < snapshot_ts);
        let by_deletes =
            || !read_ranges.is_empty() || read_ranges_where.iter().any(|(_, _, f)| f.refuses_deletes()) || told();
        if window_view.is_none() && held_from < snapshot_ts.min(floor) && by_deletes() {
            counted!("store.a range read was refused: a delete from before its snapshot may have been retired");
            counted!("store.txn conflicts");
            TXN_CONFLICTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let info = ConflictInfo {
                conflicting: Vec::new(),
                write_set: writes.keys().cloned().collect(),
                read_at: None,
                moved_at: None,
            };
            return Err((StoreError::Conflict, Some(info)));
        }
        let saw_deleted = |k: &LogicalKey, point: u64| -> bool {
            let point = point.min(now);
            if point < floor {
                counted!("store.a range read was refused: the history at its read point was retired");
                return true;
            }
            match latch.one_more_deleted() {
                Ok(()) => {}
                Err(Spent::ByTheCount) => {
                    counted!("store.a range read was refused: its deletes passed the point reads one commit makes");
                    RANGE_READS_REFUSED_PAST_THE_POINT_READ_CAP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return true;
                }
                Err(Spent::ByTheClock) => {
                    counted!("store.a range read was refused: its deletes' point reads ran out of the latch's budget of time");
                    RANGE_READS_REFUSED_PAST_THE_LATCH_BUDGET.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return true;
                }
            }
            counted!("store.a range read's deleted row was read at its read point");
            let saw = version_at(&store.inner.tail, &sealed, k, point).is_some_and(|(ts, is_put)| is_put || ts > held_from);
            if saw {
                counted!("store.a range read was refused by a delete of a row it read");
            }
            saw
        };
        for (lo, point) in read_ranges.iter() {
            let point = *point;
            let moved: Option<LogicalKey> = match &window_view {
                Some(m) => m
                    .range::<[u8], _>((std::ops::Bound::Included(lo.as_slice()), std::ops::Bound::<&[u8]>::Unbounded))
                    .take_while(|(k, _)| k.starts_with(lo))
                    .find(|(k, moves)| !writes.contains_key(*k) && (moves.newest.1 || saw_deleted(k, point)))
                    .map(|(k, _)| k.clone()),
                None => put_in_range_since(
                    &store.inner.tail,
                    &sealed,
                    lo,
                    held_from,
                    writes,
                    &mut |_| true,
                    &mut |k| saw_deleted(k, point),
                ),
            };
            if let Some(key) = moved {
                counted!("store.txn conflicts on a range read");
                counted!("store.txn conflicts");
                TXN_CONFLICTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let info = ConflictInfo {
                    conflicting: vec![key],
                    write_set: writes.keys().cloned().collect(),
                    read_at: None,
                    moved_at: None,
                };
                return Err((StoreError::Conflict, Some(info)));
            }
        }

        // FILTERED RANGE READS (ledger L-2256): as above, but another's put
        // or delete under the range refuses only where the range's filter
        // admits its row, a relationship to an end the MERGE that read the
        // range would have matched; and a delete only where the filter says
        // its reader left the deletes to the range (`RangeFilter::
        // refuses_deletes`). Never skipped, as a plain range is not.
        for (lo, point, filter) in read_ranges_where.iter() {
            let point = *point;
            let deletes = filter.refuses_deletes();
            let mut admits = |k: &LogicalKey| {
                counted!("store.validate asked a filtered range read of a row");
                filter.admits(store, k)
            };
            let moved: Option<LogicalKey> = match &window_view {
                Some(m) => m
                    .range::<[u8], _>((std::ops::Bound::Included(lo.as_slice()), std::ops::Bound::<&[u8]>::Unbounded))
                    .take_while(|(k, _)| k.starts_with(lo))
                    .find(|(k, moves)| {
                        !writes.contains_key(*k) && admits(k) && (moves.newest.1 || (deletes && saw_deleted(k, point)))
                    })
                    .map(|(k, _)| k.clone()),
                None => put_in_range_since(
                    &store.inner.tail,
                    &sealed,
                    lo,
                    held_from,
                    writes,
                    &mut admits,
                    &mut |k| deletes && saw_deleted(k, point),
                ),
            };
            if let Some(key) = moved {
                counted!("store.txn conflicts on a filtered range read");
                counted!("store.txn conflicts");
                TXN_CONFLICTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let info = ConflictInfo {
                    conflicting: vec![key],
                    write_set: writes.keys().cloned().collect(),
                    read_at: None,
                    moved_at: None,
                };
                return Err((StoreError::Conflict, Some(info)));
            }
        }

        // ── PRECISION LOCKING (§7) ───────────────────────────────────────
        //
        // The read-set loop above has passed: nothing we MATERIALISED moved.
        // That is silent about a PHANTOM — a row committed after our snapshot
        // that our MATCH would have returned had it existed. We never read it,
        // so it never entered the read set, so nothing above can see it.
        //
        // So ask the other question: of the rows that CHANGED since our
        // snapshot, does any satisfy a predicate this transaction depended on?
        // That is O(delta × predicates) and independent of how much was read —
        // the last O(read set) term in the commit path, and a guarantee upgrade
        // rather than an optimisation.
        //
        // THE DELTA IS `window_view`. §6's ring was built for the read-set loop
        // and is literally the first half of this validator; nothing new is
        // gathered, and the latch is held no longer than the guard's own tests.
        //
        // WITHOUT the window there is no delta to iterate: the point loop
        // answers per key and cannot enumerate what changed. The commit is
        // told to walk the store for it, with the latch let go of (ledger
        // L-2773), unless nothing has been committed since what is tested.
        if let Some(guard) = change_guard.as_ref() {
            // A window that no longer reaches the snapshot may still reach
            // what the rounds before the latch tested up to: then what came
            // after them is all there is left to test.
            let since_the_rounds = (window_view.is_none()
                && tested_to > held_from
                && store.inner.commit_window.load(std::sync::atomic::Ordering::Relaxed)
                && lg.reaches(tested_to))
                .then(|| lg.moves_after(tested_to));
            match window_view.as_ref().or(since_the_rounds.as_ref()) {
                // BOUNDED, and the bound is not decoration. The window holds up
                // to `COMMIT_WINDOW_CAP` entries, so a long-running transaction's
                // delta can be tens of thousands of keys — and each one the
                // guard accepts costs a store read and a record decode UNDER
                // THIS LATCH. Unbounded, that is a convoy at the one
                // serialisation point this whole programme exists to clear, and
                // it would arrive as a latency collapse rather than a wrong
                // answer, which is the harder kind to attribute.
                //
                // Past the cap the rows are handed back, to be tested with
                // the latch let go of, and the commit validated again with
                // what was committed meanwhile (ledger L-2770). The pass was
                // skipped there, and a load of five thousand nodes left every
                // predicate beside it untested.
                //
                // What the cap counts is what the pass would READ: the rows
                // the guard examines, our own writes aside, told from the keys
                // alone (ledger L-2451), and changed since `tested_to`:
                // the snapshot, or the last round's point.
                Some(delta) => {
                    let to_test = |key: &LogicalKey, moves: &KeyMoves| {
                        guard.examines(key, moves.newest.1) && !writes.contains_key(key) && moves.newest.0 > tested_to
                    };
                    let examined = delta.iter().filter(|(key, moves)| to_test(key, moves)).count();
                    PRECISION_DELTA_MAX.fetch_max(examined as u64, std::sync::atomic::Ordering::Relaxed);
                    if examined > PRECISION_MAX_DELTA {
                        counted!("store.precision locking tested a delta over the cap before the latch");
                        sometimes!("store.precision locking tested an oversized delta before the latch", true);
                        // Every stamp allocated has published, and none can
                        // be allocated while this latch is held.
                        let up_to = store.now_ts();
                        let moves = window_view.or(since_the_rounds).unwrap_or_default();
                        return Ok(Validated::TestFirst { moves, up_to });
                    } else {
                        for (key, moves) in delta.iter() {
                            // Our own writes are not phantoms to us: a
                            // transaction that CREATEs a matching row must not
                            // abort on the row it just wrote.
                            if writes.contains_key(key) || moves.newest.0 <= tested_to {
                                continue;
                            }
                            // With what every commit to it since our
                            // snapshot changed of it (ledger L-2522).
                            if guard.conflicts_changed(store, key, moves.newest.1, moves.changed_after(held_from)) {
                                counted!("store.txn phantom conflicts");
                                PHANTOM_CONFLICTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                TXN_CONFLICTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                sometimes!(
                                    "store.a predicate matched a row committed after the snapshot",
                                    true
                                );
                                let info = ConflictInfo {
                                    conflicting: vec![key.clone()],
                                    write_set: writes.keys().cloned().collect(),
                                    read_at: None,
                                    moved_at: Some(moves.newest.0),
                                };
                                return Err((StoreError::Conflict, Some(info)));
                            }
                        }
                        counted!("store.validate ran a predicate over the delta");
                        PRECISION_PASSES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                None if store.now_ts() == tested_to => {}
                None => return Ok(Validated::WalkFirst { up_to: store.now_ts() }),
            }
        }
        Ok(Validated::Stands { gathered: window_view })
    }

    /// TEST-ONLY canary primitive: commit validating ONLY the WRITE-set, dropping
    /// the read-set check — i.e. snapshot isolation, NOT serializability. This is
    /// the deliberately-weakened path the serializability gate proves the real
    /// [`Transaction::commit`] is stronger than: under it, WRITE SKEW (two txns
    /// each reading a shared invariant, then writing DISJOINT keys) commits and
    /// breaks the invariant, where the read-validated commit aborts one of them.
    #[cfg(test)]
    fn commit_snapshot_isolation(mut self) -> Result<u64, StoreError> {
        self.reads.clear();
        self.read_ranges.clear();
        self.read_ranges_where.clear();
        self.commit()
    }
}

#[cfg(test)]
mod range_reads {
    //! A RANGE READ AS IT STOOD (ledger L-2243): a transaction that read a
    //! range, the rows that were not there with the ones that were, is
    //! refused at its commit where another's put under the range was
    //! committed after its snapshot and stands. Held on each way a commit's
    //! validation is reached: from the commit window, from the tail where the
    //! window is off, and from a segment the tail was sealed into since the
    //! snapshot. The three must answer alike.

    use super::*;
    use engram_key::{Kind, Namespace, Partition, Realm};

    fn pfx() -> KeyPrefix {
        KeyPrefix {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: Kind::KV,
            partition: Partition(1),
        }
    }

    /// The same bodies in another partition: beside the range, not under it.
    fn beside() -> KeyPrefix {
        KeyPrefix {
            partition: Partition(2),
            ..pfx()
        }
    }

    const RANGE: &[u8] = b"pair:a:";
    /// A write outside the range: what makes the reader a transaction that
    /// validates.
    const ELSEWHERE: &[&[u8]] = &[b"elsewhere"];
    const NOTHING: &[&[u8]] = &[];
    const MINE: &[&[u8]] = &[b"pair:a:mine"];

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Arm {
        Window,
        Tail,
        Sealed,
    }

    const ARMS: [Arm; 3] = [Arm::Window, Arm::Tail, Arm::Sealed];

    fn row(store: &Store, key: &[u8]) {
        store.put(&pfx(), key, StoredValue::Plain(vec![1])).expect("put");
    }

    /// A store on `arm` with one row under the range, and a transaction that
    /// read the range as it stood and writes `own`. On the sealed arm the
    /// row is in a segment sealed before the snapshot, which a walk stops
    /// short of.
    fn reader(arm: Arm, own: &[&[u8]]) -> (Store, Transaction) {
        let store = Store::new();
        store.set_commit_window_validation(arm == Arm::Window);
        row(&store, b"pair:a:old");
        if arm == Arm::Sealed {
            store.seal().expect("a tail to seal");
        }
        let mut t = store.begin();
        t.note_read_range(&pfx(), RANGE);
        for k in own {
            t.put(&pfx(), k, StoredValue::Plain(vec![2])).expect("put");
        }
        (store, t)
    }

    /// The reader's commit after `between`, which on the sealed arm is in a
    /// segment by then.
    fn commit_after(arm: Arm, own: &[&[u8]], between: impl FnOnce(&Store)) -> Result<u64, StoreError> {
        let (store, t) = reader(arm, own);
        between(&store);
        if arm == Arm::Sealed {
            let _ = store.seal();
        }
        t.commit()
    }

    #[test]
    fn anothers_put_under_the_range_refuses_the_commit_and_is_named() {
        for arm in ARMS {
            let r = commit_after(arm, ELSEWHERE, |s| row(s, b"pair:a:new"));
            assert_eq!(r, Err(StoreError::Conflict), "{arm:?}: an autocommit put");
            let r = commit_after(arm, ELSEWHERE, |s| {
                let mut other = s.begin();
                other.put(&pfx(), b"pair:a:new", StoredValue::Plain(vec![3])).expect("put");
                other.commit().expect("the other commits");
            });
            assert_eq!(r, Err(StoreError::Conflict), "{arm:?}: a transaction's put");
            // The refusal names the row, which is no key the reader wrote.
            let (store, t) = reader(arm, ELSEWHERE);
            row(&store, b"pair:a:new");
            if arm == Arm::Sealed {
                store.seal().expect("a tail to seal");
            }
            let (e, info) = t.commit_reporting().expect_err("refused");
            let info = info.expect("a conflict reports what conflicted");
            assert_eq!(e, StoreError::Conflict, "{arm:?}");
            assert_eq!(info.conflicting, [Store::logical_key(&pfx(), b"pair:a:new")], "{arm:?}");
            assert_eq!(info.write_set, [Store::logical_key(&pfx(), b"elsewhere")], "{arm:?}");
        }
    }

    #[test]
    fn a_put_beside_the_range_refuses_nothing() {
        for arm in ARMS {
            let r = commit_after(arm, ELSEWHERE, |s| {
                // Short of the range's start, past its last byte, another
                // range, and the range's own bodies in another partition.
                row(s, b"pair:a");
                row(s, b"pair:a;new");
                row(s, b"pair:b:new");
                s.put(&beside(), b"pair:a:new", StoredValue::Plain(vec![1])).expect("put");
            });
            assert!(r.is_ok(), "{arm:?}: {r:?}");
        }
    }

    #[test]
    fn a_delete_of_a_row_the_range_held_refuses_and_a_row_put_and_deleted_again_does_not() {
        for arm in ARMS {
            // The row was there at the snapshot, the range's read point
            // (ledger L-2522).
            let r = commit_after(arm, ELSEWHERE, |s| {
                s.delete(&pfx(), b"pair:a:old");
            });
            assert_eq!(r, Err(StoreError::Conflict), "{arm:?}: a delete of a row it held");
            let r = commit_after(arm, ELSEWHERE, |s| {
                row(s, b"pair:a:new");
                s.delete(&pfx(), b"pair:a:new");
            });
            assert!(r.is_ok(), "{arm:?}: put and deleted again: {r:?}");
            // Deleted and put again, its newest version is a put made since.
            let r = commit_after(arm, ELSEWHERE, |s| {
                s.delete(&pfx(), b"pair:a:old");
                row(s, b"pair:a:old");
            });
            assert_eq!(r, Err(StoreError::Conflict), "{arm:?}: deleted and put again");
        }
    }

    /// A range read after the snapshot (ledger L-2522): a row put after the
    /// snapshot and before the read point, and deleted after it, refuses
    /// the commit, as the read could have seen it; a row put and deleted
    /// again wholly after the read point does not.
    #[test]
    fn a_delete_under_a_range_read_after_the_snapshot_refuses_where_the_read_could_have_seen_its_row() {
        for arm in ARMS {
            for (seen, refuses) in [(true, true), (false, false)] {
                let store = Store::new();
                store.set_commit_window_validation(arm == Arm::Window);
                row(&store, b"pair:a:old");
                if arm == Arm::Sealed {
                    store.seal().expect("a tail to seal");
                }
                let mut t = store.begin();
                if seen {
                    row(&store, b"pair:a:new");
                }
                let at = store.now_ts();
                t.note_read_range_at(&pfx(), RANGE, at);
                t.put(&pfx(), b"elsewhere", StoredValue::Plain(vec![2])).expect("put");
                if !seen {
                    row(&store, b"pair:a:new");
                }
                store.delete(&pfx(), b"pair:a:new");
                if arm == Arm::Sealed {
                    let _ = store.seal();
                }
                let (r, c) = engram_observe::with_counters(|| t.commit());
                assert_eq!(r.is_err(), refuses, "{arm:?}, put before the read point {seen}: {r:?}");
                let named = c.get("store.a range read was refused by a delete of a row it read").copied().unwrap_or(0);
                assert_eq!(named >= 1, refuses, "{arm:?}, put before the read point {seen}: {c:?}");
            }
        }
    }

    /// A range read at a point beneath the store's retired floor (ledger
    /// L-2522): a row made and deleted under it wholly after the point
    /// refuses the commit, as the store no longer holds what the read could
    /// have seen there; with the floor where the store keeps it, the same
    /// delete refuses nothing.
    #[test]
    fn a_delete_under_a_range_read_beneath_the_retired_floor_refuses_the_commit() {
        const RETIRED: &str = "store.a range read was refused: the history at its read point was retired";
        for arm in ARMS {
            for raised in [false, true] {
                let said = format!("{arm:?}, the floor raised {raised}");
                let (store, t) = reader(arm, ELSEWHERE);
                row(&store, b"pair:a:new");
                store.delete(&pfx(), b"pair:a:new");
                if raised {
                    store.raise_view_floor_for_test(store.now_ts());
                }
                if arm == Arm::Sealed {
                    let _ = store.seal();
                }
                let (r, c) = engram_observe::with_counters(|| t.commit());
                assert_eq!(r.is_err(), raised, "{said}: {r:?}");
                let retired = c.get(RETIRED).copied().unwrap_or(0);
                assert_eq!(retired >= 1, raised, "{said}: {c:?}");
            }
        }
    }

    /// A filter that leaves the deletes under its range to its reader's read set.
    struct LeavesTheDeletes;

    impl RangeFilter for LeavesTheDeletes {
        fn admits(&self, _: &Store, _: &[u8]) -> bool {
            true
        }

        fn refuses_deletes(&self) -> bool {
            false
        }
    }

    /// HELD FROM BELOW ITS SNAPSHOT ([`Transaction::hold_from`]): a row deleted between the
    /// two refuses the commit by its tombstone, and where a compaction has retired that and
    /// the window does not reach, by the retired history. An old transaction held from its
    /// snapshot stands beside the same compaction, and so does a range that leaves the
    /// deletes to the read set.
    #[test]
    fn a_delete_from_before_the_snapshot_refuses_though_it_was_retired() {
        const RETIRED: &str = "store.a range read was refused: a delete from before its snapshot may have been retired";
        for (what, below, leaves, compacts, refuses, by_the_retired) in [
            ("its tombstone is there", true, false, false, true, false),
            ("its tombstone is gone", true, false, true, true, true),
            ("held from the snapshot", false, false, true, false, false),
            ("the deletes left to the read set", true, true, true, false, false),
        ] {
            let store = Store::new();
            store.set_commit_window_validation(false);
            row(&store, b"pair:a:old");
            let before = store.now_ts();
            store.delete(&pfx(), b"pair:a:old");
            let mut t = store.begin();
            assert!(before < t.snapshot_ts(), "the premise: the delete is under the snapshot");
            if below {
                t.hold_from(before);
            }
            if leaves {
                t.note_read_range_where(&pfx(), RANGE, std::sync::Arc::new(LeavesTheDeletes));
            } else {
                t.note_read_range(&pfx(), RANGE);
            }
            t.put(&pfx(), b"elsewhere", StoredValue::Plain(vec![2])).expect("put");
            // Much is committed beside it, and it is old by its commit.
            for i in 0..20u8 {
                row(&store, &[b'f', i]);
            }
            if compacts {
                store.seal().expect("a tail to seal");
                let _ = store.compact_all();
                assert_eq!(store.view_floor(), t.snapshot_ts(), "the premise: {what}: retired up to the snapshot's pin");
            }
            let (r, c) = engram_observe::with_counters(|| t.commit());
            assert_eq!(r.is_err(), refuses, "a delete from before the snapshot, {what}: {r:?}");
            let retired = c.get(RETIRED).copied().unwrap_or(0);
            assert_eq!(retired, u64::from(by_the_retired), "{what}: {c:?}");
        }
    }

    /// A KEY TOLD AND NOT READ ([`Transaction::note_told`]) is held from below the snapshot
    /// as a range is: a row written there, once or twice, or deleted, refuses the commit,
    /// whether the window reaches or not, and whether or not a compaction has retired what
    /// stood there. One that was read is held from the snapshot, and one read as well as
    /// told from below it, whichever came first.
    #[test]
    fn a_key_told_and_not_read_is_held_from_below_the_snapshot() {
        const KEY: &[u8] = b"told";
        let mut wrong = Vec::new();
        for (what, theirs, told, read, refuses) in [
            ("written, and told", 1, true, false, true),
            ("written twice, and told", 2, true, false, true),
            ("deleted, and told", 0, true, false, true),
            ("written, and read", 1, false, true, false),
            ("deleted, and read", 0, false, true, false),
            ("written, told and read", 1, true, true, true),
            ("deleted, told and read", 0, true, true, true),
            ("left alone, and told", 9, true, false, false),
        ] {
            for (window, compacts, told_first) in
                [true, false].into_iter().flat_map(|w| [(w, false, true), (w, false, false), (w, true, true), (w, true, false)])
            {
                let store = Store::new();
                store.set_commit_window_validation(window);
                row(&store, KEY);
                let before = store.now_ts();
                match theirs {
                    0 => {
                        store.delete(&pfx(), KEY);
                    }
                    9 => row(&store, b"another"),
                    n => (0..n).for_each(|_| row(&store, KEY)),
                }
                let mut t = store.begin();
                t.hold_from(before);
                assert!(before < t.snapshot_ts(), "the premise: it is under the snapshot");
                if told && told_first {
                    t.note_told(&pfx(), KEY);
                }
                if read {
                    let _ = t.get(&pfx(), KEY);
                }
                if told && !told_first {
                    t.note_told(&pfx(), KEY);
                }
                t.put(&pfx(), b"elsewhere", StoredValue::Plain(vec![2])).expect("put");
                for i in 0..20u8 {
                    row(&store, &[b'f', i]);
                }
                if compacts {
                    store.seal().expect("a tail to seal");
                    let _ = store.compact_all();
                }
                let r = t.commit();
                // Older than the window, the history below its snapshot retired: refused,
                // not guessed.
                let not_guessed = theirs == 9 && !window && compacts;
                if r.is_err() != (refuses || not_guessed) {
                    wrong.push(format!("{what}, the window: {window}, compacted: {compacts}: {r:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "a key told or read under the snapshot was not held as it should be: {wrong:#?}");
    }

    /// Rows made and deleted under a range wholly after its read point
    /// (ledger L-2522): each costs the commit one point read under the
    /// commit latch and refuses nothing, so past the cap the commit refuses
    /// rather than read further, having read as many as the cap.
    #[test]
    fn deletes_under_a_range_past_the_point_read_cap_refuse_the_commit_having_read_the_cap() {
        const READ: &str = "store.a range read's deleted row was read at its read point";
        const PAST: &str = "store.a range read was refused: its deletes passed the point reads one commit makes";
        const MADE: usize = 12;
        for arm in ARMS {
            for (cap, refuses) in [(MADE, false), (5, true)] {
                let said = format!("{arm:?}, a cap of {cap}");
                let (store, t) = reader(arm, ELSEWHERE);
                store.set_range_delete_point_reads_cap_for_test(cap);
                for i in 0..MADE {
                    let body = format!("pair:a:made{i:02}");
                    row(&store, body.as_bytes());
                    store.delete(&pfx(), body.as_bytes());
                }
                if arm == Arm::Sealed {
                    let _ = store.seal();
                }
                let (r, c) = engram_observe::with_counters(|| t.commit());
                assert_eq!(r.is_err(), refuses, "{said}: {r:?}");
                let read = c.get(READ).copied().unwrap_or(0);
                assert_eq!(read, if refuses { cap as u64 } else { MADE as u64 }, "{said}: {c:?}");
                let past = c.get(PAST).copied().unwrap_or(0);
                assert_eq!(past, u64::from(refuses), "{said}: {c:?}");
            }
        }
    }

    /// A clock the test moves itself (ledger L-2522): its `k`th reading, from
    /// 0, is `k * step` nanoseconds, so the point reads between two readings
    /// took `step` by it, as reads that go to a cold disk take longer than
    /// they were measured to. With the count of its readings.
    fn stepping_clock(step: u64) -> (LatchClock, Arc<std::sync::atomic::AtomicU64>) {
        let readings = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let read = Arc::clone(&readings);
        let clock = LatchClock::new(move || read.fetch_add(1, std::sync::atomic::Ordering::Relaxed).saturating_mul(step));
        (clock, readings)
    }

    /// Rows made and deleted under a range wholly after its read point
    /// (ledger L-2522), the store's clock moving by the latch's whole budget
    /// of time between two of its readings: the clock, read at the first
    /// point read and every `RANGE_DELETE_CLOCK_EVERY` after it, finds the
    /// budget spent at its second reading, and the commit refuses there,
    /// having read `RANGE_DELETE_CLOCK_EVERY` rows, fewer than the cap. The
    /// same rows with the clock moving by a quarter of the budget, or with
    /// no clock given, commit, the clock read once every
    /// `RANGE_DELETE_CLOCK_EVERY` reads.
    #[test]
    fn deletes_under_a_range_whose_point_reads_outlast_the_latchs_budget_refuse_the_commit_before_the_cap() {
        use std::sync::atomic::Ordering::Relaxed;
        const MADE: usize = 64;
        const BUDGET: u64 = RANGE_DELETE_LATCH_BUDGET_NS as u64;
        const { assert!(MADE > RANGE_DELETE_CLOCK_EVERY && MADE < RANGE_DELETE_POINT_READS_CAP, "the premise: the clock refuses, not the cap") };
        // (the clock's step, if the store is given one; whether the commit
        // refuses; the clock's readings)
        let cases = [
            (Some(BUDGET), true, 2),
            (Some(BUDGET / 4), false, (MADE / RANGE_DELETE_CLOCK_EVERY) as u64),
            (None, false, 0),
        ];
        for arm in ARMS {
            for (step, refuses, readings) in cases {
                let said = format!("{arm:?}, a step of {step:?}");
                let (store, t) = reader(arm, ELSEWHERE);
                let read = step.map(|step| {
                    let (clock, read) = stepping_clock(step);
                    store.set_latch_clock(clock).expect("the store's first clock");
                    assert!(store.set_latch_clock(stepping_clock(0).0).is_err(), "{said}: a second clock is refused");
                    read
                });
                for i in 0..MADE {
                    let body = format!("pair:a:made{i:02}");
                    row(&store, body.as_bytes());
                    store.delete(&pfx(), body.as_bytes());
                }
                if arm == Arm::Sealed {
                    let _ = store.seal();
                }
                let before = RANGE_READS_REFUSED_PAST_THE_LATCH_BUDGET.load(Relaxed);
                let r = t.commit();
                let after = RANGE_READS_REFUSED_PAST_THE_LATCH_BUDGET.load(Relaxed);
                assert_eq!(r.is_err(), refuses, "{said}: {r:?}");
                if refuses {
                    assert_eq!(r, Err(StoreError::Conflict), "{said}: refused at the budget");
                    assert!(after > before, "{said}: the refusal was counted");
                }
                let taken = read.map_or(0, |read| read.load(Relaxed));
                assert_eq!(taken, readings, "{said}: the clock's readings");
            }
        }
    }

    /// The segments sealed since the snapshot are walked newest first, after
    /// the tail, and a key is answered by the first place that holds it.
    #[test]
    fn a_keys_newest_version_answers_for_it_across_the_tail_and_the_segments_sealed_since() {
        // Put and sealed, deleted and sealed: the newer segment's tombstone.
        let r = commit_after(Arm::Sealed, ELSEWHERE, |s| {
            row(s, b"pair:a:new");
            s.seal().expect("a tail to seal");
            s.delete(&pfx(), b"pair:a:new");
        });
        assert!(r.is_ok(), "{r:?}");
        // Deleted and sealed, put again and sealed: the newer segment's put.
        let r = commit_after(Arm::Sealed, ELSEWHERE, |s| {
            s.delete(&pfx(), b"pair:a:old");
            s.seal().expect("a tail to seal");
            row(s, b"pair:a:old");
        });
        assert_eq!(r, Err(StoreError::Conflict));
        // Put and sealed, deleted in the tail: the tail's tombstone.
        let (store, t) = reader(Arm::Sealed, ELSEWHERE);
        row(&store, b"pair:a:new");
        store.seal().expect("a tail to seal");
        store.delete(&pfx(), b"pair:a:new");
        assert!(t.commit().is_ok());
        // Deleted and sealed, put again in the tail: the tail's put.
        let (store, t) = reader(Arm::Sealed, ELSEWHERE);
        store.delete(&pfx(), b"pair:a:old");
        store.seal().expect("a tail to seal");
        row(&store, b"pair:a:old");
        assert_eq!(t.commit(), Err(StoreError::Conflict));
    }

    #[test]
    fn a_transactions_own_put_under_the_range_is_not_held_against_it_and_covers_no_others() {
        for arm in ARMS {
            let r = commit_after(arm, MINE, |_| {});
            assert!(r.is_ok(), "{arm:?}: {r:?}");
            let r = commit_after(arm, MINE, |s| row(s, b"pair:a:theirs"));
            assert_eq!(r, Err(StoreError::Conflict), "{arm:?}");
        }
    }

    #[test]
    fn a_transaction_that_writes_nothing_is_not_refused() {
        for arm in ARMS {
            let r = commit_after(arm, NOTHING, |s| row(s, b"pair:a:new"));
            assert!(r.is_ok(), "{arm:?}: {r:?}");
        }
    }

    /// The shape a MERGE of one relationship takes: two transactions each
    /// read the range as holding no row of theirs and each put one under it.
    /// `second` commits the second, on each arm; the rows under the range
    /// afterwards.
    fn two_readers_put(second: impl Fn(Transaction) -> Result<u64, StoreError>) -> Vec<(Arm, Result<u64, StoreError>, usize)> {
        ARMS.iter()
            .map(|&arm| {
                let (store, mut t1) = reader(arm, NOTHING);
                let mut t2 = store.begin();
                t2.note_read_range(&pfx(), RANGE);
                t1.put(&pfx(), b"pair:a:1", StoredValue::Plain(vec![1])).expect("put");
                t2.put(&pfx(), b"pair:a:2", StoredValue::Plain(vec![2])).expect("put");
                t1.commit().expect("the first commits");
                if arm == Arm::Sealed {
                    store.seal().expect("a tail to seal");
                }
                let r2 = second(t2);
                (arm, r2, store.scan_body_prefix(&pfx(), RANGE).len())
            })
            .collect()
    }

    #[test]
    fn of_two_transactions_that_read_a_range_and_put_under_it_the_second_is_refused() {
        for (arm, r2, rows) in two_readers_put(Transaction::commit) {
            assert_eq!(r2, Err(StoreError::Conflict), "{arm:?}");
            assert_eq!(rows, 2, "{arm:?}: the row that was there and the first's");
        }
    }

    /// The canary: with what it read dropped, the second commits beside the
    /// first, so the test above holds the range's validation and nothing
    /// else.
    #[test]
    fn with_its_reads_dropped_the_second_commits_and_the_range_holds_both_rows() {
        for (arm, r2, rows) in two_readers_put(Transaction::commit_snapshot_isolation) {
            assert!(r2.is_ok(), "{arm:?}: {r2:?}");
            assert_eq!(rows, 3, "{arm:?}");
        }
    }

    #[test]
    fn a_range_is_held_once_and_counted_in_what_the_transaction_holds() {
        let store = Store::new();
        let mut t = store.begin();
        assert_eq!((t.read_range_count(), t.held_bytes()), (0, 0));
        t.note_read_range(&pfx(), RANGE);
        let one = t.held_bytes();
        assert!(one > RANGE.len() as u64, "a range read was counted at {one} bytes");
        t.note_read_range(&pfx(), RANGE);
        assert_eq!((t.read_range_count(), t.held_bytes()), (1, one), "a range read twice was held twice");
        t.note_read_range(&pfx(), b"pair:b:");
        assert_eq!(t.read_range_count(), 2);
        assert!(t.held_bytes() > one);
    }
}

#[cfg(test)]
mod serializability {
    //! Track C / D2 integrity gate: the MVCC-OCC commit is SERIALIZABLE, not just
    //! snapshot-isolated — validating the READ-set (not only the write-set) aborts
    //! a transaction whose read fed a decision another transaction has since
    //! invalidated. Proven DETERMINISTICALLY (a controlled two-transaction
    //! interleave, no thread races) against the classic write-skew anomaly, WITH a
    //! violating canary: the same interleave under `commit_snapshot_isolation`
    //! (read-set dropped) DOES break the invariant, so the gate is not vacuous.

    use super::*;
    use engram_key::{Kind, Namespace, Partition, Realm};

    fn pfx() -> KeyPrefix {
        KeyPrefix {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: Kind::KV,
            partition: Partition(1),
        }
    }

    fn set_i64(store: &Store, key: &[u8], v: i64) {
        store
            .put(&pfx(), key, StoredValue::Plain(v.to_le_bytes().to_vec()))
            .expect("seed");
    }

    fn get_i64(txn: &mut Transaction, key: &[u8]) -> i64 {
        let bytes = txn.get(&pfx(), key).expect("present");
        i64::from_le_bytes(bytes.as_slice().try_into().unwrap())
    }

    fn current_i64(store: &Store, key: &[u8]) -> i64 {
        let bytes = store.get(&pfx(), key).expect("present");
        i64::from_le_bytes(bytes.as_slice().try_into().unwrap())
    }

    /// The write-skew set-up shared by the gate and its canary: two accounts A and
    /// B, invariant `A > 0 OR B > 0`. Two transactions snapshot together, each
    /// reads BOTH accounts (sees the invariant satisfied), then each zeroes a
    /// DIFFERENT account — DISJOINT write-sets, so write-set validation alone
    /// (snapshot isolation) cannot catch the conflict. `commit2` selects the real
    /// (read-validated) or weakened (SI) commit for T2. Returns
    /// `(t2_result, final_A, final_B)` read back from the store after.
    fn write_skew(
        commit2: impl FnOnce(Transaction) -> Result<u64, StoreError>,
    ) -> (Result<u64, StoreError>, i64, i64) {
        let store = Store::new();
        set_i64(&store, b"A", 1);
        set_i64(&store, b"B", 1);

        let mut t1 = store.begin();
        let mut t2 = store.begin();
        let (_a1, _b1) = (get_i64(&mut t1, b"A"), get_i64(&mut t1, b"B"));
        let (_a2, _b2) = (get_i64(&mut t2, b"A"), get_i64(&mut t2, b"B"));
        t1.put(
            &pfx(),
            b"A",
            StoredValue::Plain(0i64.to_le_bytes().to_vec()),
        )
        .unwrap();
        t2.put(
            &pfx(),
            b"B",
            StoredValue::Plain(0i64.to_le_bytes().to_vec()),
        )
        .unwrap();
        t1.commit().expect("first committer wins");
        let r2 = commit2(t2);

        (r2, current_i64(&store, b"A"), current_i64(&store, b"B"))
    }

    /// WHAT A TRANSACTION HOLDS IS KEPT AS IT GROWS (ledger L-2056's review):
    /// its buffered writes' keys, bodies and rows and its read set's keys,
    /// each counted once, a write replacing another counted at what it
    /// holds now. What a server weighs an explicit transaction by between
    /// its statements, read in O(1).
    #[test]
    fn a_transactions_held_bytes_follow_its_writes_and_reads() {
        let store = Store::new();
        let mut t = store.begin();
        assert_eq!(t.held_bytes(), 0);
        t.put(&pfx(), b"k1", StoredValue::Plain(vec![0; 1000])).expect("put");
        let one = t.held_bytes();
        assert!(one >= 1000, "a 1,000-byte row buffered is counted at {one} bytes");
        t.put(&pfx(), b"k1", StoredValue::Plain(vec![0; 10])).expect("put");
        assert!(t.held_bytes() < one - 900, "a write replacing another is counted at both: {}", t.held_bytes());
        let before = t.held_bytes();
        let _ = t.get(&pfx(), b"r1");
        let read = t.held_bytes();
        assert!(read > before, "a read was not counted");
        let _ = t.get(&pfx(), b"r1");
        assert_eq!(t.held_bytes(), read, "a key read twice was counted twice");
        t.delete(&pfx(), b"k2");
        assert!(t.held_bytes() > read, "a buffered delete was not counted");
    }

    #[test]
    fn read_validated_commit_prevents_write_skew() {
        // The REAL commit: T1 committed A=0; T2 read A at its snapshot, and A has
        // since moved, so read-set validation ABORTS T2 — the invariant survives.
        let (r2, a, b) = write_skew(Transaction::commit);
        assert_eq!(
            r2,
            Err(StoreError::Conflict),
            "serializable commit must abort the write-skew transaction"
        );
        assert!(
            a > 0 || b > 0,
            "invariant A>0 OR B>0 must hold (got A={a}, B={b})"
        );
    }

    #[test]
    fn snapshot_isolation_canary_admits_write_skew() {
        // The CANARY: dropping the read-set check (snapshot isolation) lets BOTH
        // commit — disjoint writes, no write-write conflict — so A=0 AND B=0 and
        // the `A>0 OR B>0` invariant BREAKS. This proves the gate above is not
        // vacuous: the read-set validation, specifically, is what saves it.
        let (r2, a, b) = write_skew(Transaction::commit_snapshot_isolation);
        assert!(r2.is_ok(), "snapshot isolation admits the disjoint write");
        assert_eq!(
            (a, b),
            (0, 0),
            "the canary MUST exhibit write skew (both zeroed) — else the gate is vacuous"
        );
    }
}

#[cfg(test)]
mod index_sidecar_names {
    //! The persisted-index filename carries the graph's coordinate, and the
    //! loader reads back exactly what the writer wrote — no name is ever read
    //! as two different coordinates, and the pre-coordinate form is recognised
    //! so it can be refused by name rather than silently skipped.
    use super::{SidecarName, index_sidecar_name, parse_index_sidecar_name, scoped_index_sidecar_name};
    use engram_key::{Namespace, Realm};

    /// A label-scoped index's file names its label after its property, and
    /// reads back as exactly that graph, property and label — never as a
    /// partition-wide file, and never under a second spelling.
    #[test]
    fn a_written_scoped_name_parses_back_to_its_own_coordinate_property_and_label() {
        for (r, n, l, t) in [(0, 0, 0, 0), (1, 1, 3, 7), (2, 1, 7, 3), (u32::MAX, 3, u32::MAX - 1, u32::MAX)] {
            let name = scoped_index_sidecar_name(Realm(r), Namespace(n), l, t);
            assert_eq!(
                parse_index_sidecar_name(&name),
                SidecarName::Scoped(Realm(r), Namespace(n), t, l),
                "{name}"
            );
            assert_ne!(name, index_sidecar_name(Realm(r), Namespace(n), t), "{name}");
        }
        assert_ne!(
            scoped_index_sidecar_name(Realm(1), Namespace(1), 3, 7),
            scoped_index_sidecar_name(Realm(1), Namespace(1), 7, 3),
            "a label and a property are not interchangeable"
        );
        for junk in [
            "idx-0000000100000001-7-.idx",
            "idx-0000000100000001--3.idx",
            "idx-0000000100000001-7-03.idx",
            "idx-0000000100000001-7-+3.idx",
            "idx-0000000100000001-7-3-1.idx",
            // No label is minted as the partition-wide scope.
            "idx-0000000100000001-7-4294967295.idx",
        ] {
            assert_eq!(parse_index_sidecar_name(junk), SidecarName::NotASidecar, "{junk}");
        }
    }

    #[test]
    fn a_written_name_parses_back_to_its_own_coordinate() {
        for (r, n, t) in [(0, 0, 0), (1, 1, 7), (2, 1, 7), (u32::MAX, 3, u32::MAX)] {
            let name = index_sidecar_name(Realm(r), Namespace(n), t);
            assert_eq!(
                parse_index_sidecar_name(&name),
                SidecarName::Coordinate(Realm(r), Namespace(n), t),
                "{name}"
            );
        }
    }

    #[test]
    fn two_graphs_with_the_same_token_get_different_files() {
        assert_ne!(
            index_sidecar_name(Realm(1), Namespace(1), 7),
            index_sidecar_name(Realm(2), Namespace(1), 7)
        );
        assert_ne!(
            index_sidecar_name(Realm(1), Namespace(1), 7),
            index_sidecar_name(Realm(1), Namespace(2), 7)
        );
    }

    #[test]
    fn the_token_only_name_is_legacy_and_anything_malformed_is_not_a_sidecar() {
        assert_eq!(parse_index_sidecar_name("idx-7.idx"), SidecarName::Legacy);
        for junk in [
            "idx-.idx",
            "idx-x.idx",
            "idx-0000000100000001-.idx",
            "idx-00000001000000-7.idx",   // fourteen digits
            "idx-000000010000000100-7.idx", // eighteen
            "idx-0000000g00000001-7.idx",
            // Non-canonical spellings of a real coordinate: one name each.
            "idx-0000000A00000001-7.idx",
            "idx-+000000100000001-7.idx",
            "idx-0000000100000001-07.idx",
            "idx-0000000100000001-+7.idx",
            "idx-07.idx",
            "idx-+7.idx",
            "idx-0000000100000001-7.idxtmp",
            "derived-0000000100000001.dsc",
            "warmset.tsv",
        ] {
            assert_eq!(
                parse_index_sidecar_name(junk),
                SidecarName::NotASidecar,
                "{junk}"
            );
        }
    }
}

#[cfg(test)]
mod persisted_unheld_take {
    //! The memory reclaim's take of the index copies nothing but the store
    //! holds (ledger L-1976): every copy it names goes in one call, every
    //! graph's, and a copy something else holds stays.
    use super::{IndexDef, IndexKey, PARTITION_WIDE, PropertyId, RangeIndex, Store};
    use engram_key::{Namespace, Realm};

    /// A copy of one entry: every one holds the same bytes.
    fn copy(n: i64) -> RangeIndex {
        RangeIndex::from_entries(IndexDef::new(1, PropertyId(1)), 1, vec![(IndexKey::Int(n), vec![0; 8])], 0)
    }

    /// Named copies of two graphs go in one call; one a slot took up, as a
    /// slot adopting it does, is kept and not counted, and is unheld again
    /// once the slot lets go; one not named stays; a name the store holds
    /// nothing under is passed over.
    #[test]
    fn forgetting_the_named_unheld_copies_keeps_one_something_else_holds() {
        let store = Store::new();
        store.load_persisted_indexes_for_test(vec![
            ((Realm(1), Namespace(1), 3, 1), copy(1)),
            ((Realm(1), Namespace(1), PARTITION_WIDE, 1), copy(2)),
            ((Realm(2), Namespace(1), 3, 1), copy(3)),
            ((Realm(3), Namespace(1), 3, 1), copy(4)),
        ]);
        let all = store.persisted_unheld_copies();
        assert_eq!(all.len(), 4, "the fixture: nothing holds the copies but the store");
        let one = all[0].4;
        assert!(one > 0 && all.iter().all(|c| c.4 == one), "the fixture: level copies");
        let adopted = store
            .persisted_scoped_index_with_set(Realm(2), Namespace(1), 3, 1)
            .expect("realm 2's copy");
        assert_eq!(store.persisted_unheld_copies().len(), 3, "a copy a slot holds is not unheld");
        let (n, bytes) = store.forget_persisted_unheld_in(&[
            (Realm(1), Namespace(1), 3, 1),
            (Realm(1), Namespace(1), PARTITION_WIDE, 1),
            (Realm(2), Namespace(1), 3, 1),
            (Realm(9), Namespace(1), 3, 1),
        ]);
        assert_eq!((n, bytes), (2, 2 * one), "realm 1's two copies went, and nothing else was counted");
        assert!(
            store.persisted_scoped_index_with_set(Realm(2), Namespace(1), 3, 1).is_some(),
            "the copy a slot holds stayed"
        );
        drop(adopted);
        let left: Vec<Realm> = store.persisted_unheld_copies().iter().map(|c| c.0).collect();
        assert_eq!(left, vec![Realm(2), Realm(3)], "the slot's copy is unheld again, and the one not named stayed");
        assert_eq!(store.forget_persisted_unheld_in(&[]), (0, 0), "nothing named, nothing went");
    }
}

#[cfg(test)]
mod paged_store_differential {
    //! Track B M1.1 gate: the SAME store, read through its public API, must
    //! answer identically whether its sealed segments are RESIDENT or PAGED
    //! (block-by-block from disk under a cache smaller than the data). Proves
    //! the segment-backing dispatch preserves results across point gets,
    //! snapshot reads, and the k-way merge scan.

    use super::*;
    use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};

    fn pfx(part: u32) -> KeyPrefix {
        KeyPrefix {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: Kind::NODE,
            partition: Partition(part),
        }
    }

    /// Point-get results (HEAD + early ts) and per-partition scan results.
    type Capture = (Vec<Option<Vec<u8>>>, Vec<Vec<(Vec<u8>, Vec<u8>)>>);

    /// Capture the public read surface: point gets at HEAD and at an early ts,
    /// plus a full ordered scan per partition.
    fn capture(s: &Store, keys: &[(u32, Vec<u8>)]) -> Capture {
        let mut gets = Vec::new();
        for (part, k) in keys {
            gets.push(s.get(&pfx(*part), k));
            gets.push(s.get_at(&pfx(*part), k, 1));
        }
        let scans = [1u32, 2].iter().map(|p| s.scan(&pfx(*p))).collect();
        (gets, scans)
    }

    /// Which graphs' keys a segment holds is the same answer resident and
    /// spilled (remediation plan NEW-5, from M39), and so are one graph's
    /// sealed-set identity and newest sealed commit. A file judged by the
    /// span its index covers was taken for holding the keys of a graph that
    /// sorts between two writers', and that graph's vintage moved when their
    /// segment was spilled.
    #[test]
    fn a_segment_holds_the_same_graphs_keys_resident_and_spilled() {
        let at = |realm: u32| KeyPrefix {
            realm: Realm(realm),
            namespace: Namespace(1),
            kind: Kind::NODE,
            partition: Partition(1),
        };
        // A graph's span: its realm and namespace, which lead every key.
        let graph = |realm: u32| {
            let lead = (u64::from(realm) << 32) | 1;
            (lead.to_be_bytes().to_vec(), Some((lead + 1).to_be_bytes().to_vec()))
        };
        let s = Store::new();
        // The realms either side of realm 2, a few rows each: one block.
        for r in [1, 3] {
            for i in 0..4u32 {
                s.put(&at(r), format!("k-{i}").as_bytes(), StoredValue::Plain(vec![1; 8]))
                    .expect("put");
            }
        }
        s.seal().expect("seal");
        // Every realm, in many blocks.
        for r in [1, 2, 3] {
            for i in 0..2000u32 {
                s.put(&at(r), format!("k-{i:05}").as_bytes(), StoredValue::Plain(vec![2; 64]))
                    .expect("put");
            }
        }
        s.seal().expect("seal");
        // Realm 2 alone.
        s.put(&at(2), b"only", StoredValue::Plain(vec![3; 8])).expect("put");
        s.seal().expect("seal");
        let spans: Vec<(Vec<u8>, Option<Vec<u8>>)> = (0..=4)
            .map(graph)
            .chain([(graph(3).0, None), (Vec::new(), Some(graph(1).0))])
            .collect();
        let held = |s: &Store| -> Vec<Vec<bool>> {
            s.sealed_segments_for_test()
                .iter()
                .map(|seg| spans.iter().map(|(lo, hi)| seg.may_hold_in(lo, hi.as_deref())).collect())
                .collect()
        };
        let resident = held(&s);
        assert_eq!(
            resident,
            vec![
                vec![false, true, false, true, false, true, false],
                vec![false, true, true, true, false, true, false],
                vec![false, false, true, false, false, false, false],
            ],
            "which realms' keys each resident segment holds"
        );
        let (lo, hi) = graph(2);
        let vintage = s.sealed_set_id_within(&lo, hi.as_deref());
        let newest = s.sealed_newest_within(&lo, hi.as_deref());
        assert!(newest.is_some(), "realm 2 has sealed rows");

        let dir = std::env::temp_dir().join(format!("engram_spans_spilled_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cache = crate::paged::BlockCache::new(64 * 1024);
        assert_eq!(s.spill_sealed_into(&dir, &cache).expect("spill"), 3, "every segment is a file now");
        assert_eq!(held(&s), resident, "a spilled segment answers which realms' keys it holds differently");
        assert_eq!(held(&s), resident, "and so does one answering again, from what it remembers");
        assert_eq!(
            s.sealed_set_id_within(&lo, hi.as_deref()),
            vintage,
            "spilling the segment of realms 1 and 3 moved the vintage of realm 2, which has no key in it"
        );
        assert_eq!(s.sealed_newest_within(&lo, hi.as_deref()), newest);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The tail holds a graph's rows exactly where `tail_newest_within` finds
    /// one, the rows of the graphs either side of it are not its, and a seal
    /// leaves none of anyone's.
    #[test]
    fn the_tail_holds_a_graphs_rows_until_they_are_sealed() {
        let at = |realm: u32| KeyPrefix {
            realm: Realm(realm),
            namespace: Namespace(1),
            kind: Kind::NODE,
            partition: Partition(1),
        };
        let graph = |realm: u32| {
            let lead = (u64::from(realm) << 32) | 1;
            (lead.to_be_bytes().to_vec(), Some((lead + 1).to_be_bytes().to_vec()))
        };
        let s = Store::new();
        for r in [1, 3] {
            for i in 0..64u32 {
                s.put(&at(r), format!("k-{i}").as_bytes(), StoredValue::Plain(vec![1; 8]))
                    .expect("put");
            }
        }
        let holds = |s: &Store| -> Vec<bool> {
            (0..=4)
                .map(graph)
                .map(|(lo, hi)| {
                    let held = s.tail_holds_within(&lo, hi.as_deref());
                    assert_eq!(held, s.tail_newest_within(&lo, hi.as_deref()).is_some(), "the two answers differ");
                    held
                })
                .collect()
        };
        assert_eq!(holds(&s), vec![false, true, false, true, false], "which realms' rows the tail holds");
        s.seal().expect("seal");
        assert_eq!(holds(&s), vec![false; 5], "a sealed tail holds no one's rows");
    }

    #[test]
    fn paged_store_answers_identically_to_resident() {
        let s = Store::new();
        let mut keys: Vec<(u32, Vec<u8>)> = Vec::new();
        // Two partitions, values big enough that a partition spans >1 block.
        for part in [1u32, 2] {
            for i in 0..400u32 {
                let k = format!("body-{i:05}").into_bytes();
                s.put(&pfx(part), &k, StoredValue::Plain(vec![(i % 97) as u8; 64]))
                    .expect("put");
                keys.push((part, k));
            }
        }
        s.seal().expect("seal 1");
        // A second segment: overwrites (multi-version) and deletes (tombstones)
        // of first-batch keys, so newest-segment-wins and tombstone visibility
        // are exercised across the paged/resident boundary.
        for part in [1u32, 2] {
            for i in (0..400u32).step_by(5) {
                let k = format!("body-{i:05}").into_bytes();
                s.put(&pfx(part), &k, StoredValue::Plain(vec![0xEE; 6]))
                    .expect("overwrite");
            }
            for i in (0..400u32).step_by(11) {
                let k = format!("body-{i:05}").into_bytes();
                s.delete(&pfx(part), &k);
            }
        }
        s.seal().expect("seal 2");

        let before = capture(&s, &keys);
        // Not vacuous: real values and non-empty scans.
        assert!(before.0.iter().any(Option::is_some), "vacuous get capture");
        assert!(
            before.1.iter().any(|v| !v.is_empty()),
            "vacuous scan capture"
        );

        // Rebind to paged with a cache FAR smaller than the data (~51 KiB/seg),
        // forcing fault-in, eviction and re-fetch during the reads.
        let dir = fresh_dir("m11_paged_store");
        let cache = crate::paged::BlockCache::new(4 * 1024);
        let (_, trace) = engram_observe::with_trace(|| {
            s.rebind_sealed_paged(&dir, cache);
            let after = capture(&s, &keys);
            assert_eq!(before.0, after.0, "paged get/get_at diverged from resident");
            assert_eq!(before.1, after.1, "paged scan diverged from resident");
        });
        // The paged path was genuinely exercised (blocks faulted in, evicted).
        let c = trace.counters();
        assert!(
            c.get("paged.block cache miss").copied().unwrap_or(0) > 0,
            "no fault-ins"
        );
        assert!(
            c.get("paged.block evicted").copied().unwrap_or(0) > 0,
            "cache never evicted"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A WINDOWED WALK ANSWERS AS THE WHOLE-SPAN SCAN DOES (ledger L-2086).
    /// The span merge walks a paged segment's range a window of blocks at a
    /// time, every source cut at the same edges. Over a resident segment
    /// whose rows sit in column blocks, two paged segments of overwrites and
    /// deletes, and a tail of overwrites, deletes and inserts, every walk —
    /// values and keys, whole and in part, under a body prefix, at the head
    /// and at two earlier points, stopped part way, the tail copied or held
    /// under its latches — answers exactly what `scan_at`, which resolves
    /// the span whole by another path, answers, at window widths of one
    /// block up to the whole span.
    #[test]
    fn a_windowed_walk_answers_as_a_scan_does_across_window_edges() {
        use engram_key::value::Tag;
        let rec = |i: u32, generation: u8| -> Vec<u8> {
            let mut r = Record::new();
            let mut v = vec![Tag::INT64.byte()];
            v.extend_from_slice(&i64::from(i).to_le_bytes());
            r.set(PropertyId(1), v);
            let mut g = vec![Tag::INT64.byte()];
            g.extend_from_slice(&i64::from(generation).to_le_bytes());
            r.set(PropertyId(2), g);
            r.encode()
        };
        let body = |i: u32| format!("body-{i:05}").into_bytes();
        let s = Store::new();
        // A compacted base: 6,000 single-version rows, which compaction
        // packs into column blocks.
        for half in [0u32, 1] {
            for part in [1u32, 2] {
                for i in (half..6_000).step_by(2) {
                    s.put(&pfx(part), &body(i), StoredValue::Plain(rec(i, 0))).expect("put");
                }
            }
            s.seal().expect("seal");
        }
        s.compact();
        let early = s.now_ts();
        assert!(
            s.sealed_segments_for_test().iter().any(|seg| !seg.blocks().is_empty()),
            "the premise: a resident segment's rows sit in column blocks"
        );
        // Two more segments over the base: overwrites and deletes, then
        // overwrites of other rows and keys past the base.
        for part in [1u32, 2] {
            for i in (0..6_000u32).step_by(5) {
                s.put(&pfx(part), &body(i), StoredValue::Plain(rec(i, 1))).expect("overwrite");
            }
            for i in (0..6_000u32).step_by(7) {
                s.delete(&pfx(part), &body(i));
            }
        }
        s.seal().expect("seal");
        for part in [1u32, 2] {
            for i in (1..6_000u32).step_by(3) {
                s.put(&pfx(part), &body(i), StoredValue::Plain(rec(i, 2))).expect("overwrite");
            }
            for i in 6_000..6_400u32 {
                s.put(&pfx(part), &body(i), StoredValue::Plain(rec(i, 2))).expect("insert");
            }
        }
        s.seal().expect("seal");
        let middle = s.now_ts();
        // The two newer segments paged, the base kept resident with its
        // blocks: a walk cuts both at the paged segments' block edges.
        let dir = fresh_dir("windowed_walk_differential");
        let cache = crate::paged::BlockCache::new(64 * 1024);
        let segments: Vec<std::sync::Arc<SealedSegment>> = s
            .sealed()
            .segments
            .iter()
            .map(|seg| match seg.as_resident() {
                Some(r) if r.blocks().is_empty() => {
                    let path = dir.join(format!("seg-{}.seg", r.seq));
                    crate::sst::write_segment_file_with(r, &path, s.inner_at_rest()).expect("write");
                    std::sync::Arc::new(
                        SealedSegment::open_paged_with(&path, std::sync::Arc::clone(&cache), s.inner_at_rest())
                            .expect("open paged"),
                    )
                }
                _ => std::sync::Arc::clone(seg),
            })
            .collect();
        assert_eq!(segments.iter().filter(|seg| seg.as_resident().is_none()).count(), 2, "two paged segments");
        s.inner.sealed.store(std::sync::Arc::new(Sealed { segments }));
        // The tail: overwrites, deletes and inserts.
        for part in [1u32, 2] {
            for i in (0..6_400u32).step_by(4) {
                s.put(&pfx(part), &body(i), StoredValue::Plain(rec(i, 3))).expect("tail overwrite");
            }
            for i in (2..6_400u32).step_by(9) {
                s.delete(&pfx(part), &body(i));
            }
            for i in 6_400..6_450u32 {
                s.put(&pfx(part), &body(i), StoredValue::Plain(rec(i, 3))).expect("tail insert");
            }
        }
        assert!(s.tail_versions() > 0, "the premise: the tail holds versions");
        let windows = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let w = std::sync::Arc::clone(&windows);
        s.set_span_window_hook(Some(std::sync::Arc::new(move || {
            w.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        })));
        let values = |ts: u64, bp: &[u8]| {
            let mut out = Vec::new();
            s.for_each_span(&pfx(1), bp, ts, &mut |b, v| {
                out.push((b.to_vec(), v.to_vec()));
                true
            });
            out
        };
        let keys = |ts: u64| {
            let mut out = Vec::new();
            s.for_each_key_span(&pfx(1), b"", ts, &mut |b| {
                out.push(b.to_vec());
                true
            });
            out
        };
        // The tail's rows a window takes: a few, some hundreds, and more than
        // the tail holds (ledgers L-2095, L-2102) — a window then ends where
        // its copy of the tail does, between the paged edges.
        for (copyout, cap) in [true, false].into_iter().flat_map(|c| [7usize, 300, 65_536].map(move |n| (c, n))) {
            s.set_tail_span_copyout(copyout);
            s.set_tail_copyout_cap(cap);
            for width in [1usize, 2, 3, 5, 64, usize::MAX] {
                s.set_span_window_blocks(width);
                windows.store(0, std::sync::atomic::Ordering::Relaxed);
                for ts in [u64::MAX, middle, early] {
                    let want = s.scan_at(&pfx(1), ts);
                    assert!(!want.is_empty(), "vacuous");
                    let at = format!("width {width}, copy-out {copyout}, tail rows a window {cap}, ts {ts}");
                    assert_eq!(values(ts, b""), want, "the walk's rows and values ({at})");
                    let want_keys: Vec<Vec<u8>> = want.iter().map(|(k, _)| k.clone()).collect();
                    assert_eq!(keys(ts), want_keys, "the walk's keys ({at})");
                    assert_eq!(s.count_at(&pfx(1), b"", ts), want.len() as u64, "the count ({at})");
                    let prefixed: Vec<(Vec<u8>, Vec<u8>)> =
                        want.iter().filter(|(k, _)| k.starts_with(b"body-03")).cloned().collect();
                    assert_eq!(values(ts, b"body-03"), prefixed, "under a body prefix ({at})");
                    let mut ranged = Vec::new();
                    s.for_each_key_range(&pfx(1), b"", &body(1_234), Some(&body(4_321)), ts, &mut |b| {
                        ranged.push(b.to_vec());
                        true
                    });
                    let want_ranged: Vec<Vec<u8>> = want_keys
                        .iter()
                        .filter(|k| k.as_slice() >= body(1_234).as_slice() && k.as_slice() < body(4_321).as_slice())
                        .cloned()
                        .collect();
                    assert_eq!(ranged, want_ranged, "a part of the span ({at})");
                    let mut first = Vec::new();
                    s.for_each_key_span(&pfx(1), b"", ts, &mut |b| {
                        first.push(b.to_vec());
                        first.len() < 777
                    });
                    assert_eq!(first, want_keys[..777], "a walk stopped part way ({at})");
                }
                if width == 1 {
                    assert!(
                        windows.load(std::sync::atomic::Ordering::Relaxed) > 20,
                        "the premise: a width of one block crosses many window edges"
                    );
                }
            }
        }
        s.set_span_window_hook(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The scan-policy walk is the plain walk: same bodies in the same order,
    /// over a multi-segment paged store WITH a tail (the k-way merge) and over
    /// a single paged segment with no tail (the streaming fast path), under a
    /// cache far smaller than the data.
    #[test]
    fn scan_policy_span_walk_is_byte_identical_to_the_plain_walk() {
        let s = Store::new();
        for part in [1u32, 2] {
            for i in 0..400u32 {
                let k = format!("body-{i:05}").into_bytes();
                s.put(&pfx(part), &k, StoredValue::Plain(vec![(i % 97) as u8; 64]))
                    .expect("put");
            }
        }
        s.seal().expect("seal 1");
        for part in [1u32, 2] {
            for i in (0..400u32).step_by(7) {
                let k = format!("body-{i:05}").into_bytes();
                s.put(&pfx(part), &k, StoredValue::Plain(vec![0xEE; 6]))
                    .expect("overwrite");
            }
            for i in (0..400u32).step_by(13) {
                let k = format!("body-{i:05}").into_bytes();
                s.delete(&pfx(part), &k);
            }
        }
        s.seal().expect("seal 2");
        let dir = fresh_dir("scan_policy_walk");
        let cache = crate::paged::BlockCache::new(4 * 1024);
        s.rebind_sealed_paged(&dir, cache);
        // A tail too, so the k-way merge (not the streaming path) runs.
        s.put(&pfx(1), b"body-00003", StoredValue::Plain(vec![1; 2]))
            .expect("tail put");
        fn walk(s: &Store, scan: bool, part: u32, body_prefix: &[u8]) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            let mut f = |b: &[u8]| {
                out.push(b.to_vec());
                true
            };
            if scan {
                s.for_each_key_span_scan(&pfx(part), body_prefix, u64::MAX, &mut f);
            } else {
                s.for_each_key_span(&pfx(part), body_prefix, u64::MAX, &mut f);
            }
            out
        }
        for part in [1u32, 2] {
            for prefix in [&b""[..], b"body-001", b"body-0039"] {
                let plain = walk(&s, false, part, prefix);
                let (scanned, trace) = engram_observe::with_trace(|| walk(&s, true, part, prefix));
                assert!(!plain.is_empty(), "vacuous walk");
                assert_eq!(plain, scanned, "scan policy changed the rows (part {part})");
                assert!(
                    trace
                        .counters()
                        .get("store.scan-policy span walks")
                        .copied()
                        .unwrap_or(0)
                        > 0
                );
            }
        }
        // Single paged segment, empty tail: the streaming fast path.
        let s = Store::new();
        for part in [1u32, 2] {
            for i in 0..400u32 {
                let k = format!("body-{i:05}").into_bytes();
                s.put(&pfx(part), &k, StoredValue::Plain(vec![(i % 89) as u8; 64]))
                    .expect("put");
            }
        }
        let dir2 = fresh_dir("scan_policy_walk_stream");
        let _ = s.into_paged(&dir2, 4 * 1024).expect("into_paged");
        assert_eq!(s.segment_count(), 1);
        assert_eq!(s.tail_versions(), 0);
        for part in [1u32, 2] {
            let plain = walk(&s, false, part, b"");
            let (scanned, trace) = engram_observe::with_trace(|| walk(&s, true, part, b""));
            assert_eq!(plain.len(), 400);
            assert_eq!(plain, scanned, "streaming scan policy changed the rows");
            let c = trace.counters();
            assert!(
                c.get("paged.block cache scan hit").copied().unwrap_or(0)
                    + c.get("paged.block cache scan miss").copied().unwrap_or(0)
                    > 0,
                "the streaming path did not take the scan policy: {c:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn into_paged_is_the_public_path_and_preserves_reads() {
        let s = Store::new();
        let mut keys: Vec<(u32, Vec<u8>)> = Vec::new();
        for i in 0..300u32 {
            let k = format!("k-{i:05}").into_bytes();
            s.put(&pfx(1), &k, StoredValue::Plain(vec![(i % 251) as u8; 50]))
                .expect("put");
            keys.push((1, k));
        }
        s.seal().expect("seal");
        // A tail present at conversion time proves `into_paged` seals first.
        s.put(&pfx(1), b"z-tail", StoredValue::Plain(vec![7; 3]))
            .expect("tail put");
        keys.push((1, b"z-tail".to_vec()));
        let before = capture(&s, &keys);
        let segs_before = s.segment_count();

        let dir = fresh_dir("m12_into_paged");
        let _cache = s.into_paged(&dir, 4 * 1024).expect("into_paged");

        let after = capture(&s, &keys);
        assert_eq!(before.0, after.0, "into_paged changed point-read results");
        assert_eq!(before.1, after.1, "into_paged changed scan results");
        assert_eq!(
            s.segment_count(),
            segs_before + 1,
            "the tail should have sealed into a segment"
        );
        assert!(
            s.sealed_segments_for_test()
                .iter()
                .all(|seg| seg.as_resident().is_none()),
            "into_paged left a resident segment"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_paged_dir_reopens_from_disk_with_identical_reads() {
        let s = Store::new();
        let mut keys: Vec<(u32, Vec<u8>)> = Vec::new();
        for i in 0..300u32 {
            let k = format!("k-{i:05}").into_bytes();
            s.put(&pfx(1), &k, StoredValue::Plain(vec![(i % 251) as u8; 50]))
                .expect("put");
            keys.push((1, k));
        }
        s.seal().expect("seal 1");
        // A second segment so the seq-ordered multi-file open is exercised.
        for i in (0..300u32).step_by(4) {
            let k = format!("k-{i:05}").into_bytes();
            s.put(&pfx(1), &k, StoredValue::Plain(vec![0xEE; 5]))
                .expect("overwrite");
        }
        s.seal().expect("seal 2");

        let want = capture(&s, &keys);
        let want_segs = s.segment_count();

        let dir = fresh_dir("m3_open_paged_dir");
        // Write the seg-<seq>.seg files (into_paged writes them as a side effect).
        let _ = s
            .into_paged(&dir, 1024 * 1024)
            .expect("write segment files");
        drop(s); // release EVERYTHING resident — the reopen must stand on disk alone

        // Durable open: a fresh store over the files, never loaded resident.
        let (reopened, _cache) = Store::open_paged_dir(&dir, 4 * 1024).expect("open_paged_dir");
        assert_eq!(
            reopened.segment_count(),
            want_segs,
            "reopened a different number of segments"
        );
        // The commit clock must have advanced PAST the segments' data, or a
        // snapshot read at `now_ts` would see an empty graph (the durable-open
        // empty-results bug). `now_ts` starts at 0 on a fresh store.
        assert!(
            reopened.now_ts() > 0,
            "open_paged_dir must advance the clock past the persisted commits"
        );
        let got = capture(&reopened, &keys);
        assert_eq!(
            want.0, got.0,
            "durable-open point reads differ from the original"
        );
        assert_eq!(want.1, got.1, "durable-open scans differ from the original");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store sealed at rest records no hashed log point (L-2188's review): a
    /// beacon key that cannot be had at a checkpoint records no point and
    /// leaves the checkpoint owed, and once the key is back the checkpoint is
    /// taken and the store opens again over its log.
    #[test]
    fn a_sealed_stores_checkpoint_records_no_hashed_point_when_its_beacon_key_fails() {
        use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
        let rng = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        ));
        let ar = at_rest::AtRest::new(ring, Arc::new(|| 1_000));
        let dir = fresh_dir("sealed_point_key");
        let wal = dir.join("engram.wal");
        let px = KeyPrefix {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: Kind::NODE,
            partition: Partition(1),
        };
        let (store, cache) =
            Store::open_paged_dir_with_wal_with(&dir, 1 << 20, &wal, Some(Arc::clone(&ar))).expect("open sealed");
        let mac = ar.beacon_mac().expect("the beacon key");
        let at_open = engram_log::LogPoint::read(&dir, Some(&mac)).expect("readable").expect("a point at the open");
        for i in 0..50u64 {
            store.put(&px, &i.to_be_bytes(), StoredValue::Plain(b"v".to_vec())).expect("put");
        }
        store.seal();
        let (_, below) = store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
        let below = below.expect("a checkpoint boundary");

        ar.fail_integrity_for_test(true);
        assert!(store.checkpoint_wal(below).is_err(), "a point the store cannot MAC is not written hashed");
        assert_eq!(store.owed_checkpoint(), Some(below), "the checkpoint is owed");
        assert_eq!(
            engram_log::LogPoint::read(&dir, Some(&mac)).expect("still whole"),
            Some(at_open),
            "the point is the one the open recorded, MACed"
        );

        ar.fail_integrity_for_test(false);
        store.checkpoint_wal(below).expect("with its key back the checkpoint is taken");
        let moved = engram_log::LogPoint::read(&dir, Some(&mac)).expect("readable").expect("a point");
        assert!(moved.anchor.first_seq > at_open.anchor.first_seq, "and the point moves with it");
        drop(store);
        let (again, _) =
            Store::open_paged_dir_with_wal_with(&dir, 1 << 20, &wal, Some(Arc::clone(&ar))).expect("reopened");
        assert!(again.get(&px, &7u64.to_be_bytes()).is_some(), "its rows read back");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An empty directory of this process's own under the system temp
    /// directory, which every tree and every run on the machine shares: a
    /// fixed name there is one directory for every run of these tests at
    /// once, and one run removes the segments another is reading (ledger
    /// L-1529, L-1727).
    fn fresh_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("engram_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn seg_files(dir: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .expect("read dir")
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_string))
            .filter(|n| n.starts_with("seg-"))
            .collect();
        v.sort();
        v
    }

    /// `n` rows `k-<batch>-<i>` in partition 1, then a seal.
    fn sealed_batch(s: &Store, batch: u32, n: u32, keys: &mut Vec<(u32, Vec<u8>)>) {
        for i in 0..n {
            let k = format!("k-{batch}-{i:05}").into_bytes();
            s.put(&pfx(1), &k, StoredValue::Plain(vec![batch as u8; 40]))
                .expect("put");
            keys.push((1, k));
        }
        s.seal().expect("seal");
    }

    /// A spill is a bulk background write (`crate::bulk`), paced like every
    /// other, and synced ONCE, at its end, whatever the store's piece size: a
    /// spilled segment is small, and each piece's sync is a device flush the
    /// write-ahead log's sync queues behind (val7, 2026-10-05). Every byte is
    /// handed to the pacer once, and what it spilled reads back.
    #[test]
    fn a_spill_writes_its_segment_paced_and_synced_once() {
        for cadence in [4096u64, 0] {
            let s = Store::new();
            let dir = fresh_dir(&format!("spill_pieces_{cadence}"));
            let cache = crate::paged::BlockCache::new(1 << 20);
            s.set_background_sync_bytes(cadence);
            let paced = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let p = Arc::clone(&paced);
            s.set_write_pacer(Some(Arc::new(move |n: u64| {
                p.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            })));
            let mut keys = Vec::new();
            sealed_batch(&s, 0, 2_000, &mut keys);
            let (spilled, trace) =
                engram_observe::with_trace(|| s.spill_sealed_into(&dir, &cache).expect("spill"));
            assert_eq!(spilled, 1, "cadence {cadence}");
            let files = seg_files(&dir);
            assert_eq!(files.len(), 1, "{files:?}");
            let len = std::fs::metadata(dir.join(&files[0])).expect("stat").len();
            let count = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
            assert!(len > 4 * 4096, "the fixture's segment spans many 4 KiB pieces: {len} bytes");
            assert_eq!(count("store.bulk write synced a piece"), 0, "cadence {cadence}: a spill syncs no piece");
            assert_eq!(count("store.spill synced a segment once, at its end"), 1, "cadence {cadence}: one sync, at its end");
            assert_eq!(
                paced.load(std::sync::atomic::Ordering::Relaxed),
                len,
                "cadence {cadence}: every byte handed to the pacer once"
            );
            for (p, k) in &keys {
                assert!(s.get(&pfx(*p), k).is_some(), "{} lost", String::from_utf8_lossy(k));
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A merge observer that runs `f` the first time the merge offers it a
    /// key: a deterministic way to act IN THE MIDDLE of a compaction.
    struct MidMerge<F: FnMut() + Send>(Option<F>);

    impl<F: FnMut() + Send> crate::MergeObserver for MidMerge<F> {
        fn key_prefixes(&self) -> Vec<Vec<u8>> {
            Vec::new()
        }
        fn visit(&mut self, _key: &LogicalKey, _live: bool) {
            if let Some(mut f) = self.0.take() {
                f();
            }
        }
        fn finish(&mut self, _stamp: u64) {}
    }

    /// Spills run beside a compaction (the server's maintenance thread keeps
    /// spilling while a background compaction merges). One lands mid-merge
    /// and reaches a RESIDENT input; then a new segment is written, sealed and
    /// spilled. Nothing may be lost, and the directory must end with exactly
    /// the merged segment and the late one: the mid-merge file of an input is
    /// an input too, and goes.
    #[test]
    fn a_spill_beside_a_compaction_loses_nothing_and_leaks_no_file() {
        let s = Store::new();
        let dir = fresh_dir("spill_beside_compaction");
        let cache = crate::paged::BlockCache::new(1 << 20);
        let mut keys = Vec::new();
        sealed_batch(&s, 0, 200, &mut keys);
        sealed_batch(&s, 1, 200, &mut keys);
        s.spill_sealed_into(&dir, &cache).expect("spill");
        sealed_batch(&s, 2, 200, &mut keys); // resident: sealed, not spilled
        let late: Vec<(u32, Vec<u8>)> = (0..50u32)
            .map(|i| (1u32, format!("late-{i:03}").into_bytes()))
            .collect();
        let (s2, dir2, cache2, late2) = (s.clone(), dir.clone(), Arc::clone(&cache), late.clone());
        let mut obs = MidMerge(Some(move || {
            assert_eq!(s2.spill_sealed_into(&dir2, &cache2).expect("spill mid-merge"), 1);
            for (p, k) in &late2 {
                s2.put(&pfx(*p), k, StoredValue::Plain(vec![9; 8]))
                    .expect("late put");
            }
            s2.seal().expect("late seal");
            assert_eq!(s2.spill_sealed_into(&dir2, &cache2).expect("late spill"), 1);
        }));
        let (retired, dropped) = s
            .compact_paged_observed(&dir, &cache, Some(&mut obs))
            .expect("compact");
        assert_eq!((retired, dropped), (0, 0), "nothing to retire in fresh rows");
        keys.extend(late);
        for (p, k) in &keys {
            assert!(s.get(&pfx(*p), k).is_some(), "{} lost", String::from_utf8_lossy(k));
        }
        assert_eq!(s.segment_count(), 2, "the merged segment and the late one");
        let files = seg_files(&dir);
        assert_eq!(files.len(), 2, "{files:?}");
        assert!(files.iter().all(|f| f.ends_with(".seg")), "{files:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A spill writes with no latch held, so a compaction can absorb the
    /// resident segment while the spill is under way. The install must then
    /// install nothing, claim no WAL boundary, and leave no orphan file —
    /// whichever side of the compaction the spill's file was written on.
    ///
    /// - Written BEFORE the compaction: the compaction's own unlink of its
    ///   inputs takes the file (it is a file of an input).
    /// - Written AFTER it (planned before, written once the compaction had
    ///   unlinked its inputs): nothing but the install can see the orphan, so
    ///   the install must remove it.
    #[test]
    fn a_spill_whose_segment_was_compacted_away_installs_nothing() {
        for write_first in [true, false] {
            let s = Store::new();
            let dir = fresh_dir(if write_first { "spill_absorbed_w" } else { "spill_absorbed_c" });
            let cache = crate::paged::BlockCache::new(1 << 20);
            let mut keys = Vec::new();
            sealed_batch(&s, 0, 150, &mut keys);
            sealed_batch(&s, 1, 150, &mut keys);
            s.spill_sealed_into(&dir, &cache).expect("spill");
            sealed_batch(&s, 2, 150, &mut keys);
            let plan = s.spill_plan();
            assert_eq!(plan.len(), 1, "one resident segment planned");
            let written = if write_first {
                let w = Store::spill_write(&plan, &dir, &cache, s.inner_at_rest(), &BulkWrite::default()).expect("write");
                s.compact_paged_to_dir(&dir, &cache).expect("compact between write and install");
                w
            } else {
                s.compact_paged_to_dir(&dir, &cache).expect("compact between plan and write");
                Store::spill_write(&plan, &dir, &cache, s.inner_at_rest(), &BulkWrite::default()).expect("write")
            };
            let installed = s.spill_install(written);
            assert_eq!((installed.converted, installed.durable_below), (0, None), "write_first {write_first}");
            assert_eq!(installed.gave_back, 0, "write_first {write_first}: an absorbed segment gave back nothing here");
            assert_eq!(s.segment_count(), 1);
            let files = seg_files(&dir);
            assert_eq!(files.len(), 1, "write_first {write_first}: only the merged segment: {files:?}");
            for (p, k) in &keys {
                assert!(s.get(&pfx(*p), k).is_some(), "{} lost", String::from_utf8_lossy(k));
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A RUNNING SPILL SAYS WHAT IT WILL GIVE BACK, AND AN ABSORBED SEGMENT
    /// COUNTS UNTIL THE SPILL RETURNS (unit B, test 4b). From its plan until
    /// it returns a spill's resident segments are memory that leaves when it
    /// ends: `spill_holds` counts every planned segment, and the boundary of
    /// those still in the sealed set, by identity, or converted by its
    /// install. One a compaction merged away while the spill wrote leaves the
    /// set at that compaction's install, but its plan holds its memory until
    /// the spill returns, and the return gives it back; its boundary leaves
    /// at once, the spill making none of its records durable, and the
    /// install reports only what it converted.
    #[test]
    fn a_spills_holds_count_its_planned_segments_and_one_a_compaction_absorbs_until_it_returns() {
        // Converted: held from the plan until the spill returns.
        let s = Store::new();
        let dir = fresh_dir("spill_holds_converted");
        let cache = crate::paged::BlockCache::new(1 << 20);
        let mut keys = Vec::new();
        sealed_batch(&s, 0, 150, &mut keys);
        assert_eq!(s.spill_holds(), SpillHolds::default(), "no spill runs: nothing held");
        let plan = s.spill_plan();
        let resident = plan[0].as_resident().expect("planned segments are resident");
        let bytes = resident.resident_bytes();
        assert!(bytes > 150 * 40, "the measure counts at least the values: {bytes}");
        assert_eq!(s.resident_segment_bytes(), (1, bytes), "the memory line's figure is the same measure");
        let held = SpillPlanned::hold(&s, &plan);
        let holds = s.spill_holds();
        assert_eq!(holds.bytes, bytes, "a running spill holds its planned segment");
        assert_eq!(holds.log_upto, resident.log_upto(), "and names its seal's boundary");
        assert!(holds.log_bytes_upto > 0, "and the log's appended bytes at it");
        let written = Store::spill_write(&plan, &dir, &cache, s.inner_at_rest(), &BulkWrite::default()).expect("write");
        let installed = s.spill_install(written);
        assert_eq!(installed.converted, 1);
        assert_eq!(installed.gave_back, bytes, "the install reports what it converted");
        assert_eq!(installed.log_bytes_upto, holds.log_bytes_upto);
        assert_eq!(s.resident_segment_bytes(), (0, 0), "a converted segment is out of the sealed set");
        assert_eq!(s.spill_holds(), holds, "a converted segment counts as held until the spill returns");
        drop(held);
        assert_eq!(s.spill_holds(), SpillHolds::default(), "the spill ended: nothing held");
        assert_eq!(s.take_spill_reading().given_back, 0, "no pass counted: nothing given back");
        let _ = std::fs::remove_dir_all(&dir);

        // Absorbed: held until the spill returns, its boundary only until the
        // compaction installs; the return gives it back.
        for write_first in [true, false] {
            let s = Store::new();
            let dir = fresh_dir(if write_first { "spill_holds_absorbed_w" } else { "spill_holds_absorbed_c" });
            let cache = crate::paged::BlockCache::new(1 << 20);
            let mut keys = Vec::new();
            sealed_batch(&s, 0, 150, &mut keys);
            sealed_batch(&s, 1, 150, &mut keys);
            s.spill_sealed_into(&dir, &cache).expect("spill");
            sealed_batch(&s, 2, 150, &mut keys);
            let plan = s.spill_plan();
            assert_eq!(plan.len(), 1, "one resident segment planned");
            let bytes = plan[0].as_resident().expect("resident").resident_bytes();
            let pass = s.log_release_pass(0);
            let held = SpillPlanned::hold(&s, &plan);
            assert_eq!(s.spill_holds().bytes, bytes, "write_first {write_first}: held while the spill runs");
            assert!(s.spill_holds().log_upto > 0, "write_first {write_first}: the fixture: its seal's boundary");
            let written = if write_first {
                let w = Store::spill_write(&plan, &dir, &cache, s.inner_at_rest(), &BulkWrite::default()).expect("write");
                s.compact_paged_to_dir(&dir, &cache).expect("compact between write and install");
                w
            } else {
                s.compact_paged_to_dir(&dir, &cache).expect("compact between plan and write");
                Store::spill_write(&plan, &dir, &cache, s.inner_at_rest(), &BulkWrite::default()).expect("write")
            };
            assert_eq!(
                s.spill_holds(),
                SpillHolds { bytes, log_upto: 0, log_bytes_upto: 0 },
                "write_first {write_first}: an absorbed segment counts until the spill returns, its boundary not at all"
            );
            let installed = s.spill_install(written);
            assert_eq!(installed.gave_back, 0, "write_first {write_first}: the install converted nothing");
            assert_eq!(s.spill_holds().bytes, bytes, "write_first {write_first}: held until the spill returns");
            let _ = s.take_spill_reading();
            drop(held);
            assert_eq!(s.spill_holds(), SpillHolds::default(), "write_first {write_first}: the spill returned");
            let reading = s.take_spill_reading();
            assert_eq!(reading.given_back, bytes, "write_first {write_first}: the return gave back the absorbed segment");
            assert_eq!(s.log_release_pending().map(|p| p.log_upto), Some(0), "write_first {write_first}: and no boundary");
            drop(pass);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A SPILL THAT FAILS HOLDS NOTHING BACK ONCE IT RETURNS (unit B, test
    /// 4). Its give-back counts from its plan, as the phase it tells there
    /// shows, and a write that fails clears it on the way out: a reclaim
    /// that counted it after would hold back memory nothing will free. Its
    /// segments stay resident, so its return gives nothing back.
    #[test]
    fn a_spill_that_fails_holds_nothing_back_once_it_returns() {
        let s = Store::new();
        let cache = crate::paged::BlockCache::new(1 << 20);
        let mut keys = Vec::new();
        sealed_batch(&s, 0, 150, &mut keys);
        let bytes = s.resident_segment_bytes().1;
        let seen = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (heard, watched) = (Arc::clone(&seen), s.clone());
        s.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
            if phase == SPILL_PLANNED_PHASE {
                heard.store(watched.spill_holds().bytes, std::sync::atomic::Ordering::Relaxed);
            }
        })));
        let missing = fresh_dir("spill_holds_failed").join("no such directory");
        let pass = s.log_release_pass(0);
        assert!(s.spill_sealed_into_report(&missing, &cache).is_err(), "the premise: the write fails");
        s.set_phase_hook(None);
        assert_eq!(seen.load(std::sync::atomic::Ordering::Relaxed), bytes, "held from the plan");
        assert_eq!(s.spill_holds(), SpillHolds::default(), "a failed spill still held its plan");
        assert_eq!(s.resident_segment_bytes(), (1, bytes), "the segment stays resident");
        assert_eq!(s.take_spill_reading().given_back, 0, "a failed spill gave back a segment that stays resident");
        drop(pass);
    }

    /// A PASS THAT RELEASES THE LOG IS SAID UNTIL IT IS LET GO OF, AND WHAT IT
    /// GIVES BACK IS TAKEN ONCE (unit B). While it counts, its spill's return
    /// gives back what the install converted and records the boundary it
    /// made durable, and a release of the log gives back what it released; a
    /// release before the pass, or after it is let go of, gives back nothing.
    /// The owner tells the pass when its spill returned; the memory reclaim
    /// reads the pass and takes what was given back, once.
    #[test]
    fn a_log_release_pass_is_said_until_let_go_and_its_give_back_is_taken_once() {
        let s = Store::new();
        let dir = fresh_dir("release_pass");
        let cache = crate::paged::BlockCache::new(1 << 20);
        let mut keys = Vec::new();
        sealed_batch(&s, 0, 150, &mut keys);
        let bytes = s.resident_segment_bytes().1;
        assert!(s.truncate_log_below(s.log_len()) > 0, "the fixture: a release before the pass");
        assert_eq!(s.log_release_pending(), None);
        let pass = s.log_release_pass(0);
        let pending = s.log_release_pending().expect("a pass under way");
        assert_eq!((pending.window, pending.installed_ms, pending.log_upto), (0, 0, 0));
        assert_eq!(s.take_spill_reading().given_back, 0, "a release before the pass was given back");

        let report = s.spill_sealed_into_report(&dir, &cache).expect("spill");
        assert_eq!((report.converted, report.gave_back), (1, bytes));
        let boundary = report.durable_below.expect("the seal's boundary");
        let pending = s.log_release_pending().expect("still under way");
        assert_eq!(
            (pending.installed_ms, pending.log_upto, pending.log_bytes_upto),
            (0, boundary, report.log_bytes_upto),
            "the spill's return recorded the boundary it made durable"
        );
        pass.installed(&report, 77);
        let pending = s.log_release_pending().expect("still under way");
        assert_eq!((pending.installed_ms, pending.log_upto, pending.log_bytes_upto), (77, boundary, report.log_bytes_upto));

        sealed_batch(&s, 1, 10, &mut keys);
        let released = s.log_bytes().released();
        assert!(s.truncate_log_below(s.log_len()) > 0, "the fixture: the pass's release drops entries");
        let release = s.log_bytes().released() - released;
        let reading = s.take_spill_reading();
        assert_eq!(reading.given_back, bytes + release, "the spill's return's and the release's");
        assert_eq!(reading.holds, SpillHolds::default(), "the spill returned: nothing held");
        assert_eq!(s.take_spill_reading().given_back, 0, "taken once");

        drop(pass);
        assert_eq!(s.log_release_pending(), None, "let go of: no pass");
        sealed_batch(&s, 2, 10, &mut keys);
        assert!(s.truncate_log_below(s.log_len()) > 0, "the fixture: a release after the pass");
        assert_eq!(s.take_spill_reading().given_back, 0, "a release after the pass was given back");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A SPAN WALK'S WINDOW EDGES ARE NO PHASE OF THE STORE'S. A server
    /// installs a phase hook on a paged store that logs every phase it is
    /// told; told of each window edge, it logged a line for every window of
    /// every walk beside the tail's versions — a walk of a loaded server's
    /// 7,968,693 nodes crosses thousands of edges — and a hook told so ran
    /// with the tail's latches held on the borrow path.
    #[test]
    fn a_span_walk_tells_the_phase_hook_of_no_window_edge() {
        let s = Store::new();
        let dir = fresh_dir("span_window_phase");
        let cache = crate::paged::BlockCache::new(1 << 20);
        let mut keys = Vec::new();
        sealed_batch(&s, 0, 2_000, &mut keys);
        sealed_batch(&s, 1, 2_000, &mut keys);
        s.spill_sealed_into(&dir, &cache).expect("spill");
        s.put(&pfx(1), b"k-2-00000", StoredValue::Plain(vec![2; 40])).expect("a tail version");
        assert!(s.tail_versions() > 0, "the premise: the tail holds versions");
        s.set_span_window_blocks(1);
        let heard = Arc::new(std::sync::Mutex::new(Vec::new()));
        let h = Arc::clone(&heard);
        s.set_phase_hook(Some(Arc::new(move |p: &'static str| h.lock().expect("lock").push(p))));
        // The edges are a test's hook's: it hears them all.
        let edges = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let e = Arc::clone(&edges);
        s.set_span_window_hook(Some(Arc::new(move || {
            e.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        })));
        let _ = take_span_window_rows_peak();
        let walked = s.count_at(&pfx(1), b"", u64::MAX);
        let peak = take_span_window_rows_peak();
        s.set_phase_hook(None);
        s.set_span_window_hook(None);
        assert_eq!(walked, 4_001, "every row once");
        assert!(peak > 0 && peak < 2_000, "the premise: the walk crossed window edges, holding {peak} rows at once");
        assert!(
            edges.load(std::sync::atomic::Ordering::Relaxed) > 1,
            "the span window hook was told of {} edge(s)",
            edges.load(std::sync::atomic::Ordering::Relaxed)
        );
        let heard = heard.lock().expect("lock");
        assert!(
            heard.is_empty(),
            "the phase hook, which a server logs, was told of {} window edge(s) of one walk: {:?}",
            heard.len(),
            heard.first()
        );
        drop(heard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The phase hook hears a paged compaction's phases in the order they
    /// happen, once each, and a store without one compacts the same.
    #[test]
    fn a_paged_compaction_tells_its_phases_in_order() {
        let s = Store::new();
        let dir = fresh_dir("phase_hook");
        let cache = crate::paged::BlockCache::new(1 << 20);
        let mut keys = Vec::new();
        sealed_batch(&s, 0, 100, &mut keys);
        sealed_batch(&s, 1, 100, &mut keys);
        s.spill_sealed_into(&dir, &cache).expect("spill");
        let heard = Arc::new(std::sync::Mutex::new(Vec::new()));
        let h = Arc::clone(&heard);
        s.set_phase_hook(Some(Arc::new(move |p: &'static str| h.lock().expect("lock").push(p))));
        s.compact_paged_to_dir(&dir, &cache).expect("compact");
        assert_eq!(
            *heard.lock().expect("lock"),
            [
                "compaction merged",
                "compaction synced",
                "compaction opened",
                "compaction swapped",
                "compaction inputs unlinked"
            ]
        );
        s.set_phase_hook(None);
        sealed_batch(&s, 2, 100, &mut keys);
        s.spill_sealed_into(&dir, &cache).expect("spill");
        s.compact_paged_to_dir(&dir, &cache).expect("compact");
        assert_eq!(heard.lock().expect("lock").len(), 5, "a removed hook hears nothing");
        for (p, k) in &keys {
            assert!(s.get(&pfx(*p), k).is_some(), "{} lost", String::from_utf8_lossy(k));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A crash mid-write leaves a segment file that was never published (its
    /// rename never ran). Opening the directory removes it, and nothing else.
    #[test]
    fn opening_a_paged_directory_removes_unpublished_segment_files() {
        let s = Store::new();
        let dir = fresh_dir("open_removes_tmp");
        let cache = crate::paged::BlockCache::new(1 << 20);
        let mut keys = Vec::new();
        sealed_batch(&s, 0, 100, &mut keys);
        s.spill_sealed_into(&dir, &cache).expect("spill");
        std::fs::write(dir.join("seg-00000000000000000099.segtmp"), b"partial").expect("tmp");
        std::fs::write(dir.join("seg-00000000000000000098.tmp"), b"partial").expect("tmp");
        std::fs::write(dir.join("notes.tmp"), b"not a segment").expect("other");
        let (re, _cache) = Store::open_paged_dir(&dir, 1 << 20).expect("open");
        let files = seg_files(&dir);
        assert_eq!(files.len(), 1, "{files:?}");
        assert!(files[0].ends_with(".seg"));
        assert!(dir.join("notes.tmp").exists(), "only segment temp files are removed");
        for (p, k) in &keys {
            assert!(re.get(&pfx(*p), k).is_some(), "{} lost", String::from_utf8_lossy(k));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spill_sealed_into_is_idempotent_and_reads_through_the_callers_cache() {
        let s = Store::new();
        let mut keys: Vec<(u32, Vec<u8>)> = Vec::new();
        for i in 0..300u32 {
            let k = format!("k-{i:05}").into_bytes();
            s.put(&pfx(1), &k, StoredValue::Plain(vec![(i % 251) as u8; 50]))
                .expect("put");
            keys.push((1, k));
        }
        s.seal().expect("seal 1");
        // A second segment so a multi-segment spill is exercised.
        for i in (0..300u32).step_by(4) {
            let k = format!("k-{i:05}").into_bytes();
            s.put(&pfx(1), &k, StoredValue::Plain(vec![0xEE; 5]))
                .expect("overwrite");
        }
        s.seal().expect("seal 2");
        let want = capture(&s, &keys);
        let want_segs = s.segment_count();

        let dir = fresh_dir("spill_sealed_into");
        // ONE caller-held cache, far smaller than the data, shared by both
        // spills — the shared-budget property this method exists for (unlike
        // `into_paged`, which mints a cache per call).
        let cache = crate::paged::BlockCache::new(4 * 1024);
        assert_eq!(
            s.spill_sealed_into(&dir, &cache).expect("spill"),
            want_segs,
            "every resident segment spills"
        );
        assert_eq!(
            s.spill_sealed_into(&dir, &cache).expect("re-spill"),
            0,
            "a repeated spill must find nothing resident (idempotent)"
        );
        assert!(
            s.sealed_segments_for_test()
                .iter()
                .all(|seg| seg.as_resident().is_none()),
            "spill left a resident segment"
        );
        // The cache handle is not observable through a segment, so sharing is
        // proven behaviourally: reads answer identically AND fault in through
        // the tiny caller budget — nothing resident is left to answer from.
        let (_, trace) = engram_observe::with_trace(|| {
            let after = capture(&s, &keys);
            assert_eq!(want.0, after.0, "spill changed point-read results");
            assert_eq!(want.1, after.1, "spill changed scan results");
        });
        assert!(
            trace
                .counters()
                .get("paged.block cache miss")
                .copied()
                .unwrap_or(0)
                > 0,
            "no fault-ins — reads did not go through the caller's cache"
        );

        // The files stand alone: a COPY opens durably with identical reads.
        let copy = fresh_dir("spill_sealed_into_copy");
        for entry in std::fs::read_dir(&dir).expect("read spill dir") {
            let p = entry.expect("entry").path();
            std::fs::copy(&p, copy.join(p.file_name().expect("name"))).expect("copy seg");
        }
        let (reopened, _cache) = Store::open_paged_dir(&copy, 4 * 1024).expect("open copy");
        assert_eq!(
            reopened.segment_count(),
            want_segs,
            "the copy reopened a different number of segments"
        );
        let got = capture(&reopened, &keys);
        assert_eq!(want.0, got.0, "copied-dir point reads differ");
        assert_eq!(want.1, got.1, "copied-dir scans differ");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&copy);
    }
}

#[cfg(test)]
mod purge_against_pins {
    //! A history purge and the pins below its cut (the review of ledgers
    //! L-2095 and L-2102, and of their fix): a pass is judged by the lowest
    //! of the full compactions noted since its take, a purge of dropped rows
    //! is not held back by a pin, and no view is taken beneath a purge's cut
    //! once it is asked.
    use super::{Store, StoredValue};
    use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};

    fn at(realm: u32) -> KeyPrefix {
        KeyPrefix {
            realm: Realm(realm),
            namespace: Namespace(1),
            kind: Kind::NODE,
            partition: Partition(0),
        }
    }

    fn put(store: &Store, realm: u32, i: u32) {
        store
            .put(&at(realm), &i.to_be_bytes(), StoredValue::Plain(b"v".to_vec()))
            .expect("put");
    }

    /// TWO FULL COMPACTIONS NOTED UNDER ONE TAKE, THE LATER HELD BELOW THE
    /// CUT, LEAVE THE PASS OWED. An earlier pass's compaction that retires
    /// after the next take is noted under it, above the new cut, though its
    /// input lacks what the new purge's callers wrote; the new pass's own
    /// compaction is held below the cut by a pin. Judged by the higher, the
    /// pass was served and its record removed, the old values still in the
    /// files.
    #[test]
    fn a_full_compaction_held_below_the_cut_leaves_the_pass_owed_whatever_else_was_noted_under_its_take() {
        let store = Store::new();
        put(&store, 1, 1);
        store.request_history_purge();
        assert!(store.take_history_purge(), "the premise: the purge is taken");
        let pass = store.history_purge_pass();
        assert!(pass.cut >= 1, "the premise: the purge's cut is at the first commit or above");
        store.note_full_retirement(pass.cut + 1);
        store.note_full_retirement(pass.cut - 1);
        assert!(
            !store.history_purge_done(pass),
            "a pass whose own compaction a pin held below its cut was taken as served, by another compaction noted \
             under its take above the cut"
        );
    }

    /// A PURGE OF DROPPED ROWS IS NOT HELD BACK BY A PIN. A reader pins a
    /// point before an `ENCRYPT`'s purge is asked, which holds the purge's
    /// pass; a shred asked meanwhile, whose rows go whatever the watermark,
    /// has the pass run; and once that pass ends, the pin holds the purge
    /// that is left owed again.
    #[test]
    fn a_purge_of_dropped_rows_is_not_held_back_by_a_pin_below_another_purges_cut() {
        let store = Store::new();
        put(&store, 1, 1);
        put(&store, 2, 1);
        let pin = store.pin_snapshot();
        put(&store, 1, 2);
        store.request_history_purge_of(Realm(1), Namespace(1));
        assert!(store.take_history_purge(), "the premise: the purge is taken");
        assert!(store.history_purge_held_by_a_pin(), "the premise: the pin holds the purge with a cut");
        store.drop_realm_rows(Realm(2));
        assert!(store.take_history_purge(), "the premise: the shred asks a purge");
        assert!(
            !store.history_purge_held_by_a_pin(),
            "a shred's purge, which drops its rows whatever the watermark, waited behind a pin below another \
             purge's cut"
        );
        let pass = store.history_purge_pass();
        store.seal();
        store.compact_all();
        assert!(!store.history_purge_done(pass), "the premise: the pin held the pass below the cut it serves");
        assert!(store.history_purge_held_by_a_pin(), "with the shred's rows gone, the pin holds the purge left owed");
        drop(pin);
        assert!(!store.history_purge_held_by_a_pin(), "the pin let go of, the purge runs");
    }

    /// NO VIEW IS TAKEN BENEATH A PURGE'S CUT ONCE IT IS ASKED. A view below
    /// the cut would hold the purge's pass for as long as it lived, and one
    /// after another, any tenant's, for ever: refused, the pass waits only on
    /// the pins taken before the ask. At the cut and above, a view is taken.
    #[test]
    fn no_point_in_time_view_is_taken_beneath_a_purges_cut_once_it_is_asked() {
        let store = Store::new();
        put(&store, 1, 1);
        let point = store.now_ts();
        put(&store, 1, 2);
        assert!(store.as_of(point).is_ok(), "the premise: a view at the point is taken before the purge");
        store.request_history_purge_of(Realm(1), Namespace(1));
        let cut = store.now_ts();
        assert!(
            store.as_of(point).is_err(),
            "a view beneath an owed purge's cut was taken: it holds the purge back for as long as it lives"
        );
        assert!(store.as_of(cut).is_ok(), "a view at the purge's cut is taken");
        assert!(!store.history_purge_held_by_a_pin(), "a view at the cut does not hold the purge");
    }
}

#[cfg(test)]
mod log_kept_whole {
    //! Whether the commit log in memory is the store's whole history,
    //! answered without its latch (ledger L-2032).
    use super::{Store, StoredValue};
    use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};

    /// A CHANGE FEED'S SHARE IS ANSWERED WHILE ANOTHER HOLDS THE LOG LATCH.
    /// The change feed's index of a graph's log asked whether the log was
    /// still whole through the latch, on paths that read no store — a share
    /// lowered under the lock every LOGON takes, and every build's charge —
    /// so each waited on a history purge's install, which holds the latch
    /// through its swap. Here another thread holds the latch, as an install
    /// does, while the question is asked: it is answered, as the log stood
    /// when the last hold ended; and once records are released, the answer
    /// changes as the release lets the latch go.
    #[test]
    fn whether_the_log_is_whole_is_answered_while_another_holds_its_latch() {
        let store = Store::new();
        let at = KeyPrefix {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: Kind::NODE,
            partition: Partition(0),
        };
        for i in 0..4u32 {
            store.put(&at, &i.to_be_bytes(), StoredValue::Plain(b"v".to_vec())).expect("put");
        }
        assert!(store.log_kept_whole(), "the premise: nothing was released");
        let (held, release) = (std::sync::mpsc::channel(), std::sync::mpsc::channel::<()>());
        std::thread::scope(|s| {
            let st = &store;
            s.spawn(move || {
                let latch = st.log_mut();
                held.0.send(()).expect("say it is held");
                let _ = release.1.recv();
                drop(latch);
            });
            held.1.recv().expect("the latch held");
            let (asked, answered) = std::sync::mpsc::channel();
            s.spawn(move || {
                let _ = asked.send(st.log_kept_whole());
            });
            let whole = answered.recv_timeout(std::time::Duration::from_secs(10));
            release.0.send(()).expect("let the latch go");
            assert_eq!(
                whole,
                Ok(true),
                "whether the log is whole waited on another thread's hold of the log latch"
            );
        });
        assert!(store.truncate_log_below(2) > 0, "the premise: records were released");
        assert!(!store.log_kept_whole(), "a log whose records were released was answered as whole");
        assert_eq!(store.log_kept_whole(), store.log_earliest() == 0 && store.log_history_floor() == 0);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod a_failed_sync_tests {
    use super::*;

    const PREFIX: KeyPrefix = KeyPrefix {
        realm: engram_key::Realm(1),
        namespace: engram_key::Namespace(1),
        kind: engram_key::Kind::KV,
        partition: engram_key::Partition(1),
    };

    /// A SYNC AFTER ONE THAT FAILED IS REFUSED, though the file would take it:
    /// the system says a failed write-back once, and what it dropped is not on
    /// the disk. A device that syncs nothing stands in for the failure.
    #[test]
    fn a_sync_after_one_that_failed_is_refused() {
        let dir = std::env::temp_dir().join(format!("engram-failed-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (store, _cache) = Store::open_paged_dir_with_wal(&dir, 1 << 20, &dir.join("engram.wal")).expect("open");
        store.set_group_commit(true);
        let put = |v: &[u8]| {
            store.put(&PREFIX, b"k", StoredValue::Plain(v.to_vec())).expect("put");
        };
        put(b"one");
        let null = std::fs::File::open("/dev/null").expect("the null device");
        let file = store.inner.group.lock().expect("the group").file.replace(null).expect("the log's file");
        assert!(store.sync_pending().is_err(), "the premise: a sync of the null device fails");
        store.inner.group.lock().expect("the group").file = Some(file);
        assert!(store.sync_pending().is_err(), "a sync succeeded after one that failed");
        assert!(store.durability_lost().is_some());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
