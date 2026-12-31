//! L4 — the commit log. One artifact, four requirements.
//!
//! Replication ships it, tamper-evidence hashes it, CDC tails it, PITR replays
//! it. It must precede all four, because **a hash chain added later cannot
//! attest to any history predating it** — there is no retrofit for provenance.
//!
//! # The header/payload split is the design
//!
//! > Ciphertext payloads with plaintext routing headers only — otherwise
//! > destroying a DEK does not shred that tenant's data from the log at any
//! > replication site, and log retention becomes the binding constraint on
//! > shred latency.
//!
//! Every entry is a [`RoutingHeader`] plus an opaque payload. The header
//! carries only structural, typed fields — realm, namespace, kind, partition,
//! op, commit ts — the same closed set the key encoding's sealed trait allows,
//! so user data cannot ride in it by construction. The payload is bytes the
//! log never interprets. When L8 lands, "payload" means "ciphertext under the
//! tenant DEK" and NOTHING about this format changes: the flip from plaintext
//! to ciphertext is policy, not migration.
//!
//! The consequence worth spelling out: **destroying a DEK shreds that tenant
//! from every copy of the log at once** — local, replicas, archives — because
//! what those copies hold was never readable without the key. Retention stops
//! being the binding constraint on shred latency.
//!
//! # Verification never needs a key
//!
//! The chain hashes ciphertext as it stands. A replication site can therefore
//! verify integrity — every entry, the whole chain — while being structurally
//! unable to read a byte of tenant data. Integrity and confidentiality do not
//! trade against each other here, and the test pinning it is
//! `verification_requires_no_key`.
//!
//! # What a chain can and cannot attest
//!
//! Any in-place mutation or reorder breaks every subsequent hash. What a chain
//! CANNOT detect on its own is **truncation**: a prefix of a valid chain is a
//! valid chain. Detecting it requires comparing against an externally attested
//! head — which is exactly the plan's root-beacon requirement, and why
//! [`ChainVerify::Intact`]'s `head` is a value to publish, not an internal.
//!
//! Nor can a chain alone say who wrote it: it is not keyed, so anyone who can
//! write the file can append a record, or change one and recompute every hash
//! after it. A store that seals at rest therefore has its log append a
//! **keyed beacon** ([`Kind::LOG_BEACON`]) each time it makes a batch of
//! records durable — before the sync, in the same write — carrying a MAC of
//! the chain so far under a key the file does not hold (remediation plan
//! NEW-4). A record changed or inserted before a beacon makes that beacon fail
//! to authenticate ([`walk_beacons`]); a record after the last beacon is one
//! no sync covered, so nothing acknowledged it. Verifying the CHAIN still
//! needs no key, and a keyless replica keeps verifying it as before.

#![forbid(unsafe_code)]

pub mod placement;
pub use placement::{WAL_DIR_MARKER, WAL_FILE, WAL_OWNER_MARKER, place_wal, wal_path};
mod point;
pub use point::{LOG_POINT_FILE, LogPoint, PointNotWhole, log_point_path};
mod released;
pub use released::{ReleaseStamps, Released, Unattributed, release_stamps_path};
mod window;
pub use window::{WindowInstalled, WindowRewrite};

use engram_key::{Kind, Namespace, Partition, Realm};
use engram_observe::{Canary, Gate, Registration, Subsystem, counted, sometimes};

/// What an entry did. The CDC consumer's discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// A value was written.
    Put,
    /// A tombstone was written.
    Delete,
}

impl Op {
    fn byte(self) -> u8 {
        match self {
            Op::Put => 1,
            Op::Delete => 2,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Op::Put),
            2 => Some(Op::Delete),
            _ => None,
        }
    }
}

/// The plaintext part of an entry: everything replication and routing need,
/// and nothing a user typed.
///
/// Fields are the same closed structural set the key encoding admits. There is
/// no `bytes`/`extra` field on purpose — an open field on the plaintext side
/// of this split is where a payload byte would eventually leak in, one
/// convenient logging patch at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutingHeader {
    /// Tenant.
    pub realm: Realm,
    /// Namespace within the realm.
    pub namespace: Namespace,
    /// The key's KIND.
    pub kind: Kind,
    /// Partition.
    pub partition: Partition,
    /// What happened.
    pub op: Op,
    /// The store's commit timestamp for this write.
    pub commit_ts: u64,
    /// More records of this COMMIT follow this one: set on every record of a
    /// multi-write commit but its last. A crash between two of a commit's
    /// appends can leave a chain-valid prefix of it on disk, and a prefix of
    /// a chain is itself a valid chain — this bit is how recovery tells a
    /// commit whose records all arrived from one a crash cut short (see
    /// [`complete_prefix`]). Encoded as the op byte's high bit.
    pub continues: bool,
}

/// Encoded header length: 4+4+1+4+1+8.
pub const HEADER_LEN: usize = 22;

/// The op byte's bit for [`RoutingHeader::continues`].
const CONTINUES_BIT: u8 = 0x80;

/// How many of `entries` end on a COMPLETE commit: all of them, unless the
/// last says more of its commit follow — a commit a crash cut short between
/// two of its appends. Then its surviving records are dropped back to the
/// first of them: every record of one commit carries its timestamp and was
/// appended under one latch, so they are contiguous.
///
/// Such a commit was never acknowledged — its one sync had not run — so
/// dropping it is the torn-record rule applied to the commit rather than to
/// the record: a transaction is all or nothing across a crash too.
///
/// What is kept ends on a record that says nothing more follows, or is
/// empty: a crash cuts at most one commit short, but a file that ends on two
/// — written so, or damaged — would otherwise keep the first of them, half a
/// commit, replayed at one open and dropped at the next.
#[must_use]
pub fn complete_prefix(entries: &[Entry]) -> usize {
    let mut n = entries.len();
    while n > 0 && entries[n - 1].header.continues {
        let ts = entries[n - 1].header.commit_ts;
        while n > 0 && entries[n - 1].header.commit_ts == ts {
            n -= 1;
        }
    }
    n
}

/// Past any sequence number or commit timestamp a log holds: half the `u64`
/// range. A store counts both up from where it starts, one per record and
/// one per commit, so no log comes near it — at a billion commits a second it
/// is centuries away — and a file that names one past it was crafted or
/// damaged, and is refused by name. Below it, a count kept from a file has
/// room left: one past the last value is never past the end of a `u64`.
pub const COUNTER_LIMIT: u64 = 1 << 63;

impl RoutingHeader {
    /// Encode. Big-endian, matching the key encoding's discipline.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&self.realm.0.to_be_bytes());
        out[4..8].copy_from_slice(&self.namespace.0.to_be_bytes());
        out[8] = self.kind.byte();
        out[9..13].copy_from_slice(&self.partition.0.to_be_bytes());
        out[13] = self.op.byte() | if self.continues { CONTINUES_BIT } else { 0 };
        out[14..22].copy_from_slice(&self.commit_ts.to_be_bytes());
        out
    }

    /// Decode. Refuses an unknown op byte — an op is not skippable content,
    /// it is the instruction a replayer executes.
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() != HEADER_LEN {
            return None;
        }
        Some(RoutingHeader {
            realm: Realm(u32::from_be_bytes(buf[0..4].try_into().ok()?)),
            namespace: Namespace(u32::from_be_bytes(buf[4..8].try_into().ok()?)),
            kind: Kind::from_byte(buf[8]),
            partition: Partition(u32::from_be_bytes(buf[9..13].try_into().ok()?)),
            op: Op::from_byte(buf[13] & !CONTINUES_BIT)?,
            commit_ts: u64::from_be_bytes(buf[14..22].try_into().ok()?),
            continues: buf[13] & CONTINUES_BIT != 0,
        })
    }
}

/// One committed entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Position in the log, dense from 0.
    pub seq: u64,
    /// The plaintext routing header.
    pub header: RoutingHeader,
    /// Opaque payload. Ciphertext once L8 lands; the log never looks inside.
    pub payload: Vec<u8>,
    /// `BLAKE3(prev_hash ‖ seq ‖ header ‖ payload_digest)` where
    /// `payload_digest = BLAKE3(payload_len ‖ payload)` — see [`payload_digest`].
    pub hash: [u8; 32],
}

/// Domain separation for the genesis hash: an empty log's head is a constant
/// derived from this, never all-zeroes — a zeroed head is the most likely
/// corruption and must not verify.
const GENESIS_DOMAIN: &[u8] = b"engram-log-v1-genesis";

fn genesis_hash() -> [u8; 32] {
    *blake3::hash(GENESIS_DOMAIN).as_bytes()
}

/// The digest of one payload, `BLAKE3(payload_len ‖ payload)` — the part of an
/// entry's hash that does NOT depend on its predecessor.
///
/// The chain is `prev ‖ seq ‖ header ‖ digest`, in two hashes rather than one,
/// so a writer can hash its payload — the bulk of the work — BEFORE it takes
/// the log latch, and the serialised section is a 40-byte hash. With the
/// payload hashed under the latch, eight writers on disjoint keys did less
/// work than one. The length is hashed BEFORE the payload so `(A, B)` and
/// `(AB, "")` in adjacent fields cannot collide — the classic concatenation
/// ambiguity, now inside the digest.
pub fn payload_digest(payload: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&(payload.len() as u64).to_be_bytes());
    h.update(payload);
    *h.finalize().as_bytes()
}

// ─── Keyed beacons (remediation plan NEW-4) ─────────────────────────────────

/// A MAC over bytes under a key the log never holds: the store's integrity
/// key, handed in by a store that seals at rest. The log asks it to
/// authenticate a beacon and to check one, and learns nothing of the key.
pub type BeaconMac = std::sync::Arc<dyn Fn(&[u8]) -> [u8; 32] + Send + Sync>;

/// The namespace a beacon is routed under — no graph's, so no tenant's
/// change feed, which reads its own namespace's records, ever meets one.
pub const BEACON_NS: Namespace = Namespace(0xFFFF_FFFD);

/// A beacon payload's first bytes. Chosen so a reader that does not know
/// beacons and decodes the payload as a store record (`body_len | body |
/// value`) finds a body length past its end and refuses it, rather than
/// replaying a beacon as a row.
const BEACON_MAGIC: [u8; 8] = *b"ENGRBCN1";

/// The domain a beacon's MAC is computed under.
const BEACON_DOMAIN: &[u8] = b"engram-wal-beacon-v1";

/// A beacon payload: magic, its kind, the chain length it covers, its MAC.
const BEACON_PAYLOAD_LEN: usize = 8 + 1 + 8 + 32;

/// What a beacon attests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeaconKind {
    /// The records before it are the store's own: the beacon a sync appends.
    Batch,
    /// The records before it were in the directory when it was opted in to
    /// encryption at rest, and are adopted as its own — the one beacon under
    /// which a record may hold a value in the clear (remediation plan M20).
    Adoption,
}

impl BeaconKind {
    fn byte(self) -> u8 {
        match self {
            BeaconKind::Batch => 1,
            BeaconKind::Adoption => 2,
        }
    }
}

/// Whether a record is a beacon rather than a row. A replayer skips it as a
/// row whether or not it can check it: it carries no value, only the MAC.
pub fn is_beacon(header: &RoutingHeader) -> bool {
    header.kind == Kind::LOG_BEACON
}

/// What a beacon's MAC covers: its kind, the chain's length before it, and
/// the chain's head there.
fn beacon_body(kind: u8, len: u64, head: &[u8; 32]) -> Vec<u8> {
    let mut b = Vec::with_capacity(BEACON_DOMAIN.len() + 1 + 8 + 32);
    b.extend_from_slice(BEACON_DOMAIN);
    b.push(kind);
    b.extend_from_slice(&len.to_be_bytes());
    b.extend_from_slice(head);
    b
}

/// What the beacons among a log's records attest ([`walk_beacons`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeaconWalk {
    /// How many of the records, from the first, a beacon covers — the last
    /// authentic beacon included. Records after them no sync covered.
    pub covered: usize,
    /// How many of the records, from the first, the last adoption beacon
    /// covers ([`BeaconKind::Adoption`]): the only ones that may hold a value
    /// in the clear. Zero when there is none.
    pub adopted: usize,
    /// How many of the records, from the first, the FIRST adoption beacon
    /// covers: what the first opt-in under these keys adopted, which a later
    /// opt-in — the first one interrupted — adopts in the clear again, and
    /// before which no record may hold a value sealed at rest. Zero when
    /// there is none.
    pub first_adopted: usize,
}

/// A beacon that does not authenticate under the key it is checked with —
/// the records before it were changed, or it was not written with that key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgedBeacon {
    /// The beacon's sequence number.
    pub seq: u64,
}

/// A run of records whose hash chain was recomputed from its anchor: what
/// [`walk_beacons`] walks (ledger L-2045). A beacon authenticates the hash
/// of the record before it, so a walk over the hashes records merely carry
/// let a record changed under its stored hash pass; this is built only by
/// [`VerifiedRun::verify`], which recomputes every one, and a prefix of it.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedRun<'a> {
    anchor: WalAnchor,
    entries: &'a [Entry],
}

impl<'a> VerifiedRun<'a> {
    /// `entries` from `anchor`, where every record's hash is the one its
    /// sequence, header and payload give after the record before it, and the
    /// sequence runs on from the anchor unbroken; the first fault otherwise.
    pub fn verify(anchor: WalAnchor, entries: &'a [Entry]) -> Result<VerifiedRun<'a>, ChainFault> {
        match CommitLog::verify_entries_from(anchor, entries) {
            ChainVerify::Intact { .. } => Ok(VerifiedRun { anchor, entries }),
            ChainVerify::Broken { seq } => Err(ChainFault::Broken { seq }),
            ChainVerify::SequenceGap { expected, found } => Err(ChainFault::SequenceGap { expected, found }),
        }
    }

    /// Where the run starts.
    #[must_use]
    pub fn anchor(&self) -> WalAnchor {
        self.anchor
    }

    /// Its records.
    #[must_use]
    pub fn entries(&self) -> &'a [Entry] {
        self.entries
    }

    /// Its first `n` records, a run as verified as it is.
    #[must_use]
    pub fn prefix(&self, n: usize) -> VerifiedRun<'a> {
        VerifiedRun {
            anchor: self.anchor,
            entries: &self.entries[..n.min(self.entries.len())],
        }
    }
}

/// Why a run is no [`VerifiedRun`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainFault {
    /// The record at `seq` does not hash to the hash it carries after the
    /// record before it.
    Broken {
        /// Its sequence number.
        seq: u64,
    },
    /// A record's sequence number is not the next one.
    SequenceGap {
        /// The sequence number due.
        expected: u64,
        /// The one found.
        found: u64,
    },
}

impl std::fmt::Display for ChainFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChainFault::Broken { seq } => write!(f, "the record at {seq} does not hash to the hash it carries"),
            ChainFault::SequenceGap { expected, found } => write!(f, "record {found} where {expected} was due"),
        }
    }
}

/// Check every beacon among `run`'s records with `mac`: each must
/// authenticate the chain before it, as the records hash to it. Returns how
/// far the beacons reach, or the first that does not authenticate.
pub fn walk_beacons(run: &VerifiedRun<'_>, mac: &dyn Fn(&[u8]) -> [u8; 32]) -> Result<BeaconWalk, ForgedBeacon> {
    let (anchor, entries) = (run.anchor, run.entries);
    let mut walk = BeaconWalk {
        covered: 0,
        adopted: 0,
        first_adopted: 0,
    };
    for (i, e) in entries.iter().enumerate() {
        if !is_beacon(&e.header) {
            continue;
        }
        let forged = ForgedBeacon { seq: e.seq };
        let p = &e.payload;
        if p.len() != BEACON_PAYLOAD_LEN || p[..8] != BEACON_MAGIC {
            return Err(forged);
        }
        let kind = p[8];
        let len = u64::from_be_bytes(p[9..17].try_into().expect("8"));
        // A beacon covers every record before it, so the length it attests is
        // its own position: one that claims another was moved here.
        if len != e.seq || !matches!(kind, 1 | 2) {
            return Err(forged);
        }
        let head = if i == 0 { anchor.prev_hash } else { entries[i - 1].hash };
        let want = mac(&beacon_body(kind, len, &head));
        if want.iter().zip(&p[17..]).fold(0u8, |d, (a, b)| d | (a ^ b)) != 0 {
            return Err(forged);
        }
        walk.covered = i + 1;
        if kind == BeaconKind::Adoption.byte() {
            walk.adopted = i + 1;
            if walk.first_adopted == 0 {
                walk.first_adopted = i + 1;
            }
        }
    }
    Ok(walk)
}

/// The log's beacons: the MAC that writes them, and the chain length the
/// last covered.
struct Beacons {
    mac: BeaconMac,
    covered: u64,
}

impl std::fmt::Debug for Beacons {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Beacons").field("covered", &self.covered).finish_non_exhaustive()
    }
}

fn entry_hash(prev: &[u8; 32], seq: u64, header: &RoutingHeader, digest: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(prev);
    h.update(&seq.to_be_bytes());
    h.update(&header.encode());
    h.update(digest);
    *h.finalize().as_bytes()
}

/// The verdict of a verification walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainVerify {
    /// Every hash checks out.
    Intact {
        /// Entries verified.
        len: u64,
        /// The chain head — the value to publish to the root beacon. A prefix
        /// of a valid chain is itself valid, so truncation is detectable ONLY
        /// against an externally attested copy of this.
        head: [u8; 32],
    },
    /// The chain breaks at `seq`: this entry's hash does not follow from its
    /// predecessor and its contents.
    Broken {
        /// First entry whose hash fails.
        seq: u64,
    },
    /// Sequence numbers are not dense from 0 — an entry was removed or
    /// reordered even though every hash locally matches its contents.
    SequenceGap {
        /// The seq that was expected.
        expected: u64,
        /// The seq that was found.
        found: u64,
    },
}

/// What a [`CommitLog`] holds in memory, in bytes, what it has ever
/// appended and released, and its length, kept as it appends, releases and
/// rewrites, and read without the lock that guards the log
/// ([`CommitLog::bytes`]): the memory line names what the log holds, and a
/// Storage pass counts what its release will drop as pending
/// (`engram_server`'s memory reclaim). An entry counts its own size, its
/// payload's buffer and its place in the index of each tenant's sequence
/// numbers ([`entry_bytes`]).
///
/// Each figure is one atomic, written under the log's lock and read in one
/// load, so a reader never puts together two figures an append fell
/// between: what a release dropped is [`LogBytes::released`] after it less
/// before it, which an append does not move.
#[derive(Debug, Default)]
pub struct LogBytes {
    appended: std::sync::atomic::AtomicU64,
    released: std::sync::atomic::AtomicU64,
    held: std::sync::atomic::AtomicU64,
    held_entries: std::sync::atomic::AtomicU64,
    len: std::sync::atomic::AtomicU64,
}

impl LogBytes {
    /// The bytes ever appended to the log, released or not.
    #[must_use]
    pub fn appended(&self) -> u64 {
        self.appended.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The bytes ever let go of from memory: released below a boundary, or
    /// taken by a rewrite. What the log holds of the bytes appended before a
    /// point that had `appended` bytes before it is `appended` less this, at
    /// most what it holds.
    ///
    /// It counts each released entry's whole measure, though the entry's
    /// slots stay: the log's vectors keep their capacity after a release,
    /// about 96 bytes an entry (the 88-byte entry and its 8-byte index), for
    /// the entries appended next to fill. At a loaded server's 134,713 entries that
    /// is about 12 MB counted as let go of that memory does not show falling.
    #[must_use]
    pub fn released(&self) -> u64 {
        self.released.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The bytes the log holds in memory now.
    #[must_use]
    pub fn held(&self) -> u64 {
        self.held.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The entries the log holds in memory now.
    #[must_use]
    pub fn held_entries(&self) -> u64 {
        self.held_entries.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The log's length, its next sequence number ([`CommitLog::len`]).
    #[must_use]
    pub fn len(&self) -> u64 {
        self.len.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Whether nothing was ever appended to the log.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn appended_one(&self, bytes: u64) {
        use std::sync::atomic::Ordering::AcqRel;
        self.appended.fetch_add(bytes, AcqRel);
        self.held.fetch_add(bytes, AcqRel);
        self.held_entries.fetch_add(1, AcqRel);
        self.len.fetch_add(1, AcqRel);
    }

    fn released_some(&self, bytes: u64, entries: u64) {
        use std::sync::atomic::Ordering::{AcqRel, Acquire};
        self.released.fetch_add(bytes, AcqRel);
        let _ = self.held.fetch_update(AcqRel, Acquire, |h| Some(h.saturating_sub(bytes)));
        let _ = self.held_entries.fetch_update(AcqRel, Acquire, |n| Some(n.saturating_sub(entries)));
    }

    /// After a rewrite: the log holds `entries` and is `len` long, and what
    /// it held before and holds no longer is released.
    fn holds_now(&self, entries: &[Entry], len: u64) {
        use std::sync::atomic::Ordering::{AcqRel, Release};
        let bytes = entries.iter().map(entry_bytes).fold(0u64, u64::saturating_add);
        let before = self.held.swap(bytes, AcqRel);
        self.released.fetch_add(before.saturating_sub(bytes), AcqRel);
        self.held_entries.store(entries.len() as u64, Release);
        self.len.store(len, Release);
    }
}

/// What one entry holds in memory: its own size, its payload's buffer, and
/// its sequence number in the index of each tenant's ([`LogBytes`]).
#[must_use]
pub fn entry_bytes(e: &Entry) -> u64 {
    (std::mem::size_of::<Entry>() + e.payload.capacity() + std::mem::size_of::<u64>()) as u64
}

/// The in-memory commit log.
///
/// Storage (its own column family, group commit, fsync) arrives with the LSM;
/// what is frozen HERE is the entry format, the chain rule, and the
/// header/payload split — the parts that cannot change once a byte of log
/// exists anywhere.
#[derive(Debug, Default)]
pub struct CommitLog {
    entries: Vec<Entry>,
    /// What `entries` holds in memory, and what was ever appended to it,
    /// readable without the lock that guards this log ([`CommitLog::bytes`]).
    bytes: std::sync::Arc<LogBytes>,
    /// Entries dropped by [`CommitLog::truncate_below`]. Sequence allocation
    /// and head continuity survive the drop: `len()` still counts them, and
    /// the chain hash of the last dropped entry is retained so the suffix
    /// verifies against a real predecessor rather than a hole.
    truncated: u64,
    /// The hash of the last truncated entry — genesis while nothing has
    /// been truncated.
    truncated_head: Option<[u8; 32]>,
    /// Optional durable sink. `None` (the default) is the in-memory log — every
    /// existing caller is unchanged. When attached (`Store::open_wal`), each
    /// `append` writes the entry to disk and a commit calls [`CommitLog::sync`]
    /// to `fsync` it, so a committed write survives a crash.
    sink: Option<Wal>,
    /// GROUP COMMIT: when set, [`CommitLog::sync`] records that an fsync is
    /// owed instead of performing one, and [`CommitLog::sync_now`] pays every
    /// owed fsync at once. Off by default, so every existing caller — and the
    /// simulation lane — sees exactly the per-commit fsync it always did.
    deferred: bool,
    /// Whether a `sync` has been deferred since the last `sync_now`. Only ever
    /// true with a sink attached: an in-memory log has nothing to fsync.
    dirty: bool,
    /// Each tenant's retained entries — a `(realm, namespace)`'s sequence
    /// numbers, ascending — so a reader of one tenant's changes visits only
    /// its own ([`CommitLog::range_of`]). A change feed walked the whole
    /// shared log, its cost following every other tenant's commits (the rev
    /// 275 review). Eight bytes an entry, released with the entries.
    by_tenant: std::collections::BTreeMap<(Realm, Namespace), Vec<u64>>,
    /// For each tenant this log released records of from memory
    /// ([`CommitLog::truncate_below`]), the commit timestamp of the newest
    /// of them: a change feed's position is one the log can no longer
    /// answer from only when a record of its own tenant's after it was
    /// released ([`CommitLog::released_after`]). The release is every
    /// tenant's, and taking any tenant's records for each one's refused
    /// positions a release had taken nothing from (ledger L-1575). Kept for
    /// every tenant that ever had a record released, sixteen bytes and a
    /// map node each.
    released_by_tenant: std::collections::BTreeMap<(Realm, Namespace), u64>,
    /// For each tenant a history purge took records of out of what this log
    /// holds in memory alone ([`CommitLog::install_window_rewrite`], ledger
    /// L-1712), the commit timestamp its change-feed positions are refused
    /// up to. Counted as a release ([`CommitLog::released_after`]) and
    /// written in the release stamps as one; told apart only by
    /// [`CommitLog::purged_after`]. A release takes whole commits, oldest
    /// first, so a position inside a commit it took is one whose changes
    /// after it went with it, and a feed refuses it unless it follows the
    /// last change of the commit its session saw (engram-graph's `cdc`,
    /// ledger L-1803); a purge leaves a commit's records in place and takes
    /// the versions they superseded, so a feed reading the commit again would
    /// describe its changes differently, and a position inside it is refused,
    /// that one too.
    purged_by_tenant: std::collections::BTreeMap<(Realm, Namespace), u64>,
    /// Records below this sequence were released before this log could say
    /// whose they were: those below a rotated file's anchor, which a log
    /// seeded at the anchor never held ([`CommitLog::seed_anchor`]). Zero
    /// when there are none.
    unattributed_below: u64,
    /// The commit timestamp of the first record at or past
    /// `unattributed_below` that is not a beacon, once this log holds one:
    /// every record released unattributed was committed before it.
    unattributed_before_ts: Option<u64>,
    /// Keyed beacons, for a store that seals at rest
    /// ([`CommitLog::set_beacons`]). `None`: none are written.
    beacons: Option<Beacons>,
    /// The newest commit timestamp appended — the one a beacon is stamped
    /// with, so timestamps never decrease along the log.
    last_ts: u64,
    /// The first sequence the durable sink's file holds: the log's first
    /// retained record when the sink was attached, a checkpoint's boundary
    /// since. Records below it are held in memory alone
    /// ([`CommitLog::memory_only_below`]).
    file_from: u64,
    /// Where the chain restarts, and the hash it restarts from: the records
    /// at and after this sequence chain from that hash rather than from the
    /// record before them, because a history purge rewrote the records
    /// before them in memory, numbered and chained again up to here
    /// ([`CommitLog::install_window_rewrite`], ledger L-1712). The records
    /// from here on are as they were appended — the file holds them so — and
    /// [`CommitLog::verify`] reads the chain across the restart.
    chain_restart: Option<(u64, [u8; 32])>,
}

impl CommitLog {
    /// An empty log.
    pub fn new() -> Self {
        Self::default()
    }

    /// The current head hash — genesis for an empty log.
    ///
    /// This is the value the root beacon publishes. It is a METHOD, not a
    /// field read, so an empty log yields the genesis constant rather than a
    /// zeroed array that a zeroed disk would also produce.
    pub fn head(&self) -> [u8; 32] {
        // No record past where the chain restarts: the next one appended
        // chains from the hash it restarts from, as the file's do.
        if let Some((at, prev)) = self.chain_restart {
            if self.entries.last().is_none_or(|e| e.seq < at) {
                return prev;
            }
        }
        self.entries
            .last()
            .map(|e| e.hash)
            .or(self.truncated_head)
            .unwrap_or_else(genesis_hash)
    }

    /// Entries appended so far — INCLUDING truncated ones. This is the
    /// next sequence number; shrinking it on truncation would mint a
    /// duplicate seq and fork the chain.
    pub fn len(&self) -> u64 {
        self.truncated + self.entries.len() as u64
    }

    /// What this log holds in memory and has appended, in bytes, readable
    /// without the lock that guards it ([`LogBytes`]): the handle stays the
    /// log's for its life.
    #[must_use]
    pub fn bytes(&self) -> std::sync::Arc<LogBytes> {
        std::sync::Arc::clone(&self.bytes)
    }

    /// Whether the log holds no entries (truncated ones included).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The first sequence number still held: entries below it were released
    /// by [`CommitLog::truncate_below`]. Zero for a log never truncated.
    pub fn first_seq(&self) -> u64 {
        self.truncated
    }

    /// The sequence number at or below `seq` where a COMMIT starts: a record
    /// whose predecessor says more of its commit follow
    /// ([`RoutingHeader::continues`]) is stepped back from, to the commit's
    /// first record. `seq` itself when no retained record says otherwise.
    ///
    /// Every retention boundary is taken here — the in-memory release and the
    /// sink's checkpoint alike — so the retained log, and the file a restart
    /// rebuilds it from, always begins with a whole commit (remediation plan
    /// A5, at the rebase). A change feed resumes by commit, and one cut in two
    /// could not say which of its changes were released. Keeping a commit's
    /// first records a little longer is always safe.
    #[must_use]
    pub fn commit_start_at_or_below(&self, seq: u64) -> u64 {
        let mut pos = self.entries.partition_point(|e| e.seq < seq);
        let asked = pos;
        while pos > 0 && self.entries[pos - 1].header.continues {
            pos -= 1;
        }
        if pos == asked { seq } else { self.entries[pos].seq }
    }

    /// The first retained record committed at or after `ts` — where a change
    /// feed resuming from `ts` starts to read — or [`CommitLog::len`] when
    /// there is none. Records are appended in commit order, so their commit
    /// timestamps never decrease along the log.
    #[must_use]
    pub fn seq_at_ts(&self, ts: u64) -> u64 {
        let pos = self.entries.partition_point(|e| e.header.commit_ts < ts);
        self.entries.get(pos).map_or(self.len(), |e| e.seq)
    }

    /// The commit timestamp of the first retained record, if any is retained.
    #[must_use]
    pub fn first_ts(&self) -> Option<u64> {
        self.entries.first().map(|e| e.header.commit_ts)
    }

    /// Whether this log released from memory a record of `(realm,
    /// namespace)` committed after the position `(ts, seen)` — past `seen`
    /// of the node and relationship records committed at `ts`, `u64::MAX`
    /// for all of them — so a change feed of that tenant's can no longer
    /// answer from it. Commits are released whole
    /// ([`CommitLog::truncate_below`]): a released one at `ts` itself is
    /// after the position unless the position is past all of it. A record
    /// released before this log could say whose it was — below
    /// a rotated file's anchor — counts as every tenant's, released after
    /// any position before the first commit the log holds past the anchor,
    /// or after every position while it holds none.
    #[must_use]
    pub fn released_after(&self, realm: Realm, namespace: Namespace, ts: u64, seen: u64) -> bool {
        self.released_for(realm, namespace).after(ts, seen)
    }

    /// What this log released from memory of `(realm, namespace)`'s records,
    /// to ask of many positions at once ([`Released::after`], which answers
    /// as [`CommitLog::released_after`] does).
    #[must_use]
    pub fn released_for(&self, realm: Realm, namespace: Namespace) -> Released {
        Released {
            newest: self.released_by_tenant.get(&(realm, namespace)).copied(),
            purged: self.purged_by_tenant.get(&(realm, namespace)).copied(),
            unattributed: self.unattributed(),
        }
    }

    /// Whether a history purge of what this log holds in memory alone took
    /// a record of `(realm, namespace)`'s whose going changes what a change
    /// feed reads after the position `(ts, seen)` ([`Released::purged_after`]):
    /// a position inside the commit the purge noted is one too. A feed
    /// answers a position after the last change of a released commit its
    /// session saw as one past the commit, and refuses that position inside
    /// a commit a purge noted, which it would read again otherwise.
    #[must_use]
    pub fn purged_after(&self, realm: Realm, namespace: Namespace, ts: u64, seen: u64) -> bool {
        self.released_for(realm, namespace).purged_after(ts, seen)
    }

    /// What this log can say of the records released below
    /// `unattributed_below`, whose tenants it never knew.
    fn unattributed(&self) -> Unattributed {
        match (self.unattributed_below, self.unattributed_before_ts) {
            (0, _) => Unattributed::None,
            (_, Some(ts)) => Unattributed::Before(ts),
            (_, None) => Unattributed::Unknown,
        }
    }

    /// Forget the releases noted for the tenants `gone` names — those whose
    /// realm was shredded or whose namespace was dropped, whose numbers are
    /// retired and no feed of which is served again — so neither this log nor
    /// the stamps a checkpoint writes from it ([`CommitLog::release_stamps`])
    /// keep a tenant for every one that ever wrote (ledger L-1713). Returns
    /// how many it forgot.
    pub fn forget_released(&mut self, gone: impl Fn(Realm, Namespace) -> bool) -> usize {
        let before = self.released_by_tenant.len() + self.purged_by_tenant.len();
        self.released_by_tenant.retain(|(realm, namespace), _| !gone(*realm, *namespace));
        self.purged_by_tenant.retain(|(realm, namespace), _| !gone(*realm, *namespace));
        before - self.released_by_tenant.len() - self.purged_by_tenant.len()
    }

    /// Retained entries with `from <= seq < to` — a bounded CDC read.
    pub fn range(&self, from: u64, to: u64) -> &[Entry] {
        let start = self.entries.partition_point(|e| e.seq < from);
        let end = self.entries.partition_point(|e| e.seq < to);
        &self.entries[start..end.max(start)]
    }

    /// [`CommitLog::range`] of one tenant's entries — those written under a
    /// `(realm, namespace)`, of any kind — at most `max`, oldest first or
    /// (`newest_first`) from `to` down. Found through the index of each
    /// tenant's sequence numbers, so the entries it visits are that tenant's,
    /// never another's; they are counted as visited (`log.entries visited for
    /// one tenant's range`), so a test can see the work and not only the
    /// answer (the review of #28). Waiting for a latch guarding this log is
    /// another matter: every tenant's commit takes it.
    pub fn range_of(
        &self,
        realm: Realm,
        namespace: Namespace,
        from: u64,
        to: u64,
        max: usize,
        newest_first: bool,
    ) -> Vec<&Entry> {
        let seqs: &[u64] = match self.by_tenant.get(&(realm, namespace)) {
            Some(v) => v,
            None => &[],
        };
        let start = seqs.partition_point(|s| *s < from);
        let end = seqs.partition_point(|s| *s < to).max(start);
        let base = self.truncated;
        let picked = &seqs[start..end];
        let picked = if newest_first {
            &picked[picked.len().saturating_sub(max)..]
        } else {
            &picked[..picked.len().min(max)]
        };
        counted!("log.entries visited for one tenant's range", picked.len() as u64);
        let mut out: Vec<&Entry> = picked.iter().map(|s| &self.entries[(s - base) as usize]).collect();
        if newest_first {
            out.reverse();
        }
        out
    }

    /// How many of one tenant's retained entries — those written under a
    /// `(realm, namespace)`, of any kind — have `from <= seq < to`: what
    /// [`CommitLog::range_of`] would answer with no `max`, counted from the
    /// index of each tenant's sequence numbers and visiting none of them. For
    /// a reader that sizes what it would build from a tenant's entries
    /// before it reads one (engram-graph's index of a graph's log by key,
    /// ledger L-1923's re-review).
    #[must_use]
    pub fn count_of(&self, realm: Realm, namespace: Namespace, from: u64, to: u64) -> u64 {
        let Some(seqs) = self.by_tenant.get(&(realm, namespace)) else {
            return 0;
        };
        let start = seqs.partition_point(|s| *s < from);
        let end = seqs.partition_point(|s| *s < to).max(start);
        (end - start) as u64
    }

    /// Drop retained entries below `seq` — the SHIPPED boundary.
    ///
    /// This is a retention statement, not a deletion of history: the caller
    /// asserts every entry below `seq` has been replicated or archived
    /// elsewhere, so this process no longer has to hold its payload bytes.
    /// After truncation, `Store::recover` over this log's own `entries()`
    /// REFUSES (the suffix has no genesis) — which is correct: recovery
    /// below the boundary is the archive's job now, and a store that
    /// silently rebuilt a partial history would be worse than one that
    /// says it cannot. Returns the number of entries dropped.
    ///
    /// Never inside a commit: the boundary is taken back to the start of the
    /// commit it would cut ([`CommitLog::commit_start_at_or_below`]).
    pub fn truncate_below(&mut self, seq: u64) -> u64 {
        let seq = self.commit_start_at_or_below(seq);
        let pos = self.entries.partition_point(|e| e.seq < seq);
        if pos == 0 {
            return 0;
        }
        let base = self.truncated;
        let first = base + pos as u64;
        // Released up to where the chain restarts, the records left chain
        // from the hash it restarts from; past it, the restart is released.
        self.truncated_head = Some(match self.chain_restart {
            Some((at, prev)) if at == first => prev,
            _ => self.entries[pos - 1].hash,
        });
        if self.chain_restart.is_some_and(|(at, _)| at <= first) {
            self.chain_restart = None;
        }
        // Whose records go, each tenant's newest of them noted before they
        // do: one tenant's release is no other's (`released_after`).
        let (entries, released_by_tenant) = (&self.entries, &mut self.released_by_tenant);
        self.by_tenant.retain(|tenant, seqs| {
            let released = seqs.partition_point(|s| *s < first);
            if let Some(&newest) = released.checked_sub(1).and_then(|i| seqs.get(i)) {
                let ts = entries[(newest - base) as usize].header.commit_ts;
                let noted = released_by_tenant.entry(*tenant).or_insert(ts);
                *noted = (*noted).max(ts);
            }
            seqs.drain(..released);
            !seqs.is_empty()
        });
        self.truncated = first;
        let released = self.entries[..pos].iter().map(entry_bytes).fold(0u64, u64::saturating_add);
        self.entries.drain(..pos);
        self.bytes.released_some(released, pos as u64);
        counted!("log.truncated entries");
        sometimes!("log.truncated below the shipped boundary", true);
        pos as u64
    }

    /// Append an entry, chaining it to the current head.
    pub fn append(&mut self, header: RoutingHeader, payload: Vec<u8>) -> &Entry {
        let digest = payload_digest(&payload);
        self.append_prehashed(header, payload, &digest)
    }

    /// [`CommitLog::append`] with the payload's digest computed by the caller
    /// — OUTSIDE whatever latch guards this log. The caller vouches that
    /// `digest == payload_digest(&payload)`; a wrong one breaks the chain at
    /// this entry for every verifier, which the chain tests would name.
    pub fn append_prehashed(
        &mut self,
        header: RoutingHeader,
        payload: Vec<u8>,
        digest: &[u8; 32],
    ) -> &Entry {
        // A write error into the durable log is a durability failure — surfaced
        // as a panic rather than a silently-lost commit.
        self.try_append_prehashed(header, payload, digest)
            .unwrap_or_else(|e| panic!("WAL write failed (durability): {e}"))
    }

    /// [`CommitLog::append`] for an owner that refuses a record rather than
    /// stopping: a write the durable sink refuses — and every write once one
    /// has failed ([`CommitLog::sink_failed`]) — is `Err`, and nothing is
    /// appended. The audit trail appends this way, so a failed write or fsync
    /// refuses its records and leaves its one thread alive to refuse the next.
    pub fn try_append(&mut self, header: RoutingHeader, payload: Vec<u8>) -> std::io::Result<&Entry> {
        let digest = payload_digest(&payload);
        self.try_append_prehashed(header, payload, &digest)
    }

    fn try_append_prehashed(
        &mut self,
        header: RoutingHeader,
        payload: Vec<u8>,
        digest: &[u8; 32],
    ) -> std::io::Result<&Entry> {
        let seq = self.len();
        let hash = entry_hash(&self.head(), seq, &header, digest);
        let tenant = (header.realm, header.namespace);
        let entry = Entry {
            seq,
            header,
            payload,
            hash,
        };
        // Durable sink: buffer the record now; a commit `fsync`s it via `sync`.
        if let Some(sink) = &mut self.sink {
            sink.write_entry(&entry)?;
        }
        self.bytes.appended_one(entry_bytes(&entry));
        self.entries.push(entry);
        self.by_tenant.entry(tenant).or_default().push(seq);
        if self.unattributed_before_ts.is_none() && self.unattributed_below > 0 && !is_beacon(&header) {
            self.unattributed_before_ts = Some(header.commit_ts);
        }
        self.last_ts = self.last_ts.max(header.commit_ts);
        counted!("log.appended");
        Ok(self.entries.last().expect("just pushed"))
    }

    /// Write keyed beacons from here on (remediation plan NEW-4): every
    /// [`CommitLog::sync`], [`CommitLog::sync_now`] and
    /// [`CommitLog::flush_to_os`] with records to make durable first appends
    /// a beacon over the chain so far, MACed with `mac`, so no record is ever
    /// acknowledged that a beacon does not follow. Only a log with a durable
    /// sink writes them: the file is what a keyless writer can change.
    ///
    /// The records already here are taken as covered — the caller has
    /// checked them against their beacons, or appends one of its own over
    /// them at once ([`CommitLog::append_beacon`]).
    pub fn set_beacons(&mut self, mac: BeaconMac) {
        self.beacons = Some(Beacons {
            mac,
            covered: self.len(),
        });
    }

    /// Whether this log writes beacons.
    pub fn writes_beacons(&self) -> bool {
        self.beacons.is_some()
    }

    /// Append a beacon of `kind` over every record so far, now. `false` when
    /// this log writes none. Never after the sink has failed: nothing more is
    /// written then, and the sync that follows says why. A write the durable
    /// sink refuses panics, as [`CommitLog::append`] does: an owner that
    /// handles it calls [`CommitLog::try_append_beacon`].
    pub fn append_beacon(&mut self, kind: BeaconKind) -> bool {
        self.try_append_beacon(kind)
            .unwrap_or_else(|e| panic!("WAL write failed (durability): {e}"))
    }

    /// [`CommitLog::append_beacon`], a write the durable sink refuses `Err`
    /// and latched, as [`CommitLog::try_append`] refuses a record: what the
    /// fallible sync paths write a beacon through, so the beacon a sync owes
    /// is the sync's error, never a panic.
    pub fn try_append_beacon(&mut self, kind: BeaconKind) -> std::io::Result<bool> {
        let Some(mac) = self.beacons.as_ref().map(|b| std::sync::Arc::clone(&b.mac)) else {
            return Ok(false);
        };
        if self.sink_failed().is_some() {
            return Ok(false);
        }
        let len = self.len();
        let head = self.head();
        let tag = mac(&beacon_body(kind.byte(), len, &head));
        let mut payload = Vec::with_capacity(BEACON_PAYLOAD_LEN);
        payload.extend_from_slice(&BEACON_MAGIC);
        payload.push(kind.byte());
        payload.extend_from_slice(&len.to_be_bytes());
        payload.extend_from_slice(&tag);
        let header = RoutingHeader {
            realm: Realm(0),
            namespace: BEACON_NS,
            kind: Kind::LOG_BEACON,
            partition: Partition(0),
            op: Op::Put,
            commit_ts: self.last_ts,
            continues: false,
        };
        self.try_append(header, payload)?;
        let covered = self.len();
        if let Some(b) = self.beacons.as_mut() {
            b.covered = covered;
        }
        counted!("log.beacons appended");
        Ok(true)
    }

    /// A beacon, when records were appended since the last one and a durable
    /// sink is about to be asked to keep them. A write the sink refuses is
    /// the caller's `Err`, as the sync's own would be.
    fn beacon_if_owed(&mut self) -> std::io::Result<()> {
        let owed = self.sink.is_some() && self.beacons.as_ref().is_some_and(|b| self.len() > b.covered);
        if owed {
            self.try_append_beacon(BeaconKind::Batch)?;
        }
        Ok(())
    }

    /// Flush and `fsync` the durable sink, if any — the durability point a commit
    /// calls before acknowledging. A no-op for the in-memory log.
    ///
    /// Under [`CommitLog::set_deferred_sync`] this records that an fsync is
    /// OWED and returns at once; the caller that deferred it is responsible for
    /// calling [`CommitLog::sync_now`] before acknowledging anything the append
    /// covered. Every call site keeps calling `sync()` exactly as before — the
    /// decision to batch lives in one place, not at each commit.
    pub fn sync(&mut self) -> std::io::Result<()> {
        let deferred = self.deferred;
        if !deferred {
            self.beacon_if_owed()?;
        }
        match &mut self.sink {
            None => Ok(()),
            Some(_) if deferred => {
                self.dirty = true;
                Ok(())
            }
            Some(sink) => {
                counted!("log.fsyncs");
                sink.sync()
            }
        }
    }

    /// Pay every deferred fsync with ONE call. `Ok` clears the owed flag; an
    /// error leaves it set, because the data is still not on disk.
    ///
    /// # Group commit
    ///
    /// This is the whole mechanism. A durable write costs an fsync (~2.6 ms
    /// measured), and with one fsync per write throughput is bounded by fsync
    /// latency no matter how many clients are writing — measured flat at
    /// 375 → 380 ops/s from 1 to 8 clients, against an incumbent that went
    /// 517 → 2,671 on the same corpus and hardware because it fsyncs once per
    /// BATCH of concurrent transactions. Deferring the sync lets a batch of
    /// appends share one fsync; acknowledging only after `sync_now` keeps the
    /// durability promise exactly where it was.
    pub fn sync_now(&mut self) -> std::io::Result<()> {
        self.beacon_if_owed()?;
        let r = match &mut self.sink {
            Some(sink) => {
                counted!("log.fsyncs");
                sink.sync()
            }
            None => Ok(()),
        };
        if r.is_ok() {
            self.dirty = false;
        }
        r
    }

    /// Switch [`CommitLog::sync`] between fsync-per-call (off, the default) and
    /// fsync-on-[`sync_now`](CommitLog::sync_now) (on).
    pub fn set_deferred_sync(&mut self, on: bool) {
        self.deferred = on;
    }

    /// Whether an fsync is owed — a deferred `sync` has happened since the last
    /// `sync_now`.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Hand every buffered record to the OS — a `write`, not an `fsync` — and
    /// return the sequence the log had reached. Clears the owed flag: the
    /// records are out of THIS process, and the fsync that makes them durable
    /// is now the caller's to perform on the handle from
    /// [`CommitLog::sync_handle`], OUTSIDE whatever lock guards this log.
    ///
    /// That split — flush under the lock, fsync outside it — is what lets many
    /// workers share one fsync: an fsync covers every write issued to the file
    /// before it was called, from any thread, so the one worker that calls it
    /// makes durable everything the others flushed first.
    pub fn flush_to_os(&mut self) -> std::io::Result<u64> {
        // The beacon goes out with the records it covers: the fsync the
        // caller pays next makes both durable, or neither.
        self.beacon_if_owed()?;
        if let Some(sink) = &mut self.sink {
            // Also extends the WAL's zero-filled space when it runs low — here,
            // under whatever lock guards this log, and never in the fsync.
            sink.flush()?;
        }
        self.dirty = false;
        Ok(self.len())
    }

    /// A second handle to the durable file, for an fsync performed outside the
    /// lock that guards this log. `None` for the in-memory log.
    pub fn sync_handle(&self) -> Option<std::io::Result<std::fs::File>> {
        self.sink
            .as_ref()
            .and_then(|s| s.w.as_ref())
            .map(|w| w.get_ref().try_clone())
    }

    /// The sync handle a rotation took for its successor before the rename,
    /// once: the one a checkpoint installs, since a clone taken after the
    /// rename could fail with the old one still in place.
    pub fn take_sync_handoff(&mut self) -> Option<std::fs::File> {
        self.sink.as_mut().and_then(|s| s.handoff.take())
    }

    /// Attach a durable sink to an otherwise in-memory log (after recovery). The
    /// sink is positioned to append after the log's current tail.
    pub fn attach_sink(&mut self, wal: Wal) {
        self.file_from = self.truncated;
        self.sink = Some(wal);
    }

    /// Why the durable sink refuses every write, once one has failed: the
    /// first failure in its own words. `None` while the sink is taking
    /// writes, and for a log with no sink.
    ///
    /// A log whose sink has failed is fail-stop: every later append and sync
    /// is refused. This is how a caller that caught one refusal tells "this
    /// statement failed" from "this database can no longer make anything
    /// durable".
    pub fn sink_failed(&self) -> Option<&str> {
        self.sink.as_ref().and_then(|w| w.failed.as_deref())
    }

    /// Declare the durable sink failed ([`Wal::fail`]). `false` for a log
    /// with no sink, which has nothing to refuse.
    pub fn fail_sink(&mut self, why: &str) -> bool {
        match self.sink.as_mut() {
            Some(w) => {
                w.fail(why);
                true
            }
            None => false,
        }
    }

    /// Give the durable sink up ([`Wal::abandon`]): it refuses every later
    /// write, its file is closed, and what it had buffered is never written.
    /// `false` for a log with no sink.
    pub fn abandon_sink(&mut self, why: &str) -> bool {
        self.handoff_dropped();
        match self.sink.as_mut() {
            Some(w) => {
                w.abandon(why);
                true
            }
            None => false,
        }
    }

    /// Whether the durable sink still holds its file. `false` once it is
    /// abandoned, and for a log with no sink.
    pub fn sink_holds_file(&self) -> bool {
        self.sink.as_ref().is_some_and(|w| w.w.is_some())
    }

    /// Drop a rotation's second handle nobody took: an abandoned log keeps
    /// no handle on the file at all.
    fn handoff_dropped(&mut self) {
        if let Some(w) = self.sink.as_mut() {
            w.handoff = None;
        }
    }

    /// Whether a durable sink is attached.
    pub fn has_sink(&self) -> bool {
        self.sink.is_some()
    }

    /// Start an EMPTY log at a rotated WAL's anchor: the next sequence is
    /// `first_seq` and the head is `prev_hash`, exactly as if the records
    /// below the anchor had been appended and then truncated. The replayed
    /// suffix then verifies and extends the chain the file carries.
    pub fn seed_anchor(&mut self, anchor: WalAnchor) {
        self.seed_anchor_released(anchor, None);
    }

    /// [`CommitLog::seed_anchor`], told by `stamps` — the stamps written
    /// beside the file at the checkpoint that anchored it, read back
    /// ([`ReleaseStamps::read`]) — whose records lay below the anchor, so a
    /// change-feed position of a tenant none of whose records were below it
    /// is answered after a restart as before it (ledger L-1713). With none,
    /// or stamps of another anchor, every record below it counts every
    /// tenant's.
    pub fn seed_anchor_released(&mut self, anchor: WalAnchor, stamps: Option<ReleaseStamps>) {
        assert!(
            self.entries.is_empty() && self.truncated == 0,
            "seed_anchor on a used log"
        );
        if anchor.first_seq == 0 {
            return;
        }
        self.truncated = anchor.first_seq;
        self.bytes.len.store(anchor.first_seq, std::sync::atomic::Ordering::Release);
        self.truncated_head = Some(anchor.prev_hash);
        match stamps.filter(|s| s.anchor == anchor) {
            Some(s) => {
                counted!("log.anchors seeded with whose records lay below them");
                self.released_by_tenant = s.by_tenant;
                match s.unattributed {
                    Unattributed::None => {}
                    Unattributed::Before(ts) => {
                        self.unattributed_below = anchor.first_seq;
                        self.unattributed_before_ts = Some(ts);
                    }
                    Unattributed::Unknown => self.unattributed_below = anchor.first_seq,
                }
            }
            // Released before this log held them: whose, it cannot say.
            None => self.unattributed_below = anchor.first_seq,
        }
    }

    /// Whose records lie below the first record the durable sink's file
    /// holds — each tenant's newest commit timestamp among them — bound to
    /// the file's anchor: what a checkpoint writes beside the file it
    /// rotated, for the next open of it ([`ReleaseStamps::write`], ledger
    /// L-1713). Those released from memory, the points a history purge of
    /// the window noted, and those memory still holds below the file, found
    /// through each tenant's index: a lookup a tenant, never a walk of the
    /// records. `None` for a log with no sink.
    #[must_use]
    pub fn release_stamps(&self) -> Option<ReleaseStamps> {
        self.sink.as_ref()?;
        let below = self.file_from.max(self.truncated);
        let mut by_tenant = self.released_by_tenant.clone();
        // A purge's notes count as releases after a restart: the window it
        // rewrote is gone with the process. A feed refuses a position inside
        // the commit a note names, read back so, as it refuses one inside a
        // commit a release took, but after the last change of it the
        // position's session saw (ledger L-1804).
        for (tenant, &ts) in &self.purged_by_tenant {
            let noted = by_tenant.entry(*tenant).or_insert(ts);
            *noted = (*noted).max(ts);
        }
        for (tenant, seqs) in &self.by_tenant {
            let i = seqs.partition_point(|s| *s < below);
            if let Some(&seq) = i.checked_sub(1).and_then(|i| seqs.get(i)) {
                let ts = self.entries[(seq - self.truncated) as usize].header.commit_ts;
                let noted = by_tenant.entry(*tenant).or_insert(ts);
                *noted = (*noted).max(ts);
            }
        }
        Some(ReleaseStamps {
            anchor: WalAnchor {
                first_seq: below,
                prev_hash: self.hash_before(below)?,
            },
            by_tenant,
            unattributed: self.unattributed(),
        })
    }

    /// The MAC this log's beacons are written with, when it writes them: what
    /// its release stamps are tagged with ([`ReleaseStamps::write`]).
    #[must_use]
    pub fn beacon_mac(&self) -> Option<BeaconMac> {
        self.beacons.as_ref().map(|b| std::sync::Arc::clone(&b.mac))
    }

    /// The chain hash the record at `seq` follows — where the chain restarts
    /// at `seq`, the hash it restarts from — for `seq` within the retained
    /// range (`first_seq()..=len()`); `None` outside it.
    fn hash_before(&self, seq: u64) -> Option<[u8; 32]> {
        if seq < self.truncated || seq > self.len() {
            return None;
        }
        Some(match self.chain_restart {
            Some((at, prev)) if at == seq => prev,
            _ if seq == self.truncated => self.truncated_head.unwrap_or_else(genesis_hash),
            _ => self.entries[(seq - self.truncated - 1) as usize].hash,
        })
    }

    /// [`CommitLog::verify_entries`] against an anchor instead of genesis —
    /// the check a rotated WAL's records get on replay.
    pub fn verify_entries_from(anchor: WalAnchor, entries: &[Entry]) -> ChainVerify {
        let mut prev = anchor.prev_hash;
        for (i, e) in entries.iter().enumerate() {
            let expected_seq = anchor.first_seq + i as u64;
            if e.seq != expected_seq {
                return ChainVerify::SequenceGap {
                    expected: expected_seq,
                    found: e.seq,
                };
            }
            let want = entry_hash(&prev, e.seq, &e.header, &payload_digest(&e.payload));
            if want != e.hash {
                return ChainVerify::Broken { seq: e.seq };
            }
            prev = e.hash;
        }
        ChainVerify::Intact {
            len: anchor.first_seq + entries.len() as u64,
            head: prev,
        }
    }

    /// CHECKPOINT the durable sink below `seq`: rotate the WAL file to one
    /// holding only the records at or after `seq`, anchored at the hash before
    /// it, and drop the retained entries below `seq` from memory. `seq` must
    /// be within the retained range (`truncated..=len`): the anchor hash of a
    /// boundary whose predecessor was already dropped is unknown. Returns the
    /// entries dropped; a log with no sink only truncates.
    ///
    /// The caller holds whatever latch guards this log across the call, so no
    /// append lands between the successor's write and the sink swap — the
    /// successor is complete for the chain it anchors.
    pub fn rotate_sink_below(&mut self, seq: u64) -> std::io::Result<u64> {
        self.rotate_sink_below_keeping(seq, seq)
    }

    /// [`CommitLog::rotate_sink_below`], the file rotated at `seq` as there,
    /// and the entries in memory dropped only below `keep_from` when it is
    /// lower: the window a change-feed consumer reads from memory, kept
    /// across the checkpoint (`--keep-full-log`, `--cdc-retain` on a paged
    /// server). A restart rebuilds the log from the file, which holds the
    /// records from `seq` on.
    pub fn rotate_sink_below_keeping(&mut self, seq: u64, keep_from: u64) -> std::io::Result<u64> {
        let anchor = self.checkpoint_anchor(seq)?;
        let seq = anchor.first_seq;
        if self.sink.is_some() {
            // Owned: the rotation borrows the sink mutably while it copies
            // the kept records; a checkpoint keeps only the records since
            // the last seal, so the copy is small.
            let keep: Vec<Entry> = self.tail(seq).to_vec();
            if let Some(sink) = self.sink.as_mut() {
                // A failure leaves the old file and the old sink in place —
                // the log stays durable, the checkpoint simply did not happen.
                sink.rotate(anchor, &keep)?;
            }
            self.file_from = seq;
        }
        Ok(self.truncate_below(seq.min(keep_from)))
    }

    /// The anchor a checkpoint below `seq` rotates the log's file to
    /// ([`CommitLog::rotate_sink_below_keeping`]): `seq` brought down to the
    /// start of its commit, and the chain hash before it. What a paged store
    /// records as the point its segments stand on before it rotates
    /// ([`LogPoint`], ledger L-2188).
    ///
    /// # Errors
    /// `InvalidInput` for a boundary outside the retained range, or below
    /// the records a purge rewrote in memory: the rotation refuses it too.
    pub fn checkpoint_anchor(&self, seq: u64) -> std::io::Result<WalAnchor> {
        if seq < self.truncated || seq > self.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "checkpoint boundary {seq} outside the retained range {}..={}",
                    self.truncated,
                    self.len()
                ),
            ));
        }
        // Between commits, as every boundary is: the file a restart rebuilds
        // the retained log from then begins with a whole commit.
        let seq = self.commit_start_at_or_below(seq);
        // Below where the chain restarts, the file would hold records a
        // purge numbered and chained again in memory, and after them records
        // chained as they were appended: a chain broken on disk.
        if let Some((at, _)) = self.chain_restart.filter(|(at, _)| seq < *at) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("checkpoint boundary {seq} below the records a purge rewrote in memory, which end at {at}"),
            ));
        }
        Ok(WalAnchor {
            first_seq: seq,
            prev_hash: self.hash_before(seq).unwrap_or_else(genesis_hash),
        })
    }

    /// The entries, for a CDC tail or a replayer.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Entries at or after `from_seq` — the CDC cursor read.
    pub fn tail(&self, from_seq: u64) -> &[Entry] {
        let start = self.entries.partition_point(|e| e.seq < from_seq);
        &self.entries[start..]
    }

    /// Verify the whole chain from genesis.
    ///
    /// Recomputes every hash; needs NO key, because the chain covers payloads
    /// as they are stored. Returns the head for beacon comparison.
    pub fn verify(&self) -> ChainVerify {
        if self.truncated == 0 && self.chain_restart.is_none() {
            return Self::verify_entries(&self.entries);
        }
        // A truncated log verifies its retained suffix against the RETAINED
        // predecessor hash — the same incremental rule a replica applies.
        let mut prev = self.truncated_head.unwrap_or_else(genesis_hash);
        for (i, e) in self.entries.iter().enumerate() {
            let expected_seq = self.truncated + i as u64;
            if e.seq != expected_seq {
                return ChainVerify::SequenceGap {
                    expected: expected_seq,
                    found: e.seq,
                };
            }
            // Where a purge's rewrite of the window in memory ended, the
            // records after it chain as they were appended.
            if let Some((at, restart)) = self.chain_restart {
                if e.seq == at {
                    prev = restart;
                }
            }
            let want = entry_hash(&prev, e.seq, &e.header, &payload_digest(&e.payload));
            if want != e.hash {
                return ChainVerify::Broken { seq: e.seq };
            }
            prev = e.hash;
        }
        ChainVerify::Intact {
            len: self.len(),
            head: prev,
        }
    }

    /// The genesis head — what an EMPTY chain's previous-hash is. Exposed
    /// so a replica can start its own incremental verification from the same
    /// anchor the primary did.
    pub fn genesis_hash() -> [u8; 32] {
        genesis_hash()
    }

    /// One link of the chain: the hash an entry must carry to extend `prev`.
    /// Exposed for APPLY-time verification — a follower recomputes this
    /// against its own head rather than trusting the feed's stored hashes.
    pub fn chain_hash(
        prev: &[u8; 32],
        seq: u64,
        header: &RoutingHeader,
        payload: &[u8],
    ) -> [u8; 32] {
        entry_hash(prev, seq, header, &payload_digest(payload))
    }

    /// Verify any entry slice as a from-genesis chain — usable by a
    /// replication site on entries it received, without constructing a log.
    pub fn verify_entries(entries: &[Entry]) -> ChainVerify {
        let mut prev = genesis_hash();
        for (i, e) in entries.iter().enumerate() {
            let expected_seq = i as u64;
            if e.seq != expected_seq {
                sometimes!("log.verify found a sequence gap", true);
                return ChainVerify::SequenceGap {
                    expected: expected_seq,
                    found: e.seq,
                };
            }
            let want = entry_hash(&prev, e.seq, &e.header, &payload_digest(&e.payload));
            if want != e.hash {
                sometimes!("log.verify found a broken hash", true);
                return ChainVerify::Broken { seq: e.seq };
            }
            prev = e.hash;
        }
        ChainVerify::Intact {
            len: entries.len() as u64,
            head: prev,
        }
    }
}

// ─── D3 registration ────────────────────────────────────────────────────────

impl Subsystem for CommitLog {
    const NAME: &'static str = "commit-log";

    fn register() -> Registration {
        Registration::new()
            .no_crash_points(
                "the store places its boundaries around each append and its publish, where it calls the log \
                 (store.before_log_append, store.between_log_and_publish)",
            )
            .sometimes("log.verify found a broken hash")
            .sometimes("log.verify found a sequence gap")
            .counter("log.appended")
            .counter("log.truncated entries")
            .counter("log.dropped a commit a crash cut short")
            .counter("log.beacons appended")
            .counter("wal.records no sync covered were dropped")
            .counter("wal.failed: every later write refused")
            .counter("wal.rewritten without purged records")
            .counter("log.parent directory synced")
            .counter("wal.abandoned: its buffer discarded and its file closed")
            .counter("log.entries visited for one tenant's range")
            .counter("log.records a purge dropped from the window in memory")
            .counter("log.anchors seeded with whose records lay below them")
            .counter("wal.release stamps written")
            .counter("wal.log point recorded")
            .counter("wal.release stamps not of the file, or not whole, passed over")
            .counter("log.fsyncs")
            .counter("wal.rotated")
            .counter("wal.zero-filled space extended")
            .sometimes("log.truncated below the shipped boundary")
            .gate(
                Gate::new(
                    "any mutation breaks the chain at the mutated entry",
                    Canary::new("d3-the-chain-does-not-cover-the-payload"),
                )
                .and_canary(Canary::new("d3-the-chain-does-not-link-its-entries"))
                .and_canary(Canary::new("d3-the-chain-does-not-cover-the-routing-header")),
            )
            .gate(Gate::new(
                "verification needs no key",
                Canary::new("d3-verification-reads-the-payload"),
            ))
            .gate(Gate::new(
                "no payload byte reaches the plaintext header",
                Canary::new("d3-a-payload-byte-reaches-the-routing-header"),
            ))
            .gate(
                Gate::new(
                    "a strict open refuses a mid-log mismatch and never truncates it",
                    Canary::new("d3-a-strict-open-reads-a-mid-log-flip-as-a-torn-tail"),
                )
                .and_canary(Canary::new("d3-a-failing-records-length-is-trusted")),
            )
    }
}

// ── durable WAL sink ─────────────────────────────────────────────────────────

/// A file-backed sink for the commit log: append-only records, `fsync` on commit.
/// On-disk record is `[seq:8][header:22][payload_len:4][payload][hash:32]`,
/// big-endian lengths. A crash mid-append leaves a TORN tail record, discarded on
/// [`Wal::open`] — the commit that wrote it was never `fsync`'d, so losing it is
/// correct, and every earlier `fsync`'d record survives. The stored per-record
/// hash is checked on replay against the running chain, so a torn or bit-flipped
/// tail is caught rather than replayed as truth.
///
/// The data log treats everything after its last valid record as that torn
/// tail. The audit chain opens with [`Wal::open_strict`] instead, which
/// refuses a failing record that has more of the log after it — see there.
#[derive(Debug)]
pub struct Wal {
    /// The file, behind a buffer. `None` once the log is abandoned
    /// ([`Wal::abandon`]): the handle is closed and whatever the buffer still
    /// held is gone with it, unwritten.
    w: Option<std::io::BufWriter<std::fs::File>>,
    /// Where the file lives — a rotation writes the successor beside it and
    /// renames over it.
    path: std::path::PathBuf,
    /// The LOGICAL end: the byte after the last record written through this
    /// sink (flushed or still buffered) — where the next record lands.
    end: u64,
    /// The file is zero-filled from `end` up to here.
    ///
    /// PRE-WRITTEN SPACE, and why it is written rather than `set_len`'d: a
    /// commit's `fdatasync` must also journal a change of file SIZE, and on
    /// XFS (the bench volume) and ext4 a size extended with `set_len` or
    /// `fallocate` still costs that journal commit on the next sync — only
    /// blocks that were WRITTEN (zeros) and synced make an append inside them
    /// a data-only sync. PostgreSQL's `wal_init_zero` exists for the same
    /// reason. On 2026-09-27 an engram commit cost ~5.6 ms at one client on
    /// the bench volume against PostgreSQL's ~2.4 ms on the same disk.
    ///
    /// Recovery reads a zeroed tail as the end of the log (a zero op byte
    /// never decodes, and the sequence and chain hash would reject it anyway)
    /// and TRUNCATES it, as it truncates any torn tail — which it must: bytes
    /// past the last valid record can hold a complete, chain-valid record
    /// that was never acknowledged — so the space is re-written after every
    /// open.
    alloc: u64,
    /// The size of the last extension; the next one doubles it, up to
    /// [`WAL_PREALLOC_MAX_STEP`].
    step: u64,
    /// The first write, flush or sync that failed, once one has: FAIL-STOP.
    /// A failed write can leave part of a record in the file, or a commit's
    /// first records with no closing one, and a record appended after either
    /// is lost (or half-replayed) at the next open — so after a failure
    /// nothing more is written, synced or rotated, and nothing more is
    /// acknowledged. A failed fsync latches too: the kernel may have dropped
    /// the pages it failed to write, and a later fsync that succeeds would
    /// vouch for data that is gone. The process recovers by restarting.
    failed: Option<String>,
    /// The successor's second handle, taken by [`Wal::rotate`] BEFORE its
    /// rename, for the group commit's out-of-lock fsync
    /// ([`CommitLog::take_sync_handoff`]): one cloned after the rename could
    /// fail and leave that fsync on the replaced file (the review of #28).
    handoff: Option<std::fs::File>,
    /// The history floor the file's header says ([`Wal::history_floor`]):
    /// zero but for a log a history purge rewrote. A rotation keeps it.
    floor: u64,
}

/// One record, as the file holds it: seq, header, payload length, payload,
/// chain hash.
fn write_record(w: &mut std::io::BufWriter<std::fs::File>, e: &Entry) -> std::io::Result<()> {
    use std::io::Write;
    // Judged before a byte of the record is written (ledger L-2402).
    let len = frame_len(e.payload.len())?;
    w.write_all(&e.seq.to_be_bytes())?;
    w.write_all(&e.header.encode())?;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(&e.payload)?;
    w.write_all(&e.hash)
}

/// A record's payload length as its frame holds it, a u32 (ledger L-2402).
/// Past `u32::MAX` it is refused where it wrapped: the next open read the
/// wrapped length, the record's hash failed, and the open took it for a torn
/// tail and cut the log there, every record after it with it. The store
/// refuses a record long before this (its `MAX_RECORD_BYTES`); this is the
/// frame's own backstop, and a refusal here stops the log as any failed
/// write does, before any record after it is acknowledged.
fn frame_len(len: usize) -> std::io::Result<u32> {
    match u32::try_from(len) {
        Ok(n) if !frame_refused_by_test(len) => Ok(n),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("a log record's payload of {len} bytes is past what its frame holds (4 GiB)"),
        )),
    }
}

#[cfg(test)]
std::thread_local! {
    /// A payload length past which [`frame_len`] refuses, for the fail-stop
    /// test of a refused frame.
    static FRAME_LIMIT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn frame_refused_by_test(len: usize) -> bool {
    FRAME_LIMIT.with(|l| l.get().is_some_and(|max| len > max))
}

#[cfg(not(test))]
fn frame_refused_by_test(_len: usize) -> bool {
    false
}

/// The zero-filled space a WAL writes ahead of its end when it is opened or
/// rotated. Small, because most WALs a test suite opens hold a few records;
/// each extension doubles the step up to [`WAL_PREALLOC_MAX_STEP`], so a busy
/// log reaches the large step after a few MiB of records.
pub const WAL_PREALLOC_FIRST: u64 = 256 << 10;
/// The largest single extension.
pub const WAL_PREALLOC_MAX_STEP: u64 = 8 << 20;

/// Write `n` zero bytes at the file's current position.
fn zero_fill(file: &mut std::fs::File, mut n: u64) -> std::io::Result<()> {
    use std::io::Write;
    const CHUNK: usize = 1 << 20;
    let zeros = vec![0u8; CHUNK];
    while n > 0 {
        let k = n.min(CHUNK as u64) as usize;
        file.write_all(&zeros[..k])?;
        n -= k as u64;
    }
    Ok(())
}

/// Where a WAL file's chain starts: the sequence of its first record and the
/// chain hash immediately before it — genesis and zero for a file that was
/// never rotated, the checkpoint boundary for one that was.
///
/// A rotated file verifies its records against THIS anchor instead of
/// genesis, which is what lets a checkpoint drop a durable prefix (the rows
/// are in a sealed segment on disk) without breaking chain verification —
/// the two were mutually exclusive while `Wal::open` assumed genesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalAnchor {
    /// The sequence of the first record in the file.
    pub first_seq: u64,
    /// The chain hash before `first_seq`.
    pub prev_hash: [u8; 32],
}

impl WalAnchor {
    /// The anchor of a never-rotated file.
    pub fn genesis() -> Self {
        WalAnchor {
            first_seq: 0,
            prev_hash: genesis_hash(),
        }
    }
}

/// What follows a WAL's valid prefix, as a strict open judges it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalTail {
    /// Nothing, or only zero-fill.
    Clean,
    /// One incomplete record at the end — a crash mid-append. A writable
    /// strict open discards it; the record was never acknowledged.
    Torn {
        /// The bytes of the incomplete record.
        bytes: u64,
    },
    /// A record fails its chain check and more of the log follows it.
    Broken {
        /// The sequence the failing record should have carried.
        seq: u64,
        /// Its byte offset.
        offset: u64,
    },
}

/// A read-only strict read of a WAL: [`Wal::scan_file`].
#[derive(Debug, Clone)]
pub struct WalScan {
    /// Where the file's chain starts.
    pub anchor: WalAnchor,
    /// Every record of the valid prefix, each checked against its predecessor.
    pub entries: Vec<Entry>,
    /// The byte after the valid prefix.
    pub end: u64,
    /// What follows it.
    pub tail: WalTail,
}

/// One record of a log as [`Wal::walk_heads`] reads it: its place in the
/// chain, its routing header and the first bytes of its payload, never the
/// rest.
#[derive(Debug, Clone, Copy)]
pub struct RecordHead<'a> {
    /// The record's sequence number.
    pub seq: u64,
    /// Its routing header.
    pub header: RoutingHeader,
    /// The length of its whole payload.
    pub payload_len: usize,
    /// The first bytes of its payload: as many as the walk was asked for, or
    /// all of a payload shorter than that.
    pub payload_head: &'a [u8],
}

/// The buffer [`Wal::walk_heads`] reads a log through: large enough that a
/// log of small records is read in few calls, small beside any log worth
/// walking rather than reading.
const WALK_BUFFER: usize = 256 << 10;

/// Process-wide count of real `fsync` calls made by every [`Wal`].
///
/// A DIAGNOSTIC, not part of the determinism trace: `counted!` records only
/// inside `with_trace`, which a running server never installs, so nothing could
/// answer "how many fsyncs did that workload cost" from outside. This can. It
/// is monotonic, never read by engine logic, and exists so a test can assert
/// the group-commit property directly — N concurrent writes cost fewer than N
/// fsyncs, and one write costs exactly one — rather than inferring it from a
/// latency that could equally be explained by a missing fsync.
pub static FSYNCS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The WAL file header: `"ENGRWAL1"` then a big-endian format version.
///
/// # Why a header, and why now
///
/// Without one, `Wal::open` could not tell a WAL from any other file — it simply
/// parsed from byte 0 and treated whatever it could not parse as a torn tail.
/// With `good == 0` (a foreign file, a future format, a damaged first record)
/// that meant `set_len(0)`: **opening the wrong path silently destroyed it**.
///
/// Adding this later would be a format break, so the fields are settled here
/// even though not all of them are read yet:
///
/// - `magic` — distinguishes "not a WAL" from "a damaged WAL". Those need
///   different answers: refuse the first, recover the second.
/// - `format_version` — lets a future reader refuse a newer file by name
///   instead of misparsing it.
/// - `first_seq` — the sequence of the first record IN THIS FILE. Zero today
///   because nothing rotates yet, but a checkpointed (prefix-truncated) log
///   needs it, and so does `prev_hash` below: `Store::recover` refuses a suffix
///   with no genesis, so without these two, checkpointing and chain
///   verification are mutually exclusive.
/// - `prev_hash` — the chain hash immediately BEFORE `first_seq`, i.e. the
///   anchor a truncated log verifies against. Genesis today.
///
/// Reserving `first_seq`/`prev_hash` now costs 40 bytes and buys the ability to
/// add rotation without a migration.
pub const WAL_MAGIC: [u8; 8] = *b"ENGRWAL1";
/// Current on-disk WAL format version.
///
/// - 1: the original records.
/// - 2: a record's op byte may carry the `continues` bit
///   ([`RoutingHeader::continues`]). A version-1 file reads exactly as before
///   — none of its records continue — and is re-stamped 2 when it is opened
///   for WRITING, since the next commit may append a continued record: a
///   build that predates the bit then refuses the file by version, rather
///   than reading that op byte as a torn tail and truncating the log there.
///
/// A log whose header carries a history floor is stamped
/// [`WAL_FORMAT_VERSION_FLOORED`] instead.
pub const WAL_FORMAT_VERSION: u32 = 2;
/// The format version of a log whose header carries a HISTORY FLOOR
/// ([`Wal::history_floor`]): 3.
///
/// A log rewritten by a history purge ([`CommitLog::begin_rewrite`]) no
/// longer holds the versions its store retired below the floor, so a
/// point-in-time read beneath it would be answered from a history that is
/// not all there. The floor travels in the header (bytes 52..60, before
/// reserved only), and the file says 3, so a build that predates the floor
/// refuses the file by version rather than answer beneath it. Only such a
/// log is stamped 3: every other log stays [`WAL_FORMAT_VERSION`], and reads
/// in every build as before.
pub const WAL_FORMAT_VERSION_FLOORED: u32 = 3;
/// magic(8) + version(4) + first_seq(8) + prev_hash(32) + history floor(8)
/// + reserved(4)
pub const WAL_HEADER_LEN: usize = 64;

/// The version a log's header says: [`WAL_FORMAT_VERSION_FLOORED`] when it
/// carries a history floor, else [`WAL_FORMAT_VERSION`].
fn version_for(floor: u64) -> u32 {
    if floor > 0 { WAL_FORMAT_VERSION_FLOORED } else { WAL_FORMAT_VERSION }
}

/// The history floor a header carries: zero for one of a format before the
/// floor, whose bytes there were reserved.
fn header_floor(buf: &[u8]) -> u64 {
    let version = buf.get(8..12).and_then(|b| b.try_into().ok()).map_or(0, u32::from_be_bytes);
    if version < WAL_FORMAT_VERSION_FLOORED {
        return 0;
    }
    buf.get(52..60).and_then(|b| b.try_into().ok()).map_or(0, u64::from_be_bytes)
}

/// Why a WAL could not be opened.
///
/// A dedicated error type rather than `io::Error`, because the three cases
/// demand different operator responses and a single "invalid data" would hide
/// which one happened — and the previous behaviour (silently truncating) hid
/// all three.
#[derive(Debug)]
pub enum WalError {
    /// The path exists and is not a WAL. Refused; the file is untouched.
    NotAWal {
        /// The first bytes found, for the operator to identify it.
        found: [u8; 8],
    },
    /// The file is a WAL written by a NEWER format than this build understands.
    /// Refused rather than partially parsed: a reader that ignores fields it
    /// does not know silently drops data.
    FutureFormat {
        /// The version on disk.
        found: u32,
        /// The newest version this build can read.
        supported: u32,
    },
    /// The file is a WAL, but the header itself is incomplete — shorter than a
    /// header, so it was never a usable file.
    ShortHeader {
        /// Bytes present.
        len: usize,
    },
    /// The file was ROTATED (its chain starts at `first_seq`, not genesis) and
    /// the caller asked for a from-genesis log. A rotated WAL belongs to a
    /// paged store whose earlier records live in sealed segments; opening it
    /// as a whole-history log would replay a suffix as the database.
    Rotated {
        /// The sequence the file's chain starts at.
        first_seq: u64,
    },
    /// The header says the file's chain starts at a sequence past any a log
    /// reaches ([`COUNTER_LIMIT`]): a crafted or damaged header. Refused,
    /// and the file is untouched — a log replayed from there would number its
    /// next record past the end of a `u64`.
    PastTheLimit {
        /// The sequence the header names.
        first_seq: u64,
    },
    /// The header says the file's chain starts at sequence 0 — its beginning
    /// — and names a head that is not the beginning's: a damaged or crafted
    /// header. Refused, and the file is untouched: the file's records would
    /// be checked from the head it names and a log written on from genesis,
    /// so every write after the open would fail the next open's check and be
    /// cut as a torn tail.
    NotGenesis,
    /// A STRICT open found a record that fails its chain check with more of
    /// the log after it: a damaged or rewritten file, not a torn tail.
    /// Refused, and the file is untouched — a lenient open would have
    /// truncated it there, deleting every record after the damage.
    Broken {
        /// The sequence the first failing record should have carried.
        seq: u64,
        /// Its byte offset in the file.
        offset: u64,
    },
    /// Underlying I/O.
    Io(std::io::Error),
}

impl std::fmt::Display for WalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalError::NotAWal { found } => write!(
                f,
                "not an engram WAL (expected magic {:?}, found {:?}) — refusing to touch it",
                String::from_utf8_lossy(&WAL_MAGIC),
                String::from_utf8_lossy(found)
            ),
            WalError::FutureFormat { found, supported } => write!(
                f,
                "WAL format version {found} is newer than this build supports ({supported}) — \
                 refusing rather than misreading it"
            ),
            WalError::ShortHeader { len } => write!(
                f,
                "WAL header truncated at {len} bytes (needs {WAL_HEADER_LEN})"
            ),
            WalError::Rotated { first_seq } => write!(
                f,
                "WAL was rotated (its chain starts at seq {first_seq}, not genesis): it fronts a \
                 paged store's sealed segments and cannot be opened as a whole-history log"
            ),
            WalError::PastTheLimit { first_seq } => write!(
                f,
                "the WAL's chain starts at sequence {first_seq}, past any a log reaches: a crafted \
                 or damaged header — refusing it"
            ),
            WalError::NotGenesis => write!(
                f,
                "the WAL's header says its chain starts at sequence 0 and names a head that is not the chain's \
                 beginning: a crafted or damaged header — refusing it"
            ),
            WalError::Broken { seq, offset } => write!(
                f,
                "the log breaks at record {seq} (byte {offset}) and more of it follows: it was \
                 damaged or rewritten, not torn by a crash — refusing, and changing nothing"
            ),
            WalError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for WalError {}

impl From<std::io::Error> for WalError {
    fn from(e: std::io::Error) -> Self {
        WalError::Io(e)
    }
}

impl Wal {
    /// Open (creating if absent) the WAL at `path`, replay every COMPLETE, chain-
    /// valid record into a `Vec<Entry>`, truncate a torn tail, and return the
    /// entries plus a sink positioned to append after them.
    ///
    /// A file that is not a WAL, or is a newer format, is REFUSED and left
    /// byte-for-byte untouched. Only a torn TAIL — records after a valid prefix
    /// — is discarded, and only because the commit that wrote it was never
    /// `fsync`'d, so losing it is correct.
    pub fn open(path: &std::path::Path) -> Result<(Vec<Entry>, Wal), WalError> {
        // A ROTATED file is refused before anything is written to it: the
        // refusal leaves it byte-for-byte as it was, torn tail and all.
        let (_, entries, wal) = Self::open_inner(path, true, false, None)?;
        Ok((entries, wal))
    }

    /// [`Wal::open`] for a file that may have been ROTATED: the records are
    /// verified against the header's anchor (`first_seq`, `prev_hash`) rather
    /// than genesis, and the anchor comes back so the caller can seed its
    /// commit log's sequence and head from it. A never-rotated file anchors
    /// at genesis and behaves exactly as `open`.
    pub fn open_anchored(path: &std::path::Path) -> Result<(WalAnchor, Vec<Entry>, Wal), WalError> {
        Self::open_inner(path, false, false, None)
    }

    /// [`Wal::open_anchored`] in STRICT mode — the audit chain's.
    ///
    /// The data log may read everything after its last valid record as a
    /// torn tail, because every record it loses that way was never
    /// acknowledged. A log whose purpose is EVIDENCE may not: a byte flipped
    /// in its middle would otherwise delete every record after it, and the
    /// open would succeed. So here a failing record is a torn tail only when
    /// what follows the valid prefix is zero-fill, or one incomplete record at
    /// the end — the two shapes a crash mid-append leaves (see
    /// [`WalTail`]). Anything else is [`WalError::Broken`], returned before a
    /// byte of the file is written.
    pub fn open_strict(path: &std::path::Path) -> Result<(WalAnchor, Vec<Entry>, Wal), WalError> {
        Self::open_inner(path, false, true, None)
    }

    /// Create a NEW log at `path` whose chain starts at `anchor` rather than
    /// genesis — a chain that continues another, as a quarantine's does. The
    /// path must be absent or empty: an existing log is refused, untouched.
    pub fn create_anchored(path: &std::path::Path, anchor: WalAnchor) -> Result<Wal, WalError> {
        Self::open_inner(path, false, true, Some(anchor)).map(|(_, _, w)| w)
    }

    /// Read the log at `path` WITHOUT opening it for writing, classifying what
    /// follows its valid prefix as a strict open would. The verifier's read:
    /// it never truncates, never zero-fills, and never creates the file.
    pub fn scan_file(path: &std::path::Path) -> Result<WalScan, WalError> {
        let buf = std::fs::read(path)?;
        if buf.is_empty() {
            // What a crash between creating the file and writing its header
            // leaves; a writable open makes it a fresh log.
            return Ok(WalScan {
                anchor: WalAnchor::genesis(),
                entries: Vec::new(),
                end: 0,
                tail: WalTail::Clean,
            });
        }
        let anchor = Self::parse_header(&buf)?;
        let (entries, good) = Self::scan(&buf, &anchor);
        let tail = Self::strict_tail(&buf, good, &entries, &anchor);
        Ok(WalScan {
            anchor,
            entries,
            end: good as u64,
            tail,
        })
    }

    /// Identify a non-empty file as a WAL this build reads, and return its
    /// anchor — BEFORE anything is parsed or written.
    fn parse_header(buf: &[u8]) -> Result<WalAnchor, WalError> {
        if buf.len() < WAL_HEADER_LEN {
            return Err(WalError::ShortHeader { len: buf.len() });
        }
        if buf[..8] != WAL_MAGIC {
            let mut found = [0u8; 8];
            found.copy_from_slice(&buf[..8]);
            return Err(WalError::NotAWal { found });
        }
        let version = u32::from_be_bytes(buf[8..12].try_into().expect("4"));
        if version > WAL_FORMAT_VERSION_FLOORED {
            return Err(WalError::FutureFormat {
                found: version,
                supported: WAL_FORMAT_VERSION_FLOORED,
            });
        }
        let first_seq = u64::from_be_bytes(buf[12..20].try_into().expect("8"));
        if first_seq >= COUNTER_LIMIT {
            return Err(WalError::PastTheLimit { first_seq });
        }
        let mut prev_hash = [0u8; 32];
        prev_hash.copy_from_slice(&buf[20..52]);
        if first_seq == 0 && prev_hash != genesis_hash() {
            return Err(WalError::NotGenesis);
        }
        Ok(WalAnchor {
            first_seq,
            prev_hash,
        })
    }

    fn open_inner(
        path: &std::path::Path,
        refuse_rotated: bool,
        strict: bool,
        fresh: Option<WalAnchor>,
    ) -> Result<(WalAnchor, Vec<Entry>, Wal), WalError> {
        use std::io::{Read, Seek, SeekFrom};
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false) // open-or-create; NEVER discard an existing log
            .read(true)
            .write(true)
            .open(path)?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)?;

        if fresh.is_some() && !buf.is_empty() {
            return Err(WalError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("{} already holds a log; a new chain is never written over one", path.display()),
            )));
        }
        // ── Header: identify the file BEFORE parsing or truncating anything ──
        if buf.is_empty() {
            // A fresh file: the header, the first zero-filled space, one
            // fsync for both, and the DIRECTORY fsync that makes the new
            // name itself durable (a crash could otherwise lose the file).
            let anchor = fresh.unwrap_or_else(WalAnchor::genesis);
            Self::write_header(&mut file, &anchor)?;
            zero_fill(&mut file, WAL_PREALLOC_FIRST)?;
            file.sync_all()?;
            sync_parent_dir(path)?;
            let end = WAL_HEADER_LEN as u64;
            file.seek(SeekFrom::Start(end))?;
            return Ok((
                anchor,
                Vec::new(),
                Wal {
                    w: Some(std::io::BufWriter::new(file)),
                    path: path.to_path_buf(),
                    end,
                    alloc: end + WAL_PREALLOC_FIRST,
                    step: WAL_PREALLOC_FIRST,
                    failed: None,
                    handoff: None,
                    floor: 0,
                },
            ));
        }
        let anchor = Self::parse_header(&buf)?;
        let floor = header_floor(&buf);
        if refuse_rotated && anchor.first_seq != 0 {
            return Err(WalError::Rotated {
                first_seq: anchor.first_seq,
            });
        }
        let (entries, good) = Self::scan(&buf, &anchor);
        if strict {
            // Classified BEFORE anything below writes: a refusal leaves the
            // file exactly as it was found.
            if let WalTail::Broken { seq, offset } =
                Self::strict_tail(&buf, good, &entries, &anchor)
            {
                return Err(WalError::Broken { seq, offset });
            }
        }
        let want = version_for(floor);
        if u32::from_be_bytes(buf[8..12].try_into().expect("4")) < want {
            // An older file this sink is about to append to: say what it may
            // now hold (see `WAL_FORMAT_VERSION`). Synced with the truncation
            // below, before the first append — and only here, after a strict
            // open has classified the file: a refusal leaves it as it was
            // found, its version included (the rev 275 review). Never
            // lowered: a floored log stays floored.
            use std::io::Write;
            file.seek(SeekFrom::Start(8))?;
            file.write_all(&want.to_be_bytes())?;
        }
        if good != buf.len() {
            // Drop the torn tail — and the zero-filled space the previous
            // sink left, which reads exactly like one. Truncating it is
            // REQUIRED, not tidy: bytes past `good` can hold a complete,
            // chain-valid record that was never acknowledged (the disk wrote
            // it before the crash, the fsync never returned), and if the next
            // append reproduced its predecessor's hash it would chain validly
            // and come back after a second crash.
            file.set_len(good as u64)?;
        }
        // Re-write the zero-filled space ahead of the end, and make it (and
        // the truncation) durable before the first append lands in it.
        file.seek(SeekFrom::Start(good as u64))?;
        zero_fill(&mut file, WAL_PREALLOC_FIRST)?;
        file.sync_all()?;
        file.seek(SeekFrom::Start(good as u64))?;
        let end = good as u64;
        Ok((
            anchor,
            entries,
            Wal {
                w: Some(std::io::BufWriter::new(file)),
                path: path.to_path_buf(),
                end,
                alloc: end + WAL_PREALLOC_FIRST,
                step: WAL_PREALLOC_FIRST,
                failed: None,
                handoff: None,
                floor,
            },
        ))
    }

    /// Read a WAL file WITHOUT opening it for writing: its anchor and every
    /// complete, chain-valid record — exactly what [`Wal::open`] would replay
    /// — with the file left byte-for-byte as it was.
    ///
    /// This is how a BACKUP reads a live server's log. `open` truncates a
    /// torn or zero-filled tail and re-writes the space ahead of it, which
    /// under a running writer would cut into the record it is appending; a
    /// read stops at that tail and changes nothing. An empty file is a
    /// `ShortHeader`: a backup of a log that was never written is refused.
    pub fn read(path: &std::path::Path) -> Result<(WalAnchor, Vec<Entry>), WalError> {
        let buf = std::fs::read(path)?;
        let anchor = Self::parse_header(&buf)?;
        let (entries, _) = Self::scan(&buf, &anchor);
        Ok((anchor, entries))
    }

    /// Walk the records of the log at `path` in order, read-only and holding
    /// none of them: each one's sequence number, routing header, payload
    /// length and the first `head` bytes of its payload go to `visit`, and the
    /// rest of it is skipped, so a log of any length is walked in a buffer's
    /// memory. The first `Some` that `visit` returns ends the walk and is its
    /// answer.
    ///
    /// For a question a record's form answers — what kinds of record a log
    /// holds — asked before the log is opened, and verified, anyway. So no
    /// hash is checked: [`Wal::read`] is the read that verifies the chain, at
    /// the cost of the whole file in memory and a hash of every payload. The
    /// walk ends where the file stops holding records: at a sequence number
    /// other than the next, a header that does not decode, or a record the
    /// file cuts short — the zero-filled space past its end, or a torn tail.
    /// An empty file is a `ShortHeader`, as it is to a read.
    pub fn walk_heads<T>(
        path: &std::path::Path,
        head: usize,
        mut visit: impl FnMut(&RecordHead<'_>) -> Option<T>,
    ) -> Result<Option<T>, WalError> {
        use std::io::Read;
        let file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        let mut r = std::io::BufReader::with_capacity(WALK_BUFFER, file);
        let mut hdr = Vec::with_capacity(WAL_HEADER_LEN);
        (&mut r).take(WAL_HEADER_LEN as u64).read_to_end(&mut hdr)?;
        let anchor = Self::parse_header(&hdr)?;
        let mut off = WAL_HEADER_LEN as u64;
        let mut expected = anchor.first_seq;
        let mut fixed = [0u8; 8 + HEADER_LEN + 4];
        let mut first = vec![0u8; head];
        while off + Self::record_len(0) <= len {
            r.read_exact(&mut fixed)?;
            let seq = u64::from_be_bytes(fixed[..8].try_into().expect("8"));
            let Some(header) = RoutingHeader::decode(&fixed[8..8 + HEADER_LEN]) else {
                break;
            };
            let plen = u32::from_be_bytes(fixed[8 + HEADER_LEN..].try_into().expect("4")) as usize;
            let end = off + Self::record_len(plen);
            if seq != expected || end > len {
                break;
            }
            let took = head.min(plen);
            r.read_exact(&mut first[..took])?;
            let rec = RecordHead {
                seq,
                header,
                payload_len: plen,
                payload_head: &first[..took],
            };
            if let Some(answer) = visit(&rec) {
                return Ok(Some(answer));
            }
            // The rest of the payload and the record's hash, unread: within
            // the buffer a skip is a step along it, past it one seek.
            r.seek_relative((plen - took + 32) as i64)?;
            off = end;
            expected += 1;
        }
        Ok(None)
    }

    /// Keep only the first `kept` of `entries` — the records [`Wal::open`]
    /// returned, in order — truncating the file after them and writing its
    /// zero-filled space again, synced, before anything is appended. For an
    /// owner that judges the records after them never acknowledged: a sealed
    /// store's records that no beacon covers (remediation plan NEW-4), which
    /// no sync made durable and nothing acknowledged. Truncating them is
    /// required, not tidy, for the reason a torn tail is truncated: an append
    /// after them would chain from the kept head while sitting behind them in
    /// the file, and the next open would stop at it.
    pub fn keep_first(&mut self, entries: &[Entry], kept: usize) -> std::io::Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        self.refuse_if_failed()?;
        let kept = kept.min(entries.len());
        let end = WAL_HEADER_LEN as u64
            + entries[..kept].iter().map(|e| Self::record_len(e.payload.len())).sum::<u64>();
        if end >= self.end {
            return Ok(());
        }
        let flushed = self.writer().and_then(|w| w.flush());
        self.latch(flushed)?;
        let f = self.writer()?.get_mut();
        let cut = f
            .set_len(end)
            .and_then(|()| f.seek(SeekFrom::Start(end)))
            .and_then(|_| zero_fill(f, WAL_PREALLOC_FIRST))
            .and_then(|()| f.sync_all())
            .and_then(|()| f.seek(SeekFrom::Start(end)));
        self.latch(cut)?;
        self.end = end;
        self.alloc = end + WAL_PREALLOC_FIRST;
        self.step = WAL_PREALLOC_FIRST;
        counted!("wal.records no sync covered were dropped");
        Ok(())
    }

    /// Replay the COMPLETE, chain-valid records after the header, returning
    /// them and the byte offset where the valid prefix ends — the logical end.
    /// Stops at the first record that is short, does not decode, or fails its
    /// sequence or chain-hash check: a torn tail, a bit flip, or the
    /// zero-filled space a sink writes ahead of its end.
    fn scan(buf: &[u8], anchor: &WalAnchor) -> (Vec<Entry>, usize) {
        let mut entries: Vec<Entry> = Vec::new();
        // The valid prefix INCLUDES the header, so a torn-tail truncation can
        // never cut into it — which is what made `good == 0` destructive.
        let mut good = WAL_HEADER_LEN;
        let mut off = WAL_HEADER_LEN;
        while off + 8 + HEADER_LEN + 4 <= buf.len() {
            let seq = u64::from_be_bytes(buf[off..off + 8].try_into().unwrap());
            // Numbered past any log's: no record can follow it, so it ends
            // the valid prefix as a torn one does.
            if seq >= COUNTER_LIMIT {
                break;
            }
            let hdr = off + 8;
            let Some(header) = RoutingHeader::decode(&buf[hdr..hdr + HEADER_LEN]) else {
                break;
            };
            let plen_at = hdr + HEADER_LEN;
            let plen = u32::from_be_bytes(buf[plen_at..plen_at + 4].try_into().unwrap()) as usize;
            let pay_at = plen_at + 4;
            let end = pay_at + plen + 32;
            if end > buf.len() {
                break; // payload/hash truncated → torn tail
            }
            let payload = buf[pay_at..pay_at + plen].to_vec();
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&buf[pay_at + plen..end]);
            // The chain anchors at the header, not at genesis: a rotated
            // file's first record extends the hash the checkpoint recorded.
            let (prev, expected_seq) = match entries.last() {
                Some(e) => (e.hash, e.seq + 1),
                None => (anchor.prev_hash, anchor.first_seq),
            };
            if seq != expected_seq
                || hash != entry_hash(&prev, seq, &header, &payload_digest(&payload))
            {
                break; // torn / bit-flipped tail
            }
            entries.push(Entry {
                seq,
                header,
                payload,
                hash,
            });
            off = end;
            good = end;
        }
        // A commit cut short between two of its appends ends the log at its
        // first record, as a torn record ends it at itself.
        let keep = complete_prefix(&entries);
        if keep < entries.len() {
            counted!("log.dropped a commit a crash cut short");
            for e in &entries[keep..] {
                good -= 8 + HEADER_LEN + 4 + e.payload.len() + 32;
            }
            entries.truncate(keep);
        }
        (entries, good)
    }

    /// What follows the valid prefix `buf[..good]`, judged strictly.
    ///
    /// A crash mid-append leaves one of two shapes: zero-fill (the space a
    /// sink writes ahead of its end — nothing was appended into it), or the
    /// start of ONE record whose unwritten end is still zero-fill or is cut
    /// off by the end of the file. Anything else is [`WalTail::Broken`]:
    /// records follow the one that failed, or the one that failed is whole —
    /// written to its last byte — and was damaged after it was written.
    /// Dropping either would be deleting evidence.
    ///
    /// The failing record's extent comes from its own length field, which is
    /// as damageable as any other byte. A length flipped so the record seems
    /// to run to the end of the file would make everything after it look like
    /// one torn record — so the extent is also searched for a record that
    /// chains from the 32 bytes before it, which is exactly what the record
    /// after a damaged one is. Only a record written in full after a torn one
    /// could match, and a crash does not write out of order within one append
    /// batch often enough to matter: when it does, the open refuses, which is
    /// the direction to fail in. For the same reason the failing record is
    /// itself tried at the length its written bytes imply: a whole last
    /// record whose length was flipped longer seems to run on into the
    /// zero-fill, or past the end of the file, and would read as torn.
    ///
    /// One shape stays ambiguous: a whole record whose hash happens to end in
    /// a zero byte (one in 256) reads as ending in zero-fill. A tear cannot be
    /// told from it, so it is discarded as one.
    fn strict_tail(buf: &[u8], good: usize, entries: &[Entry], anchor: &WalAnchor) -> WalTail {
        const FIXED: usize = 8 + HEADER_LEN + 4;
        let rest = &buf[good..];
        if rest.iter().all(|b| *b == 0) {
            return WalTail::Clean;
        }
        let expected = entries.last().map_or(anchor.first_seq, |e| e.seq + 1);
        let broken = WalTail::Broken {
            seq: expected,
            offset: good as u64,
        };
        // Where the failing record says it ends — `None` when too little of
        // it is left to say.
        let claimed_end = (rest.len() >= FIXED).then(|| {
            let at = good + 8 + HEADER_LEN;
            let plen = u32::from_be_bytes(buf[at..at + 4].try_into().expect("4")) as usize;
            good.saturating_add(FIXED + 32).saturating_add(plen)
        });
        let frame_end = claimed_end.map_or(buf.len(), |e| e.min(buf.len()));
        if buf[frame_end..].iter().any(|b| *b != 0) {
            return broken;
        }
        if Self::chains_within(&buf[..frame_end], good + FIXED + 32, expected) {
            return broken;
        }
        // Written to its last byte: whole, so damaged rather than torn.
        if claimed_end.is_some_and(|e| e <= buf.len() && buf[e - 1] != 0) {
            return broken;
        }
        // Whole at the length its written bytes imply: its length field was
        // damaged. The written bytes end where the zero-fill starts — or up
        // to three bytes later, for a hash that itself ends in zeroes.
        let prev = entries.last().map_or(anchor.prev_hash, |e| e.hash);
        let written = good + rest.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
        if (written..(written + 4).min(buf.len() + 1))
            .any(|end| Self::whole_at(buf, good, end, expected, &prev))
        {
            return broken;
        }
        WalTail::Torn {
            bytes: (frame_end - good) as u64,
        }
    }

    /// Whether `buf[at..end]` is a record numbered `seq` that chains from
    /// `prev`, whatever its length field says.
    fn whole_at(buf: &[u8], at: usize, end: usize, seq: u64, prev: &[u8; 32]) -> bool {
        const FIXED: usize = 8 + HEADER_LEN + 4;
        if end > buf.len() || end < at + FIXED + 32 {
            return false;
        }
        if u64::from_be_bytes(buf[at..at + 8].try_into().expect("8")) != seq {
            return false;
        }
        let Some(header) = RoutingHeader::decode(&buf[at + 8..at + 8 + HEADER_LEN]) else {
            return false;
        };
        let payload = &buf[at + FIXED..end - 32];
        buf[end - 32..end] == entry_hash(prev, seq, &header, &payload_digest(payload))
    }

    /// Whether `buf` holds, at some offset from `from` on, a complete record
    /// numbered after `after` whose hash chains from the 32 bytes before it.
    fn chains_within(buf: &[u8], from: usize, after: u64) -> bool {
        const FIXED: usize = 8 + HEADER_LEN + 4;
        let mut o = from;
        while o + FIXED + 32 <= buf.len() {
            let seq = u64::from_be_bytes(buf[o..o + 8].try_into().expect("8"));
            // No more records can follow than there are bytes to hold them.
            if seq > after && seq - after <= buf.len() as u64 {
                if let Some(header) = RoutingHeader::decode(&buf[o + 8..o + 8 + HEADER_LEN]) {
                    let at = o + 8 + HEADER_LEN;
                    let plen = u32::from_be_bytes(buf[at..at + 4].try_into().expect("4")) as usize;
                    let end = (o + FIXED + 32).saturating_add(plen);
                    if end <= buf.len() {
                        let mut prev = [0u8; 32];
                        prev.copy_from_slice(&buf[o - 32..o]);
                        let payload = &buf[o + FIXED..o + FIXED + plen];
                        if buf[end - 32..end]
                            == entry_hash(&prev, seq, &header, &payload_digest(payload))
                        {
                            return true;
                        }
                    }
                }
            }
            o += 1;
        }
        false
    }

    /// The LOGICAL length of the WAL at `path`: the byte after its last
    /// complete, chain-valid record. The file itself runs on past this in
    /// zero-filled space (see the `alloc` field of `Wal`), so its metadata length says
    /// nothing about how much log it holds. `None` for a file that is absent,
    /// empty, or not a WAL. Read-only.
    pub fn logical_len(path: &std::path::Path) -> Option<u64> {
        let buf = std::fs::read(path).ok()?;
        if buf.len() < WAL_HEADER_LEN || buf[..8] != WAL_MAGIC {
            return None;
        }
        let first_seq = u64::from_be_bytes(buf[12..20].try_into().ok()?);
        let mut prev_hash = [0u8; 32];
        prev_hash.copy_from_slice(&buf[20..52]);
        let (_, good) = Self::scan(
            &buf,
            &WalAnchor {
                first_seq,
                prev_hash,
            },
        );
        Some(good as u64)
    }

    /// Whether the WAL at `path` holds a complete, chain-valid commit — what
    /// [`Wal::logical_len`] past the header says — read from its start only as
    /// far as the end of its first such commit: a record that is chain-valid
    /// and does not continue its commit, after nothing but chain-valid ones.
    /// `logical_len` reads the whole file into memory and hashes every record
    /// to learn that; a boot asks it of every directory, and a 170 MiB log
    /// spent 912 ms of a 7.2 s boot there (the follow-up L-1315). `None` for
    /// a file that is absent, empty, or not a WAL. Read-only.
    pub fn holds_a_commit(path: &std::path::Path) -> Option<bool> {
        use std::io::Read;
        let mut file = std::io::BufReader::new(std::fs::File::open(path).ok()?);
        let mut hdr = [0u8; WAL_HEADER_LEN];
        file.read_exact(&mut hdr).ok()?;
        if hdr[..8] != WAL_MAGIC {
            return None;
        }
        let first_seq = u64::from_be_bytes(hdr[12..20].try_into().ok()?);
        let mut next = (first_seq, <[u8; 32]>::try_from(&hdr[20..52]).ok()?);
        // Record by record, as `scan` checks each: the first that does not
        // frame, decode or extend the chain ends the valid prefix. `scan`
        // then cuts the prefix's trailing commits that do not end — each
        // the run of records of one timestamp — until one does: so the log
        // holds a commit when some run's last record ends its commit, and the
        // first such run decides it.
        let mut run: Option<(u64, bool)> = None;
        loop {
            let Some((header, hash)) = Self::next_valid(&mut file, next) else {
                return Some(run.is_some_and(|(_, ends)| ends));
            };
            match run {
                Some((ts, true)) if ts != header.commit_ts => return Some(true),
                _ => run = Some((header.commit_ts, !header.continues)),
            }
            next = (next.0 + 1, hash);
        }
    }

    /// The next record of `file`, when it frames, decodes, is numbered
    /// `seq` and extends the chain from `prev`: its header and hash.
    fn next_valid(file: &mut impl std::io::Read, (seq_next, prev): (u64, [u8; 32])) -> Option<(RoutingHeader, [u8; 32])> {
        use std::io::Read;
        let mut fixed = [0u8; 8 + HEADER_LEN + 4];
        file.read_exact(&mut fixed).ok()?;
        let seq = u64::from_be_bytes(fixed[..8].try_into().ok()?);
        if seq >= COUNTER_LIMIT || seq != seq_next {
            return None;
        }
        let header = RoutingHeader::decode(&fixed[8..8 + HEADER_LEN])?;
        let plen = u32::from_be_bytes(fixed[8 + HEADER_LEN..].try_into().ok()?) as usize;
        // Read through a bounded reader: a length read from the file is not
        // the size of an allocation until the bytes are there.
        let mut payload = Vec::new();
        if (&mut *file).take(plen as u64).read_to_end(&mut payload).ok()? < plen {
            return None;
        }
        let mut hash = [0u8; 32];
        file.read_exact(&mut hash).ok()?;
        (hash == entry_hash(&prev, seq, &header, &payload_digest(&payload))).then_some((header, hash))
    }

    /// The anchor recorded in `path`'s header — `None` for a file that is
    /// absent, empty, or not a WAL. A read of the header alone, for a test or
    /// an operator asking "where does this file's chain start".
    pub fn read_anchor(path: &std::path::Path) -> Option<WalAnchor> {
        use std::io::Read;
        let mut file = std::fs::File::open(path).ok()?;
        let mut hdr = [0u8; WAL_HEADER_LEN];
        file.read_exact(&mut hdr).ok()?;
        if hdr[..8] != WAL_MAGIC {
            return None;
        }
        let first_seq = u64::from_be_bytes(hdr[12..20].try_into().ok()?);
        let mut prev_hash = [0u8; 32];
        prev_hash.copy_from_slice(&hdr[20..52]);
        Some(WalAnchor {
            first_seq,
            prev_hash,
        })
    }

    fn write_header(file: &mut std::fs::File, anchor: &WalAnchor) -> std::io::Result<()> {
        Self::write_header_floored(file, anchor, 0)
    }

    /// [`Wal::write_header`] of a log whose history begins at `floor` — zero
    /// for every log but one a history purge rewrote.
    fn write_header_floored(file: &mut std::fs::File, anchor: &WalAnchor, floor: u64) -> std::io::Result<()> {
        use std::io::Write;
        let mut hdr = Vec::with_capacity(WAL_HEADER_LEN);
        hdr.extend_from_slice(&WAL_MAGIC);
        hdr.extend_from_slice(&version_for(floor).to_be_bytes());
        hdr.extend_from_slice(&anchor.first_seq.to_be_bytes());
        hdr.extend_from_slice(&anchor.prev_hash);
        hdr.extend_from_slice(&floor.to_be_bytes());
        hdr.extend_from_slice(&[0u8; 4]); // reserved
        debug_assert_eq!(hdr.len(), WAL_HEADER_LEN);
        file.write_all(&hdr)
    }

    /// The HISTORY FLOOR this log's header says: the commit timestamp below
    /// which its records are no longer the whole history — a history purge
    /// rewrote the log to the versions its store kept, and retired the rest
    /// below the floor (remediation plan L10). A point-in-time read, or a
    /// restore, beneath it would be answered from a history that is not all
    /// there, and is refused. Zero for a log never rewritten.
    #[must_use]
    pub fn history_floor(&self) -> u64 {
        self.floor
    }

    /// Have the next rotation's header say `floor` ([`Wal::history_floor`]):
    /// for a copy of another log — a backup, a restore — that carries its
    /// source's floor with its records.
    pub fn set_history_floor(&mut self, floor: u64) {
        self.floor = floor;
    }

    /// [`Wal::history_floor`] of the log at `path`, read from its header
    /// alone — `None` for a file that is absent, empty, or not a WAL.
    #[must_use]
    pub fn read_history_floor(path: &std::path::Path) -> Option<u64> {
        use std::io::Read;
        let mut file = std::fs::File::open(path).ok()?;
        let mut hdr = [0u8; WAL_HEADER_LEN];
        file.read_exact(&mut hdr).ok()?;
        (hdr[..8] == WAL_MAGIC).then(|| header_floor(&hdr))
    }

    /// ROTATE the file at `self.path`: write a successor holding only the
    /// records at or after `anchor.first_seq` (`keep`, which the caller took
    /// from its commit log), anchored at the checkpoint boundary; `fsync` it;
    /// rename it over the old file; `fsync` the directory. The successor is
    /// complete before the rename, so a crash at any point leaves either the
    /// whole old file or the whole new one — never a torn checkpoint. The
    /// old handle is dropped with `self`; the returned sink appends to the
    /// new file after its last record.
    ///
    /// The prefix dropped is the checkpoint's retention statement: every
    /// record below `first_seq` is in a sealed segment on disk. Recovery of
    /// those rows is the segment's job now, and the new header's anchor is
    /// what lets the suffix still verify.
    pub fn rotate(&mut self, anchor: WalAnchor, keep: &[Entry]) -> std::io::Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        self.refuse_if_failed()?;
        let path = self.path.clone();
        let successor = path.with_extension("wal.rotating");
        let mut end = WAL_HEADER_LEN as u64;
        let mut file = {
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&successor)?;
            Self::write_header_floored(&mut file, &anchor, self.floor)?;
            let mut w = std::io::BufWriter::new(file);
            for e in keep {
                debug_assert!(
                    e.seq >= anchor.first_seq,
                    "a kept record precedes the anchor"
                );
                let len = frame_len(e.payload.len())?;
                w.write_all(&e.seq.to_be_bytes())?;
                w.write_all(&e.header.encode())?;
                w.write_all(&len.to_be_bytes())?;
                w.write_all(&e.payload)?;
                w.write_all(&e.hash)?;
                end += Self::record_len(e.payload.len());
            }
            w.flush()?;
            // The successor's zero-filled space, synced with its records.
            zero_fill(w.get_mut(), WAL_PREALLOC_FIRST)?;
            w.get_ref().sync_all()?;
            w.into_inner().map_err(std::io::IntoInnerError::into_error)?
        };
        // The successor's own handle, positioned and cloned BEFORE the rename
        // (the rename keeps the inode): after it, `path` names the successor
        // and the old handle writes to a file nothing names, so nothing that
        // can fail may stand between the rename and the swap (the review of
        // #28). At the LOGICAL end: the file continues in zeros past the last
        // kept record, and an append at the physical end would land after them.
        file.seek(SeekFrom::Start(end))?;
        let handoff = file.try_clone()?;
        // Everything above left `self` untouched: a failure there keeps the
        // old file and the old sink, and the caller's log is still durable.
        // The old handle is flushed before the swap so a failed rename leaves
        // nothing of it unwritten either — and a failed flush latches, as one
        // anywhere does.
        let flushed = self.writer().and_then(|w| w.flush());
        self.latch(flushed)?;
        std::fs::rename(&successor, &path)?;
        self.w = Some(std::io::BufWriter::new(file));
        self.end = end;
        self.alloc = end + WAL_PREALLOC_FIRST;
        self.step = WAL_PREALLOC_FIRST;
        self.handoff = Some(handoff);
        // The rename is durable only once its directory is synced. A failure
        // here latches: a commit acknowledged after it would be lost if the
        // rename were.
        let synced = sync_parent_dir(&path).and_then(|()| fault_after_rename());
        self.latch(synced)?;
        counted!("wal.rotated");
        Ok(())
    }

    fn write_entry(&mut self, e: &Entry) -> std::io::Result<()> {
        self.refuse_if_failed()?;
        let written = self.writer().and_then(|w| write_record(w, e));
        self.latch(written)?;
        self.end += Self::record_len(e.payload.len());
        Ok(())
    }

    /// Refuse, once a write, flush or sync has failed (see `failed`).
    fn refuse_if_failed(&self) -> std::io::Result<()> {
        match &self.failed {
            None => Ok(()),
            Some(why) => Err(std::io::Error::other(format!(
                "the log refuses every write after one failed ({why}): nothing after it may be \
                 acknowledged; restart the process to recover"
            ))),
        }
    }

    /// `r`, the outcome of a write, flush or sync — latched if it failed.
    fn latch<T>(&mut self, r: std::io::Result<T>) -> std::io::Result<T> {
        if let Err(e) = &r {
            if self.failed.is_none() {
                counted!("wal.failed: every later write refused");
                self.failed = Some(e.to_string());
            }
        }
        r
    }

    /// Whether a write, flush or sync has failed, so every later one is
    /// refused.
    #[must_use]
    pub fn has_failed(&self) -> bool {
        self.failed.is_some()
    }

    /// Declare the log failed, for `why`: every later write, flush and sync
    /// is refused, exactly as after one the disk refused. The first reason
    /// is kept.
    ///
    /// For an owner that learns the storage is gone before a write finds
    /// out (a volume detached, a device failing its health checks) and
    /// wants nothing more acknowledged from that moment. There is no way
    /// back but a new open: that is the point of it.
    pub fn fail(&mut self, why: &str) {
        if self.failed.is_none() {
            counted!("wal.failed: every later write refused");
            self.failed = Some(why.to_string());
        }
    }

    /// Give the file up, for `why`: the log is failed ([`Wal::fail`]), its
    /// handle is closed, and every record still in its buffer is DISCARDED,
    /// never written.
    ///
    /// For an owner that is about to let something else open the same file —
    /// a database closing, so its directory can be opened again. A failed
    /// log keeps the records its last flush could not write, and a buffered
    /// writer writes what it holds when it is dropped. Dropped after the
    /// directory was reopened, it would put records nobody was ever told
    /// were durable on top of ones somebody was — at the old writer's
    /// offset, in a file another log now owns. So a log that is done says so
    /// here, before its directory is released, and from then on holds
    /// nothing that can reach the file.
    pub fn abandon(&mut self, why: &str) {
        self.fail(why);
        self.handoff = None;
        if let Some(w) = self.w.take() {
            // `into_parts` hands the buffer back instead of flushing it.
            let (_file, _unwritten) = w.into_parts();
            counted!("wal.abandoned: its buffer discarded and its file closed");
        }
    }

    /// The buffered file, or the refusal an abandoned log gives.
    fn writer(&mut self) -> std::io::Result<&mut std::io::BufWriter<std::fs::File>> {
        self.w.as_mut().ok_or_else(|| {
            std::io::Error::other("the log was abandoned by its owner: it holds no file to write")
        })
    }

    /// The on-disk size of one record with a `plen`-byte payload.
    fn record_len(plen: usize) -> u64 {
        (8 + HEADER_LEN + 4 + plen + 32) as u64
    }

    /// Hand every buffered record to the OS — and, when the zero-filled space
    /// ahead of the end is running out, write more of it (see the `alloc` field of `Wal`).
    ///
    /// The extension runs HERE, where the caller already holds the lock that
    /// orders appends and the buffer has just been emptied, so the file's
    /// offset can move to the allocation frontier and back without racing an
    /// append. It is not synced on its own: the next commit's sync makes it
    /// durable along with the records, and costs one slower sync per step.
    fn flush(&mut self) -> std::io::Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        self.refuse_if_failed()?;
        // A failed flush can leave part of the buffered records in the file.
        // A failed EXTENSION below does not latch: the offset is put back at
        // the logical end whatever the fill did, and the records are whole.
        // Under group commit nobody is told of it, and the next sync asks for
        // the space again. A store whose commit pays its own sync latches the
        // log itself, whatever failed, since it tells that commit so.
        let flushed = self.writer().and_then(|w| w.flush());
        self.latch(flushed)?;
        if self.alloc.saturating_sub(self.end) < self.step / 4 {
            let from = self.alloc.max(self.end);
            let step = (self.step * 2).min(WAL_PREALLOC_MAX_STEP);
            let end = self.end;
            let f = self.writer()?.get_mut();
            let filled = f
                .seek(SeekFrom::Start(from))
                .and_then(|_| zero_fill(f, step));
            // Back to the logical end WHATEVER the fill did: an extension that
            // failed part-way (a full disk) must not leave the offset where
            // the next append would land after a gap, which replay would read
            // as the end of the log and drop everything after it.
            f.seek(SeekFrom::Start(end))?;
            filled?;
            self.alloc = from + step;
            self.step = step;
            counted!("wal.zero-filled space extended");
        }
        Ok(())
    }

    /// Make every record written so far durable.
    ///
    /// `sync_data` (fdatasync), not `sync_all`: the records land inside space
    /// that was written and synced before them, so there is no metadata a
    /// data sync would miss — and on Linux `fdatasync` still flushes a size
    /// change when an append outruns the space, so the durability promise
    /// holds even then. The creation, rotation and open paths keep `sync_all`.
    fn sync(&mut self) -> std::io::Result<()> {
        self.flush()?;
        FSYNCS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let synced = self.writer().and_then(|w| w.get_ref().sync_data());
        self.latch(synced)
    }
}

// ── A history purge's rewrite (remediation plan L10) ─────────────────────────

impl Wal {
    /// Read the first `upto` records of the WHOLE-HISTORY log at `path` — one
    /// never rotated — in order, each checked against its predecessor from
    /// genesis, handing each to `f`, and return the chain head after them.
    ///
    /// Streamed, a record at a time, so a log of any size is read in a
    /// buffer's memory; and read only, so a writer appending to the file
    /// meanwhile is not disturbed: the records asked for were made whole
    /// before the call, and nothing after them is read. Refused, with
    /// nothing more handed to `f`: a rotated log, a record that does not
    /// follow its predecessor, a log that ends before `upto` records, and
    /// any error `f` returns.
    pub fn read_records(
        path: &std::path::Path,
        upto: u64,
        f: &mut dyn FnMut(Entry) -> std::io::Result<()>,
    ) -> Result<[u8; 32], WalError> {
        use std::io::Read;
        const FIXED: usize = 8 + HEADER_LEN + 4;
        let file = std::fs::File::open(path)?;
        let size = file.metadata()?.len();
        let mut r = std::io::BufReader::with_capacity(1 << 20, file);
        let ends = |seq: u64| {
            WalError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("{} ends at record {seq}, before the {upto} it was read for", path.display()),
            ))
        };
        let mut hdr = [0u8; WAL_HEADER_LEN];
        if size < WAL_HEADER_LEN as u64 {
            return Err(WalError::ShortHeader { len: size as usize });
        }
        r.read_exact(&mut hdr)?;
        let anchor = Self::parse_header(&hdr)?;
        if anchor.first_seq != 0 {
            return Err(WalError::Rotated {
                first_seq: anchor.first_seq,
            });
        }
        let mut prev = anchor.prev_hash;
        let mut offset = WAL_HEADER_LEN as u64;
        let mut fixed = [0u8; FIXED];
        for seq in 0..upto {
            if offset + (FIXED as u64) + 32 > size {
                return Err(ends(seq));
            }
            r.read_exact(&mut fixed)?;
            let found = u64::from_be_bytes(fixed[..8].try_into().expect("8"));
            let header = RoutingHeader::decode(&fixed[8..8 + HEADER_LEN]);
            let plen = u32::from_be_bytes(fixed[8 + HEADER_LEN..].try_into().expect("4")) as usize;
            let (Some(header), true) = (header, found == seq) else {
                return Err(WalError::Broken { seq, offset });
            };
            // A length past the file's end is no record: never allocated.
            if offset + Self::record_len(plen) > size {
                return Err(ends(seq));
            }
            let mut payload = vec![0u8; plen];
            r.read_exact(&mut payload)?;
            let mut hash = [0u8; 32];
            r.read_exact(&mut hash)?;
            if hash != entry_hash(&prev, seq, &header, &payload_digest(&payload)) {
                return Err(WalError::Broken { seq, offset });
            }
            prev = hash;
            offset += Self::record_len(plen);
            f(Entry {
                seq,
                header,
                payload,
                hash,
            })?;
        }
        Ok(prev)
    }

    /// Begin a [`LogRewrite`] of this log: its successor created beside it,
    /// its header saying `floor`. Written over a successor an earlier rewrite
    /// a crash cut short left there, which nothing reads.
    fn begin_rewrite(&self, floor: u64, mac: Option<BeaconMac>, window_from: u64) -> std::io::Result<LogRewrite> {
        self.refuse_if_failed()?;
        let temp = self.path.with_extension("wal.rewriting");
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&temp)?;
        Self::write_header_floored(&mut file, &WalAnchor::genesis(), floor)?;
        Ok(LogRewrite {
            temp,
            w: std::io::BufWriter::with_capacity(1 << 20, file),
            end: WAL_HEADER_LEN as u64,
            head: genesis_hash(),
            seq: 0,
            read: 0,
            pending: None,
            adoption_owed: false,
            mac,
            floor,
            last_ts: 0,
            kept: 0,
            dropped: 0,
            window_from,
            window: None,
        })
    }

    /// Put `rw`'s successor in this log's place: closed off and synced,
    /// renamed over the log, the directory synced, and this sink appending to
    /// it from then on. Returns the records the commit log holds in memory
    /// again. Until the rename the log is untouched, and a failure before it
    /// removes the successor; a failure after it latches, as one after a
    /// rotation's rename does (see `failed`): `path` names the successor from
    /// then on, so nothing that can fail stands between the rename and the
    /// swap.
    fn install(&mut self, rw: LogRewrite) -> std::io::Result<RewriteWindow> {
        use std::io::Write;
        let temp = rw.temp.clone();
        let gone = |e: std::io::Error| {
            let _ = std::fs::remove_file(&temp);
            e
        };
        let closed = self.refuse_if_failed().and_then(|()| rw.close()).map_err(gone)?;
        // The old handle's buffer goes out first, so a failed rename leaves
        // nothing of it unwritten; a failed flush latches, as anywhere. The
        // successor's handles are closed before it is removed, which Windows
        // refuses for an open file.
        let flushed = self.writer().and_then(|w| w.flush());
        let renamed = self.latch(flushed).and_then(|()| std::fs::rename(&temp, &self.path));
        if let Err(e) = renamed {
            drop(closed);
            return Err(gone(e));
        }
        self.w = Some(std::io::BufWriter::new(closed.file));
        self.end = closed.end;
        self.alloc = closed.end + WAL_PREALLOC_FIRST;
        self.step = WAL_PREALLOC_FIRST;
        self.handoff = Some(closed.handoff);
        self.floor = closed.floor;
        let synced = sync_parent_dir(&self.path);
        self.latch(synced)?;
        counted!("wal.rewritten without purged records");
        Ok(closed.window)
    }
}

/// A [`LogRewrite`]'s successor, closed off and synced, positioned at its
/// logical end: what [`Wal::install`] swaps in.
struct ClosedRewrite {
    file: std::fs::File,
    /// Its second handle, for the group commit's fsync, taken before the
    /// rename ([`CommitLog::take_sync_handoff`]).
    handoff: std::fs::File,
    end: u64,
    floor: u64,
    window: RewriteWindow,
}

/// The records of a [`LogRewrite`] the commit log goes on holding in memory:
/// those from where its retained records began.
#[derive(Debug)]
struct RewriteWindow {
    /// The new sequence of the first.
    start: u64,
    /// The chain hash before it.
    prev: [u8; 32],
    entries: Vec<Entry>,
}

/// A log being REWRITTEN without some of its records: a history purge of a
/// log that is its store's whole history — a data directory's, which no
/// checkpoint ever cuts (remediation plan L10).
///
/// The log's records are offered to it in order, each kept or dropped
/// ([`LogRewrite::offer`]), and the kept ones are written to a successor
/// beside the log, each payload byte for byte — a value sealed at rest stays
/// sealed under the key it was sealed with. They are numbered again from
/// genesis and chained again: a chain cannot skip a record, so the head of
/// the rewritten log is not the old one's. Three things are made again
/// rather than copied:
///
/// - each commit's `continues` bits ([`RoutingHeader::continues`]): the last
///   record kept of a commit closes it, so a commit some of whose records
///   were dropped is still read whole, and is never taken for one a crash
///   cut short;
/// - the beacons: every old one MACs a chain that is no more, and goes. An
///   adoption beacon is written again where the old one stood, over the
///   records kept before it — the only ones that may hold a value in the
///   clear — and one beacon over every record ends the successor, so its
///   open authenticates the whole of it;
/// - the header, which says the history floor ([`Wal::history_floor`]).
///
/// [`CommitLog::install_rewrite`] puts it in the log's place, under the
/// log's own lock. Until then the log is untouched: a crash leaves the old
/// file whole, with the successor beside it, which nothing reads and the
/// next rewrite writes over.
pub struct LogRewrite {
    /// The successor, beside the log it replaces.
    temp: std::path::PathBuf,
    w: std::io::BufWriter<std::fs::File>,
    /// The successor's logical end: the byte after its last record.
    end: u64,
    /// The successor's chain head.
    head: [u8; 32],
    /// The next sequence the successor numbers.
    seq: u64,
    /// Records of the log offered so far: the next one's sequence.
    read: u64,
    /// The last record kept, not yet written: whether more of its commit is
    /// kept after it decides its `continues` bit.
    pending: Option<Entry>,
    /// An old adoption beacon was offered inside a commit, to be written
    /// again where the commit ends. A beacon is appended between commits,
    /// so this guards an order no log this build writes has.
    adoption_owed: bool,
    /// The MAC the successor's beacons are written with: the log's own.
    /// `None` for a log that writes none.
    mac: Option<BeaconMac>,
    /// The history floor its header says.
    floor: u64,
    /// The newest commit timestamp written, which a beacon is stamped with.
    last_ts: u64,
    kept: u64,
    dropped: u64,
    /// The old sequence from which the log holds its records in memory too:
    /// the records written for them are held again.
    window_from: u64,
    window: Option<RewriteWindow>,
}

impl std::fmt::Debug for LogRewrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogRewrite")
            .field("temp", &self.temp)
            .field("read", &self.read)
            .field("kept", &self.kept)
            .field("dropped", &self.dropped)
            .finish_non_exhaustive()
    }
}

impl LogRewrite {
    /// Offer the log's next record, `e`, kept or not. Records are offered in
    /// the log's order, every one of them, beacons included — a beacon is
    /// never kept, whatever `keep` says: the successor's own replace them.
    pub fn offer(&mut self, e: &Entry, keep: bool) -> std::io::Result<()> {
        if e.seq != self.read {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("a rewrite was offered record {} where record {} was due", e.seq, self.read),
            ));
        }
        self.read += 1;
        if is_beacon(&e.header) {
            let p = &e.payload;
            if p.len() == BEACON_PAYLOAD_LEN && p[..8] == BEACON_MAGIC && p[8] == BeaconKind::Adoption.byte() {
                self.adoption_owed = true;
            }
        } else if keep {
            if let Some(p) = self.pending.take() {
                self.emit(p, true)?;
            }
            self.pending = Some(e.clone());
            self.kept += 1;
        } else {
            self.dropped += 1;
        }
        if !e.header.continues {
            if let Some(p) = self.pending.take() {
                self.emit(p, false)?;
            }
        }
        if self.pending.is_none() && self.adoption_owed {
            self.adoption_owed = false;
            self.emit_beacon(BeaconKind::Adoption)?;
        }
        Ok(())
    }

    /// Records of the log kept so far — beacons not counted.
    #[must_use]
    pub fn kept(&self) -> u64 {
        self.kept
    }

    /// Records of the log dropped so far — beacons not counted.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Records of the log offered so far: the sequence of the next one due.
    #[must_use]
    pub fn offered(&self) -> u64 {
        self.read
    }

    /// Make what is written so far durable — the bulk of the successor,
    /// synced before the log's lock is taken to finish it, so the sync under
    /// that lock covers only what was written after.
    pub fn sync(&mut self) -> std::io::Result<()> {
        use std::io::Write;
        self.w.flush()?;
        self.w.get_ref().sync_data()
    }

    /// Give the rewrite up: the successor is removed, and the log was never
    /// touched.
    pub fn abandon(self) {
        let temp = self.temp.clone();
        drop(self);
        let _ = std::fs::remove_file(temp);
    }

    /// Write `old`, kept, as the successor's next record: numbered and
    /// chained again, its commit continued or closed by `continues`.
    fn emit(&mut self, old: Entry, continues: bool) -> std::io::Result<()> {
        let held = old.seq >= self.window_from;
        let header = RoutingHeader { continues, ..old.header };
        self.write(header, old.payload, held)
    }

    /// A beacon of `kind` over every record of the successor so far.
    fn emit_beacon(&mut self, kind: BeaconKind) -> std::io::Result<()> {
        let Some(mac) = self.mac.as_ref().map(std::sync::Arc::clone) else {
            return Ok(());
        };
        let tag = mac(&beacon_body(kind.byte(), self.seq, &self.head));
        let mut payload = Vec::with_capacity(BEACON_PAYLOAD_LEN);
        payload.extend_from_slice(&BEACON_MAGIC);
        payload.push(kind.byte());
        payload.extend_from_slice(&self.seq.to_be_bytes());
        payload.extend_from_slice(&tag);
        let header = RoutingHeader {
            realm: Realm(0),
            namespace: BEACON_NS,
            kind: Kind::LOG_BEACON,
            partition: Partition(0),
            op: Op::Put,
            commit_ts: self.last_ts,
            continues: false,
        };
        self.write(header, payload, false)
    }

    fn write(&mut self, header: RoutingHeader, payload: Vec<u8>, held: bool) -> std::io::Result<()> {
        if held && self.window.is_none() {
            self.window = Some(RewriteWindow {
                start: self.seq,
                prev: self.head,
                entries: Vec::new(),
            });
        }
        let hash = entry_hash(&self.head, self.seq, &header, &payload_digest(&payload));
        let e = Entry {
            seq: self.seq,
            header,
            payload,
            hash,
        };
        write_record(&mut self.w, &e)?;
        self.end += Wal::record_len(e.payload.len());
        self.head = hash;
        self.seq += 1;
        self.last_ts = self.last_ts.max(header.commit_ts);
        if let Some(w) = self.window.as_mut() {
            w.entries.push(e);
        }
        Ok(())
    }

    /// Close the successor off — the beacon over all of it, once every
    /// record was offered whole (a log that ended inside a commit is
    /// refused), its zero-filled space, a sync of both — and hand it over
    /// positioned at its logical end, with a second handle taken now.
    fn close(mut self) -> std::io::Result<ClosedRewrite> {
        use std::io::{Seek, SeekFrom};
        if self.pending.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the records a rewrite was offered end inside a commit",
            ));
        }
        if self.window.is_none() {
            self.window = Some(RewriteWindow {
                start: self.seq,
                prev: self.head,
                entries: Vec::new(),
            });
        }
        self.emit_beacon(BeaconKind::Batch)?;
        let window = self.window.take().expect("opened above");
        let mut file = self.w.into_inner().map_err(std::io::IntoInnerError::into_error)?;
        zero_fill(&mut file, WAL_PREALLOC_FIRST)?;
        file.sync_all()?;
        file.seek(SeekFrom::Start(self.end))?;
        let handoff = file.try_clone()?;
        Ok(ClosedRewrite {
            file,
            handoff,
            end: self.end,
            floor: self.floor,
            window,
        })
    }
}

impl CommitLog {
    /// Flush the durable sink's buffered records to the OS — a `write`, not
    /// an fsync — leaving what a sync owes as it was: so a reader of the file
    /// finds every record appended so far, whole. A no-op for a log with no
    /// sink.
    pub fn flush_sink(&mut self) -> std::io::Result<()> {
        match self.sink.as_mut() {
            Some(sink) => sink.flush(),
            None => Ok(()),
        }
    }

    /// The durable sink's file, when this log has one.
    #[must_use]
    pub fn sink_path(&self) -> Option<&std::path::Path> {
        self.sink.as_ref().map(|s| s.path.as_path())
    }

    /// The history floor the durable sink's header says
    /// ([`Wal::history_floor`]); zero for a log with no sink.
    #[must_use]
    pub fn history_floor(&self) -> u64 {
        self.sink.as_ref().map_or(0, |s| s.floor)
    }

    /// Begin a REWRITE of this log's durable sink without some of its records
    /// ([`LogRewrite`]): its successor is created beside it, saying `floor`,
    /// writing this log's beacons when it writes any, and holding in memory
    /// again what this log holds now. Every record is then offered to it in
    /// order — read back from the file, which a reader may do outside this
    /// log's lock ([`Wal::read_records`]), and the last of them from here —
    /// and [`CommitLog::install_rewrite`] puts it in place. Refused for a log
    /// with no sink, or one whose sink has failed.
    pub fn begin_rewrite(&self, floor: u64) -> std::io::Result<LogRewrite> {
        let Some(sink) = self.sink.as_ref() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "a log with no durable sink has no file to rewrite",
            ));
        };
        let mac = self.beacons.as_ref().map(|b| std::sync::Arc::clone(&b.mac));
        sink.begin_rewrite(floor, mac, self.first_seq())
    }

    /// Put `rw` in place of this log's durable sink — every record of the
    /// log offered to it, the last of them under the lock the caller holds
    /// across this call, so none lands between them and the swap — and
    /// become the log it wrote: its length, its head, its records in memory
    /// from where this log held them, its beacons. Returns the new length.
    ///
    /// A failure before the successor's rename leaves this log as it was,
    /// the successor removed; one after it latches the sink failed, as a
    /// rotation's does.
    pub fn install_rewrite(&mut self, rw: LogRewrite) -> std::io::Result<u64> {
        if rw.read != self.len() {
            let offered = rw.read;
            rw.abandon();
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("a rewrite was offered {offered} of the log's {} records", self.len()),
            ));
        }
        let Some(sink) = self.sink.as_mut() else {
            rw.abandon();
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "a log with no durable sink has no file to rewrite",
            ));
        };
        let window = sink.install(rw)?;
        // The records numbered again: those released unattributed lie below
        // the first one the window holds, whatever its number now.
        if self.unattributed_below > 0 && self.unattributed_before_ts.is_none() {
            self.unattributed_below = window.start.max(1);
        }
        self.truncated = window.start;
        self.truncated_head = (window.start > 0).then_some(window.prev);
        self.entries = window.entries;
        self.bytes.holds_now(&self.entries, self.truncated + self.entries.len() as u64);
        // Numbered again from the file's first record, which it holds all of.
        self.file_from = 0;
        self.chain_restart = None;
        self.by_tenant.clear();
        for e in &self.entries {
            self.by_tenant.entry((e.header.realm, e.header.namespace)).or_default().push(e.seq);
        }
        let len = self.len();
        if let Some(b) = self.beacons.as_mut() {
            b.covered = len;
        }
        self.dirty = false;
        Ok(len)
    }
}

/// `fsync` the directory holding `path`, so a rename (or a link, or a newly
/// created file) in it is durable. Every rename and link in the engine and
/// the server is followed by this call before its writer returns, and
/// `cargo xtask hygiene` refuses one that is not (remediation plan M18).
///
/// **On Windows it is a no-op.** The standard library cannot open a directory
/// there without a platform flag, and NTFS records a rename in its own
/// journal: the rename is atomic — the name is the old file or the new one,
/// never half of either — and is made durable when the journal is next
/// flushed, which this call does not force. So on Windows a power loss in the
/// moments after a rename can still undo it: the guarantee there is the
/// filesystem's, and this function claims no more. Where that is not enough —
/// the keystore, the key table and its ledger, whose nonce-stream fences a
/// rewound rename would hand out again — the writer renames written through
/// on Windows instead (engram-keystore's `MoveFileExW` with
/// `MOVEFILE_WRITE_THROUGH`), and calls this after it all the same. The call
/// is counted (`log.parent directory synced`): it is what a writer owes after
/// its rename on every platform, and the platform decides what it costs.
///
/// A bare file name's parent is the empty path, which names the working
/// directory but opens nothing, so it is synced as `.`: a server started as
/// `--config engram.toml` wrote its bootstrap token and then reported the
/// write as failed.
pub fn sync_parent_dir(path: &std::path::Path) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        sync_dir(dir)?;
    }
    counted!("log.parent directory synced");
    Ok(())
}

/// `fsync` the directory `dir` itself: what was created, renamed or removed in
/// it. [`sync_parent_dir`] of a path is this of the directory the path lies in,
/// and says what it is worth on each platform. It is the one to call where
/// several files were renamed in one directory, since `dir.join(".")` has the
/// parent of `dir` for its parent.
pub fn sync_dir(dir: &std::path::Path) -> std::io::Result<()> {
    let dir = if dir.as_os_str().is_empty() { std::path::Path::new(".") } else { dir };
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    SYNCED_DIRS.with(|s| {
        if let Some(seen) = s.borrow_mut().as_mut() {
            seen.push(dir.to_path_buf());
        }
    });
    Ok(())
}

std::thread_local! {
    /// The directories synced on this thread, while a test asks for them.
    static SYNCED_DIRS: std::cell::RefCell<Option<Vec<std::path::PathBuf>>> = const { std::cell::RefCell::new(None) };
}

/// What `f` answers, and the directories it had [`sync_dir`] sync on this
/// thread, in order: for a test of what a writer makes durable.
#[doc(hidden)]
pub fn dirs_synced_by<R>(f: impl FnOnce() -> R) -> (R, Vec<std::path::PathBuf>) {
    SYNCED_DIRS.with(|s| *s.borrow_mut() = Some(Vec::new()));
    let answer = f();
    (answer, SYNCED_DIRS.with(|s| s.borrow_mut().take()).unwrap_or_default())
}

#[cfg(test)]
std::thread_local! {
    /// A failure injected after a rotation's rename, for the fail-stop test.
    static FAULT_AFTER_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A failure injected after a rotation's rename (tests only; `Ok` otherwise).
#[cfg(test)]
fn fault_after_rename() -> std::io::Result<()> {
    if FAULT_AFTER_RENAME.with(std::cell::Cell::get) {
        Err(std::io::Error::other("injected: a failure after the rename"))
    } else {
        Ok(())
    }
}

#[cfg(not(test))]
fn fault_after_rename() -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod fail_stop {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    fn header(ts: u64) -> RoutingHeader {
        RoutingHeader {
            continues: false,
            realm: Realm(1),
            namespace: Namespace(1),
            kind: Kind::NODE,
            partition: Partition(1),
            op: Op::Put,
            commit_ts: ts,
        }
    }

    fn sink(log: &mut CommitLog) -> &mut Wal {
        log.sink.as_mut().expect("a sink")
    }

    /// A payload's length past what the frame's u32 holds is refused, not
    /// wrapped (ledger L-2402).
    #[test]
    fn a_payload_length_past_u32_is_refused_not_wrapped() {
        assert_eq!(frame_len(0).expect("0"), 0);
        assert_eq!(frame_len(u32::MAX as usize).expect("u32::MAX"), u32::MAX);
        if let Some(past) = (u32::MAX as usize).checked_add(1) {
            let e = frame_len(past).expect_err("a length past u32 was framed");
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
        }
    }

    /// A record past what its frame holds is refused before a byte of it is
    /// written, and the log stops (ledger L-2402): every later append and
    /// sync is refused, so no commit after it is acknowledged, a group's
    /// included (its syncer's flush is refused), and the next open finds the
    /// records before it whole and nothing of it. The frame's limit is
    /// lowered: a payload past 4 GiB is none a test makes.
    #[test]
    fn a_record_past_its_frame_stops_the_log_and_the_next_open_finds_those_before_it() {
        let dir = std::env::temp_dir().join(format!("engram-wal-framefail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("engram.wal");
        let (_, wal) = Wal::open(&path).expect("open");
        let mut log = CommitLog::new();
        log.attach_sink(wal);
        for ts in 1..=3u64 {
            log.append(header(ts), vec![ts as u8; 16]);
        }
        log.sync().expect("sync");
        FRAME_LIMIT.with(|l| l.set(Some(16)));
        let past = catch_unwind(AssertUnwindSafe(|| {
            log.append(header(4), vec![4u8; 17]);
        }));
        FRAME_LIMIT.with(|l| l.set(None));
        assert!(past.is_err(), "a record past its frame was appended");
        assert!(sink(&mut log).has_failed(), "a refused frame did not stop the log");
        let later = catch_unwind(AssertUnwindSafe(|| {
            log.append(header(5), vec![5u8; 16]);
        }));
        assert!(later.is_err(), "an append after the refused frame was taken");
        assert!(log.flush_to_os().is_err(), "a group's flush after the refused frame was taken");
        assert!(log.sync().is_err(), "a sync after the refused frame succeeded");
        drop(log);
        let (_, entries, _) = Wal::open_anchored(&path).expect("reopen");
        assert_eq!(
            entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![0, 1, 2],
            "the records before the refused one, whole, and nothing of it"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A checkpoint that fails after its rename is fail-stop too (the review
    /// of #28): from the rename on, `path` names the successor, and a commit
    /// acknowledged through a handle on the replaced file would be lost at the
    /// next start. The failure is injected after the rename: every later
    /// append and sync is refused, and the next open finds the kept records.
    #[test]
    fn a_rotation_that_fails_after_its_rename_refuses_every_later_write() {
        let dir = std::env::temp_dir().join(format!("engram-wal-rotfail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("engram.wal");
        let (_, wal) = Wal::open(&path).expect("open");
        let mut log = CommitLog::new();
        log.attach_sink(wal);
        for ts in 1..=4u64 {
            log.append(header(ts), vec![ts as u8; 16]);
        }
        log.sync().expect("sync");
        FAULT_AFTER_RENAME.with(|f| f.set(true));
        let rotated = log.rotate_sink_below(2);
        FAULT_AFTER_RENAME.with(|f| f.set(false));
        assert!(rotated.is_err(), "the failure after the rename was not reported");
        assert!(sink(&mut log).has_failed(), "a failure after the rename was not latched");
        let later = catch_unwind(AssertUnwindSafe(|| {
            log.append(header(5), b"after".to_vec());
        }));
        assert!(later.is_err(), "an append after the failed rotation was taken");
        assert!(log.sync().is_err(), "a sync after the failed rotation succeeded");
        drop(log);
        let (_, entries, _) = Wal::open_anchored(&path).expect("reopen the successor");
        assert_eq!(
            entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![2, 3],
            "the kept records, whole, and nothing acknowledged after the failure"
        );

        // The same rotation, unfailed: the successor takes later appends, and
        // its handoff is the handle a checkpoint installs.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let (_, wal) = Wal::open(&path).expect("open");
        let mut log = CommitLog::new();
        log.attach_sink(wal);
        for ts in 1..=4u64 {
            log.append(header(ts), vec![ts as u8; 16]);
        }
        log.sync().expect("sync");
        log.rotate_sink_below(2).expect("rotate");
        assert!(log.take_sync_handoff().is_some(), "a rotation hands its successor's sync handle on");
        assert!(log.take_sync_handoff().is_none(), "once");
        log.append(header(5), b"after".to_vec());
        log.sync().expect("sync after the rotation");
        drop(log);
        let (_, entries, _) = Wal::open_anchored(&path).expect("reopen");
        assert_eq!(entries.last().map(|e| e.payload.clone()), Some(b"after".to_vec()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A write error is fail-stop (the rev 275 review's major 19). It used to
    /// be a panic the server caught per session, after which commits went on
    /// being appended past a torn record — and were dropped at the next open,
    /// though each had been acknowledged. Here the file handle turns read-only
    /// under the log, as a full disk turns a write into an error: the failing
    /// append is refused, and so is every append and sync after it, even once
    /// the handle could write again. The next open finds what was synced
    /// before the failure, whole.
    #[test]
    fn a_failed_write_refuses_every_later_append_and_sync() {
        let dir = std::env::temp_dir().join(format!("engram-wal-failstop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("engram.wal");
        let (_, wal) = Wal::open(&path).expect("open");
        let mut log = CommitLog::new();
        log.attach_sink(wal);
        log.append(header(1), b"before".to_vec());
        log.sync().expect("sync before the failure");

        sink(&mut log).w = Some(std::io::BufWriter::new(std::fs::File::open(&path).expect("read-only")));
        let failing = catch_unwind(AssertUnwindSafe(|| {
            log.append(header(2), vec![7u8; 1 << 20]);
        }));
        assert!(failing.is_err(), "a write the file refused was taken");
        assert!(sink(&mut log).has_failed());

        // The handle could write again; the log still refuses.
        sink(&mut log).w = Some(std::io::BufWriter::new(
            std::fs::OpenOptions::new().write(true).open(&path).expect("writable"),
        ));
        let later = catch_unwind(AssertUnwindSafe(|| {
            log.append(header(3), b"after".to_vec());
        }));
        assert!(later.is_err(), "an append after a failed write was taken");
        assert!(log.sync().is_err(), "a sync after a failed write succeeded");
        assert!(log.sync_now().is_err(), "a group sync after a failed write succeeded");
        drop(log);

        let (entries, _) = Wal::open(&path).expect("reopen");
        assert_eq!(entries.len(), 1, "the next open finds what was synced before the failure");
        assert_eq!(entries[0].payload, b"before".to_vec());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The fallible append refuses where the plain one panics: the write the
    /// file refuses, and every one after it, is `Err`, and none is appended —
    /// the log keeps the length and head the last record it took left it.
    #[test]
    fn a_failed_write_is_refused_to_try_append_and_appends_nothing() {
        let dir = std::env::temp_dir().join(format!("engram-wal-tryappend-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("engram.wal");
        let (_, wal) = Wal::open(&path).expect("open");
        let mut log = CommitLog::new();
        log.attach_sink(wal);
        log.try_append(header(1), b"before".to_vec()).expect("a write the file takes");
        log.sync().expect("sync before the failure");
        let (len, head) = (log.len(), log.head());

        sink(&mut log).w = Some(std::io::BufWriter::new(std::fs::File::open(&path).expect("read-only")));
        assert!(log.try_append(header(2), vec![7u8; 1 << 20]).is_err(), "a write the file refused was taken");
        assert!(log.sink_failed().is_some(), "the refused write was not latched");
        sink(&mut log).w = Some(std::io::BufWriter::new(
            std::fs::OpenOptions::new().write(true).open(&path).expect("writable"),
        ));
        assert!(log.try_append(header(3), b"after".to_vec()).is_err(), "an append after a failed write was taken");
        assert_eq!((log.len(), log.head()), (len, head), "a refused record was appended");
        drop(log);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A beacon a sync owes is written through the fallible append: a write
    /// the file refuses while the beacon is written is the sync's `Err` —
    /// which every caller of `sync`, `sync_now` and `flush_to_os` handles —
    /// and the log fail-stop after it, never a panic out of a call that
    /// returns `io::Result`.
    #[test]
    fn a_beacon_the_file_refuses_is_the_syncs_error_not_a_panic() {
        type Call = fn(&mut CommitLog) -> std::io::Result<()>;
        let calls: [(&str, Call); 3] = [
            ("sync", |l| l.sync()),
            ("sync_now", |l| l.sync_now()),
            ("flush_to_os", |l| l.flush_to_os().map(drop)),
        ];
        for (name, call) in calls {
            let dir = std::env::temp_dir().join(format!("engram-wal-beacon-refused-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("dir");
            let path = dir.join("engram.wal");
            let (_, wal) = Wal::open(&path).expect("open");
            let mut log = CommitLog::new();
            log.attach_sink(wal);
            log.set_beacons(std::sync::Arc::new(|_: &[u8]| [7u8; 32]));
            log.try_append(header(1), b"owed a beacon".to_vec()).expect("a write the file takes");
            // A handle the file refuses writes through, its buffer too small
            // for the beacon's record: the beacon's own write is refused.
            sink(&mut log).w = Some(std::io::BufWriter::with_capacity(16, std::fs::File::open(&path).expect("read-only")));
            let synced = catch_unwind(AssertUnwindSafe(|| call(&mut log)));
            assert!(matches!(synced, Ok(Err(_))), "{name}: a beacon the file refused was not the call's error");
            assert!(log.sink_failed().is_some(), "{name}: the refused beacon was not latched");
            drop(log);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
