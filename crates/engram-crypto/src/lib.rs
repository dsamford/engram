//! M5 — the crypto seam: tenant keys, AEAD sealing, redaction discipline.
//!
//! # Envelope v2: every ciphertext names its key generation
//!
//! `version:u8 = 2 | alg:u8 | epoch:u32 BE | nonce:12 | ct | tag:16`, with the
//! associated data `version ‖ alg ‖ realm_be ‖ epoch_be ‖ binding`. The epoch
//! is what makes ROTATION possible without a rewrite: a reader asks for the key
//! the envelope names, instead of trial-decrypting against every generation a
//! realm has had. Both the epoch and the algorithm are authenticated, so a
//! header that claims a different generation, or a different algorithm, fails
//! to open rather than being believed. v1 — no epoch, no algorithm — is
//! REFUSED: no v1 byte ever reached production storage, which made this the
//! cheapest moment there will ever be to make the format one-way (security
//! plan §2.2).
//!
//! # Envelope v3: a wide value, sealed in chunks
//!
//! `version:u8 = 3 | alg:u8 | epoch:u32 BE | nonce:12 | total:u64 BE`, then
//! the plaintext in chunks of [`CHUNK_LEN`] bytes (the last one shorter, at
//! least one chunk), each `ct | tag:16`. Chunk `i` is sealed under the nonce
//! `stream ‖ (counter + i)`, the header's nonce being chunk 0's: the sealer
//! takes one counter for each chunk ([`Sealer::seal_chunked_into`]), so the
//! nonces stay unique by construction, as every other seal's are. Each
//! chunk's associated data is v2's with the version 3, then `i:u32 ‖
//! chunks:u32 ‖ total:u64 ‖ CHUNK_LEN:u32`: a chunk moved to another place,
//! another value or another version of one value, a chunk dropped, the count
//! or the total changed, or the boundaries re-cut, fails to open, and so does
//! a v3 chunk presented as a v2 envelope or the other way round. What the
//! disk shows is what a v2 envelope shows: the length of the value.
//!
//! The point of it is a READER that wants part of a value: [`Chunked`] opens
//! chunk by chunk, so a read of one field of a 330 KB record opens the
//! chunks that hold that field and the record's directory, not the record
//! (ledger L-2338). [`open_into`] opens every chunk, so every reader of a v2
//! envelope reads a v3 one whole.
//!
//! # Nonces are partitioned, not sequenced
//!
//! GCM needs nonce UNIQUENESS per key; a repeat forfeits confidentiality of
//! every value under that key, silently. The first design sequenced one
//! counter per key and asked the caller to "resume past every nonce ever
//! used" after a restart — unsound here, because bulk loads, spills and
//! compactions seal outside commit-timestamp allocation, and a replica
//! re-deriving state under the same key would repeat the primary's nonces
//! (§2.3). So the 96-bit nonce is `stream:u32 ‖ counter:u64`: each [`Sealer`]
//! owns one [`StreamId`], handed out exactly once by a [`StreamAllocator`], and
//! counts within it. Uniqueness then needs no recovery logic at all — only
//! "a stream is never handed out twice", which is a single fenced, durable,
//! monotonic number.
//!
//! Bookmarks are the one exception, and take no stream at all: their nonce is
//! derived from what they seal ([`bookmark`], a synthetic nonce), so they need
//! no allocator to be unique and carry no stream id to count sessions by.
//!
//! # A counter starts where the operating system says
//!
//! The fence is kept in the key table, and a key table can go back with
//! nothing to tell: copied whole with its ledger to a second holder, or rolled
//! back with a whole volume, the data directory's witness with it. A table
//! that goes back hands its streams out again under the same keys. So the key
//! ring's sealer does not count from 0: its counter starts at a value below
//! [`NONCE_START_BELOW`] (2^63) that the ring's [`KeyRng`] draws for that sealer
//! alone ([`KeyRng::nonce_start`]) — in a serving build, from the operating
//! system at each sealer, with nothing kept in memory between two draws
//! (L-2613). Two sealers handed one stream under one key then repeat a nonce
//! only if their counters' windows meet: for windows of `a` and `b` seals, a
//! chance of at most `(a + b) / 2^63` for each stream handed out twice, which
//! is practically never. A start below 2^63 leaves 2^63 counters above it, so
//! a chunked seal's `counter + i` never overflows. Readers take the nonce as
//! the envelope carries it, so the format is unchanged, and a build that
//! counted from 0 reads every envelope this one writes.
//!
//! Detection comes first and is unchanged — the ledger, the witness, the
//! anchor, and the mark a restore leaves in the directory it writes: a table
//! any of them finds gone back moves every realm to a fresh key. The drawn
//! start is what holds where none of them finds it.
//!
//! A sealer alive in a machine's memory snapshot is its limit: a snapshot
//! resumed twice runs the same sealer, from the same counter, twice.
//!
//! The simulation's ring draws from its seeded generator, so a run still
//! reproduces its ciphertexts from a seed; a test's `Sealer::new` counts
//! from 0.
//!
//! # Where keys come from
//!
//! Every key is random — [`Dek::generate`], from a [`KeyRng`] — and
//! persisted only wrapped by a custodian, so destroying it shreds what it
//! sealed (§2.4). Randomness is INJECTED ([`KeyRng`]) like time is: the server
//! supplies the operating system's generator; the simulation supplies a
//! seeded one that a production build does not contain.
//!
//! There is no derived mode. A key derived from a master is reproducible from
//! it, so it can be neither rotated nor destroyed, and no corpus was ever
//! sealed under one before the first release: the compatibility path the
//! milestone planned for such a corpus was dropped (remediation plan V7).
//!
//! # Only the key ring seals
//!
//! A [`Sealer`] is made by the [`KeyRing`] alone — [`KeyRing::sealer`],
//! [`KeyRing::sealer_in`], [`KeyRing::column_sealer`] — over a key it holds,
//! on a nonce stream it reserved durably. So [`SealedBytes`], the store's
//! admission token, certifies "sealed by the key ring", not "sealed under
//! some key" (remediation plan L6). The constructors that take any key and
//! any stream, and `derive_dek`, exist only in this crate's own tests and
//! behind the `sealers-for-test` feature, which tests and the simulation
//! enable and the hygiene gate holds every serving build to leaving off.
//!
//! # `Secret`: the redaction type
//!
//! Plaintext-in-flight wears [`Secret`], which has no `Display`, a Debug that
//! prints only a length, and an `expose()` that is the SINGLE deliberate exit.
//! What is non-retrofittable is that plaintext never travels as bare bytes
//! through APIs that format their arguments.

#![forbid(unsafe_code)]

pub mod bookmark;
pub mod column;
pub mod keyring;

pub use bookmark::{BOOKMARK_LEN, BookmarkCipher, CURSOR_LEN, bookmark_epoch, cursor_epoch};
pub use keyring::{
    CarriedKeys, Custodian, CustodianChanged, KeyError, KeyMaterial, KeyRing, KeyRingConfig, KeyRingSeam, KeyRow, KeyTable,
    COLUMN_EPOCHS, LocalCustodian, MemoryKeyTable, OpenOutcome, RemoteUnwrapsHeld, Resolved, Resumed, RootRotated, STABLE_EPOCH,
    Settled, ShredRecord, WrappedKey, hold_remote_unwraps, hold_remote_unwraps_carrying, is_column_epoch, live_row_refused,
    merge_shred, move_key_in,
};

use engram_key::{Namespace, Realm};
use engram_observe::{Canary, Gate, Registration, Subsystem, counted, sometimes};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use zeroize::Zeroize;

/// Envelope version byte. v1 is refused; see the module docs.
const ENVELOPE_V2: u8 = 2;

/// Algorithm identifier: AES-256-GCM. The byte is what makes an algorithm
/// change a release rather than a migration (security plan §6.1).
const ALG_AES_256_GCM: u8 = 1;

/// Nonce length for AES-256-GCM: `stream:u32 ‖ counter:u64`.
const NONCE_LEN: usize = 12;

/// The authentication tag.
const TAG_LEN: usize = 16;

/// `version | alg | epoch | nonce`.
const HEADER_LEN: usize = 1 + 1 + 4 + NONCE_LEN;

/// Bytes an envelope adds to its plaintext: the header and the tag.
pub const ENVELOPE_OVERHEAD: usize = HEADER_LEN + TAG_LEN;

/// Associated data up to this length is assembled on the stack, so the common
/// seals and opens allocate nothing for it.
const INLINE_AAD: usize = 128;

/// The fixed part of the associated data: `version ‖ alg ‖ realm ‖ epoch`.
const AAD_PREFIX_LEN: usize = 1 + 1 + 4 + 4;

/// Envelope version byte of a value sealed in chunks (envelope v3).
const ENVELOPE_V3: u8 = 3;

/// The plaintext bytes each chunk of a v3 envelope holds, but its last: a
/// format constant of v3, bound into every chunk's associated data so a
/// chunk's boundaries cannot be re-cut.
pub const CHUNK_LEN: usize = 8 * 1024;

/// `version | alg | epoch | chunk 0's nonce | total:u64`.
const V3_HEADER_LEN: usize = 1 + 1 + 4 + NONCE_LEN + 8;

/// What a chunk's associated data adds after the binding: `i ‖ chunks ‖ total
/// ‖ CHUNK_LEN`.
const V3_AAD_SUFFIX_LEN: usize = 4 + 4 + 8 + 4;

/// The chunks a v3 envelope of `total` plaintext bytes holds: one at least,
/// and `None` past what a `u32` counts.
fn chunk_count(total: u64) -> Option<u32> {
    u32::try_from(total.div_ceil(CHUNK_LEN as u64).max(1)).ok()
}

/// Chunk `i`'s nonce, from chunk 0's: the same stream, the counter `i` on.
/// `None` where the counter would pass `u64::MAX`, which no sealer issues.
fn chunk_nonce(first: &[u8; NONCE_LEN], i: u32) -> Option<[u8; NONCE_LEN]> {
    let counter = u64::from_be_bytes(first[4..].try_into().ok()?).checked_add(u64::from(i))?;
    let mut nonce = *first;
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    Some(nonce)
}

// ─── Secret ─────────────────────────────────────────────────────────────────

/// Plaintext that must not leak through formatting.
pub struct Secret(Vec<u8>);

impl Secret {
    /// Wrap plaintext.
    pub fn new(bytes: Vec<u8>) -> Self {
        Secret(bytes)
    }

    /// An empty secret with room for `n` bytes — the reusable destination
    /// [`open_into`] fills, so a scan opens a chunk of values without
    /// allocating per value.
    pub fn with_capacity(n: usize) -> Self {
        Secret(Vec::with_capacity(n))
    }

    /// The single deliberate exit. Named so a grep finds every place plaintext
    /// leaves the wrapper — an anonymous accessor is unauditable.
    pub fn expose(&self) -> &[u8] {
        counted!("crypto.secret exposed");
        &self.0
    }

    /// Length without exposure.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Hand the plaintext over, unwrapped — for a caller that holds plaintext
    /// in ordinary memory anyway (the store's own values, opened off disk),
    /// where copying it out of the wrapper would cost a copy and protect
    /// nothing. Named, like [`Secret::expose`], so a grep finds every exit.
    pub fn into_exposed(mut self) -> Vec<u8> {
        counted!("crypto.secret exposed");
        std::mem::take(&mut self.0)
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // The whole allocation, capacity included, by a write the optimiser
        // may not remove.
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The length only. Printing content here is the one-line patch that
        // ships plaintext to every log aggregator at once.
        write!(f, "<secret {} bytes>", self.0.len())
    }
}

// ─── The admission token ────────────────────────────────────────────────────

/// Bytes this crate SEALED — and the only thing `engram_store`'s
/// `StoredValue::Sealed` accepts, so the store's protected-KIND check
/// certifies a fact rather than a caller's claim (security plan §2.1: before
/// this type, `StoredValue::Sealed(b"hunter2".to_vec())` passed the check).
///
/// There is deliberately no `From<Vec<u8>>`, no public constructor, no
/// `Default` and no `DerefMut`. The mints are [`Sealer::seal`] and
/// [`Sealer::seal_bound`] — and a serving build's only sealers are the key
/// ring's, so the bytes were sealed under a key the ring holds, on a stream
/// it reserved (remediation plan L6) — and, for a custodian's output, which
/// is ciphertext produced outside any local sealer yet stored under a
/// protected KIND, the key ring's own row encoding. A custodian crate can
/// return bytes; it cannot manufacture this. `cargo xtask hygiene` compiles a
/// forgery, and a sealer made outside the ring, and requires both builds to
/// fail.
///
/// Reading is unrestricted: an envelope is not a secret, and its bytes go to
/// logs, tiers and replicas as they are.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedBytes(Vec<u8>);

impl SealedBytes {
    /// Mint. Crate-private, and called only where this crate has just produced
    /// ciphertext.
    fn mint(bytes: Vec<u8>) -> SealedBytes {
        SealedBytes(bytes)
    }

    /// The envelope.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The envelope, owned — for a tier or a file. The token is gone after
    /// this: bytes cannot be turned back into one.
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl std::ops::Deref for SealedBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SealedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for SealedBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SealedBytes({} bytes)", self.0.len())
    }
}

// ─── Key identity ───────────────────────────────────────────────────────────

/// A key generation within a realm. Monotonic; never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyEpoch(pub u32);

impl KeyEpoch {
    /// The generation of a key derived from a master by `derive_dek`: a
    /// test's key, never a serving build's.
    #[cfg(any(test, feature = "sealers-for-test"))]
    pub const DERIVED: KeyEpoch = KeyEpoch(0);
}

/// Which key: whose, and which generation of it. Loggable — it names a key,
/// it is not one.
///
/// # Keys per namespace (remediation plan NEW-3)
///
/// A realm's own keys — its data generations, its stable key, its column
/// keys — name no namespace (`ns: None`). A namespace has keys of its own:
///
/// - [`KeyId::namespace`]: the namespace's key, random and wrapped by the
///   realm's custodian like any other, kept in the key table, created on
///   first use and destroyed by `DROP NAMESPACE` or with its realm;
/// - [`KeyId::in_namespace`]: what the namespace's values are sealed under at
///   one data generation — derived, never stored, from that generation's key
///   and the namespace's own ([`keyring::KeyRing::key`]). It opens nothing
///   once either is destroyed, so one namespace can be shredded and its
///   siblings left as they were.
///
/// A namespace's graph has column keys of its own too ([`KeyId::column`]):
/// random and stored like the namespace's own key, wrapped under the
/// namespace's identity, so a custodian that holds a key per namespace —
/// OpenBao's per-realm Transit custodian — wraps them under the namespace's
/// key, which `DROP NAMESPACE` destroys (remediation plan L-864). A column
/// generation is not a data generation, so a column key that names a
/// namespace is never taken for a derived one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId {
    /// The tenant the key belongs to.
    pub realm: Realm,
    /// The namespace whose key this is, or `None` for one of the realm's own.
    pub ns: Option<Namespace>,
    /// The generation.
    pub epoch: KeyEpoch,
}

impl KeyId {
    /// One of `realm`'s own keys: generation `epoch` of it.
    pub const fn new(realm: Realm, epoch: KeyEpoch) -> KeyId {
        KeyId { realm, ns: None, epoch }
    }

    /// Namespace `ns`'s own key, of `realm`: never rotated, destroyed with
    /// the namespace or its realm. Its generation is
    /// [`keyring::STABLE_EPOCH`].
    pub const fn namespace(realm: Realm, ns: Namespace) -> KeyId {
        KeyId {
            realm,
            ns: Some(ns),
            epoch: keyring::STABLE_EPOCH,
        }
    }

    /// What namespace `ns`'s values are sealed under at `realm`'s data
    /// generation `epoch` — derived from that generation and the namespace's
    /// own key, never stored.
    pub const fn in_namespace(realm: Realm, ns: Namespace, epoch: KeyEpoch) -> KeyId {
        KeyId { realm, ns: Some(ns), epoch }
    }

    /// Column key generation `epoch` — one of [`keyring::COLUMN_EPOCHS`] —
    /// of the graph in namespace `ns` of `realm` (remediation plan L-864): a
    /// random key the key table holds, wrapped under the namespace's
    /// identity, so a custodian with a key per namespace wraps it under the
    /// namespace's, which the namespace's drop destroys. Its generation is
    /// unique in the realm, as a column key of the realm as a whole
    /// ([`KeyId::new`] at a column generation) is.
    pub const fn column(realm: Realm, ns: Namespace, epoch: KeyEpoch) -> KeyId {
        KeyId { realm, ns: Some(ns), epoch }
    }

    /// The realm's own key at this generation: for a namespace's derived key,
    /// the generation it was derived from.
    pub const fn of_realm(self) -> KeyId {
        KeyId::new(self.realm, self.epoch)
    }

    /// Every id of `realm`'s own keys, in the order ids sort: a key table
    /// lists a realm's generations from its own rows alone, never by
    /// reading every tenant's (found by L-1579's measurement, where each
    /// sealer a store made at 10,000 tenants read every row of the table).
    pub const fn own_keys_of(realm: Realm) -> std::ops::RangeInclusive<KeyId> {
        KeyId::new(realm, KeyEpoch(0))..=KeyId::new(realm, KeyEpoch(u32::MAX))
    }

    /// Every id of `realm`'s keys — its own and its namespaces' — in the
    /// order ids sort ([`KeyId::own_keys_of`]).
    pub const fn every_key_of(realm: Realm) -> std::ops::RangeInclusive<KeyId> {
        KeyId::new(realm, KeyEpoch(0))..=KeyId::in_namespace(realm, Namespace(u32::MAX), KeyEpoch(u32::MAX))
    }

    /// Whether this names a namespace's DERIVED key — one of
    /// [`KeyId::in_namespace`], which the key table never holds. A column
    /// key of a namespace's graph ([`KeyId::column`]) is not one: it is a
    /// key of its own, in the table.
    pub fn is_derived(&self) -> bool {
        self.ns.is_some() && self.epoch != keyring::STABLE_EPOCH && !keyring::is_column_epoch(self.epoch)
    }

    /// Whether this names a column key: of a namespace's graph
    /// ([`KeyId::column`]), or of the realm as a whole.
    pub fn is_column(&self) -> bool {
        keyring::is_column_epoch(self.epoch)
    }
}

impl std::fmt::Display for KeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.ns {
            None => write!(f, "realm {} epoch {}", self.realm.0, self.epoch.0),
            Some(ns) if self.epoch == keyring::STABLE_EPOCH => {
                write!(f, "realm {} namespace {}", self.realm.0, ns.0)
            }
            Some(ns) => write!(f, "realm {} namespace {} epoch {}", self.realm.0, ns.0, self.epoch.0),
        }
    }
}

// ─── Nonce streams ──────────────────────────────────────────────────────────

/// One nonce stream: the high 32 bits of every nonce a [`Sealer`] issues.
/// Handed out exactly once per key by a [`StreamAllocator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(pub u32);

/// The allocator ran out of streams. Four billion sealing streams per key is
/// not reachable in practice; reaching it is refused, never wrapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamsExhausted;

impl std::fmt::Display for StreamsExhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "every nonce stream under this key has been handed out")
    }
}

impl std::error::Error for StreamsExhausted {}

/// Hands out [`StreamId`]s, each at most once.
///
/// The contract is the whole of nonce safety: an implementation that ever
/// returns a stream twice under one key has broken GCM for that key, and no
/// other check anywhere can notice. A DURABLE implementation must persist its
/// high-water mark — fenced, before the stream it covers is used — so a
/// restart, a crash or a second process resumes above every stream ever
/// issued.
pub trait StreamAllocator: Send + Sync {
    /// The next never-issued stream.
    fn next_stream(&self) -> Result<StreamId, StreamsExhausted>;
}

/// A NON-durable allocator, counting up from a base. Correct only where
/// nothing it sealed outlives the process, or where the base itself was
/// durably fenced above everything issued before — tests, the simulation, and
/// a durable allocator's in-memory window.
pub struct MemoryStreamAllocator {
    next: std::sync::atomic::AtomicU64,
}

impl MemoryStreamAllocator {
    /// Streams from `base` upward.
    pub fn from(base: StreamId) -> Self {
        MemoryStreamAllocator {
            next: std::sync::atomic::AtomicU64::new(u64::from(base.0)),
        }
    }
}

impl StreamAllocator for MemoryStreamAllocator {
    fn next_stream(&self) -> Result<StreamId, StreamsExhausted> {
        use std::sync::atomic::Ordering::Relaxed;
        // Counted in 64 bits so exhaustion is a refusal, not a wrap to 0.
        let n = self.next.fetch_add(1, Relaxed);
        u32::try_from(n).map(StreamId).map_err(|_| {
            // Keep it pinned past the end, so every later call refuses too.
            self.next.store(u64::from(u32::MAX) + 1, Relaxed);
            StreamsExhausted
        })
    }
}

// ─── Randomness ─────────────────────────────────────────────────────────────

mod sealed {
    /// Only this crate's generators are `KeyRng`s: key material must come
    /// from a generator this crate vouches for.
    pub trait Sealed {}
}

/// The key-material generator was unavailable. Key generation refuses; it
/// never falls back to something weaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RngUnavailable;

impl std::fmt::Display for RngUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the key-material generator was unavailable")
    }
}

impl std::error::Error for RngUnavailable {}

/// Where key material comes from. Injected, like time, so the engine reads no
/// ambient randomness: the server hands in [`SystemKeyRng`]; the simulation
/// hands in a seeded generator that a production build does not contain.
/// Sealed (`sealed::Sealed`, private): only this crate's generators are
/// `KeyRng`s, because key material must come from a generator it vouches for.
pub trait KeyRng: sealed::Sealed + Send + Sync {
    /// Fill `dest` with key material.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RngUnavailable>;

    /// Where a new key-ring [`Sealer`]'s counter starts on its stream: a value
    /// below [`NONCE_START_BELOW`], drawn for each sealer (L-2613; the crate's
    /// documentation, "A counter starts where the operating system says").
    fn nonce_start(&self) -> Result<u64, RngUnavailable>;
}

/// Every key-ring sealer's counter starts below this, 2^63: the 2^63 counters
/// above a start are more than any sealer takes, so a chunked seal's
/// `counter + i` never overflows.
pub const NONCE_START_BELOW: u64 = 1 << 63;

/// The operating system's cryptographically secure generator — the only
/// `KeyRng` a production build has.
pub struct SystemKeyRng(ring::rand::SystemRandom);

impl SystemKeyRng {
    /// The system generator.
    pub fn new() -> Self {
        SystemKeyRng(ring::rand::SystemRandom::new())
    }
}

impl Default for SystemKeyRng {
    fn default() -> Self {
        Self::new()
    }
}

impl sealed::Sealed for SystemKeyRng {}

impl KeyRng for SystemKeyRng {
    fn fill(&self, dest: &mut [u8]) -> Result<(), RngUnavailable> {
        ring::rand::SecureRandom::fill(&self.0, dest).map_err(|_| RngUnavailable)
    }

    fn nonce_start(&self) -> Result<u64, RngUnavailable> {
        // Asked of the operating system at each sealer, as `fill` asks it:
        // `SystemRandom` keeps no state, so a process resumed from a memory
        // snapshot draws its next start afresh.
        let mut b = [0u8; 8];
        ring::rand::SecureRandom::fill(&self.0, &mut b).map_err(|_| RngUnavailable)?;
        Ok(u64::from_be_bytes(b) % NONCE_START_BELOW)
    }
}

/// A SEEDED generator, for the simulation: the same seed yields the same keys,
/// so a run that seals is reproducible from its seed.
///
/// It is not secret, by construction — anyone who knows the seed knows every
/// key. So it exists only in this crate's own tests and behind the
/// `deterministic-keys` feature, which only `engram-sim` enables; a
/// production build of the server does not contain it, and the hygiene gate
/// fails any other crate that names it.
#[cfg(any(test, feature = "deterministic-keys"))]
pub struct DeterministicKeyRng {
    seed: u64,
    block: std::sync::atomic::AtomicU64,
    /// The counter of the sealers' starts, apart from `block`: a start drawn
    /// leaves every key the seed makes as it was.
    starts: std::sync::atomic::AtomicU64,
}

#[cfg(any(test, feature = "deterministic-keys"))]
impl DeterministicKeyRng {
    /// A generator reproducible from `seed`.
    pub fn from_seed(seed: u64) -> Self {
        DeterministicKeyRng {
            seed,
            block: std::sync::atomic::AtomicU64::new(0),
            starts: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

#[cfg(any(test, feature = "deterministic-keys"))]
impl sealed::Sealed for DeterministicKeyRng {}

#[cfg(any(test, feature = "deterministic-keys"))]
impl KeyRng for DeterministicKeyRng {
    fn fill(&self, dest: &mut [u8]) -> Result<(), RngUnavailable> {
        // SHA-256(seed ‖ block) in counter mode: deterministic, well mixed,
        // and built from what this crate already links.
        for chunk in dest.chunks_mut(32) {
            let n = self.block.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut input = [0u8; 16];
            input[..8].copy_from_slice(&self.seed.to_be_bytes());
            input[8..].copy_from_slice(&n.to_be_bytes());
            let d = ring::digest::digest(&ring::digest::SHA256, &input);
            chunk.copy_from_slice(&d.as_ref()[..chunk.len()]);
        }
        Ok(())
    }

    fn nonce_start(&self) -> Result<u64, RngUnavailable> {
        // SHA-256(seed ‖ "start" ‖ n): reproducible from the seed, and a
        // stream of its own, so the keys `fill` makes are the ones they were.
        let n = self.starts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut input = [0u8; 21];
        input[..8].copy_from_slice(&self.seed.to_be_bytes());
        input[8..13].copy_from_slice(b"start");
        input[13..].copy_from_slice(&n.to_be_bytes());
        let d = ring::digest::digest(&ring::digest::SHA256, &input);
        let mut b = [0u8; 8];
        b.copy_from_slice(&d.as_ref()[..8]);
        Ok(u64::from_be_bytes(b) % NONCE_START_BELOW)
    }
}

// ─── Keys ───────────────────────────────────────────────────────────────────

/// A tenant data-encryption key. Not `Clone`, no byte accessor: the key exists
/// to be USED, and an API that hands the bytes out is a key escrow nobody meant
/// to build.
pub struct Dek {
    key: LessSafeKey,
    id: KeyId,
    /// SHA-256 of the key bytes — safe to log and compare, impossible to
    /// reverse. Exists for rotation diagnostics ("which generation is this pod
    /// holding") and so key distinctness is directly observable in a test
    /// without weakening either isolation guard.
    fingerprint: [u8; 32],
    /// A MAC key derived from the key bytes with HKDF under a label of its
    /// own — never the AEAD key itself — for values that must be looked up by
    /// equality without being readable: a schema name, a blind index tag.
    mac: ring::hmac::Key,
    /// The HKDF root the key's SUBKEYS are expanded from, each under a label
    /// of its own: the MAC key above, and a bookmark generation's two keys
    /// ([`bookmark::BookmarkCipher`]). Kept so a subkey can be derived after
    /// the key bytes are gone; it lives inside `ring` and is never handed out.
    subkeys: hkdf::Prk,
}

impl Dek {
    fn from_bytes(id: KeyId, mut key_bytes: [u8; 32]) -> Dek {
        let digest = ring::digest::digest(&ring::digest::SHA256, &key_bytes);
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(digest.as_ref());
        let subkeys = hkdf::Salt::new(hkdf::HKDF_SHA256, b"engram-mac-v1").extract(&key_bytes);
        let mut mac_bytes = [0u8; 32];
        subkeys
            .expand(&[b"keyed-hash"], hkdf::HKDF_SHA256)
            .expect("len fits")
            .fill(&mut mac_bytes)
            .expect("32 bytes");
        let mac = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &mac_bytes);
        mac_bytes.zeroize();
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).expect("valid key length");
        // The bytes now live inside `ring`; this copy is overwritten.
        key_bytes.zeroize();
        Dek {
            key: LessSafeKey::new(unbound),
            id,
            fingerprint,
            mac,
            subkeys,
        }
    }

    /// A keyed hash of `data` under `domain` — HMAC-SHA256 with a key derived
    /// from this key, so equal inputs give equal outputs to whoever holds the
    /// key and nothing to whoever holds only the outputs. Its order says
    /// nothing about its input's.
    pub fn keyed_hash(&self, domain: &[u8], data: &[u8]) -> [u8; 32] {
        let mut ctx = ring::hmac::Context::with_key(&self.mac);
        ctx.update(&(domain.len() as u32).to_be_bytes());
        ctx.update(domain);
        ctx.update(data);
        let tag = ctx.sign();
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }

    /// A fresh RANDOM key for `id`. The only kind of key a shred can destroy:
    /// nothing can re-derive it.
    pub fn generate(id: KeyId, rng: &dyn KeyRng) -> Result<Dek, RngUnavailable> {
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes)?;
        counted!("crypto.key generated");
        Ok(Dek::from_bytes(id, bytes))
    }

    /// Which key this is.
    pub fn id(&self) -> KeyId {
        self.id
    }

    /// The realm the key belongs to.
    pub fn realm(&self) -> Realm {
        self.id.realm
    }

    /// The key's fingerprint. Loggable; never the key.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// The integrity key of a store sealed under this key — the system
    /// realm's stable key (remediation plan NEW-4): HKDF-expanded from this
    /// key's root under a label of its own, distinct from the MAC key's and
    /// the bookmark's, and keying BLAKE3. It authenticates what holds no
    /// value to seal — a segment's blocks, its index and its footer, and the
    /// log's beacons — at the cost of the unkeyed hash it replaces: keyed
    /// BLAKE3 is BLAKE3 with another starting state.
    pub fn store_integrity_key(&self) -> IntegrityKey {
        let mut bytes = [0u8; 32];
        self.subkeys
            .expand(&[STORE_INTEGRITY_LABEL], hkdf::HKDF_SHA256)
            .expect("len fits")
            .fill(&mut bytes)
            .expect("32 bytes");
        let hasher = blake3::Hasher::new_keyed(&bytes);
        bytes.zeroize();
        counted!("crypto.store integrity key derived");
        IntegrityKey { hasher }
    }

    /// What namespace `ns`'s values are sealed under at this generation
    /// (remediation plan NEW-3): `HKDF(this key, "engram-ns-v1" ‖ ns ‖ t)`,
    /// where `t` is expanded from the namespace's own key (`namespace`,
    /// [`KeyId::namespace`]) under a label of its own, bound to the realm and
    /// the namespace. Neither key alone yields it: a shred of the realm
    /// destroys this one, `DROP NAMESPACE` the namespace's, and either way the
    /// derived key cannot be made again — while every other namespace of the
    /// realm, deriving from the same generation and its own key, opens as
    /// before. One generation of the realm, so one rotation moves every
    /// namespace on, and the nonce streams stay the generation's: a stream
    /// handed out once under it is handed out once under every key derived
    /// from it.
    pub(crate) fn namespace_subkey(&self, ns: Namespace, namespace: &Dek) -> Dek {
        let realm = self.id.realm.0.to_be_bytes();
        let nsb = ns.0.to_be_bytes();
        let mut t = [0u8; 32];
        namespace
            .subkeys
            .expand(&[NAMESPACE_KEY_LABEL, &realm, &nsb], hkdf::HKDF_SHA256)
            .expect("len fits")
            .fill(&mut t)
            .expect("32 bytes");
        let mut bytes = [0u8; 32];
        self.subkeys
            .expand(&[NAMESPACE_SUBKEY_LABEL, &nsb, &t], hkdf::HKDF_SHA256)
            .expect("len fits")
            .fill(&mut bytes)
            .expect("32 bytes");
        t.zeroize();
        counted!("crypto.namespace keys derived");
        Dek::from_bytes(KeyId::in_namespace(self.id.realm, ns, self.id.epoch), bytes)
    }
}

/// The HKDF label a store's integrity key is expanded under. Distinct from
/// every other subkey's label ([`bookmark`]'s and the MAC key's), so the
/// integrity key is independent of them.
const STORE_INTEGRITY_LABEL: &[u8] = b"engram-store-integrity-v1";

/// The HKDF label a namespace's derived key is expanded under, from its
/// realm's data generation ([`Dek::namespace_subkey`]).
const NAMESPACE_SUBKEY_LABEL: &[u8] = b"engram-ns-v1";

/// The HKDF label the namespace's own key contributes to its derived keys
/// under: distinct from every other label, so what it adds is independent of
/// everything else expanded from that key (its MAC key among them).
const NAMESPACE_KEY_LABEL: &[u8] = b"engram-ns-key-v1";

/// A keyed BLAKE3 hasher, for authenticating bytes that are not secret: the
/// key never leaves it, and every hash it starts is keyed. Not `Clone` and
/// with no byte accessor, as a [`Dek`] has none.
pub struct IntegrityKey {
    hasher: blake3::Hasher,
}

impl IntegrityKey {
    /// A fresh hasher keyed by this key, to feed and finalize.
    pub fn hasher(&self) -> blake3::Hasher {
        self.hasher.clone()
    }
}

impl std::fmt::Debug for IntegrityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IntegrityKey(..)")
    }
}

/// Derive a key for a realm from a master: epoch [`KeyEpoch::DERIVED`]. For
/// tests and the simulation, which want a key reproducible from a constant
/// with no key ring around it — never a serving build's: a derived key is
/// reproducible from the master, so it can be neither rotated nor destroyed
/// (see the module docs).
///
/// HKDF-SHA256 with the realm's big-endian bytes as info — the same bytes the
/// key encoding writes, so the derivation and the keyspace cannot disagree
/// about tenant identity.
#[cfg(any(test, feature = "sealers-for-test"))]
pub fn derive_dek(master: &[u8; 32], realm: Realm) -> Dek {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"engram-dek-v1");
    let prk = salt.extract(master);
    let info = realm.0.to_be_bytes();
    let info_refs = [&info[..]];
    let okm = prk.expand(&info_refs, hkdf::HKDF_SHA256).expect("len fits");
    let mut key_bytes = [0u8; 32];
    okm.fill(&mut key_bytes).expect("32 bytes");
    Dek::from_bytes(
        KeyId::new(realm, KeyEpoch::DERIVED),
        key_bytes,
    )
}

// ─── Sealing ────────────────────────────────────────────────────────────────

/// Seals plaintext under one key, on one nonce stream.
///
/// Owns its stream and is not `Clone`: a copy would repeat the stream's
/// nonces, and a repeated GCM nonce forfeits the key. The KEY may be shared
/// — uniqueness is per stream, not per key object — which is how a
/// [`KeyRing`] hands one cached key to many writers.
///
/// Made by the key ring alone in a serving build (see the module docs): what
/// a sealer seals is [`SealedBytes`], and the ring is what makes that token
/// mean "sealed under a key the ring holds, on a stream it reserved".
pub struct Sealer {
    /// Shared, always: a sealer is made once per writer, so the one
    /// allocation `new` pays is off the per-value path, and a key the ring
    /// caches is never copied out of its single location.
    dek: std::sync::Arc<Dek>,
    stream: StreamId,
    counter: u64,
    /// Where `counter` started: 0 for a test's sealer, a drawn start for the
    /// key ring's (see the module docs).
    first: u64,
}

/// Why an open failed. One variant on purpose: distinguishing "wrong key"
/// from "tampered" from "truncated" at this layer would hand an attacker an
/// oracle, and the caller's recovery is identical in every case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenError;

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ciphertext did not authenticate under this key")
    }
}

impl std::error::Error for OpenError {}

/// The associated data, on the stack when it fits: `version ‖ alg ‖ realm ‖
/// epoch ‖ binding`.
enum AadBuf {
    Inline([u8; INLINE_AAD], usize),
    Heap(Vec<u8>),
}

impl AadBuf {
    fn new(id: KeyId, binding: &[u8]) -> AadBuf {
        AadBuf::of(ENVELOPE_V2, id, binding, &[])
    }

    /// A v3 chunk's: `3 ‖ alg ‖ realm ‖ epoch ‖ binding ‖ i ‖ chunks ‖ total
    /// ‖ CHUNK_LEN`.
    fn chunk(id: KeyId, binding: &[u8], i: u32, chunks: u32, total: u64) -> AadBuf {
        let mut suffix = [0u8; V3_AAD_SUFFIX_LEN];
        suffix[..4].copy_from_slice(&i.to_be_bytes());
        suffix[4..8].copy_from_slice(&chunks.to_be_bytes());
        suffix[8..16].copy_from_slice(&total.to_be_bytes());
        suffix[16..].copy_from_slice(&(CHUNK_LEN as u32).to_be_bytes());
        AadBuf::of(ENVELOPE_V3, id, binding, &suffix)
    }

    fn of(version: u8, id: KeyId, binding: &[u8], suffix: &[u8]) -> AadBuf {
        let mut prefix = [0u8; AAD_PREFIX_LEN];
        prefix[0] = version;
        prefix[1] = ALG_AES_256_GCM;
        prefix[2..6].copy_from_slice(&id.realm.0.to_be_bytes());
        prefix[6..10].copy_from_slice(&id.epoch.0.to_be_bytes());
        let mid = AAD_PREFIX_LEN + binding.len();
        let len = mid + suffix.len();
        if len <= INLINE_AAD {
            let mut buf = [0u8; INLINE_AAD];
            buf[..AAD_PREFIX_LEN].copy_from_slice(&prefix);
            buf[AAD_PREFIX_LEN..mid].copy_from_slice(binding);
            buf[mid..len].copy_from_slice(suffix);
            AadBuf::Inline(buf, len)
        } else {
            let mut v = Vec::with_capacity(len);
            v.extend_from_slice(&prefix);
            v.extend_from_slice(binding);
            v.extend_from_slice(suffix);
            AadBuf::Heap(v)
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            AadBuf::Inline(buf, len) => &buf[..*len],
            AadBuf::Heap(v) => v,
        }
    }
}

impl Sealer {
    /// A sealer over `dek`, issuing nonces on `stream` — which the caller must
    /// have taken from a [`StreamAllocator`] and must never hand to another
    /// sealer under the same key.
    ///
    /// For tests and the simulation only (`sealers-for-test`): a sealer over
    /// any key mints [`SealedBytes`] the key ring never vouched for.
    #[cfg(any(test, feature = "sealers-for-test"))]
    pub fn new(dek: Dek, stream: StreamId) -> Sealer {
        Sealer::over(std::sync::Arc::new(dek), stream, 0)
    }

    /// A sealer over a SHARED key — the same contract on `stream`. For tests
    /// and the simulation only, as `Sealer::new` is.
    #[cfg(any(test, feature = "sealers-for-test"))]
    pub fn shared(dek: std::sync::Arc<Dek>, stream: StreamId) -> Sealer {
        Sealer::over(dek, stream, 0)
    }

    /// [`Sealer::new`], its counter starting at `start` — a key-ring sealer's
    /// drawn start, or a build's before L-2613 at 0, beside one another on
    /// one stream. For tests only, as `Sealer::new` is.
    #[cfg(any(test, feature = "sealers-for-test"))]
    pub fn starting_at(dek: Dek, stream: StreamId, start: u64) -> Sealer {
        Sealer::over(std::sync::Arc::new(dek), stream, start)
    }

    /// The key ring's sealer over a key it holds, on a stream it reserved
    /// durably for that key, its counter starting at `start`, which the ring
    /// drew for it (L-2613): the one constructor a serving build has.
    pub(crate) fn over(dek: std::sync::Arc<Dek>, stream: StreamId, start: u64) -> Sealer {
        Sealer {
            dek,
            stream,
            counter: start,
            first: start,
        }
    }

    /// Which key this sealer seals under.
    pub fn key_id(&self) -> KeyId {
        self.dek.id
    }

    /// The realm this sealer's key belongs to.
    pub fn realm(&self) -> Realm {
        self.dek.id.realm
    }

    /// The key this sealer seals under — for a keyed hash beside the envelope
    /// (a blind index tag). A `Dek` hands out no bytes.
    pub fn key(&self) -> &Dek {
        &self.dek
    }

    /// The stream this sealer issues nonces on.
    pub fn stream(&self) -> StreamId {
        self.stream
    }

    /// How many counters this sealer has taken: one an envelope, and one a
    /// chunk of a chunked one.
    pub fn sealed_count(&self) -> u64 {
        self.counter - self.first
    }

    /// Seal plaintext into an envelope (see the module docs for the layout).
    ///
    /// The realm and the key generation ride in the ASSOCIATED DATA as well as
    /// the header: a ciphertext moved to another tenant's rows, or relabelled
    /// with another generation, fails authentication even under the correct
    /// key.
    pub fn seal(&mut self, plaintext: &Secret) -> SealedBytes {
        self.seal_bound(plaintext, &[])
    }

    /// Seal with an extra CALLER binding in the associated data.
    ///
    /// The binding is whatever position the ciphertext must be immovable from
    /// — a chunk's `header ‖ blob id ‖ k ‖ n` in the blob layer, so a chunk
    /// spliced into another blob, another position, or a truncated count fails
    /// authentication at zero ciphertext expansion. It is NOT stored: both
    /// sides must already know it, which is the point.
    ///
    /// One allocation: the envelope itself, sized once, sealed in place.
    pub fn seal_bound(&mut self, plaintext: &Secret, binding: &[u8]) -> SealedBytes {
        self.seal_slice_bound(plaintext.expose(), binding)
    }

    /// [`Sealer::seal_bound`] over plaintext the caller does not hold in a
    /// [`Secret`] — the store's values, which are ordinary bytes in its memory
    /// and would otherwise be copied into a wrapper only to be sealed.
    pub fn seal_slice_bound(&mut self, body: &[u8], binding: &[u8]) -> SealedBytes {
        let mut out = Vec::with_capacity(HEADER_LEN + body.len() + TAG_LEN);
        self.seal_into(body, binding, &mut out);
        SealedBytes::mint(out)
    }

    /// Seal, APPENDING the envelope to `out` — for a caller building a larger
    /// buffer around it (the store's log payload), which would otherwise
    /// receive the envelope in a buffer of its own only to copy it. Mints no
    /// [`SealedBytes`]: the bytes are the caller's, not an admission token.
    pub fn seal_into(&mut self, body: &[u8], binding: &[u8], out: &mut Vec<u8>) {
        let counter = self.reserve(1);

        let mut nonce = [0u8; NONCE_LEN];
        nonce[..4].copy_from_slice(&self.stream.0.to_be_bytes());
        nonce[4..].copy_from_slice(&counter.to_be_bytes());

        out.reserve(HEADER_LEN + body.len() + TAG_LEN);
        let start = out.len();
        out.push(ENVELOPE_V2);
        out.push(ALG_AES_256_GCM);
        out.extend_from_slice(&self.dek.id.epoch.0.to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(body);

        let aad = AadBuf::new(self.dek.id, binding);
        let tag = self
            .dek
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad.bytes()),
                &mut out[start + HEADER_LEN..],
            )
            .expect("sealing cannot fail for in-memory buffers");
        out.extend_from_slice(tag.as_ref());
        counted!("crypto.sealed");
    }

    /// Take `n` consecutive counters of this sealer's stream, in one step:
    /// the first. 2^64 seals on one stream is not reachable (584 years at
    /// 10^9 a second); reaching it must stop the sealer, never wrap the nonce.
    fn reserve(&mut self, n: u64) -> u64 {
        let first = self.counter;
        self.counter = first
            .checked_add(n)
            .expect("a nonce stream is exhausted after 2^64 seals; it must never wrap");
        first
    }

    /// Seal `body` IN CHUNKS (envelope v3, see the module docs), APPENDING
    /// the envelope to `out`: one counter of this sealer's stream for each
    /// chunk, taken in one step, so each chunk's nonce is unique by
    /// construction as a v2 envelope's is. A reader then opens the chunks it
    /// needs ([`Chunked`]) or all of them ([`open_into`]). Mints no
    /// [`SealedBytes`], as [`Sealer::seal_into`] does not.
    pub fn seal_chunked_into(&mut self, body: &[u8], binding: &[u8], out: &mut Vec<u8>) {
        let total = body.len() as u64;
        let chunks = chunk_count(total).expect("a value of more than 2^32 chunks is not sealed");
        let first = self.reserve(u64::from(chunks));
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..4].copy_from_slice(&self.stream.0.to_be_bytes());
        nonce[4..].copy_from_slice(&first.to_be_bytes());

        out.reserve(V3_HEADER_LEN + body.len() + chunks as usize * TAG_LEN);
        out.push(ENVELOPE_V3);
        out.push(ALG_AES_256_GCM);
        out.extend_from_slice(&self.dek.id.epoch.0.to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&total.to_be_bytes());
        for i in 0..chunks {
            let lo = i as usize * CHUNK_LEN;
            let hi = (lo + CHUNK_LEN).min(body.len());
            let start = out.len();
            out.extend_from_slice(&body[lo..hi]);
            let aad = AadBuf::chunk(self.dek.id, binding, i, chunks, total);
            let n = chunk_nonce(&nonce, i).expect("the counters were reserved");
            let tag = self
                .dek
                .key
                .seal_in_place_separate_tag(Nonce::assume_unique_for_key(n), Aad::from(aad.bytes()), &mut out[start..])
                .expect("sealing cannot fail for in-memory buffers");
            out.extend_from_slice(tag.as_ref());
        }
        counted!("crypto.sealed");
        counted!("crypto.sealed in chunks");
    }
}

// ─── Opening ────────────────────────────────────────────────────────────────

/// The key generation an envelope was sealed under, read from its header — how
/// a reader knows WHICH key to fetch. `None` for anything that is neither a
/// v2 nor a v3 envelope. The epoch is authenticated when the envelope is opened, so a
/// forged epoch sends the reader to the wrong key and the open refuses.
pub fn envelope_key_epoch(envelope: &[u8]) -> Option<KeyEpoch> {
    // A v3 envelope names its generation where a v2 one does, so a rotation,
    // a shred or a dropped namespace reaches it alike.
    let least = match envelope.first() {
        Some(&ENVELOPE_V2) => HEADER_LEN + TAG_LEN,
        Some(&ENVELOPE_V3) => V3_HEADER_LEN + TAG_LEN,
        _ => return None,
    };
    if envelope.len() < least || envelope[1] != ALG_AES_256_GCM {
        return None;
    }
    let epoch = u32::from_be_bytes(envelope[2..6].try_into().ok()?);
    Some(KeyEpoch(epoch))
}

/// Whether `envelope` is sealed in chunks (envelope v3): what a reader asks
/// before it opens only part of a value ([`Chunked`]). Says nothing of
/// whether it opens.
pub fn envelope_is_chunked(envelope: &[u8]) -> bool {
    envelope.first() == Some(&ENVELOPE_V3)
}

/// Validate the header against the key and split out the nonce and the sealed
/// body. Every failure is the one refusal.
fn parse<'e>(dek: &Dek, envelope: &'e [u8]) -> Result<([u8; NONCE_LEN], &'e [u8]), OpenError> {
    match envelope_key_epoch(envelope) {
        Some(epoch) if epoch == dek.id.epoch && envelope[0] == ENVELOPE_V2 => {}
        _ => {
            sometimes!("crypto.open refused an envelope", true);
            return Err(OpenError);
        }
    }
    let nonce: [u8; NONCE_LEN] = envelope[6..HEADER_LEN].try_into().map_err(|_| OpenError)?;
    Ok((nonce, &envelope[HEADER_LEN..]))
}

/// Open an envelope under a key. Fails CLOSED: any tamper, truncation, wrong
/// key, wrong realm, wrong generation or wrong algorithm is the same refusal.
pub fn open(dek: &Dek, envelope: &[u8]) -> Result<Secret, OpenError> {
    open_bound(dek, envelope, &[])
}

/// Open an envelope sealed with [`Sealer::seal_bound`], supplying the same
/// binding. A wrong binding is the same single refusal as every other tamper.
pub fn open_bound(dek: &Dek, envelope: &[u8], binding: &[u8]) -> Result<Secret, OpenError> {
    let mut out = Secret::with_capacity(envelope.len().saturating_sub(ENVELOPE_OVERHEAD));
    open_into(dek, envelope, binding, &mut out)?;
    Ok(out)
}

/// [`open_bound`] into a caller's reusable [`Secret`]: a scan opening a chunk
/// of values reuses one buffer instead of allocating per value. On refusal the
/// destination is left empty.
pub fn open_into(
    dek: &Dek,
    envelope: &[u8],
    binding: &[u8],
    dst: &mut Secret,
) -> Result<(), OpenError> {
    dst.0.zeroize();
    if envelope_is_chunked(envelope) {
        return open_chunked_into(dek, envelope, binding, dst);
    }
    let (nonce, sealed) = parse(dek, envelope)?;
    dst.0.extend_from_slice(sealed);
    let aad = AadBuf::new(dek.id, binding);
    let plain_len = match dek.key.open_in_place(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad.bytes()),
        &mut dst.0,
    ) {
        Ok(plain) => plain.len(),
        Err(_) => {
            dst.0.zeroize();
            sometimes!("crypto.open refused an envelope", true);
            return Err(OpenError);
        }
    };
    dst.0.truncate(plain_len);
    counted!("crypto.opened");
    Ok(())
}

/// [`open_into`] for a v3 envelope: every chunk, in order, into `dst`. Any
/// chunk that does not open refuses the whole, and `dst` is left empty.
fn open_chunked_into(dek: &Dek, envelope: &[u8], binding: &[u8], dst: &mut Secret) -> Result<(), OpenError> {
    let Some(c) = Chunked::of(envelope) else {
        sometimes!("crypto.open refused an envelope", true);
        return Err(OpenError);
    };
    dst.0.reserve(usize::try_from(c.total).map_err(|_| OpenError)?);
    for i in 0..c.chunks {
        if let Err(e) = c.open_chunk_into(dek, binding, i, dst) {
            dst.0.zeroize();
            dst.0.clear();
            return Err(e);
        }
    }
    counted!("crypto.opened");
    Ok(())
}

/// A v3 envelope, its header read and its length held to the total it
/// states: what a reader that wants part of a value opens a chunk at a time.
/// Nothing in it is believed until a chunk opens: the total and the chunk
/// count are in every chunk's associated data and the header's nonce derives
/// each chunk's, so a forged one refuses every chunk; the generation the
/// header names is held to the key's by the open itself.
pub struct Chunked<'e> {
    epoch: KeyEpoch,
    nonce: [u8; NONCE_LEN],
    total: u64,
    chunks: u32,
    /// The chunks, each `ct | tag`.
    body: &'e [u8],
}

impl<'e> Chunked<'e> {
    /// `envelope` as a v3 envelope, or `None` where it is not one, or its
    /// length is not exactly the header, the total it states and a tag a
    /// chunk (a chunk dropped or added, or the total changed).
    pub fn of(envelope: &'e [u8]) -> Option<Chunked<'e>> {
        if envelope.len() < V3_HEADER_LEN || envelope[0] != ENVELOPE_V3 || envelope[1] != ALG_AES_256_GCM {
            return None;
        }
        let epoch = KeyEpoch(u32::from_be_bytes(envelope[2..6].try_into().ok()?));
        let nonce: [u8; NONCE_LEN] = envelope[6..6 + NONCE_LEN].try_into().ok()?;
        let total = u64::from_be_bytes(envelope[6 + NONCE_LEN..V3_HEADER_LEN].try_into().ok()?);
        let chunks = chunk_count(total)?;
        let want = (V3_HEADER_LEN as u64)
            .checked_add(total)?
            .checked_add(u64::from(chunks).checked_mul(TAG_LEN as u64)?)?;
        if envelope.len() as u64 != want {
            return None;
        }
        Some(Chunked {
            epoch,
            nonce,
            total,
            chunks,
            body: &envelope[V3_HEADER_LEN..],
        })
    }

    /// The plaintext's length: what the header states, authenticated by
    /// every chunk.
    pub fn total_len(&self) -> u64 {
        self.total
    }

    /// How many chunks the envelope holds.
    pub fn chunks(&self) -> u32 {
        self.chunks
    }

    /// The chunk that holds plaintext byte `at` (the last chunk for `at` past
    /// the end).
    pub fn chunk_at(&self, at: u64) -> u32 {
        u32::try_from(at / CHUNK_LEN as u64).map_or(self.chunks - 1, |i| i.min(self.chunks - 1))
    }

    /// Where chunk `i`'s plaintext starts in the value's.
    pub fn chunk_start(&self, i: u32) -> u64 {
        u64::from(i) * CHUNK_LEN as u64
    }

    /// Open chunk `i` under `dek`, bound to `binding`, APPENDING its
    /// plaintext to `dst`. Every failure is the one refusal, and leaves
    /// `dst` as it was.
    pub fn open_chunk_into(&self, dek: &Dek, binding: &[u8], i: u32, dst: &mut Secret) -> Result<(), OpenError> {
        let refuse = || {
            sometimes!("crypto.open refused an envelope", true);
            Err(OpenError)
        };
        if dek.id.epoch != self.epoch || i >= self.chunks {
            return refuse();
        }
        let plain_at = self.chunk_start(i);
        let len = (self.total - plain_at).min(CHUNK_LEN as u64) as usize;
        let at = i as usize * (CHUNK_LEN + TAG_LEN);
        let Some(sealed) = self.body.get(at..at + len + TAG_LEN) else {
            return refuse();
        };
        let Some(nonce) = chunk_nonce(&self.nonce, i) else {
            return refuse();
        };
        let start = dst.0.len();
        dst.0.extend_from_slice(sealed);
        let aad = AadBuf::chunk(dek.id, binding, i, self.chunks, self.total);
        match dek
            .key
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad.bytes()), &mut dst.0[start..])
        {
            Ok(_) => {
                dst.0.truncate(start + len);
                counted!("crypto.chunks opened");
                Ok(())
            }
            Err(_) => {
                dst.0[start..].zeroize();
                dst.0.truncate(start);
                refuse()
            }
        }
    }
}

// ─── D3 registration ────────────────────────────────────────────────────────

/// The crypto seam, as a registered subsystem.
pub struct CryptoSeam;

impl Subsystem for CryptoSeam {
    const NAME: &'static str = "crypto";

    fn register() -> Registration {
        Registration::new()
            .no_crash_points(
                "it seals and opens in memory: what it sealed is written by the store, whose crash points mark that \
                 boundary",
            )
            .sometimes("crypto.open refused an envelope")
            .counter("crypto.sealed")
            .counter("crypto.sealed in chunks")
            .counter("crypto.opened")
            .counter("crypto.chunks opened")
            .counter("crypto.secret exposed")
            .counter("crypto.key generated")
            .counter("crypto.store integrity key derived")
            .counter("crypto.namespace keys derived")
            .gate(
                Gate::new(
                    "no sealed byte surface carries plaintext",
                    Canary::new("d3-the-marker-scan-is-blind"),
                )
                .and_canary(Canary::new("d3-a-seal-carries-its-plaintext")),
            )
            .gate(
                Gate::new(
                    "a tenant's DEK opens only that tenant's envelopes",
                    Canary::new("d3-a-realms-key-is-derived-without-the-realm"),
                )
                .and_canary(Canary::new("g6-an-envelopes-binding-leaves-out-its-realm")),
            )
            .gate(
                Gate::new(
                    "no nonce is ever issued twice under one key",
                    Canary::new("d3-two-sealers-are-handed-one-stream"),
                )
                .and_canary(Canary::new("d3-the-stream-allocator-wraps"))
                .and_canary(Canary::new("d3-a-bookmarks-nonce-leaves-out-its-realm")),
            )
            .gate(
                Gate::new(
                    "an envelope's key generation and algorithm are authenticated",
                    Canary::new("g6-an-envelopes-binding-leaves-out-its-generation"),
                )
                .and_canary(Canary::new("d3-a-v1-envelope-is-opened")),
            )
            .gate(
                Gate::new(
                    "a sealed value cannot be forged from raw bytes",
                    Canary::new("d3-sealed-bytes-can-be-minted-from-raw-bytes"),
                ),
            )
            .gate(
                Gate::new(
                    "an encrypted column answers only the shapes its mode declares",
                    Canary::new("d3-searchable-answers-a-range"),
                )
                .and_canary(Canary::new("d3-a-column-mode-can-be-written-downstream")),
            )
    }
}

#[cfg(test)]
mod tests {
    //! Unit tests for what integration tests cannot reach: the seeded
    //! generator exists only in this crate's test build and behind a feature.
    use super::*;

    #[test]
    fn the_seeded_generator_is_reproducible_and_seed_dependent() {
        let (a, b) = (DeterministicKeyRng::from_seed(7), DeterministicKeyRng::from_seed(7));
        let (mut x, mut y) = ([0u8; 48], [0u8; 48]);
        a.fill(&mut x).expect("fill");
        b.fill(&mut y).expect("fill");
        assert_eq!(x, y, "one seed, one stream of bytes");
        let mut z = [0u8; 48];
        DeterministicKeyRng::from_seed(8).fill(&mut z).expect("fill");
        assert_ne!(x, z, "another seed, other bytes");
        let mut next = [0u8; 48];
        a.fill(&mut next).expect("fill");
        assert_ne!(x, next, "the generator advances");
    }

    #[test]
    fn a_seeded_key_is_reproducible_so_a_simulated_run_is() {
        let id = KeyId::new(Realm(3), KeyEpoch(1));
        let k1 = Dek::generate(id, &DeterministicKeyRng::from_seed(42)).expect("key");
        let k2 = Dek::generate(id, &DeterministicKeyRng::from_seed(42)).expect("key");
        assert_eq!(k1.fingerprint(), k2.fingerprint());
        let mut s = Sealer::new(k1, StreamId(0));
        let env = s.seal(&Secret::new(b"row".to_vec()));
        assert_eq!(open(&k2, &env).expect("opens").expose(), b"row");
    }

    // Through the public API no two ids share key bytes, so the derivation
    // and the header's epoch check refuse a moved or relabelled envelope
    // before its associated data is reached, and a binding that left the
    // realm or the generation out would go unseen. Here the same bytes stand
    // under two ids, and the associated data is the only thing that refuses.

    /// The binding's realm: an envelope moved to another realm's rows does
    /// not open under that realm's id, even over the same key bytes.
    #[test]
    fn an_envelope_moved_to_another_realm_is_refused_by_its_binding() {
        let bytes = [7u8; 32];
        let mut s = Sealer::new(Dek::from_bytes(KeyId::new(Realm(1), KeyEpoch(1)), bytes), StreamId(0));
        let env = s.seal(&Secret::new(b"row".to_vec()));
        let own = Dek::from_bytes(KeyId::new(Realm(1), KeyEpoch(1)), bytes);
        assert_eq!(open(&own, &env).expect("opens under its own id").expose(), b"row");
        let other = Dek::from_bytes(KeyId::new(Realm(2), KeyEpoch(1)), bytes);
        assert!(open(&other, &env).is_err(), "an envelope of realm 1 opened under realm 2's id");
    }

    // ── envelope v3 (ledger L-2338) ──────────────────────────────────────

    fn v3_key() -> Dek {
        Dek::from_bytes(KeyId::new(Realm(1), KeyEpoch(1)), [9u8; 32])
    }

    fn body(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    fn sealed_v3(s: &mut Sealer, plain: &[u8], binding: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        s.seal_chunked_into(plain, binding, &mut out);
        out
    }

    /// Every chunk of `env` opened one at a time, or the first refusal.
    fn by_chunks(dek: &Dek, env: &[u8], binding: &[u8]) -> Result<Vec<u8>, OpenError> {
        let c = Chunked::of(env).ok_or(OpenError)?;
        let mut out = Secret::with_capacity(0);
        for i in 0..c.chunks() {
            c.open_chunk_into(dek, binding, i, &mut out)?;
        }
        Ok(out.into_exposed())
    }

    /// A v3 envelope opens whole through `open_bound`, as every reader of a
    /// v2 one does, and chunk by chunk, at every boundary of `CHUNK_LEN`;
    /// the disk shows the value's length and a tag a chunk, as v2 shows it.
    #[test]
    fn a_value_sealed_in_chunks_opens_whole_and_chunk_by_chunk() {
        let key = v3_key();
        let mut s = Sealer::new(v3_key(), StreamId(4));
        for len in [0, 1, CHUNK_LEN - 1, CHUNK_LEN, CHUNK_LEN + 1, 3 * CHUNK_LEN + 5] {
            let plain = body(len);
            let env = sealed_v3(&mut s, &plain, b"row");
            assert!(envelope_is_chunked(&env));
            assert_eq!(envelope_key_epoch(&env), Some(KeyEpoch(1)), "the generation is read from a v3 header");
            let c = Chunked::of(&env).expect("a v3 envelope");
            let chunks = len.div_ceil(CHUNK_LEN).max(1);
            assert_eq!((c.total_len(), c.chunks() as usize), (len as u64, chunks));
            assert_eq!(env.len(), V3_HEADER_LEN + len + chunks * TAG_LEN, "length {len}");
            assert_eq!(open_bound(&key, &env, b"row").expect("whole").expose(), &plain[..], "length {len}");
            assert_eq!(by_chunks(&key, &env, b"row").expect("by chunks"), plain, "length {len}");
            assert!(open_bound(&key, &env, b"another row").is_err(), "opened under another binding");
        }
    }

    /// A value of n chunks takes n counters of its sealer's stream in one
    /// step, chunk i's nonce being chunk 0's counter + i: the next envelope's
    /// nonce follows the last chunk's, so no nonce is issued twice.
    #[test]
    fn a_value_sealed_in_chunks_takes_one_counter_a_chunk() {
        let mut s = Sealer::new(v3_key(), StreamId(4));
        let a = sealed_v3(&mut s, &body(3 * CHUNK_LEN + 1), b"row");
        assert_eq!(s.sealed_count(), 4);
        let b = s.seal(&Secret::new(b"next".to_vec())).into_vec();
        assert_eq!(&a[6..10], &4u32.to_be_bytes(), "the stream");
        assert_eq!(u64::from_be_bytes(a[10..18].try_into().unwrap()), 0, "chunk 0's counter");
        assert_eq!(u64::from_be_bytes(b[10..18].try_into().unwrap()), 4, "the next envelope's counter");
    }

    /// Each way a v3 envelope can be cut, reordered, spliced or relabelled
    /// refuses, opened whole and chunk by chunk (security session's review
    /// of L-2338).
    #[test]
    fn a_v3_envelope_tampered_with_refuses_whole_and_by_chunks() {
        let key = v3_key();
        let mut s = Sealer::new(v3_key(), StreamId(4));
        let plain = body(3 * CHUNK_LEN + 100);
        let env = sealed_v3(&mut s, &plain, b"row");
        let refused = |what: &str, bad: &[u8]| {
            assert!(open_bound(&key, bad, b"row").is_err(), "{what}: opened whole");
            assert!(by_chunks(&key, bad, b"row").is_err(), "{what}: opened by chunks");
        };
        let chunk = |i: usize| V3_HEADER_LEN + i * (CHUNK_LEN + TAG_LEN);
        // The last chunk dropped.
        refused("the last chunk dropped", &env[..chunk(3)]);
        // ...and the total made to agree with what is left.
        let mut cut = env[..chunk(3)].to_vec();
        cut[18..26].copy_from_slice(&(3 * CHUNK_LEN as u64).to_be_bytes());
        refused("the last chunk dropped and the total changed to match", &cut);
        // A chunk dropped from the middle, the total made to agree.
        let mut mid = env[..chunk(1)].to_vec();
        mid.extend_from_slice(&env[chunk(2)..]);
        mid[18..26].copy_from_slice(&(2 * CHUNK_LEN as u64 + 100).to_be_bytes());
        refused("a middle chunk dropped", &mid);
        // Two whole chunks swapped.
        let mut swapped = env.clone();
        swapped[chunk(0)..chunk(1)].copy_from_slice(&env[chunk(1)..chunk(2)]);
        swapped[chunk(1)..chunk(2)].copy_from_slice(&env[chunk(0)..chunk(1)]);
        refused("chunks 0 and 1 swapped", &swapped);
        // A chunk of another value, at its own place.
        let other = sealed_v3(&mut s, &body(3 * CHUNK_LEN + 100), b"another row");
        let mut spliced = env.clone();
        spliced[chunk(1)..chunk(2)].copy_from_slice(&other[chunk(1)..chunk(2)]);
        refused("a chunk of another value spliced in", &spliced);
        // A chunk of another version of this value (same binding, its own nonces).
        let again = sealed_v3(&mut s, &plain, b"row");
        let mut spliced = env.clone();
        spliced[chunk(2)..chunk(3)].copy_from_slice(&again[chunk(2)..chunk(3)]);
        refused("a chunk of another version of the value spliced in", &spliced);
        // The header's nonce changed.
        let mut nonce = env.clone();
        nonce[17] ^= 1;
        refused("the header's nonce changed", &nonce);
        // The header relabelled to generation 2: the key it was really sealed
        // with refuses it too, so a reader is never sent to the wrong key unseen.
        let mut relabelled = env.clone();
        relabelled[2..6].copy_from_slice(&2u32.to_be_bytes());
        refused("the header relabelled to generation 2", &relabelled);
        // The version byte flipped to 2: opened as a v2 envelope, it refuses.
        let mut v2 = env.clone();
        v2[0] = ENVELOPE_V2;
        assert!(open_bound(&key, &v2, b"row").is_err(), "a v3 envelope opened as v2");
        // And a v2 envelope's flipped to 3.
        let mut v3 = s.seal_slice_bound(&body(3 * CHUNK_LEN), b"row").into_vec();
        v3[0] = ENVELOPE_V3;
        refused("a v2 envelope presented as v3", &v3);
        // One flipped byte in a chunk's ciphertext.
        let mut flipped = env.clone();
        flipped[chunk(1) + 7] ^= 0x40;
        refused("a byte of chunk 1 flipped", &flipped);
        // Another generation's key, over the same bytes.
        let claimed = Dek::from_bytes(KeyId::new(Realm(1), KeyEpoch(2)), [9u8; 32]);
        assert!(open_bound(&claimed, &env, b"row").is_err(), "opened under another generation's id");
        let other_realm = Dek::from_bytes(KeyId::new(Realm(2), KeyEpoch(1)), [9u8; 32]);
        assert!(by_chunks(&other_realm, &env, b"row").is_err(), "opened under another realm's id");
        // The untouched envelope still opens: each case above was the tamper's.
        assert_eq!(open_bound(&key, &env, b"row").expect("whole").expose(), &plain[..]);
    }

    /// The binding's generation: an envelope whose header is relabelled to
    /// another generation does not open under that generation's id, even
    /// over the same key bytes.
    #[test]
    fn an_envelope_relabelled_to_another_generation_is_refused_by_its_binding() {
        let bytes = [7u8; 32];
        let mut s = Sealer::new(Dek::from_bytes(KeyId::new(Realm(1), KeyEpoch(1)), bytes), StreamId(0));
        let mut env = s.seal(&Secret::new(b"row".to_vec())).into_vec();
        env[2..6].copy_from_slice(&2u32.to_be_bytes());
        let claimed = Dek::from_bytes(KeyId::new(Realm(1), KeyEpoch(2)), bytes);
        assert!(open(&claimed, &env).is_err(), "an envelope relabelled to generation 2 opened");
    }
}
