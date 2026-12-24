//! Encryption at rest (security milestone §6.4): every value is sealed where
//! it crosses to disk and opened where it comes back.
//!
//! # Where the boundary is
//!
//! A value is sealed under its namespace's key at the two places the store
//! writes values to disk:
//!
//! - the **WAL**, before the append — so the log carries ciphertext, and its
//!   plaintext routing header still lets the chain verify with no key;
//! - a **segment file**, as each version is encoded — spill, conversion to
//!   paged storage and paged compaction all write through one encoder.
//!
//! It is opened where a reader takes it: at WAL replay, and — for a value in a
//! segment file — when a read picks that version. A paged segment's blocks
//! are cached exactly as they are on disk, so a block of a hundred rows that
//! serves one read costs one open, not a hundred (security plan P8: values
//! opened never exceed rows visited), and a run of reads — a scan, a gather,
//! a replay, a compaction — asks the key ring once for each key it meets,
//! not once for each value (remediation plan V5). The tail and resident
//! segments hold plaintext, exactly as a store without encryption does.
//! Memory is not what encryption at rest protects: whoever can read this
//! process's memory holds its keys too. What it protects is every COPY of the
//! data that is not the running process — a disk, a backup, a replica's files
//! — and that is the boundary it sits on.
//!
//! Two consequences are deliberate. A read served from memory costs nothing.
//! And compaction re-seals in passing — it rewrites a file by re-encoding,
//! and encoding opens what it reads and seals under the realm's CURRENT key —
//! so a rotation reaches old data without a rewrite job. A paged store that
//! turned encryption on later has every segment file rewritten under the keys
//! at the open that opts it in ([`AtRest::set_opting_in`]).
//!
//! # What is left in the clear
//!
//! Keys. An LSM sorts by key, and a key that sorts correctly under encryption
//! is order-preserving encryption, which is broken. So a disk shows the
//! shape of the graph — which ids exist, which label and relationship-type
//! tokens they carry, and which nodes connect to which, because adjacency and
//! label membership are index rows whose content is their key — but not one
//! property value, count or name stored as a value. Empty values are not
//! sealed: there is nothing in them, and an index row is most of a graph.
//!
//! # What a writer without the keys cannot do
//!
//! Confidentiality is half the contract; the other half is integrity
//! (remediation plan decision D4, gate G6). Someone who can write this
//! store's files but holds no key cannot make it accept a value, a row, an
//! index or a grant it did not write:
//!
//! - **A value in the clear is refused** wherever it is read back — at log
//!   replay and at segment decode — unless its KIND's writer seals it under a
//!   key of its own ([`engram_key::Kind::at_rest_class`]) or it is the empty
//!   value of a structural row (M20). The store writes every other value
//!   sealed, so one in the clear was not its own.
//! - **Structural rows are authenticated rather than sealed** (NEW-4). Every
//!   hash in a segment file — each block's, bound to the segment and the
//!   block's place, the sparse index's and the footer's — is keyed BLAKE3
//!   under the store's integrity key ([`AtRest::integrity`]), and a file
//!   written without the key is refused by name. The log's chain is not
//!   keyed, so each batch of records it makes durable ends in a keyed beacon
//!   over the chain: a record changed or inserted before one fails it, and
//!   the open is refused; a record after the last beacon was never
//!   acknowledged, and is dropped.
//! - **A range-index sidecar in the clear is refused and deleted**, binding
//!   or not: a range index in the clear is a property's values in sorted
//!   order. The derived sidecar, which holds structure only, is checked under
//!   its graph's own key ([`AtRest::structure_mac`], remediation plan NEW-5):
//!   one written, or changed, without it is refused.
//!
//! What it CAN do is delete or roll back: remove rows or whole files, cut the
//! log back, put an older copy of a file in place. Nothing in a directory can
//! prove it is the newest the store wrote; that is out of scope here, and
//! noticing it takes evidence kept elsewhere — the audit chain, whose
//! beacons belong outside the data's reach. A directory opted in later adopts what it held at that one
//! open ([`AtRest::set_opting_in`]); a writer who reached it before then is
//! beyond what any later check can tell apart from its history.
//!
//! # Keys per namespace (remediation plan NEW-3)
//!
//! A value is sealed under its NAMESPACE's key, not its realm's: the key
//! derived from the realm's current generation and the namespace's own key
//! ([`engram_crypto::KeyId::in_namespace`]), each random and wrapped by the
//! realm's custodian. Two namespaces of one realm therefore seal under two
//! keys, and what one sealed opens under no other's, whatever it is
//! presented as. `DROP NAMESPACE` destroys the namespace's own key
//! ([`AtRest::drop_namespace`]): nothing it sealed, at any generation, opens
//! again, and its siblings — deriving from keys of their own — are
//! untouched. A shred of the realm destroys every namespace's key with the
//! realm's. The sealers are kept per namespace, and the nonce streams are
//! the generation's, shared by every namespace's key derived from it.
//!
//! The namespace's own key also keys its schema names
//! ([`AtRest::name_hasher`]) and authenticates its structure files
//! ([`AtRest::structure_mac`]), so equal names in two namespaces of a realm
//! hash apart and a dropped namespace's names can no longer be recomputed.
//!
//! # Binding
//!
//! Every envelope is bound to its logical key (the key minus the commit
//! timestamp), under a domain of its own, so a value moved to another row —
//! or another tenant's row — fails to open rather than answering for it.
//!
//! # Retrieval sidecars: one envelope per record, and what binds it
//!
//! A file written beside the store to serve retrieval — a persisted HNSW
//! graph, a vector filter column, a multivector token matrix, a sparse
//! posting list, a persisted term or trigram index — is not "structure
//! without values" (remediation plan NEW-6). A neighbour list says which
//! values lie close together; a filter column is values; a posting list says
//! which rows hold a term. So every writer of one is registered `store-values`
//! in `xtask/file-writers.txt`, never `shape-only` — `cargo xtask hygiene`
//! refuses `shape-only` for any writer not on its reviewed list — and it
//! keeps this contract:
//!
//! - **One envelope per record**, sealed through [`AtRest::seal_sidecar`]
//!   under the key of the graph's namespace, opened through
//!   [`AtRest::open_sidecar`] under the reading work's key view. A record is
//!   what the reader decodes on its own — a node's neighbour list, a block of
//!   a column, one term's postings — so memory at load is a record, and a
//!   refused record is refused alone.
//! - **The binding** — the `name` passed to both — is, in this order:
//!
//!   `realm ‖ ns ‖ index name ‖ token ‖ format version ‖ record index ‖ vintage`
//!
//!   with the realm and namespace as four bytes each, big-endian, as in a key
//!   prefix; the index name as a four-byte big-endian length and its UTF-8
//!   bytes; the token and the format version as four bytes; the record index
//!   and the vintage as eight, all big-endian. The vintage names the build
//!   a record came from: its graph's commit point when the structure was
//!   written, a store timestamp that only the graph's own commits move. It
//!   is NOT the graph's commit sequence (`Graph::commit_seq`): that is
//!   counted in memory and starts at zero in every process, so two
//!   processes' builds could carry one vintage and a record of one be
//!   spliced into the other's file. Nor is the vintage what makes a
//!   structure read from disk safe to serve: it is adopted by verification,
//!   the index that loads it reading its column as a build does and holding
//!   every row against what it loaded (engram-graph's `retrieval_sidecar`),
//!   so a file of an older build answers as the store stands, and another
//!   tenant's write, before a restart or after it, costs this graph no
//!   rebuild.
//! - **What each part refuses**, so none is dropped as redundant:
//!   - the realm and the namespace — a record copied to another graph. Keys
//!     are per namespace (remediation plan NEW-3), so another namespace's key
//!     refuses the record too; the binding is what refuses it under its own
//!     namespace's key, moved to another of its files;
//!   - the index name and the token — a record moved to another index, or to
//!     another property, of the same graph;
//!   - the format version — a record read by a decoder of another format;
//!   - the record index — records reordered, dropped, duplicated or spliced
//!     within a file;
//!   - the vintage — a record of an older build spliced into a newer one, or
//!     an older file restored under the current name.
//! - **The file is named coordinate-first**, as `idx-<realm><ns>-<token>.idx`
//!   is, so two graphs' files cannot collide; the name keeps them apart and
//!   the binding is what refuses one moved to the other's name.
//! - **In a store that seals at rest, a record in the clear is refused**, as
//!   one that fails to open is, never read as plaintext. A store that does
//!   not seal writes its records in the clear, bound to the same fields by a
//!   hash, as a range-index sidecar written in the clear binds its name and
//!   vintage.
//! - **A shred deletes the files**, and `DROP NAMESPACE` deletes its
//!   namespace's (remediation plan L10, NEW-3): a structure built from a
//!   graph's values must not outlive the keys destroyed to erase them.
//! - **In memory, only as `Graph` fields**, counted against their realm's
//!   share of the memory budget (remediation plan M40): a `Graph` is one
//!   `(realm, ns)`, so no reader of another graph can reach the structure,
//!   and one tenant's structures cannot crowd out another's.
//! - **Never over a column-encrypted property.** Its value opens only for a
//!   session granted `DECRYPT`, and no index holds its plaintext; a neighbour
//!   list or a posting list built over it would answer from that plaintext
//!   to every reader of the index. The one exception is vectors the client
//!   encrypted before sending them (remediation plan NEW-9): the ciphertext
//!   is what gets indexed.
//!
//! Two files beside the store predate this contract. The range-index sidecar
//! is sealed whole, one envelope bound to its name — which carries the realm,
//! the namespace and the token — with its vintage inside the envelope, so
//! the two are authenticated together. In a store that seals, a file of it
//! in the clear is refused and deleted whatever binding it carries — the
//! binding is not keyed, so a writer without keys can compute it — and the
//! index is rebuilt from the graph's rows (remediation plan M20); a store
//! that does not seal adopts one only under the binding of the name it is
//! found as. The derived sidecar holds adjacency and label membership, the
//! shape the segment files' keys already show, and is the one `shape-only`
//! writer reviewed onto the list: it is bound to its graph by the prefix in
//! its table-of-contents hash, and in a sealed store that hash is a MAC under
//! the graph's namespace key (remediation plan NEW-5, NEW-3). A shred and
//! `DROP NAMESPACE` delete both files (remediation plan L10).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use engram_crypto::{Dek, IntegrityKey, KeyError, KeyId, KeyRing, Sealer, Secret};
use engram_key::{KeyPrefix, Namespace, Realm};
use engram_observe::{counted, sometimes};

/// The domain every at-rest binding starts with.
const DOMAIN: &[u8] = b"engram-at-rest-v1\0";

/// The domain a sidecar's binding starts with — distinct from a value's, so
/// neither envelope can be passed off as the other.
const SIDECAR_DOMAIN: &[u8] = b"engram-sidecar-v1\0";

/// Sealer shards. A writer takes the shard its thread maps to, so writers on
/// different threads rarely share one, and the AEAD itself runs under a lock
/// only its shard's threads contend for.
const SHARDS: usize = 16;

static NEXT_SLOT: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// This thread's sealer shard.
    static SLOT: usize = NEXT_SLOT.fetch_add(1, Ordering::Relaxed) % SHARDS;
}

/// Why a value could not be sealed or opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtRestError {
    /// The realm's key was destroyed: its values are shredded, and nothing
    /// new can be written to it until a new generation is created.
    Shredded(KeyId),
    /// The key cannot be produced right now — a custodian unreachable, a
    /// table unreadable. Never a destroyed key.
    Unavailable(String),
    /// No key can be produced for it, now or on a retry: the key table
    /// never held the key, or what was asked does not exist for it. Refused
    /// by name, never told as an outage a client would retry.
    NoKey(String),
    /// An envelope did not authenticate under the key it names: tampered,
    /// truncated, moved to another row, or not an envelope.
    Refused,
    /// The value is held at a key too short to name a realm, so it names no
    /// namespace and no key: refused, never sealed or opened under realm 0's
    /// key or any other. No path makes such a key — the store composes every
    /// key it holds from a whole prefix — so this names a fault, apart from
    /// an envelope that did not open (ledger L-1528).
    NoRealm,
    /// The value belongs to a realm or namespace the key view of the work
    /// reading it does not name (remediation plan NEW-1): its key was not
    /// fetched, and nothing of it was opened.
    OutsideView {
        /// The realm the value belongs to.
        realm: Realm,
        /// Its namespace.
        namespace: Namespace,
    },
    /// The work asking has no key view, and its store requires one
    /// ([`crate::Store::require_key_views`]): no key is opened for it.
    NoKeyView,
}

impl std::fmt::Display for AtRestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AtRestError::Shredded(id) => write!(f, "the key {id} was destroyed: its values are shredded"),
            AtRestError::Unavailable(d) => write!(f, "the key is unavailable: {d}"),
            AtRestError::NoKey(d) => write!(f, "{d}, and no retry produces the key"),
            AtRestError::Refused => f.write_str("a value sealed at rest did not authenticate under its key"),
            AtRestError::NoRealm => f.write_str(
                "a value at rest is held at a key too short to name a realm: it names no realm, and is opened or \
                 sealed under no realm's key",
            ),
            AtRestError::OutsideView { realm, namespace } => write!(
                f,
                "realm {}, namespace {} is outside the key view of the work reading it: its key was not opened",
                realm.0, namespace.0
            ),
            AtRestError::NoKeyView => f.write_str(
                "no key view is installed on the work asking, and the store opens no key without one once \
                 its boot completed",
            ),
        }
    }
}

impl std::error::Error for AtRestError {}

fn from_key_error(e: KeyError) -> AtRestError {
    match e {
        KeyError::Destroyed(id) => AtRestError::Shredded(id),
        KeyError::Refused => AtRestError::Refused,
        // Said as the ring said it, once: its own text begins "the key is
        // unavailable", which this one's display says already.
        KeyError::Unavailable { detail } => AtRestError::Unavailable(detail),
        // A key the table never held, or an operation that does not exist
        // for it, is no outage: told to retry, a client would meet it again
        // at every retry, and the operator would read an outage.
        e @ (KeyError::Unprovisioned(_) | KeyError::Unsupported { .. }) => AtRestError::NoKey(e.to_string()),
        other => AtRestError::Unavailable(other.to_string()),
    }
}

/// What opening an at-rest envelope produced.
pub(crate) enum Opened {
    /// The plaintext.
    Plain(Vec<u8>),
    /// The key it was sealed under was destroyed: the value no longer exists.
    Shredded,
}

/// The realm a logical key belongs to: its first four bytes. `None` for a
/// key too short to hold a prefix, which belongs to no realm — sealing or
/// opening it under realm 0's key, as this once did, would have filed
/// whatever it held under the system realm.
pub(crate) fn realm_of(logical_key: &[u8]) -> Option<Realm> {
    KeyPrefix::decode(logical_key).map(|(p, _)| p.realm)
}

/// Whether the value at `logical_key` is sealed by its writer rather than by
/// the store: its KIND is in the protected block, whose writer seals every
/// value under a column key ([`engram_key::Kind::at_rest_class`]). A key too
/// short to name a KIND names none that is.
pub(crate) fn sealed_by_its_writer(logical_key: &[u8]) -> bool {
    KeyPrefix::decode(logical_key).is_some_and(|(p, _)| {
        p.kind.at_rest_class() == engram_key::AtRestClass::SealedByItsWriter
    })
}

/// The binding an at-rest envelope carries: the domain, then the logical key.
pub(crate) fn binding(logical_key: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(DOMAIN.len() + logical_key.len());
    b.extend_from_slice(DOMAIN);
    b.extend_from_slice(logical_key);
    b
}

/// The same binding, on the stack when it fits — the write path's form, which
/// runs once per logged value.
enum Binding {
    Inline([u8; 96], usize),
    Heap(Vec<u8>),
}

impl Binding {
    fn of(logical_key: &[u8]) -> Binding {
        let len = DOMAIN.len() + logical_key.len();
        if len <= 96 {
            let mut buf = [0u8; 96];
            buf[..DOMAIN.len()].copy_from_slice(DOMAIN);
            buf[DOMAIN.len()..len].copy_from_slice(logical_key);
            Binding::Inline(buf, len)
        } else {
            Binding::Heap(binding(logical_key))
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Binding::Inline(b, n) => &b[..*n],
            Binding::Heap(v) => v,
        }
    }
}

/// A store's encryption at rest: the key ring its tenant keys live in, and the
/// sealers its writers use — one per namespace, under the namespace's key.
pub struct AtRest {
    ring: Arc<KeyRing>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    shards: Vec<Mutex<BTreeMap<(Realm, Namespace), Sealer>>>,
    /// One more at every forgetting of sealers ([`AtRest::keys_changed`],
    /// [`AtRest::keys_changed_in`]): a sealer made with no shard held is kept
    /// only if none happened while it was made (L-1579).
    forgotten: AtomicU64,
    /// The store's integrity key, derived once from the system realm's
    /// stable key ([`AtRest::integrity`]).
    integrity: std::sync::OnceLock<Arc<IntegrityKey>>,
    /// A unit test's switch: the integrity key cannot be had while it is set.
    #[cfg(test)]
    integrity_fails: AtomicBool,
    /// This open opts a directory that holds plaintext in to encryption at
    /// rest, and adopts what it holds ([`AtRest::set_opting_in`]).
    opting_in: AtomicBool,
    /// Whether a key is still opened for work with no key view: its store's
    /// flag ([`crate::Store::require_key_views`]).
    views: Arc<crate::key_view::ViewsRequired>,
    /// Whether a wide node or relationship record is sealed in chunks with
    /// its field directory ([`AtRest::set_seal_wide_records_in_chunks`]).
    chunked: AtomicBool,
}

/// The plaintext length past which a node or relationship record is sealed
/// in chunks as a segment file is written, where that is switched on
/// ([`AtRest::set_seal_wide_records_in_chunks`]). Under it a record is a few
/// blocks of AES at most, and one envelope as it always was.
pub const CHUNK_RECORDS_ABOVE: usize = 16 * 1024;

/// A record's FRAME inside a chunked envelope: `dir_len:u32 LE ‖ directory ‖
/// record`, the directory `count:u32 LE` then, for each property in the
/// record's order, `id:u32 LE ‖ at:u32 LE ‖ len:u32 LE`, the tagged value's
/// place in the record. All of it is plaintext, sealed with the record: the
/// disk shows only the frame's whole length, as it showed the record's. `None`
/// where `record` does not walk as a record of ascending property ids, or is
/// past what a `u32` places: such a value is sealed in one envelope.
pub(crate) fn framed_with_directory(record: &[u8]) -> Option<Vec<u8>> {
    if u32::try_from(record.len()).is_err() {
        return None;
    }
    let mut walk = crate::record::RecordWalk::new(record).ok()?;
    let mut dir: Vec<u8> = Vec::with_capacity(4 + 12 * walk.remaining());
    dir.extend_from_slice(&(walk.remaining() as u32).to_le_bytes());
    let mut last: Option<u32> = None;
    for item in &mut walk {
        let (id, value) = item.ok()?;
        if last.is_some_and(|l| l >= id.0) {
            return None;
        }
        last = Some(id.0);
        let at = value.as_ptr() as usize - record.as_ptr() as usize;
        dir.extend_from_slice(&id.0.to_le_bytes());
        dir.extend_from_slice(&(at as u32).to_le_bytes());
        dir.extend_from_slice(&(value.len() as u32).to_le_bytes());
    }
    walk.finish().ok()?;
    let mut framed = Vec::with_capacity(4 + dir.len() + record.len());
    framed.extend_from_slice(&(dir.len() as u32).to_le_bytes());
    framed.extend_from_slice(&dir);
    framed.extend_from_slice(record);
    Some(framed)
}

/// The record a frame holds: the frame with its directory cut off, in its
/// own buffer. `None` for a frame whose directory does not describe it — its
/// length past the frame's end, a count its length does not hold, an id out
/// of order, a value past the record's end — as a projected read of it is
/// refused ([`projected_from_chunks`]): a whole read accepts no frame a
/// projected one refuses.
fn unframed(mut framed: Vec<u8>) -> Option<Vec<u8>> {
    let dir_len = u32::from_le_bytes(framed.get(..4)?.try_into().ok()?) as usize;
    let start = 4usize.checked_add(dir_len)?;
    let dir = framed.get(4..start)?;
    let record_len = (framed.len() - start) as u64;
    let count = u32::from_le_bytes(dir.get(..4)?.try_into().ok()?) as usize;
    if dir.len() != 4usize.checked_add(count.checked_mul(12)?)? {
        return None;
    }
    let mut last: Option<u32> = None;
    for e in dir[4..].chunks_exact(12) {
        let id = u32::from_le_bytes(e[..4].try_into().ok()?);
        let at = u64::from(u32::from_le_bytes(e[4..8].try_into().ok()?));
        let len = u64::from(u32::from_le_bytes(e[8..].try_into().ok()?));
        if last.is_some_and(|l| l >= id) || at + len > record_len {
            return None;
        }
        last = Some(id);
    }
    framed.drain(..start);
    Some(framed)
}

/// Properties of a record, `(id, tagged value)` ascending by id: what a
/// projected read of a record sealed in chunks answers.
pub(crate) type RecordColumns = Vec<(u32, Vec<u8>)>;

/// The properties of `want` a chunked record holds, `(id, tagged value)`
/// ascending by id, opened from the chunks that hold them and its directory.
/// Chunk 0 is opened first, always, so nothing of the frame is believed
/// before the chunk that begins it authenticates. `Err` for any chunk that
/// does not open and any directory that does not describe the frame.
fn projected_from_chunks(
    dek: &Dek,
    c: &engram_crypto::Chunked<'_>,
    binding: &[u8],
    want: &[u32],
) -> Result<RecordColumns, ()> {
    let mut opened: BTreeMap<u32, Secret> = BTreeMap::new();
    let total = c.total_len();
    // The plaintext of `[lo, hi)`, from the chunks that hold it.
    let mut bytes = |lo: u64, hi: u64| -> Result<Vec<u8>, ()> {
        if lo > hi || hi > total {
            return Err(());
        }
        let mut out = Vec::with_capacity((hi - lo) as usize);
        if lo == hi {
            return Ok(out);
        }
        for i in c.chunk_at(lo)..=c.chunk_at(hi - 1) {
            if let std::collections::btree_map::Entry::Vacant(v) = opened.entry(i) {
                let mut s = Secret::with_capacity(engram_crypto::CHUNK_LEN);
                c.open_chunk_into(dek, binding, i, &mut s).map_err(|_| ())?;
                v.insert(s);
            }
            let chunk = opened[&i].expose();
            let start = c.chunk_start(i);
            let from = lo.max(start) - start;
            let to = hi.min(start + chunk.len() as u64) - start;
            out.extend_from_slice(&chunk[from as usize..to as usize]);
        }
        Ok(out)
    };
    // Chunk 0 first, whatever is wanted.
    let head = bytes(0, 4u64.min(total))?;
    let dir_len = u64::from(u32::from_le_bytes(head.as_slice().try_into().map_err(|_| ())?));
    let dir = bytes(4, 4u64.checked_add(dir_len).ok_or(())?)?;
    let record_at = 4 + dir_len;
    let record_len = total - record_at;
    let count = u32::from_le_bytes(dir.get(..4).ok_or(())?.try_into().map_err(|_| ())?) as usize;
    if dir.len() != 4 + 12 * count {
        return Err(());
    }
    let mut out = Vec::new();
    let mut last: Option<u32> = None;
    for e in dir[4..].chunks_exact(12) {
        let id = u32::from_le_bytes(e[..4].try_into().map_err(|_| ())?);
        let at = u64::from(u32::from_le_bytes(e[4..8].try_into().map_err(|_| ())?));
        let len = u64::from(u32::from_le_bytes(e[8..].try_into().map_err(|_| ())?));
        if last.is_some_and(|l| l >= id) || at + len > record_len {
            return Err(());
        }
        last = Some(id);
        if want.contains(&id) {
            out.push((id, bytes(record_at + at, record_at + at + len)?));
        }
    }
    let left = u64::from(c.chunks()) - opened.len() as u64;
    counted!("store.projected reads served from the chunks they read");
    counted!("store.chunks a projected read left sealed", left);
    Ok(out)
}

/// The domain a log beacon's MAC is computed under, inside the integrity key:
/// apart from every segment hash, so neither can stand for the other.
const BEACON_MAC_DOMAIN: &[u8] = b"engram-store-wal-beacon-v1\0";

/// The domain a backup manifest's MAC is computed under, inside the
/// integrity key: apart from the beacons and every segment hash.
const MANIFEST_MAC_DOMAIN: &[u8] = b"engram-backup-manifest-v1\0";

impl AtRest {
    /// Encryption at rest over `ring`'s tenant keys. `clock` stamps a realm's
    /// first key when a write provisions it — the only time this layer reads a
    /// clock, and it is the caller's.
    pub fn new(ring: Arc<KeyRing>, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Arc<AtRest> {
        Arc::new(AtRest {
            ring,
            clock,
            shards: (0..SHARDS).map(|_| Mutex::new(BTreeMap::new())).collect(),
            forgotten: AtomicU64::new(0),
            integrity: std::sync::OnceLock::new(),
            #[cfg(test)]
            integrity_fails: AtomicBool::new(false),
            opting_in: AtomicBool::new(false),
            views: Arc::new(crate::key_view::ViewsRequired::default()),
            chunked: AtomicBool::new(false),
        })
    }

    /// Whether a node or relationship record wider than
    /// [`CHUNK_RECORDS_ABOVE`] is sealed in chunks, with a directory of its
    /// properties in the first, as a segment file is written (ledger
    /// L-2338): a read of a few of its properties then opens the chunks that
    /// hold them, not the record. Off by default. Every build that reads a
    /// store reads such a record whichever way this is set; a build from
    /// before it does not, so it is switched on once every build a deployment
    /// may roll back to reads it. Switched off, a compaction seals each such
    /// record in one envelope again.
    pub fn set_seal_wide_records_in_chunks(&self, on: bool) {
        self.chunked.store(on, Ordering::Relaxed);
    }

    /// Whether wide records are sealed in chunks
    /// ([`AtRest::set_seal_wide_records_in_chunks`]).
    pub fn seals_wide_records_in_chunks(&self) -> bool {
        self.chunked.load(Ordering::Relaxed)
    }

    /// The key ring.
    pub fn ring(&self) -> &Arc<KeyRing> {
        &self.ring
    }

    /// Whether a key is still opened for work with no key view.
    pub(crate) fn views(&self) -> &Arc<crate::key_view::ViewsRequired> {
        &self.views
    }

    /// The store's integrity key (remediation plan NEW-4): keyed BLAKE3
    /// under a subkey of the system realm's stable key, which no rotation
    /// changes. It keys every hash of every segment file the store writes —
    /// blocks, index, footer — and the beacons of its log, so what holds no
    /// value to seal (adjacency, label membership) is authenticated anyway: a
    /// writer without the key cannot recompute a hash that verifies.
    ///
    /// Store-wide, not a tenant's, so it is taken outside any statement's key
    /// view: a block read for one tenant is verified with it like any other.
    /// Derived once and kept; the stable key is created on first use.
    pub fn integrity(&self) -> Result<Arc<IntegrityKey>, AtRestError> {
        #[cfg(test)]
        if self.integrity_fails.load(Ordering::Relaxed) {
            return Err(AtRestError::Unavailable("the integrity key, refused by a unit test".into()));
        }
        if let Some(k) = self.integrity.get() {
            return Ok(Arc::clone(k));
        }
        let dek = self
            .ring
            .stable_key(crate::SYSTEM_REALM, (self.clock)())
            .map_err(from_key_error)?;
        let _ = self.integrity.set(Arc::new(dek.store_integrity_key()));
        Ok(Arc::clone(self.integrity.get().expect("just set")))
    }

    /// A unit test's switch: while `on`, the integrity key cannot be had.
    #[cfg(test)]
    pub(crate) fn fail_integrity_for_test(&self, on: bool) {
        self.integrity_fails.store(on, Ordering::Relaxed);
    }

    /// The MAC a sealed store's log writes and checks its beacons with: keyed
    /// BLAKE3 under the integrity key, in a domain of its own.
    pub fn beacon_mac(&self) -> Result<engram_log::BeaconMac, AtRestError> {
        let key = self.integrity()?;
        Ok(Arc::new(move |body: &[u8]| {
            let mut h = key.hasher();
            h.update(BEACON_MAC_DOMAIN);
            h.update(body);
            *h.finalize().as_bytes()
        }))
    }

    /// The MAC of a backup's manifest `body` — what it holds, its chain head
    /// above all: keyed BLAKE3 under the integrity key, in a domain of its
    /// own. A manifest is a file beside the backup, and its head is what
    /// catches a backup cut short; unkeyed, whoever cut the backup could
    /// write the manifest to match (the library session's v0.3 review, #18).
    pub fn manifest_mac(&self, body: &[u8]) -> Result<[u8; 32], AtRestError> {
        let key = self.integrity()?;
        let mut h = key.hasher();
        h.update(MANIFEST_MAC_DOMAIN);
        h.update(body);
        Ok(*h.finalize().as_bytes())
    }

    /// Declare that the store about to open over these keys is a directory
    /// that already holds plaintext, opted in to encryption at rest now
    /// (remediation plan M20). What it holds was written before any seal, so
    /// at this one open its log's records in the clear and its segment files
    /// written without a key are ADOPTED: the log is closed off with an
    /// adoption beacon over every record in it, and a paged directory's
    /// unkeyed segments are rewritten under the keys before the store serves.
    /// Every later open refuses all of that which is not sealed or covered.
    ///
    /// The caller writes the directory's one-way marker only after the open
    /// returns, so a crash before the adoption is durable leaves a directory
    /// that is opted in again, never one that refuses its own history.
    pub fn set_opting_in(&self, on: bool) {
        self.opting_in.store(on, Ordering::Release);
    }

    /// Whether this open adopts what the directory holds
    /// ([`AtRest::set_opting_in`]).
    pub fn opting_in(&self) -> bool {
        self.opting_in.load(Ordering::Acquire)
    }

    /// Resolve the keys of a statement about to run under `view`, before it
    /// touches the store and with no store latch held (remediation plan
    /// M26): for each realm the view names whose custodian is remote, its
    /// live keys for the namespaces the view may read — unwrapped here if
    /// they are not resident — carried in the view for the statement's
    /// length, its realm pinned meanwhile. A local custodian's realm
    /// resolves nothing; a view of every realm resolves nothing either. A
    /// statement's start makes the realm's first key and its namespaces' own
    /// keys when they do not exist yet, and so does the start of the server's
    /// work on its security catalogue, which writes as a statement does; a
    /// graph's maintenance pass makes none
    /// ([`engram_crypto::KeyRing::resolve_existing`]).
    ///
    /// The one place a statement waits on a remote custodian: inside it, a
    /// key missed is refused as pending instead ([`crate::key_view`]). An
    /// error is the statement's — refused before it starts, transiently when
    /// the custodian could not answer — and is latched in the view too, so
    /// work run under it all the same refuses everything at once.
    pub fn resolve(&self, view: &crate::key_view::KeyView) -> Result<(), AtRestError> {
        let Some(realms) = view.realms() else {
            return Ok(());
        };
        // While no realm's keys can be remote, every statement's and every
        // commit's start is this one atomic load: no clock is read and no
        // namespace listed for a ring that would resolve nothing.
        if !self.ring.any_remote() {
            return Ok(());
        }
        let now = (self.clock)();
        let mut out = Vec::new();
        for &realm in realms {
            let namespaces = view.namespaces_of(realm);
            let resolved = if view.makes_keys() {
                self.ring.resolve(realm, &namespaces, now)
            } else {
                self.ring.resolve_existing(realm, &namespaces, now)
            };
            match resolved {
                Ok(resolved) if resolved.is_empty() => {}
                Ok(resolved) => out.push(resolved),
                Err(e) => {
                    let e = from_key_error(e);
                    view.refuse(crate::StoreError::ReadRefused(e.clone()));
                    return Err(e);
                }
            }
        }
        if !out.is_empty() {
            counted!("store.statements whose keys were resolved at their start");
            view.carry(out);
        }
        Ok(())
    }

    /// Resolve the keys of a pass over every realm about to run under `view`
    /// — a replica's batch, the replay of an in-memory store's log, a spill,
    /// a compaction's merge, a directory's opening — before it takes any
    /// latch (remediation plan M26): every existing key of each remote realm
    /// the key table knows for
    /// which `may_meet` answers true — the realms whose rows the pass may
    /// meet — carried in the view for the pass's length
    /// ([`engram_crypto::KeyRing::resolve_all_existing`]). Until the store's
    /// integrity key is derived, the system realm's keys too, since every
    /// segment file a pass writes or opens is hashed under it. The pass
    /// waits on a remote custodian here and nowhere else. A realm whose
    /// custodian does not answer is carried with only what of it is resident
    /// — every realm is left out when the key table cannot list them — and a
    /// remote key the pass then misses is
    /// refused as pending where it meets it: the pass fails there,
    /// transiently, and a later run asks again at its start.
    pub(crate) fn resolve_pass(&self, view: &crate::key_view::KeyView, mut may_meet: impl FnMut(Realm) -> bool) {
        if !self.ring.any_remote() {
            return;
        }
        let Ok(remote) = self.ring.remote_realms() else {
            return;
        };
        let integrity = self.integrity.get().is_none();
        let realms: Vec<Realm> = remote
            .into_iter()
            .filter(|r| (integrity && *r == crate::SYSTEM_REALM) || may_meet(*r))
            .collect();
        if realms.is_empty() {
            return;
        }
        if let Ok(resolved) = self.ring.resolve_all_existing(Some(&realms), (self.clock)()) {
            if !resolved.is_empty() {
                counted!("store.passes over every realm whose keys were resolved at their start");
                view.carry(vec![resolved]);
            }
        }
    }

    /// Forget every sealer, so the next write to each realm seals under its
    /// key ring's CURRENT generation. For a change of every realm's keys at
    /// once; one realm's is [`AtRest::keys_changed_in`].
    pub fn keys_changed(&self) {
        self.forgotten.fetch_add(1, Ordering::SeqCst);
        for s in &self.shards {
            s.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
    }

    /// Forget `realm`'s sealers, so its next write seals under its key
    /// ring's CURRENT generation: called after a rotation, a shred, a
    /// namespace's drop or a binding of `realm`'s keys. Every other realm's
    /// are kept (L-1579): each sealer took a nonce stream from its key's
    /// pool, a pool used up is a durable reservation of the key table, and
    /// forgetting every realm's at any one realm's change made every active
    /// tenant reserve again at a rate set by every other tenant's rotations.
    pub fn keys_changed_in(&self, realm: Realm) {
        self.forgotten.fetch_add(1, Ordering::SeqCst);
        for s in &self.shards {
            s.lock().unwrap_or_else(|e| e.into_inner()).retain(|(r, _), _| *r != realm);
        }
    }

    /// Start a new key generation for `realm`: new writes seal under it at
    /// once, older values keep opening, and compaction re-seals them in
    /// passing.
    pub fn rotate(&self, realm: Realm) -> Result<engram_crypto::KeyEpoch, KeyError> {
        let e = self.ring.rotate(realm, (self.clock)())?;
        self.keys_changed_in(realm);
        Ok(e)
    }

    /// Destroy every generation of `realm`'s key — the tenant shred. Its
    /// values open as absent from here on, everywhere, backups included.
    ///
    /// The ring records the shred before it destroys anything (remediation
    /// plan NEW-8), so an error here may still be a shred
    /// ([`engram_crypto::KeyRing::is_shredded`] says): the realm's every
    /// sealer is forgotten either way, so nothing more is sealed under a key
    /// the shred has doomed.
    pub fn shred(&self, realm: Realm) -> Result<usize, KeyError> {
        let n = self.ring.destroy_realm(realm, (self.clock)());
        self.keys_changed_in(realm);
        n
    }

    /// Drop namespace `ns` of `realm` — `DROP NAMESPACE`'s crypto-shred
    /// (remediation plan NEW-3): its own key is destroyed, with `also` — its
    /// column keys — in the same record, so nothing it sealed opens again
    /// and nothing more is written to it, while every other namespace of the
    /// realm opens as before. Recorded before anything is destroyed
    /// ([`engram_crypto::KeyRing::drop_namespace`]), so an error here may
    /// still be a drop ([`engram_crypto::KeyRing::is_namespace_dropped`]
    /// says); the realm's every sealer is forgotten either way.
    pub fn drop_namespace(&self, realm: Realm, ns: Namespace, also: &[KeyId]) -> Result<(), KeyError> {
        let done = self.ring.drop_namespace(realm, ns, also, (self.clock)());
        self.keys_changed_in(realm);
        done
    }

    /// Seal `plaintext`, the value at `logical_key` in `realm` — under the
    /// key of the namespace its prefix names. Provisions the realm's first
    /// key on its first write, and the namespace's on the namespace's.
    pub(crate) fn seal(
        &self,
        realm: Realm,
        logical_key: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, AtRestError> {
        let Some((prefix, _)) = KeyPrefix::decode(logical_key) else {
            return Err(AtRestError::NoRealm);
        };
        let mut out = Vec::with_capacity(plaintext.len() + engram_crypto::ENVELOPE_OVERHEAD);
        self.seal_into(realm, prefix.namespace, logical_key, plaintext, &mut out)?;
        Ok(out)
    }

    /// [`AtRest::seal`] for a value a SEGMENT FILE stores — what a spill, a
    /// conversion to paged storage and a compaction write: a node or
    /// relationship record wider than [`CHUNK_RECORDS_ABOVE`] is sealed in
    /// chunks with its directory ([`framed_with_directory`]) where
    /// [`AtRest::set_seal_wide_records_in_chunks`] is on, so a read of a few
    /// of its properties opens only the chunks that hold them
    /// ([`AtRest::open_projected`]). Every other value is sealed as
    /// [`AtRest::seal`] seals it. The log seals with `seal_into`, as before:
    /// its replay reads every value whole.
    pub(crate) fn seal_stored(
        &self,
        realm: Realm,
        logical_key: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, AtRestError> {
        let Some((prefix, _)) = KeyPrefix::decode(logical_key) else {
            return Err(AtRestError::NoRealm);
        };
        if plaintext.len() > CHUNK_RECORDS_ABOVE
            && self.chunked.load(Ordering::Relaxed)
            && (prefix.kind == engram_key::Kind::NODE || prefix.kind == engram_key::Kind::EDGE)
        {
            if let Some(framed) = framed_with_directory(plaintext) {
                let chunks = framed.len().div_ceil(engram_crypto::CHUNK_LEN).max(1);
                let mut out = Vec::with_capacity(framed.len() + engram_crypto::ENVELOPE_OVERHEAD + 16 * chunks);
                self.seal_bound_into(
                    realm,
                    prefix.namespace,
                    Binding::of(logical_key).bytes(),
                    &framed,
                    true,
                    &mut out,
                )?;
                counted!("store.wide records sealed in chunks with their directory");
                return Ok(out);
            }
        }
        self.seal(realm, logical_key, plaintext)
    }

    /// [`AtRest::seal`] for the value at `logical_key` in namespace `ns` of
    /// `realm`, appending the envelope to `out` — the log payload is built
    /// around it, in one buffer.
    pub(crate) fn seal_into(
        &self,
        realm: Realm,
        ns: Namespace,
        logical_key: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), AtRestError> {
        self.seal_bound_into(realm, ns, Binding::of(logical_key).bytes(), plaintext, false, out)
    }

    /// Seal `plaintext` under namespace `ns`'s key, bound to `binding` — the
    /// one sealer a namespace's writers on this thread's shard share.
    ///
    /// A sealer is made with no shard held (L-1579): its first stream may be
    /// a durable reservation of the key table — over a table held to a
    /// witness a second synced write on the data volume, held to an anchor
    /// an OpenBao round trip — and made under the shard's lock it held every
    /// writer on the shard, of every tenant, for as long as that took. It is
    /// kept only if no sealers were forgotten while it was made, since a
    /// change of its realm's keys may have left it behind; else it is made
    /// again under the shard, so no change of keys is undone by a sealer
    /// made before it. `chunked`: sealed in chunks (envelope v3), one counter
    /// of the sealer's stream a chunk.
    fn seal_bound_into(
        &self,
        realm: Realm,
        ns: Namespace,
        binding: &[u8],
        plaintext: &[u8],
        chunked: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), AtRestError> {
        let seal = |sealer: &mut Sealer, out: &mut Vec<u8>| {
            if chunked {
                sealer.seal_chunked_into(plaintext, binding, out);
            } else {
                sealer.seal_into(plaintext, binding, out);
            }
        };
        let slot = SLOT.with(|s| *s);
        {
            let mut shard = self.shards[slot].lock().unwrap_or_else(|e| e.into_inner());
            if let Some(sealer) = shard.get_mut(&(realm, ns)) {
                seal(sealer, out);
                counted!("store.values sealed at rest");
                return Ok(());
            }
        }
        let forgotten = self.forgotten.load(Ordering::SeqCst);
        let made = self.make_sealer(realm, ns)?;
        let mut shard = self.shards[slot].lock().unwrap_or_else(|e| e.into_inner());
        let sealer = match shard.entry((realm, ns)) {
            // Another writer on this shard made one meanwhile: its sealer is
            // used, and the stream this one took is skipped, as one a stop
            // leaves.
            std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
            std::collections::btree_map::Entry::Vacant(v) if self.forgotten.load(Ordering::SeqCst) == forgotten => {
                v.insert(made)
            }
            std::collections::btree_map::Entry::Vacant(v) => {
                counted!("store.sealers made again because sealers were forgotten while they were made");
                v.insert(self.make_sealer(realm, ns)?)
            }
        };
        seal(sealer, out);
        counted!("store.values sealed at rest");
        Ok(())
    }

    /// A sealer for namespace `ns` of `realm` at its realm's current
    /// generation, provisioning the realm's first key on its first write.
    fn make_sealer(&self, realm: Realm, ns: Namespace) -> Result<Sealer, AtRestError> {
        let now = (self.clock)();
        self.ring.provision(realm, now).map_err(from_key_error)?;
        self.ring.sealer_in(realm, ns, now).map_err(from_key_error)
    }

    /// Seal a whole file written beside the store — an index sidecar, a
    /// working set — of the graph `(realm, ns)`, under that namespace's key.
    /// `name` is what the file must be found as (its name, its vintage): a
    /// sidecar copied to another name, or to another tenant, fails to open,
    /// and so does one presented as another namespace's, whatever its name
    /// says. A retrieval sidecar seals each record through this, with `name`
    /// the binding the module documents (realm, namespace, index name, token,
    /// format version, record index, vintage).
    pub fn seal_sidecar(
        &self,
        realm: Realm,
        ns: Namespace,
        name: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, AtRestError> {
        crate::key_view::admit_unviewed(&self.views, true)?;
        let mut key = Vec::with_capacity(SIDECAR_DOMAIN.len() + name.len());
        key.extend_from_slice(SIDECAR_DOMAIN);
        key.extend_from_slice(name);
        let mut out = Vec::with_capacity(plaintext.len() + engram_crypto::ENVELOPE_OVERHEAD);
        self.seal_bound_into(realm, ns, &binding(&key), plaintext, false, &mut out)?;
        Ok(out)
    }

    /// Open a file [`AtRest::seal_sidecar`] sealed, a sidecar of the graph
    /// `(realm, ns)`: under that namespace's key, through the key view of the
    /// work opening it, so a sidecar of a namespace the view does not name is
    /// refused as [`AtRestError::OutsideView`] before its key is fetched.
    /// `Ok(None)`: its realm was shredded or its namespace dropped, and the
    /// file is garbage to be rebuilt or dropped.
    pub fn open_sidecar(
        &self,
        realm: Realm,
        ns: Namespace,
        name: &[u8],
        envelope: &[u8],
    ) -> Result<Option<Vec<u8>>, AtRestError> {
        let mut key = Vec::with_capacity(SIDECAR_DOMAIN.len() + name.len());
        key.extend_from_slice(SIDECAR_DOMAIN);
        key.extend_from_slice(name);
        match self.one().open_in(realm, ns, &key, envelope)? {
            Opened::Plain(p) => Ok(Some(p)),
            Opened::Shredded => Ok(None),
        }
    }

    /// The hasher the graph `(realm, ns)`'s schema names are keyed by: its
    /// namespace's own key (remediation plan NEW-3), which no rotation
    /// changes and `DROP NAMESPACE` or a shred of the realm destroys — so the
    /// namespace joins the schema-name hash, and the same name in two
    /// namespaces of a realm hashes apart. Through the key view: a
    /// statement's view that does not name the graph is refused the key
    /// ([`AtRestError::OutsideView`]) before the ring is asked.
    pub fn name_hasher(&self, realm: Realm, ns: Namespace) -> Result<NameHasher, AtRestError> {
        crate::key_view::admit_key(&self.views, realm, ns)?;
        self.ring
            .namespace_key(realm, ns, (self.clock)())
            .map(NameHasher)
            .map_err(from_key_error)
    }

    /// The MAC a file of the graph `(realm, ns)`'s structure is authenticated
    /// with — its derived sidecar (remediation plan NEW-5): keyed by the
    /// namespace's own key (NEW-3), with the realm and namespace bound into
    /// every MAC, through the key view of the work asking, as
    /// [`AtRest::name_hasher`] is. That key is the one no rotation changes
    /// and `DROP NAMESPACE` or a shred destroys, so a rotation leaves such a
    /// file verifying, and after either it never verifies again.
    pub fn structure_mac(&self, realm: Realm, ns: Namespace) -> Result<StructureMac, AtRestError> {
        crate::key_view::admit_key(&self.views, realm, ns)?;
        self.ring
            .namespace_key(realm, ns, (self.clock)())
            .map(|key| StructureMac { key, realm, ns })
            .map_err(from_key_error)
    }

    /// Open the value stored at `logical_key`: `Ok(None)` when its key was
    /// destroyed, so the value no longer exists. One value — a point read —
    /// opened under the key the ring lends ([`Opener`]).
    pub(crate) fn open_value(&self, logical_key: &[u8], envelope: &[u8]) -> Result<Option<Vec<u8>>, AtRestError> {
        match self.one().open(logical_key, envelope)? {
            Opened::Plain(p) => Ok(Some(p)),
            Opened::Shredded => Ok(None),
        }
    }

    /// The properties of `want` the record sealed in chunks at `logical_key`
    /// holds, `(id, tagged value)` ascending by id, opened from the chunks
    /// that hold them and the record's directory (ledger L-2338): a read of
    /// one property of a 330 KB record opens a chunk or two of 8 KiB, where
    /// one envelope opened the record. Chunk 0, which begins the frame, is
    /// opened first, always. `Ok(None)` when its key was destroyed, as
    /// [`AtRest::open_value`] answers; a chunk that does not open, or a
    /// directory that does not describe its frame, refuses the read, under
    /// the key view of the work on this thread as every open is.
    pub(crate) fn open_projected(
        &self,
        logical_key: &[u8],
        envelope: &[u8],
        want: &[u32],
    ) -> Result<Option<RecordColumns>, AtRestError> {
        let Some((prefix, _)) = KeyPrefix::decode(logical_key) else {
            return Err(AtRestError::NoRealm);
        };
        let Some(c) = engram_crypto::Chunked::of(envelope) else {
            sometimes!("store.a value sealed at rest was refused", true);
            return Err(AtRestError::Refused);
        };
        let binding = Binding::of(logical_key);
        let got = self.one().under_key(prefix.realm, prefix.namespace, envelope, |dek| {
            projected_from_chunks(dek, &c, binding.bytes(), want)
        })?;
        match got {
            Some(Ok(cols)) => Ok(Some(cols)),
            Some(Err(())) => {
                sometimes!("store.a value sealed at rest was refused", true);
                Err(AtRestError::Refused)
            }
            None => Ok(None),
        }
    }

    /// An opener for a run of values — one block, one scan, one gather, one
    /// replay — which fetches each key from the ring once per run rather
    /// than once per value (remediation plan V5).
    pub(crate) fn opener(&self) -> Opener<'_> {
        Opener {
            at: self,
            keys: RunKeys::default(),
            lend: false,
        }
    }

    /// An opener for one value, under the key the ring lends for it.
    fn one(&self) -> Opener<'_> {
        Opener {
            at: self,
            keys: RunKeys::default(),
            lend: true,
        }
    }

    /// [`AtRest::open_value`] for one value of a run whose keys are carried
    /// in `keys` between the run's parts — a segment writer's, from one
    /// entry to the next — so the run asks the ring once per key it meets.
    pub(crate) fn open_value_in(
        &self,
        keys: &mut RunKeys,
        logical_key: &[u8],
        envelope: &[u8],
    ) -> Result<Option<Vec<u8>>, AtRestError> {
        let mut opener = Opener {
            at: self,
            keys: std::mem::take(keys),
            lend: false,
        };
        let opened = opener.open(logical_key, envelope);
        *keys = opener.keys;
        match opened? {
            Opened::Plain(p) => Ok(Some(p)),
            Opened::Shredded => Ok(None),
        }
    }
}

/// Hashes a graph's schema names for its dictionary's keys (security plan
/// §2.10): a label, relationship type or property is found by recomputing
/// its hash, and its name is stored only as a (sealed) value. The hash is a
/// PRF under a key the disk does not hold — the graph's namespace key — so
/// equal names hash equal within the graph, where a lookup must find them,
/// and apart in any other namespace; nothing about a name, its length or
/// its order is left in the key.
#[derive(Clone)]
pub struct NameHasher(Arc<Dek>);

impl NameHasher {
    /// The 16-byte keyed hash of `name` in `family`.
    pub fn hash(&self, family: &str, name: &str) -> [u8; 16] {
        let mut data = Vec::with_capacity(family.len() + 1 + name.len());
        data.extend_from_slice(family.as_bytes());
        data.push(0);
        data.extend_from_slice(name.as_bytes());
        let full = self.0.keyed_hash(b"engram-schema-name-v1", &data);
        // A graph's name-to-token cache fronts this, so a warm statement
        // hashes no name the dictionary holds. A name nobody wrote has no
        // token to cache, and is hashed each time it is looked up (security
        // milestone §8.1, P10).
        counted!("store.schema names hashed");
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }

    /// The 16-byte keyed hash of arbitrary bytes under `domain` — for a
    /// constraint's marker rows, whose keys would otherwise be an unkeyed
    /// digest of the constrained VALUES: testable by guessing, once the
    /// records beside them are sealed.
    pub fn hash_bytes(&self, domain: &str, data: &[u8]) -> [u8; 16] {
        let mut d = Vec::with_capacity(22 + domain.len());
        d.extend_from_slice(b"engram-schema-bytes-v1");
        d.extend_from_slice(domain.as_bytes());
        let full = self.0.keyed_hash(&d, data);
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }
}

impl std::fmt::Debug for NameHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NameHasher({})", self.0.id())
    }
}

/// The domain every [`StructureMac`] starts its MAC's domain with.
const STRUCTURE_MAC_DOMAIN: &[u8] = b"engram-structure-mac-v1:";

/// Authenticates a file beside the store that holds one graph's STRUCTURE
/// and no value — the derived adjacency sidecar — so that a writer who holds
/// no key cannot recompute its check (remediation plan NEW-5). From
/// [`AtRest::structure_mac`]. Not `Debug` over its key, and with no byte
/// accessor, as a [`Dek`] has none.
#[derive(Clone)]
pub struct StructureMac {
    key: Arc<Dek>,
    realm: Realm,
    ns: Namespace,
}

impl StructureMac {
    /// The 32-byte MAC of `data` in `domain`, for this MAC's graph: under the
    /// namespace's own key (NEW-3), with the realm and namespace leading the
    /// MACed bytes, so a file of another namespace does not verify, by its
    /// key and by its coordinates both.
    pub fn mac(&self, domain: &[u8], data: &[u8]) -> [u8; 32] {
        let mut d = Vec::with_capacity(STRUCTURE_MAC_DOMAIN.len() + domain.len());
        d.extend_from_slice(STRUCTURE_MAC_DOMAIN);
        d.extend_from_slice(domain);
        let mut bytes = Vec::with_capacity(8 + data.len());
        bytes.extend_from_slice(&self.realm.0.to_be_bytes());
        bytes.extend_from_slice(&self.ns.0.to_be_bytes());
        bytes.extend_from_slice(data);
        self.key.keyed_hash(&d, &bytes)
    }
}

impl std::fmt::Debug for StructureMac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StructureMac({}, realm {}, namespace {})", self.key.id(), self.realm.0, self.ns.0)
    }
}

/// The most keys an [`Opener`] keeps: a run meets a few — a scan the
/// generations its rows were sealed under, a replay the namespaces it
/// interleaves — and one that meets more fetches again what it let go.
const RUN_KEYS: usize = 8;

/// The keys a run of opens has fetched, kept for the rest of it: the latest
/// last, at most [`RUN_KEYS`]. Kept while the ring's key-change count
/// ([`KeyRing::key_changes`]) stands where it was read before any of them
/// was fetched; once it moves — a destruction recorded, a key made — they
/// are fetched again, so a shred or a drop recorded in the middle of a run
/// refuses the rest of it, as it refuses a running statement.
#[derive(Default)]
pub(crate) struct RunKeys {
    keys: Vec<(KeyId, Arc<Dek>)>,
    changes: u64,
}

/// Opens a run of at-rest envelopes — a block, a scan, a gather, a replay —
/// asking the ring once for each key the run meets (remediation plan V5):
/// a sealed read's key hit takes no lock, and the run skips even that. An
/// opener of one value ([`AtRest::open_value`]) keeps nothing: it opens
/// under the key the ring lends ([`KeyRing::with_key`]), taking no count on
/// it, so a point read writes nothing every other read of the key writes.
pub(crate) struct Opener<'a> {
    at: &'a AtRest,
    keys: RunKeys,
    /// One value: lent its key, keeping none.
    lend: bool,
}

#[cfg(any(test, feature = "fault-hooks-for-test"))]
std::thread_local! {
    static KEYS_PRESENTED_SHORT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `f` with each sealed value it opens on this thread presented to the
/// opener at a key too short to name a realm. No path makes that fault —
/// every key the store holds was composed by `put` from a whole prefix, and
/// a replay decodes the prefix before it opens a value — so this is how a
/// harness holds the refusal's answer: refused, and never tried under realm
/// 0. Only in a build with the `fault-hooks-for-test` feature: this crate's
/// tests and the simulation's.
#[doc(hidden)]
#[cfg(any(test, feature = "fault-hooks-for-test"))]
pub fn with_keys_presented_short_for_test<R>(f: impl FnOnce() -> R) -> R {
    /// Puts the flag back however `f` ends.
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            KEYS_PRESENTED_SHORT.with(|s| s.set(self.0));
        }
    }
    let _restore = Restore(KEYS_PRESENTED_SHORT.with(|s| s.replace(true)));
    f()
}

impl Opener<'_> {
    /// Open the envelope at `logical_key`, under the realm and namespace its
    /// prefix names. A key too short to hold a prefix names no realm, and is
    /// refused rather than opened under any.
    pub(crate) fn open(&mut self, logical_key: &[u8], envelope: &[u8]) -> Result<Opened, AtRestError> {
        #[cfg(any(test, feature = "fault-hooks-for-test"))]
        let logical_key = if KEYS_PRESENTED_SHORT.with(std::cell::Cell::get) {
            &logical_key[..logical_key.len().min(engram_key::PREFIX_LEN - 1)]
        } else {
            logical_key
        };
        let Some((prefix, _)) = KeyPrefix::decode(logical_key) else {
            sometimes!("store.a sealed value whose key names no realm was refused", true);
            return Err(AtRestError::NoRealm);
        };
        self.open_in(prefix.realm, prefix.namespace, logical_key, envelope)
    }

    /// Whether the envelope at `logical_key` is live — the key it names held
    /// and not destroyed — decided as [`Opener::open`] decides it, refused
    /// where it refuses (a key outside the work's view, a generation the
    /// table never had, a key that cannot be produced), WITHOUT opening the
    /// value: for a walk that reads no value, over a value a keyed integrity
    /// check already authenticated — a block of a segment file a store that
    /// seals wrote, whose MAC covers every byte of it, or the tail (the
    /// owner's decision of 2026-10-17, item 28). The open's own check of the
    /// envelope is what such a walk does without.
    pub(crate) fn live(&mut self, logical_key: &[u8], envelope: &[u8]) -> Result<bool, AtRestError> {
        let Some((prefix, _)) = KeyPrefix::decode(logical_key) else {
            sometimes!("store.a sealed value whose key names no realm was refused", true);
            return Err(AtRestError::NoRealm);
        };
        let held = self.under_key(prefix.realm, prefix.namespace, envelope, |_| ())?;
        Ok(held.is_some())
    }

    /// Open the envelope bound to `binding_key`, a value of `(realm, ns)`,
    /// under that namespace's key at the generation the envelope names
    /// (remediation plan NEW-3), through the key view of the work on this
    /// thread: a key of a coordinate the view does not name is never fetched
    /// (remediation plan NEW-1), and one this opener already holds opens only
    /// for a coordinate the view still names.
    fn open_in(
        &mut self,
        realm: Realm,
        ns: Namespace,
        binding_key: &[u8],
        envelope: &[u8],
    ) -> Result<Opened, AtRestError> {
        let binding = Binding::of(binding_key);
        // Sized once: the plaintext is handed over as the value's own buffer.
        let mut out = Secret::with_capacity(envelope.len());
        let opened = self.under_key(realm, ns, envelope, |dek| {
            engram_crypto::open_into(dek, envelope, binding.bytes(), &mut out)
        })?;
        match opened {
            Some(Ok(())) => {
                let plain = out.into_exposed();
                // A record sealed in chunks is its frame: read whole, it is
                // the record, its directory cut off.
                let plain = if engram_crypto::envelope_is_chunked(envelope) {
                    let Some(record) = unframed(plain) else {
                        sometimes!("store.a value sealed at rest was refused", true);
                        return Err(AtRestError::Refused);
                    };
                    record
                } else {
                    plain
                };
                counted!("store.values opened at rest");
                Ok(Opened::Plain(plain))
            }
            Some(Err(_)) => {
                sometimes!("store.a value sealed at rest was refused", true);
                Err(AtRestError::Refused)
            }
            None => Ok(Opened::Shredded),
        }
    }

    /// Run `f` under the key of `(realm, ns)` at the generation `envelope`
    /// names, fetched as [`Opener::open_in`] fetches it: `None` when the key
    /// is destroyed — the value is shredded — and every other key the ring
    /// cannot produce refused.
    fn under_key<T>(
        &mut self,
        realm: Realm,
        ns: Namespace,
        envelope: &[u8],
        f: impl FnOnce(&Dek) -> T,
    ) -> Result<Option<T>, AtRestError> {
        let Some(epoch) = engram_crypto::envelope_key_epoch(envelope) else {
            return Err(AtRestError::Refused);
        };
        let id = KeyId::in_namespace(realm, ns, epoch);
        let open = f;
        let opened = if self.lend {
            // Work with no view, once its store requires one, is refused
            // before the ring is asked.
            crate::key_view::with_open_key(&self.at.views, &self.at.ring, realm, ns, id, open)?
        } else {
            // Read before a key is fetched: a destruction the count covers is
            // refused by that fetch, and one after it moves the count again.
            let changes = self.at.ring.key_changes();
            let run = &mut self.keys;
            if run.changes != changes {
                run.keys.clear();
                run.changes = changes;
            }
            match run.keys.iter().rposition(|(k, _)| *k == id) {
                Some(at) => {
                    crate::key_view::admit_key(&self.at.views, realm, ns)?;
                    Ok(open(&run.keys[at].1))
                }
                // Work with no view, once its store requires one, is refused
                // before the ring is asked.
                None => crate::key_view::open_key(&self.at.views, &self.at.ring, realm, ns, id)?.map(|dek| {
                    if run.keys.len() == RUN_KEYS {
                        run.keys.remove(0);
                    }
                    let opened = open(&dek);
                    run.keys.push((id, dek));
                    opened
                }),
            }
        };
        match opened {
            Ok(t) => Ok(Some(t)),
            Err(KeyError::Destroyed(_)) => {
                counted!("store.values found shredded");
                sometimes!("store.a value sealed at rest was found shredded", true);
                Ok(None)
            }
            // An envelope naming a generation the table never had is not a
            // shred: nobody destroyed it. It is the envelope that lies.
            Err(KeyError::Unprovisioned(_)) => Err(AtRestError::Refused),
            Err(KeyError::OutsideView(_)) => Err(AtRestError::OutsideView { realm, namespace: ns }),
            Err(e) => Err(from_key_error(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_crypto::{KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};

    fn at_rest() -> Arc<AtRest> {
        let rng = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [3; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        ));
        AtRest::new(ring, Arc::new(|| 1))
    }

    /// A logical key of `(realm, ns)`: its prefix, then `body`.
    fn row(realm: u32, ns: u32, body: &[u8]) -> Vec<u8> {
        let mut k = Vec::new();
        KeyPrefix {
            realm: Realm(realm),
            namespace: Namespace(ns),
            kind: engram_key::Kind::NODE,
            partition: engram_key::Partition(0),
        }
        .encode_into(&mut k);
        k.extend_from_slice(body);
        k
    }

    /// A key the ring could not produce is said once, as the ring said it:
    /// a boot's line for a graph it refused read "the key is unavailable: the
    /// key is unavailable: no custodian named …". And a key no retry produces
    /// — one the key table never held, an operation that does not exist for
    /// the key — is refused as itself, not told as an outage a client
    /// retries, as a column key's is (the realm-key twin of the L-097 fix).
    #[test]
    fn a_key_the_ring_could_not_produce_is_said_once_and_one_no_retry_produces_is_no_outage() {
        let detail = "no custodian named \"bao:acme\" is configured";
        let told = from_key_error(KeyError::Unavailable { detail: detail.into() }).to_string();
        assert_eq!(told.matches("the key is unavailable").count(), 1, "said twice: {told}");
        assert!(told.contains(detail), "{told}");
        let id = KeyId::new(Realm(7), engram_crypto::KeyEpoch(9));
        for e in [
            KeyError::Unprovisioned(id),
            KeyError::Unsupported {
                why: "a realm has used every key generation",
            },
        ] {
            let mapped = from_key_error(e.clone());
            assert!(
                !matches!(mapped, AtRestError::Unavailable(_)),
                "{e:?}, which no retry produces, was told as a key that is unavailable now: {mapped}"
            );
            assert!(mapped.to_string().contains(&e.to_string()), "the refusal does not say what it is: {mapped}");
        }
        assert!(
            matches!(from_key_error(KeyError::Pending(id)), AtRestError::Unavailable(_)),
            "a key fetched at the next start is unavailable now, and retried"
        );
    }

    #[test]
    fn a_value_moved_to_another_row_or_another_realm_does_not_open() {
        let a = at_rest();
        let (row_a, row_b) = (row(1, 1, b"row-a"), row(1, 1, b"row-b"));
        let ct = a.seal(Realm(1), &row_a, b"the value").expect("seal");
        let mut o = a.opener();
        assert!(matches!(o.open(&row_a, &ct), Ok(Opened::Plain(p)) if p == b"the value"));
        assert!(matches!(o.open(&row_b, &ct), Err(AtRestError::Refused)));
        // The same envelope moved to realm 2's row, under realm 2's key.
        let row_a2 = row(2, 1, b"row-a");
        a.seal(Realm(2), &row_a2, b"provision realm 2").expect("seal");
        assert!(matches!(a.opener().open(&row_a2, &ct), Err(AtRestError::Refused)));
    }

    #[test]
    fn one_value_seals_differently_every_time_and_a_shred_opens_as_absent() {
        let a = at_rest();
        let k = row(1, 1, b"k");
        let x = a.seal(Realm(1), &k, b"same").expect("seal");
        let y = a.seal(Realm(1), &k, b"same").expect("seal");
        assert_ne!(x, y, "a nonce was reused");
        a.shred(Realm(1)).expect("shred");
        assert!(matches!(a.opener().open(&k, &x), Ok(Opened::Shredded)));
        assert!(matches!(a.seal(Realm(1), &k, b"again"), Err(AtRestError::Shredded(_))));
    }

    /// A graph's structure MAC (remediation plan NEW-5) is its own: another
    /// namespace of the same realm and another realm MAC the same bytes
    /// differently; a rotation changes nothing, a shred leaves
    /// no MAC to compute, and a view that does not name the graph is refused
    /// before the key is fetched.
    #[test]
    fn a_structure_mac_is_the_graphs_own_survives_a_rotation_and_dies_with_a_shred() {
        use crate::key_view::{KeyView, with_key_view};
        let a = at_rest();
        a.seal(Realm(1), &row(1, 1, b"k"), b"provision").expect("seal");
        a.seal(Realm(2), &row(2, 1, b"k"), b"provision").expect("seal");
        let mac = |r: u32, n: u32| a.structure_mac(Realm(r), Namespace(n)).expect("mac").mac(b"toc", b"the toc");
        let mine = mac(1, 1);
        assert_eq!(mine, mac(1, 1), "deterministic");
        assert_ne!(mine, mac(1, 2), "another namespace of the realm");
        assert_ne!(mine, mac(2, 1), "another realm");
        assert_ne!(
            mine,
            a.structure_mac(Realm(1), Namespace(1)).expect("mac").mac(b"another domain", b"the toc")
        );
        with_key_view(KeyView::statement((Realm(1), Namespace(1)), &[]), || {
            assert!(matches!(
                a.structure_mac(Realm(2), Namespace(1)),
                Err(AtRestError::OutsideView { realm: Realm(2), .. })
            ));
        });
        a.rotate(Realm(1)).expect("rotate");
        assert_eq!(mac(1, 1), mine, "a rotation leaves the MAC as it was");
        a.shred(Realm(1)).expect("shred");
        assert!(matches!(a.structure_mac(Realm(1), Namespace(1)), Err(AtRestError::Shredded(_))));
    }

    /// The cryptographic half of the key view (remediation plan NEW-1): a
    /// value of a realm or namespace the view does not name is refused
    /// before its key is fetched — even a valid envelope on its own row, and
    /// even when the opener already holds that realm's key.
    #[test]
    fn a_value_outside_the_view_is_refused_before_its_key_is_fetched() {
        use crate::key_view::{KeyView, with_key_view};
        let a = at_rest();
        let (mine, theirs, sibling) = (row(1, 1, b"n"), row(2, 1, b"n"), row(1, 2, b"n"));
        let ct_mine = a.seal(Realm(1), &mine, b"mine").expect("seal");
        let ct_theirs = a.seal(Realm(2), &theirs, b"theirs").expect("seal");
        let ct_sibling = a.seal(Realm(1), &sibling, b"a sibling namespace").expect("seal");
        let sidecar = a.seal_sidecar(Realm(2), Namespace(1), b"idx", b"sorted values").expect("seal");
        // A fresh view per case: a refusal fails everything after it under
        // the same view, which is the next test's business.
        let mine_only = || KeyView::statement((Realm(1), Namespace(1)), &[]);
        with_key_view(mine_only(), || {
            let mut o = a.opener();
            assert!(matches!(o.open(&mine, &ct_mine), Ok(Opened::Plain(p)) if p == b"mine"));
            // The opener holds realm 1's key from the first value: it is no
            // licence for realm 1's other namespace.
            assert_eq!(
                o.open(&sibling, &ct_sibling).err(),
                Some(AtRestError::OutsideView { realm: Realm(1), namespace: Namespace(2) })
            );
        });
        with_key_view(mine_only(), || {
            assert_eq!(
                a.opener().open(&theirs, &ct_theirs).err(),
                Some(AtRestError::OutsideView { realm: Realm(2), namespace: Namespace(1) })
            );
        });
        with_key_view(mine_only(), || {
            assert_eq!(
                a.open_sidecar(Realm(2), Namespace(1), b"idx", &sidecar).err(),
                Some(AtRestError::OutsideView { realm: Realm(2), namespace: Namespace(1) }),
                "a sidecar of another realm"
            );
            assert!(
                matches!(a.name_hasher(Realm(2), Namespace(1)), Err(AtRestError::OutsideView { .. })),
                "another realm's namespace key, which keys its schema names"
            );
        });
        // Once a read under the view was refused, nothing more opens under it
        // — not even its own values — and no custodian is asked.
        let failed = mine_only();
        with_key_view(Arc::clone(&failed), || {
            assert!(!crate::key_view::admit_read_at(a.views(), Realm(2), Namespace(1)), "their rows");
            assert!(a.opener().open(&mine, &ct_mine).is_err(), "a failed statement opened another value");
        });
        assert!(failed.is_refused());
        // With no view, and under a view naming it as a source, it opens.
        assert!(matches!(a.opener().open(&theirs, &ct_theirs), Ok(Opened::Plain(p)) if p == b"theirs"));
        with_key_view(KeyView::statement((Realm(1), Namespace(1)), &[(Realm(2), Namespace(1))]), || {
            assert!(matches!(a.opener().open(&theirs, &ct_theirs), Ok(Opened::Plain(p)) if p == b"theirs"));
            assert_eq!(
                a.open_sidecar(Realm(2), Namespace(1), b"idx", &sidecar),
                Ok(Some(b"sorted values".to_vec()))
            );
        });
    }

    /// `DROP NAMESPACE` at the seam (remediation plan NEW-3): the dropped
    /// namespace's values open as shredded and nothing more is sealed in it,
    /// while its sibling of the same realm — the same generation — opens and
    /// seals as before; and the namespace's schema names, keyed by its own
    /// key, hash apart from the sibling's and can no longer be computed.
    #[test]
    fn a_dropped_namespace_opens_nothing_and_its_sibling_opens_as_before() {
        let a = at_rest();
        let (one, two) = (row(1, 1, b"k"), row(1, 2, b"k"));
        let ct_one = a.seal(Realm(1), &one, b"namespace one").expect("seal");
        let ct_two = a.seal(Realm(1), &two, b"namespace two").expect("seal");
        let names = |n: u32| a.name_hasher(Realm(1), Namespace(n)).expect("hasher").hash("lbl", "Person");
        assert_ne!(names(1), names(2), "one name, two namespaces of one realm: the namespace joins the hash");
        let generations = a.ring().resident().len();
        a.drop_namespace(Realm(1), Namespace(2), &[]).expect("drop");
        assert!(a.ring().is_namespace_dropped(Realm(1), Namespace(2)).expect("asks"));
        assert!(
            a.ring().resident().iter().all(|id| id.ns != Some(Namespace(2))),
            "a key of the dropped namespace is still held: {:?}",
            a.ring().resident()
        );
        assert!(a.ring().resident().len() < generations);
        assert!(matches!(a.opener().open(&two, &ct_two), Ok(Opened::Shredded)));
        assert!(matches!(a.seal(Realm(1), &two, b"again"), Err(AtRestError::Shredded(_))));
        assert!(matches!(a.name_hasher(Realm(1), Namespace(2)), Err(AtRestError::Shredded(_))));
        assert!(matches!(a.opener().open(&one, &ct_one), Ok(Opened::Plain(p)) if p == b"namespace one"));
        a.seal(Realm(1), &one, b"still writing").expect("the sibling still seals");
        assert!(!a.ring().is_shredded(Realm(1)).expect("asks"), "the realm is not shredded");
        // A rotation moves the sibling on and keeps the dropped one dropped.
        a.rotate(Realm(1)).expect("rotate");
        let ct_after = a.seal(Realm(1), &one, b"after the rotation").expect("seal");
        assert!(matches!(a.opener().open(&one, &ct_after), Ok(Opened::Plain(p)) if p == b"after the rotation"));
        assert!(matches!(a.opener().open(&one, &ct_one), Ok(Opened::Plain(p)) if p == b"namespace one"));
        assert!(matches!(a.seal(Realm(1), &two, b"again"), Err(AtRestError::Shredded(_))));
    }

    // ── a wide record sealed in chunks (ledger L-2338) ───────────────────

    fn tagged_str(s: &[u8]) -> Vec<u8> {
        let mut out = vec![0x05];
        out.extend_from_slice(&(s.len() as u32).to_le_bytes());
        out.extend_from_slice(s);
        out
    }

    /// Thirty properties, ids 0 to 29: three of 40 KB (3, 13, 23), the rest
    /// a few bytes — a bramble's shape, state blobs among scalars.
    fn wide_record() -> Vec<u8> {
        let mut r = crate::record::Record::new();
        for id in 0..30u32 {
            let v = if id % 10 == 3 {
                vec![b'a' + id as u8; 40_000]
            } else {
                format!("value {id}").into_bytes()
            };
            r.set(crate::record::PropertyId(id), tagged_str(&v));
        }
        r.encode()
    }

    fn decoded(record: &[u8], want: &[u32]) -> Vec<(u32, Vec<u8>)> {
        crate::record::Record::decode_projected(record, want)
            .expect("a record")
            .iter()
            .map(|(id, v)| (id.0, v.to_vec()))
            .collect()
    }

    /// A wide record sealed in chunks opens whole as the record, and by the
    /// properties asked as exactly what the record's projected decode holds
    /// for them; a property past a wide one opens chunk 0 and a chunk or two,
    /// not the record's every chunk.
    #[test]
    fn a_wide_record_sealed_in_chunks_opens_whole_and_by_the_properties_asked() {
        let a = at_rest();
        a.set_seal_wide_records_in_chunks(true);
        let key = row(1, 1, b"n1");
        let rec = wide_record();
        let ct = a.seal_stored(Realm(1), &key, &rec).expect("seal");
        assert!(engram_crypto::envelope_is_chunked(&ct));
        assert_eq!(a.open_value(&key, &ct).expect("open").expect("live"), rec);
        assert!(matches!(a.opener().open(&key, &ct), Ok(Opened::Plain(p)) if p == rec), "a run's opener reads it whole");
        for want in [vec![], vec![0], vec![4], vec![3, 13, 23], vec![29, 99], (0..30).collect::<Vec<u32>>()] {
            let got = a.open_projected(&key, &ct, &want).expect("open").expect("live");
            assert_eq!(got, decoded(&rec, &want), "the properties {want:?}");
        }
        let all = engram_crypto::Chunked::of(&ct).expect("chunked").chunks();
        let (_, c) = engram_observe::with_counters(|| a.open_projected(&key, &ct, &[4]));
        let opened = c.get("crypto.chunks opened").copied().unwrap_or(0);
        assert!(all > 10 && (1..=3).contains(&opened), "{opened} of {all} chunks opened for one small property");
    }

    /// Chunks only where asked, and only for a wide record: off by default,
    /// one envelope for a narrow record and for a wide value that is no
    /// record.
    #[test]
    fn a_value_is_sealed_in_chunks_only_when_asked_wide_and_a_record() {
        let a = at_rest();
        let key = row(1, 1, b"n1");
        let rec = wide_record();
        let chunked = |v: &[u8]| engram_crypto::envelope_is_chunked(&a.seal_stored(Realm(1), &key, v).expect("seal"));
        assert!(!chunked(&rec), "sealed in chunks while switched off");
        a.set_seal_wide_records_in_chunks(true);
        assert!(chunked(&rec));
        let mut narrow = crate::record::Record::new();
        narrow.set(crate::record::PropertyId(1), tagged_str(b"one"));
        assert!(!chunked(&narrow.encode()), "a narrow record sealed in chunks");
        assert!(!chunked(&vec![7u8; 40_000]), "a wide value that is no record sealed in chunks");
        let ct = a.seal_stored(Realm(1), &key, &vec![7u8; 40_000]).expect("seal");
        assert_eq!(a.open_value(&key, &ct).expect("open").expect("live"), vec![7u8; 40_000]);
    }

    /// A frame whose directory does not describe it refuses a whole read and
    /// a projected one alike: its length past the frame, a value past the
    /// record, ids out of order (security session's review of L-2338).
    #[test]
    fn a_frame_whose_directory_does_not_describe_it_is_refused_whole_and_projected() {
        let a = at_rest();
        let key = row(1, 1, b"n1");
        let rec = wide_record();
        let good = framed_with_directory(&rec).expect("a record frames");
        let seal_frame = |f: &[u8]| {
            let mut out = Vec::new();
            a.seal_bound_into(Realm(1), Namespace(1), Binding::of(&key).bytes(), f, true, &mut out)
                .expect("seal");
            out
        };
        assert_eq!(a.open_value(&key, &seal_frame(&good)).expect("open").expect("live"), rec, "the premise");
        // Entry 0 is `id ‖ at ‖ len` at bytes 8 to 20 of the frame.
        let mut past_the_frame = good.clone();
        past_the_frame[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut past_the_record = good.clone();
        past_the_record[16..20].copy_from_slice(&(rec.len() as u32).to_le_bytes());
        let mut out_of_order = good.clone();
        out_of_order[8..12].copy_from_slice(&5u32.to_le_bytes());
        for (what, frame) in [
            ("the directory's length past the frame", past_the_frame),
            ("a value past the record", past_the_record),
            ("ids out of order", out_of_order),
        ] {
            let ct = seal_frame(&frame);
            assert_eq!(a.open_value(&key, &ct).err(), Some(AtRestError::Refused), "{what}: whole");
            assert_eq!(a.open_projected(&key, &ct, &[4]).err(), Some(AtRestError::Refused), "{what}: projected");
        }
    }

    /// Chunk 0 is opened before the directory it begins is believed: chunk 0
    /// tampered with refuses a read of a property only a later chunk holds.
    #[test]
    fn a_tampered_chunk_zero_refuses_a_read_of_a_later_chunks_property() {
        let a = at_rest();
        a.set_seal_wide_records_in_chunks(true);
        let key = row(1, 1, b"n1");
        let rec = wide_record();
        let ct = a.seal_stored(Realm(1), &key, &rec).expect("seal");
        let c = engram_crypto::Chunked::of(&ct).expect("chunked");
        let header = ct.len() - (c.total_len() as usize + 16 * c.chunks() as usize);
        let mut tampered = ct.clone();
        tampered[header + 5] ^= 1;
        assert_eq!(a.open_projected(&key, &ct, &[23]).expect("open").expect("live"), decoded(&rec, &[23]));
        assert_eq!(a.open_projected(&key, &tampered, &[23]).err(), Some(AtRestError::Refused));
        assert_eq!(a.open_value(&key, &tampered).err(), Some(AtRestError::Refused));
    }

    /// A dropped namespace's record sealed in chunks no longer exists, read
    /// whole or projected, as one in one envelope.
    #[test]
    fn a_dropped_namespaces_record_sealed_in_chunks_opens_neither_whole_nor_projected() {
        let a = at_rest();
        a.set_seal_wide_records_in_chunks(true);
        let (one, two) = (row(1, 1, b"n1"), row(1, 2, b"n1"));
        let rec = wide_record();
        let (ct_one, ct_two) = (
            a.seal_stored(Realm(1), &one, &rec).expect("seal"),
            a.seal_stored(Realm(1), &two, &rec).expect("seal"),
        );
        assert!(engram_crypto::envelope_is_chunked(&ct_two));
        a.drop_namespace(Realm(1), Namespace(2), &[]).expect("drop");
        assert_eq!(a.open_value(&two, &ct_two), Ok(None));
        assert_eq!(a.open_projected(&two, &ct_two, &[4]), Ok(None));
        assert!(matches!(a.opener().open(&two, &ct_two), Ok(Opened::Shredded)));
        assert_eq!(a.open_projected(&one, &ct_one, &[4]).expect("open").expect("live"), decoded(&rec, &[4]));
    }

    #[test]
    fn a_key_too_short_to_name_a_realm_is_refused_not_opened_as_realm_zero() {
        let a = at_rest();
        // Not sealed: a key that names no realm names no namespace, and so no
        // key to seal under (remediation plan NEW-3).
        assert_eq!(a.seal(Realm(0), b"short", b"a value").err(), Some(AtRestError::NoRealm));
        // Nor opened: an envelope of realm 0's, presented at a key too short
        // to name any realm.
        let ct = a.seal(Realm(0), &row(0, 1, b"short"), b"a value").expect("seal");
        assert_eq!(a.opener().open(b"short", &ct).err(), Some(AtRestError::NoRealm));
        assert_eq!(realm_of(b"short"), None);
    }

    /// A key too short to name a realm is refused as what it is, by name,
    /// and not as an envelope that did not open under its key: a replay's
    /// error and a log line say which refusal it was (ledger L-1528), and a
    /// value refused at such a key is told apart from one tried under realm
    /// 0's key and refused there.
    #[test]
    fn a_key_that_names_no_realm_is_refused_by_that_name_not_as_an_envelope_that_did_not_open() {
        let a = at_rest();
        let key = row(0, 1, b"short");
        let ct = a.seal(Realm(0), &key, b"a value").expect("seal");
        let mut tampered = ct.clone();
        *tampered.last_mut().expect("an envelope") ^= 1;
        let unopened = a.opener().open(&key, &tampered).err().expect("a tampered envelope is refused");
        for (what, refused) in [
            ("an open", a.opener().open(b"short", &ct).err()),
            ("a look at whether it is live", a.opener().live(b"short", &ct).err()),
            ("a seal", a.seal(Realm(0), b"short", b"a value").err()),
        ] {
            let refused = refused.unwrap_or_else(|| panic!("{what} at a key that names no realm was not refused"));
            assert_ne!(
                refused, unopened,
                "{what} at a key that names no realm was refused as an envelope that did not open: {refused}"
            );
            assert!(refused.to_string().contains("names no realm"), "{what}: {refused}");
        }
    }
}
