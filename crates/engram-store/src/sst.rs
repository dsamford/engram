//! The on-disk segment format — Track B (`paged` storage), milestone M0.
//!
//! A sealed [`Segment`] is immutable, so it can be
//! written to disk once and read back forever. This module is that format: a
//! RocksDB-`BlockBasedTable`-shaped layout of **sorted `(key, version-chain)`
//! data blocks**, a **sparse per-block index** (first key → offset), and a
//! **fixed footer**, with a **per-block BLAKE3 trailer** extending the commit
//! log's hash-chain integrity story down to the block — the exact unit M1's
//! block cache will fetch and verify.
//!
//! # Row form on disk, blocks rebuilt in memory
//!
//! The in-memory columnar [`ColumnBlock`](crate::columnar) layout is an
//! orthogonal, *rebuildable* read optimisation (compaction re-derives it from
//! chains; columnar.rs deliberately does not freeze its bytes). So this format
//! serialises the segment's **dissolved row form** — every block row written
//! as its canonical record bytes via
//! [`Segment::cloned_entries`](crate::segment::Segment) — which build time
//! already verified equals the original bytes. A segment written and read back
//! answers `get_at`/`range` identically; only the in-memory row/column split,
//! which compaction rebuilds, differs. That is the M0 gate: **seal → disk →
//! reopen is result-byte-identical**, `resident` untouched.
//!
//! # Integrity, and how corruption surfaces
//!
//! Every part of a file a reader acts on is hashed, through one rule
//! (`Digest`) the writer and the reader share: each data block (bound to the
//! segment's sequence and the block's offset, so a block moved to another
//! place or another file does not verify), the sparse index region that
//! locates the blocks — first keys, offsets, lengths and the maximum key —
//! and the footer that locates the index and carries the index's hash. A
//! flipped byte fails verification at the exact block that reads it, or at
//! open for the footer and index — never a silent wrong answer. This is the
//! disk end of the same hash discipline the log keeps in memory.
//!
//! In a store that seals at rest every one of those hashes is **keyed** —
//! BLAKE3 under the store's integrity key, derived from the system realm's
//! stable key (remediation plan NEW-4) — and the footer says so. A writer
//! without the key can recompute an unkeyed hash, so in such a store an
//! unkeyed hash would authenticate nothing: a block, index or footer it
//! re-hashed is refused, and so is a whole file written without the key, by
//! name. A store that does not seal writes and checks the same hashes
//! unkeyed: they catch damage, which is all a store holding no key can ask
//! of them. Format 4 and older files hashed blocks and the footer only, and
//! are read under that rule by a store that does not seal.

use std::collections::BTreeMap;

use crate::segment::Segment;
use crate::{LogicalKey, Version};

/// Format identifier in the footer. Bump on any incompatible layout change.
const MAGIC: [u8; 8] = *b"ENGRSEG1";
/// Current on-disk format version.
///
/// v2 added `max_commit_ts`. v3 adds `tombstones` + `versions`, so a delete-
/// aware compaction trigger can read a PAGED segment's tombstone density
/// without opening it — the resident half of that trigger had to under-report
/// until this existed.
///
/// **v3 is ADDITIVE and v2 files are still read.** The two fields are appended
/// before `format_version`, and version/magic sit at fixed offsets from the
/// END, so a reader identifies the version before it decides how much footer to
/// parse. Existing paged stores keep serving and existing measurement baselines
/// stay re-runnable — which is the whole reason for doing it this way rather
/// than rewriting the layout.
///
/// v5 hashes the sparse-index region and carries that hash in the footer,
/// binds each block's hash to the segment's sequence and the block's offset,
/// and says in the footer whether the hashes are keyed (remediation plan
/// NEW-4). The footer grows by the index hash and the flags.
pub(crate) const FORMAT_VERSION: u32 = 5;
/// v2 footer: index_offset(8) + index_len(8) + seq(8) + entry_count(8) +
/// max_commit_ts(8) + format_version(4) + magic(8) + BLAKE3(32).
pub(crate) const FOOTER_LEN_V2: usize = 8 + 8 + 8 + 8 + 8 + 4 + 8 + 32;
/// v3 footer: v2 plus tombstones(8) + versions(8).
pub(crate) const FOOTER_LEN_V3: usize = FOOTER_LEN_V2 + 8 + 8;
/// v4 footer: BYTE-IDENTICAL to v3. v4 adds the segment's MAXIMUM key to the
/// tail of the sparse-index region, which a reader already fetches in one
/// `pread` — so the upper bound costs no extra read and no footer field. The
/// version alone says whether those bytes are there.
pub(crate) const FOOTER_LEN_V4: usize = FOOTER_LEN_V3;
/// v5 footer: v4's fields, then the index region's hash (32) and the flags
/// (4) before `format_version`.
pub(crate) const FOOTER_LEN_V5: usize = FOOTER_LEN_V4 + 32 + 4;
/// What a `paged` open `pread`s from the file's tail — the LARGEST footer any
/// supported version uses, so one bounded read covers every version (a file
/// shorter than that is read whole).
pub(crate) const FOOTER_LEN: usize = FOOTER_LEN_V5;
/// Bytes from the END of the footer at which `format_version` starts:
/// magic(8) + BLAKE3(32) follow it. Version-independent BY CONSTRUCTION, which
/// is what lets a reader identify the version before parsing the rest.
const VERSION_FROM_END: usize = 4 + 8 + 32;
/// The bytes of a v2 footer the hash covers.
const FOOTER_HASHED_V2: usize = FOOTER_LEN_V2 - 32;
/// The bytes of a v3 footer the hash covers.
const FOOTER_HASHED_V3: usize = FOOTER_LEN_V3 - 32;
/// The bytes of a v4 footer the hash covers — v3's, since the layout is the
/// same; only the index region grew.
const FOOTER_HASHED_V4: usize = FOOTER_LEN_V4 - 32;
/// The bytes of a v5 footer the hash covers: every field, the index region's
/// hash and the flags among them.
const FOOTER_HASHED_V5: usize = FOOTER_LEN_V5 - 32;
/// The current version's hashed span.
const FOOTER_HASHED: usize = FOOTER_HASHED_V5;
/// The v5 footer flag: every hash in the file is keyed by the store's
/// integrity key.
const FLAG_KEYED: u32 = 1;
/// The v5 footer flag: the footer's newest commit covers every commit a
/// compaction's merge was given, the versions it purged included
/// ([`SegmentWriter::covers_to`]), not only the newest version the file
/// keeps: a paged full compaction's `-full` output, and a resident
/// compaction's output once it is spilled (ledger L-1949). A full
/// compaction's output an earlier build of this release wrote lacks it,
/// under the same format and name, and an open cannot otherwise tell that
/// file's footer from this one's (ledger L-1948). A reader before this bit
/// tests [`FLAG_KEYED`] alone, so it reads such a file as before.
const FLAG_COVERS_ITS_MERGE: u32 = 2;
/// A data block is closed once its payload reaches this many bytes. A block is
/// the cache/read/verify unit; 16 KiB is the design's mid tier (4 KiB is the
/// point-lookup sweet spot, 64 KiB the cold-scan tier — tuned later, per M1).
const TARGET_BLOCK_BYTES: usize = 16 * 1024;
/// The 32-byte BLAKE3 trailer that follows every data block's payload.
pub(crate) const HASH_LEN: usize = 32;
/// The fewest bytes one version of a chain takes in a block: its commit
/// timestamp and its flags. What bounds the room a count read from a block
/// may reserve.
const MIN_VERSION_LEN: usize = 8 + 1;
/// The fewest bytes one block handle takes in the sparse index: a key length,
/// then the block's offset and length.
const MIN_HANDLE_LEN: usize = 1 + 8 + 8;

/// Why reading an on-disk segment failed. Every variant is a HARD error at the
/// point of use — an unreadable segment is never a silently empty one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SstError {
    /// The buffer is shorter than the fixed footer, or a declared region runs
    /// past the end of the buffer.
    Truncated {
        /// What the reader was trying to read when it ran out of bytes.
        what: &'static str,
    },
    /// The footer magic does not match — not an Engram segment, or a newer
    /// incompatible format.
    BadMagic,
    /// The footer declares a `format_version` this build does not understand.
    UnsupportedVersion(u32),
    /// A BLAKE3 check failed: the named region's bytes do not match the stored
    /// hash. The block offset (or `u64::MAX` for the footer) locates it.
    HashMismatch {
        /// Byte offset of the corrupt block's payload, or `u64::MAX` for the
        /// footer.
        at: u64,
    },
    /// A varint or structural field was malformed (e.g. a length that cannot
    /// be represented, or trailing/short block bytes).
    Corrupt {
        /// A short description of the structural fault.
        why: &'static str,
    },
    /// A value in the block is sealed at rest and did not open: its key is
    /// unavailable, or the envelope did not authenticate — tampered, or moved
    /// from another row. A destroyed key is not this: a shredded value
    /// decodes as absent.
    AtRest(crate::AtRestError),
    /// The file's hashes are keyed by a store's integrity key, and this
    /// reader holds none: a file a store that seals at rest wrote, which only
    /// its keys verify (remediation plan NEW-4).
    Keyed,
    /// The file was written without a key — its hashes are unkeyed, or it
    /// predates keyed hashes — and the store reading it seals at rest. Anyone
    /// can compute an unkeyed hash, so such a store adopts no file a writer
    /// without its keys could have written.
    Unkeyed,
    /// A version in a sealed store's file holds a value in the clear: the
    /// store writes every value with something in it sealed, so this one was
    /// written by someone without its keys (remediation plan M20). The block
    /// offset locates it.
    InTheClear {
        /// Byte offset of the block holding it.
        at: u64,
    },
    /// The store let go of its segment files at its owner's close
    /// ([`crate::Store::let_go_of_files`]): a block not cached is read from
    /// no file after it.
    Closed,
}

impl std::fmt::Display for SstError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SstError::Truncated { what } => write!(f, "truncated: the {what} runs past the end of the file"),
            SstError::BadMagic => f.write_str("not an engram segment (bad magic)"),
            SstError::UnsupportedVersion(v) => write!(f, "segment format version {v} is not one this build reads"),
            SstError::HashMismatch { at: u64::MAX } => f.write_str("the footer does not match its hash"),
            SstError::HashMismatch { at } => write!(f, "the bytes at offset {at} do not match their hash"),
            SstError::Corrupt { why } => write!(f, "corrupt: {why}"),
            SstError::AtRest(e) => write!(f, "{e}"),
            SstError::Keyed => f.write_str(
                "the file was written by a store sealed at rest: its hashes are keyed by that \
                 store's integrity key, and this store holds no keys to check them — it opens \
                 only with them",
            ),
            SstError::Unkeyed => f.write_str(
                "the file was written without a key, and this store seals at rest: a writer \
                 without its keys could have written it, so it is refused",
            ),
            SstError::Closed => f.write_str(
                "the store was closed and let go of its segment files: nothing is read from them after its close",
            ),
            SstError::InTheClear { at } => write!(
                f,
                "the block at offset {at} holds a value in the clear, which a store that seals at \
                 rest never writes: refused"
            ),
        }
    }
}

impl std::error::Error for SstError {}

// ── the hashes: one rule for the writer and the reader ─────────────────────

/// The domain each part of a v5 file is hashed under, so a block's hash can
/// never be passed off as an index's or a footer's.
const BLOCK_DOMAIN: &[u8] = b"engram-segment-block-v5\0";
const INDEX_DOMAIN: &[u8] = b"engram-segment-index-v5\0";
const FOOTER_DOMAIN: &[u8] = b"engram-segment-footer-v5\0";

/// How a segment file's hashes are computed — the ONE rule a writer hashes
/// by and a reader verifies by, so the two cannot drift, and a store that
/// seals can never verify a file with a hash anyone could recompute.
#[derive(Clone)]
pub(crate) enum Digest {
    /// Format 4 and older: BLAKE3 of a block's bytes and of the footer's
    /// fields; no index hash. Read only, and only by a store that adopts
    /// files written without a key.
    Legacy,
    /// Format 5, unkeyed: a store that does not seal.
    Plain,
    /// Format 5, keyed by the store's integrity key: a store that seals.
    Keyed(std::sync::Arc<engram_crypto::IntegrityKey>),
}

impl Digest {
    fn hasher(&self) -> blake3::Hasher {
        match self {
            Digest::Keyed(k) => k.hasher(),
            Digest::Legacy | Digest::Plain => blake3::Hasher::new(),
        }
    }

    /// Whether the file's hashes are keyed.
    pub(crate) fn is_keyed(&self) -> bool {
        matches!(self, Digest::Keyed(_))
    }

    /// A data block's hash: its bytes, bound to the segment and its place.
    pub(crate) fn block(&self, seq: u64, offset: u64, payload: &[u8]) -> [u8; 32] {
        if let Digest::Legacy = self {
            return *blake3::hash(payload).as_bytes();
        }
        let mut h = self.hasher();
        h.update(BLOCK_DOMAIN);
        h.update(&seq.to_le_bytes());
        h.update(&offset.to_le_bytes());
        h.update(payload);
        *h.finalize().as_bytes()
    }

    /// The sparse index region's hash, carried in the footer. `None` for a
    /// legacy file, which hashed no index.
    pub(crate) fn index(&self, seq: u64, region: &[u8]) -> Option<[u8; 32]> {
        if let Digest::Legacy = self {
            return None;
        }
        let mut h = self.hasher();
        h.update(INDEX_DOMAIN);
        h.update(&seq.to_le_bytes());
        h.update(region);
        Some(*h.finalize().as_bytes())
    }

    /// The footer's hash, over its fields.
    pub(crate) fn footer(&self, fields: &[u8]) -> [u8; 32] {
        if let Digest::Legacy = self {
            return *blake3::hash(fields).as_bytes();
        }
        let mut h = self.hasher();
        h.update(FOOTER_DOMAIN);
        h.update(fields);
        *h.finalize().as_bytes()
    }
}

/// Whether the hash a file carries, `stored`, is the one its bytes compute —
/// compared in constant time. Under [`Digest::Keyed`] it is a MAC under the
/// store's integrity key, secret from a writer without it; and a block that
/// fails its check is never cached, so such a writer could re-read a planted
/// block as often as they liked and learn the MAC from how long a comparison
/// that stopped at the first wrong byte took. `blake3::Hash` compares in
/// constant time.
fn hash_matches(computed: [u8; 32], stored: &[u8]) -> bool {
    blake3::Hash::from(computed) == *stored
}

/// What a reader of segment files holds, and which files it takes: the
/// store's integrity key when it seals at rest, and whether it adopts files
/// written without one.
#[derive(Clone)]
pub(crate) struct Trust {
    key: Option<std::sync::Arc<engram_crypto::IntegrityKey>>,
    unkeyed: bool,
}

impl Trust {
    /// The trust of a store with `at_rest`: none needed without keys; the
    /// integrity key, and no unkeyed file, with them — except at the boot
    /// that opts a directory in, which adopts what it holds
    /// ([`crate::AtRest::set_opting_in`]).
    pub(crate) fn of(at_rest: Option<&crate::AtRest>) -> Result<Trust, crate::AtRestError> {
        Ok(match at_rest {
            None => Trust { key: None, unkeyed: true },
            Some(ar) => Trust {
                key: Some(ar.integrity()?),
                unkeyed: ar.opting_in(),
            },
        })
    }
}

/// How a reader checks one segment's blocks: the rule its footer named, and
/// whether a version in the clear is admitted — in a store that does not
/// seal, and in a file adopted at an opt-in, which predates the seal.
#[derive(Clone)]
pub(crate) struct BlockCheck {
    seq: u64,
    digest: Digest,
    clear: bool,
    /// The newest commit timestamp the footer names: no version is newer.
    newest: u64,
}

impl BlockCheck {
    /// Whether the file's hashes are keyed.
    pub(crate) fn is_keyed(&self) -> bool {
        self.digest.is_keyed()
    }
}

// ── unsigned LEB128 varint ──────────────────────────────────────────────────

fn put_uvarint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

/// Read a varint at `*pos`, advancing it. Fails on truncation or a value that
/// would need more than 10 bytes (an overlong / malformed encoding).
fn get_uvarint(buf: &[u8], pos: &mut usize) -> Result<u64, SstError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        let byte = *buf
            .get(*pos)
            .ok_or(SstError::Truncated { what: "varint" })?;
        *pos += 1;
        if shift >= 64 {
            return Err(SstError::Corrupt {
                why: "overlong varint",
            });
        }
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

/// Read exactly `n` bytes at `*pos`, advancing it.
fn take<'a>(
    buf: &'a [u8],
    pos: &mut usize,
    n: usize,
    what: &'static str,
) -> Result<&'a [u8], SstError> {
    let end = pos.checked_add(n).ok_or(SstError::Corrupt {
        why: "length overflow",
    })?;
    let slice = buf.get(*pos..end).ok_or(SstError::Truncated { what })?;
    *pos = end;
    Ok(slice)
}

fn read_u64(buf: &[u8], pos: &mut usize, what: &'static str) -> Result<u64, SstError> {
    let b = take(buf, pos, 8, what)?;
    Ok(u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

fn read_u32(buf: &[u8], pos: &mut usize, what: &'static str) -> Result<u32, SstError> {
    let b = take(buf, pos, 4, what)?;
    Ok(u32::from_le_bytes(b.try_into().expect("4 bytes")))
}

// ── entry (one key's version chain) encode/decode ───────────────────────────

/// The realm a logical key belongs to: its first four bytes. A key too short
/// to hold a prefix names no realm, and its value is refused, by that name,
/// rather than sealed under realm 0's key.
fn realm_of(key: &[u8]) -> Result<engram_key::Realm, crate::AtRestError> {
    crate::at_rest::realm_of(key).ok_or(crate::AtRestError::NoRealm)
}

/// Encode one key's chain. With `seal`, every plaintext value with something
/// in it is sealed at rest as it is written — whatever the version says about
/// itself, so no path to disk can carry a plaintext value past this encoder.
/// A value its caller sealed is written as it is, and so is one still sealed
/// at rest (a keyless store's), and one whose key cannot be had now — its
/// tenant's key manager down — which a later compaction seals again (L-1530):
/// refused, it failed every tenant's spill or compaction until that key
/// manager answered. A value whose realm was shredded is written as absent:
/// there is no key left to seal it under, and it no longer exists.
fn encode_entry(
    out: &mut Vec<u8>,
    key: &LogicalKey,
    versions: &[Version],
    seal: Option<&crate::AtRest>,
    opened: &mut crate::at_rest::RunKeys,
) -> Result<(), crate::AtRestError> {
    put_uvarint(out, key.len() as u64);
    out.extend_from_slice(key);
    put_uvarint(out, versions.len() as u64);
    for v in versions {
        out.extend_from_slice(&v.commit_ts.to_le_bytes());
        // flags: bit0 = has value (else tombstone), bit1 = sealed by its
        // caller, bit2 = sealed at rest.
        let mut flags = 0u8;
        let sealed_here = match (&v.value, seal) {
            // Still sealed as it came off disk — a paged block being
            // compacted: opened and sealed again, under the realm's CURRENT
            // key, which is how a rotation reaches old values.
            // A wide record is sealed in chunks again, or in one envelope
            // again, as `seal_stored` is set now (ledger L-2338).
            (Some(ct), Some(ar)) if v.at_rest => match ar.open_value_in(opened, key, ct) {
                Ok(Some(p)) => match ar.seal_stored(realm_of(key)?, key, &p) {
                    Ok(ct) => Some(Some(ct)),
                    Err(crate::AtRestError::Shredded(_)) => Some(None),
                    Err(e) => return Err(e),
                },
                Ok(None) => {
                    engram_observe::counted!("store.shredded values dropped as a segment was written");
                    Some(None)
                }
                Err(crate::AtRestError::Unavailable(_)) => {
                    engram_observe::counted!("store.values written sealed as they were: their key could not be had");
                    None
                }
                Err(e) => return Err(e),
            },
            (Some(val), Some(ar)) if !v.sealed && !v.at_rest && !val.is_empty() => {
                match ar.seal_stored(realm_of(key)?, key, val) {
                    Ok(ct) => Some(Some(ct)),
                    Err(crate::AtRestError::Shredded(_)) => {
                        engram_observe::counted!("store.shredded values dropped as a segment was written");
                        Some(None)
                    }
                    Err(e) => return Err(e),
                }
            }
            _ => None,
        };
        let value: Option<&[u8]> = match &sealed_here {
            Some(ct) => ct.as_deref(),
            None => v.value.as_deref(),
        };
        if value.is_some() {
            flags |= 0b001;
        }
        if v.sealed {
            flags |= 0b010;
        }
        if v.at_rest || matches!(sealed_here, Some(Some(_))) {
            flags |= 0b100;
        }
        out.push(flags);
        if let Some(val) = value {
            put_uvarint(out, val.len() as u64);
            out.extend_from_slice(val);
        }
    }
    Ok(())
}

/// Decode one key's chain. A value sealed at rest is opened with `open`, and
/// comes back plaintext; a shredded one comes back absent. Without keys it is
/// kept sealed, and any read of it is refused.
///
/// `refuse_clear_at` is `Some(block offset)` for a file a store that seals
/// wrote: a version holding a value in the clear is then refused — unless its
/// KIND's writer seals it ([`engram_key::Kind::at_rest_class`]), or it is the
/// empty value of a structural row, which holds nothing to seal and which the
/// block's keyed hash authenticates (remediation plan M20).
fn decode_entry(
    buf: &[u8],
    pos: &mut usize,
    mut open: Option<&mut crate::at_rest::Opener<'_>>,
    refuse_clear_at: Option<u64>,
) -> Result<(LogicalKey, Vec<Version>), SstError> {
    let klen = get_uvarint(buf, pos)? as usize;
    let key = take(buf, pos, klen, "entry key")?.to_vec();
    let nver = get_uvarint(buf, pos)? as usize;
    // A count read from the file is not the size of an allocation: each
    // version takes at least its timestamp and its flags, so the block holds
    // no more than that, and a count past them runs out of bytes below.
    let mut versions = Vec::with_capacity(nver.min((buf.len() - *pos) / MIN_VERSION_LEN));
    for _ in 0..nver {
        let commit_ts = read_u64(buf, pos, "version ts")?;
        let flags = *take(buf, pos, 1, "version flags")?.first().expect("1 byte");
        let raw = if flags & 0b001 != 0 {
            let vlen = get_uvarint(buf, pos)? as usize;
            Some(take(buf, pos, vlen, "version value")?)
        } else {
            None
        };
        let sealed = flags & 0b010 != 0;
        let mut at_rest = flags & 0b100 != 0;
        if let Some(at) = refuse_clear_at {
            if !at_rest && raw.is_some_and(|v| !v.is_empty()) && !crate::at_rest::sealed_by_its_writer(&key) {
                engram_observe::counted!("store.values in the clear refused in a sealed segment");
                return Err(SstError::InTheClear { at });
            }
        }
        let value: Option<std::sync::Arc<[u8]>> = match (raw, at_rest, open.as_deref_mut()) {
            (Some(ct), true, Some(o)) => {
                at_rest = false;
                match o.open(&key, ct).map_err(SstError::AtRest)? {
                    crate::at_rest::Opened::Plain(p) => Some(p.into()),
                    crate::at_rest::Opened::Shredded => None,
                }
            }
            (raw, _, _) => raw.map(std::sync::Arc::from),
        };
        versions.push(Version {
            commit_ts,
            value,
            sealed,
            at_rest,
        });
    }
    Ok((key, versions))
}

// ── write ───────────────────────────────────────────────────────────────────

/// Builds a segment file INCREMENTALLY from keys fed in ascending order.
///
/// Why it exists: `write_segment` takes a `&Segment`, so producing a MERGED
/// segment file meant materialising the whole merge in RAM first. That is the
/// one allocation a bigger-than-RAM store cannot make, and it is why compaction
/// was never called on the paged path at all — leaving tombstones there
/// unreclaimable for the life of the process, however dense they became.
///
/// `write_segment` below is this writer plus a loop, deliberately: the
/// streaming compactor and the whole-segment writer then cannot drift into
/// producing different bytes, because there is only one implementation.
pub(crate) struct SegmentWriter {
    /// Seals values at rest as they are written, when the store does.
    seal: Option<std::sync::Arc<crate::AtRest>>,
    /// The keys a value still sealed as it came off disk was opened under,
    /// carried from entry to entry: a compaction asks the key ring once per
    /// key it meets (remediation plan V5).
    opened: crate::at_rest::RunKeys,
    /// The segment's sequence: every block's hash is bound to it.
    seq: u64,
    /// How the file is hashed — keyed by the store's integrity key when the
    /// store seals at rest.
    digest: Digest,
    /// Bytes not yet handed to the sink — ALL of them when there is no sink
    /// (the whole-segment form [`write_segment`] returns).
    out: Vec<u8>,
    /// Where a STREAMED segment's bytes go ([`SegmentWriter::to_file_synced`]).
    sink: Option<FileSink>,
    /// `(first_key, payload_offset, payload_len)` per closed data block.
    index: Vec<(LogicalKey, u64, u64)>,
    block: Vec<u8>,
    block_first: Option<LogicalKey>,
    /// The length of a block past what a reader takes, once one was
    /// (ledger L-2402): it and every block after it are dropped, and the
    /// writer's finish fails by name.
    refused: Option<u64>,
    entries: u64,
    max_commit_ts: u64,
    /// Whether `max_commit_ts` is the newest commit a compaction's merge was
    /// given ([`SegmentWriter::covers_to`]), which the footer then says
    /// ([`FLAG_COVERS_ITS_MERGE`]).
    covers_its_merge: bool,
    tombstones: u64,
    versions: u64,
    /// Guards the ascending-key contract. Feeding keys out of order produces a
    /// file whose sparse index LIES, and every read through it is then wrong in
    /// a way no hash check can catch — the block hashes are all correct.
    last_key: Option<LogicalKey>,
    /// The greatest key pushed — the segment's upper bound, written at the tail
    /// of the index region so a reader can refuse a key ABOVE this file.
    ///
    /// The MAXIMUM, not the last: ascending order is a `debug_assert` only, so
    /// in a release build a writer that broke the contract would otherwise
    /// stamp a bound BELOW keys the file really holds, and the reader would
    /// prune a key that is present — a wrong answer, where today's cost is
    /// only a wasted block read.
    max_key: Option<LogicalKey>,
    /// The key filter this segment carries ([`crate::key_filter`], ledger
    /// L-2181): every key pushed, by its stored bytes, when the writer was
    /// told how many to expect ([`SegmentWriter::with_key_filter`]) and that
    /// was within the cap. Built here, from this segment's own keys, and so
    /// fresh in every segment a compaction writes.
    filter: Option<crate::key_filter::KeyFilter>,
}

/// The file a streamed segment is written to, and how its writeback is paced.
///
/// # Why a compaction streams
///
/// The paged compactor used to fill `out` with the WHOLE merged segment and
/// write it in one call at the end. Measured on the bench (2026-09-29, SF3
/// paged, 32 clients writing): the merged segment was 13.7 GB — held in RAM
/// for the seven minutes of the merge — and its single write, plus the page
/// cache's writeback of it, saturated the volume the WAL also lives on. Every
/// commit waits on a WAL `fdatasync`, so for 55-80 s per compaction writers
/// stalled, and a closed-loop client blocked in a write issues no reads:
/// throughput fell to near zero in both arms of the precision-locking soak.
///
/// Streaming bounds the memory to one chunk plus the sparse index, and
/// `sync_data` every `sync_every` bytes keeps dirty pages from piling into a
/// storm: a WAL fsync then waits for at most one chunk's writeback, not the
/// whole segment's. The cadence is the store's
/// ([`crate::Store::set_background_sync_bytes`]), and a chunk is never bigger
/// than it (see [`crate::bulk`]).
struct FileSink {
    file: std::fs::File,
    /// Bytes already written to `file`: the absolute offset of `out[0]`.
    written: u64,
    /// Bytes written since the last `sync_data`.
    unsynced: u64,
    /// `out` is written once it reaches this many bytes.
    chunk: usize,
    /// `sync_data` once this many bytes are unsynced.
    sync_every: u64,
    /// Told each chunk's size once it is written; may block to hold the
    /// writer to a rate (`crate::bulk`). `None`: unpaced.
    pacer: Option<crate::WritePacer>,
    /// The first write or sync error. `push` stays infallible; the error is
    /// returned by [`SegmentWriter::finish_file`], and nothing more is written
    /// after it.
    error: Option<std::io::Error>,
}

/// A streamed segment's write size: `out` is handed to the file in chunks of
/// this many bytes.
const STREAM_CHUNK_BYTES: usize = 8 << 20;


impl SegmentWriter {
    /// A writer of segment `seq` that seals every plaintext value at rest
    /// under `seal`, and keys every hash with its store's integrity key — or,
    /// with `None`, writes values as they are under unkeyed hashes. Fails
    /// only when the integrity key cannot be produced.
    pub(crate) fn sealing(
        seq: u64,
        seal: Option<std::sync::Arc<crate::AtRest>>,
    ) -> Result<SegmentWriter, crate::AtRestError> {
        let digest = match seal.as_deref() {
            Some(ar) => Digest::Keyed(ar.integrity()?),
            None => Digest::Plain,
        };
        Ok(SegmentWriter {
            seal,
            opened: crate::at_rest::RunKeys::default(),
            seq,
            digest,
            out: Vec::new(),
            sink: None,
            index: Vec::new(),
            block: Vec::new(),
            block_first: None,
            refused: None,
            entries: 0,
            max_commit_ts: 0,
            covers_its_merge: false,
            tombstones: 0,
            versions: 0,
            last_key: None,
            max_key: None,
            filter: None,
        })
    }

    /// Carry a key filter over the keys pushed ([`crate::key_filter`], ledger
    /// L-2181), sized for `expected_keys`: an upper bound on the keys this
    /// segment will hold — a spill's segment's length, or what a compaction's
    /// inputs hold. Past [`crate::key_filter::MAX_KEYS`] the segment carries
    /// none, and is probed by its range alone, as every segment was before.
    pub(crate) fn with_key_filter(mut self, expected_keys: u64) -> SegmentWriter {
        self.filter = crate::key_filter::KeyFilter::for_keys(expected_keys);
        if self.filter.is_none() {
            engram_observe::counted!("store.a segment past the key filter's cap carries none");
        }
        self
    }

    /// The bytes the key filter this writer builds holds, allocated when it
    /// was asked for ([`SegmentWriter::with_key_filter`]): what a compaction
    /// counts as held while it merges. `0` without one.
    pub(crate) fn key_filter_bytes(&self) -> u64 {
        self.filter.as_ref().map_or(0, crate::key_filter::KeyFilter::bytes)
    }


    /// A writer that STREAMS into `file` (see [`FileSink`]), sealing as
    /// [`SegmentWriter::sealing`] does. The bytes are exactly those the
    /// whole-segment writer would return for the same pushes.
    ///
    /// Synced on `bulk`'s cadence: chunks of at most the cadence, each synced
    /// once the cadence's bytes are unsynced. A cadence of `0` syncs only at
    /// [`SegmentWriter::finish_file`]. Paced by `bulk`'s pacer, each chunk as
    /// it is written. Pacing and syncing change when the bytes reach the
    /// file, never which bytes they are: every hash in them is keyed exactly
    /// when the store seals at rest, as [`SegmentWriter::sealing`] says.
    pub(crate) fn to_file_synced(
        seq: u64,
        file: std::fs::File,
        seal: Option<std::sync::Arc<crate::AtRest>>,
        bulk: &crate::BulkWrite,
    ) -> Result<SegmentWriter, crate::AtRestError> {
        let sync_every = if bulk.sync_bytes == 0 { u64::MAX } else { bulk.sync_bytes };
        let mut w = Self::to_file_paced(seq, file, seal, bulk.piece_bytes(STREAM_CHUNK_BYTES), sync_every)?;
        if let Some(sink) = w.sink.as_mut() {
            sink.pacer = bulk.pacer.clone();
        }
        Ok(w)
    }

    /// [`SegmentWriter::to_file_synced`] with an explicit chunk size and sync cadence
    /// (tests use small ones to exercise every boundary).
    pub(crate) fn to_file_paced(
        seq: u64,
        file: std::fs::File,
        seal: Option<std::sync::Arc<crate::AtRest>>,
        chunk: usize,
        sync_every: u64,
    ) -> Result<SegmentWriter, crate::AtRestError> {
        let mut w = SegmentWriter::sealing(seq, seal)?;
        w.sink = Some(FileSink {
            file,
            written: 0,
            unsynced: 0,
            chunk: chunk.max(1),
            sync_every: sync_every.max(1),
            pacer: None,
            error: None,
        });
        Ok(w)
    }

    /// The absolute offset of the next byte: bytes already streamed plus
    /// bytes buffered.
    fn pos(&self) -> u64 {
        self.sink.as_ref().map_or(0, |s| s.written) + self.out.len() as u64
    }

    /// Hand `out` to the sink when it has reached a chunk (or `force`), and
    /// sync on the cadence. No-op without a sink or after an error.
    fn drain(&mut self, force: bool) {
        let Some(sink) = self.sink.as_mut() else {
            return;
        };
        if sink.error.is_some() {
            self.out.clear();
            return;
        }
        if self.out.is_empty() || (!force && self.out.len() < sink.chunk) {
            return;
        }
        use std::io::Write;
        if let Err(e) = sink.file.write_all(&self.out) {
            sink.error = Some(e);
            self.out.clear();
            return;
        }
        let n = self.out.len() as u64;
        sink.written += n;
        sink.unsynced += n;
        self.out.clear();
        if let Some(pace) = &sink.pacer {
            pace(n);
        }
        if sink.unsynced >= sink.sync_every {
            if let Err(e) = sink.file.sync_data() {
                sink.error = Some(e);
                return;
            }
            sink.unsynced = 0;
            engram_observe::counted!("store.streamed segment synced a chunk");
        }
    }

    /// The ONE place a segment writer hashes: every block, the index region
    /// and the footer, by the one rule ([`Digest`]) a reader verifies by. A
    /// spill and a paged compaction both write through here, so a sealed
    /// store's integrity key (remediation plan NEW-4) reaches every hash of
    /// every file it writes, and compaction re-keys what it rewrites.
    fn digest(&self) -> &Digest {
        &self.digest
    }

    fn flush_block(&mut self) {
        if self.block.is_empty() {
            return;
        }
        // A block the paged reader would refuse is not written (ledger
        // L-2402). The store's record bound keeps every block far below it:
        // this is the writer's own backstop.
        if self.refused.is_some() || !block_fits(self.block.len()) {
            if self.refused.is_none() {
                engram_observe::counted!("store.segment writer refused a block past 4 GiB");
                self.refused = Some(self.block.len() as u64);
            }
            self.block.clear();
            self.block_first = None;
            return;
        }
        let offset = self.pos();
        let len = self.block.len() as u64;
        let hash = self.digest().block(self.seq, offset, &self.block);
        self.out.extend_from_slice(&self.block);
        self.out.extend_from_slice(&hash);
        self.index.push((
            self.block_first
                .take()
                .expect("a non-empty block has a first key"),
            offset,
            len,
        ));
        self.block.clear();
        self.drain(false);
    }

    /// Append one key's version chain. Keys MUST arrive in ascending order.
    /// Fails only when a value cannot be sealed at rest — its key is
    /// unavailable — and then nothing of this chain is kept.
    pub(crate) fn push(
        &mut self,
        key: &LogicalKey,
        versions: &[Version],
    ) -> Result<(), crate::AtRestError> {
        debug_assert!(
            self.last_key.as_ref().is_none_or(|k| k < key),
            "SegmentWriter requires ascending keys"
        );
        self.last_key = Some(key.clone());
        if self.max_key.as_ref().is_none_or(|m| m < key) {
            self.max_key = Some(key.clone());
        }
        if self.block_first.is_none() {
            self.block_first = Some(key.clone());
        }
        for v in versions {
            self.versions += 1;
            if v.value.is_none() {
                self.tombstones += 1;
            }
            self.max_commit_ts = self.max_commit_ts.max(v.commit_ts);
        }
        let at = self.block.len();
        if let Err(e) = encode_entry(&mut self.block, key, versions, self.seal.as_deref(), &mut self.opened) {
            self.block.truncate(at);
            return Err(e);
        }
        self.entries += 1;
        if let Some(f) = self.filter.as_mut() {
            f.insert_hash(crate::key_filter::hash(key));
        }
        if self.block.len() >= TARGET_BLOCK_BYTES {
            self.flush_block();
        }
        Ok(())
    }

    /// Record that this segment covers every commit up to `ts`, though it may
    /// keep no version that new: a compaction's output, whose merge purged
    /// the newest versions it was given — a delete, a row of a shredded realm
    /// or of a dropped namespace — a paged full compaction's, or a resident
    /// compaction's spilled ([`crate::segment::Segment::covering`]). The footer's newest commit
    /// is then `ts`, never below a version the segment holds. An open of the
    /// directory sets its commit clock and its point-in-time floor from that
    /// field, and the newest version kept would put both below commits the
    /// merge retired (ledger L-1921). The footer says it covers its merge
    /// ([`FLAG_COVERS_ITS_MERGE`]), which tells it from a full compaction's
    /// output an earlier build wrote (ledger L-1948).
    pub(crate) fn covers_to(&mut self, ts: u64) {
        self.max_commit_ts = self.max_commit_ts.max(ts);
        self.covers_its_merge = true;
    }

    /// Close the file: flush the last block, write the sparse index, stamp the
    /// footer (including the v3 tombstone counts accumulated above).
    #[cfg(test)]
    pub(crate) fn finish(self) -> Vec<u8> {
        self.finish_checked()
            .expect("a segment's blocks are within what a reader takes")
    }

    /// [`SegmentWriter::finish`], failing by name where a block past what a
    /// reader takes was refused (ledger L-2402).
    pub(crate) fn finish_checked(mut self) -> std::io::Result<Vec<u8>> {
        assert!(self.sink.is_none(), "a streamed writer is closed by finish_file");
        self.close();
        match self.refused {
            Some(len) => Err(block_refused(len)),
            None => Ok(self.out),
        }
    }

    /// Close a STREAMED segment: its index and footer written, every byte
    /// handed to the file and `sync_all`ed. Returns the file's length, or the
    /// first write or sync error the stream met.
    pub(crate) fn finish_file(mut self) -> std::io::Result<u64> {
        self.close();
        if let Some(len) = self.refused {
            return Err(block_refused(len));
        }
        self.drain(true);
        let sink = self.sink.take().expect("finish_file closes a streamed writer");
        if let Some(e) = sink.error {
            return Err(e);
        }
        sink.file.sync_all()?;
        Ok(sink.written)
    }

    /// The last block, the sparse index and the footer, appended to `out`.
    /// Offsets are ABSOLUTE ([`SegmentWriter::pos`]); the index's and the
    /// footer's hashes cover bytes that are all still in `out`, since nothing
    /// drains in here.
    fn close(&mut self) {
        let seq = self.seq;
        self.flush_block();
        // Sparse index section: n_blocks, then (first_key, offset, len)*.
        let index_offset = self.pos();
        let index_start = self.out.len();
        put_uvarint(&mut self.out, self.index.len() as u64);
        for (first, offset, len) in &self.index {
            put_uvarint(&mut self.out, first.len() as u64);
            self.out.extend_from_slice(first);
            self.out.extend_from_slice(&offset.to_le_bytes());
            self.out.extend_from_slice(&len.to_le_bytes());
        }
        // v4: the segment's maximum key, at the tail of the index region. An
        // EMPTY segment writes a zero length — "no bound", which prunes
        // nothing, rather than an empty key, which would prune everything.
        match &self.max_key {
            Some(k) => {
                put_uvarint(&mut self.out, k.len() as u64);
                self.out.extend_from_slice(k);
            }
            None => put_uvarint(&mut self.out, 0),
        }
        // The key filter, after the greatest key (ledger L-2181): inside the
        // region the index hash covers, where a reader of format 5 that
        // predates it stops reading before it.
        if let Some(f) = &self.filter {
            f.encode(&mut self.out);
        }
        let index_len = self.pos() - index_offset;
        // v5: the index region is hashed, and its hash is in the hashed
        // footer — a reader acts on every byte of it, so none may go unseen.
        let index_digest = self
            .digest()
            .index(seq, &self.out[index_start..])
            .expect("a writer hashes the index");

        // Fixed footer, ending in its own hash.
        let footer_start = self.out.len();
        self.out.extend_from_slice(&index_offset.to_le_bytes());
        self.out.extend_from_slice(&index_len.to_le_bytes());
        self.out.extend_from_slice(&seq.to_le_bytes());
        self.out.extend_from_slice(&self.entries.to_le_bytes());
        self.out
            .extend_from_slice(&self.max_commit_ts.to_le_bytes());
        self.out.extend_from_slice(&self.tombstones.to_le_bytes());
        self.out.extend_from_slice(&self.versions.to_le_bytes());
        self.out.extend_from_slice(&index_digest);
        let keyed = if self.digest().is_keyed() { FLAG_KEYED } else { 0 };
        let covers = if self.covers_its_merge { FLAG_COVERS_ITS_MERGE } else { 0 };
        let flags = keyed | covers;
        self.out.extend_from_slice(&flags.to_le_bytes());
        self.out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        self.out.extend_from_slice(&MAGIC);
        let footer_hash = self
            .digest()
            .footer(&self.out[footer_start..footer_start + FOOTER_HASHED]);
        self.out.extend_from_slice(&footer_hash);
    }
}

/// Serialise a sealed segment to the on-disk format. Row form: every block row
/// is written as its canonical record bytes (via `cloned_entries`), so the
/// bytes are self-contained and the reader needs no columnar machinery.
///
/// This is `SegmentWriter` plus a loop — so the streaming compactor and this
/// path cannot produce different bytes for the same content.
pub fn write_segment(seg: &Segment) -> Vec<u8> {
    write_segment_with(seg, None)
        .expect("a writer that does not seal fails only on a block past 4 GiB")
}

/// [`write_segment`], sealing every plaintext value at rest under `seal`. An
/// error is a value that could not be sealed, or a block past what a reader
/// takes (ledger L-2402).
pub fn write_segment_with(
    seg: &Segment,
    seal: Option<std::sync::Arc<crate::AtRest>>,
) -> std::io::Result<Vec<u8>> {
    let entries = seg.cloned_entries();
    // A spill's segment knows its keys: the filter is sized to them exactly
    // (ledger L-2181).
    let mut w = SegmentWriter::sealing(seg.seq, seal)
        .map_err(std::io::Error::other)?
        .with_key_filter(entries.len() as u64);
    for (key, versions) in &entries {
        w.push(key, versions).map_err(std::io::Error::other)?;
    }
    // A resident compaction's output covers every commit its merge was
    // given, and its file says so, as a paged full compaction's does
    // (ledger L-1949).
    if seg.covers_its_merge() {
        w.covers_to(seg.max_commit_ts());
    }
    w.finish_checked()
}

/// Whether a block of `len` bytes is one a reader takes: a paged read
/// refuses one past `u32` (ledger L-2402).
fn block_fits(len: usize) -> bool {
    u32::try_from(len).is_ok_and(|n| n <= block_limit())
}

/// What [`block_fits`] takes, lowered by a test.
#[cfg(test)]
fn block_limit() -> u32 {
    BLOCK_LIMIT.with(std::cell::Cell::get)
}

#[cfg(not(test))]
fn block_limit() -> u32 {
    u32::MAX
}

#[cfg(test)]
std::thread_local! {
    /// A lower [`block_limit`], for the test of a refused block.
    static BLOCK_LIMIT: std::cell::Cell<u32> = const { std::cell::Cell::new(u32::MAX) };
}

/// The error a writer that refused a block finishes with.
fn block_refused(len: u64) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("a segment block of {len} bytes is past the 4 GiB a reader takes: the segment was not written"),
    )
}

// ── read ────────────────────────────────────────────────────────────────────

/// The parsed fixed footer — the resident anchor from which every block is
/// located. Small and cheap to keep in RAM even in `paged` mode.
pub(crate) struct SegmentFooter {
    pub(crate) index_offset: u64,
    pub(crate) index_len: u64,
    pub(crate) seq: u64,
    pub(crate) entry_count: u64,
    /// The greatest commit timestamp any version in the segment carries, or,
    /// for a compaction's output that records it ([`FLAG_COVERS_ITS_MERGE`]:
    /// a paged full compaction's `-full` file, and a resident compaction's
    /// spilled), the greatest its merge was given, purged versions included
    /// ([`SegmentWriter::covers_to`]) — the clock a store opened from this
    /// file must advance past.
    pub(crate) max_commit_ts: u64,
    /// Whether the footer says `max_commit_ts` is the newest commit a
    /// compaction's merge was given ([`FLAG_COVERS_ITS_MERGE`]). `false` for
    /// every other file, and for a file older than format 5, which has no
    /// flags.
    pub(crate) covers_its_merge: bool,
    /// Tombstoned versions (v3+; `0` for a v2 file, which did not record it).
    pub(crate) tombstones: u64,
    /// Total versions (v3+; `0` for a v2 file). Zero means "this file cannot
    /// say", NOT "this file holds nothing" — a reader must treat it as absent
    /// rather than as a zero ratio.
    pub(crate) versions: u64,
    /// The on-disk format this file declares. The INDEX parser needs it: only
    /// a v4 region carries the segment's maximum key after its handles.
    pub(crate) format_version: u32,
    /// The rule the file's hashes follow, as its footer names it and the
    /// reader's trust admits it.
    pub(crate) digest: Digest,
    /// The index region's hash (v5+). `None` for an older file, which hashed
    /// no index.
    pub(crate) index_digest: Option<[u8; 32]>,
}

impl SegmentFooter {
    /// How this file's blocks are checked: by the rule its footer named, and
    /// — in a store that seals at rest — refusing a value in the clear in any
    /// file but one written without a key and adopted at an opt-in, which
    /// predates the seal.
    pub(crate) fn block_check(&self, trust: &Trust) -> BlockCheck {
        BlockCheck {
            seq: self.seq,
            digest: self.digest.clone(),
            clear: trust.key.is_none() || !self.digest.is_keyed(),
            newest: self.max_commit_ts,
        }
    }
}

/// One data block's placement: the first key it holds (the sparse-index search
/// key) and its payload `(offset, len)` in the segment bytes/file. The 32-byte
/// BLAKE3 trailer immediately follows the payload.
#[derive(Clone)]
pub(crate) struct BlockHandle {
    pub(crate) first_key: LogicalKey,
    pub(crate) offset: u64,
    pub(crate) len: u64,
}

/// Read and verify the fixed footer. Its hash is checked before any field is
/// trusted, so a corrupt footer fails here rather than misdirecting a read —
/// by the rule the footer names, which `trust` must admit: a keyed file
/// needs the store's integrity key, and a store that seals at rest admits no
/// file written without it (remediation plan NEW-4).
pub(crate) fn read_footer(buf: &[u8], trust: &Trust) -> Result<SegmentFooter, SstError> {
    // ORDER MATTERS, and getting it wrong changes what a failure is CALLED.
    //
    //   1. Too short for even the smallest supported footer -> Truncated.
    //   2. Wrong magic -> BadMagic. "Is this an engram segment at all?" must be
    //      answered before "which version is it?", or a random file reports as
    //      an unsupported VERSION, which sends a reader looking for an upgrade
    //      instead of for the wrong file.
    //   3. Only then the version, which decides how much footer to parse.
    //   4. Then whether this reader takes a file hashed that way, before the
    //      hash is checked: a sealed store refuses an unkeyed file by name,
    //      not as a hash that happened not to match.
    //
    // Both magic and version sit at fixed offsets from the END (magic + hash
    // follow the version), which is exactly what lets one reader serve v2 and
    // v3 — and is why the version was placed there rather than at the front.
    if buf.len() < FOOTER_LEN_V2 {
        return Err(SstError::Truncated { what: "footer" });
    }
    let magic_at = buf.len() - 8 - 32;
    if buf[magic_at..magic_at + 8] != MAGIC {
        return Err(SstError::BadMagic);
    }
    let vpos = buf.len() - VERSION_FROM_END;
    let format_version = u32::from_le_bytes(buf[vpos..vpos + 4].try_into().expect("4 bytes"));
    let (flen, hashed) = match format_version {
        2 => (FOOTER_LEN_V2, FOOTER_HASHED_V2),
        3 => (FOOTER_LEN_V3, FOOTER_HASHED_V3),
        4 => (FOOTER_LEN_V4, FOOTER_HASHED_V4),
        5 => (FOOTER_LEN_V5, FOOTER_HASHED_V5),
        v => return Err(SstError::UnsupportedVersion(v)),
    };
    if buf.len() < flen {
        return Err(SstError::Truncated { what: "footer" });
    }
    let footer = &buf[buf.len() - flen..];
    let digest = if format_version >= 5 {
        let fpos = flen - VERSION_FROM_END - 4;
        let flags = u32::from_le_bytes(footer[fpos..fpos + 4].try_into().expect("4 bytes"));
        match (flags & FLAG_KEYED != 0, &trust.key) {
            (true, Some(k)) => Digest::Keyed(std::sync::Arc::clone(k)),
            (true, None) => return Err(SstError::Keyed),
            (false, _) if trust.unkeyed => Digest::Plain,
            (false, _) => return Err(SstError::Unkeyed),
        }
    } else if trust.unkeyed {
        Digest::Legacy
    } else {
        return Err(SstError::Unkeyed);
    };
    let stored = &footer[hashed..];
    if !hash_matches(digest.footer(&footer[..hashed]), stored) {
        return Err(SstError::HashMismatch { at: u64::MAX });
    }
    let mut fp = 0usize;
    let index_offset = read_u64(footer, &mut fp, "footer index_offset")?;
    let index_len = read_u64(footer, &mut fp, "footer index_len")?;
    let seq = read_u64(footer, &mut fp, "footer seq")?;
    let entry_count = read_u64(footer, &mut fp, "footer entry_count")?;
    let max_commit_ts = read_u64(footer, &mut fp, "footer max_commit_ts")?;
    // The clock of a store opened from this file advances past
    // `max_commit_ts`, and its next segment is numbered past `seq`: either at
    // the end of a `u64` would leave it no room. No store reaches either.
    if seq >= engram_log::COUNTER_LIMIT || max_commit_ts >= engram_log::COUNTER_LIMIT {
        return Err(SstError::Corrupt {
            why: "a segment sequence or commit timestamp past any a store reaches",
        });
    }
    // v2 simply did not record these; 0/0 means "cannot say", and every reader
    // must treat that as ABSENT rather than as a zero ratio.
    let (tombstones, versions) = if format_version >= 3 {
        let t = read_u64(footer, &mut fp, "footer tombstones")?;
        let v = read_u64(footer, &mut fp, "footer versions")?;
        (t, v)
    } else {
        (0, 0)
    };
    let (index_digest, covers_its_merge) = if format_version >= 5 {
        let d = take(footer, &mut fp, 32, "footer index hash")?;
        let flags = read_u32(footer, &mut fp, "footer flags")?;
        (Some(d.try_into().expect("32 bytes")), flags & FLAG_COVERS_ITS_MERGE != 0)
    } else {
        (None, false)
    };
    let _ = read_u32(footer, &mut fp, "footer format_version")?;
    let magic = take(footer, &mut fp, 8, "footer magic")?;
    if magic != MAGIC {
        return Err(SstError::BadMagic);
    }
    Ok(SegmentFooter {
        index_offset,
        index_len,
        seq,
        entry_count,
        max_commit_ts,
        covers_its_merge,
        tombstones,
        versions,
        format_version,
        digest,
        index_digest,
    })
}

/// Check the sparse index region against the hash its footer carries, BEFORE
/// a byte of it is parsed: the first keys, offsets and lengths it holds say
/// where every block is and what it covers, and the maximum key what lies
/// above the file, so a tampered index would misdirect every read without a
/// single block failing its hash (remediation plan NEW-4). A file older than
/// format 5 carries no index hash.
pub(crate) fn verify_index(index_region: &[u8], f: &SegmentFooter) -> Result<(), SstError> {
    match (f.index_digest, f.digest.index(f.seq, index_region)) {
        (Some(want), Some(got)) if !hash_matches(got, &want) => Err(SstError::HashMismatch { at: f.index_offset }),
        (Some(_), None) => Err(SstError::HashMismatch { at: f.index_offset }),
        _ => Ok(()),
    }
}

/// Read the sparse index — one [`BlockHandle`] per data block, in key order.
/// `index_region` is the `[index_offset, index_offset+index_len)` slice.
pub(crate) fn read_index(index_region: &[u8]) -> Result<Vec<BlockHandle>, SstError> {
    Ok(read_index_and_max(index_region, 3)?.0)
}

/// The sparse index, plus the segment's maximum key when the format carries
/// one (v4+). `None` means the file cannot say — a reader must then prune only
/// from below, exactly as it did before v4 existed.
pub(crate) fn read_index_and_max(
    index_region: &[u8],
    format_version: u32,
) -> Result<(Vec<BlockHandle>, Option<LogicalKey>), SstError> {
    read_index_max_and_filter(index_region, format_version).map(|(h, m, _)| (h, m))
}

/// What a segment's sparse-index region holds: one handle per data block,
/// the greatest key (format 4 and later), and the key filter (ledger L-2181).
pub(crate) type IndexRegion = (Vec<BlockHandle>, Option<LogicalKey>, Option<crate::key_filter::KeyFilter>);

/// [`read_index_and_max`], and the key filter the region carries after the
/// greatest key (ledger L-2181): `None` for a file written without one — every
/// file older than the filter, and every one past its cap — which is probed
/// by its range alone. Only a format 5 file's filter is read: its region is
/// covered by the index hash the footer carries, verified before this parses
/// a byte, so a filter that is there is the one its writer wrote.
pub(crate) fn read_index_max_and_filter(index_region: &[u8], format_version: u32) -> Result<IndexRegion, SstError> {
    let handles = read_index_handles(index_region)?;
    if format_version < 4 {
        return Ok((handles, None, None));
    }
    // Re-walk the handles to find where they end, then read the bound. The
    // walk is over the resident index bytes only (no block reads), once per
    // segment open.
    let mut ip = 0usize;
    let nblocks = get_uvarint(index_region, &mut ip)?;
    for _ in 0..nblocks {
        let klen = get_uvarint(index_region, &mut ip)? as usize;
        take(index_region, &mut ip, klen, "index first key")?;
        read_u64(index_region, &mut ip, "index block offset")?;
        read_u64(index_region, &mut ip, "index block len")?;
    }
    let mlen = get_uvarint(index_region, &mut ip)? as usize;
    let max_key = if mlen == 0 {
        None
    } else {
        Some(take(index_region, &mut ip, mlen, "index max key")?.to_vec())
    };
    let filter = if format_version >= 5 {
        crate::key_filter::KeyFilter::decode(&index_region[ip..])?
    } else {
        None
    };
    Ok((handles, max_key, filter))
}

fn read_index_handles(index_region: &[u8]) -> Result<Vec<BlockHandle>, SstError> {
    let mut ip = 0usize;
    let nblocks = get_uvarint(index_region, &mut ip)?;
    // Nor is this count an allocation's size: each handle takes at least a
    // key length and its offset and length, and a count past what the region
    // holds runs out of bytes below — a crafted index that claimed 2^62
    // blocks was a capacity overflow here, and one claiming a few billion an
    // allocation that ended the process.
    let mut handles = Vec::with_capacity((nblocks as usize).min(index_region.len() / MIN_HANDLE_LEN));
    for _ in 0..nblocks {
        let klen = get_uvarint(index_region, &mut ip)? as usize;
        let first_key = take(index_region, &mut ip, klen, "index first key")?.to_vec();
        let offset = read_u64(index_region, &mut ip, "index block offset")?;
        let len = read_u64(index_region, &mut ip, "index block len")?;
        handles.push(BlockHandle {
            first_key,
            offset,
            len,
        });
    }
    Ok(handles)
}

/// The `[index_offset, index_offset+index_len)` slice of `buf`, bounds-checked.
pub(crate) fn index_region<'a>(buf: &'a [u8], f: &SegmentFooter) -> Result<&'a [u8], SstError> {
    let io = f.index_offset as usize;
    let il = f.index_len as usize;
    let end = io.checked_add(il).ok_or(SstError::Corrupt {
        why: "index region overflow",
    })?;
    buf.get(io..end).ok_or(SstError::Truncated {
        what: "index region",
    })
}

/// Verify a block's hash, by the rule `check` carries — keyed in a sealed
/// store's file, so a block re-hashed without the key is refused here — and
/// decode its entries. `frame` is the block's `payload || 32-byte hash`,
/// exactly `handle.len + 32` bytes. Returns the entries in key order (as
/// stored). A hash mismatch names the block offset, and so does a value in
/// the clear in a file only a store that seals could have written.
/// Verify a block frame's hash, as [`verify_and_decode_block`] does before it
/// decodes, and decode nothing: what a backup's copy checks of every block it
/// copies (ledger L-2180).
pub(crate) fn verify_block_frame(frame: &[u8], offset: u64, check: &BlockCheck) -> Result<(), SstError> {
    if frame.len() < HASH_LEN {
        return Err(SstError::Truncated { what: "data block" });
    }
    let (payload, stored) = frame.split_at(frame.len() - HASH_LEN);
    if !hash_matches(check.digest.block(check.seq, offset, payload), stored) {
        return Err(SstError::HashMismatch { at: offset });
    }
    Ok(())
}

pub(crate) fn verify_and_decode_block(
    frame: &[u8],
    offset: u64,
    at_rest: Option<&crate::AtRest>,
    check: &BlockCheck,
) -> Result<Vec<(LogicalKey, Vec<Version>)>, SstError> {
    if frame.len() < HASH_LEN {
        return Err(SstError::Truncated { what: "data block" });
    }
    let (payload, stored) = frame.split_at(frame.len() - HASH_LEN);
    if !hash_matches(check.digest.block(check.seq, offset, payload), stored) {
        return Err(SstError::HashMismatch { at: offset });
    }
    // One opener per block: the block's values share a realm and, almost
    // always, a key generation, so the ring is asked once.
    let opener = at_rest.map(crate::AtRest::opener);
    decode_payload(payload, opener, refuse_clear_at(check, offset), check.newest)
}

/// Where the block at `offset` refuses a value in the clear: at that offset
/// in a keyed segment's block, nowhere in a clear segment's (`check.clear`).
/// One site for both readers of a block, the decode and the block cache's
/// index, so neither serves a value the store never sealed while the other
/// refuses it. Not refused in the measurement arm that decodes a sealed
/// store's blocks without the refusal (RP8, `levers`).
fn refuse_clear_at(check: &BlockCheck, offset: u64) -> Option<u64> {
    if check.clear {
        return None;
    }
    #[cfg(feature = "plaintext-refusal-lever")]
    {
        if !crate::levers::refusing() {
            engram_observe::counted!(crate::levers::NOT_REFUSING);
            return None;
        }
        engram_observe::counted!(crate::levers::REFUSING);
    }
    Some(offset)
}

/// [`verify_and_decode_block`] past the hash: every entry of `payload`
/// decoded, its values opened with `opener` where there is one.
fn decode_payload(
    payload: &[u8],
    mut opener: Option<crate::at_rest::Opener<'_>>,
    refuse_clear_at: Option<u64>,
    newest: u64,
) -> Result<Vec<(LogicalKey, Vec<Version>)>, SstError> {
    let mut out = Vec::new();
    let mut bp = 0usize;
    while bp < payload.len() {
        let (key, versions) = decode_entry(payload, &mut bp, opener.as_mut(), refuse_clear_at)?;
        // The clock of a store opened from the file advances past the
        // footer's newest timestamp only: a version newer than it would sort
        // after the next commit that store makes, and be read as newer.
        if versions.iter().any(|v| v.commit_ts > newest) {
            return Err(SstError::Corrupt {
                why: "a version committed after the newest its footer names",
            });
        }
        out.push((key, versions));
    }
    // A resident segment keeps these entries; the push-growth slack (up to
    // one extra tuple per entry, 48 bytes) would stay with them.
    out.shrink_to_fit();
    Ok(out)
}

/// A data block as the paged store's block cache holds it (ledger L-2391): its
/// payload as it lies on disk, after it the offset of each entry, and after
/// those the offset of each entry's newest version (each a u32,
/// little-endian), in ONE allocation. Readers read keys and versions in place
/// ([`FlatBlock::entry`], [`FlatVersions`]); a value never points into the
/// block from outside a read, so an evicted block is freed when the last
/// reader holding it lets it go. The newest version's offset is where a read
/// at or past it takes it, stepping over none of the versions before it
/// ([`FlatVersions::newest`]).
///
/// It replaced a decoded vector of entries, each its key's bytes, its versions'
/// vector and each version's value on the heap: at least three small
/// allocations an entry, made on the reading thread among its statement's own
/// temporaries, which kept the allocator's pages resident when those went (the
/// working-set design, g4/working-set-design.md).
pub(crate) struct FlatBlock {
    buf: Box<[u8]>,
    payload_len: usize,
    entries: usize,
}

/// The bytes of a [`FlatBlock`] that `buf` and its entry count imply: the
/// payload, and two offsets of four bytes an entry.
pub(crate) fn flat_block_bytes(payload_len: usize, entries: usize) -> usize {
    payload_len.saturating_add(entries.saturating_mul(8))
}

impl FlatBlock {
    /// How many entries (keys) it holds.
    pub(crate) fn len(&self) -> usize {
        self.entries
    }

    /// The bytes it holds: its one allocation's length.
    pub(crate) fn bytes(&self) -> usize {
        self.buf.len()
    }

    fn payload(&self) -> &[u8] {
        &self.buf[..self.payload_len]
    }

    /// Where entry `i` begins in the payload.
    fn start(&self, i: usize) -> usize {
        let at = self.payload_len + 4 * i;
        u32::from_le_bytes(self.buf[at..at + 4].try_into().expect("4 bytes")) as usize
    }

    /// Where entry `i`'s newest version, the last in its chain's order,
    /// begins in the payload: where its versions begin, for an entry of none.
    fn newest_start(&self, i: usize) -> usize {
        let at = self.payload_len + 4 * self.entries + 4 * i;
        u32::from_le_bytes(self.buf[at..at + 4].try_into().expect("4 bytes")) as usize
    }

    /// Entry `i`'s key.
    pub(crate) fn key(&self, i: usize) -> &[u8] {
        let payload = self.payload();
        let mut pos = self.start(i);
        let klen = get_uvarint(payload, &mut pos).expect("a block indexed when it was read") as usize;
        &payload[pos..pos + klen]
    }

    /// Entry `i`: its key and its versions, oldest first, in place.
    pub(crate) fn entry(&self, i: usize) -> (&[u8], FlatVersions<'_>) {
        let payload = self.payload();
        let mut pos = self.start(i);
        let klen = get_uvarint(payload, &mut pos).expect("a block indexed when it was read") as usize;
        let key = &payload[pos..pos + klen];
        pos += klen;
        let count = get_uvarint(payload, &mut pos).expect("a block indexed when it was read") as usize;
        let newest = self.newest_start(i) - pos;
        (key, FlatVersions { bytes: &payload[pos..], count, newest })
    }

    /// Every entry, in key order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&[u8], FlatVersions<'_>)> + '_ {
        (0..self.entries).map(move |i| self.entry(i))
    }

    /// The entry whose key is `key` (`Ok`), or where it would be (`Err`), as
    /// a slice's `binary_search` answers.
    pub(crate) fn search(&self, key: &[u8]) -> Result<usize, usize> {
        let (mut lo, mut hi) = (0usize, self.entries);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.key(mid).cmp(key) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Ok(mid),
            }
        }
        Err(lo)
    }

    /// The first entry whose key does not answer `pred`, `pred` holding for a
    /// prefix of the keys, as a slice's `partition_point` answers.
    pub(crate) fn partition_point(&self, mut pred: impl FnMut(&[u8]) -> bool) -> usize {
        let (mut lo, mut hi) = (0usize, self.entries);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if pred(self.key(mid)) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// A block of `entries`, encoded as a segment writer encodes them with no
    /// sealing, and indexed: for tests of the cache and its readers, and the
    /// cache's admission seam (`BlockCache::admit_for_test`).
    #[cfg(any(test, feature = "fault-hooks-for-test"))]
    pub(crate) fn of_entries(entries: &[(LogicalKey, Vec<Version>)]) -> FlatBlock {
        let mut payload = Vec::new();
        let mut opened = crate::at_rest::RunKeys::default();
        for (k, versions) in entries {
            encode_entry(&mut payload, k, versions, None, &mut opened).expect("no sealing");
        }
        index_payload(&payload, None, u64::MAX).expect("a block just encoded")
    }
}

/// The versions of one entry of a [`FlatBlock`], oldest first, in place.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FlatVersions<'a> {
    bytes: &'a [u8],
    count: usize,
    /// Where the newest version, the last in the chain's order, begins in
    /// `bytes`, as the block's index recorded it.
    newest: usize,
}

impl<'a> FlatVersions<'a> {
    /// How many.
    pub(crate) fn len(&self) -> usize {
        self.count
    }

    /// The newest version, the last in the chain's order, read where the
    /// block's index records it begins: no step over the versions before it,
    /// however many the key holds. `None` for an entry of none.
    pub(crate) fn newest(&self) -> Option<crate::VersionRef<'a>> {
        if self.count == 0 {
            return None;
        }
        FlatVersionsIter { bytes: self.bytes, pos: self.newest, left: 1 }.next()
    }

    /// Each, oldest first.
    pub(crate) fn iter(&self) -> FlatVersionsIter<'a> {
        FlatVersionsIter { bytes: self.bytes, pos: 0, left: self.count }
    }
}

/// See [`FlatVersions::iter`].
#[derive(Debug, Clone)]
pub(crate) struct FlatVersionsIter<'a> {
    bytes: &'a [u8],
    pos: usize,
    left: usize,
}

impl<'a> Iterator for FlatVersionsIter<'a> {
    type Item = crate::VersionRef<'a>;

    fn next(&mut self) -> Option<crate::VersionRef<'a>> {
        if self.left == 0 {
            return None;
        }
        self.left -= 1;
        let commit_ts = read_u64(self.bytes, &mut self.pos, "version ts").expect("a block indexed when it was read");
        let flags = self.bytes[self.pos];
        self.pos += 1;
        let value = if flags & 0b001 != 0 {
            let vlen = get_uvarint(self.bytes, &mut self.pos).expect("a block indexed when it was read") as usize;
            let v = &self.bytes[self.pos..self.pos + vlen];
            self.pos += vlen;
            Some(v)
        } else {
            None
        };
        Some(crate::VersionRef {
            commit_ts,
            value,
            sealed: flags & 0b010 != 0,
            at_rest: flags & 0b100 != 0,
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.left, Some(self.left))
    }
}

impl ExactSizeIterator for FlatVersionsIter<'_> {}

/// [`verify_and_decode_block`] for the block cache (ledger L-2391): the same
/// hash check, and every check [`decode_entry`] makes of each entry, refused
/// with the same error, but nothing decoded: the payload is kept as it is and
/// each entry's offset recorded beside it, in one allocation ([`FlatBlock`]).
/// A paged store decodes with no keys, so a value sealed at rest stays sealed
/// in the block either way.
pub(crate) fn verify_and_index_block(frame: &[u8], offset: u64, check: &BlockCheck) -> Result<FlatBlock, SstError> {
    if frame.len() < HASH_LEN {
        return Err(SstError::Truncated { what: "data block" });
    }
    let (payload, stored) = frame.split_at(frame.len() - HASH_LEN);
    if !hash_matches(check.digest.block(check.seq, offset, payload), stored) {
        return Err(SstError::HashMismatch { at: offset });
    }
    index_payload(payload, refuse_clear_at(check, offset), check.newest)
}

/// The checks of [`verify_and_index_block`] past the hash, and the block.
fn index_payload(payload: &[u8], refuse_clear_at: Option<u64>, newest: u64) -> Result<FlatBlock, SstError> {
    if u32::try_from(payload.len()).is_err() {
        return Err(SstError::Corrupt {
            why: "a data block past 4 GiB",
        });
    }
    // Temporaries, gone when this returns: the block's one allocation is made
    // once its entries are counted. Each entry's start, and where its newest
    // version starts, which the walk of its versions that checks them finds.
    let mut starts: Vec<u32> = Vec::new();
    let mut newest_starts: Vec<u32> = Vec::new();
    let mut bp = 0usize;
    while bp < payload.len() {
        starts.push(bp as u32);
        newest_starts.push(check_entry(payload, &mut bp, refuse_clear_at, newest)? as u32);
    }
    let mut buf = Vec::with_capacity(flat_block_bytes(payload.len(), starts.len()));
    buf.extend_from_slice(payload);
    for s in starts.iter().chain(&newest_starts) {
        buf.extend_from_slice(&s.to_le_bytes());
    }
    Ok(FlatBlock {
        buf: buf.into_boxed_slice(),
        payload_len: payload.len(),
        entries: starts.len(),
    })
}

/// [`decode_entry`]'s checks of one entry, with no keys and nothing kept: its
/// bounds (a truncated varint, a key, a version or a value past the block's
/// end), a value in the clear where the file is sealed, and a version newer
/// than the newest the footer names, each refused with the error
/// `verify_and_decode_block` gives it, in the same order. Answers where its
/// last version, the newest in its chain's order, begins (where its versions
/// begin, for an entry of none).
fn check_entry(buf: &[u8], pos: &mut usize, refuse_clear_at: Option<u64>, newest: u64) -> Result<usize, SstError> {
    let klen = get_uvarint(buf, pos)? as usize;
    let key = take(buf, pos, klen, "entry key")?;
    let nver = get_uvarint(buf, pos)? as usize;
    let mut newest_here = 0u64;
    let mut last = *pos;
    for _ in 0..nver {
        last = *pos;
        let commit_ts = read_u64(buf, pos, "version ts")?;
        let flags = *take(buf, pos, 1, "version flags")?.first().expect("1 byte");
        let raw = if flags & 0b001 != 0 {
            let vlen = get_uvarint(buf, pos)? as usize;
            Some(take(buf, pos, vlen, "version value")?)
        } else {
            None
        };
        let at_rest = flags & 0b100 != 0;
        if let Some(at) = refuse_clear_at {
            if !at_rest && raw.is_some_and(|v| !v.is_empty()) && !crate::at_rest::sealed_by_its_writer(key) {
                engram_observe::counted!("store.values in the clear refused in a sealed segment");
                return Err(SstError::InTheClear { at });
            }
        }
        newest_here = newest_here.max(commit_ts);
    }
    if newest_here > newest {
        return Err(SstError::Corrupt {
            why: "a version committed after the newest its footer names",
        });
    }
    Ok(last)
}

/// Parse an on-disk segment back into an in-memory (row-form) [`Segment`],
/// verifying every block's and the footer's BLAKE3. M0 loads the whole segment
/// resident; the [`crate::paged`] reader resolves blocks individually through
/// the block cache using the SAME footer + index + verification.
pub fn read_segment(buf: &[u8]) -> Result<Segment, SstError> {
    read_segment_with(buf, None)
}

/// [`read_segment`], opening values sealed at rest with `at_rest`'s keys —
/// and verifying the file under its store's integrity key.
pub fn read_segment_with(buf: &[u8], at_rest: Option<&crate::AtRest>) -> Result<Segment, SstError> {
    let trust = Trust::of(at_rest).map_err(SstError::AtRest)?;
    let footer = read_footer(buf, &trust)?;
    let region = index_region(buf, &footer)?;
    verify_index(region, &footer)?;
    let handles = read_index(region)?;
    let check = footer.block_check(&trust);

    let mut entries: BTreeMap<LogicalKey, Vec<Version>> = BTreeMap::new();
    for h in handles {
        let off = h.offset as usize;
        let frame_len = (h.len as usize)
            .checked_add(HASH_LEN)
            .ok_or(SstError::Corrupt {
                why: "block frame overflow",
            })?;
        let frame_end = off.checked_add(frame_len).ok_or(SstError::Corrupt {
            why: "block region overflow",
        })?;
        let frame = buf
            .get(off..frame_end)
            .ok_or(SstError::Truncated { what: "data block" })?;
        for (key, versions) in verify_and_decode_block(frame, h.offset, at_rest, &check)? {
            if entries.insert(key, versions).is_some() {
                return Err(SstError::Corrupt {
                    why: "duplicate key across blocks",
                });
            }
        }
    }

    if entries.len() as u64 != footer.entry_count {
        return Err(SstError::Corrupt {
            why: "entry_count disagrees with decoded entries",
        });
    }

    Ok(Segment::new(footer.seq, entries))
}

// ── file I/O (SegmentWriter / SegmentReader) ────────────────────────────────

/// Reading a segment file failed — either the OS read, or the format.
#[derive(Debug)]
pub enum ReadFileError {
    /// The file could not be read (missing, permissions, short read).
    Io(std::io::Error),
    /// The bytes were read but do not parse / verify as a segment.
    Format(SstError),
}

impl std::fmt::Display for ReadFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadFileError::Io(e) => write!(f, "segment file I/O: {e}"),
            ReadFileError::Format(e) => write!(f, "segment: {e}"),
        }
    }
}

impl std::error::Error for ReadFileError {}

/// Seal a segment to `path` in the on-disk format. Writes to a sibling
/// `.tmp` and atomically renames, so a reader (or a crash) never observes a
/// half-written, hash-failing segment — the durable analogue of the sealed
/// segment's immutability.
pub fn write_segment_file(seg: &Segment, path: &std::path::Path) -> std::io::Result<()> {
    write_segment_file_with(seg, path, None)
}

/// [`write_segment_file`], sealing every plaintext value at rest under `seal`.
pub fn write_segment_file_with(
    seg: &Segment,
    path: &std::path::Path,
    seal: Option<std::sync::Arc<crate::AtRest>>,
) -> std::io::Result<()> {
    write_segment_file_bulk(seg, path, seal, &crate::BulkWrite::default())
}

/// [`write_segment_file_with`], handing the file its bytes as a bulk
/// background write: in pieces synced and paced by `bulk` ([`crate::bulk`]),
/// which is how a spill writes, so the write-ahead log's sync never finds a
/// whole segment queued ahead of it.
pub fn write_segment_file_bulk(
    seg: &Segment,
    path: &std::path::Path,
    seal: Option<std::sync::Arc<crate::AtRest>>,
    bulk: &crate::BulkWrite,
) -> std::io::Result<()> {
    let bytes = write_segment_with(seg, seal)?;
    let tmp = path.with_extension("tmp");
    // `fsync` the bytes BEFORE the rename and the directory AFTER it: a
    // segment file is the durable home of every row the WAL checkpoint
    // drops behind it, so it must be on the platter — not merely in the
    // page cache — before that checkpoint can run. `fs::write` + `rename`
    // alone survived a process crash but not a power loss.
    {
        let mut f = std::fs::File::create(&tmp)?;
        bulk.write_all(&mut f, &bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    engram_log::sync_parent_dir(path)
}

/// Read and fully verify a segment written by [`write_segment_file`]. M0
/// loads the whole file resident and reconstructs the in-memory segment; M1
/// will resolve individual blocks via `pread` against the same index + BLAKE3.
pub fn read_segment_file(path: &std::path::Path) -> Result<Segment, ReadFileError> {
    let bytes = std::fs::read(path).map_err(ReadFileError::Io)?;
    read_segment(&bytes).map_err(ReadFileError::Format)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(ts: u64, val: Option<&[u8]>, sealed: bool) -> Version {
        Version {
            at_rest: false,
            commit_ts: ts,
            value: val.map(std::sync::Arc::from),
            sealed,
        }
    }

    /// A segment with multi-version chains, a tombstone, sealed flags and one
    /// large value (to force >1 data block) — the shapes the format must carry.
    fn sample_entries(big: usize) -> BTreeMap<LogicalKey, Vec<Version>> {
        let mut e: BTreeMap<LogicalKey, Vec<Version>> = BTreeMap::new();
        // multi-version chain, oldest first
        e.insert(
            b"alpha".to_vec(),
            vec![v(1, Some(b"a1"), true), v(5, Some(b"a2"), false)],
        );
        // a tombstone as the live version
        e.insert(
            b"beta".to_vec(),
            vec![v(2, Some(b"b1"), true), v(9, None, false)],
        );
        // a single sealed version
        e.insert(b"gamma".to_vec(), vec![v(3, Some(b"g1"), true)]);
        // a large value to push the running block past TARGET_BLOCK_BYTES
        e.insert(
            b"delta".to_vec(),
            vec![v(4, Some(&vec![0xABu8; big]), false)],
        );
        // an empty (zero-length) value — distinct from a tombstone
        e.insert(b"epsilon".to_vec(), vec![v(6, Some(b""), false)]);
        e
    }

    #[test]
    fn roundtrip_is_byte_identical_and_reads_match() {
        let entries = sample_entries(100);
        let seg = Segment::new(7, entries.clone());
        let bytes = write_segment(&seg);
        let back = read_segment(&bytes).expect("clean read");

        assert_eq!(back.seq, 7, "seq survives");
        assert_eq!(
            back.row_entries(),
            &entries,
            "row chains are byte-identical"
        );
        // Reads agree at representative timestamps, including across the
        // tombstone boundary and below the oldest version.
        for key in [
            b"alpha".as_ref(),
            b"beta",
            b"gamma",
            b"delta",
            b"epsilon",
            b"absent",
        ] {
            for ts in [0u64, 1, 2, 3, 4, 5, 6, 9, 100] {
                assert_eq!(
                    seg.get_at(&key.to_vec(), ts),
                    back.get_at(&key.to_vec(), ts),
                    "get_at disagrees for {key:?} @ {ts}"
                );
            }
        }
    }

    #[test]
    fn a_large_segment_spans_multiple_blocks_and_round_trips() {
        // ~200 keys each with a ~256-byte value ≈ 50 KiB > one 16 KiB block.
        let mut entries: BTreeMap<LogicalKey, Vec<Version>> = BTreeMap::new();
        for i in 0..200u32 {
            let key = format!("key-{i:05}").into_bytes();
            entries.insert(key, vec![v(i as u64 + 1, Some(&vec![i as u8; 256]), false)]);
        }
        let seg = Segment::new(3, entries.clone());
        let bytes = write_segment(&seg);
        let back = read_segment(&bytes).expect("clean read");
        assert_eq!(back.row_entries(), &entries, "multi-block chains survive");

        // Prove it actually used more than one block (else this isn't testing
        // the multi-block path). Re-parse the index and count.
        let footer = &bytes[bytes.len() - FOOTER_LEN..];
        let mut fp = 0usize;
        let index_offset = read_u64(footer, &mut fp, "io").unwrap() as usize;
        let index_len = read_u64(footer, &mut fp, "il").unwrap() as usize;
        let mut ip = 0usize;
        let nblocks = get_uvarint(&bytes[index_offset..index_offset + index_len], &mut ip).unwrap();
        assert!(nblocks > 1, "expected multiple data blocks, got {nblocks}");
    }

    #[test]
    fn a_flipped_data_block_byte_is_caught() {
        let seg = Segment::new(1, sample_entries(10));
        let mut bytes = write_segment(&seg);
        // Byte 0 is inside the first data block's payload.
        bytes[0] ^= 0xFF;
        match read_segment(&bytes) {
            Err(SstError::HashMismatch { at }) => {
                assert_ne!(at, u64::MAX, "a block, not the footer")
            }
            other => panic!("expected a block HashMismatch, got {other:?}"),
        }
    }

    #[test]
    fn a_flipped_footer_byte_is_caught() {
        let seg = Segment::new(1, sample_entries(10));
        let mut bytes = write_segment(&seg);
        // Corrupt the seq field inside the footer (before the footer hash).
        let n = bytes.len();
        bytes[n - FOOTER_LEN + 16] ^= 0xFF;
        match read_segment(&bytes) {
            Err(SstError::HashMismatch { at }) => assert_eq!(at, u64::MAX, "the footer"),
            other => panic!("expected a footer HashMismatch, got {other:?}"),
        }
    }

    #[test]
    fn a_truncated_buffer_is_rejected_not_read_empty() {
        let seg = Segment::new(1, sample_entries(10));
        let bytes = write_segment(&seg);
        // Half a footer: must error, never decode to an empty segment.
        assert!(matches!(
            read_segment(&bytes[..FOOTER_LEN / 2]),
            Err(SstError::Truncated { what: "footer" })
        ));
        // A whole footer but a chopped body: the index/blocks it points at are
        // now past the end.
        assert!(read_segment(&bytes[bytes.len() - FOOTER_LEN..]).is_err());
    }

    #[test]
    fn a_real_sealed_segment_round_trips_byte_identically() {
        use crate::{Store, StoredValue};
        use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};

        let pfx = KeyPrefix {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: Kind::NODE,
            partition: Partition(1),
        };
        let s = Store::new();
        // Enough real records to fill multiple blocks, with multi-version
        // chains — exactly what `Store::seal` freezes into a `Segment`.
        let mut written: Vec<(Vec<u8>, u64)> = Vec::new();
        for i in 0..300u32 {
            let k = format!("node-{i:05}").into_bytes();
            let ts = s
                .put(&pfx, &k, StoredValue::Plain(vec![i as u8; 40]))
                .expect("put");
            written.push((k, ts));
        }
        // Overwrite a few keys → real multi-version chains in the tail.
        for i in [0u32, 7, 42, 299] {
            let k = format!("node-{i:05}").into_bytes();
            s.put(&pfx, &k, StoredValue::Plain(vec![0xEE; 4]))
                .expect("overwrite");
        }
        s.seal().expect("seals");

        let segs = s.sealed_segments_for_test();
        let seg = segs[0].as_resident().expect("resident seal");
        let back = read_segment(&write_segment(seg)).expect("clean read of real seal output");
        assert_eq!(
            back.row_entries(),
            seg.row_entries(),
            "a real sealed segment must round-trip through disk byte-identically"
        );
        // And reads agree at the exact commit timestamps that were handed out.
        for (k, ts) in &written {
            for probe in [ts.saturating_sub(1), *ts, ts + 1_000] {
                assert_eq!(
                    seg.get_at(k, probe),
                    back.get_at(k, probe),
                    "get_at disagrees for a real key"
                );
            }
        }
    }

    #[test]
    fn seal_to_a_file_and_reopen_is_byte_identical() {
        let seg = Segment::new(11, sample_entries(500));
        // The process's own: every run on the machine shares the temporary
        // directory (ledger L-1727).
        let path = std::env::temp_dir().join(format!("engram_sst_m0_roundtrip_{}.seg", std::process::id()));
        write_segment_file(&seg, &path).expect("write to disk");
        let back = read_segment_file(&path).expect("reopen from disk");
        assert_eq!(back.seq, 11);
        assert_eq!(
            back.row_entries(),
            seg.row_entries(),
            "seal → file → reopen must be byte-identical"
        );
        // The atomic write leaves no .tmp behind.
        assert!(
            !path.with_extension("tmp").exists(),
            "temp file not cleaned up by rename"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn not_a_segment_is_bad_magic() {
        let mut bytes = vec![0u8; FOOTER_LEN * 2];
        // Give it a valid footer hash over garbage fields but the wrong magic,
        // so we reach the magic check rather than failing the hash first.
        let start = bytes.len() - FOOTER_LEN;
        let h = blake3::hash(&bytes[start..start + FOOTER_HASHED]);
        bytes[start + FOOTER_HASHED..].copy_from_slice(h.as_bytes());
        assert!(matches!(read_segment(&bytes), Err(SstError::BadMagic)));
    }

    // ── the cached commit bound ──────────────────────────────────────────
    //
    // `Segment::max_commit_ts` is cached at construction because OCC
    // validation asks for it per validated key per segment inside the global
    // commit latch. A cache is only as good as the guarantee that it equals
    // what it replaced, so these assert it against a from-scratch recompute —
    // the oracle — rather than against a hand-written expectation, which would
    // only restate whatever the constructor happened to do.

    #[test]
    fn cached_bound_equals_a_from_scratch_recompute() {
        for big in [0usize, 100, 5_000] {
            let seg = Segment::new(1, sample_entries(big));
            assert_eq!(
                seg.max_commit_ts(),
                seg.recomputed_max_commit_ts(),
                "big {big}: the cached bound must equal the walk it replaced"
            );
            // sample_entries' greatest commit_ts is 9 (beta's tombstone).
            assert_eq!(seg.max_commit_ts(), 9, "big {big}: and it is the real max");
        }
    }

    #[test]
    fn an_empty_segment_reports_a_zero_bound() {
        // 0 is the identity the validator's `<= snapshot_ts` test expects for
        // "nothing here"; a constructor that skipped the stamp would also
        // answer 0, which is why the fat-segment canary in
        // `tests/validate_sealed_prefix.rs` exists alongside this.
        let seg = Segment::new(0, BTreeMap::new());
        assert_eq!(seg.max_commit_ts(), 0);
        assert_eq!(seg.max_commit_ts(), seg.recomputed_max_commit_ts());
    }

    /// A sealed-segment read SHARES the record's bytes rather than copying them.
    ///
    /// This is the point of putting `Version.value` behind an `Arc`, and it is
    /// invisible from the answers — `get_at` returned the identical bytes
    /// before and after. So it is asserted on POINTER IDENTITY: two reads of
    /// one key must hand back the same allocation, and a read must share with
    /// the segment rather than duplicate it.
    ///
    /// Without this the change is untested: every other test in this file
    /// passes just as happily against a `Vec<u8>` that is deep-copied on every
    /// sealed-segment hit.
    #[test]
    fn a_sealed_read_shares_the_bytes_rather_than_copying_them() {
        // A big value, so a copy would be unmistakable if one happened.
        let seg = Segment::new(1, sample_entries(64 * 1024));
        let key = b"delta".to_vec();
        let a = seg.get_at(&key, u64::MAX).expect("present");
        let b = seg.get_at(&key, u64::MAX).expect("present");
        let (av, bv) = (a.value.expect("live"), b.value.expect("live"));
        assert!(
            std::sync::Arc::ptr_eq(&av, &bv),
            "two reads of one key must hand back the SAME allocation — if they \
             do not, every sealed-segment hit is still copying the record"
        );
        assert_eq!(av.len(), 64 * 1024, "and it is the whole value");
        // The segment still holds it too: the reads shared, they did not move.
        let c = seg.get_at(&key, u64::MAX).expect("present");
        assert!(std::sync::Arc::ptr_eq(&av, &c.value.expect("live")));
    }

    /// `cloned_entries` — the compactor's input — shares too. It used to
    /// duplicate a whole segment's bytes to hand them to the merge.
    #[test]
    fn cloned_entries_shares_the_bytes_with_the_segment() {
        let seg = Segment::new(1, sample_entries(16 * 1024));
        let key = b"delta".to_vec();
        let from_seg = seg
            .get_at(&key, u64::MAX)
            .expect("present")
            .value
            .expect("live");
        let cloned = seg.cloned_entries();
        let from_clone = cloned
            .get(&key)
            .and_then(|vs| vs.last())
            .and_then(|v| v.value.clone())
            .expect("live");
        assert!(
            std::sync::Arc::ptr_eq(&from_seg, &from_clone),
            "the compactor's input must share the segment's bytes, not copy a \
             segment's worth of them"
        );
    }

    #[test]
    fn the_footer_stamps_the_segments_cached_bound() {
        // These used to be two independent expressions of one rule: the footer
        // recomputed over `cloned_entries` while the segment walked
        // `entries` + `blocks`. Identical in fact, but nothing forced it. Now
        // the footer reads the cached field, and this pins that it does.
        let seg = Segment::new(7, sample_entries(100));
        let bytes = write_segment(&seg);
        let footer = read_footer(&bytes, &Trust::of(None).expect("no keys")).expect("clean footer");
        assert_eq!(
            footer.max_commit_ts,
            seg.max_commit_ts(),
            "the footer must stamp the segment's own bound, not a second opinion"
        );
        // And it survives the round trip into a rebuilt segment.
        let back = read_segment(&bytes).expect("clean read");
        assert_eq!(back.max_commit_ts(), seg.max_commit_ts());
        assert_eq!(back.max_commit_ts(), back.recomputed_max_commit_ts());
    }

    /// Many keys, many blocks: every drain and sync boundary a small chunk
    /// size reaches.
    fn many_entries(n: usize) -> BTreeMap<LogicalKey, Vec<Version>> {
        let mut e: BTreeMap<LogicalKey, Vec<Version>> = BTreeMap::new();
        for i in 0..n {
            let key = format!("key-{i:07}").into_bytes();
            let val = vec![(i % 251) as u8; 40 + i % 700];
            let chain = if i % 5 == 0 {
                vec![v(i as u64 + 1, Some(&val), true), v(i as u64 + 2, None, false)]
            } else {
                vec![v(i as u64 + 1, Some(&val), false)]
            };
            e.insert(key, chain);
        }
        e
    }

    fn temp_file(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("engram_sst_stream_{tag}_{}", std::process::id()));
        p
    }

    #[test]
    fn a_streamed_segment_is_byte_identical_to_the_whole_segment() {
        let entries = many_entries(20_000);
        let mut whole = SegmentWriter::sealing(77, None).expect("a writer");
        for (k, chain) in &entries {
            whole.push(k, chain).expect("push");
        }
        let want = whole.finish();
        // Chunk and sync sizes far below the output, above it, and odd: every
        // offset must come out the same wherever the drains fall.
        for (tag, chunk, sync) in [
            ("tiny", 1usize, 1u64),
            ("small", 4096, 16 * 1024),
            ("odd", 7919, 104_729),
            ("huge", 1 << 30, 1 << 40),
        ] {
            let path = temp_file(tag);
            let file = std::fs::File::create(&path).expect("create");
            let (len, trace) = engram_observe::with_trace(|| {
                let mut w = SegmentWriter::to_file_paced(77, file, None, chunk, sync).expect("a writer");
                for (k, chain) in &entries {
                    w.push(k, chain).expect("push");
                }
                w.finish_file().expect("finish")
            });
            // It STREAMS: at a cadence well below the output it synced many
            // times as it went. A writer that buffered everything and synced
            // once at the end would count one, so one is a failure too. At a
            // cadence above the output it never synced before the end.
            let synced = trace
                .counters()
                .get("store.streamed segment synced a chunk")
                .copied()
                .unwrap_or(0);
            if (sync as usize) * 4 < want.len() {
                assert!(synced >= 2, "{tag}: {synced} sync(s) — it did not sync as it went");
            } else {
                assert_eq!(synced, 0, "{tag}: synced a chunk before the end");
            }
            let got = std::fs::read(&path).expect("read back");
            let _ = std::fs::remove_file(&path);
            assert_eq!(len as usize, want.len(), "{tag}: length");
            assert!(got == want, "{tag}: the streamed bytes differ from the whole segment's");
            let back = read_segment(&got).expect("a streamed file reads clean");
            assert_eq!(back.len(), entries.len(), "{tag}");
        }
    }

    #[test]
    fn a_streamed_write_that_fails_is_reported_by_finish_file() {
        // A read-only handle: the first write fails, `push` stays quiet, and
        // the error comes back from `finish_file`.
        let path = temp_file("readonly");
        std::fs::write(&path, b"").expect("create");
        let file = std::fs::File::open(&path).expect("open read-only");
        let mut w = SegmentWriter::to_file_paced(1, file, None, 64, 128).expect("a writer");
        for (k, chain) in &many_entries(500) {
            w.push(k, chain).expect("push");
        }
        let err = w.finish_file();
        let _ = std::fs::remove_file(&path);
        assert!(err.is_err(), "a write to a read-only file must fail the segment");
    }

    fn sealing_at_rest() -> std::sync::Arc<crate::AtRest> {
        use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
        let rng = std::sync::Arc::new(SystemKeyRng::new());
        crate::AtRest::new(
            std::sync::Arc::new(KeyRing::new(
                std::sync::Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
                std::sync::Arc::new(MemoryKeyTable::new()),
                rng,
                KeyRingConfig::default(),
            )),
            std::sync::Arc::new(|| 1),
        )
    }

    /// A segment of `n` adjacency-shaped structural rows, each an empty
    /// value: what most of a graph's index is, and what nothing seals.
    /// A block past what a reader takes is not written: the writer's finish
    /// fails by name, counted, whether it writes the segment whole or to a
    /// file (ledger L-2402). The limit is lowered: a block past 4 GiB is
    /// none a test makes. The control, the same segment under the reader's
    /// limit, is written and read back.
    #[test]
    fn a_block_past_what_a_reader_takes_fails_the_writer_by_name() {
        let seg = structural(3, 400);
        BLOCK_LIMIT.with(|l| l.set(64));
        let (whole, trace) = engram_observe::with_trace(|| write_segment_with(&seg, None));
        let dir = std::env::temp_dir().join(format!("engram-sst-block-refused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let to_file = write_segment_file(&seg, &dir.join("seg.sst"));
        BLOCK_LIMIT.with(|l| l.set(u32::MAX));
        let e = whole.expect_err("a segment with a block past the limit was written whole");
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("past the 4 GiB a reader takes"), "{e}");
        assert_eq!(
            trace.counters().get("store.segment writer refused a block past 4 GiB").copied(),
            Some(1),
            "the refusal is counted once a writer"
        );
        let e = to_file.expect_err("a segment with a block past the limit was written to its file");
        assert!(e.to_string().contains("past the 4 GiB a reader takes"), "{e}");
        assert!(!dir.join("seg.sst").exists(), "a refused segment's file was put in place");
        let bytes = write_segment_with(&seg, None).expect("the control is written");
        assert!(read_segment(&bytes).is_ok(), "the control reads back");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn structural(seq: u64, n: u32) -> Segment {
        let mut e: BTreeMap<LogicalKey, Vec<Version>> = BTreeMap::new();
        for i in 0..n {
            let mut key = Vec::new();
            engram_key::KeyPrefix {
                realm: engram_key::Realm(1),
                namespace: engram_key::Namespace(1),
                kind: engram_key::Kind::INDEX_ENTRY,
                partition: engram_key::Partition(0),
            }
            .encode_into(&mut key);
            key.push(b'O');
            key.extend_from_slice(&u64::from(i / 8).to_be_bytes());
            key.extend_from_slice(&1u32.to_be_bytes());
            key.extend_from_slice(&u64::from(i).to_be_bytes());
            key.extend_from_slice(&u64::from(i).to_be_bytes());
            e.insert(key, vec![v(u64::from(i) + 1, Some(b""), false)]);
        }
        Segment::new(seq, e)
    }

    /// Remediation plan NEW-4: a file says whether its hashes are keyed, and
    /// each reader takes only what it can check — a store without keys
    /// refuses a sealed store's file by name, and a sealed store refuses one
    /// written without its keys by name, before any hash is compared.
    #[test]
    fn each_reader_takes_only_the_files_whose_hashes_it_can_check() {
        let ar = sealing_at_rest();
        let seg = structural(3, 400);
        let keyed = write_segment_with(&seg, Some(std::sync::Arc::clone(&ar))).expect("keyed");
        let plain = write_segment(&seg);
        assert_eq!(read_segment_with(&keyed, Some(&ar)).expect("keyed reads").len(), 400);
        assert_eq!(read_segment(&plain).expect("plain reads").len(), 400);
        assert!(matches!(read_segment(&keyed), Err(SstError::Keyed)), "a keyless reader of a keyed file");
        assert!(
            matches!(read_segment_with(&plain, Some(&ar)), Err(SstError::Unkeyed)),
            "a sealed reader of an unkeyed file"
        );
        // Another store's integrity key does not verify this one's file.
        let stranger = sealing_at_rest();
        assert!(matches!(
            read_segment_with(&keyed, Some(&stranger)),
            Err(SstError::HashMismatch { at: u64::MAX })
        ));
        // An opt-in adopts the unkeyed file, which a sealed store never does
        // otherwise.
        ar.set_opting_in(true);
        assert_eq!(read_segment_with(&plain, Some(&ar)).expect("adopted").len(), 400);
    }

    /// Ledger L-2181: the key filter sits after the greatest key, inside the
    /// index region. A file with one is a file without one with the filter
    /// appended to that region, so a reader that predates the filter (329's,
    /// which parses the handles and the greatest key and stops) reads the
    /// same index from both, and the index hash and every reader accept it.
    #[test]
    fn a_key_filter_extends_the_index_region_a_reader_before_it_reads() {
        let seg = structural(3, 400);
        let plain = {
            // What this writer writes when it is not asked for a filter, and
            // what every build before the filter wrote.
            let mut w = SegmentWriter::sealing(seg.seq, None).expect("a writer");
            for (key, versions) in &seg.cloned_entries() {
                w.push(key, versions).expect("push");
            }
            w.finish()
        };
        let filtered = write_segment(&seg);
        let trust = Trust::of(None).expect("no keys");
        let region_of = |bytes: &[u8]| {
            let f = read_footer(bytes, &trust).expect("footer");
            verify_index(index_region(bytes, &f).expect("region"), &f).expect("the index hash covers the region");
            index_region(bytes, &f).expect("region").to_vec()
        };
        let (pr, fr) = (region_of(&plain), region_of(&filtered));
        assert!(fr.len() > pr.len(), "the filtered file carries a filter");
        assert!(fr.starts_with(&pr), "the filter is appended to the region a reader before it parses");
        assert!(fr[pr.len()..].starts_with(&crate::key_filter::TAG));
        let (ph, pm, pf) = read_index_max_and_filter(&pr, FORMAT_VERSION).expect("plain parses");
        let (fh, fm, ff) = read_index_max_and_filter(&fr, FORMAT_VERSION).expect("filtered parses");
        assert!(pf.is_none(), "a file without a filter reads as one");
        let ff = ff.expect("a filtered file reads its filter");
        assert_eq!(ph.len(), fh.len());
        assert!(ph.iter().zip(&fh).all(|(a, b)| a.first_key == b.first_key && a.offset == b.offset && a.len == b.len));
        assert_eq!(pm, fm, "the same greatest key");
        assert!(seg.cloned_entries().keys().all(|k| ff.may_contain(k)), "the filter holds every key the file does");
        // The whole-file reader takes both, to the same rows.
        assert_eq!(read_segment(&plain).expect("plain").cloned_entries(), read_segment(&filtered).expect("filtered").cloned_entries());
    }

    /// A tampered filter is caught by the index hash before a byte of it is
    /// parsed, as any other byte of the region is.
    #[test]
    fn a_tampered_key_filter_fails_the_index_hash() {
        let mut bytes = write_segment(&structural(3, 400));
        let f = read_footer(&bytes, &Trust::of(None).expect("no keys")).expect("footer");
        let last = (f.index_offset + f.index_len - 1) as usize;
        bytes[last] ^= 0x01;
        assert!(matches!(read_segment(&bytes), Err(SstError::HashMismatch { .. })));
    }

    /// A block's hash is bound to its segment and its place: a block moved
    /// into another file, even one hashed under the same rule, fails.
    #[test]
    fn a_block_moved_into_another_segment_does_not_verify() {
        let a = write_segment(&structural(3, 400));
        let mut b = write_segment(&structural(4, 400));
        // The first block of each starts at offset 0 and holds the same
        // bytes: only the segment its hash is bound to differs.
        let first = |bytes: &[u8]| {
            let f = read_footer(bytes, &Trust::of(None).expect("no keys")).expect("footer");
            let region = index_region(bytes, &f).expect("index");
            read_index(region).expect("handles")[0].clone()
        };
        let (ha, hb) = (first(&a), first(&b));
        assert_eq!((ha.offset, ha.len), (hb.offset, hb.len));
        let end = (ha.offset + ha.len) as usize;
        assert_eq!(a[..end], b[..end], "the same block bytes");
        b[..end + HASH_LEN].copy_from_slice(&a[..end + HASH_LEN]);
        assert!(matches!(read_segment(&b), Err(SstError::HashMismatch { at: 0 })), "a moved block verified");
    }

    /// Remediation plan M20, at segment decode: a file every hash of which
    /// verifies under the store's integrity key — what a writer holding that
    /// key and not the seal could make — still may not hold a value in the
    /// clear. A store that seals writes every value with something in it
    /// sealed, so the block that holds one is refused by name, both where a
    /// whole segment is read and where a paged read faults the block in. The
    /// structural rows beside it, empty values, are what it does write in the
    /// clear: a file of those alone reads.
    #[test]
    fn a_keyed_segment_holding_a_value_in_the_clear_is_refused_at_decode() {
        let ar = sealing_at_rest();
        let seg = structural(5, 50);
        let mut node = Vec::new();
        engram_key::KeyPrefix {
            realm: engram_key::Realm(1),
            namespace: engram_key::Namespace(1),
            kind: engram_key::Kind::NODE,
            partition: engram_key::Partition(0),
        }
        .encode_into(&mut node);
        node.extend_from_slice(&7u64.to_be_bytes());
        let mut entries = seg.cloned_entries();
        entries.insert(node.clone(), vec![v(99, Some(b"a value in the clear"), false)]);
        // Every hash keyed, and nothing sealed: a writer with the integrity
        // key and no seal.
        let keyed_in_the_clear = |entries: &BTreeMap<LogicalKey, Vec<Version>>| {
            let mut w = SegmentWriter::sealing(5, None).expect("a writer");
            w.digest = Digest::Keyed(ar.integrity().expect("the integrity key"));
            for (k, chain) in entries {
                w.push(k, chain).expect("push");
            }
            w.finish()
        };
        let file = keyed_in_the_clear(&entries);
        let structural_only = keyed_in_the_clear(&seg.cloned_entries());
        assert_eq!(
            read_segment_with(&structural_only, Some(&ar)).expect("structural rows are written in the clear").len(),
            50
        );
        match read_segment_with(&file, Some(&ar)) {
            Err(SstError::InTheClear { .. }) => {}
            other => panic!(
                "a keyed segment's value in the clear was not refused as one: {:?}",
                other.map(|s| s.len())
            ),
        }

        let path = temp_file("in-the-clear");
        std::fs::write(&path, &file).expect("write");
        let paged = crate::paged::PagedSegment::open_with(
            &path,
            crate::paged::BlockCache::new(1 << 20),
            Some(std::sync::Arc::clone(&ar)),
        )
        .expect("every hash verifies, so it opens");
        let read = paged.get_at(&node, u64::MAX);
        drop(paged);
        let _ = std::fs::remove_file(&path);
        match read {
            Err(SstError::InTheClear { .. }) => {}
            other => panic!(
                "a paged read served a keyed segment's value in the clear: {:?}",
                other.map(|v| v.and_then(|v| v.value))
            ),
        }
    }

    /// The plaintext refusal's measurement lever (remediation plan V12, RP8)
    /// takes the refusal away and nothing else: pulled, the file the test
    /// above refuses decodes whole, its value in the clear served, and the
    /// counters tell the arms apart in both directions. Every hash is still
    /// checked in either arm.
    #[cfg(feature = "plaintext-refusal-lever")]
    #[test]
    fn the_refusal_lever_takes_the_refusal_away_and_nothing_else() {
        use crate::levers::{NOT_REFUSING, REFUSING, with_plaintext_refusal};
        let ar = sealing_at_rest();
        let mut node = Vec::new();
        engram_key::KeyPrefix {
            realm: engram_key::Realm(1),
            namespace: engram_key::Namespace(1),
            kind: engram_key::Kind::NODE,
            partition: engram_key::Partition(0),
        }
        .encode_into(&mut node);
        node.extend_from_slice(&7u64.to_be_bytes());
        let mut entries = structural(5, 50).cloned_entries();
        entries.insert(node.clone(), vec![v(99, Some(b"a value in the clear"), false)]);
        let mut w = SegmentWriter::sealing(5, None).expect("a writer");
        w.digest = Digest::Keyed(ar.integrity().expect("the integrity key"));
        for (k, chain) in &entries {
            w.push(k, chain).expect("push");
        }
        let file = w.finish();
        let read = |refusing: bool, file: &[u8]| {
            engram_observe::with_trace(|| with_plaintext_refusal(refusing, || read_segment_with(file, Some(&ar))))
        };
        let fired = |t: &engram_observe::Trace, c: &str| t.counters().get(c).copied().unwrap_or(0);

        let (refused, on) = read(true, &file);
        assert!(
            matches!(refused, Err(SstError::InTheClear { .. })),
            "the refusing arm decoded a sealed store's value in the clear: {:?}",
            refused.map(|s| s.len())
        );
        assert!(fired(&on, REFUSING) > 0 && fired(&on, NOT_REFUSING) == 0, "the refusing arm counted {:?}", on.counters());

        let (served, off) = read(false, &file);
        let served = served.expect("the arm without the refusal decodes the file whole");
        assert_eq!(served.len(), 51, "every row, the one in the clear among them");
        assert!(fired(&off, NOT_REFUSING) > 0 && fired(&off, REFUSING) == 0, "the arm without counted {:?}", off.counters());

        let mut tampered = file.clone();
        let at = file.windows(20).position(|w| w == b"a value in the clear").expect("the value is in the block");
        tampered[at] ^= 1;
        assert!(
            matches!(read(false, &tampered).0, Err(SstError::HashMismatch { .. })),
            "the arm without the refusal still checks every block's hash"
        );
    }

    /// What the keyed hash and the log's beacon cost (remediation plan
    /// NEW-4's budget), in one binary, arms interleaved round by round,
    /// medians with their range. A measurement, not a gate:
    ///
    /// ```text
    /// cargo test --release -p engram-store --lib -- --ignored --nocapture integrity_cost
    /// ```
    #[test]
    #[ignore = "a measurement: run in release with --ignored --nocapture"]
    #[allow(clippy::disallowed_methods)]
    fn integrity_cost_of_the_keyed_hash_and_the_beacon() {
        use std::time::Instant;
        const ROWS: u32 = 200_000;
        const ROUNDS: usize = 7;
        fn spread(mut v: Vec<f64>) -> (f64, f64, f64) {
            v.sort_by(f64::total_cmp);
            (v[v.len() / 2], v[0], v[v.len() - 1])
        }
        fn report(what: &str, unit: &str, a: Vec<f64>, b: Vec<f64>) {
            let ((am, alo, ahi), (bm, blo, bhi)) = (spread(a), spread(b));
            eprintln!(
                "[integrity-cost] {what}: unkeyed {am:.1} {unit} ({alo:.1}-{ahi:.1}), keyed {bm:.1} {unit} \
                 ({blo:.1}-{bhi:.1}), {:+.1}%",
                (bm / am - 1.0) * 100.0
            );
        }
        let ar = sealing_at_rest();
        let seg = structural(3, ROWS);
        // Both arms warmed once: the integrity key is derived on first use.
        let _ = write_segment_with(&seg, Some(std::sync::Arc::clone(&ar))).expect("keyed");
        let _ = write_segment(&seg);
        let (mut wa, mut wb, mut ra, mut rb) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for _ in 0..ROUNDS {
            let t = Instant::now();
            let p = write_segment(&seg);
            wa.push(t.elapsed().as_nanos() as f64 / f64::from(ROWS));
            let t = Instant::now();
            let k = write_segment_with(&seg, Some(std::sync::Arc::clone(&ar))).expect("keyed");
            wb.push(t.elapsed().as_nanos() as f64 / f64::from(ROWS));
            assert_eq!(p.len(), k.len(), "the arms write files of one size");
            let t = Instant::now();
            assert_eq!(read_segment(&p).expect("plain").len(), ROWS as usize);
            ra.push(t.elapsed().as_nanos() as f64 / f64::from(ROWS));
            let t = Instant::now();
            assert_eq!(read_segment_with(&k, Some(&ar)).expect("keyed").len(), ROWS as usize);
            rb.push(t.elapsed().as_nanos() as f64 / f64::from(ROWS));
        }
        report("segment write, structural rows", "ns/row", wa, wb);
        report("segment read and verify, structural rows", "ns/row", ra, rb);

        // Records made durable as a group commit's syncer hands them to the
        // OS, no fsync: with a beacon per batch, and without.
        use engram_key::{Kind, Namespace, Partition, Realm};
        use engram_log::{CommitLog, Op, RoutingHeader, Wal};
        let dir = std::env::temp_dir().join(format!("engram-integrity-cost-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        const RECORDS: u32 = 40_000;
        for batch in [1u32, 8] {
            let (mut la, mut lb) = (Vec::new(), Vec::new());
            for round in 0..ROUNDS {
                for beacons in [false, true] {
                    let path = dir.join(format!("wal-{batch}-{round}-{beacons}"));
                    let (_, wal) = Wal::open(&path).expect("wal");
                    let mut log = CommitLog::new();
                    log.attach_sink(wal);
                    if beacons {
                        log.set_beacons(ar.beacon_mac().expect("mac"));
                    }
                    let t = Instant::now();
                    for i in 0..RECORDS {
                        let mut payload = 37u32.to_be_bytes().to_vec();
                        payload.extend_from_slice(&[b'O'; 37]);
                        payload[5..9].copy_from_slice(&i.to_be_bytes());
                        let header = RoutingHeader {
                            realm: Realm(1),
                            namespace: Namespace(1),
                            kind: Kind::INDEX_ENTRY,
                            partition: Partition(0),
                            op: Op::Put,
                            commit_ts: u64::from(i) + 1,
                            continues: false,
                        };
                        log.append(header, payload);
                        if (i + 1) % batch == 0 {
                            log.flush_to_os().expect("flush");
                        }
                    }
                    let per = t.elapsed().as_nanos() as f64 / f64::from(RECORDS / batch);
                    // Arm identity, both ways and from the file, outside the
                    // timing: one beacon per batch in the arm that writes
                    // them, none in the other — a beacon that was never
                    // written would otherwise report a cost of nothing.
                    drop(log);
                    let (_, written) = Wal::read(&path).expect("read the arm's log back");
                    let in_file = written.iter().filter(|e| engram_log::is_beacon(&e.header)).count();
                    assert_eq!(
                        in_file,
                        if beacons { (RECORDS / batch) as usize } else { 0 },
                        "batch {batch}, beacons {beacons}: the arm wrote another number of beacons"
                    );
                    assert_eq!(written.len() - in_file, RECORDS as usize, "batch {batch}, beacons {beacons}: the records");
                    if beacons {
                        lb.push(per);
                    } else {
                        la.push(per);
                    }
                }
            }
            report(&format!("a batch of {batch} record(s) made durable, no fsync"), "ns/batch", la, lb);
        }
        let _ = std::fs::remove_dir_all(&dir);

        // A blind-index marker bound to its row: one seal per row written,
        // one open per row a lookup takes.
        // Sealed by a key ring, as a serving build's markers are (remediation
        // plan L6: only the ring makes a sealer).
        let rng: std::sync::Arc<dyn engram_crypto::KeyRng> = std::sync::Arc::new(engram_crypto::SystemKeyRng::new());
        let ring = engram_crypto::KeyRing::new(
            std::sync::Arc::new(engram_crypto::LocalCustodian::new(vec![(1, [4; 32])], std::sync::Arc::clone(&rng))),
            std::sync::Arc::new(engram_crypto::MemoryKeyTable::new()),
            rng,
            engram_crypto::KeyRingConfig::default(),
        );
        ring.provision(Realm(1), 0).expect("a key");
        let mut sealer = ring.sealer(Realm(1)).expect("a sealer");
        let binding = vec![7u8; 23 + 8 + 29];
        let n = 100_000u32;
        let t = Instant::now();
        let mut last = None;
        for _ in 0..n {
            last = Some(sealer.seal_slice_bound(&[], &binding));
        }
        let seal = t.elapsed().as_nanos() as f64 / f64::from(n);
        let marker = last.expect("a marker");
        let dek = ring.key(sealer.key_id()).expect("the key");
        let t = Instant::now();
        for _ in 0..n {
            assert!(engram_crypto::open_bound(&dek, marker.as_bytes(), &binding).is_ok());
        }
        let open = t.elapsed().as_nanos() as f64 / f64::from(n);
        eprintln!("[integrity-cost] a blind marker bound to its row: seal {seal:.1} ns, open {open:.1} ns");
    }
}

#[cfg(test)]
mod flat_block_tests {
    //! A FLAT BLOCK READS AS THE DECODED BLOCK DID, AND REFUSES WHAT DECODING
    //! REFUSES, WITH THE SAME ERROR (ledger L-2391): the block cache holds a
    //! block's payload as on disk with an offset an entry, read in place, where
    //! it held the decoded entries. Every reader's answer is the decoder's, and
    //! the checks a block is read under are the decoder's, at every truncation
    //! and at every byte set to a value that breaks a length or a flag. Each
    //! version's flags byte is among the bytes set: `decode_entry` reads its
    //! value, sealed and at-rest bits and refuses no other, and the flat pass
    //! reads the same bits the same way, so a byte with unknown bits set
    //! (0x80, 0xff) reads alike in both.

    use super::*;
    use std::sync::Arc;

    fn v(ts: u64, value: Option<&[u8]>, sealed: bool, at_rest: bool) -> Version {
        Version {
            commit_ts: ts,
            value: value.map(Arc::from),
            sealed,
            at_rest,
        }
    }

    /// Entries of every shape a block holds: keys of 0, 1, 8 and 300 bytes (a
    /// two-byte length), chains of one to four versions, a tombstone, an empty
    /// value, a value of 200 bytes (a two-byte length), sealed and at-rest
    /// flags, and forty short rows.
    fn entries() -> Vec<(LogicalKey, Vec<Version>)> {
        let mut out = vec![
            (vec![], vec![v(1, Some(b"a"), false, false)]),
            (vec![1], vec![v(1, None, false, false)]),
            (vec![1, 2, 3, 4, 5, 6, 7, 8], vec![v(1, Some(b""), false, false), v(2, Some(b"bb"), true, false)]),
            (
                vec![2; 300],
                vec![
                    v(3, Some(&[7u8; 200]), false, true),
                    v(4, None, false, false),
                    v(5, Some(b"x"), false, true),
                    v(6, Some(b"yz"), true, true),
                ],
            ),
        ];
        for i in 0..40u8 {
            out.push((vec![3, i], vec![v(u64::from(i) + 1, Some(&[i; 17]), false, false)]));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    fn payload_of(entries: &[(LogicalKey, Vec<Version>)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut opened = crate::at_rest::RunKeys::default();
        for (k, vs) in entries {
            encode_entry(&mut out, k, vs, None, &mut opened).expect("no sealing");
        }
        out
    }

    fn read_whole(b: &FlatBlock) -> Vec<(LogicalKey, Vec<Version>)> {
        b.iter().map(|(k, vs)| (k.to_vec(), crate::Chain::Flat(vs).to_vec())).collect()
    }

    fn indexed(payload: &[u8], refuse: Option<u64>, newest: u64) -> Result<Vec<(LogicalKey, Vec<Version>)>, SstError> {
        index_payload(payload, refuse, newest).map(|b| read_whole(&b))
    }

    #[test]
    fn a_flat_block_reads_as_the_decoded_block_does() {
        let entries = entries();
        let payload = payload_of(&entries);
        let flat = index_payload(&payload, None, u64::MAX).expect("indexed");
        let decoded = decode_payload(&payload, None, None, u64::MAX).expect("decoded");
        assert_eq!(decoded, entries, "the fixture: decoding gives back what was encoded");
        assert_eq!(read_whole(&flat), decoded, "every entry and version, read in place");
        assert_eq!(flat.len(), entries.len());
        assert_eq!(
            flat.bytes(),
            payload.len() + 8 * entries.len(),
            "one allocation: the payload, and an entry's offset and its newest version's"
        );
        // Search and partition answer as a sorted slice of the keys does.
        let keys: Vec<&[u8]> = entries.iter().map(|(k, _)| k.as_slice()).collect();
        let extra: [Vec<u8>; 5] = [vec![0], vec![3], vec![3, 40], vec![2; 301], vec![255]];
        for p in keys.iter().map(|k| k.to_vec()).chain(extra) {
            assert_eq!(flat.search(&p), keys.binary_search(&p.as_slice()), "search {p:?}");
            assert_eq!(
                flat.partition_point(|k| k < p.as_slice()),
                keys.partition_point(|k| *k < p.as_slice()),
                "partition {p:?}"
            );
        }
        // Each chain's newest at every timestamp, and its last, as the vector's.
        for (i, (k, vs)) in entries.iter().enumerate() {
            assert_eq!(flat.key(i), k.as_slice());
            let flat_chain = crate::Chain::Flat(flat.entry(i).1);
            let resident = crate::Chain::Resident(vs);
            for ts in 0..=42 {
                assert_eq!(flat_chain.newest_at(ts), resident.newest_at(ts), "newest at {ts} of {k:?}");
            }
            assert_eq!(flat_chain.last(), resident.last(), "last of {k:?}");
            assert_eq!(flat_chain.len(), vs.len());
        }
    }

    #[test]
    fn a_flat_block_refuses_what_decoding_refuses_with_the_same_error() {
        let payload = payload_of(&entries());
        for n in 0..payload.len() {
            let cut = &payload[..n];
            assert_eq!(indexed(cut, None, u64::MAX), decode_payload(cut, None, None, u64::MAX), "truncated at {n}");
        }
        for at in 0..payload.len() {
            for byte in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
                let mut bad = payload.clone();
                bad[at] = byte;
                assert_eq!(
                    indexed(&bad, None, u64::MAX),
                    decode_payload(&bad, None, None, u64::MAX),
                    "byte {at} set to {byte:#x}"
                );
            }
        }
        for newest in [0u64, 1, 3, 5, 6, 40, 41] {
            assert_eq!(indexed(&payload, None, newest), decode_payload(&payload, None, None, newest), "newest {newest}");
        }
        let refused = indexed(&payload, Some(9), u64::MAX);
        assert_eq!(refused, Err(SstError::InTheClear { at: 9 }), "a value in the clear where the file is sealed");
        assert_eq!(refused, decode_payload(&payload, None, Some(9), u64::MAX));
    }
}
