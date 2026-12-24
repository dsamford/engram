//! The store's on-disk decoders, each driven by one input, and what each must
//! keep whatever the input is (remediation plan V3):
//!
//! - **the write-ahead log** ([`wal_replay`]), opened by the store's own
//!   replay, without keys and with them: refused or trimmed, never a panic,
//!   and a log the store opened opens again as the same log;
//! - **a segment file** ([`segment_decode`]), read whole, without keys and
//!   with them: refused or decoded, and what decodes writes back to the same
//!   segment;
//! - **a paged segment** ([`paged_decode`]), opened block by block as a
//!   paged store reads it: the same, and the same answer as the resident
//!   reader where both decode;
//! - **a record** ([`record_decode`]): the full decode, the projected one and
//!   the borrowed walk agree, and what decodes encodes back;
//! - **a log record's routing header** ([`log_header_decode`]): what decodes
//!   encodes to the same bytes;
//! - **a sealed index sidecar** ([`sealed_sidecar_open`]): refused, never a
//!   panic, and never opened as another graph's or as written over another
//!   sealed set or other parts of it.
//!
//! Test code only, shared so that the fuzzer and the regression suite check
//! one rule: each of those fuzz targets includes this file by path and calls
//! the function of its name, `fuzz_seeds.rs` replays the committed seeds
//! through the same functions, and `hostile.rs` the inputs the fuzzer found.
//! A function answers `Err` naming the rule an input broke; a panic in a
//! decoder is a broken rule too.
//!
//! # What a writer without keys can do
//!
//! The log's hash chain is unkeyed, and so are the hashes of a segment file a
//! store that does not seal writes: whoever can write the file can recompute
//! them. A mutated input fails them, and the decoders behind them are never
//! reached, so the first byte of a log or segment input can say to recompute
//! them first, as such a writer would ([`REHASH`]). A store that seals keys
//! every hash of its segments, so a segment such a writer re-hashed never
//! opens there; and it authenticates its log with keyed beacons, so it
//! replays only the records its beacons cover: a log such a writer
//! re-chained opens there only cut back to that prefix.
//!
//! # The keys
//!
//! One key ring, from a seeded generator, with every key the seeds were
//! sealed under made in one order ([`fresh_at_rest`]): the seed writer seals
//! under one such ring and a target opens under another, so a seed opens in
//! every run, and a crash reproduces from its input alone.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use engram_crypto::{DeterministicKeyRng, KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable};
use engram_key::{Namespace, Realm};
use engram_log::{CommitLog, HEADER_LEN, RoutingHeader, WAL_HEADER_LEN, Wal, is_beacon};
use engram_store::paged::{BlockCache, PagedSegment};
use engram_store::record::RecordWalk;
use engram_store::{AtRest, AtRestError, KeyView, Record, Segment, Store, get_property, sst, with_key_view};

/// The graph the seeds write and the sidecar target opens as its own.
pub const REALM: Realm = Realm(1);
/// Its namespace.
pub const NS: Namespace = Namespace(1);
/// Another namespace of the same realm, with keys of its own.
pub const OTHER_NS: Namespace = Namespace(2);
/// Another realm, with keys of its own.
pub const OTHER_REALM: Realm = Realm(2);
/// Every graph whose keys the ring holds, in the order they are made.
pub const GRAPHS: [(Realm, Namespace); 3] = [(REALM, NS), (REALM, OTHER_NS), (OTHER_REALM, NS)];
/// The range-index token the sidecar target's file is named for.
pub const SIDECAR_TOKEN: u32 = 7;
/// The parts of the sealed set of its graph the sidecar seeds are written
/// over: two segments, each by its seal sequence and greatest commit
/// timestamp.
pub const SIDECAR_PARTS: [(u64, u64); 2] = [(1, 4), (2, 9)];
/// The store clock every key is stamped with.
const NOW_MS: u64 = 1_000;

/// The first byte of a log or segment input: recompute every unkeyed hash in
/// it first, as a writer without keys can.
pub const REHASH: u8 = 0b01;
/// The first byte of a log input: open it as a paged directory's log, which
/// a checkpoint may have rotated, rather than as a whole history.
pub const ANCHORED: u8 = 0b10;

/// What a target made of its input, for the seed suite to hold each seed to:
/// whether it reached the decoder's answer rather than a refusal.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    /// Without keys — a store that does not seal — it decoded or opened.
    pub plain: bool,
    /// With the ring's keys — a store that seals — it decoded or opened.
    pub keyed: bool,
}

/// A key ring from the seeded generator, with the store's integrity key and
/// every [`GRAPHS`] key made, in that order. Two calls make the same keys.
pub fn fresh_at_rest() -> Arc<AtRest> {
    let rng = Arc::new(DeterministicKeyRng::from_seed(0x5eed));
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [7; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let at_rest = AtRest::new(ring, Arc::new(|| NOW_MS));
    at_rest.integrity().expect("the store's integrity key");
    for (realm, ns) in GRAPHS {
        // A sealed sidecar is sealed by the namespace's sealer, as a value
        // is: this makes every key a write to the graph would.
        at_rest.seal_sidecar(realm, ns, b"the keys", b"").expect("the graph's keys");
    }
    at_rest
}

/// The ring the targets open under: one per process, made once.
pub fn at_rest() -> Arc<AtRest> {
    static AT_REST: OnceLock<Arc<AtRest>> = OnceLock::new();
    Arc::clone(AT_REST.get_or_init(fresh_at_rest))
}

/// A directory of its own for one call, removed after it.
pub struct Scratch(PathBuf);

impl Scratch {
    /// A new, empty directory.
    pub fn new(tag: &str) -> Scratch {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-fuzz-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        Scratch(dir)
    }

    /// Where it is.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ── the write-ahead log ─────────────────────────────────────────────────────

/// The first byte says how ([`REHASH`], [`ANCHORED`]); the rest is the file.
/// Opened without keys and with them, the store refuses it or replays what of
/// it is whole — never a panic — and a log it opened, cut or not, opens again
/// over what the first open left as the same log: its length and head. With
/// the keys, the open leaves no record no keyed beacon covers.
pub fn wal_replay(data: &[u8]) -> Result<Outcome, String> {
    let Some((&mode, file)) = data.split_first() else {
        return Ok(Outcome::default());
    };
    let file = if mode & REHASH != 0 { rechain(file) } else { file.to_vec() };
    let anchored = mode & ANCHORED != 0;
    // A directory for each: a paged directory records the point its log
    // stands on (ledger L-2188), under the keys or hashed, and one opened
    // without keys is opened with them only by an opt-in.
    let (plain, keyed) = (Scratch::new("wal"), Scratch::new("wal-keyed"));
    Ok(Outcome {
        plain: replay_twice(plain.path(), &file, anchored, None)?,
        keyed: replay_twice(keyed.path(), &file, anchored, Some(at_rest()))?,
    })
}

/// The key a log the store opened is written under before it is opened
/// again: a write after the open must survive the next.
const PROBE: &[u8] = b"the key written after the open";

/// Open a store over `file`; if it opens, write once, close it and open it
/// again.
fn replay_twice(dir: &Path, file: &[u8], anchored: bool, keys: Option<Arc<AtRest>>) -> Result<bool, String> {
    let arm = if keys.is_some() { "with keys" } else { "without keys" };
    let wal = dir.join("engram.wal");
    std::fs::write(&wal, file).map_err(|e| format!("write the log: {e}"))?;
    let Ok(first) = open_store(dir, &wal, anchored, keys.clone()) else {
        return Ok(false);
    };
    // A write the store acknowledges after the open — synced, as every put
    // is — is in the log the next open replays: a header whose anchor the
    // store's own log did not start from had every such write cut as a torn
    // tail at the next open.
    let node = engram_key::KeyPrefix { realm: REALM, namespace: NS, kind: engram_key::Kind::NODE, partition: engram_key::Partition(0) };
    let wrote = first.put(&node, PROBE, engram_store::StoredValue::Plain(b"held".to_vec())).is_ok();
    let (len, head) = (first.log_len(), first.log_head());
    drop(first);
    if let Some(keys) = &keys {
        kept_only_what_a_keyed_beacon_covers(&wal, keys)?;
    }
    let again = open_store(dir, &wal, anchored, keys).map_err(|e| {
        format!("{arm}, a log the store opened at {len} records was refused at the next open: {e}")
    })?;
    if (again.log_len(), again.log_head()) != (len, head) {
        return Err(format!(
            "{arm}, a log the store opened at {len} records opened again at {} with another head",
            again.log_len()
        ));
    }
    if wrote && again.get(&node, PROBE).is_none() {
        return Err(format!("{arm}, a write the store acknowledged after the open was lost at the next"));
    }
    Ok(true)
}

/// The domain and layout of a log beacon, as `engram_log` writes one: its
/// payload is the magic, its kind, the chain's length before it and its MAC,
/// over the domain, that kind and length, and the chain's head before it.
const BEACON_DOMAIN: &[u8] = b"engram-wal-beacon-v1";
const BEACON_MAGIC: &[u8; 8] = b"ENGRBCN1";
const BEACON_PAYLOAD_LEN: usize = 8 + 1 + 8 + 32;

/// What a store with the keys left of a log in its file once it opened it:
/// no record, or records whose last is a beacon that authenticates under
/// the keys, checked here apart from the store's own walk. Its MAC covers
/// the chain's head before it, which covers every record before it; so a
/// last record that is no beacon, or a beacon that does not authenticate,
/// is a record the store kept that no keyed beacon covers.
fn kept_only_what_a_keyed_beacon_covers(wal: &Path, keys: &AtRest) -> Result<(), String> {
    let (anchor, records) =
        Wal::read(wal).map_err(|e| format!("with keys, the log the store opened does not read back: {e}"))?;
    let Some(last) = records.last() else {
        return Ok(());
    };
    if !is_beacon(&last.header) {
        return Err(format!("with keys, the store replayed records no beacon covers, to record {}", last.seq));
    }
    let head = records.len().checked_sub(2).map_or(anchor.prev_hash, |i| records[i].hash);
    let mac = keys.beacon_mac().map_err(|e| format!("the ring's beacon key: {e}"))?;
    let p = &last.payload;
    let authentic = p.len() == BEACON_PAYLOAD_LEN
        && p[..8] == BEACON_MAGIC[..]
        && matches!(p[8], 1 | 2)
        && p[9..17] == last.seq.to_be_bytes()
        && mac(&[BEACON_DOMAIN, &p[8..17], &head].concat())[..] == p[17..];
    if !authentic {
        return Err(format!("with keys, the store kept a log whose last beacon, record {}, does not authenticate", last.seq));
    }
    Ok(())
}

fn open_store(dir: &Path, wal: &Path, anchored: bool, keys: Option<Arc<AtRest>>) -> Result<Store, String> {
    if anchored {
        Store::open_paged_dir_with_wal_with(dir, 1 << 20, wal, keys).map(|(s, _)| s).map_err(|e| e.to_string())
    } else {
        Store::open_wal_with(wal, keys).map_err(|e| e.to_string())
    }
}

/// `file` with every record's chain hash recomputed from the one before it,
/// as anyone who can write the file can: the records after the header,
/// framed as the log frames them (`seq:8 header:22 len:4 payload hash:32`),
/// up to the first that does not frame or whose header does not decode.
pub fn rechain(file: &[u8]) -> Vec<u8> {
    const FIXED: usize = 8 + HEADER_LEN + 4;
    let mut out = file.to_vec();
    if out.len() < WAL_HEADER_LEN {
        return out;
    }
    // The header's anchor: magic(8), version(4), first_seq(8), prev_hash(32).
    let mut prev: [u8; 32] = out[20..52].try_into().expect("32 bytes");
    let mut at = WAL_HEADER_LEN;
    while at + FIXED <= out.len() {
        let seq = u64::from_be_bytes(out[at..at + 8].try_into().expect("8 bytes"));
        let Some(header) = RoutingHeader::decode(&out[at + 8..at + 8 + HEADER_LEN]) else {
            break;
        };
        let len = u32::from_be_bytes(out[at + 8 + HEADER_LEN..at + FIXED].try_into().expect("4 bytes")) as usize;
        let Some(end) = (at + FIXED + 32).checked_add(len).filter(|end| *end <= out.len()) else {
            break;
        };
        let hash = CommitLog::chain_hash(&prev, seq, &header, &out[at + FIXED..end - 32]);
        out[end - 32..end].copy_from_slice(&hash);
        prev = hash;
        at = end;
    }
    out
}

// ── segment files ───────────────────────────────────────────────────────────

/// The domains a format 5 segment file's hashes are computed under, as
/// `engram_store::sst` writes them.
const BLOCK_DOMAIN: &[u8] = b"engram-segment-block-v5\0";
const INDEX_DOMAIN: &[u8] = b"engram-segment-index-v5\0";
const FOOTER_DOMAIN: &[u8] = b"engram-segment-footer-v5\0";
/// Bytes from a file's end at which its format version starts: the version,
/// the magic and the footer's hash.
const VERSION_FROM_END: usize = 4 + 8 + 32;

/// The first byte says whether to re-hash ([`REHASH`]); the rest is the file.
/// Read whole, without keys and with them, it is refused or decoded — never
/// a panic — and what decodes writes back to a file that reads as the same
/// segment. What a writer without keys re-hashed never decodes with them.
pub fn segment_decode(data: &[u8]) -> Result<Outcome, String> {
    let Some((&mode, given)) = data.split_first() else {
        return Ok(Outcome::default());
    };
    let file = if mode & REHASH != 0 { rehash_segment(given) } else { given.to_vec() };
    let plain = match sst::read_segment_with(&file, None) {
        Ok(seg) => {
            rewrites_as_itself(&seg)?;
            true
        }
        Err(_) => false,
    };
    let keys = at_rest();
    let keyed = match sst::read_segment_with(&file, Some(&keys)) {
        Ok(seg) => {
            if file != given {
                return Err("a segment a writer without keys re-hashed decoded with the keys".into());
            }
            // Sealed again under the keys and read back, it holds the same.
            let sealed = sst::write_segment_with(&seg, Some(Arc::clone(&keys)))
                .map_err(|e| format!("a decoded segment could not be sealed again: {e}"))?;
            let back = sst::read_segment_with(&sealed, Some(&keys))
                .map_err(|e| format!("a segment sealed again did not read back: {e}"))?;
            if sst::write_segment(&back) != sst::write_segment(&seg) {
                return Err("a segment sealed again read back as another".into());
            }
            true
        }
        Err(_) => false,
    };
    Ok(Outcome { plain, keyed })
}

/// Written back without keys, `seg` reads as itself and writes the same bytes.
fn rewrites_as_itself(seg: &Segment) -> Result<(), String> {
    let bytes = sst::write_segment(seg);
    let back = sst::read_segment(&bytes).map_err(|e| format!("a decoded segment written back does not read: {e}"))?;
    if back.len() != seg.len() || sst::write_segment(&back) != bytes {
        return Err("a decoded segment written back reads as another".into());
    }
    Ok(())
}

/// The first byte says whether to re-hash ([`REHASH`]); the rest is the file,
/// opened block by block as a paged store reads it, without keys and with
/// them: refused or decoded — never a panic — and, where the resident reader
/// decodes it too, the same segment. What a writer without keys re-hashed
/// never opens with them.
pub fn paged_decode(data: &[u8]) -> Result<Outcome, String> {
    let Some((&mode, given)) = data.split_first() else {
        return Ok(Outcome::default());
    };
    let file = if mode & REHASH != 0 { rehash_segment(given) } else { given.to_vec() };
    let dir = Scratch::new("paged");
    let path = dir.path().join("seg-1.seg");
    std::fs::write(&path, &file).map_err(|e| format!("write the segment: {e}"))?;
    let paged = |keys: Option<Arc<AtRest>>| {
        PagedSegment::open_with(&path, BlockCache::new(1 << 20), keys)
            .map_err(|e| e.to_string())
            .and_then(|seg| seg.to_resident().map_err(|e| e.to_string()))
    };
    let plain = match paged(None) {
        Ok(seg) => {
            rewrites_as_itself(&seg)?;
            if let Ok(resident) = sst::read_segment(&file) {
                if sst::write_segment(&resident) != sst::write_segment(&seg) {
                    return Err("the paged reader and the resident reader read one file as two segments".into());
                }
            }
            true
        }
        Err(_) => false,
    };
    let keyed = match paged(Some(at_rest())) {
        Ok(seg) => {
            if file != given {
                return Err("a segment a writer without keys re-hashed opened paged with the keys".into());
            }
            // Its values are still sealed as they are on disk; written back
            // as they are, it reads as itself.
            rewrites_as_itself(&seg)?;
            true
        }
        Err(_) => false,
    };
    Ok(Outcome { plain, keyed })
}

/// `file` with every hash a writer without keys can compute recomputed:
/// each block's the index locates, the index region's and the footer's,
/// under the rule the footer's format version names — format 5's unkeyed
/// rule, whatever its flags say, or the plain BLAKE3 of formats 2 to 4.
pub fn rehash_segment(file: &[u8]) -> Vec<u8> {
    let mut out = file.to_vec();
    if out.len() < VERSION_FROM_END {
        return out;
    }
    let vat = out.len() - VERSION_FROM_END;
    let version = u32::from_le_bytes(out[vat..vat + 4].try_into().expect("4 bytes"));
    let footer_len = match version {
        2 => 84,
        3 | 4 => 100,
        5 => 136,
        _ => return out,
    };
    if out.len() < footer_len {
        return out;
    }
    let footer = out.len() - footer_len;
    let field = |b: &[u8], at: usize| u64::from_le_bytes(b[footer + at..footer + at + 8].try_into().expect("8 bytes"));
    let (index_offset, index_len, seq) = (field(&out, 0), field(&out, 8), field(&out, 16));
    let legacy = version < 5;
    let region = usize::try_from(index_offset)
        .ok()
        .zip(usize::try_from(index_len).ok())
        .and_then(|(at, len)| Some(at..at.checked_add(len)?))
        .filter(|r| r.end <= out.len());
    if let Some(region) = region {
        for (offset, len) in index_blocks(&out[region.clone()]) {
            let Some(end) = offset.checked_add(len).filter(|end| end.checked_add(32).is_some_and(|e| e <= out.len()))
            else {
                continue;
            };
            let hash = if legacy {
                *blake3::hash(&out[offset..end]).as_bytes()
            } else {
                keyless(BLOCK_DOMAIN, &[&seq.to_le_bytes(), &(offset as u64).to_le_bytes(), &out[offset..end]])
            };
            out[end..end + 32].copy_from_slice(&hash);
        }
        if !legacy {
            // index_offset, index_len, seq, entry_count, max_commit_ts,
            // tombstones, versions: then the index region's hash.
            let hash = keyless(INDEX_DOMAIN, &[&seq.to_le_bytes(), &out[region]]);
            out[footer + 56..footer + 88].copy_from_slice(&hash);
        }
    }
    let hashed = footer_len - 32;
    let hash = if legacy {
        *blake3::hash(&out[footer..footer + hashed]).as_bytes()
    } else {
        keyless(FOOTER_DOMAIN, &[&out[footer..footer + hashed]])
    };
    out[footer + hashed..].copy_from_slice(&hash);
    out
}

/// A format 5 part's unkeyed hash under `domain`.
fn keyless(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// Each block's `(offset, len)` as an index region names them, as far as it
/// parses: a varint count, then per block a varint key length, the key, and
/// the offset and length as little-endian `u64`s.
fn index_blocks(region: &[u8]) -> Vec<(usize, usize)> {
    fn uvarint(b: &[u8], at: &mut usize) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *b.get(*at)?;
            *at += 1;
            v |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
    let mut out = Vec::new();
    let mut at = 0usize;
    let Some(count) = uvarint(region, &mut at) else {
        return out;
    };
    for _ in 0..count {
        let Some(key_len) = uvarint(region, &mut at).and_then(|n| usize::try_from(n).ok()) else {
            break;
        };
        let Some(fields) = at.checked_add(key_len).and_then(|k| region.get(k..k.checked_add(16)?)) else {
            break;
        };
        let offset = u64::from_le_bytes(fields[..8].try_into().expect("8 bytes"));
        let len = u64::from_le_bytes(fields[8..].try_into().expect("8 bytes"));
        at += key_len + 16;
        if let (Ok(offset), Ok(len)) = (usize::try_from(offset), usize::try_from(len)) {
            out.push((offset, len));
        }
    }
    out
}

// ── records ─────────────────────────────────────────────────────────────────

/// The first byte picks which of the record's properties a projected decode
/// asks for — bit `i % 8` the `i`th its walk reads — and one it does not
/// hold is always asked for too; the rest is the record. The full decode,
/// the projected one, the borrowed walk and the one-property read agree:
/// where the full decode takes a record the projected one takes it too, with
/// the asked-for properties exactly; and what the full decode takes encodes
/// back to a record that decodes the same, to the same bytes when its
/// properties were in the order the encoder writes them.
pub fn record_decode(data: &[u8]) -> Result<Outcome, String> {
    let Some((&mask, buf)) = data.split_first() else {
        return Ok(Outcome::default());
    };
    let walked: Vec<(u32, Vec<u8>)> = match RecordWalk::new(buf) {
        Ok(walk) => walk.map_while(Result::ok).map(|(id, v)| (id.0, v.to_vec())).collect(),
        Err(_) => Vec::new(),
    };
    let held: std::collections::BTreeSet<u32> = walked.iter().map(|(id, _)| *id).collect();
    let mut want: Vec<u32> =
        walked.iter().enumerate().filter(|(i, _)| (mask >> (i % 8)) & 1 == 1).map(|(_, (id, _))| *id).collect();
    if let Some(absent) = (0..=u32::MAX).find(|id| !held.contains(id)) {
        want.push(absent);
    }
    let full = Record::decode(buf);
    let projected = Record::decode_projected(buf, &want);
    let Ok(full) = full else {
        return Ok(Outcome::default());
    };
    let projected = projected.map_err(|e| format!("the full decode took a record the projected one refused: {e:?}"))?;
    let expect: Vec<(u32, &[u8])> =
        full.iter().filter(|(id, _)| want.contains(&id.0)).map(|(id, v)| (id.0, v)).collect();
    let got: Vec<(u32, &[u8])> = projected.iter().map(|(id, v)| (id.0, v)).collect();
    if got != expect {
        return Err(format!("a projected decode of {want:?} answered {got:?} where the full one holds {expect:?}"));
    }
    // The walk reads every property the full decode does, and finishes clean.
    let mut by_walk: Vec<(u32, &[u8])> = walked.iter().map(|(id, v)| (*id, v.as_slice())).collect();
    by_walk.sort();
    let all: Vec<(u32, &[u8])> = full.iter().map(|(id, v)| (id.0, v)).collect();
    if by_walk != all {
        return Err("the borrowed walk read other properties than the full decode".into());
    }
    let mut walk = RecordWalk::new(buf).map_err(|e| format!("the walk refused a record the decode took: {e:?}"))?;
    for item in walk.by_ref() {
        item.map_err(|e| format!("the walk refused a record the decode took: {e:?}"))?;
    }
    walk.finish().map_err(|e| format!("the walk of a record the decode took did not finish clean: {e:?}"))?;
    for (id, value) in full.iter() {
        if get_property(buf, id).as_deref() != Some(value) {
            return Err(format!("reading property {} alone answered other than the decode", id.0));
        }
    }
    let bytes = full.encode();
    if Record::decode(&bytes).as_ref() != Ok(&full) {
        return Err("a decoded record encoded back decodes as another".into());
    }
    let ascending = walked.windows(2).all(|w| w[0].0 < w[1].0);
    if ascending && bytes != buf {
        return Err("a record in the encoder's order encoded back to other bytes".into());
    }
    Ok(Outcome { plain: true, keyed: false })
}

// ── a log record's routing header ───────────────────────────────────────────

/// The input is the header's bytes. What decodes encodes back to them, and
/// what is refused is not a header's length or carries no op the log knows.
pub fn log_header_decode(data: &[u8]) -> Result<Outcome, String> {
    match RoutingHeader::decode(data) {
        Some(h) => {
            if h.encode().as_slice() != data {
                return Err(format!("a routing header decoded as {h:?} encodes to other bytes"));
            }
            Ok(Outcome { plain: true, keyed: false })
        }
        None if data.len() == HEADER_LEN && matches!(data[13] & 0x7f, 1 | 2) => {
            Err("a routing header of the right length with a known op was refused".into())
        }
        None => Ok(Outcome::default()),
    }
}

// ── a sealed index sidecar ──────────────────────────────────────────────────

/// A range-index sidecar's file name for `token` of the graph `(realm, ns)`.
pub fn sidecar_name(realm: Realm, ns: Namespace, token: u32) -> String {
    engram_store::index_sidecar_name(realm, ns, token)
}

/// A sealed set's parts as a sidecar's header holds them: their count, four
/// bytes, then each part's seal sequence and greatest commit timestamp,
/// eight bytes each, all little-endian.
pub fn sidecar_parts(parts: &[(u64, u64)]) -> Vec<u8> {
    let mut out = (parts.len() as u32).to_le_bytes().to_vec();
    for (seq, max_commit_ts) in parts {
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&max_commit_ts.to_le_bytes());
    }
    out
}

/// What a sealed sidecar's envelope is bound to, as the store binds it: the
/// name its file is found under, a NUL, the sealed set of its graph it
/// claims, a NUL, and that set's parts as its header holds them
/// ([`sidecar_parts`]). Written out here because the store keeps its own
/// private; a sidecar the store sealed must open through it, which the seed
/// suite holds.
pub fn sealed_sidecar_binding(name: &str, set: u64, parts: &[(u64, u64)]) -> Vec<u8> {
    let mut out = name.as_bytes().to_vec();
    out.push(0);
    out.extend_from_slice(&set.to_le_bytes());
    out.push(0);
    out.extend_from_slice(&sidecar_parts(parts));
    out
}

/// The input is a sealed index sidecar's body, what follows the file's
/// magic: the sealed set of its graph it claims, eight bytes, the parts of
/// that set ([`sidecar_parts`]), then the envelope, found under the graph
/// [`REALM`]/[`NS`]'s name for [`SIDECAR_TOKEN`]. Parts that are not the
/// set's are refused before anything is opened, as a store refuses them.
/// Opened through `AtRest::open_sidecar`, bound to that name, that set and
/// those parts as a store that seals opens it at boot, it is refused or
/// opened, never a panic; and it never opens as another graph's — under
/// another graph's name, under another graph's key with its own name, under
/// another token's name, or through a key view that does not name its graph
/// — nor as written over another set or other parts.
pub fn sealed_sidecar_open(data: &[u8]) -> Result<Outcome, String> {
    // Too short to hold the set and the parts it counts: the store adopts
    // nothing from it.
    let Some((set, rest)) = data.split_first_chunk::<8>() else {
        return Ok(Outcome::default());
    };
    let set = u64::from_le_bytes(*set);
    let Some((count, mut envelope)) = rest.split_first_chunk::<4>() else {
        return Ok(Outcome::default());
    };
    let count = u32::from_le_bytes(*count) as usize;
    if envelope.len() / 16 < count {
        return Ok(Outcome::default());
    }
    let mut parts = Vec::with_capacity(count);
    for _ in 0..count {
        let Some((seq, after)) = envelope.split_first_chunk::<8>() else {
            return Ok(Outcome::default());
        };
        let Some((max_commit_ts, after)) = after.split_first_chunk::<8>() else {
            return Ok(Outcome::default());
        };
        parts.push((u64::from_le_bytes(*seq), u64::from_le_bytes(*max_commit_ts)));
        envelope = after;
    }
    if Store::sealed_set_id_of(&parts) != set {
        return Ok(Outcome::default());
    }
    let keys = at_rest();
    let own = sidecar_name(REALM, NS, SIDECAR_TOKEN);
    let bound = sealed_sidecar_binding(&own, set, &parts);
    let opened = match keys.open_sidecar(REALM, NS, &bound, envelope) {
        Ok(Some(plain)) => Some(plain),
        Ok(None) => return Err("a sidecar opened as shredded, under keys no shred has touched".into()),
        Err(_) => None,
    };
    for (realm, ns) in [(REALM, OTHER_NS), (OTHER_REALM, NS)] {
        for name in [sidecar_name(realm, ns, SIDECAR_TOKEN), own.clone()] {
            if keys.open_sidecar(realm, ns, &sealed_sidecar_binding(&name, set, &parts), envelope).is_ok() {
                return Err(format!("a sidecar opened as {realm:?}/{ns:?}'s under the name {name}"));
            }
        }
    }
    let renamed = sidecar_name(REALM, NS, SIDECAR_TOKEN + 1);
    if keys.open_sidecar(REALM, NS, &sealed_sidecar_binding(&renamed, set, &parts), envelope).is_ok() {
        return Err(format!("a sidecar opened under another token's name, {renamed}"));
    }
    // One that opens as written over the set it claims opens over no other,
    // and not as written over other parts of it. One claiming a set it was
    // not written over is refused under that set, as a store refuses it, and
    // may still open under the set it was written over, which is no breach:
    // a store reads the set from the file.
    let other_set = set ^ 1;
    if opened.is_some() && keys.open_sidecar(REALM, NS, &sealed_sidecar_binding(&own, other_set, &parts), envelope).is_ok() {
        return Err(format!("a sidecar written over set {set} opened as written over set {other_set}"));
    }
    let mut other_parts = parts.clone();
    match other_parts.first_mut() {
        Some(first) => first.1 ^= 1,
        None => other_parts.push((1, 1)),
    }
    if opened.is_some() && keys.open_sidecar(REALM, NS, &sealed_sidecar_binding(&own, set, &other_parts), envelope).is_ok() {
        return Err(format!("a sidecar written over the parts {parts:?} opened as written over {other_parts:?}"));
    }
    let viewed = with_key_view(KeyView::statement((REALM, OTHER_NS), &[]), || keys.open_sidecar(REALM, NS, &bound, envelope));
    match (&opened, viewed) {
        (_, Ok(_)) => return Err("a sidecar opened through a key view that does not name its graph".into()),
        (Some(_), Err(e)) if !matches!(e, AtRestError::OutsideView { .. }) => {
            return Err(format!("a sidecar's key was asked for through a view that does not name its graph: {e}"));
        }
        _ => {}
    }
    let Some(plain) = opened else {
        return Ok(Outcome::default());
    };
    // Sealed again, it opens to the same image.
    let sealed = keys
        .seal_sidecar(REALM, NS, &bound, &plain)
        .map_err(|e| format!("an opened sidecar could not be sealed again: {e}"))?;
    match keys.open_sidecar(REALM, NS, &bound, &sealed) {
        Ok(Some(again)) if again == plain => Ok(Outcome { plain: false, keyed: true }),
        _ => Err("a sidecar sealed again did not open to the same image".into()),
    }
}
