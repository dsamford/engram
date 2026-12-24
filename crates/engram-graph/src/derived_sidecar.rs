//! §5.4 — the derived bases, persisted, so a restart does not re-earn them.
//!
//! # What this closes
//!
//! §5.2 makes the CSR a by-product of compaction, so a healthy server stops
//! rebuilding it *during* a process's life. It does nothing for the START of
//! one: at official LDBC SF1 a cold server pays a ~43.2 s warm walking 17.26M
//! adjacency rows across ~32 buckets, plus the membership bases. Without this
//! item Phase 5 is a process-lifetime cache rather than a property of the
//! store.
//!
//! # Why a SIDECAR and not a segment field
//!
//! Three reasons, and the second is the one that decides it.
//!
//! 1. **No segment-format change.** The programme's format register stays at
//!    exactly one additive touch (the v3 footer).
//! 2. **A stale sidecar is DISCARDABLE, not fatal.** This is the genuinely
//!    dangerous item in the whole plan: a stale persisted CSR is a *wrong
//!    answer with a valid checksum* — it answers a traversal with a subset,
//!    silently. In a segment there is nowhere to put that failure except a
//!    panic or a lie. A sidecar that fails its vintage check is simply deleted
//!    and rebuilt, so the worst case degrades to today's behaviour.
//! 3. **The discipline is proven in-tree.** `ensure_range_index_scoped`
//!    already loads a persisted index only while its vintage holds and falls
//!    through to a build otherwise. This is that mechanism, with a stronger
//!    vintage.
//!
//! # The vintage, and why it is not a timestamp
//!
//! `(compaction stamp, sealed-set id)`. The stamp alone cannot detect a segment
//! added, removed or re-merged underneath the sidecar — every one of those
//! leaves the clock where it was and every one makes the sidecar describe rows
//! the store no longer holds. So the sealed set's own identity
//! (`Store::sealed_set_id`) is what must match, and the stamp rides along as
//! the value the base is published AT.
//!
//! # v2: one RECORD at a time, and the SPARSE directory (2026-09-04)
//!
//! v1 was one body, one hash, read whole: `std::fs::read` of the file, BLAKE3
//! over all of it, then every table decoded into memory before the first was
//! published — and each table's row directory was the DENSE form, one `u32`
//! per node id. On the production mirror that file was ~4.9 GB (318 tables
//! over ~3.4M ids), and adoption held the file bytes AND the decoded vectors
//! at once: the pod was OOMKilled three times within a minute of start at the
//! 12Gi Neo4j-parity limit, each time right after "adopted 319 derived
//! structure(s)", with no client connected. Steady state was a third of that.
//!
//! v2 stores each table as its own hashed RECORD with the sparse directory
//! (`RowIndex::parts`: ids/8 bytes of bits + 4 bytes per non-empty
//! node), a table of contents at the end, and a fixed footer. The reader
//! verifies the footer and the TOC hash, then reads, verifies and decodes ONE
//! record at a time; the writer appends one record at a time. Memory at
//! adoption is one table, not the file. The safety contract is unchanged in
//! kind: every length read from disk is checked against bytes that exist, a
//! record's hash is verified before any of its lengths are trusted, the TOC
//! hash covers the vintage fields, and any mismatch REFUSES — a corrupt record
//! stops adoption at that record (what was adopted before it was verified on
//! its own), and the rest is built on first use.
//!
//! # v3: bound to its graph (remediation plan NEW-5, 2026-09-29)
//!
//! v2's TOC hash covered the stamp, the sealed-set id and the TOC, and the
//! sealed-set id is STORE-WIDE: two graphs sharing a store write the same one.
//! So nothing in a file named its graph but the file's name, and tenant A's
//! file renamed to tenant B's name verified, matched B's vintage, and was
//! adopted — B answered traversals with A's topology, every checksum intact.
//! v3 hashes the graph's key prefix (its realm and namespace) into the TOC
//! hash, and the reader hashes the prefix it is opening for: a file written
//! for any other graph does not verify, and is refused like a corrupt one.
//!
//! The hash is unkeyed, so what it refuses is a file moved or copied into
//! another graph's place, not one whose hash was recomputed by someone who
//! can write the directory.
//!
//! # v4: a MAC in a store sealed at rest (remediation plan NEW-5, 2026-10-05)
//!
//! In a store sealed at rest the table of contents' check is a MAC under the
//! graph's own key ([`engram_store::at_rest::StructureMac`]: the namespace's
//! own key, with the realm and namespace bound in), not a hash anyone can
//! recompute. Every record's BLAKE3 is listed in the table of contents, so
//! the MAC covers every record too. A writer who can change the directory
//! but holds no key can no longer make a file this graph adopts: not by
//! renaming another graph's file, nor by recomputing its check for this
//! graph's prefix, nor by writing one of its own. A footer flag says which
//! check a file carries, and a store that seals refuses a file without the
//! MAC by name — it writes none. A store that does not seal keeps the
//! unkeyed hash, and refuses a keyed file it holds no key to check.
//!
//! The table of contents also records the prefix of the graph that wrote it,
//! so a file that does not verify is reported as another graph's file rather
//! than as corrupt when that is what it is. The record is a report and not
//! the check: the check is the hash or the MAC, over the prefix of the graph
//! reading the file.
//!
//! # A marked membership of every node (ledger L-2009, 2026-10-27)
//!
//! The membership of every node, the one an unlabelled `MATCH (n)` reads, is
//! a record of its own kind, `KIND_EVERY_NODE`. Earlier builds of this format
//! wrote it as a label's membership of token `u32::MAX`, and a paged
//! compaction of theirs emitted it from label rows, which name no node
//! record: its file could hold it empty, or short of the nodes made before
//! that compaction, and a start that adopted such a file wrote it back as it
//! stood. A reader cannot tell such a record from a whole one: the adoption
//! holds it to the label memberships and relationships in its file
//! (`Graph::adopt_derived_sidecar`), and a node none of them names, an
//! unlabelled one, could be missing unseen. This build builds that
//! membership only from the graph's node records and writes it as
//! `KIND_EVERY_NODE`; the adoption leaves out the earlier form, whatever it
//! holds, at one build of that membership per graph after an upgrade. A
//! build before this one reads this build's file up to that record, which it
//! writes last, refuses it as malformed, and writes the file again.
//!
//! No version bump: every other record of an earlier build's file is
//! adopted as before, where a new version would refuse the file whole.
//!
//! # The segments of its set (ledger L-2208, 2026-11-10)
//!
//! The vintage names the sealed set by an identity, a hash of each segment's
//! seal sequence and greatest commit timestamp, and nothing else: a set with
//! one more segment, or with two young segments merged into one, is another
//! identity, and the file was refused. On a loaded server a segment is sealed every
//! four to five minutes, so a file was refused at every restart. The file
//! now records those segments too, as its last record, `KIND_SEGMENTS`: a
//! start that finds the set moved on checks that the list hashes to the
//! file's identity, and adopts the file while every segment it names still
//! stands, as itself or inside a young merge's output, the bases caught up
//! over every segment it does not name (`Graph::adopt_derived_sidecar`). The
//! table of contents lists the record's hash, so its check covers it. A build
//! before this one stops adopting at the record, which comes last, having
//! adopted every base before it.

use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use engram_observe::{counted, sometimes};

use crate::{RowIndex, SlimAdj};

/// `"EGDS"` — engram graph derived sidecar.
const MAGIC: [u8; 4] = *b"EGDS";
/// Bumping this refuses every older sidecar, which is always safe: the reader
/// rebuilds. There is deliberately no compatibility shim — the file is a cache
/// whose only cost of loss is a rebuild, so an old one is never worth reading.
/// v3 binds the file to its graph ([`toc_hash`]); v4 keys that check in a
/// store sealed at rest and records its writer's prefix. A v3 file is refused
/// as another version rather than as a check that fails. v5 (ledger L-2565)
/// has v4's layout and refuses every v4 file for what it may hold: its writer
/// copied the memberships and adjacency tables its graph held in memory, and
/// a build before ledgers L-2550 and L-2550b could hold a membership without
/// a node of the label, or a table without a relationship, for as long as it
/// stood. Nothing in such a file says so.
const VERSION: u32 = 5;
/// The version before, whose footer is laid out as this one's: a file of it
/// is read for its stamp alone ([`footer_stamp`]), never adopted.
const EARLIER_VERSION: u32 = 4;
/// stamp u64 | sealed_id u64 | toc_offset u64 | toc_len u64 | toc_hash 32 |
/// keyed u32 | MAGIC 4 | VERSION 4
const FOOTER_LEN: usize = 8 + 8 + 8 + 8 + 32 + 4 + 4 + 4;
/// The domain a keyed table of contents is MACed in.
const TOC_MAC_DOMAIN: &[u8] = b"engram-derived-sidecar-toc-v5";
/// A record's kind byte in the TOC.
const KIND_ADJ: u8 = 1;
const KIND_MEMBERS: u8 = 2;
/// The membership of every node, written by a build that builds it only from
/// its graph's node records (ledger L-2009; see the module documentation).
/// A `KIND_MEMBERS` record of token `u32::MAX` is one an earlier build wrote.
const KIND_EVERY_NODE: u8 = 3;
/// The segments of the sealed set the file was written over, each by its
/// seal sequence and greatest commit timestamp (ledger L-2208; see the module
/// documentation). Written last.
const KIND_SEGMENTS: u8 = 4;

/// Whether the segments of an older set a file names, each by its seal
/// sequence and greatest commit timestamp, still stand for a file stamped
/// at the second argument ([`SidecarReader::open_reporting_or_older`]).
pub(crate) type SetStands<'a> = dyn Fn(&[(u64, u64)], u64) -> bool + 'a;
/// The most bytes one record may claim — a corrupt TOC entry must not reserve
/// a gigabyte before its bytes are read; a real record is far under this.
const MAX_RECORD_LEN: u64 = 4 << 30;

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn u32(&mut self) -> Option<u32> {
        let e = self.at.checked_add(4)?;
        let v = u32::from_le_bytes(self.b.get(self.at..e)?.try_into().ok()?);
        self.at = e;
        Some(v)
    }
    fn u64(&mut self) -> Option<u64> {
        let e = self.at.checked_add(8)?;
        let v = u64::from_le_bytes(self.b.get(self.at..e)?.try_into().ok()?);
        self.at = e;
        Some(v)
    }
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.at)?;
        self.at += 1;
        Some(v)
    }
    fn bytes(&mut self, n: usize) -> Option<&[u8]> {
        let e = self.at.checked_add(n)?;
        let s = self.b.get(self.at..e)?;
        self.at = e;
        Some(s)
    }
    /// A length read from the file is ATTACKER-SHAPED in the same sense a
    /// corrupt block is: it must never be used to reserve memory before the
    /// bytes behind it are known to exist. `with_capacity(n)` on a corrupt
    /// length is an OOM, not a refusal.
    fn len_within(&self, n: usize, unit: usize) -> bool {
        n.checked_mul(unit)
            .is_some_and(|bytes| self.b.len().saturating_sub(self.at) >= bytes)
    }
    fn done(&self) -> bool {
        self.at == self.b.len()
    }
}

/// One table-of-contents entry: where a record is, how long, and its hash.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TocEntry {
    kind: u8,
    offset: u64,
    len: u64,
    hash: [u8; 32],
}

/// What a sidecar's table of contents is checked with.
#[derive(Clone, Debug)]
pub(crate) enum TocKey {
    /// An unkeyed BLAKE3: the store does not seal at rest and holds no key.
    /// What it refuses is a file damaged, or moved into another graph's
    /// place — not one whose check was recomputed.
    Unkeyed,
    /// A MAC under the graph's own key: the store seals at rest, and a writer
    /// without its keys cannot make a file it accepts.
    Keyed(engram_store::at_rest::StructureMac),
}

impl TocKey {
    /// The footer's flag for a file checked this way.
    fn flag(&self) -> u32 {
        match self {
            TocKey::Unkeyed => 0,
            TocKey::Keyed(_) => 1,
        }
    }
}

/// The TOC check: over the stamp, the sealed-set id, the footer's keyed flag,
/// the graph's key prefix (length first) and the TOC — BLAKE3, or the
/// graph's MAC in a store sealed at rest. The writer checks its own graph's
/// prefix and the reader the prefix of the graph it opens for, so a file
/// written for another graph fails here — whatever it is named. The length
/// keeps a prefix and the TOC after it from being re-split into another pair.
fn toc_hash(key: &TocKey, stamp: u64, sealed_id: u64, prefix: &[u8], toc: &[u8]) -> [u8; 32] {
    let mut bytes = Vec::with_capacity(8 + 8 + 4 + 4 + prefix.len() + toc.len());
    bytes.extend_from_slice(&stamp.to_le_bytes());
    bytes.extend_from_slice(&sealed_id.to_le_bytes());
    bytes.extend_from_slice(&key.flag().to_le_bytes());
    bytes.extend_from_slice(&(prefix.len() as u32).to_le_bytes());
    bytes.extend_from_slice(prefix);
    bytes.extend_from_slice(toc);
    match key {
        TocKey::Unkeyed => *blake3::hash(&bytes).as_bytes(),
        TocKey::Keyed(mac) => mac.mac(TOC_MAC_DOMAIN, &bytes),
    }
}

/// The prefix a TOC records for its writer, read without trusting the TOC:
/// `None` when it does not hold one. For naming a refusal only.
fn toc_writer(toc: &[u8]) -> Option<&[u8]> {
    let n = u32::from_le_bytes(toc.get(..4)?.try_into().ok()?) as usize;
    toc.get(4..4usize.checked_add(n)?)
}

/// The file this graph's sidecar lives in. One file per graph, named by the
/// realm/namespace prefix so two graphs in one data directory cannot
/// collide — the mistake that would make a sidecar describe another
/// tenant's rows and pass every checksum. The name keeps two graphs' files
/// apart; it is the prefix in the TOC hash that makes a file renamed from
/// one to the other fail to verify.
pub fn sidecar_path(dir: &Path, prefix: &[u8]) -> PathBuf {
    let mut name = String::from("derived-");
    for b in prefix {
        name.push_str(&format!("{b:02x}"));
    }
    name.push_str(".dsc");
    dir.join(name)
}

/// A derived sidecar a start refused as ahead of its store — stamped above
/// the clock the store opened at — and could not take out of a later start's
/// way, or not durably. That start hands out the timestamps between its
/// clock and the stamp again, and a later one whose clock reaches the stamp,
/// through those commits replayed or another tenant's, would adopt the file:
/// bases holding what the store does not have, and short of what was written
/// at the reused timestamps. So a start refuses to serve over it
/// (`Graph::try_adopt_derived_sidecar`,
/// `set_aside_derived_sidecar_ahead_of_its_store`), and names it, and where
/// it was left, for the operator.
#[derive(Debug)]
pub struct RefusedSidecarKept {
    /// The file.
    pub path: PathBuf,
    /// Its stamp.
    pub stamp: u64,
    /// The clock the store opened at, below the stamp.
    pub clock: u64,
    /// Where the file was left.
    pub left: SidecarLeft,
    /// Why it could be neither removed nor renamed aside, or why its
    /// directory could not be synced after it was.
    pub error: io::Error,
}

/// Where a refused derived sidecar was left when it could not be taken out
/// of a later start's way durably ([`RefusedSidecarKept`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarLeft {
    /// In its place: neither removed nor renamed aside.
    InPlace,
    /// Removed, but its directory could not be synced: a power loss could put
    /// the file back in its place.
    Removed,
    /// Renamed to this name, which no start reads, but its directory could
    /// not be synced: a power loss could put the file back under its own
    /// name.
    Renamed(PathBuf),
    /// Not looked at: the directory could not be listed, or an entry of it
    /// not read, so no graph's file in it was held to the store's clock
    /// (ledger L-2048). [`RefusedSidecarKept::path`] is the directory, and
    /// its stamp 0.
    Unjudged,
}

impl std::fmt::Display for RefusedSidecarKept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (path, stamp, clock, error) = (self.path.display(), self.stamp, self.clock, &self.error);
        let adopted = "a later start whose clock reaches its stamp would adopt it, with what it describes that the \
                       store does not have";
        match &self.left {
            SidecarLeft::InPlace => write!(
                f,
                "the derived sidecar {path} is stamped {stamp}, above the store's clock {clock}, and could not be \
                 taken out of the way ({error}): {adopted}. Remove it, then start again"
            ),
            SidecarLeft::Removed => write!(
                f,
                "the derived sidecar {path} is stamped {stamp}, above the store's clock {clock}. It was removed, \
                 but its directory could not be synced ({error}), so a power loss could put it back, where \
                 {adopted}. Start again once the directory can be synced"
            ),
            SidecarLeft::Unjudged => write!(
                f,
                "the derived sidecars in {path} could not be listed ({error}), so none was held to the store's clock \
                 {clock}: one stamped above it, left in place, meets this start's commits, and {adopted}. Start \
                 again once the directory can be read"
            ),
            SidecarLeft::Renamed(aside) => write!(
                f,
                "the derived sidecar {path} is stamped {stamp}, above the store's clock {clock}. It was renamed to \
                 {}, which no start reads, but its directory could not be synced ({error}), so a power loss could \
                 put it back under its own name, where {adopted}. Start again once the directory can be synced",
                aside.display()
            ),
        }
    }
}

impl std::error::Error for RefusedSidecarKept {}

/// What a test runs at each step of taking a refused sidecar out of a later
/// start's way (`set_aside`), given the step's name, `"remove"`, `"rename"`
/// or `"sync"` (of the directory, after either): an error it returns is that
/// step's failure, and `None` lets the step run.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type SetAsideHook = Box<dyn Fn(&str) -> Option<io::Error>>;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static SET_ASIDE_HOOK: std::cell::RefCell<Option<SetAsideHook>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook` at each step of every start's taking a sidecar it refused as
/// ahead of its store out of the way, on this thread, until it is set again:
/// a removal, a rename or a directory's sync the disk refuses, made on
/// purpose. Only in a build
/// with the `race-hooks-for-test` feature — this crate's tests, the server's
/// and the simulation: a build that serves has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_refused_sidecar_set_aside_hook_for_test(hook: Option<SetAsideHook>) {
    SET_ASIDE_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// The failure a test's hook makes of `step`.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn set_aside_fault(step: &str) -> Option<io::Error> {
    SET_ASIDE_HOOK.with(|h| h.borrow().as_ref().and_then(|hook| hook(step)))
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn set_aside_fault(_step: &str) -> Option<io::Error> {
    None
}

/// What became of a sidecar a start refused as ahead of its store
/// ([`set_aside`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SetAside {
    /// Removed, its directory synced.
    Removed,
    /// Renamed to this name, its directory synced: no start reads it, no
    /// write of the graph's sidecar takes it, and a shred of the realm or a
    /// drop of the namespace sweeps it as it sweeps the sidecar
    /// (`remove_realm_sidecars`, `remove_namespace_sidecars`).
    Renamed(PathBuf),
}

/// The name a refused sidecar at `path` is renamed to when the disk will not
/// remove it ([`set_aside`]). One per graph: a later refusal's rename
/// replaces it.
pub(crate) fn set_aside_path(path: &Path) -> PathBuf {
    path.with_extension(SET_ASIDE_EXTENSION)
}

/// The extension of [`set_aside_path`]'s name.
pub(crate) const SET_ASIDE_EXTENSION: &str = "dscrefused";

/// Why [`set_aside`] did not take a refused sidecar durably out of the way:
/// where the file was left, and the error.
#[derive(Debug)]
pub(crate) struct NotSetAside {
    pub(crate) left: SidecarLeft,
    pub(crate) error: io::Error,
}

/// Take the sidecar at `path`, refused as ahead of its store, out of every
/// later start's way: removed, its directory synced; or, when the disk
/// refuses the removal, renamed to [`set_aside_path`]'s name, where no start
/// reads it, and that directory synced. An error, saying where the file was
/// left, when neither was done and made durable: the file may still be, or
/// come back, where every start looks for it.
pub(crate) fn set_aside(path: &Path) -> Result<SetAside, NotSetAside> {
    // Synced as a rename is: a power loss before the directory reached the
    // disk could put the file back. A sync that fails says where the file
    // is, which is no longer where it was: told to remove it, the operator
    // was given a path with nothing there.
    let removing = match set_aside_fault("remove").map_or_else(|| std::fs::remove_file(path), Err) {
        Ok(()) => {
            return set_aside_fault("sync")
                .map_or_else(|| engram_log::sync_parent_dir(path), Err)
                .map(|()| SetAside::Removed)
                .map_err(|error| NotSetAside {
                    left: SidecarLeft::Removed,
                    error,
                });
        }
        Err(e) => e,
    };
    let aside = set_aside_path(path);
    set_aside_fault("rename")
        .map_or_else(|| std::fs::rename(path, &aside), Err)
        .map_err(|e| NotSetAside {
            left: SidecarLeft::InPlace,
            error: io::Error::new(
                e.kind(),
                format!("removing it: {removing}; renaming it to {}: {e}", aside.display()),
            ),
        })?;
    set_aside_fault("sync")
        .map_or_else(|| engram_log::sync_parent_dir(&aside), Err)
        .map_err(|error| NotSetAside {
            left: SidecarLeft::Renamed(aside.clone()),
            error,
        })?;
    Ok(SetAside::Renamed(aside))
}

/// The stamp the footer of the derived sidecar at `path` names, read without
/// its check: `None` for a file that is absent, shorter than a footer, or of
/// another format, whose footer this reader cannot place. For a decision a
/// wrong stamp costs a rebuild at most (`set_aside_derived_sidecar_ahead_of_its_store`):
/// the check, which covers the stamp, is made when the file is adopted, and
/// needs the graph's key, which a start may not hold yet.
pub(crate) fn footer_stamp(path: &Path) -> Option<u64> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len < FOOTER_LEN as u64 {
        return None;
    }
    let mut footer = [0u8; FOOTER_LEN];
    file.seek(SeekFrom::Start(len - FOOTER_LEN as u64)).ok()?;
    file.read_exact(&mut footer).ok()?;
    // stamp u64 | ... | MAGIC 4 | VERSION 4: the last two place the rest.
    let (magic, version) = (&footer[FOOTER_LEN - 8..FOOTER_LEN - 4], &footer[FOOTER_LEN - 4..]);
    // A file of the version before is refused at its adoption by this build,
    // and one stamped above its store's clock is set aside all the same: a
    // rollback's start would adopt it.
    if magic != MAGIC || ![EARLIER_VERSION, VERSION].contains(&u32::from_le_bytes(version.try_into().ok()?)) {
        return None;
    }
    Some(u64::from_le_bytes(footer[..8].try_into().ok()?))
}

fn encode_adj(
    key: &(u8, Vec<u32>),
    index: &RowIndex,
    entries: &[SlimAdj],
    sorted: bool,
) -> Vec<u8> {
    let (nodes, bits, starts) = index.parts();
    let mut body = Vec::with_capacity(32 + bits.len() * 8 + starts.len() * 4 + entries.len() * 20);
    body.push(key.0);
    put_u32(&mut body, key.1.len() as u32);
    for t in &key.1 {
        put_u32(&mut body, *t);
    }
    body.push(u8::from(sorted));
    put_u32(&mut body, nodes as u32);
    put_u32(&mut body, bits.len() as u32);
    for w in bits {
        put_u64(&mut body, *w);
    }
    put_u32(&mut body, starts.len() as u32);
    for s in starts {
        put_u32(&mut body, *s);
    }
    put_u32(&mut body, entries.len() as u32);
    for e in entries {
        put_u64(&mut body, e.rel);
        put_u32(&mut body, e.type_token);
        put_u64(&mut body, e.peer);
    }
    body
}

fn encode_members(token: u32, ids: &[u64]) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + ids.len() * 8);
    put_u32(&mut body, token);
    put_u32(&mut body, ids.len() as u32);
    for id in ids {
        put_u64(&mut body, *id);
    }
    body
}

/// One persisted derived base, decoded.
pub(crate) enum Record {
    Adj {
        key: (u8, Vec<u32>),
        index: RowIndex,
        entries: Vec<SlimAdj>,
        sorted: bool,
    },
    Members {
        token: u32,
        ids: Vec<u64>,
    },
    /// The membership of every node as this build writes it, from the
    /// graph's node records ([`KIND_EVERY_NODE`]). A `Members` record of
    /// token `u32::MAX` is an earlier build's.
    EveryNode {
        ids: Vec<u64>,
    },
    /// The segments of the set the file was written over ([`KIND_SEGMENTS`]):
    /// no base, read at the file's open.
    Segments,
}

/// A segments record's body ([`KIND_SEGMENTS`]): its count, then each
/// segment's seal sequence and greatest commit timestamp. `None` = malformed.
fn decode_segments(b: &[u8]) -> Option<Vec<(u64, u64)>> {
    let mut c = Cursor { b, at: 0 };
    let n = c.u32()? as usize;
    if !c.len_within(n, 16) {
        return None;
    }
    let mut parts = Vec::with_capacity(n);
    for _ in 0..n {
        parts.push((c.u64()?, c.u64()?));
    }
    c.done().then_some(parts)
}

/// A membership record's body: its token and its ids. `None` = malformed.
fn decode_members(c: &mut Cursor<'_>) -> Option<(u32, Vec<u64>)> {
    let token = c.u32()?;
    let n_ids = c.u32()? as usize;
    if !c.len_within(n_ids, 8) {
        return None;
    }
    let mut ids = Vec::with_capacity(n_ids);
    for _ in 0..n_ids {
        ids.push(c.u64()?);
    }
    if !c.done() {
        return None;
    }
    Some((token, ids))
}

/// Decode one verified record. `None` = malformed: refuse it (the hash passed,
/// so this is a writer bug rather than corruption — refused all the same).
fn decode_record(kind: u8, b: &[u8]) -> Option<Record> {
    let mut c = Cursor { b, at: 0 };
    match kind {
        KIND_SEGMENTS => decode_segments(b).map(|_| Record::Segments),
        KIND_ADJ => {
            let tag = c.u8()?;
            let n_types = c.u32()? as usize;
            if !c.len_within(n_types, 4) {
                return None;
            }
            let mut types = Vec::with_capacity(n_types);
            for _ in 0..n_types {
                types.push(c.u32()?);
            }
            let sorted = c.u8()? != 0;
            let nodes = c.u32()? as usize;
            let n_words = c.u32()? as usize;
            if !c.len_within(n_words, 8) {
                return None;
            }
            let mut bits = Vec::with_capacity(n_words);
            for _ in 0..n_words {
                bits.push(c.u64()?);
            }
            let n_starts = c.u32()? as usize;
            if !c.len_within(n_starts, 4) {
                return None;
            }
            let mut starts = Vec::with_capacity(n_starts);
            for _ in 0..n_starts {
                starts.push(c.u32()?);
            }
            let n_ent = c.u32()? as usize;
            if !c.len_within(n_ent, 20) {
                return None;
            }
            let mut entries = Vec::with_capacity(n_ent);
            for _ in 0..n_ent {
                let rel = c.u64()?;
                let type_token = c.u32()?;
                let peer = c.u64()?;
                entries.push(SlimAdj {
                    rel,
                    type_token,
                    peer,
                });
            }
            if !c.done() {
                return None;
            }
            let index = RowIndex::from_parts(nodes, bits, starts)?;
            // The directory must not name entries the record does not carry:
            // its terminator, read as it is, not from a dense directory
            // built for it (ledger L-2026).
            if index.terminator() as usize != entries.len() {
                return None;
            }
            Some(Record::Adj {
                key: (tag, types),
                index,
                entries,
                sorted,
            })
        }
        KIND_MEMBERS => {
            let (token, ids) = decode_members(&mut c)?;
            Some(Record::Members { token, ids })
        }
        // Laid out as a label's membership, of the token every node is
        // cached under: another token is a writer's fault, refused.
        KIND_EVERY_NODE => match decode_members(&mut c)? {
            (u32::MAX, ids) => Some(Record::EveryNode { ids }),
            _ => None,
        },
        _ => None,
    }
}

/// Writes a sidecar ONE RECORD AT A TIME, publishing it by rename at the end.
/// A torn sidecar read as valid is the failure this whole file exists to
/// prevent, so nothing is at the final path until `finish` renamed it there.
pub(crate) struct SidecarWriter {
    tmp: PathBuf,
    path: PathBuf,
    /// The graph's key prefix, recorded in the TOC and checked into its
    /// hash at `finish`.
    prefix: Vec<u8>,
    /// What the TOC is checked with.
    key: TocKey,
    out: BufWriter<File>,
    at: u64,
    toc: Vec<TocEntry>,
    /// Bytes appended since the last `sync_data`.
    unsynced: u64,
    /// `sync_data` once this many bytes are unsynced ([`SIDECAR_SYNC_BYTES`];
    /// tests lower it).
    sync_every: u64,
    /// A record's body is written this many bytes at a time
    /// ([`SIDECAR_CHUNK_BYTES`]; tests lower it).
    chunk: usize,
    /// Told each chunk's size as it is written; may block to hold the write to
    /// a rate ([`engram_store::Store::set_write_pacer`]).
    pacer: Option<engram_store::WritePacer>,
    /// Asked before each chunk: `true` stops the write there
    /// ([`SidecarWriter::stopping_if`]).
    stop_if: Option<Box<dyn Fn() -> bool + Send>>,
    /// This writer's hold on `path`, released when it is finished, abandoned
    /// or dropped. See [`WRITING`].
    _claim: Claim,
}

/// A sidecar is synced every this many bytes as it is written, not once at the
/// end, unless the store says otherwise ([`SidecarWriter::writing_as`]).
///
/// A paged compaction persists the bases it emitted straight after it
/// publishes its segment, and at SF3 that file is 4.87 GB. Written through the
/// buffer and synced once, all of it could sit dirty in the page cache and
/// then go to the volume in one storm — the volume the WAL shares, so every
/// commit's `fdatasync` waits behind it. The merged segment itself stalled
/// commits that way (see `engram_store::sst`'s `FileSink`); this is the same
/// pacing for the file written next to it.
const SIDECAR_SYNC_BYTES: u64 = engram_store::DEFAULT_BACKGROUND_SYNC_BYTES;

/// A record's body is written in pieces of this size, each counted toward the
/// sync cadence and handed to the pacer. A record is a WHOLE adjacency table —
/// hundreds of megabytes to a gigabyte at SF3 — and syncing only between
/// records let one table sit dirty in the page cache, then flush in one burst:
/// measured, dirty pages reached ~1 GB during a sidecar write.
const SIDECAR_CHUNK_BYTES: usize = 8 << 20;

/// The sidecar paths a [`SidecarWriter`] in this process is writing.
///
/// # One writer per sidecar
///
/// Every writer of one graph's sidecar writes the SAME temporary file, and
/// `File::create` truncates it. Two at once, and the second's create empties
/// what the first has written; the first then syncs and renames whatever is
/// left — possibly nothing — to the final path, and reports success. On
/// 2026-09-27 (rev65) the maintenance tick and the drained checkpoint
/// persisted one graph together: the checkpoint said `derived bases
/// persisted=true`, and the next start found a file shorter than a footer and
/// rebuilt every structure (122 s at SF3 where an adopted start takes 23 s).
/// The reader refused it, as it must, so nothing wrong was served; the cost
/// was every restart after a write. A second writer for a path being written
/// is now refused.
static WRITING: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// A [`SidecarWriter`]'s hold on its path in [`WRITING`].
struct Claim(PathBuf);

impl Claim {
    fn take(path: &Path) -> io::Result<Claim> {
        let mut writing = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        if !writing.insert(path.to_path_buf()) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "this sidecar is already being written",
            ));
        }
        Ok(Claim(path.to_path_buf()))
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        WRITING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

impl SidecarWriter {
    /// A writer for `prefix`'s sidecar in `dir`, its TOC checked with `key`.
    /// Refused (`WouldBlock`) while another writer in this process holds the
    /// same path — see [`WRITING`].
    pub(crate) fn create(dir: &Path, prefix: &[u8], key: TocKey) -> io::Result<SidecarWriter> {
        let path = sidecar_path(dir, prefix);
        let claim = Claim::take(&path)?;
        let tmp = path.with_extension("dsctmp");
        let out = BufWriter::with_capacity(1 << 20, File::create(&tmp)?);
        Ok(SidecarWriter {
            tmp,
            path,
            prefix: prefix.to_vec(),
            key,
            out,
            at: 0,
            toc: Vec::new(),
            unsynced: 0,
            sync_every: SIDECAR_SYNC_BYTES,
            chunk: SIDECAR_CHUNK_BYTES,
            pacer: None,
            stop_if: None,
            _claim: claim,
        })
    }

    /// Pace this writer with `pacer` (see [`SidecarWriter::pacer`]).
    #[cfg(test)]
    pub(crate) fn paced_by(mut self, pacer: Option<engram_store::WritePacer>) -> SidecarWriter {
        self.pacer = pacer;
        self
    }

    /// Write as `bulk` says a bulk background write is written
    /// (`engram_store::bulk`): paced by its pacer, synced on its cadence, in
    /// pieces no bigger than the cadence. A cadence of `0` syncs only at
    /// [`SidecarWriter::finish`].
    pub(crate) fn writing_as(mut self, bulk: &engram_store::BulkWrite) -> SidecarWriter {
        self.pacer = bulk.pacer.clone();
        self.sync_every = if bulk.sync_bytes == 0 { u64::MAX } else { bulk.sync_bytes };
        self.chunk = bulk.piece_bytes(SIDECAR_CHUNK_BYTES);
        self
    }

    /// Ask `stop` before each chunk is written, and stop the write there when
    /// it answers `true`: the record being appended fails with
    /// [`io::ErrorKind::Interrupted`], and its caller abandons the file.
    ///
    /// For a writer whose file is void the moment its graph is written (the
    /// re-stamp of `Graph::persist_derived_now`): a table is hundreds of
    /// megabytes, paced, and finishing it after that moment is bulk writing
    /// that competes with the write-ahead log for a file nobody will keep.
    pub(crate) fn stopping_if(mut self, stop: impl Fn() -> bool + Send + 'static) -> SidecarWriter {
        self.stop_if = Some(Box::new(stop));
        self
    }

    fn append(&mut self, kind: u8, body: &[u8]) -> io::Result<()> {
        let hash = *blake3::hash(body).as_bytes();
        // In chunks: each counted toward the sync cadence and paced, so a
        // table of a gigabyte is not one burst (see SIDECAR_CHUNK_BYTES).
        for piece in body.chunks(self.chunk.max(1)) {
            if self.stop_if.as_ref().is_some_and(|stop| stop()) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "the sidecar's writer was told to stop",
                ));
            }
            self.out.write_all(piece)?;
            self.unsynced += piece.len() as u64;
            if let Some(p) = &self.pacer {
                p(piece.len() as u64);
            }
            if self.unsynced >= self.sync_every {
                self.out.flush()?;
                self.out.get_ref().sync_data()?;
                self.unsynced = 0;
                counted!("graph.derived sidecar synced a chunk");
            }
        }
        self.toc.push(TocEntry {
            kind,
            offset: self.at,
            len: body.len() as u64,
            hash,
        });
        self.at += body.len() as u64;
        Ok(())
    }

    /// One adjacency CSR: its cache key, its sparse row directory, its packed
    /// rows and the `sorted_by_peer` claim established when it was built.
    pub(crate) fn add_adj(
        &mut self,
        key: &(u8, Vec<u32>),
        index: &RowIndex,
        entries: &[SlimAdj],
        sorted: bool,
    ) -> io::Result<()> {
        let body = encode_adj(key, index, entries, sorted);
        self.append(KIND_ADJ, &body)
    }

    /// One label's membership id-set. Of token `u32::MAX`, the form an
    /// earlier build wrote the membership of every node in, which an
    /// adoption leaves out ([`SidecarWriter::add_every_node`]).
    pub(crate) fn add_members(&mut self, token: u32, ids: &[u64]) -> io::Result<()> {
        let body = encode_members(token, ids);
        self.append(KIND_MEMBERS, &body)
    }

    /// The membership of every node, marked as one built from the graph's
    /// node records ([`KIND_EVERY_NODE`], ledger L-2009): for a writer whose
    /// membership of every node is that, and never a compaction's, whose
    /// merge reads label rows and no node record.
    pub(crate) fn add_every_node(&mut self, ids: &[u64]) -> io::Result<()> {
        let body = encode_members(u32::MAX, ids);
        self.append(KIND_EVERY_NODE, &body)
    }

    /// The segments of the sealed set the file is written over, each by its
    /// seal sequence and greatest commit timestamp ([`KIND_SEGMENTS`], ledger
    /// L-2208): added last, once the set is read. None for an empty set.
    pub(crate) fn add_segments(&mut self, parts: &[(u64, u64)]) -> io::Result<()> {
        if parts.is_empty() {
            return Ok(());
        }
        let mut body = Vec::with_capacity(4 + parts.len() * 16);
        put_u32(&mut body, parts.len() as u32);
        for &(seq, ts) in parts {
            put_u64(&mut body, seq);
            put_u64(&mut body, ts);
        }
        self.append(KIND_SEGMENTS, &body)
    }

    /// A record of another file of this graph's, carried as it is: its kind
    /// and its body, verified by its hash as it was read
    /// ([`SidecarReader::read_raw`]). For the bases the memory reclaim let go
    /// of that nothing has been written to since that file (ledger L-2064).
    pub(crate) fn add_raw(&mut self, kind: u8, body: &[u8]) -> io::Result<()> {
        self.append(kind, body)
    }

    /// Records written so far.
    pub(crate) fn len(&self) -> usize {
        self.toc.len()
    }

    /// Write the table of contents and the footer, sync, and PUBLISH by rename.
    pub(crate) fn finish(mut self, stamp: u64, sealed_id: u64) -> io::Result<()> {
        let mut toc = Vec::with_capacity(4 + self.prefix.len() + 4 + self.toc.len() * 49);
        put_u32(&mut toc, self.prefix.len() as u32);
        toc.extend_from_slice(&self.prefix);
        put_u32(&mut toc, self.toc.len() as u32);
        for e in &self.toc {
            toc.push(e.kind);
            put_u64(&mut toc, e.offset);
            put_u64(&mut toc, e.len);
            toc.extend_from_slice(&e.hash);
        }
        let toc_offset = self.at;
        let hash = toc_hash(&self.key, stamp, sealed_id, &self.prefix, &toc);
        let mut footer = Vec::with_capacity(FOOTER_LEN);
        put_u64(&mut footer, stamp);
        put_u64(&mut footer, sealed_id);
        put_u64(&mut footer, toc_offset);
        put_u64(&mut footer, toc.len() as u64);
        footer.extend_from_slice(&hash);
        put_u32(&mut footer, self.key.flag());
        footer.extend_from_slice(&MAGIC);
        put_u32(&mut footer, VERSION);
        debug_assert_eq!(footer.len(), FOOTER_LEN);
        self.out.write_all(&toc)?;
        self.out.write_all(&footer)?;
        self.out.flush()?;
        self.out.get_ref().sync_all()?;
        drop(self.out);
        // Windows refuses a rename onto an existing file; on the platforms the
        // server runs on the rename replaces atomically.
        if cfg!(windows) && self.path.exists() {
            let _ = std::fs::remove_file(&self.path);
        }
        std::fs::rename(&self.tmp, &self.path)?;
        // The directory too, so the rename itself survives a power loss, as
        // every segment rename does. A sidecar is a cache and losing one costs
        // a rebuild, not data; syncing it keeps one rule for every rename
        // (remediation plan M18). On Windows the call does nothing: the
        // filesystem journals the rename, as its documentation says.
        engram_log::sync_parent_dir(&self.path)?;
        counted!("graph.derived sidecars written");
        Ok(())
    }

    /// Discard what was written: nothing reaches the final path.
    pub(crate) fn abandon(self) {
        drop(self.out);
        let _ = std::fs::remove_file(&self.tmp);
    }
}

/// Reads a sidecar ONE RECORD AT A TIME. `open` verifies the footer, the TOC
/// hash and the vintage; each `read_record` verifies that record's own hash
/// before a single length in it is trusted.
/// Open the sidecar for `prefix` in `dir` and read back every record,
/// returning how many decoded — the fuzzing lane's entry (security milestone
/// §10), so a crafted or corrupt file is shown to be refused rather than to
/// panic. Not a serving path; the graph opens its sidecar itself.
#[doc(hidden)]
pub fn read_back(dir: &Path, prefix: &[u8], sealed_id: u64) -> usize {
    let Ok(mut r) = SidecarReader::open_reporting(dir, prefix, &[sealed_id], &TocKey::Unkeyed) else {
        return 0;
    };
    (0..r.len()).filter(|i| r.read_record(*i).is_some()).count()
}

pub(crate) struct SidecarReader {
    file: File,
    stamp: u64,
    /// The sealed set the file was written over, one of those it was opened
    /// against.
    sealed_id: u64,
    toc: Vec<TocEntry>,
    toc_offset: u64,
    /// The segments of the older set the file was opened by, when the store
    /// has moved on from it ([`SidecarReader::open_reporting_or_older`],
    /// ledger L-2208): each by its seal sequence and greatest commit
    /// timestamp. `None` for a file of one of the sets it was opened against.
    named: Option<Vec<(u64, u64)>>,
    /// The one buffer every record's body is read into, sized at the first
    /// read for the largest record in the file (ledger L-2026). A body read
    /// into an allocation of its own for each record, as large as the
    /// record and freed once it was decoded, left hundreds of transients the
    /// size of an adjacency table beside the tables adopted from them: on
    /// A loaded server, 693 structures the memory line counted at 3,903 MB held
    /// about 12 GB more until the last of them was let go of.
    body: Vec<u8>,
    /// Times `body` was allocated or grown: what a test of the reader's one
    /// buffer reads.
    #[cfg(test)]
    body_allocations: usize,
}

/// Why `SidecarReader::open` declined a file. Every arm means "build it"; the
/// arms exist so the reason can be SAID. A sidecar refused silently looks
/// exactly like one never written — the bench deployment's first v2 start
/// found a v1 file, refused it without a word, warmed for 74 s, and the only
/// evidence was a warm time that had not improved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SidecarRefusal {
    /// No file — the ordinary first start; nothing to report.
    Absent,
    /// Present but not a sidecar this reader understands: another version, a
    /// truncated or misplaced footer, a TOC that does not verify or that a
    /// writer could not have produced.
    Unreadable(&'static str),
    /// Intact and of this version, but describing another sealed set.
    Vintage { file: u64, store: u64 },
}

impl SidecarReader {
    /// Open the sidecar for `prefix`, but only if its vintage matches
    /// `sealed_id`. A file that is absent, unreadable, corrupt in its footer or
    /// TOC, of another version, or of another vintage all give `None` — one
    /// outcome, one meaning: build it. `open_reporting` says which — and is
    /// what the graph calls; this form is the tests' shorthand.
    #[cfg(test)]
    pub(crate) fn open(dir: &Path, prefix: &[u8], sealed_id: u64, key: &TocKey) -> Option<SidecarReader> {
        Self::open_reporting(dir, prefix, &[sealed_id], key).ok()
    }

    /// `open`, with the refusal named. `key` is what the TOC must be checked
    /// with: the graph's MAC in a store sealed at rest, which refuses a file
    /// carrying only a hash, and an unkeyed hash otherwise, which refuses a
    /// keyed file it cannot check.
    ///
    /// The file's vintage must be one of `sealed_ids`: the graph's sealed set
    /// as it stands, first, which a refusal names, and the set as its store's
    /// open found it, which a start that sealed what it replayed from its log
    /// adopts the file by (ledger L-1973). Which one it is,
    /// [`SidecarReader::sealed_id`] says.
    pub(crate) fn open_reporting(
        dir: &Path,
        prefix: &[u8],
        sealed_ids: &[u64],
        key: &TocKey,
    ) -> Result<SidecarReader, SidecarRefusal> {
        Self::open_checked(dir, prefix, sealed_ids, key, true, None)
    }

    /// [`SidecarReader::open_reporting`], also opening a file of an OLDER
    /// set (ledger L-2208): one whose vintage is none of `sealed_ids`, whose
    /// record of its set's segments hashes to its vintage, and whose segments
    /// `older` answers still stand. [`SidecarReader::named`] gives them.
    pub(crate) fn open_reporting_or_older(
        dir: &Path,
        prefix: &[u8],
        sealed_ids: &[u64],
        key: &TocKey,
        older: &SetStands<'_>,
    ) -> Result<SidecarReader, SidecarRefusal> {
        Self::open_checked(dir, prefix, sealed_ids, key, true, Some(older))
    }

    /// The file this graph last wrote or adopted, opened by a persist to
    /// carry what it holds of the bases the memory reclaim let go of into
    /// the file that replaces it (ledger L-2064): `None` unless it is that
    /// file — of the sealed set `sealed_id` and stamped `stamp` — and checked
    /// as an adoption checks it. Not an adoption: nothing is counted as
    /// loaded, and a file of another set is not reported refused, since a
    /// persist that finds one carries nothing and writes what is published.
    pub(crate) fn open_to_carry(
        dir: &Path,
        prefix: &[u8],
        sealed_id: u64,
        stamp: u64,
        key: &TocKey,
    ) -> Option<SidecarReader> {
        Self::open_checked(dir, prefix, &[sealed_id], key, false, None)
            .ok()
            .filter(|r| r.stamp == stamp)
    }

    /// [`SidecarReader::open_reporting`], saying a refusal for a vintage and
    /// counting a file loaded only when `reported`.
    fn open_checked(
        dir: &Path,
        prefix: &[u8],
        sealed_ids: &[u64],
        key: &TocKey,
        reported: bool,
        older: Option<&SetStands<'_>>,
    ) -> Result<SidecarReader, SidecarRefusal> {
        use SidecarRefusal::*;
        let mut file = File::open(sidecar_path(dir, prefix)).map_err(|_| Absent)?;
        let len = file.metadata().map_err(|_| Unreadable("metadata"))?.len();
        if len < FOOTER_LEN as u64 {
            return Err(Unreadable("shorter than a footer"));
        }
        let mut footer = vec![0u8; FOOTER_LEN];
        file.seek(SeekFrom::Start(len - FOOTER_LEN as u64))
            .map_err(|_| Unreadable("seek to the footer"))?;
        file.read_exact(&mut footer)
            .map_err(|_| Unreadable("read the footer"))?;
        let mut c = Cursor { b: &footer, at: 0 };
        let stamp = c.u64().ok_or(Unreadable("footer"))?;
        let file_sealed_id = c.u64().ok_or(Unreadable("footer"))?;
        let toc_offset = c.u64().ok_or(Unreadable("footer"))?;
        let toc_len = c.u64().ok_or(Unreadable("footer"))?;
        let stored_hash: [u8; 32] = c
            .bytes(32)
            .and_then(|b| b.try_into().ok())
            .ok_or(Unreadable("footer"))?;
        let keyed = c.u32().ok_or(Unreadable("footer"))?;
        if c.bytes(4).ok_or(Unreadable("footer"))? != MAGIC {
            return Err(Unreadable("not a derived sidecar (magic)"));
        }
        if c.u32().ok_or(Unreadable("footer"))? != VERSION {
            return Err(Unreadable(
                "another sidecar version: an earlier build's may lack a node of a label or a relationship",
            ));
        }
        // Which check the file carries must be the one this store makes. The
        // flag is not trusted for anything else: the check below covers it.
        match (keyed, key) {
            (0, TocKey::Unkeyed) | (1, TocKey::Keyed(_)) => {}
            (0, TocKey::Keyed(_)) => {
                counted!("graph.derived sidecar refused: written without the key");
                return Err(Unreadable(
                    "written without the graph's key: this store is encrypted at rest and writes \
                     its derived sidecars under the key, so it did not write this one",
                ));
            }
            (1, TocKey::Unkeyed) => {
                return Err(Unreadable(
                    "written under a key by a store encrypted at rest, and this store holds no \
                     key to check it",
                ));
            }
            _ => return Err(Unreadable("footer")),
        }
        // The TOC must sit exactly between the records and the footer.
        if toc_offset
            .checked_add(toc_len)
            .ok_or(Unreadable("toc placement"))?
            != len - FOOTER_LEN as u64
        {
            return Err(Unreadable("toc placement"));
        }
        let mut toc = vec![0u8; toc_len as usize];
        file.seek(SeekFrom::Start(toc_offset))
            .map_err(|_| Unreadable("seek to the toc"))?;
        file.read_exact(&mut toc)
            .map_err(|_| Unreadable("read the toc"))?;
        // The TOC check BEFORE any length in it is trusted, and it covers the
        // vintage fields too, so a flipped stamp or sealed id is a refusal
        // rather than a wrong vintage that happens to match. It covers the
        // prefix of the graph opening it as well: a file another graph wrote
        // — renamed, or copied into this one's place — fails here, and is
        // never adopted as this graph's topology (remediation plan NEW-5). In
        // a store sealed at rest it is a MAC, so a check recomputed by a
        // writer without the key fails here too — compared in constant time
        // (`blake3::Hash`), as the MAC is secret from that writer.
        if blake3::Hash::from(toc_hash(key, stamp, file_sealed_id, prefix, &toc)) != stored_hash {
            counted!("graph.derived sidecar refused: toc hash");
            // Named from the writer the TOC records, which is not trusted:
            // it chooses the words, and the check above made the refusal.
            let another = toc_writer(&toc).is_some_and(|w| w != prefix);
            return Err(Unreadable(match (another, key) {
                (true, _) => {
                    "the table of contents names another graph: another graph wrote this file, \
                     and it was renamed or copied into this graph's place"
                }
                (false, TocKey::Unkeyed) => "the table of contents does not verify: the file is corrupt",
                (false, TocKey::Keyed(_)) => {
                    "the table of contents does not verify under the graph's key: the file is \
                     corrupt, or it was changed by a writer who does not hold the key"
                }
            }));
        }
        let mut c = Cursor { b: &toc, at: 0 };
        let writer_len = c.u32().ok_or(Unreadable("toc"))? as usize;
        if c.bytes(writer_len).ok_or(Unreadable("toc"))? != prefix {
            // A check that verifies over a TOC naming another writer is not a
            // file this writer produced.
            return Err(Unreadable("the table of contents names another graph"));
        }
        let n = c.u32().ok_or(Unreadable("toc"))? as usize;
        if !c.len_within(n, 1 + 8 + 8 + 32) {
            return Err(Unreadable("toc length"));
        }
        let mut entries = Vec::with_capacity(n);
        let mut expect = 0u64;
        for _ in 0..n {
            let kind = c.u8().ok_or(Unreadable("toc"))?;
            let offset = c.u64().ok_or(Unreadable("toc"))?;
            let rlen = c.u64().ok_or(Unreadable("toc"))?;
            let hash: [u8; 32] = c
                .bytes(32)
                .and_then(|b| b.try_into().ok())
                .ok_or(Unreadable("toc"))?;
            // Records are contiguous and in order; a TOC saying otherwise is
            // not one this writer produced.
            if offset != expect || rlen > MAX_RECORD_LEN {
                return Err(Unreadable("toc record layout"));
            }
            expect = offset
                .checked_add(rlen)
                .ok_or(Unreadable("toc record layout"))?;
            entries.push(TocEntry {
                kind,
                offset,
                len: rlen,
                hash,
            });
        }
        if !c.done() || expect != toc_offset {
            return Err(Unreadable("toc record layout"));
        }
        // AN OLDER SET THE STORE STILL STANDS ON (ledger L-2208): the file's
        // record of its set's segments, verified by its hash in the table of
        // contents the check above covered, hashes to the file's vintage, and
        // the caller finds every segment it names still standing.
        let named = (!sealed_ids.contains(&file_sealed_id))
            .then_some(older)
            .flatten()
            .and_then(|stands| {
                let e = entries.iter().rfind(|e| e.kind == KIND_SEGMENTS)?;
                let parts = read_segments(&mut file, e, toc_offset)?;
                (engram_store::Store::sealed_set_id_of(&parts) == file_sealed_id && stands(&parts, stamp)).then_some(parts)
            });
        if named.is_none() && !sealed_ids.contains(&file_sealed_id) {
            let sealed_id = sealed_ids.first().copied().unwrap_or(0);
            if !reported {
                return Err(Vintage {
                    file: file_sealed_id,
                    store: sealed_id,
                });
            }
            // REPORTED, not merely counted. A silently refused sidecar looks
            // exactly like one that was never written — the server warms slowly
            // and nothing says why. That cost a pod run to diagnose.
            engram_observe::log_warn!(
                "[engram-graph] derived sidecar REFUSED: it describes sealed set \
                 {:#018x}, the store has {:#018x}. A segment was added, removed or \
                 re-merged since it was written, so it names rows this store does \
                 not have — the structures are rebuilt.",
                file_sealed_id, sealed_id
            );
            // The sealed set moved: a segment was added, removed or re-merged.
            // The bytes are intact and the hash is good and the content is
            // WRONG, which is exactly the case a checksum cannot see.
            counted!("graph.derived sidecar refused: vintage");
            sometimes!("graph.derived sidecar refused for a moved sealed set", true);
            return Err(Vintage {
                file: file_sealed_id,
                store: sealed_id,
            });
        }
        if reported {
            counted!("graph.derived sidecars loaded");
        }
        Ok(SidecarReader {
            file,
            stamp,
            sealed_id: file_sealed_id,
            toc: entries,
            toc_offset,
            named,
            body: Vec::new(),
            #[cfg(test)]
            body_allocations: 0,
        })
    }

    /// The stamp the bases are published AT.
    pub(crate) fn stamp(&self) -> u64 {
        self.stamp
    }

    /// The sealed set the file was written over: which of the sets it was
    /// opened against it is.
    pub(crate) fn sealed_id(&self) -> u64 {
        self.sealed_id
    }

    /// Records in the file.
    pub(crate) fn len(&self) -> usize {
        self.toc.len()
    }

    /// The segments of the older set the file was opened by
    /// ([`SidecarReader::open_reporting_or_older`]); `None` for a file of one
    /// of the sets it was opened against.
    pub(crate) fn named(&self) -> Option<&[(u64, u64)]> {
        self.named.as_deref()
    }

    /// Read, verify and decode record `i`. `None` is a refusal of THAT record
    /// (corrupt bytes, or a body the writer could not have produced); the
    /// caller stops adopting there — what came before was verified on its own.
    pub(crate) fn read_record(&mut self, i: usize) -> Option<Record> {
        let kind = self.read_body(i)?;
        decode_record(kind, &self.body)
    }

    /// Record `i`'s kind and body, verified by its hash and not decoded, and
    /// the base it is of, read from the body's head: what a persist carries
    /// into the file that replaces this one, as it is (ledger L-2064). The
    /// body is the reader's one buffer, so it holds the largest record and
    /// no more. `None` as [`SidecarReader::read_record`] refuses, and for a
    /// head that names no base.
    pub(crate) fn read_raw(&mut self, i: usize) -> Option<(u8, RecordBase, &[u8])> {
        let kind = self.read_body(i)?;
        let mut c = Cursor { b: &self.body, at: 0 };
        let base = match kind {
            KIND_ADJ => {
                let tag = c.u8()?;
                let n_types = c.u32()? as usize;
                if !c.len_within(n_types, 4) {
                    return None;
                }
                let mut types = Vec::with_capacity(n_types);
                for _ in 0..n_types {
                    types.push(c.u32()?);
                }
                RecordBase::Adj((tag, types))
            }
            KIND_MEMBERS => match c.u32()? {
                u32::MAX => RecordBase::EarlierEveryNode,
                token => RecordBase::Members(token),
            },
            KIND_EVERY_NODE => match c.u32()? {
                u32::MAX => RecordBase::Members(u32::MAX),
                _ => return None,
            },
            _ => return None,
        };
        Some((kind, base, &self.body))
    }

    /// Read and verify record `i`'s body into the reader's buffer: its kind.
    fn read_body(&mut self, i: usize) -> Option<u8> {
        let e = self.toc.get(i)?.clone();
        if e.offset.checked_add(e.len)? > self.toc_offset {
            return None;
        }
        // Sized once, for the largest record the TOC names: its lengths are
        // covered by the TOC's check, and each is at most `MAX_RECORD_LEN`.
        let len = usize::try_from(e.len).ok()?;
        if self.body.capacity() < len {
            let largest = self.toc.iter().map(|t| t.len).max().unwrap_or(e.len);
            self.body = Vec::with_capacity(usize::try_from(largest).ok()?.max(len));
            #[cfg(test)]
            {
                self.body_allocations += 1;
            }
        }
        self.body.clear();
        self.body.resize(len, 0);
        self.file.seek(SeekFrom::Start(e.offset)).ok()?;
        self.file.read_exact(&mut self.body).ok()?;
        // BLAKE3 BEFORE any length in the body is trusted. Checking it after
        // would mean allocating from numbers a flipped bit chose.
        if blake3::hash(&self.body).as_bytes() != &e.hash {
            counted!("graph.derived sidecar refused: record hash");
            return None;
        }
        Some(e.kind)
    }
}

/// Read, verify and decode the segments record `e` of an open file, whose
/// table of contents is checked and ends at `toc_offset`.
fn read_segments(file: &mut File, e: &TocEntry, toc_offset: u64) -> Option<Vec<(u64, u64)>> {
    if e.offset.checked_add(e.len)? > toc_offset || e.len > MAX_RECORD_LEN {
        return None;
    }
    let mut body = vec![0u8; usize::try_from(e.len).ok()?];
    file.seek(SeekFrom::Start(e.offset)).ok()?;
    file.read_exact(&mut body).ok()?;
    if blake3::hash(&body).as_bytes() != &e.hash {
        counted!("graph.derived sidecar refused: record hash");
        return None;
    }
    decode_segments(&body)
}

/// The base a record of a sidecar is of, read from its body's head
/// ([`SidecarReader::read_raw`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RecordBase {
    /// An adjacency table, by its cache key.
    Adj((u8, Vec<u32>)),
    /// A label's membership by its token, or, of `u32::MAX`, the membership
    /// of every node as this build writes it ([`KIND_EVERY_NODE`]).
    Members(u32),
    /// The membership of every node as an earlier build wrote it, which an
    /// adoption leaves out.
    EarlierEveryNode,
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// One adjacency table as the writer takes it: key, directory, rows, sorted.
    type SampleAdj = ((u8, Vec<u32>), RowIndex, Vec<SlimAdj>, bool);

    struct Sample {
        adj: Vec<SampleAdj>,
        members: BTreeMap<u32, Vec<u64>>,
    }

    fn sample() -> Sample {
        Sample {
            adj: vec![
                (
                    (b'O', vec![]),
                    RowIndex::from_dense(&[0, 2, 2, 3]),
                    vec![
                        SlimAdj {
                            rel: 7,
                            type_token: 1,
                            peer: 9,
                        },
                        SlimAdj {
                            rel: 8,
                            type_token: 2,
                            peer: 3,
                        },
                        SlimAdj {
                            rel: 9,
                            type_token: 1,
                            peer: 0,
                        },
                    ],
                    false,
                ),
                (
                    (b'I', vec![3, 5]),
                    RowIndex::from_dense(&[0, 0]),
                    vec![],
                    true,
                ),
            ],
            members: BTreeMap::from([(1u32, vec![2u64, 4, 6]), (9u32, vec![])]),
        }
    }

    const STAMP: u64 = 0xDEAD_BEEF;
    const SEALED: u64 = 0x1234_5678_9ABC_DEF0;

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("engram-dsc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn write_sample(dir: &Path) {
        write_sample_with(dir, TocKey::Unkeyed);
    }

    /// A FILE OF THE VERSION BEFORE IS REFUSED WHOLE (ledger L-2565): its
    /// layout is this one's, and what it holds may lack a node of a label or
    /// a relationship. Its stamp is still read, by which a start sets aside a
    /// file ahead of its store.
    #[test]
    fn a_file_of_the_version_before_is_refused_and_its_stamp_still_read() {
        let dir = tmpdir("earlier-version");
        write_sample(&dir);
        let path = sidecar_path(&dir, b"pfx");
        assert_eq!(footer_stamp(&path), Some(STAMP));
        let mut file = std::fs::read(&path).expect("read");
        let at = file.len() - 4;
        file[at..].copy_from_slice(&EARLIER_VERSION.to_le_bytes());
        std::fs::write(&path, &file).expect("write");
        match SidecarReader::open_reporting(&dir, b"pfx", &[SEALED], &TocKey::Unkeyed) {
            Err(SidecarRefusal::Unreadable(why)) => assert!(why.starts_with("another sidecar version"), "{why}"),
            Err(other) => panic!("refused for another reason: {other:?}"),
            Ok(_) => panic!("a file of the version before was opened"),
        }
        assert_eq!(footer_stamp(&path), Some(STAMP), "its stamp is read");
        file[at..].copy_from_slice(&3u32.to_le_bytes());
        std::fs::write(&path, &file).expect("write");
        assert_eq!(footer_stamp(&path), None, "an older footer is not placed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// [`write_sample`], the TOC checked with `key`.
    fn write_sample_with(dir: &Path, key: TocKey) {
        let s = sample();
        let mut w = SidecarWriter::create(dir, b"pfx", key).expect("create");
        for (key, index, entries, sorted) in &s.adj {
            w.add_adj(key, index, entries, *sorted).expect("adj");
        }
        for (token, ids) in &s.members {
            w.add_members(*token, ids).expect("members");
        }
        w.finish(STAMP, SEALED).expect("finish");
    }

    /// Every record read back, or `None` at the first refusal.
    fn read_all(dir: &Path, sealed: u64) -> Option<Vec<Record>> {
        read_all_with(dir, sealed, &TocKey::Unkeyed)
    }

    /// [`read_all`], the TOC checked with `key`.
    fn read_all_with(dir: &Path, sealed: u64, key: &TocKey) -> Option<Vec<Record>> {
        let mut r = SidecarReader::open(dir, b"pfx", sealed, key)?;
        let mut out = Vec::new();
        for i in 0..r.len() {
            out.push(r.read_record(i)?);
        }
        Some(out)
    }

    fn matches_sample(records: &[Record]) -> bool {
        let s = sample();
        if records.len() != s.adj.len() + s.members.len() {
            return false;
        }
        for (i, (key, index, entries, sorted)) in s.adj.iter().enumerate() {
            match &records[i] {
                Record::Adj {
                    key: k,
                    index: ix,
                    entries: en,
                    sorted: so,
                } => {
                    if k != key || ix != index || en != entries || so != sorted {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        for (j, (token, ids)) in s.members.iter().enumerate() {
            match &records[s.adj.len() + j] {
                Record::Members { token: t, ids: v } => {
                    if t != token || v != ids {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        true
    }

    /// Pacing changes when bytes reach the disk, never which bytes: a sidecar
    /// synced after every record is byte-identical to one synced at the end,
    /// and it did sync as it went.
    #[test]
    fn a_paced_sidecar_is_byte_identical_and_syncs_as_it_goes() {
        let whole = tmpdir("paced-whole");
        write_sample(&whole);
        let paced = tmpdir("paced-every");
        let (_, trace) = engram_observe::with_trace(|| {
            let s = sample();
            let mut w = SidecarWriter::create(&paced, b"pfx", TocKey::Unkeyed).expect("create");
            w.sync_every = 1;
            for (key, index, entries, sorted) in &s.adj {
                w.add_adj(key, index, entries, *sorted).expect("adj");
            }
            for (token, ids) in &s.members {
                w.add_members(*token, ids).expect("members");
            }
            w.finish(STAMP, SEALED).expect("finish");
        });
        let records = sample().adj.len() + sample().members.len();
        assert_eq!(
            trace.counters().get("graph.derived sidecar synced a chunk").copied(),
            Some(records as u64),
            "one sync per record at a cadence of one byte"
        );
        let a = std::fs::read(sidecar_path(&whole, b"pfx")).expect("whole");
        let b = std::fs::read(sidecar_path(&paced, b"pfx")).expect("paced");
        assert_eq!(a, b, "pacing must not change a byte");
        assert!(matches_sample(&read_all(&paced, SEALED).expect("read")));
        let _ = std::fs::remove_dir_all(&whole);
        let _ = std::fs::remove_dir_all(&paced);
    }

    /// A record is written in chunks: synced WITHIN a record at a cadence
    /// below its size, every byte of every record handed to the pacer, and
    /// the file byte-identical to one written whole.
    #[test]
    fn a_sidecar_record_is_written_in_paced_chunks() {
        let whole = tmpdir("chunked-whole");
        write_sample(&whole);
        let chunked = tmpdir("chunked-every");
        let paced = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (p, c) = (std::sync::Arc::clone(&paced), std::sync::Arc::clone(&calls));
        let (_, trace) = engram_observe::with_trace(|| {
            let s = sample();
            let mut w = SidecarWriter::create(&chunked, b"pfx", TocKey::Unkeyed).expect("create").paced_by(Some(
                std::sync::Arc::new(move |n: u64| {
                    p.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                    c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }),
            ));
            w.chunk = 3;
            w.sync_every = 5;
            for (key, index, entries, sorted) in &s.adj {
                w.add_adj(key, index, entries, *sorted).expect("adj");
            }
            for (token, ids) in &s.members {
                w.add_members(*token, ids).expect("members");
            }
            w.finish(STAMP, SEALED).expect("finish");
        });
        let body_bytes = sample_body_bytes(&chunked);
        assert_eq!(paced.load(std::sync::atomic::Ordering::Relaxed), body_bytes, "every body byte is paced");
        assert!(
            calls.load(std::sync::atomic::Ordering::Relaxed) > (sample().adj.len() + sample().members.len()) as u64,
            "a record is paced in more than one piece"
        );
        let synced = trace.counters().get("graph.derived sidecar synced a chunk").copied().unwrap_or(0);
        // A sync at least every `sync_every + chunk` bytes (5 + 3), records or not.
        assert!(synced >= body_bytes / 8, "synced within records: {synced} for {body_bytes} bytes");
        let a = std::fs::read(sidecar_path(&whole, b"pfx")).expect("whole");
        let b = std::fs::read(sidecar_path(&chunked, b"pfx")).expect("chunked");
        assert_eq!(a, b, "chunking and pacing must not change a byte");
        let _ = std::fs::remove_dir_all(&whole);
        let _ = std::fs::remove_dir_all(&chunked);
    }

    /// The bytes of every record body in the sample's sidecar: the file up to
    /// its table of contents.
    fn sample_body_bytes(dir: &Path) -> u64 {
        SidecarReader::open(dir, b"pfx", SEALED, &TocKey::Unkeyed).expect("open").toc_offset
    }

    /// ADOPTING A SIDECAR BUILDS NO DENSE DIRECTORY (ledger L-2026). An
    /// adjacency record's directory is checked against its entries by its
    /// terminator alone: built dense to read its last entry, it cost four
    /// bytes a node id for every table, about 32 MB a table at a loaded server's
    /// size, made and freed for each of hundreds of tables beside the ones
    /// adopted.
    #[test]
    fn decoding_an_adjacency_record_builds_no_dense_directory() {
        let dir = tmpdir("no-dense");
        write_sample(&dir);
        let before = crate::dense_directories_built_on_this_thread();
        let records = read_all(&dir, SEALED).expect("read");
        assert!(matches_sample(&records), "the fixture reads back whole");
        assert_eq!(
            crate::dense_directories_built_on_this_thread(),
            before,
            "decoding the sidecar's adjacency records built a dense directory"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ONE BODY BUFFER FOR EVERY RECORD (ledger L-2026). Each record's body
    /// was read into an allocation of its own, as large as the record, freed
    /// once it was decoded: hundreds of transients the size of an adjacency
    /// table, beside the tables adopted from them.
    #[test]
    fn a_reader_reads_every_record_into_one_body_buffer() {
        let dir = tmpdir("one-body");
        write_sample(&dir);
        let mut r = SidecarReader::open(&dir, b"pfx", SEALED, &TocKey::Unkeyed).expect("open");
        assert!(r.len() > 2, "the fixture holds several records");
        for i in 0..r.len() {
            assert!(r.read_record(i).is_some(), "record {i} reads back");
        }
        assert_eq!(r.body_allocations, 1, "the reader allocated a body for each record");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_sidecar_round_trips_exactly() {
        let dir = tmpdir("rt");
        write_sample(&dir);
        let r = SidecarReader::open(&dir, b"pfx", SEALED, &TocKey::Unkeyed).expect("open");
        assert_eq!(r.stamp(), STAMP);
        let records = read_all(&dir, SEALED).expect("read");
        assert!(matches_sample(&records), "the encoding must be lossless");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// THE MEMBERSHIP OF EVERY NODE IS TOLD FROM AN EARLIER BUILD'S (ledger
    /// L-2009): this build's, from node records, reads back as
    /// `Record::EveryNode`, and the form an earlier build wrote it in, a
    /// label's membership of token `u32::MAX`, as `Record::Members`. A marked
    /// record of another token is a writer's fault, refused.
    #[test]
    fn a_membership_of_every_node_reads_back_marked_and_an_earlier_builds_does_not() {
        let dir = tmpdir("every-node");
        let mut w = SidecarWriter::create(&dir, b"pfx", TocKey::Unkeyed).expect("create");
        w.add_members(4, &[1, 2]).expect("a label's");
        w.add_members(u32::MAX, &[1, 2]).expect("an earlier build's");
        w.add_every_node(&[1, 2, 3]).expect("this build's");
        w.finish(STAMP, SEALED).expect("finish");
        let records = read_all(&dir, SEALED).expect("read");
        assert!(matches!(&records[0], Record::Members { token: 4, ids } if ids == &[1, 2]), "a label's membership");
        assert!(
            matches!(&records[1], Record::Members { token: u32::MAX, ids } if ids == &[1, 2]),
            "an earlier build's membership of every node read back as other than a label's membership of its token"
        );
        assert!(
            matches!(&records[2], Record::EveryNode { ids } if ids == &[1, 2, 3]),
            "this build's membership of every node did not read back marked"
        );
        assert!(
            decode_record(KIND_EVERY_NODE, &encode_members(4, &[1])).is_none(),
            "a marked membership of a label's token was read"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two writers of one sidecar at once: the second is REFUSED while the
    /// first is open, instead of truncating the temporary file under it —
    /// which on 2026-09-27 published an empty sidecar as a success (see
    /// `WRITING`). Another graph's sidecar is not held, the first writer's
    /// file lands whole, and finishing frees the path.
    #[test]
    fn a_second_writer_of_one_sidecar_is_refused_while_the_first_is_open() {
        let dir = tmpdir("claim");
        let s = sample();
        let mut first = SidecarWriter::create(&dir, b"pfx", TocKey::Unkeyed).expect("create");
        for (key, index, entries, sorted) in &s.adj {
            first.add_adj(key, index, entries, *sorted).expect("adj");
        }
        let second = SidecarWriter::create(&dir, b"pfx", TocKey::Unkeyed);
        assert!(
            matches!(&second, Err(e) if e.kind() == io::ErrorKind::WouldBlock),
            "a second writer of the same sidecar must be refused, got {:?}",
            second.as_ref().map(|_| "a writer")
        );
        drop(second);
        SidecarWriter::create(&dir, b"other", TocKey::Unkeyed)
            .expect("another graph's sidecar is not held")
            .abandon();
        for (token, ids) in &s.members {
            first.add_members(*token, ids).expect("members");
        }
        first.finish(STAMP, SEALED).expect("finish");
        let records = read_all(&dir, SEALED).expect("the first writer's file is whole");
        assert!(matches_sample(&records), "and it is what the first wrote");
        SidecarWriter::create(&dir, b"pfx", TocKey::Unkeyed)
            .expect("finishing frees the path")
            .abandon();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// EVERY single-byte flip in the file must be refused — at open (footer,
    /// TOC) or at the record it lands in — and no flipped record may ever be
    /// handed back as a good one. Not a sampled flip: a corrupt CSR that parses
    /// is a wrong answer with a valid-looking file.
    #[test]
    fn every_flipped_byte_is_refused() {
        let dir = tmpdir("flip");
        write_sample(&dir);
        let path = sidecar_path(&dir, b"pfx");
        let good = std::fs::read(&path).expect("read");
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x01;
            std::fs::write(&path, &bad).expect("write");
            match read_all(&dir, SEALED) {
                None => {}
                Some(records) => panic!(
                    "a flip at byte {i} of {} was read as {} good record(s)",
                    good.len(),
                    records.len()
                ),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A TRUNCATED file is refused rather than parsed short. Truncation is the
    /// shape a crash mid-write produces (though the rename means a torn file
    /// never sits at the final path), and it is the one case where a length
    /// prefix promises more than the file holds.
    #[test]
    fn a_truncated_sidecar_is_refused() {
        let dir = tmpdir("trunc");
        write_sample(&dir);
        let path = sidecar_path(&dir, b"pfx");
        let good = std::fs::read(&path).expect("read");
        for cut in 0..good.len() {
            std::fs::write(&path, &good[..cut]).expect("write");
            assert!(
                read_all(&dir, SEALED).is_none(),
                "a file truncated to {cut} bytes was accepted"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A wrong vintage is refused even though every byte is intact and every
    /// checksum passes — the failure a checksum cannot see.
    #[test]
    fn a_moved_sealed_set_refuses_an_intact_file() {
        let dir = tmpdir("vintage");
        write_sample(&dir);
        assert!(
            SidecarReader::open(&dir, b"pfx", SEALED, &TocKey::Unkeyed).is_some(),
            "the matching vintage must load, or the negative below is vacuous"
        );
        assert!(
            SidecarReader::open(&dir, b"pfx", SEALED ^ 1, &TocKey::Unkeyed).is_none(),
            "a sealed set that moved must REFUSE an otherwise perfect file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An abandoned writer leaves nothing at the final path, and a finished
    /// one replaces what was there.
    #[test]
    fn abandon_publishes_nothing_and_finish_replaces() {
        let dir = tmpdir("abandon");
        let w = SidecarWriter::create(&dir, b"pfx", TocKey::Unkeyed).expect("create");
        w.abandon();
        assert!(SidecarReader::open(&dir, b"pfx", SEALED, &TocKey::Unkeyed).is_none());
        write_sample(&dir);
        assert!(SidecarReader::open(&dir, b"pfx", SEALED, &TocKey::Unkeyed).is_some());
        let mut w = SidecarWriter::create(&dir, b"pfx", TocKey::Unkeyed).expect("create");
        w.add_members(4, &[1, 2]).expect("m");
        w.finish(STAMP + 1, SEALED + 1).expect("finish");
        let r = SidecarReader::open(&dir, b"pfx", SEALED + 1, &TocKey::Unkeyed).expect("open");
        assert_eq!((r.stamp(), r.len()), (STAMP + 1, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file renamed to another graph's name is refused, though every byte
    /// is intact and the vintage matches: the TOC hash covers the prefix of
    /// the graph that wrote it (remediation plan NEW-5).
    #[test]
    fn a_sidecar_renamed_to_another_graphs_name_is_refused() {
        let dir = tmpdir("renamed");
        write_sample(&dir);
        std::fs::rename(sidecar_path(&dir, b"pfx"), sidecar_path(&dir, b"pfy")).expect("rename");
        assert!(
            matches!(
                SidecarReader::open_reporting(&dir, b"pfy", &[SEALED], &TocKey::Unkeyed),
                Err(SidecarRefusal::Unreadable(why)) if why.contains("another graph")
            ),
            "a file written for another graph must be refused, and say so"
        );
        // Renamed back, it is its own graph's file again: what refused it was
        // the prefix, not damage.
        std::fs::rename(sidecar_path(&dir, b"pfy"), sidecar_path(&dir, b"pfx")).expect("rename back");
        assert!(matches!(read_all(&dir, SEALED), Some(r) if matches_sample(&r)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store sealed at rest over a key ring of its own, and the MAC of the
    /// graph `(realm, ns)` under it.
    fn keyed(realm: u32, ns: u32) -> (std::sync::Arc<engram_store::AtRest>, TocKey) {
        use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
        let rng = std::sync::Arc::new(SystemKeyRng::new());
        let ring = std::sync::Arc::new(KeyRing::new(
            std::sync::Arc::new(LocalCustodian::new(vec![(1, [7; 32])], rng.clone())),
            std::sync::Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        ));
        let at_rest = engram_store::AtRest::new(ring, std::sync::Arc::new(|| 1));
        let mac = at_rest
            .structure_mac(engram_key::Realm(realm), engram_key::Namespace(ns))
            .expect("mac");
        (at_rest, TocKey::Keyed(mac))
    }

    /// A keyed sidecar round trips under its key, and EVERY single-byte flip
    /// in it is refused — the footer's keyed flag among them.
    #[test]
    fn a_keyed_sidecar_round_trips_and_every_flipped_byte_is_refused() {
        let dir = tmpdir("keyed-flip");
        let (_at_rest, key) = keyed(1, 1);
        write_sample_with(&dir, key.clone());
        assert!(matches_sample(&read_all_with(&dir, SEALED, &key).expect("its own key reads it")));
        let path = sidecar_path(&dir, b"pfx");
        let good = std::fs::read(&path).expect("read");
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x01;
            std::fs::write(&path, &bad).expect("write");
            if let Some(records) = read_all_with(&dir, SEALED, &key) {
                panic!("a flip at byte {i} of {} was read as {} good record(s)", good.len(), records.len());
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A keyed file is the graph's own: another namespace of the same realm,
    /// another realm, and a reader with no key at all refuse it; a reader
    /// with a key refuses a file that carries only a hash.
    #[test]
    fn a_keyed_sidecar_opens_only_under_its_graphs_key_and_a_sealed_store_refuses_a_hashed_one() {
        let dir = tmpdir("keyed-whose");
        let (at_rest, key) = keyed(1, 1);
        write_sample_with(&dir, key.clone());
        let sibling = TocKey::Keyed(
            at_rest.structure_mac(engram_key::Realm(1), engram_key::Namespace(2)).expect("mac"),
        );
        let (_other_store, other_realm) = keyed(2, 1);
        for (what, k) in [("a sibling namespace", &sibling), ("another realm", &other_realm)] {
            assert!(
                matches!(
                    SidecarReader::open_reporting(&dir, b"pfx", &[SEALED], k),
                    Err(SidecarRefusal::Unreadable(why)) if why.contains("graph's key")
                ),
                "{what}'s key opened the file"
            );
        }
        assert!(
            matches!(
                SidecarReader::open_reporting(&dir, b"pfx", &[SEALED], &TocKey::Unkeyed),
                Err(SidecarRefusal::Unreadable(why)) if why.contains("holds no key")
            ),
            "a store without keys read a keyed file"
        );
        write_sample(&dir);
        let (_, trace) = engram_observe::with_trace(|| {
            assert!(
                matches!(
                    SidecarReader::open_reporting(&dir, b"pfx", &[SEALED], &key),
                    Err(SidecarRefusal::Unreadable(why)) if why.contains("without the graph's key")
                ),
                "a sealed store adopted a file carrying only a hash"
            );
        });
        assert_eq!(
            trace.counters().get("graph.derived sidecar refused: written without the key").copied(),
            Some(1)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What a writer without the key can do to a keyed file: rewrite its
    /// TOC's record of its writer and recompute its check — as a hash, with
    /// the keyed flag either way. Every forgery is refused.
    #[test]
    fn a_keyed_sidecar_whose_check_was_recomputed_without_the_key_is_refused() {
        let dir = tmpdir("keyed-forged");
        let (_at_rest, key) = keyed(1, 1);
        write_sample_with(&dir, key.clone());
        let path = sidecar_path(&dir, b"pfx");
        let good = std::fs::read(&path).expect("read");
        let f = good.len() - FOOTER_LEN;
        let le = |at: usize| u64::from_le_bytes(good[at..at + 8].try_into().expect("8"));
        let (stamp, sealed, toc_at, toc_len) = (le(f), le(f + 8), le(f + 16) as usize, le(f + 24) as usize);
        let toc = &good[toc_at..toc_at + toc_len];
        for flag in [0u32, 1] {
            let mut forged = good.clone();
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&stamp.to_le_bytes());
            bytes.extend_from_slice(&sealed.to_le_bytes());
            bytes.extend_from_slice(&flag.to_le_bytes());
            bytes.extend_from_slice(&3u32.to_le_bytes());
            bytes.extend_from_slice(b"pfx");
            bytes.extend_from_slice(toc);
            forged[f + 32..f + 64].copy_from_slice(blake3::hash(&bytes).as_bytes());
            forged[f + 64..f + 68].copy_from_slice(&flag.to_le_bytes());
            std::fs::write(&path, &forged).expect("write");
            assert!(read_all_with(&dir, SEALED, &key).is_none(), "a forgery with flag {flag} was read");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two graphs in one directory get two files. Sharing one would let a
    /// sidecar describe another tenant's rows and pass every check it has.
    #[test]
    fn different_prefixes_do_not_share_a_file() {
        let a = sidecar_path(Path::new("/d"), b"\x01\x02");
        let b = sidecar_path(Path::new("/d"), b"\x01\x03");
        assert_ne!(a, b);
    }
}
