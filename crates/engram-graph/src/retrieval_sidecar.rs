//! Retrieval sidecars: a persisted vector index beside the store (the
//! remediation plan's D3 and D4), written under the security plan's rule for
//! retrieval structures (NEW-6).
//!
//! A sparse index (D8) has none, by design: a sidecar is adopted by
//! verification (below), which reads the index's column as a build does, and
//! a sparse build IS that read plus a linear inversion into postings — there
//! is no graph to save building. Were a sidecar adopted without that read,
//! it would need a durable commit sequence per graph to prove it current
//! (the security plan's M39), which does not exist yet.
//!
//! # What NEW-6 asks, and how it is met
//!
//! - **Store-values, never shape-only.** A neighbour graph, a vector, a filter
//!   column and a posting list carry plaintext or its geometry. The writer is
//!   registered as `store-values` in `xtask/file-writers.txt`.
//! - **One envelope per record**, sealed through the store
//!   ([`engram_store::Store::seal_retrieval_record`], which seals through
//!   `AtRest::seal_sidecar`) under its graph's namespace key, and opened
//!   under the key view of the work that loads it. A record is what the
//!   loader decodes on its own — a run of ids, of vectors, of neighbour lists —
//!   so memory at load is a record, and a refused record is refused alone.
//! - **The binding** of each record is, in this order,
//!   `realm ‖ ns ‖ index name ‖ token ‖ format version ‖ record index ‖
//!   vintage`: the realm and namespace as four bytes each, big-endian; the
//!   index name as a four-byte length and its bytes; the token (the indexed
//!   property's) and the format as four bytes; the record index and the
//!   vintage as eight. Each part refuses something: a record copied to
//!   another graph, moved to another index or property, read by another
//!   format's decoder, reordered or spliced within its file, or taken from
//!   another build of the same index.
//! - **The vintage** is the graph's commit point when the base was written:
//!   a point of the graph's own stream, which only its own commits move, never
//!   the store's clock. It names a BUILD; it is not what makes a file safe to
//!   serve (below).
//! - **In a store that seals, a record in the clear is refused**; a store that
//!   does not seal binds its records to the same fields by hash.
//! - **A shredded realm's sidecar is garbage**: it no longer opens, and the
//!   loader removes it.
//!
//! # Adopted by verification, not by a clock
//!
//! A sidecar is not trusted to be current. The index that loads one reads its
//! column exactly as a build would — the scan is the cheap part of a build —
//! and holds every row against the loaded base: a row whose vector or filter
//! values moved is tombstoned and carried in the pending changes, a row no
//! longer indexed is tombstoned, a new row is pending. What it saves is the
//! graph construction, which is the expensive part (12.9 s of a 20,000-vector
//! build). So a sidecar of an older build, or one restored from a backup,
//! answers exactly as the store stands, and a write by another tenant never
//! costs this one a rebuild: nothing is compared against the store's clock.
//!
//! # Layout
//!
//! `u64 length ‖ record` repeated, then a footer: `record count u64 ‖
//! vintage u64 ‖ format u32 ‖ kind u8 ‖ "EGRX"`. Written to a temporary file,
//! synced, renamed over the index's name and the directory synced; a file cut
//! short has no footer and is refused.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use engram_key::{Namespace, Realm};
use engram_store::{Store, StoreError};

use crate::GraphError;

/// The format these records are written in.
pub(crate) const FORMAT: u32 = 1;

const MAGIC: &[u8; 4] = b"EGRX";

/// `count ‖ vintage ‖ format ‖ kind ‖ magic`.
const FOOTER: usize = 8 + 8 + 4 + 1 + 4;

/// The largest record a loader will read.
const RECORD_MAX: u64 = 1 << 30;

/// What a sidecar holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A node vector index.
    Vector,
    /// A relationship vector index.
    RelVector,
    /// An algorithm's kept result (`crate::algo::kept`): no index's, and named
    /// so that whatever clears a graph's or a realm's sidecars takes it.
    Kept,
}

impl Kind {
    fn tag(self) -> &'static str {
        match self {
            Kind::Vector | Kind::Kept => "vec",
            Kind::RelVector => "rvec",
        }
    }

    fn byte(self) -> u8 {
        match self {
            Kind::Vector => 1,
            Kind::RelVector => 2,
            Kind::Kept => 3,
        }
    }
}

/// How the files of the kept results of the graph `(realm, ns)` begin: a vector
/// index's coordinate, then a word no index's hash is.
pub(crate) fn kept_prefix(realm: Realm, ns: Namespace) -> String {
    format!("{}-{:08x}{:08x}-kept-", Kind::Kept.tag(), realm.0, ns.0)
}

/// Which index a sidecar is of: the coordinate, the index, the property.
#[derive(Debug, Clone)]
pub(crate) struct Identity<'a> {
    pub(crate) kind: Kind,
    pub(crate) realm: Realm,
    pub(crate) ns: Namespace,
    pub(crate) index: &'a str,
    pub(crate) token: u32,
}

impl Identity<'_> {
    /// The file: coordinate-first, as the range sidecar's is, so two graphs'
    /// files never collide; the index's name hashed, since a name may hold any
    /// character. The binding, not the name, is what refuses a moved file.
    pub(crate) fn path(&self, dir: &Path) -> PathBuf {
        if self.kind == Kind::Kept {
            // `index` is a hash already.
            return dir.join(format!("{}{}.egrx", kept_prefix(self.realm, self.ns), self.index));
        }
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in self.index.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
        dir.join(format!("{}-{:08x}{:08x}-{h:016x}.egrx", self.kind.tag(), self.realm.0, self.ns.0))
    }

    /// Record `record`'s binding, under `vintage`.
    fn binding(&self, record: u64, vintage: u64) -> Vec<u8> {
        let mut b = Vec::with_capacity(40 + self.index.len());
        b.extend_from_slice(&self.realm.0.to_be_bytes());
        b.extend_from_slice(&self.ns.0.to_be_bytes());
        b.extend_from_slice(&(self.index.len() as u32).to_be_bytes());
        b.extend_from_slice(self.index.as_bytes());
        b.extend_from_slice(&self.token.to_be_bytes());
        b.extend_from_slice(&FORMAT.to_be_bytes());
        b.extend_from_slice(&record.to_be_bytes());
        b.extend_from_slice(&vintage.to_be_bytes());
        b
    }
}

/// Writes one sidecar, record by record. Dropped before
/// [`Writer::finish`], it removes its temporary file.
pub(crate) struct Writer<'a> {
    store: &'a Store,
    id: Identity<'a>,
    vintage: u64,
    out: std::io::BufWriter<std::fs::File>,
    tmp: PathBuf,
    path: PathBuf,
    records: u64,
    done: bool,
    /// How this file reaches the device: a bulk background write, synced
    /// and paced as the store says (`engram_store::bulk`).
    bulk: engram_store::BulkWrite,
    /// Bytes written since the last sync.
    unsynced: u64,
}

impl<'a> Writer<'a> {
    /// A writer of `id`'s sidecar in `dir`, for the build at `vintage`.
    pub(crate) fn create(store: &'a Store, dir: &Path, id: Identity<'a>, vintage: u64) -> Result<Writer<'a>, GraphError> {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = id.path(dir);
        let tmp = path.with_extension(format!(
            "egrxtmp{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let file = std::fs::File::create(&tmp).map_err(io)?;
        Ok(Writer {
            store,
            id,
            vintage,
            out: std::io::BufWriter::with_capacity(1 << 20, file),
            tmp,
            path,
            records: 0,
            done: false,
            bulk: store.bulk_write(),
            unsynced: 0,
        })
    }

    /// Seal and append the next record.
    pub(crate) fn record(&mut self, plain: &[u8]) -> Result<(), GraphError> {
        let sealed = self
            .store
            .seal_retrieval_record(self.id.realm, self.id.ns, &self.id.binding(self.records, self.vintage), plain)
            .map_err(GraphError::Store)?;
        self.out.write_all(&(sealed.len() as u64).to_le_bytes()).map_err(io)?;
        self.out.write_all(&sealed).map_err(io)?;
        self.records += 1;
        let n = 8 + sealed.len() as u64;
        self.bulk.pace(n);
        self.unsynced += n;
        if self.bulk.sync_bytes > 0 && self.unsynced >= self.bulk.sync_bytes {
            self.out.flush().map_err(io)?;
            self.out.get_ref().sync_data().map_err(io)?;
            self.unsynced = 0;
        }
        Ok(())
    }

    /// Write the footer, sync, and publish under the index's name.
    pub(crate) fn finish(mut self) -> Result<(), GraphError> {
        self.close_off()?;
        self.publish()
    }

    /// Write the footer and sync: the file is whole, under its temporary name.
    pub(crate) fn close_off(&mut self) -> Result<(), GraphError> {
        let mut footer = Vec::with_capacity(FOOTER);
        footer.extend_from_slice(&self.records.to_le_bytes());
        footer.extend_from_slice(&self.vintage.to_le_bytes());
        footer.extend_from_slice(&FORMAT.to_le_bytes());
        footer.push(self.id.kind.byte());
        footer.extend_from_slice(MAGIC);
        self.out.write_all(&footer).map_err(io)?;
        self.out.flush().map_err(io)?;
        self.out.get_ref().sync_all().map_err(io)?;
        Ok(())
    }

    /// Whether the file has its name.
    pub(crate) fn published(&self) -> bool {
        self.done
    }

    /// Give the file [`Writer::close_off`] made whole its name. An error leaves
    /// the file that had the name in its place, unless
    /// [`Writer::published`].
    pub(crate) fn publish(&mut self) -> Result<(), GraphError> {
        // Windows refuses a rename onto an existing file; on the platforms the
        // server runs on the rename replaces atomically.
        if cfg!(windows) && self.path.exists() {
            let _ = std::fs::remove_file(&self.path);
        }
        std::fs::rename(&self.tmp, &self.path).map_err(io)?;
        self.done = true;
        // The directory too, so the rename survives a power loss, as every
        // segment rename does (M18); on Windows the call does nothing, the
        // filesystem journalling the rename itself.
        engram_log::sync_parent_dir(&self.path).map_err(io)?;
        engram_observe::counted!("graph.retrieval sidecars written");
        Ok(())
    }
}

impl Drop for Writer<'_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = std::fs::remove_file(&self.tmp);
        }
    }
}

/// Why a sidecar was not loaded.
#[derive(Debug)]
pub(crate) enum Unloaded {
    /// There is none.
    Missing,
    /// Its realm was shredded: it no longer opens, and was removed.
    Shredded,
    /// It is not one this index can use: a moved, tampered, truncated or
    /// foreign file, or one of another format — the reason says which.
    Refused(String),
    /// It could not be read for a reason of the work reading it — outside
    /// its key view, keys unavailable. Nothing about the file is judged.
    Failed(StoreError),
}

/// Why a read of a record failed: the file ends before the record does, or the
/// read itself failed, which says nothing of the file.
pub(crate) fn not_read(e: &std::io::Error) -> Unloaded {
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        return Unloaded::Refused("cut short".into());
    }
    Unloaded::Refused(format!("unreadable: {e}"))
}

/// Reads one sidecar, record by record, each opened under its binding.
pub(crate) struct Reader<'a> {
    store: &'a Store,
    id: Identity<'a>,
    file: std::io::BufReader<std::fs::File>,
    vintage: u64,
    records: u64,
    next: u64,
    end: u64,
    path: PathBuf,
}

impl<'a> Reader<'a> {
    /// `id`'s sidecar in `dir`, its footer checked.
    pub(crate) fn open(store: &'a Store, dir: &Path, id: Identity<'a>) -> Result<Reader<'a>, Unloaded> {
        let path = id.path(dir);
        let mut file = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Unloaded::Missing),
            Err(e) => return Err(Unloaded::Refused(format!("unreadable: {e}"))),
        };
        let len = file.metadata().map_err(|e| Unloaded::Refused(format!("unreadable: {e}")))?.len();
        if len < FOOTER as u64 {
            return Err(Unloaded::Refused("shorter than its footer".into()));
        }
        let mut footer = [0u8; FOOTER];
        file.seek(SeekFrom::Start(len - FOOTER as u64))
            .and_then(|_| file.read_exact(&mut footer))
            .map_err(|e| Unloaded::Refused(format!("unreadable footer: {e}")))?;
        let u64_at = |i: usize| u64::from_le_bytes(footer[i..i + 8].try_into().expect("8"));
        if &footer[FOOTER - 4..] != MAGIC {
            return Err(Unloaded::Refused("no sidecar footer".into()));
        }
        if u32::from_le_bytes(footer[16..20].try_into().expect("4")) != FORMAT {
            return Err(Unloaded::Refused("another format".into()));
        }
        if footer[20] != id.kind.byte() {
            return Err(Unloaded::Refused("another kind of index".into()));
        }
        let (records, vintage) = (u64_at(0), u64_at(8));
        file.seek(SeekFrom::Start(0)).map_err(|e| Unloaded::Refused(format!("unreadable: {e}")))?;
        Ok(Reader {
            store,
            id,
            file: std::io::BufReader::with_capacity(1 << 20, file),
            vintage,
            records,
            next: 0,
            end: len - FOOTER as u64,
            path,
        })
    }

    /// The build its footer names, which every record is bound to.
    pub(crate) fn vintage(&self) -> u64 {
        self.vintage
    }

    /// The bytes of its records.
    pub(crate) fn size(&self) -> u64 {
        self.end
    }

    /// The next record, opened; `Ok(None)` after the last one.
    pub(crate) fn next_record(&mut self) -> Result<Option<Vec<u8>>, Unloaded> {
        let pos = self.file.stream_position().map_err(|e| Unloaded::Refused(format!("unreadable: {e}")))?;
        if self.next == self.records {
            return if pos == self.end {
                Ok(None)
            } else {
                Err(Unloaded::Refused("bytes past its last record".into()))
            };
        }
        let mut len = [0u8; 8];
        self.file.read_exact(&mut len).map_err(|e| not_read(&e))?;
        let len = u64::from_le_bytes(len);
        if len > RECORD_MAX || pos + 8 + len > self.end {
            return Err(Unloaded::Refused("a record longer than its file".into()));
        }
        let mut sealed = vec![0u8; len as usize];
        self.file.read_exact(&mut sealed).map_err(|e| not_read(&e))?;
        let binding = self.id.binding(self.next, self.vintage);
        self.next += 1;
        match self.store.open_retrieval_record(self.id.realm, self.id.ns, &binding, &sealed) {
            Ok(Some(plain)) => Ok(Some(plain)),
            Ok(None) => {
                // Garbage: nothing will ever open it again.
                let _ = std::fs::remove_file(&self.path);
                Err(Unloaded::Shredded)
            }
            Err(StoreError::ReadRefused(engram_store::AtRestError::Refused)) => Err(Unloaded::Refused(format!(
                "record {} did not open under its binding",
                self.next - 1
            ))),
            Err(e) => Err(Unloaded::Failed(e)),
        }
    }

    /// Every record left, or why not.
    pub(crate) fn all(mut self) -> Result<Vec<Vec<u8>>, Unloaded> {
        let mut out = Vec::with_capacity(self.records.min(1 << 16) as usize);
        while let Some(r) = self.next_record()? {
            out.push(r);
        }
        Ok(out)
    }
}

impl std::fmt::Display for Unloaded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unloaded::Missing => f.write_str("there is none"),
            Unloaded::Shredded => f.write_str("its realm was shredded, and it was removed"),
            Unloaded::Refused(why) => write!(f, "refused: {why}"),
            Unloaded::Failed(e) => write!(f, "not read: {e}"),
        }
    }
}

/// Remove every retrieval sidecar of `realm` in `dir` — what a shred of the
/// realm leaves behind (NEW-6: a shred deletes them). Named coordinate-first,
/// so the realm's are exactly the files whose name carries it. The count
/// removed; a file that cannot be removed is left, and opens to nothing.
pub fn remove_retrieval_sidecars(dir: &Path, realm: Realm) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        let ours = [Kind::Vector, Kind::RelVector]
            .iter()
            .any(|k| name.starts_with(&format!("{}-{:08x}", k.tag(), realm.0)) && is_sidecar_file(name));
        if ours && std::fs::remove_file(e.path()).is_ok() {
            removed += 1;
        }
    }
    if removed > 0 {
        engram_observe::counted!("graph.retrieval sidecars of a shredded realm removed");
    }
    removed
}

/// Remove every file of `realm` a store's directory holds beside its
/// segments — what a shred of the realm leaves behind (remediation plan L10):
/// its range-index sidecars (`idx-…`), its derived adjacency sidecars
/// (`derived-…`, with one a start refused and renamed aside) and its retrieval
/// sidecars, with any temporary a write of one left. Each is named coordinate-first, the realm as eight hex digits, so
/// the realm's are exactly the files whose name begins with it. After a shred
/// none of them opens, but each still says, in its name and its shape, whose
/// rows it described — and the derived one is the realm's topology. Run at
/// the shred and again at every start, so a crash between the two leaves
/// nothing. The count removed; a file that cannot be removed is left, and
/// opens to nothing.
pub fn remove_realm_sidecars(dir: &Path, realm: Realm) -> usize {
    let idx = format!("idx-{:08x}", realm.0);
    let derived = format!("derived-{:08x}", realm.0);
    let mut removed = remove_matching(dir, |name| {
        (name.starts_with(&idx) && (name.ends_with(".idx") || name.ends_with(".idxtmp")))
            || (name.starts_with(&derived) && is_derived_sidecar_file(name))
    });
    removed += remove_retrieval_sidecars(dir, realm);
    if removed > 0 {
        engram_observe::counted!("graph.sidecars of a shredded realm removed", removed as u64);
    }
    removed
}

/// [`remove_realm_sidecars`] for one graph: every file of `(realm, ns)` beside
/// the segments — range-index, derived and retrieval sidecars, with any
/// temporary a write of one left and a refused derived one renamed aside — what a `DROP NAMESPACE` leaves behind
/// (remediation plan NEW-3, L10). Each is named coordinate-first, the realm
/// then the namespace as eight hex digits each, so the graph's are exactly
/// the files whose name begins with both. Run at the drop and again at every
/// start. The count removed.
pub fn remove_namespace_sidecars(dir: &Path, realm: Realm, ns: Namespace) -> usize {
    let coord = format!("{:08x}{:08x}", realm.0, ns.0);
    let (idx, derived) = (format!("idx-{coord}"), format!("derived-{coord}"));
    let retrieval: Vec<String> = [Kind::Vector, Kind::RelVector]
        .iter()
        .map(|k| format!("{}-{coord}", k.tag()))
        .collect();
    let removed = remove_matching(dir, |name| {
        (name.starts_with(&idx) && (name.ends_with(".idx") || name.ends_with(".idxtmp")))
            || (name.starts_with(&derived) && is_derived_sidecar_file(name))
            || (retrieval.iter().any(|p| name.starts_with(p.as_str())) && is_sidecar_file(name))
    });
    if removed > 0 {
        engram_observe::counted!("graph.sidecars of a dropped namespace removed", removed as u64);
    }
    removed
}

/// Remove the retrieval sidecars of the graph `(realm, ns)` in `dir` whose
/// index is not one of `keep` — an index dropped, or its property encrypted,
/// while a crash kept its files (the #28 review, minor 6). An algorithm's kept
/// result is no index's: it is judged by what it was computed from
/// (`Graph::sweep_kept_results`), and a temporary of one goes here as any does.
/// The count removed.
pub(crate) fn remove_orphan_sidecars(dir: &Path, realm: Realm, ns: Namespace, keep: &[&str]) -> usize {
    let coord = format!("{:08x}{:08x}-", realm.0, ns.0);
    let kept: Vec<String> = keep
        .iter()
        .flat_map(|index| {
            [Kind::Vector, Kind::RelVector].into_iter().filter_map(move |kind| {
                let path = Identity { kind, realm, ns, index, token: 0 }.path(dir);
                path.file_stem().and_then(|s| s.to_str()).map(str::to_string)
            })
        })
        .collect();
    let results = kept_prefix(realm, ns);
    remove_matching(dir, |name| {
        let ours = [Kind::Vector, Kind::RelVector]
            .iter()
            .any(|k| name.starts_with(&format!("{}-{coord}", k.tag())))
            && is_sidecar_file(name)
            && !(name.starts_with(&results) && name.ends_with(".egrx"));
        ours && !kept.iter().any(|s| name.starts_with(&format!("{s}.")))
    })
}

/// A sidecar's name, or a temporary a write of one left (`.egrxtmp…`).
fn is_sidecar_file(name: &str) -> bool {
    name.ends_with(".egrx") || name.contains(".egrxtmp")
}

/// A derived sidecar's name, a temporary a write of one left (`.dsctmp`), or
/// the name one a start refused was renamed to when the disk would not remove
/// it (`derived_sidecar::set_aside_path`): each holds, or held, the graph's
/// topology.
fn is_derived_sidecar_file(name: &str) -> bool {
    name.ends_with(".dsc")
        || name.ends_with(".dsctmp")
        || name.ends_with(&format!(".{}", crate::derived_sidecar::SET_ASIDE_EXTENSION))
}

/// Remove `index`'s sidecars of the graph at `(realm, ns)` — node and
/// relationship, with any temporary a write left: what a DROP INDEX leaves
/// otherwise, for as long as the directory lives (the rev 275 review). The
/// count removed.
pub(crate) fn remove_index_sidecars(dir: &Path, realm: Realm, ns: Namespace, index: &str) -> usize {
    let stems: Vec<String> = [Kind::Vector, Kind::RelVector]
        .iter()
        .filter_map(|&kind| {
            let path = Identity { kind, realm, ns, index, token: 0 }.path(dir);
            path.file_stem().and_then(|s| s.to_str()).map(str::to_string)
        })
        .collect();
    remove_matching(dir, |name| stems.iter().any(|s| name.starts_with(&format!("{s}.")) && is_sidecar_file(name)))
}

fn remove_matching(dir: &Path, wanted: impl Fn(&str) -> bool) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        if wanted(name) && std::fs::remove_file(e.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn io(e: std::io::Error) -> GraphError {
    GraphError::Store(StoreError::Durability(format!("a retrieval sidecar: {e}")))
}

// ─── Byte codec for records ─────────────────────────────────────────────────

/// Appends little-endian scalars to a record.
#[derive(Default)]
pub(crate) struct Out(pub(crate) Vec<u8>);

impl Out {
    pub(crate) fn u8(&mut self, x: u8) {
        self.0.push(x);
    }
    pub(crate) fn u32(&mut self, x: u32) {
        self.0.extend_from_slice(&x.to_le_bytes());
    }
    pub(crate) fn u64(&mut self, x: u64) {
        self.0.extend_from_slice(&x.to_le_bytes());
    }
    pub(crate) fn bytes(&mut self, b: &[u8]) {
        self.u64(b.len() as u64);
        self.0.extend_from_slice(b);
    }
}

/// Reads what [`Out`] wrote; every read is checked against the record's end.
pub(crate) struct In<'a>(pub(crate) &'a [u8]);

impl<'a> In<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.0.len() {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_le_bytes(b.try_into().expect("4")))
    }
    pub(crate) fn u64(&mut self) -> Option<u64> {
        self.take(8).map(|b| u64::from_le_bytes(b.try_into().expect("8")))
    }
    pub(crate) fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.u64()?).ok()?;
        self.take(n)
    }
    /// Whether every byte was read.
    pub(crate) fn done(&self) -> bool {
        self.0.is_empty()
    }
}
