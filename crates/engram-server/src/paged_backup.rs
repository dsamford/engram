//! Online backup and restore of a PAGED store (ledger L-2180).
//!
//! # Why this exists
//!
//! [`crate::backup`] backs up a `--data-dir`, whose one log holds its whole
//! history. A paged store's history lives in its sealed segment files, and its
//! log is rotated at each checkpoint behind a spill, so that backup refuses a
//! paged directory and says to stop the server and copy the directory. A
//! production paged store could be backed up only with downtime.
//!
//! # What a paged backup is
//!
//! A consistent pair: the sealed segment files of one moment, which are
//! immutable, and the log's records from the checkpoint boundary those
//! segments stand on (the log file's anchor) to the durable head of that
//! moment. A restore opens the pair as the server opens a paged directory:
//! the segments, then the log replayed from its anchor, a record already in a
//! segment taken for the chain alone.
//!
//! # How it is cut, and why nothing waits on it
//!
//! The running server takes it, since only it holds the store's latches. The
//! cut ([`engram_store::Store::backup_cut`]) takes the group mutex and the log
//! latch, in the order a checkpoint takes them, for as long as it takes to
//! take an `Arc` and read a number. While the cut is held every WAL checkpoint
//! is owed rather than taken, so the log file keeps its records from the
//! anchor; seals, spills and compactions go on. The segments are copied
//! through their own open handles ([`engram_store::paged::PagedSegment::copy_verified_to`]),
//! every block's hash checked as it is read and nothing read through the block
//! cache, so a compaction that unlinks one meanwhile does not take it away and
//! no reader's blocks are evicted for it. The reads are held to a rate: on
//! A loaded server the store's volume runs near its limit, and a copy at full speed
//! would be felt by every statement.
//!
//! # What it holds, and what it does not
//!
//! `segments/` holds each segment under the very name the directory gave it,
//! which a restore writes back, so the open's rules about segment names apply
//! to a restored store as to the original. `engram.wal` holds the records from
//! the anchor up to the head, anchored as the original was. `MANIFEST.json`
//! names every file with its length and BLAKE3, the log's anchor and head, and,
//! for a store sealed at rest, a MAC over all of it under the store's
//! integrity key. Keys are never copied: the keystore, or OpenBao, is backed up
//! as itself. Derived sidecars are not copied either: a restored store builds
//! them again.
//!
//! A backup's directory carries `INCOMPLETE` from its first byte until its
//! manifest is in place, so a backup stopped part way is never taken for one.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_log::{ChainVerify, CommitLog, Entry, Wal, WalAnchor};
use engram_store::{AtRest, Store};
use serde::{Deserialize, Serialize};

use crate::backup::BackupError;

/// The manifest format this build writes and reads.
pub const PAGED_MANIFEST_FORMAT: &str = "engram-backup-paged-1";
/// The manifest's name in a backup's directory.
pub const MANIFEST: &str = "MANIFEST.json";
/// The directory a backup keeps its segment files in.
pub const SEGMENTS: &str = "segments";
/// The backup's log.
pub const WAL: &str = "engram.wal";
/// Present from a backup's first byte until its manifest is in place.
pub const INCOMPLETE: &str = "INCOMPLETE";

/// One segment file a backup holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentFile {
    /// The file's name, as the store's directory gave it.
    pub name: String,
    /// Its seal sequence.
    pub seq: u64,
    /// Its newest commit timestamp, as its footer says: no restore cuts below it.
    pub newest_commit: u64,
    /// Its length in bytes.
    pub bytes: u64,
    /// Its BLAKE3, hex.
    pub blake3: String,
}

/// A paged backup's manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagedManifest {
    /// [`PAGED_MANIFEST_FORMAT`].
    pub format: String,
    /// The engram version that wrote it.
    pub engram: String,
    /// The segment files, oldest first.
    pub segments: Vec<SegmentFile>,
    /// The log's anchor: the sequence of its first record.
    pub wal_first_seq: u64,
    /// The chain hash before it, hex.
    pub wal_prev_hash: String,
    /// The records the log holds.
    pub wal_entries: u64,
    /// The last record's sequence, if it holds any.
    pub wal_last_seq: Option<u64>,
    /// The last record's commit timestamp, if it holds any.
    pub wal_last_commit_ts: Option<u64>,
    /// The chain head after the last record, hex.
    pub wal_head: String,
    /// The durable head the backup was cut at: every record below it.
    pub head_seq: u64,
    /// Whether the store seals at rest.
    pub sealed: bool,
    /// The log's history floor (a history purge's).
    pub history_floor: u64,
    /// A backup this one is the increment of: reserved, `None` until
    /// incremental backups exist.
    pub base_backup: Option<String>,
    /// A sealed store's MAC over every figure above, under its integrity key,
    /// hex.
    pub mac: Option<String>,
}

impl PagedManifest {
    /// What the MAC covers: every figure, in a fixed order and width.
    fn mac_body(&self) -> Vec<u8> {
        let mut b = Vec::new();
        let mut field = |bytes: &[u8]| {
            b.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            b.extend_from_slice(bytes);
        };
        field(PAGED_MANIFEST_FORMAT.as_bytes());
        field(&(self.segments.len() as u64).to_be_bytes());
        for s in &self.segments {
            field(s.name.as_bytes());
            field(&s.seq.to_be_bytes());
            field(&s.newest_commit.to_be_bytes());
            field(&s.bytes.to_be_bytes());
            field(s.blake3.as_bytes());
        }
        field(&self.wal_first_seq.to_be_bytes());
        field(self.wal_prev_hash.as_bytes());
        field(&self.wal_entries.to_be_bytes());
        field(&self.wal_last_seq.map_or([0xff; 8], u64::to_be_bytes));
        field(&self.wal_last_commit_ts.map_or([0xff; 8], u64::to_be_bytes));
        field(self.wal_head.as_bytes());
        field(&self.head_seq.to_be_bytes());
        field(&[u8::from(self.sealed)]);
        field(&self.history_floor.to_be_bytes());
        field(self.base_backup.as_deref().unwrap_or("").as_bytes());
        b
    }
}

/// How a backup is taken.
pub struct PagedBackupOptions<'a> {
    /// The store's paged directory: a destination inside it is refused.
    pub paged_dir: &'a Path,
    /// The store's log file.
    pub wal_path: &'a Path,
    /// The store's keys, when it seals at rest: the manifest's MAC.
    pub at_rest: Option<Arc<AtRest>>,
    /// The read rate, bytes a second; `0` reads unpaced.
    pub read_bytes_per_sec: u64,
    /// Run between the cut and the first byte copied: a test's place to
    /// compact, spill or checkpoint under the hold. `None` in a server.
    pub after_cut: Option<&'a dyn Fn()>,
    /// Set when the server stops: the copy ends at its next run of blocks,
    /// the backup left marked incomplete and the cut let go.
    pub stop: Option<&'a std::sync::atomic::AtomicBool>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Whether `inner` is `outer` or lies under it, by their canonical forms:
/// the rule a backup's place is held to, by each backup and by the backup
/// schedule's start (`crate::backup_schedule_admitted`).
pub(crate) fn within(inner: &Path, outer: &Path) -> bool {
    resolved(inner).starts_with(resolved(outer))
}

/// `p` resolved as the filesystem resolves it; a path not there yet is
/// judged by its nearest existing ancestor.
fn resolved(p: &Path) -> PathBuf {
    let mut at = p.to_path_buf();
    let mut rest = Vec::new();
    loop {
        if let Ok(c) = at.canonicalize() {
            let mut c = c;
            for r in rest.iter().rev() {
                c.push(r);
            }
            return c;
        }
        match (at.file_name().map(std::ffi::OsStr::to_os_string), at.parent()) {
            (Some(n), Some(parent)) => {
                rest.push(n);
                at = parent.to_path_buf();
            }
            _ => return p.to_path_buf(),
        }
    }
}

/// A pacer for reads: sleeps so that the bytes told to it pass at no more than
/// `rate` a second, measured from its start.
struct ReadPace {
    rate: u64,
    start: std::time::Instant,
    told: std::cell::Cell<u64>,
}

impl ReadPace {
    fn tell(&self, bytes: u64) {
        if self.rate == 0 {
            return;
        }
        let told = self.told.get().saturating_add(bytes);
        self.told.set(told);
        let due = std::time::Duration::from_secs_f64(told as f64 / self.rate as f64);
        let elapsed = self.start.elapsed();
        if due > elapsed {
            std::thread::sleep(due - elapsed);
        }
    }
}

/// The bytes of the segment files a paged directory holds.
pub(crate) fn store_bytes(dir: &Path) -> u64 {
    std::fs::read_dir(dir).map_or(0, |rd| {
        rd.filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".seg"))
            .filter_map(|e| e.metadata().ok())
            .map(|m| m.len())
            .fold(0u64, u64::saturating_add)
    })
}

/// Create `dir`, and every parent it lacks, readable by the server's user
/// alone (0700 on unix): a backup's directories (ledger L-2377), so a copy of
/// the store is not open to whoever else can list its volume. A directory
/// already there keeps its mode; [`make_private`] is the caller's to call.
/// Elsewhere a directory takes its parent's list.
pub(crate) fn private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Make `path` readable by the server's user alone on unix: `mode` is 0700
/// for a directory and 0600 for a file. Nothing elsewhere, where a file takes
/// its directory's list.
fn make_private(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

/// Options that create a file of a backup, or truncate one, readable by the
/// server's user alone (0600 on unix): every file a backup writes itself is
/// opened with them (ledger L-2377).
fn backup_file(o: &mut std::fs::OpenOptions) -> &mut std::fs::OpenOptions {
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

/// Write `bytes` to `path` through a temporary sibling, synced, renamed and
/// the rename made durable: a backup's own files, readable by the server's
/// user alone ([`backup_file`]).
fn write_durably(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = backup_file(&mut std::fs::OpenOptions::new()).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    engram_log::sync_parent_dir(path)
}

/// Take an online backup of the paged `store` into `dest`, which must be
/// absent or empty and must not lie in the store's directory or beside its
/// log. Returns the manifest written. The store serves throughout: see the
/// module documentation.
pub fn backup_paged(store: &Store, dest: &Path, opts: &PagedBackupOptions<'_>) -> Result<PagedManifest, BackupError> {
    let wal_dir = opts.wal_path.parent().unwrap_or(opts.wal_path);
    if within(dest, opts.paged_dir) || within(dest, wal_dir) {
        return Err(BackupError::TargetHolds {
            dir: dest.to_path_buf(),
            what: "the store itself: a backup goes to another place than the store's directory or its log's",
        });
    }
    if dest.exists() && std::fs::read_dir(dest)?.next().is_some() {
        return Err(BackupError::TargetNotEmpty(dest.to_path_buf()));
    }
    // ROOM: while the cut is held, a compaction's inputs stay allocated beside
    // its output, and the log keeps growing from the anchor. Refused, before a
    // byte is written, below one full compaction's output (the segments' size)
    // plus the log as it stands, of free space on the store's volume.
    let need = store_bytes(opts.paged_dir).saturating_add(std::fs::metadata(opts.wal_path).map_or(0, |m| m.len()));
    let free = engram_store::volume_free_space_installed(opts.paged_dir)
        .unwrap_or_else(|| fs4::available_space(opts.paged_dir))?;
    if free < need {
        return Err(BackupError::Manifest(format!(
            "the store's volume has {} MB free, under the {} MB its segments and its log take together, which a \
             backup's hold may keep on disk while a compaction runs: nothing was written",
            free >> 20,
            need >> 20
        )));
    }
    // Readable by the server's user alone (ledger L-2377): the directory,
    // made so or, empty and already there, made so now; its segments'
    // directory; and each file it writes, as it is created. A directory
    // already there that the server may not change the mode of (another
    // user's, an operator's mount point) is backed up into as before, the
    // log saying so: a backup that ran there before this does not fail now.
    private_dir(dest)?;
    if let Err(e) = make_private(dest, 0o700) {
        engram_observe::log_warn!(
            "[engram-server] the backup directory '{}' was already there and its mode could not be made the \
             server's user's alone ({e}): its segments' directory and files are, and it is backed up into as it is",
            dest.display()
        );
    }
    private_dir(&dest.join(SEGMENTS))?;
    write_durably(&dest.join(INCOMPLETE), b"a backup is being written here\n")?;
    // Everything appended so far made durable first: the cut copies the log
    // to its durable head, and a record appended but not yet synced would
    // otherwise be left out of a backup taken after it was acknowledged.
    store.sync_pending()?;
    let cut = store.backup_cut();
    if let Some(f) = opts.after_cut {
        f();
    }
    let pace = ReadPace {
        rate: opts.read_bytes_per_sec,
        start: std::time::Instant::now(),
        told: std::cell::Cell::new(0),
    };
    let mut segments = Vec::new();
    for seg in cut.paged_segments() {
        let name = seg
            .file_name()
            .ok_or_else(|| BackupError::Manifest("a segment whose file has no name".to_string()))?
            .to_string();
        let path = dest.join(SEGMENTS).join(&name);
        let part = path.with_extension("part");
        let (digest, bytes) = {
            let mut f = backup_file(&mut std::fs::OpenOptions::new()).open(&part)?;
            let got = seg.copy_verified_to(
                &mut |b| {
                    if opts.stop.is_some_and(|s| s.load(std::sync::atomic::Ordering::Acquire)) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::Interrupted,
                            "the server is stopping: the backup is left incomplete",
                        ));
                    }
                    f.write_all(b)
                },
                &|n| pace.tell(n),
            )?;
            f.sync_all()?;
            got
        };
        std::fs::rename(&part, &path)?;
        segments.push(SegmentFile {
            name,
            seq: seg.seq(),
            newest_commit: seg.newest_commit(),
            bytes,
            blake3: hex(&digest),
        });
    }
    engram_log::sync_parent_dir(&dest.join(SEGMENTS).join("."))?;
    // The log from its anchor to the cut's head: read, never opened for
    // writing, its chain verified from the anchor.
    let (anchor, mut entries) = Wal::read(opts.wal_path).map_err(|e| BackupError::Wal(format!("{e:?}")))?;
    entries.retain(|e| e.seq < cut.head_seq());
    entries.truncate(engram_log::complete_prefix(&entries));
    let head = match CommitLog::verify_entries_from(anchor, &entries) {
        ChainVerify::Intact { head, .. } => head,
        other => return Err(BackupError::ChainBroken(format!("{other:?}"))),
    };
    let floor = Wal::read_history_floor(opts.wal_path).unwrap_or(0);
    let wal_out = dest.join(WAL);
    {
        let (existing, mut wal) = Wal::open(&wal_out).map_err(|e| BackupError::Wal(format!("{e:?}")))?;
        if !existing.is_empty() {
            return Err(BackupError::TargetNotEmpty(wal_out));
        }
        wal.set_history_floor(floor);
        wal.rotate(anchor, &entries)?;
    }
    // The log is written through engram-log's Wal, whose rotation replaces
    // the file it opened: made readable by the server's user alone once it
    // is the one in place.
    make_private(&wal_out, 0o600)?;
    let mut manifest = PagedManifest {
        format: PAGED_MANIFEST_FORMAT.to_string(),
        engram: env!("CARGO_PKG_VERSION").to_string(),
        segments,
        wal_first_seq: anchor.first_seq,
        wal_prev_hash: hex(&anchor.prev_hash),
        wal_entries: entries.len() as u64,
        wal_last_seq: entries.last().map(|e| e.seq),
        wal_last_commit_ts: entries.last().map(|e| e.header.commit_ts),
        wal_head: hex(&head),
        head_seq: cut.head_seq(),
        sealed: opts.at_rest.is_some(),
        history_floor: floor,
        base_backup: None,
        mac: None,
    };
    drop(cut);
    if let Some(ar) = &opts.at_rest {
        manifest.mac = Some(hex(&ar.manifest_mac(&manifest.mac_body()).map_err(|e| BackupError::Keys(format!("{e}")))?));
    }
    let json = serde_json::to_vec_pretty(&manifest).map_err(|e| BackupError::Manifest(e.to_string()))?;
    write_durably(&dest.join(MANIFEST), &json)?;
    std::fs::remove_file(dest.join(INCOMPLETE))?;
    engram_log::sync_parent_dir(&dest.join(MANIFEST))?;
    Ok(manifest)
}

/// What a verification of a paged backup found.
#[derive(Debug)]
pub struct PagedVerified {
    /// The manifest, as read.
    pub manifest: PagedManifest,
    /// Whether its MAC verified under the keys given.
    pub authenticated: bool,
    /// The log's anchor and the records it holds, verified against the manifest.
    pub anchor: WalAnchor,
    /// See `anchor`.
    pub entries: Vec<Entry>,
}

fn read_manifest(backup: &Path) -> Result<PagedManifest, BackupError> {
    if backup.join(INCOMPLETE).exists() {
        return Err(BackupError::Manifest(format!(
            "{} is a backup that was stopped before it finished",
            backup.display()
        )));
    }
    let text = std::fs::read(backup.join(MANIFEST))?;
    let m: PagedManifest = serde_json::from_slice(&text).map_err(|e| BackupError::Manifest(e.to_string()))?;
    if m.format != PAGED_MANIFEST_FORMAT {
        return Err(BackupError::Manifest(format!("not an {PAGED_MANIFEST_FORMAT} manifest")));
    }
    if m.base_backup.is_some() {
        return Err(BackupError::Manifest("an incremental backup, which this build does not restore".to_string()));
    }
    // A segment's name is a file's name in the backup's `segments/` and in the
    // directory a restore writes, never a path: a manifest that names one
    // elsewhere would have a restore write there.
    for s in &m.segments {
        let plain = s.name.starts_with("seg-")
            && s.name.ends_with(".seg")
            && !s.name.contains(['/', '\\', ':'])
            && !s.name.contains("..");
        if !plain {
            return Err(BackupError::Manifest(format!("a segment named {:?}, which is not a segment file's name", s.name)));
        }
    }
    Ok(m)
}

/// Verify a paged backup: its manifest (and, with `at_rest`, its MAC), every
/// segment file in full, block by block, against its length and BLAKE3, and
/// the log's chain from its anchor to the manifest's head. A sealed backup is
/// refused without keys, and its manifest without a MAC is refused, keys or
/// none.
pub fn verify_paged_backup(backup: &Path, at_rest: Option<&Arc<AtRest>>) -> Result<PagedVerified, BackupError> {
    verify_into(backup, at_rest, None)
}

/// [`verify_paged_backup`], writing each segment's bytes, as they are
/// verified, into `into` when given: a restore writes what it verified, and
/// never reads a file of the backup a second time, which whoever holds the
/// backup's storage could answer with other bytes.
fn verify_into(backup: &Path, at_rest: Option<&Arc<AtRest>>, into: Option<&Path>) -> Result<PagedVerified, BackupError> {
    let manifest = read_manifest(backup)?;
    if manifest.sealed && manifest.mac.is_none() {
        return Err(BackupError::Manifest("a sealed backup's manifest without its MAC".to_string()));
    }
    let authenticated = match (manifest.sealed, at_rest) {
        (true, None) => return Err(BackupError::SealedNeedsKeys),
        (true, Some(ar)) => {
            let want = ar.manifest_mac(&manifest.mac_body()).map_err(|e| BackupError::Keys(format!("{e}")))?;
            if manifest.mac.as_deref() != Some(hex(&want).as_str()) {
                return Err(BackupError::Manifest("the manifest's MAC does not verify under the keys given".to_string()));
            }
            true
        }
        (false, _) => false,
    };
    let cache = engram_store::paged::BlockCache::new(1 << 20);
    for s in &manifest.segments {
        let path = backup.join(SEGMENTS).join(&s.name);
        let seg = engram_store::paged::PagedSegment::open_with(&path, Arc::clone(&cache), at_rest.cloned())
            .map_err(|e| BackupError::Manifest(format!("segment {}: {e:?}", s.name)))?;
        let (digest, bytes) = match into {
            None => seg.copy_verified_to(&mut |_| Ok(()), &|_| {})?,
            Some(dir) => {
                let mut f = std::fs::File::create(dir.join(&s.name))?;
                let got = seg.copy_verified_to(&mut |b| f.write_all(b), &|_| {})?;
                f.sync_all()?;
                got
            }
        };
        if bytes != s.bytes || hex(&digest) != s.blake3 || seg.seq() != s.seq {
            return Err(BackupError::Manifest(format!("segment {} is not the file its manifest names", s.name)));
        }
    }
    let (anchor, entries) = Wal::read(&backup.join(WAL)).map_err(|e| BackupError::Wal(format!("{e:?}")))?;
    let prev = unhex32(&manifest.wal_prev_hash).ok_or_else(|| BackupError::Manifest("a malformed anchor".to_string()))?;
    if anchor.first_seq != manifest.wal_first_seq || anchor.prev_hash != prev {
        return Err(BackupError::Manifest("the log does not start at the anchor its manifest names".to_string()));
    }
    let head = match CommitLog::verify_entries_from(anchor, &entries) {
        ChainVerify::Intact { head, .. } => head,
        other => return Err(BackupError::ChainBroken(format!("{other:?}"))),
    };
    if entries.len() as u64 != manifest.wal_entries || hex(&head) != manifest.wal_head {
        return Err(BackupError::Manifest(
            "the log is not the one its manifest names: cut short, or another".to_string(),
        ));
    }
    Ok(PagedVerified { manifest, authenticated, anchor, entries })
}

/// What a restore of a paged backup did.
#[derive(Debug)]
pub struct PagedRestoreReport {
    /// The segment files restored.
    pub segments: usize,
    /// The log records restored.
    pub entries: u64,
    /// The last restored record's commit timestamp.
    pub last_ts: Option<u64>,
    /// Where the restored log is.
    pub wal: PathBuf,
}

/// Restore the paged backup at `backup` into `target`, a NEW paged directory
/// (absent or empty), its log at the directory's own place, where a server
/// given only `--paged-dir target` reads it. See [`restore_paged_to`].
pub fn restore_paged(
    backup: &Path,
    target: &Path,
    at_rest: Option<Arc<AtRest>>,
    as_of: Option<u64>,
) -> Result<PagedRestoreReport, BackupError> {
    restore_paged_to(backup, target, None, at_rest, as_of)
}

/// The log file a restore into a log directory writes before it is put in
/// its place.
const RESTORING_WAL: &str = "engram.wal.restoring";

/// Restore the paged backup at `backup` into `target`, a NEW paged directory
/// (absent or empty). With `wal_dir`, the log is written in that directory,
/// where a server started with `--paged-dir target --wal-dir wal_dir` reads
/// it, and both directories are marked as each other's, as that server's
/// first open marks them ([`engram_log::place_wal`]); a log directory that
/// already holds a log is refused by name, and so is one another data
/// directory's marker claims. Without it, or with the target itself, the log
/// is at the directory's own place, where a server given only `--paged-dir`
/// reads it.
///
/// `as_of` cuts the log at a commit timestamp; a cut below the newest commit
/// a segment holds is refused, since a segment cannot be cut. Everything is
/// verified first, then written beside the target and the log's place,
/// opened as the server opens a paged directory, and only then put in place:
/// a restore that fails leaves the target, and the log directory, as it
/// found them.
pub fn restore_paged_to(
    backup: &Path,
    target: &Path,
    wal_dir: Option<&Path>,
    at_rest: Option<Arc<AtRest>>,
    as_of: Option<u64>,
) -> Result<PagedRestoreReport, BackupError> {
    if target.exists() && std::fs::read_dir(target)?.next().is_some() {
        return Err(BackupError::TargetNotEmpty(target.to_path_buf()));
    }
    // A log directory that IS the target keeps the log beside the data, as
    // the server's open does; one inside it is refused, since the target
    // must be new and is put in place whole.
    let apart = wal_dir.filter(|w| resolved(w) != resolved(target));
    let mut owner_claimed = false;
    if let Some(w) = apart {
        if within(w, target) {
            return Err(BackupError::TargetHolds {
                dir: w.to_path_buf(),
                what: "a place inside the restored directory: a log directory is one of its own, or none",
            });
        }
        if w.join(engram_log::WAL_FILE).exists() {
            return Err(BackupError::TargetNotEmpty(w.join(engram_log::WAL_FILE)));
        }
        match std::fs::read(w.join(engram_log::WAL_OWNER_MARKER)) {
            Ok(named) => {
                let named = String::from_utf8_lossy(&named).trim_end_matches(['\n', '\r']).to_string();
                if resolved(Path::new(&named)) != resolved(target) {
                    return Err(BackupError::TargetHolds {
                        dir: w.to_path_buf(),
                        what: "the marker of another data directory's log (engram.wal-owner): restore into that \
                               directory, or give the restore a log directory of its own",
                    });
                }
                owner_claimed = true;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(BackupError::Io(e)),
        }
    }
    // A cut below a segment is refused before a byte is written: the
    // manifest is read for it, and read again, verified, below.
    if let Some(ts) = as_of {
        let newest_segment = read_manifest(backup)?.segments.iter().map(|s| s.newest_commit).max().unwrap_or(0);
        if ts < newest_segment {
            return Err(BackupError::Manifest(format!(
                "--as-of {ts} is below {newest_segment}, the newest commit a segment of the backup holds: a \
                 segment cannot be cut"
            )));
        }
    }
    // Staged beside the target, as a sibling, so the rename is one directory's;
    // a log kept apart is staged beside its place, under a name of its own,
    // so its rename is one file's within its directory.
    let staging = target.with_extension("restoring");
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging)?;
    let staged_wal = match apart {
        Some(w) => {
            std::fs::create_dir_all(w)?;
            let _ = std::fs::remove_file(w.join(RESTORING_WAL));
            w.join(RESTORING_WAL)
        }
        None => engram_log::wal_path(&staging)?,
    };
    let result = (|| -> Result<(usize, Vec<Entry>), BackupError> {
        // Each segment written into the staging directory as it is verified.
        let verified = verify_into(backup, at_rest.as_ref(), Some(&staging))?;
        let m = &verified.manifest;
        let newest_segment = m.segments.iter().map(|s| s.newest_commit).max().unwrap_or(0);
        let mut entries = verified.entries;
        if let Some(ts) = as_of {
            if ts < newest_segment {
                return Err(BackupError::Manifest(format!(
                    "--as-of {ts} is below {newest_segment}, the newest commit a segment of the backup holds"
                )));
            }
            let keep = entries.iter().take_while(|e| e.header.commit_ts <= ts).count();
            entries.truncate(engram_log::complete_prefix(&entries[..keep]));
        }
        engram_log::sync_parent_dir(&staging.join("."))?;
        let wal = staged_wal.clone();
        {
            let (existing, mut w) = Wal::open(&wal).map_err(|e| BackupError::Wal(format!("{e:?}")))?;
            if !existing.is_empty() {
                return Err(BackupError::TargetNotEmpty(wal.clone()));
            }
            w.set_history_floor(m.history_floor);
            w.rotate(verified.anchor, &entries)?;
        }
        engram_log::sync_parent_dir(&wal)?;
        // The point the restored segments stand on (ledger L-2188): the
        // backup's anchor, where the restored log starts, so a log put in
        // its place later that is not this one is refused at the open.
        // Under the store's beacon key when the backup is sealed: a key that
        // cannot be had fails the restore rather than record a hashed point
        // its first open would refuse.
        let mac = match at_rest.as_ref() {
            None => None,
            Some(ar) => Some(ar.beacon_mac().map_err(|e| {
                BackupError::Io(std::io::Error::other(format!(
                    "the store's beacon key, which the restored log point is MACed under: {e}"
                )))
            })?),
        };
        engram_log::LogPoint {
            anchor: verified.anchor,
            segments_upto: newest_segment,
        }
        .write(&staging, mac.as_ref())?;
        // Opened as the server opens a paged directory, under the keys it
        // would be opened with.
        let (store, _cache) = Store::open_paged_dir_with_wal_with(&staging, 1 << 20, &wal, at_rest.clone())
            .map_err(|e| BackupError::Unfaithful(format!("the restored directory does not open: {e:?}")))?;
        // Given as the server gives its store one (ledger L-2522).
        let _ = store.set_latch_clock(engram_store::LatchClock::monotonic());
        drop(store);
        // Its first start takes the key table as restored (L-2613), sealed
        // store or not: the audit trail and the bookmarks seal under the
        // same keys. Put in place with the directory, in one rename.
        crate::at_rest::write_restore_owed(&staging).map_err(|e| BackupError::Io(std::io::Error::other(e)))?;
        if m.sealed {
            crate::at_rest::write_marker(&staging).map_err(|e| BackupError::Io(std::io::Error::other(e)))?;
        }
        Ok((m.segments.len(), entries))
    })();
    let (segments, entries) = match result {
        Ok(done) => done,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staging);
            if apart.is_some() {
                let _ = std::fs::remove_file(&staged_wal);
            }
            return Err(e);
        }
    };
    let was_there = target.exists();
    if was_there {
        std::fs::remove_dir(target)?;
    }
    std::fs::rename(&staging, target)?;
    engram_log::sync_parent_dir(target)?;
    let wal = match apart {
        None => engram_log::wal_path(target)?,
        Some(w) => {
            // Both markers first, as a server's first open writes them, then
            // the log under its name: a log directory never holds a log that
            // no marker claims. Undone whole if either fails.
            let placed = engram_log::place_wal(target, Some(w)).and_then(|placed| {
                std::fs::rename(&staged_wal, &placed)?;
                engram_log::sync_parent_dir(&placed)?;
                Ok(placed)
            });
            match placed {
                Ok(p) => p,
                Err(e) => {
                    let _ = std::fs::remove_dir_all(target);
                    if was_there {
                        let _ = std::fs::create_dir(target);
                    }
                    let _ = std::fs::remove_file(&staged_wal);
                    if !owner_claimed {
                        let _ = std::fs::remove_file(w.join(engram_log::WAL_OWNER_MARKER));
                    }
                    return Err(BackupError::Io(e));
                }
            }
        }
    };
    Ok(PagedRestoreReport {
        segments,
        entries: entries.len() as u64,
        last_ts: entries.last().map(|e| e.header.commit_ts),
        wal,
    })
}

/// The store's keys as `keys` names them, read only, for a sealed paged
/// backup's verification and restore.
pub fn keys_from(keys: &crate::config::KeySettings) -> Result<Arc<AtRest>, BackupError> {
    crate::backup::keyed(keys)
}

/// Where a restored directory's log is: the directory's own place.
pub fn restored_wal(target: &Path) -> std::io::Result<PathBuf> {
    engram_log::wal_path(target)
}
