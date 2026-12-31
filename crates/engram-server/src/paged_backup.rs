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

use crate::backup::{BackupError, InTheClear};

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

/// Whether `inner` is `outer` or lies under it, by their canonical forms.
fn within(inner: &Path, outer: &Path) -> bool {
    resolved(inner).starts_with(resolved(outer))
}

/// Whether `place` is, or lies in, a directory the paged store keeps for itself:
/// its own at `paged_dir`, or its log's at `log_dir`. A log's directory that
/// holds the store's too is not the log's own, only where the log lies: what
/// stands beside both in it is a neighbour of each. The rule a backup's place is
/// held to, by each backup and by the backup schedule's start
/// (`crate::backup_schedule_admitted`).
pub(crate) fn inside_the_store(place: &Path, paged_dir: &Path, log_dir: &Path) -> bool {
    let (place, paged, log) = (resolved(place), resolved(paged_dir), resolved(log_dir));
    place.starts_with(&paged) || (place.starts_with(&log) && !paged.starts_with(&log))
}

/// `p` as the filesystem resolves it, each link of it followed, and what is not
/// there yet taken by its name: `..` leads out of a directory not made as out of
/// any other. One that is relative is the process's directory's.
fn resolved(p: &Path) -> PathBuf {
    use std::path::Component;
    let whole = std::env::current_dir().map_or_else(|_| p.to_path_buf(), |here| here.join(p));
    let mut at = PathBuf::new();
    for part in whole.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                at.pop();
            }
            Component::Prefix(_) => at.push(part),
            Component::RootDir | Component::Normal(_) => {
                at.push(part);
                if let Ok(there) = at.canonicalize() {
                    at = there;
                }
            }
        }
    }
    at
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
/// absent or empty, must not lie in the store's directory or its log's own,
/// however it is named, and must hold neither. Returns the manifest written.
/// The store serves throughout: see the module documentation.
pub fn backup_paged(store: &Store, dest: &Path, opts: &PagedBackupOptions<'_>) -> Result<PagedManifest, BackupError> {
    let wal_dir = opts.wal_path.parent().unwrap_or(opts.wal_path);
    if inside_the_store(dest, opts.paged_dir, wal_dir) {
        return Err(BackupError::TargetHolds {
            dir: dest.to_path_buf(),
            what: "the store itself: a backup goes to another place than the store's directory or its log's",
        });
    }
    if within(opts.paged_dir, dest) || within(wal_dir, dest) {
        return Err(BackupError::TargetHolds {
            dir: dest.to_path_buf(),
            what: "the store's directory or its log: a backup goes into a directory of its own",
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
    let made: Vec<PathBuf> = dest
        .ancestors()
        .take_while(|p| !p.as_os_str().is_empty() && !p.exists())
        .map(Path::to_path_buf)
        .collect();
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
    engram_log::sync_dir(&dest.join(SEGMENTS))?;
    // The log from its anchor to the cut's head: read, never opened for
    // writing, its chain verified from the anchor.
    let scan = Wal::scan_file(opts.wal_path).map_err(|e| BackupError::Wal(format!("{e:?}")))?;
    if scan.end == 0 {
        return Err(BackupError::Wal("the file is empty: a log that was never written".to_string()));
    }
    let (anchor, mut entries) = (scan.anchor, scan.entries);
    entries.retain(|e| e.seq < cut.head_seq());
    entries.truncate(engram_log::complete_prefix(&entries));
    // Every record below the cut's head was on stable storage before the file
    // was read, so each is there, or damaged. What lies from the head on is
    // the store's writing meanwhile, half a record of it perhaps, and is not
    // judged.
    let next = entries.last().map_or(anchor.first_seq, |e| e.seq + 1);
    if next < cut.head_seq() {
        let offset = match scan.tail {
            engram_log::WalTail::Broken { offset, .. } => offset,
            _ => scan.end,
        };
        return Err(BackupError::Damaged { seq: next, offset, goes_on_to: Some(cut.head_seq() - 1) });
    }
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
    // Each directory this backup made is durable where it stands, too.
    for dir in &made {
        engram_log::sync_parent_dir(dir)?;
    }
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
    /// How many of the key generations it was written under could not be had
    /// now, so that whether the keys given open what is under them was not
    /// asked.
    pub keys_unasked: usize,
}

pub(crate) fn read_manifest(backup: &Path) -> Result<PagedManifest, BackupError> {
    if backup.join(INCOMPLETE).exists() {
        return Err(BackupError::Manifest(format!(
            "{} is a backup that was stopped before it finished",
            backup.display()
        )));
    }
    let text = std::fs::read(backup.join(MANIFEST)).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => {
            BackupError::Manifest(format!("there is none in {}: it is no paged backup", backup.display()))
        }
        _ => BackupError::Io(e),
    })?;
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
    verify_into(backup, at_rest, None, None)
}

/// That the backup `manifest` is of holds every record below the head it was
/// cut at, by the manifest's own figures, which [`verify_into`] holds the log
/// against; or, where it is asked for `as_of`, everything up to there.
fn holds_what_is_asked(manifest: &PagedManifest, as_of: Option<u64>) -> Result<(), BackupError> {
    let ends = manifest.wal_first_seq.saturating_add(manifest.wal_entries);
    if ends >= manifest.head_seq {
        return Ok(());
    }
    whole_only_to(manifest, ends, manifest.wal_last_commit_ts, as_of)
}

/// The backup `manifest` is of, whose log can be taken up to `ends` alone, the
/// last commit there at `last`: refused, but where it is asked for `as_of` a
/// moment up to there.
fn whole_only_to(
    manifest: &PagedManifest,
    ends: u64,
    last: Option<u64>,
    as_of: Option<u64>,
) -> Result<(), BackupError> {
    // A commit's records are kept whole or not at all, and the segments hold
    // every commit up to their newest.
    let newest_segment = manifest.segments.iter().map(|s| s.newest_commit).max().unwrap_or(0);
    let whole_to = last.unwrap_or(0).max(newest_segment);
    if as_of.is_some_and(|ts| ts <= whole_to) {
        return Ok(());
    }
    Err(BackupError::CutShort { ends, head: manifest.head_seq, whole_to })
}

/// How many of a sealed log's `entries`, a chain from `anchor` that verified, a
/// beacon of the store's covers.
fn covered_by_beacons(anchor: WalAnchor, entries: &[Entry], at_rest: &AtRest) -> Result<usize, BackupError> {
    let mac = at_rest.beacon_mac().map_err(|e| BackupError::Keys(format!("the store's beacon key: {e}")))?;
    let run = engram_log::VerifiedRun::verify(anchor, entries).map_err(|e| BackupError::ChainBroken(e.to_string()))?;
    engram_log::walk_beacons(&run, &*mac).map(|walk| walk.covered).map_err(|f| {
        BackupError::Keys(format!("the backup's beacon at record {} does not authenticate under the keys given", f.seq))
    })
}

/// The backup's manifest, and whether its MAC was verified under the keys
/// given: a sealed one without keys, without a MAC or with another's is
/// refused.
fn authenticated_manifest(backup: &Path, at_rest: Option<&Arc<AtRest>>) -> Result<(PagedManifest, bool), BackupError> {
    let manifest = read_manifest(backup)?;
    if !manifest.sealed && manifest.mac.is_some() {
        return Err(sealed_and_not_said("it carries the MAC only an encrypted one has"));
    }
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
    Ok((manifest, authenticated))
}

/// A backup that says it is in the clear, where nothing authenticates it, and by
/// `sign` was written by a store sealed at rest. Every such backup shows one: each
/// segment file says of itself that its hashes are keyed, and a sealed store's log
/// begins with a beacon, one that nothing was ever written to too.
fn sealed_and_not_said(sign: &str) -> BackupError {
    BackupError::Manifest(format!(
        "it says that the backup is in the clear, but {sign}: it is not the manifest the backup was taken with, so \
         nothing proves what the backup holds. Use the backup as it was taken, with its keys"
    ))
}

/// Why the segment file `name` of a backup could not be opened, in words.
fn segment_refused(name: &str, why: &engram_store::paged::OpenError) -> BackupError {
    BackupError::Manifest(format!("the segment file {name} cannot be taken: {why}"))
}

/// [`verify_paged_backup`], writing each segment's bytes, as they are
/// verified, into `into` when given: a restore writes what it verified, and
/// never reads a file of the backup a second time, which whoever holds the
/// backup's storage could answer with other bytes. `as_of`: how far a restore
/// asks for it ([`holds_what_is_asked`]).
fn verify_into(
    backup: &Path,
    at_rest: Option<&Arc<AtRest>>,
    into: Option<&Path>,
    as_of: Option<u64>,
) -> Result<PagedVerified, BackupError> {
    let (manifest, authenticated) = authenticated_manifest(backup, at_rest)?;
    holds_what_is_asked(&manifest, as_of)?;
    // Keys open nothing of a backup in the clear.
    let at_rest = at_rest.filter(|_| manifest.sealed);
    let mut not_had = std::collections::BTreeSet::new();
    let cache = engram_store::paged::BlockCache::new(1 << 20);
    for s in &manifest.segments {
        let path = backup.join(SEGMENTS).join(&s.name);
        // Opened with no key where the backup is said to be in the clear, and an
        // encrypted store's file opens with none.
        let seg = engram_store::paged::PagedSegment::open_with(&path, Arc::clone(&cache), at_rest.cloned()).map_err(|e| {
            match e {
                engram_store::paged::OpenError::Format(engram_store::sst::SstError::Keyed) if !manifest.sealed => {
                    sealed_and_not_said(&format!("its segment file {} was written encrypted", s.name))
                }
                e => segment_refused(&s.name, &e),
            }
        })?;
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

        // Read where a restore wrote it, and not from the backup again.
        if let Some(ar) = at_rest {
            let there = into.map_or_else(|| path.clone(), |dir| dir.join(&s.name));
            let opened = engram_store::paged::PagedSegment::open_with(&there, Arc::clone(&cache), Some(Arc::clone(ar)))
                .map_err(|e| segment_refused(&s.name, &e))?
                .sealed_values_open(ar)
                .map_err(|e| BackupError::KeysLack(e.to_string()))?;
            not_had.extend(opened);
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
    let last = entries.last();
    if entries.len() as u64 != manifest.wal_entries
        || hex(&head) != manifest.wal_head
        || last.map(|e| e.seq) != manifest.wal_last_seq
        || last.map(|e| e.header.commit_ts) != manifest.wal_last_commit_ts
    {
        return Err(BackupError::Manifest(
            "the log is not the one its manifest names: cut short, or another".to_string(),
        ));
    }
    // A sealed store's sync closes what it makes durable with a beacon, so the
    // log of a backup ends on one. What stands behind the last is of no sync's.
    if let Some(ar) = at_rest.filter(|_| manifest.sealed) {
        let covered = covered_by_beacons(anchor, &entries, ar)?;
        if covered < entries.len() {
            let last = covered.checked_sub(1).map(|i| entries[i].header.commit_ts);
            whole_only_to(&manifest, anchor.first_seq + covered as u64, last, as_of)?;
        }
    }
    if !manifest.sealed && entries.iter().any(Store::log_entry_sealed) {
        return Err(sealed_and_not_said("its log was written encrypted"));
    }
    if let Some(ar) = at_rest {
        not_had.extend(Store::log_values_open(&entries, ar).map_err(|e| BackupError::KeysLack(e.to_string()))?);
    }
    Ok(PagedVerified { manifest, authenticated, anchor, entries, keys_unasked: not_had.len() })
}

/// What a restore of a paged backup did.
#[derive(Debug)]
pub struct PagedRestoreReport {
    /// The segment files restored.
    pub segments: usize,
    /// The log records restored: those the restored log holds as it is opened.
    pub entries: u64,
    /// The last restored record's commit timestamp.
    pub last_ts: Option<u64>,
    /// Where the restored log is.
    pub wal: PathBuf,
    /// Whether the backup's manifest was authenticated under the keys given.
    /// `false` of a backup in the clear, which nothing vouches for.
    pub authenticated: bool,
    /// See [`PagedVerified::keys_unasked`].
    pub keys_unasked: usize,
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

/// Held, by its kernel lock, while a restore into a log directory runs: one at
/// a time writes [`RESTORING_WAL`].
const RESTORING_WAL_HELD: &str = "engram.wal.restoring.held";

/// The first file a restore writes where it stages, and what tells its stage
/// from a directory of somebody's, a database's too; held by its kernel lock
/// while the restore runs, and gone before the stage is put in place.
const STAGE_HELD: &str = "engram.restoring";

/// Where a restore of `target` stages: `TARGET.restoring`, beside it, the whole
/// of the target's own name in it.
fn stage_of(target: &Path) -> Result<PathBuf, BackupError> {
    let Some(name) = target.file_name() else {
        return Err(BackupError::TargetHolds {
            dir: target.to_path_buf(),
            what: "a place without a name of its own: name the directory a restore makes",
        });
    };
    let mut name = name.to_os_string();
    name.push(".restoring");
    Ok(target.with_file_name(name))
}

/// A file a running restore holds, gone with it.
struct Held {
    at: PathBuf,
    _file: std::fs::File,
}

impl Held {
    /// Take the file at `at`, made where it isn't; refused where another
    /// restore holds it. A filesystem without locks holds nobody back.
    fn take(at: PathBuf) -> Result<Held, BackupError> {
        loop {
            let file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&at)?;
            #[cfg(test)]
            // Taken out before it runs: it may take a place itself.
            if let Some(f) = OPENED.with(std::cell::RefCell::take) {
                f(&at)
            }
            if let Err(std::fs::TryLockError::WouldBlock) = file.try_lock() {
                return Err(BackupError::TargetHolds {
                    dir: at.parent().unwrap_or(&at).to_path_buf(),
                    what: "what another restore is writing now",
                });
            }
            // One that ended meanwhile took the file away by its name, and a
            // third may hold the next under it: this lock is of nobody's place.
            if Self::is_at(&file, &at) {
                return Ok(Held { at, _file: file });
            }
        }
    }

    /// Whether `file` is what stands at `at` now. Elsewhere than on unix a file
    /// somebody has open keeps its name.
    fn is_at(file: &std::fs::File, at: &Path) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let of = |m: &std::fs::Metadata| (m.dev(), m.ino());
            matches!((file.metadata(), std::fs::metadata(at)), (Ok(held), Ok(there)) if of(&held) == of(&there))
        }
        #[cfg(not(unix))]
        {
            let _ = (file, at);
            true
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        // By name while it is held, so nobody takes it in between.
        let _ = std::fs::remove_file(&self.at);
    }
}

/// What a test runs where [`Held::take`] has opened its file and not locked it.
#[cfg(test)]
type Opened = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
thread_local! {
    static OPENED: std::cell::RefCell<Option<Opened>> = const { std::cell::RefCell::new(None) };
}

/// Make the stage at `staging`, this restore's alone.
fn take_the_stage(staging: &Path) -> Result<Held, BackupError> {
    clear_the_stage(staging)?;
    if let Some(parent) = staging.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    // Refused where another made it meanwhile.
    std::fs::create_dir(staging)?;
    Held::take(staging.join(STAGE_HELD))
}

/// What a restore of `target` stopped part way left where it stages, taken
/// away: `TARGET.restoring`, a name anybody may have given a directory of
/// their own. So one that doesn't carry a restore's own mark, or holds a thing
/// no restore writes, is refused and left as it is; so is one whose restore
/// still runs.
fn clear_the_stage(staging: &Path) -> Result<(), BackupError> {
    let mut held = match std::fs::read_dir(staging) {
        Ok(held) => held.peekable(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(BackupError::Io(e)),
    };
    if held.peek().is_none() {
        std::fs::remove_dir(staging)?;
        return Ok(());
    }
    if !staging.join(STAGE_HELD).is_file() {
        return Err(BackupError::TargetHolds {
            dir: staging.to_path_buf(),
            what: "something without a restore's mark, where this one would write first: move it away",
        });
    }
    for one in held {
        let one = one?;
        let name = one.file_name();
        let name = name.to_string_lossy();
        let written = one.file_type()?.is_file()
            && ["seg-", "engram.", crate::at_rest::KEY_TABLE_RESTORE_OWED, crate::at_rest::MARKER]
                .iter()
                .any(|start| name.starts_with(start));
        if !written {
            return Err(BackupError::TargetHolds {
                dir: staging.to_path_buf(),
                what: "what no restore writes, where this one would write first: move it away",
            });
        }
    }
    drop(Held::take(staging.join(STAGE_HELD))?);
    std::fs::remove_dir_all(staging)?;
    Ok(())
}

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
    restore_paged_proved(backup, target, wal_dir, at_rest, as_of, InTheClear::Taken)
}

/// [`restore_paged_to`], for a caller that says what becomes of a backup in the
/// clear.
pub fn restore_paged_proved(
    backup: &Path,
    target: &Path,
    wal_dir: Option<&Path>,
    at_rest: Option<Arc<AtRest>>,
    as_of: Option<u64>,
    clear: InTheClear,
) -> Result<PagedRestoreReport, BackupError> {
    if target.exists() && std::fs::read_dir(target)?.next().is_some() {
        return Err(BackupError::TargetNotEmpty(target.to_path_buf()));
    }
    if within(target, backup) || within(backup, target) {
        return Err(BackupError::TargetHolds {
            dir: target.to_path_buf(),
            what: "the backup itself, or lies in it",
        });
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
                "a restore as of {ts} is below {newest_segment}, the newest commit a segment of the backup holds: \
                 a segment cannot be cut"
            )));
        }
    }
    // Keys that are not the backup's are refused before a directory is made.
    let (said, _) = authenticated_manifest(backup, at_rest.as_ref())?;
    if !said.sealed && clear == InTheClear::Refused {
        return Err(BackupError::NothingProvesIt);
    }
    // A backup in the clear is restored in the clear: opened under keys, its log
    // would be held to beacons it does not have. An open with keys takes the
    // directory in as it takes any in the clear.
    let at_rest = at_rest.filter(|_| said.sealed);
    // Beneath the floor a history purge left, the backup holds only what a
    // compaction kept: a restore there would be no moment the store ever saw.
    if let Some(as_of) = as_of.filter(|ts| *ts < said.history_floor) {
        return Err(BackupError::BelowHistoryFloor { as_of, floor: said.history_floor });
    }
    // Staged beside the target, as a sibling, so the rename is one directory's;
    // a log kept apart is staged beside its place, under a name of its own,
    // so its rename is one file's within its directory.
    let staging = stage_of(target)?;
    let stage_held = take_the_stage(&staging)?;
    let made_log_dir = apart.is_some_and(|w| !w.exists());
    let staged_wal = match apart {
        Some(w) => w.join(RESTORING_WAL),
        None => staging.join(engram_log::WAL_FILE),
    };
    let mut log_held = None;
    let result = (|| -> Result<(usize, Vec<Entry>, bool, usize), BackupError> {
        if let Some(w) = apart {
            std::fs::create_dir_all(w)?;
            log_held = Some(Held::take(w.join(RESTORING_WAL_HELD))?);
            // Another restore may have ended here since it was looked at.
            if w.join(engram_log::WAL_FILE).exists() {
                return Err(BackupError::TargetNotEmpty(w.join(engram_log::WAL_FILE)));
            }
            let _ = std::fs::remove_file(&staged_wal);
        }
        // Each segment written into the staging directory as it is verified.
        let verified = verify_into(backup, at_rest.as_ref(), Some(&staging), as_of)?;
        let m = &verified.manifest;
        // The manifest that was read again, which may be another by now.
        if !m.sealed && clear == InTheClear::Refused {
            return Err(BackupError::NothingProvesIt);
        }
        let newest_segment = m.segments.iter().map(|s| s.newest_commit).max().unwrap_or(0);
        let mut entries = verified.entries;
        let mut cut = entries.len();
        if let Some(ts) = as_of {
            if ts < newest_segment {
                return Err(BackupError::Manifest(format!(
                    "a restore as of {ts} is below {newest_segment}, the newest commit a segment of the backup holds"
                )));
            }
            let keep = entries.iter().take_while(|e| e.header.commit_ts <= ts).count();
            cut = engram_log::complete_prefix(&entries[..keep]);
        }
        // Closed off with a beacon of its own where the cut falls between two:
        // a sealed store takes no record that none covers.
        match at_rest.as_deref().filter(|_| m.sealed) {
            Some(ar) => entries = crate::backup::covered_prefix(verified.anchor, entries, cut, ar)?,
            None => entries.truncate(cut),
        }
        engram_log::sync_dir(&staging)?;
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
                BackupError::Keys(format!("the store's beacon key, which the restored log point is MACed under: {e}"))
            })?),
        };
        engram_log::LogPoint {
            anchor: verified.anchor,
            segments_upto: newest_segment,
        }
        .write(&staging, mac.as_ref())?;
        // Opened as the server opens a paged directory, under the keys it
        // would be opened with.
        engram_graph::Graph::give_the_store_its_keys();
        let (store, _cache) = Store::open_paged_dir_with_wal_with(&staging, 1 << 20, &wal, at_rest.clone())
            .map_err(|e| BackupError::Unfaithful(format!("the restored directory does not open: {e:?}")))?;
        // Given as the server gives its store one (ledger L-2522).
        let _ = store.set_latch_clock(engram_store::LatchClock::monotonic());
        let lost = store.unbeaconed_records_dropped();
        drop(store);
        if lost > 0 {
            return Err(BackupError::Unfaithful(format!(
                "the restored directory's open took {lost} record(s) of its log for unacknowledged"
            )));
        }
        // Its first start takes the key table as restored (L-2613), sealed
        // store or not: the audit trail and the bookmarks seal under the
        // same keys. Put in place with the directory, in one rename.
        crate::at_rest::write_restore_owed(&staging).map_err(|e| BackupError::Io(std::io::Error::other(e)))?;
        if m.sealed {
            crate::at_rest::write_marker(&staging).map_err(|e| BackupError::Io(std::io::Error::other(e)))?;
        }
        Ok((m.segments.len(), entries, verified.authenticated, verified.keys_unasked))
    })();
    // What a restore that failed takes away of its log: only where it holds the
    // log directory, for the log staged there is another's otherwise.
    let forget_the_log = |held: Option<Held>| {
        if held.is_some() {
            let _ = std::fs::remove_file(&staged_wal);
        }
        drop(held);
        if let Some(w) = apart.filter(|_| made_log_dir) {
            // Empty, or it stays.
            let _ = std::fs::remove_dir(w);
        }
    };
    // Its mark goes first: what is put in place carries none.
    drop(stage_held);
    let was_there = target.exists();
    let placed = result.and_then(|done| {
        if was_there {
            std::fs::remove_dir(target)?;
        }
        std::fs::rename(&staging, target)?;
        Ok(done)
    });
    let (segments, entries, authenticated, keys_unasked) = match placed {
        Ok(done) => done,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staging);
            if was_there && !target.exists() {
                let _ = std::fs::create_dir(target);
            }
            forget_the_log(log_held);
            return Err(e);
        }
    };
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
                    // The marker this restore wrote, and nobody else's.
                    let ours = |named: Vec<u8>| {
                        resolved(Path::new(String::from_utf8_lossy(&named).trim_end_matches(['\n', '\r']))) == resolved(target)
                    };
                    if !owner_claimed && std::fs::read(w.join(engram_log::WAL_OWNER_MARKER)).is_ok_and(ours) {
                        let _ = std::fs::remove_file(w.join(engram_log::WAL_OWNER_MARKER));
                    }
                    forget_the_log(log_held);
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
        authenticated,
        keys_unasked,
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// The holder ends between another's opening of the file and its lock, and a
    /// third has taken the place by then.
    #[test]
    fn a_lock_on_a_file_that_was_taken_away_holds_no_place() {
        let dir = std::env::temp_dir().join(format!("engram-held-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let at = dir.join(STAGE_HELD);
        let first = Held::take(at.clone()).expect("the first takes it");
        let third = std::rc::Rc::new(std::cell::RefCell::new(None));
        let kept = std::rc::Rc::clone(&third);
        OPENED.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |at: &Path| {
                drop(first);
                *kept.borrow_mut() = Some(Held::take(at.to_path_buf()).expect("the third takes it"));
            }));
        });
        let second = Held::take(at);
        assert!(third.borrow().is_some(), "the premise: a third took the place meanwhile");
        assert!(second.is_err(), "two restores hold one place");
        drop(third);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
