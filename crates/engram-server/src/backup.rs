//! Backup, verification and point-in-time restore — the remediation plan's
//! A4, over the commit log's own primitives (`engram_store::replica`'s
//! `recover_to` and `verify_restore`).
//!
//! # What a backup is
//!
//! A server run with `--data-dir` keeps its whole history in one write-ahead
//! log, `engram.wal`: a chain-hashed sequence of every committed write. A
//! backup is a copy of that log's complete records — read WITHOUT opening
//! the live file for writing (`Wal::read`), so a record still being appended
//! is not copied, and nor is a commit whose records have not all arrived
//! (`engram_log::complete_prefix`) — written as a WAL file of its own, with a MANIFEST
//! beside it: the record count, the first and last sequence and commit
//! timestamp, and the chain HEAD.
//!
//! The head is what makes a backup checkable. A hash chain detects any
//! change to what it holds, but not a TRUNCATION — a prefix of a valid chain
//! is a valid chain — so a backup that lost its last records would verify on
//! its own. Against the manifest's head it does not.
//!
//! # A backup of a directory encrypted at rest
//!
//! Encryption at rest is the default for a new data directory, and its log
//! holds every value as its tenant's envelope, with a keyed beacon closing
//! each batch it made durable. A backup copies that log as it is — the copy
//! needs no key, and holds no value in the clear — and its manifest says the
//! backup is sealed.
//!
//! The manifest is a file beside the backup, and an unkeyed one can be
//! rewritten by whoever cut the backup short, to match (the library
//! session's v0.3 review, #18). So a sealed backup's manifest always carries
//! a MAC under the store's integrity key
//! ([`engram_store::AtRest::manifest_mac`]) over every figure in it: a backup
//! of a sealed directory is taken with its keys — the configuration's
//! `[keys]`, or the keystore generated beside the directory — and refused
//! without them, and a verification given the keys checks the MAC
//! ([`ManifestMac`]). A sealed backup's manifest that carries none had it
//! removed, and is refused, keys or none. Checked without the keys, one that
//! carries a MAC is reported as not authenticated, plainly: its chain and its
//! head still verify, but a backup cut short with its manifest rewritten would
//! too. A backup of a plaintext directory carries no MAC: its records are as
//! readable as its manifest.
//!
//! # Restore
//!
//! A restore reads the backup — once: what it restores is what it verified,
//! never a second read of the file, which whoever holds the backup's storage
//! could answer with other bytes — verifies its chain and its manifest, cuts it
//! at a commit timestamp when asked (`--as-of`: every write committed at or
//! before it, never half a transaction, since a transaction's writes share
//! one timestamp), and writes the result as a NEW data directory's log. It
//! then opens that log exactly as the server would and verifies the
//! recovered store against the records it was built from
//! (`verify_restore`, which trusts nothing the restorer reported). Only a
//! faithful restore is reported as one.
//!
//! The log is written to a file of its own ([`RESTORING`]) and put in place
//! by a durable rename only once it verified, so a restore that fails leaves
//! its target as it found it. It used to write the log first and check it
//! after, which left a sealed backup's ciphertext log in a directory with no
//! marker — one a later boot took for a directory never encrypted (#11).
//!
//! A sealed backup is restored with its keys, and refused by name, before
//! anything is written, without them. With them:
//!
//! - every beacon in the backup must authenticate under the keys — a record a
//!   writer without them changed, or keys that are not the backup's, refuse
//!   it — and only the records a beacon covers are restored: the rest were
//!   never acknowledged, as the store's own open says of them;
//! - a cut between two beacons keeps the records before it that a later
//!   beacon covered, and closes them off with a beacon of its own, as a sync
//!   would have;
//! - the restored log is opened under the keys and checked, and the target is
//!   then marked encrypted at rest — after the log is in place, so a stop
//!   between the two leaves a directory a boot refuses (its log does not
//!   open without keys), never an empty one it serves.
//!
//! # What it does not do
//!
//! A paged store (`--paged-dir`) keeps its history in sealed segment files
//! and rotates its log at each checkpoint, so its log alone is not the whole
//! history: a backup of a directory that holds segment files, or of a
//! rotated log, is refused, naming the reason.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_cypher::Value;
use engram_cypher::json::{from_json, to_json};
use engram_log::{ChainVerify, CommitLog, Entry, Wal, WalAnchor};
use engram_store::{AtRest, Store};

use crate::config::KeySettings;

/// The manifest format this build writes and reads.
pub const MANIFEST_FORMAT: &str = "engram-backup-1";

/// The WAL file a `--data-dir` holds.
pub const WAL_FILE: &str = engram_log::WAL_FILE;

/// The file a restore writes its log to, in its target, before the log is
/// verified and put in place. Nothing reads it; one a stopped restore left
/// is overwritten by the next.
pub const RESTORING: &str = "engram.wal.restoring";

/// Why a backup, verification or restore was refused.
#[derive(Debug)]
pub enum BackupError {
    /// Reading or writing a file.
    Io(std::io::Error),
    /// The log file is not a readable WAL.
    Wal(String),
    /// The log was rotated: it holds only what followed a checkpoint.
    Rotated {
        /// The first sequence it holds.
        first_seq: u64,
    },
    /// The records' chain does not verify.
    ChainBroken(String),
    /// The backup does not match its manifest.
    ManifestMismatch(String),
    /// The manifest is missing or unreadable.
    Manifest(String),
    /// The restore target already holds a log.
    TargetNotEmpty(PathBuf),
    /// The restore target is not empty in some other way: it holds a paged
    /// store's segments, or the marker of a directory encrypted at rest.
    TargetHolds {
        /// The directory.
        dir: PathBuf,
        /// What it holds.
        what: &'static str,
    },
    /// The directory holds a paged store's segment files: most of its
    /// history is in them, and its log alone is not the database.
    Paged(PathBuf),
    /// A record in the MIDDLE of the log fails its check and more of the log
    /// follows it: damage, not a tail a crash left. Everything after it
    /// would be missing from a copy that was otherwise whole.
    Damaged {
        /// The sequence the failing record should have carried.
        seq: u64,
        /// Its byte offset in the file.
        offset: u64,
        /// The last record the log is known to hold, where the store it is of
        /// says so.
        goes_on_to: Option<u64>,
    },
    /// A paged backup's log cannot be taken up to the head the backup was cut
    /// at: the commits between are not in it, or no beacon of the sealed store it
    /// is of covers them.
    CutShort {
        /// The sequence its log can be taken up to, itself not in it.
        ends: u64,
        /// The sequence the backup was cut at.
        head: u64,
        /// The commit timestamp it holds everything up to.
        whole_to: u64,
    },
    /// The restored store is not the history it was built from.
    Unfaithful(String),
    /// The backup is of a directory encrypted at rest, and no keys were
    /// given to restore it with.
    SealedWithoutKeys,
    /// The directory backed up is encrypted at rest, and no keys were given
    /// or found beside it to authenticate the backup's manifest with.
    SealedNeedsKeys,
    /// The keys given do not open the backup.
    Keys(String),
    /// The keys given are the store's and do not open all of the backup: they
    /// lack a key it was written under, which this names by its realm and
    /// generation. No place of a key is in it.
    KeysLack(String),
    /// The backup is in the clear, where its caller takes none that is
    /// ([`InTheClear::Refused`]).
    NothingProvesIt,
    /// A point-in-time restore asked for a moment beneath the backup's
    /// history floor: the log it was taken from was rewritten by a history
    /// purge, which kept there only the versions a compaction left.
    BelowHistoryFloor {
        /// The moment asked for.
        as_of: u64,
        /// The commit timestamp the backup's history is whole from.
        floor: u64,
    },
}

impl std::fmt::Display for BackupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackupError::Io(e) => write!(f, "{e}"),
            BackupError::Wal(e) => write!(f, "not a readable write-ahead log: {e}"),
            BackupError::Rotated { first_seq } => write!(
                f,
                "the log was rotated at a checkpoint and starts at record {first_seq}: the \
                 history before it lives in a paged store's segments, so the log alone is not \
                 a backup (stop what has it open and copy the whole paged directory instead)"
            ),
            BackupError::ChainBroken(e) => write!(f, "the backup's hash chain does not verify: {e}"),
            BackupError::ManifestMismatch(e) => write!(f, "the backup does not match its manifest: {e}"),
            BackupError::Manifest(e) => write!(f, "the backup's manifest: {e}"),
            BackupError::TargetNotEmpty(p) => {
                write!(f, "{} already holds a log; restore into an empty directory", p.display())
            }
            BackupError::TargetHolds { dir, what } => {
                write!(f, "{} already holds {what}; restore into an empty directory", dir.display())
            }
            BackupError::Paged(dir) => write!(
                f,
                "{} holds a paged store's segment files: most of its history is in them, so its log \
                 alone is not a backup of it (stop the server and copy the whole directory instead)",
                dir.display()
            ),
            BackupError::Damaged { seq, offset, goes_on_to } => {
                write!(f, "the log is damaged: record {seq}, at byte {offset}, fails its check and ")?;
                match goes_on_to {
                    Some(last) => write!(f, "the log is known to go on to record {last}")?,
                    None => f.write_str("more of the log follows it")?,
                }
                f.write_str(". A copy would hold only the records before it and look whole")
            }
            BackupError::CutShort { ends, head, whole_to } => write!(
                f,
                "the backup was cut at record {head}, and its log can be taken only up to record {ends}: the commits \
                 from there on are not in it, or nothing of the store's own vouches for them. It is whole as of commit \
                 {whole_to}: a restore as of {whole_to} is every write up to there"
            ),
            BackupError::Unfaithful(e) => write!(f, "the restore is not faithful: {e}"),
            BackupError::SealedWithoutKeys => write!(
                f,
                "the backup is of a data directory encrypted at rest, and no keys were given: its values open \
                 only under the keys it was sealed with. Give --config with the [keys] it was taken under, or \
                 restore into a directory whose generated keys (DIR.keys) are the backup's — nothing was written"
            ),
            BackupError::SealedNeedsKeys => write!(
                f,
                "the data directory is encrypted at rest, and no keys were given or found beside it (DIR.keys): \
                 a backup of it carries a MAC over its manifest under the store's keys, without which a backup \
                 cut short with its manifest rewritten to match would verify as whole. Give --config with the \
                 [keys] the directory is served under — nothing was written"
            ),
            BackupError::Keys(e) => write!(f, "{e}"),
            BackupError::KeysLack(why) => write!(
                f,
                "it holds values the keys given do not open ({why}): they are older than the backup, or another \
                 store's. Give a copy of the keys made after it"
            ),
            BackupError::NothingProvesIt => f.write_str(
                "it is in the clear, so nothing proves that it is what was backed up, and the database it is restored \
                 for keeps its data encrypted: nothing was written",
            ),
            BackupError::BelowHistoryFloor { as_of, floor } => write!(
                f,
                "a restore as of {as_of} is beneath the backup's history floor, {floor}: its log was rewritten \
                 by a history purge, which keeps below the floor only the versions a compaction left, so a \
                 directory restored as of an earlier moment would not be the one that moment saw — restore \
                 as of {floor} or later, or from a backup taken before the purge; nothing was written"
            ),
        }
    }
}

impl std::error::Error for BackupError {}

impl From<std::io::Error> for BackupError {
    fn from(e: std::io::Error) -> Self {
        BackupError::Io(e)
    }
}

/// What a backup holds — written beside it, and checked on every read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Records held.
    pub entries: u64,
    /// The first record's sequence (0 for a whole history).
    pub first_seq: u64,
    /// The last record's sequence, or `None` for an empty history.
    pub last_seq: Option<u64>,
    /// The first and last commit timestamps held.
    pub first_ts: Option<u64>,
    /// See `first_ts`.
    pub last_ts: Option<u64>,
    /// The chain head after the last record, hex.
    pub head: String,
    /// Whether the backup is of a directory encrypted at rest: its records
    /// hold envelopes and keyed beacons, read from them, with no key.
    pub sealed: bool,
    /// The commit timestamp the backup's history is whole from: zero but
    /// for a backup of a log a history purge rewrote
    /// ([`engram_log::Wal::history_floor`]). A restore beneath it is refused.
    pub history_floor: u64,
    /// A sealed backup's MAC over every figure above, under the store's
    /// integrity key, hex — when its keys were at hand as it was taken.
    pub mac: Option<String>,
}

impl Manifest {
    fn of(anchor: &WalAnchor, entries: &[Entry], head: [u8; 32], history_floor: u64) -> Manifest {
        Manifest {
            entries: entries.len() as u64,
            first_seq: anchor.first_seq,
            last_seq: entries.last().map(|e| e.seq),
            first_ts: entries.first().map(|e| e.header.commit_ts),
            last_ts: entries.last().map(|e| e.header.commit_ts),
            head: hex(&head),
            sealed: entries.iter().any(Store::log_entry_sealed),
            history_floor,
            mac: None,
        }
    }

    /// What the MAC covers: every figure, in a fixed order and width, so no
    /// two manifests that differ share one.
    fn mac_body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(MANIFEST_FORMAT.len() + 64 + self.head.len());
        b.extend_from_slice(MANIFEST_FORMAT.as_bytes());
        b.push(0);
        b.extend_from_slice(&self.entries.to_be_bytes());
        b.extend_from_slice(&self.first_seq.to_be_bytes());
        for v in [self.last_seq, self.first_ts, self.last_ts] {
            match v {
                Some(n) => {
                    b.push(1);
                    b.extend_from_slice(&n.to_be_bytes());
                }
                None => b.push(0),
            }
        }
        b.extend_from_slice(self.head.as_bytes());
        b.push(u8::from(self.sealed));
        // Only a floored backup's: a manifest of a log never purged keeps the
        // MAC it was given before the floor existed.
        if self.history_floor > 0 {
            b.extend_from_slice(b"floor");
            b.extend_from_slice(&self.history_floor.to_be_bytes());
        }
        b
    }

    fn to_json(&self) -> String {
        let opt = |v: Option<u64>| v.map_or(Value::Null, |n| Value::Int(n as i64));
        let mut m = std::collections::BTreeMap::new();
        m.insert("format".to_string(), Value::Str(MANIFEST_FORMAT.into()));
        m.insert("engram".to_string(), Value::Str(env!("CARGO_PKG_VERSION").into()));
        m.insert("entries".to_string(), Value::Int(self.entries as i64));
        m.insert("first_seq".to_string(), Value::Int(self.first_seq as i64));
        m.insert("last_seq".to_string(), opt(self.last_seq));
        m.insert("first_commit_ts".to_string(), opt(self.first_ts));
        m.insert("last_commit_ts".to_string(), opt(self.last_ts));
        m.insert("head".to_string(), Value::Str(self.head.clone()));
        m.insert("sealed".to_string(), Value::Bool(self.sealed));
        if self.history_floor > 0 {
            m.insert("history_floor".to_string(), Value::Int(self.history_floor as i64));
        }
        m.insert(
            "mac".to_string(),
            self.mac.as_ref().map_or(Value::Null, |h| Value::Str(h.clone())),
        );
        to_json(&Value::Map(m))
    }

    fn from_json(text: &str) -> Result<Manifest, BackupError> {
        let bad = |why: &str| BackupError::Manifest(why.to_string());
        let Value::Map(m) = from_json(text).map_err(BackupError::Manifest)? else {
            return Err(bad("not a JSON object"));
        };
        if m.get("format") != Some(&Value::Str(MANIFEST_FORMAT.into())) {
            return Err(bad(&format!("not an {MANIFEST_FORMAT} manifest")));
        }
        let int = |k: &str| match m.get(k) {
            Some(Value::Int(n)) if *n >= 0 => Ok(Some(*n as u64)),
            Some(Value::Null) | None => Ok(None),
            other => Err(bad(&format!("`{k}` is {other:?}"))),
        };
        Ok(Manifest {
            entries: int("entries")?.ok_or_else(|| bad("no `entries`"))?,
            first_seq: int("first_seq")?.ok_or_else(|| bad("no `first_seq`"))?,
            last_seq: int("last_seq")?,
            first_ts: int("first_commit_ts")?,
            last_ts: int("last_commit_ts")?,
            head: match m.get("head") {
                Some(Value::Str(h)) => h.clone(),
                _ => return Err(bad("no `head`")),
            },
            // A manifest from before a backup said so: its records say
            // whether it is sealed, and the comparison below holds it to
            // them.
            sealed: match m.get("sealed") {
                Some(Value::Bool(b)) => *b,
                None | Some(Value::Null) => false,
                other => return Err(bad(&format!("`sealed` is {other:?}"))),
            },
            // A manifest from before the floor existed is of a log never
            // purged; the file's own header is held to it below.
            history_floor: int("history_floor")?.unwrap_or(0),
            mac: match m.get("mac") {
                Some(Value::Str(h)) => Some(h.clone()),
                None | Some(Value::Null) => None,
                other => return Err(bad(&format!("`mac` is {other:?}"))),
            },
        })
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The manifest's path for a backup file: `<file>.manifest.json`.
#[must_use]
pub fn manifest_path(backup: &Path) -> PathBuf {
    let mut p = backup.as_os_str().to_owned();
    p.push(".manifest.json");
    PathBuf::from(p)
}

/// Read a log's records, refusing a rotated one, and verify their chain:
/// `(anchor, entries, head)`.
fn read_verified(path: &Path) -> Result<(WalAnchor, Vec<Entry>, [u8; 32]), BackupError> {
    let (anchor, entries) = read_whole(path).map_err(|e| match e {
        ReadRefused::Wal(why) => BackupError::Wal(why),
        ReadRefused::Damaged { seq, offset } => BackupError::Damaged { seq, offset, goes_on_to: None },
    })?;
    if anchor.first_seq != 0 {
        return Err(BackupError::Rotated {
            first_seq: anchor.first_seq,
        });
    }
    match CommitLog::verify_entries(&entries) {
        ChainVerify::Intact { head, .. } => Ok((anchor, entries, head)),
        other => Err(BackupError::ChainBroken(format!("{other:?}"))),
    }
}

/// Why a log could not be read as a whole history.
pub(crate) enum ReadRefused {
    /// Not a readable log.
    Wal(String),
    /// Damaged in its middle: see [`BackupError::Damaged`].
    Damaged {
        /// The failing record's sequence.
        seq: u64,
        /// Its byte offset.
        offset: u64,
    },
}

/// Read a log WITHOUT opening it for writing, and refuse one that is damaged
/// in its middle.
///
/// A reader that stops at the first record that fails its check cannot tell
/// the tail a crash leaves — one incomplete record, or the zero-fill written
/// ahead of the end — from a flipped byte with a thousand good records after
/// it. Both read as "the log ends here". The first is right to drop; the
/// second, dropped, is a backup or an export that holds a prefix of the
/// database, verifies against itself, and reports success.
pub(crate) fn read_whole(path: &Path) -> Result<(WalAnchor, Vec<Entry>), ReadRefused> {
    let scan = Wal::scan_file(path).map_err(|e| ReadRefused::Wal(format!("{e:?}")))?;
    if scan.end == 0 {
        return Err(ReadRefused::Wal("the file is empty: a log that was never written".to_string()));
    }
    if let engram_log::WalTail::Broken { seq, offset } = scan.tail {
        return Err(ReadRefused::Damaged { seq, offset });
    }
    Ok((scan.anchor, scan.entries))
}

/// The segment files a paged store keeps in `dir`, if it holds any.
///
/// A directory whose log is kept apart ([`engram_log::WAL_DIR_MARKER`]) is a
/// paged store's too, before its first spill as after it: only a paged store
/// keeps its log apart.
pub(crate) fn holds_segments(dir: &Path) -> bool {
    dir.join(engram_log::WAL_DIR_MARKER).exists()
        || std::fs::read_dir(dir).is_ok_and(|rd| {
            rd.filter_map(|e| e.ok()).any(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with("seg-") && n.ends_with(".seg")
            })
        })
}

/// Write `entries` as a fresh WAL at `path`, anchored at `anchor`, its
/// header saying the history `floor` of the log they came from.
fn write_wal(path: &Path, anchor: WalAnchor, floor: u64, entries: &[Entry]) -> Result<(), BackupError> {
    let (existing, mut wal) = Wal::open(path).map_err(|e| BackupError::Wal(format!("{e:?}")))?;
    if !existing.is_empty() {
        return Err(BackupError::TargetNotEmpty(path.to_path_buf()));
    }
    wal.set_history_floor(floor);
    wal.rotate(anchor, entries)?;
    Ok(())
}

/// The history floor the log at `path` says (`Wal::history_floor`).
fn floor_of(path: &Path) -> u64 {
    Wal::read_history_floor(path).unwrap_or(0)
}

/// The store's keys as `keys` names them, read only: a backup or its
/// verification runs beside the server that holds the key table, and writes
/// nothing to it. A keystore that does not exist is refused, never created —
/// a new one would hold keys that open nothing in the backup.
pub(crate) fn keyed(keys: &KeySettings) -> Result<Arc<AtRest>, BackupError> {
    let ring = crate::audit::existing_ring(keys, false)
        .map_err(|e| BackupError::Keys(format!("the keys given do not open: {e}")))?;
    Ok(AtRest::new(ring, Arc::new(crate::unix_ms)))
}

/// `manifest`'s MAC under `at_rest`'s integrity key, hex.
fn mac_of(at_rest: &AtRest, manifest: &Manifest) -> Result<String, BackupError> {
    at_rest.manifest_mac(&manifest.mac_body()).map(|m| hex(&m)).map_err(|e| {
        BackupError::Keys(format!(
            "the keys given hold no key for the store the backup is of ({e}): they are not the keys it was \
             sealed under"
        ))
    })
}

/// Back up `data_dir`'s log to `out` (a WAL file) and its manifest beside it.
/// The live log is read, never opened for writing: a record still being
/// appended is not copied, and nothing the server holds is disturbed. A
/// sealed directory's manifest is authenticated under the keystore generated
/// beside it (see [`backup_with`]).
pub fn backup(data_dir: &Path, out: &Path) -> Result<Manifest, BackupError> {
    backup_with(data_dir, out, None)
}

/// [`backup`], authenticating a sealed directory's manifest under `keys`: a
/// keyed MAC over every figure in it (see the module documentation). Without
/// `keys`, those of the keystore generated beside the directory
/// (`DIR.keys`) when it is there; a sealed directory with neither is refused
/// ([`BackupError::SealedNeedsKeys`]) — a backup of one always carries a MAC,
/// so a manifest without one is known for a forgery. The keys are read
/// only, beside the running server.
pub fn backup_with(data_dir: &Path, out: &Path, keys: Option<&KeySettings>) -> Result<Manifest, BackupError> {
    backup_verified(data_dir, out, keys).map(|v| v.manifest)
}

/// [`backup_with`], returning what the check of the copy found: every backup is
/// read back as a restore would read it before this returns.
pub fn backup_verified(data_dir: &Path, out: &Path, keys: Option<&KeySettings>) -> Result<Verified, BackupError> {
    if holds_segments(data_dir) {
        return Err(BackupError::Paged(data_dir.to_path_buf()));
    }
    let source = data_dir.join(WAL_FILE);
    let (anchor, entries, head) = read_verified(&source)?;
    if out.exists() {
        return Err(BackupError::TargetNotEmpty(out.to_path_buf()));
    }
    // One lying there without its backup is of a backup that was moved, and
    // written over it leaves that one with nothing to prove it whole.
    if manifest_path(out).exists() {
        return Err(BackupError::Manifest(format!(
            "{} is there already, of a backup that is not: put the two together again, or name another file. Nothing \
             was written",
            manifest_path(out).display()
        )));
    }
    let floor = floor_of(&source);
    let mut manifest = Manifest::of(&anchor, &entries, head, floor);
    // Before a byte is written: no keys, or keys that do not open, are
    // refused with nothing left behind.
    let beside = crate::at_rest::default_keys(data_dir);
    let keys = match (manifest.sealed, keys) {
        (false, k) => k,
        (true, Some(k)) => Some(k),
        (true, None) if beside.keystore.exists() => Some(&beside),
        (true, None) => return Err(BackupError::SealedNeedsKeys),
    };
    if let (true, Some(k)) = (manifest.sealed, keys) {
        let at_rest = keyed(k)?;
        manifest.mac = Some(mac_of(&at_rest, &manifest)?);
    }
    write_wal(out, anchor, floor, &entries)?;
    let mpath = manifest_path(out);
    let tmp = mpath.with_extension("json.tmp");
    // Written, synced through the handle that wrote it (a read-only one is
    // refused a sync on Windows), renamed, and the rename made durable by
    // syncing the directory (the rev 275 review; M18's rule).
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(manifest.to_json().as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &mpath)?;
    engram_log::sync_parent_dir(&mpath)?;
    // The copy is checked as a restore would read it, not trusted.
    verify_backup_with(out, keys)
}

/// Whether a backup's manifest was authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestMac {
    /// Its MAC verified under the keys given: a backup cut short, or changed,
    /// with its manifest rewritten to match, would not.
    Verified,
    /// It carries none: a backup of a plaintext directory, whose records are
    /// as readable as its manifest. Its chain and head verified, and a
    /// backup cut short with its manifest rewritten would verify too. (A
    /// sealed backup always carries one, and one without is refused.)
    Absent,
    /// It carries one, and no keys were given to check it.
    NotChecked,
}

impl ManifestMac {
    /// The verification, said for an operator.
    pub fn describe(self) -> &'static str {
        match self {
            ManifestMac::Verified => "its manifest is authenticated: its MAC verifies under the store's keys",
            ManifestMac::Absent => {
                "its manifest is NOT authenticated: it is a plaintext directory's, which carries no MAC, so a \
                 backup cut short with its manifest rewritten to match would verify too"
            }
            ManifestMac::NotChecked => {
                "its manifest is NOT authenticated here: it carries a MAC, and no keys were given to check it \
                 (give --config with its [keys])"
            }
        }
    }
}

/// What a restore does with a backup in the clear, whose manifest nothing
/// authenticates: whoever can write to where it is kept can have written it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InTheClear {
    /// Restored, and its report says that nothing proves it.
    Taken,
    /// Refused, before anything is written ([`BackupError::NothingProvesIt`]).
    Refused,
}

/// What verifying a backup found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// What it holds.
    pub manifest: Manifest,
    /// Whether its manifest was authenticated.
    pub mac: ManifestMac,
    /// How many of the key generations it was written under could not be had
    /// now, so that whether the keys given open what is under them was not
    /// asked.
    pub keys_unasked: usize,
}

/// Verify a backup: its records' chain, and every figure in its manifest —
/// the head above all, which is what catches a backup that lost its tail.
pub fn verify_backup(backup: &Path) -> Result<Manifest, BackupError> {
    verify_backup_with(backup, None).map(|v| v.manifest)
}

/// [`verify_backup`], checking a sealed backup's manifest MAC under `keys`
/// when they are given; [`Verified::mac`] says whether it was. A sealed
/// backup's manifest that carries no MAC is refused, keys or none: every one
/// this build writes carries one ([`backup_with`]), so one without had it
/// removed.
pub fn verify_backup_with(backup: &Path, keys: Option<&KeySettings>) -> Result<Verified, BackupError> {
    verify_read(backup, keys).map(|(verified, ..)| verified)
}

/// [`verify_backup_with`], returning with the verification the records it
/// verified — read once, so whoever reads them after reads what was checked.
fn verify_read(backup: &Path, keys: Option<&KeySettings>) -> Result<(Verified, WalAnchor, Vec<Entry>), BackupError> {
    let text = std::fs::read_to_string(manifest_path(backup))
        .map_err(|e| BackupError::Manifest(format!("{}: {e}", manifest_path(backup).display())))?;
    let want = Manifest::from_json(&text)?;
    let (anchor, entries, head) = read_verified(backup)?;
    let got = Manifest {
        mac: want.mac.clone(),
        ..Manifest::of(&anchor, &entries, head, floor_of(backup))
    };
    if got != want {
        return Err(BackupError::ManifestMismatch(format!(
            "the file holds {} record(s) with head {}{}; the manifest says {} with head {}{}",
            got.entries,
            got.head,
            if got.sealed { ", sealed" } else { "" },
            want.entries,
            want.head,
            if want.sealed { ", sealed" } else { "" },
        )));
    }
    let mut keys_unasked = 0;
    let mac = match (&want.mac, keys) {
        // Its records say it is sealed (the comparison above), and a sealed
        // backup is always taken with a MAC: this one's was stripped, and
        // with it the one figure a writer without the keys cannot forge.
        (None, _) if want.sealed => {
            engram_observe::counted!("backup.sealed manifests that carried no MAC");
            engram_observe::sometimes!("server.a backup of a sealed directory whose manifest carried no MAC was refused");
            return Err(BackupError::ManifestMismatch(
                "the backup is of a directory encrypted at rest, and its manifest carries no MAC: every such \
                 backup is taken with one, under the store's keys, so this one was removed — by a writer without \
                 the keys, who could have cut the backup short and rewritten the manifest to match"
                    .to_string(),
            ));
        }
        (None, _) => ManifestMac::Absent,
        (Some(_), None) => ManifestMac::NotChecked,
        (Some(m), Some(k)) => {
            let at_rest = keyed(k)?;
            let expected = mac_of(&at_rest, &want)?;
            // Compared whole, in constant time: the MAC is the only secret-
            // derived figure here.
            let differ = expected.len() != m.len()
                || expected.bytes().zip(m.bytes()).fold(0u8, |d, (a, b)| d | (a ^ b)) != 0;
            if differ {
                engram_observe::counted!("backup.manifests whose MAC did not verify");
                engram_observe::sometimes!("server.a backup whose manifest's MAC did not verify was refused");
                return Err(BackupError::ManifestMismatch(
                    "its MAC does not verify under the keys given: the manifest, or the backup it describes, was \
                     changed by a writer without the keys — or these are not the keys it was taken under"
                        .to_string(),
                ));
            }
            keys_unasked =
                Store::log_values_open(&entries, &at_rest).map_err(|e| BackupError::KeysLack(e.to_string()))?.len();
            ManifestMac::Verified
        }
    };
    Ok((Verified { manifest: got, mac, keys_unasked }, anchor, entries))
}

/// What a restore produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    /// Records restored.
    pub entries: u64,
    /// The last commit timestamp restored, if any.
    pub last_ts: Option<u64>,
    /// The log written.
    pub wal: PathBuf,
    /// Whether the restored directory is encrypted at rest — marked, and
    /// served only with its keys.
    pub sealed: bool,
    /// Whether the backup's manifest was authenticated.
    pub mac: ManifestMac,
    /// See [`Verified::keys_unasked`].
    pub keys_unasked: usize,
}

/// The records of a sealed backup a restore keeps — those before `cut` that
/// a beacon authenticating under `at_rest`'s keys covers — closed off with a
/// beacon of their own when the cut fell between two. A record no beacon of
/// the backup covers was never acknowledged, and is never adopted: the store
/// drops it at its own open, and a restore that re-beaconed it would launder
/// whatever a writer without the keys appended.
pub(crate) fn covered_prefix(
    anchor: WalAnchor,
    mut entries: Vec<Entry>,
    cut: usize,
    at_rest: &AtRest,
) -> Result<Vec<Entry>, BackupError> {
    let mac = at_rest.beacon_mac().map_err(|e| {
        BackupError::Keys(format!(
            "the keys given hold no key for the store the backup is of ({e}): they are not the keys it was \
             sealed under"
        ))
    })?;
    // Its beacons are checked over the chain its records hash to (ledger
    // L-2045), not over the hashes they carry.
    let run = engram_log::VerifiedRun::verify(anchor, &entries).map_err(|fault| {
        BackupError::Unfaithful(format!("the backup's log does not hash to its own chain: {fault}; nothing was written"))
    })?;
    let walk = engram_log::walk_beacons(&run, &*mac).map_err(|f| {
        BackupError::Keys(format!(
            "the backup's beacon at record {} does not authenticate under the keys given: they are not the keys \
             it was sealed under, or a writer without them changed the backup — nothing was written",
            f.seq
        ))
    })?;
    if anchor.first_seq == 0 && walk.covered == 0 && !entries.is_empty() {
        return Err(BackupError::Unfaithful(
            "the backup of an encrypted directory carries no keyed beacon: nothing in it was acknowledged".into(),
        ));
    }
    entries.truncate(cut.min(walk.covered));
    if let Some(last) = entries.last().filter(|e| !engram_log::is_beacon(&e.header)) {
        // Over a log that starts at the last record: the beacon is of the
        // chain's length and head there, and carries its timestamp.
        let before = entries.len().checked_sub(2).map_or(anchor.prev_hash, |i| entries[i].hash);
        let mut end = CommitLog::new();
        end.seed_anchor(WalAnchor { first_seq: last.seq, prev_hash: before });
        end.append(last.header, last.payload.clone());
        if end.head() != last.hash {
            return Err(BackupError::Unfaithful("the kept records do not rebuild the backup's chain".into()));
        }
        end.set_beacons(mac);
        end.append_beacon(engram_log::BeaconKind::Batch);
        let beacon = end.tail(last.seq + 1).to_vec();
        entries.extend(beacon);
    }
    Ok(entries)
}

/// Restore `backup` into the EMPTY directory `data_dir` — everything, or
/// every write committed at or before `as_of` — and verify the result by
/// opening it as the server would. A backup of a directory encrypted at
/// rest needs its keys ([`restore_with`]): without them it is refused, with
/// nothing written.
pub fn restore(backup: &Path, data_dir: &Path, as_of: Option<u64>) -> Result<RestoreReport, BackupError> {
    restore_with(backup, data_dir, as_of, None)
}

/// [`restore`], with the keys a sealed backup was taken under: the
/// configuration's `[keys]`, or the keystore generated beside the directory
/// it was taken from. See the module documentation for what a sealed restore
/// checks, keeps and marks. The keys are read only.
pub fn restore_with(
    backup: &Path,
    data_dir: &Path,
    as_of: Option<u64>,
    keys: Option<&KeySettings>,
) -> Result<RestoreReport, BackupError> {
    restore_proved(backup, data_dir, as_of, keys, InTheClear::Taken)
}

/// [`restore_with`], for a caller that says what becomes of a backup in the
/// clear.
pub fn restore_proved(
    backup: &Path,
    data_dir: &Path,
    as_of: Option<u64>,
    keys: Option<&KeySettings>,
    clear: InTheClear,
) -> Result<RestoreReport, BackupError> {
    // Read once: the records restored are the records verified against the
    // manifest. A second read could be handed other bytes by whoever holds
    // the backup's storage — a share that answers each read as it likes —
    // and only its chain would have been checked.
    let (verified, anchor, entries) = verify_read(backup, keys)?;
    #[cfg(test)]
    AFTER_VERIFY.with(|h| {
        if let Some(f) = h.borrow().as_ref() {
            f(backup)
        }
    });
    let sealed = verified.manifest.sealed;
    if !sealed && clear == InTheClear::Refused {
        return Err(BackupError::NothingProvesIt);
    }
    // Refused before anything is written, the target included.
    let at_rest = match (sealed, keys) {
        (false, _) => None,
        (true, None) => return Err(BackupError::SealedWithoutKeys),
        (true, Some(k)) => Some(keyed(k)?),
    };
    // Beneath the floor the backup holds only what a compaction left: a
    // restore there would be no moment the directory ever saw.
    let floor = verified.manifest.history_floor;
    if let Some(ts) = as_of.filter(|ts| *ts < floor) {
        return Err(BackupError::BelowHistoryFloor { as_of: ts, floor });
    }
    let cut = match as_of {
        None => entries.len(),
        Some(ts) => entries.partition_point(|e| e.header.commit_ts <= ts),
    };
    let kept = match at_rest.as_deref() {
        None => entries[..cut].to_vec(),
        Some(ar) => covered_prefix(anchor, entries, cut, ar)?,
    };
    std::fs::create_dir_all(data_dir)?;
    // The server's own lock, recorded as `pid N`, the form a lock's record
    // takes: no server may start on the directory while it is being written.
    let _lock = engram_store::dirlock::DirLock::acquire(data_dir, &format!("pid {}", std::process::id()))
        .map_err(|e| BackupError::Io(std::io::Error::other(e.to_string())))?;
    let wal = data_dir.join(WAL_FILE);
    if wal.exists() {
        return Err(BackupError::TargetNotEmpty(wal));
    }
    // Empty means empty of everything a database is, not only of a log: a
    // restore beside a paged store's segments would be read together with
    // them, and a directory marked encrypted at rest is, or was, a data
    // directory of its own: a plaintext restore there would put plaintext
    // records where the marker says there are none.
    if holds_segments(data_dir) {
        return Err(BackupError::TargetHolds {
            dir: data_dir.to_path_buf(),
            what: "a paged store's segment files",
        });
    }
    if data_dir.join(crate::at_rest::MARKER).exists() {
        return Err(BackupError::TargetHolds {
            dir: data_dir.to_path_buf(),
            what: "the marker of a directory encrypted at rest",
        });
    }
    // Written beside the log's place, verified, and only then put there.
    let staging = data_dir.join(RESTORING);
    let _ = std::fs::remove_file(&staging);
    let checked = write_wal(&staging, anchor, floor, &kept).and_then(|()| {
        // Independent verification: the store the server would open, under
        // the keys it would open it with, against the records it was built
        // from.
        let store = Store::open_wal_with(&staging, at_rest.clone()).map_err(|e| match &at_rest {
            Some(_) => BackupError::Keys(format!(
                "the backup's records do not open under the keys given ({e:?}): nothing was restored"
            )),
            None => BackupError::Unfaithful(format!("{e:?}")),
        })?;
        // Given as the server gives its store one (ledger L-2522).
        let _ = store.set_latch_clock(engram_store::LatchClock::monotonic());
        let verdict = engram_store::replica::verify_restore(&kept, &store);
        drop(store);
        match verdict {
            engram_store::replica::RestoreVerdict::Faithful { .. } => Ok(()),
            other => Err(BackupError::Unfaithful(format!("{other:?}"))),
        }
    });
    if let Err(e) = checked {
        let _ = std::fs::remove_file(&staging);
        return Err(e);
    }
    // Marked restored before the log is in place (L-2613): a restored log
    // never stands without the mark that has its first start take the key
    // table as restored. A restore that fails from here takes it away.
    let owed = data_dir.join(crate::at_rest::KEY_TABLE_RESTORE_OWED);
    if let Err(e) = crate::at_rest::write_restore_owed(data_dir) {
        let _ = std::fs::remove_file(&staging);
        let _ = std::fs::remove_file(&owed);
        return Err(BackupError::Io(std::io::Error::other(e)));
    }
    if let Err(e) = std::fs::rename(&staging, &wal) {
        let _ = std::fs::remove_file(&staging);
        let _ = std::fs::remove_file(&owed);
        return Err(BackupError::Io(e));
    }
    if let Err(e) = engram_log::sync_parent_dir(&wal) {
        let _ = std::fs::remove_file(&wal);
        let _ = std::fs::remove_file(&owed);
        return Err(BackupError::Io(e));
    }
    // Marked after the log is in place: see the module documentation.
    if sealed {
        if let Err(e) = crate::at_rest::write_marker(data_dir) {
            let _ = std::fs::remove_file(&wal);
            let _ = std::fs::remove_file(&owed);
            return Err(BackupError::Io(std::io::Error::other(e)));
        }
    }
    Ok(RestoreReport {
        entries: kept.len() as u64,
        last_ts: kept.last().map(|e| e.header.commit_ts),
        wal,
        sealed,
        mac: verified.mac,
        keys_unasked: verified.keys_unasked,
    })
}

/// What a test runs at `AFTER_VERIFY`: given the backup's path.
#[cfg(test)]
type AfterVerify = Box<dyn Fn(&Path)>;

#[cfg(test)]
thread_local! {
    /// A test's hook between a restore's verification of its backup and the
    /// records it restores: where whoever holds the backup's storage could
    /// hand the restore other bytes.
    static AFTER_VERIFY: std::cell::RefCell<Option<AfterVerify>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A plaintext data directory at `dir` holding `n` items.
    fn plaintext_directory(dir: &Path, n: usize) {
        std::fs::create_dir_all(dir).expect("dir");
        let store = Store::open_wal(&dir.join(WAL_FILE)).expect("open");
        let g = engram_graph::Graph::new(store, engram_key::Realm(1), engram_key::Namespace(1));
        for i in 0..n {
            let stmt = engram_cypher::parse_any(&format!("CREATE (:Item {{i: {i}}})")).expect("parses");
            engram_graph::run_stmt(&g, &stmt, Default::default()).expect("runs");
        }
    }

    /// The records a restore writes are the ones it verified against the
    /// manifest. It used to verify the file, then read it again and restore
    /// that second read after a chain check alone: whoever holds the
    /// backup's storage — a share that returns other bytes on each read —
    /// could hand it a different history between the two, a sealed one cut
    /// at an earlier beacon among them, restored and reported as
    /// authenticated.
    #[test]
    fn a_restore_writes_the_records_it_verified_not_a_second_read_of_the_file() {
        let root = std::env::temp_dir().join(format!("engram-backup-read-once-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        plaintext_directory(&root.join("a"), 3);
        plaintext_directory(&root.join("b"), 6);
        backup(&root.join("a"), &root.join("a.wal")).expect("back a up");
        backup(&root.join("b"), &root.join("b.wal")).expect("back b up");
        let verified = verify_backup(&root.join("a.wal")).expect("a verifies");
        let other = root.join("b.wal");
        AFTER_VERIFY.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |file: &Path| {
                std::fs::copy(&other, file).expect("hand the restore another history");
            }))
        });
        let report = restore(&root.join("a.wal"), &root.join("target"), None);
        AFTER_VERIFY.with(|h| *h.borrow_mut() = None);
        let report = report.expect("the verified records restore");
        let (_, restored) = Wal::read(&report.wal).expect("the restored log");
        let head = restored.last().map(|e| hex(&e.hash)).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            (report.entries, head),
            (verified.entries, verified.head),
            "the restore wrote records other than the ones it verified against the manifest"
        );
    }
}
