//! The operator's tools that need no running database.
//!
//! Each of these is what a subcommand of the server binary does —
//! `engram-server backup`, `restore`, `export`, `import`, `audit verify`,
//! `keystore init` — as a function, so a program can do it without
//! shelling out and without parsing a line of output.
//!
//! They work on a data directory that no database has open: each takes the
//! directory's lock where it writes, and is refused while a database holds
//! it. A backup only reads, so its database may be running.
//!
//! # Sealed directories
//!
//! [`export`] and [`import`] read and write a directory's values directly,
//! and open no key ring: one that is encrypted at rest is refused by them,
//! by name. [`export_with`] and [`import_with`] take a security
//! configuration — the one a database opens the directory with — and a key
//! holder opens such a directory with its keys: the export decrypts what the
//! directory holds at rest and writes it in the clear, to a new file only
//! its owner may read, on the configuration's audit trail before a byte of
//! it is written; the import seals what it loads, and a directory that holds
//! no data is encrypted at rest first, as a database opened over it would
//! encrypt it. [`Security::Off`] names no keys, so with it they refuse a
//! sealed directory as [`export`] and [`import`] do. A property encrypted as
//! a column is not exported: its values open only in a statement of a
//! session holding `DECRYPT` (`CALL engram.export.nodes`).
//!
//! A backup keeps what a sealed directory holds as it is sealed, and no key.
//! [`backup_with`], [`verify_backup_with`], [`restore_with`] and
//! [`restore_paged`] take the configuration that names the keys, for the
//! manifest's authentication and for the restored store's one opening. They
//! read the keys and write none.
//!
//! A directory is known to be encrypted by its at-rest marker, a file anyone
//! who can write the directory can delete. Without it, the directory is
//! refused — with keys or without — when the key table its keys are kept in
//! records it, or when its own files show that a store sealed at rest wrote
//! them. [`export`] and [`import`] read the key table generated beside the
//! directory; [`export_with`] and [`import_with`] read the one the security
//! configuration's `[keys]` names. A directory whose keys are kept elsewhere
//! and that holds no data yet shows nothing in its files, so only the second
//! pair tells it apart.

use std::path::{Path, PathBuf};

use crate::Security;
use crate::error::{Error, ErrorCode};

fn failed(what: impl std::fmt::Display) -> Error {
    Error::new(ErrorCode::Io, what.to_string())
}

/// What a backup holds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BackupReport {
    /// Log records in the backup.
    pub entries: u64,
    /// The first record's sequence number.
    pub first_seq: u64,
    /// The last record's sequence number, when there is one.
    pub last_seq: Option<u64>,
    /// The last record's commit timestamp: the latest point the backup can
    /// be restored to.
    pub last_ts: Option<u64>,
    /// The hash of the log's head: what a restore must reproduce.
    pub head: String,
    /// Whether it is of a database encrypted at rest: it opens only with the
    /// keys it was taken under.
    pub sealed: bool,
    /// Whether its manifest was authenticated under those keys. `false` where
    /// none were given to ask, and for a backup in the clear, which carries
    /// nothing to authenticate: one cut short, with its manifest rewritten to
    /// match, would verify all the same.
    pub authenticated: bool,
    /// How many of the key generations it was written under could not be had as it
    /// was verified, a key manager being away: whether the keys given open what is
    /// under them was not asked. `0` where none were given, and where a paged
    /// database's backup was taken and not read back
    /// ([`Database::backup`](crate::Database::backup)).
    pub keys_unasked: u64,
}

impl From<engram_server::backup::Manifest> for BackupReport {
    fn from(m: engram_server::backup::Manifest) -> BackupReport {
        BackupReport {
            entries: m.entries,
            first_seq: m.first_seq,
            last_seq: m.last_seq,
            last_ts: m.last_ts,
            head: m.head,
            sealed: m.sealed,
            // Taken here, and so under the keys at hand.
            authenticated: m.mac.is_some(),
            keys_unasked: 0,
        }
    }
}

impl BackupReport {
    /// Of a log's backup, as the check of it found it.
    fn of_verified(v: engram_server::backup::Verified) -> BackupReport {
        BackupReport {
            authenticated: matches!(v.mac, engram_server::backup::ManifestMac::Verified),
            keys_unasked: v.keys_unasked as u64,
            ..BackupReport::from(v.manifest)
        }
    }

    /// Of a paged backup: what its log holds beside its segments.
    pub(crate) fn of_paged(m: engram_server::paged_backup::PagedManifest) -> BackupReport {
        BackupReport {
            keys_unasked: 0,
            entries: m.wal_entries,
            first_seq: m.wal_first_seq,
            last_seq: m.wal_last_seq,
            last_ts: m.wal_last_commit_ts,
            head: m.wal_head,
            sealed: m.sealed,
            // Taken here, and so under the keys at hand.
            authenticated: m.mac.is_some(),
        }
    }
}

/// Back up the durable database in `data_dir` to the file `out`: a copy of
/// its write-ahead log's complete records, with a manifest beside it, both
/// verified before this returns.
///
/// One that is encrypted at rest is backed up under the keystore generated
/// beside it (`DATA_DIR.keys`); [`backup_with`] takes the keys a configuration
/// names. A backup holds no key.
pub fn backup(data_dir: &Path, out: &Path) -> Result<BackupReport, Error> {
    backup_with(data_dir, out, &Security::Off)
}

/// [`backup`], the manifest of a database that is encrypted at rest
/// authenticated under the keys the security configuration `security` names, the
/// one the database is opened with. They are read, never written, so the
/// database may be running.
pub fn backup_with(data_dir: &Path, out: &Path, security: &Security) -> Result<BackupReport, Error> {
    let keys = keys_named(security, Some(data_dir))?;
    engram_server::backup::backup_verified(data_dir, out, keys.as_ref())
        .map(BackupReport::of_verified)
        .map_err(|e| refused("the database in", data_dir, "Nothing was written", e))
}

/// Check a backup against its manifest: its hash chain, its record count, its
/// head; of a paged database's, the directory `BACKUP STORE` wrote, every segment
/// block by block too.
///
/// It opens no keys: a file's backup that is encrypted at rest is checked but not
/// [`authenticated`](BackupReport::authenticated), and a directory's is refused.
/// [`verify_backup_with`] does both. A paged database's backup is not read back as
/// it is taken: this is its check.
pub fn verify_backup(backup: &Path) -> Result<BackupReport, Error> {
    verify_backup_with(backup, &Security::Off)
}

/// [`verify_backup`], under the keys the security configuration `security` names:
/// its `[keys]`. One that names none has them beside its database, whose place a
/// backup doesn't tell: name them.
///
/// One value under each generation of a tenant's or a graph's key is opened, so a
/// copy of the keys that lacks one is refused. THE KEYS OF ENCRYPTED PROPERTIES
/// ARE NOT ASKED FOR: a copy made before one of them was, by the first `ENCRYPT`
/// of a graph or `ROTATE COLUMN KEY`, passes here and in a restore, and what is
/// under that key can then be read by nobody. Copy the keys after the backup.
pub fn verify_backup_with(backup: &Path, security: &Security) -> Result<BackupReport, Error> {
    let keys = keys_named(security, None)?;
    let said = |e| refused("the backup", backup, "It is not verified", e);
    if backup.is_dir() {
        let keys = keys.map(|k| engram_server::paged_backup::keys_from(&k)).transpose().map_err(said)?;
        let v = engram_server::paged_backup::verify_paged_backup(backup, keys.as_ref()).map_err(said)?;
        let mut report = BackupReport::of_paged(v.manifest);
        report.authenticated = v.authenticated;
        report.keys_unasked = v.keys_unasked as u64;
        return Ok(report);
    }
    engram_server::backup::verify_backup_with(backup, keys.as_ref()).map(BackupReport::of_verified).map_err(said)
}

/// What a restore did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RestoreReport {
    /// Log records restored.
    pub entries: u64,
    /// The commit timestamp of the last one: the point the directory is at.
    pub last_ts: Option<u64>,
    /// The write-ahead log that was written.
    pub wal: PathBuf,
    /// Whether the backup's manifest was authenticated under the store's keys:
    /// `false` of a backup in the clear, which nothing vouches for.
    pub authenticated: bool,
    /// See [`BackupReport::keys_unasked`].
    pub keys_unasked: u64,
}

/// Restore `backup` into the EMPTY directory `data_dir` — every record, or,
/// with `as_of`, every record committed at or before that timestamp. The
/// restored store is opened and checked against the backup before this
/// returns. A directory that already holds data is refused, and so is a backup
/// of a database encrypted at rest: [`restore_with`] takes its keys.
pub fn restore(backup: &Path, data_dir: &Path, as_of: Option<u64>) -> Result<RestoreReport, Error> {
    restore_with(backup, data_dir, as_of, &Security::Off, Unproved::Refused)
}

/// [`restore`], a backup of a database encrypted at rest opened with the keys the
/// security configuration `security` names: its `[keys]`, or, where it names none,
/// the keystore at `DATA_DIR.keys`, where the database will look for it. They are
/// read, never written, and refused before anything is written where they are not
/// the backup's. What the restored database's first open does with its keys, and
/// why the original isn't to be opened again beside it, is said at
/// [`restore_paged`]. A backup in the clear, for a database that keeps its data
/// encrypted, is refused unless `unproved` accepts it.
pub fn restore_with(
    backup: &Path,
    data_dir: &Path,
    as_of: Option<u64>,
    security: &Security,
    unproved: Unproved,
) -> Result<RestoreReport, Error> {
    let keys = keys_named(security, Some(data_dir))?;
    engram_server::backup::restore_proved(backup, data_dir, as_of, keys.as_ref(), unproved.under(security)?)
        .map(|r| RestoreReport {
            entries: r.entries,
            last_ts: r.last_ts,
            wal: r.wal,
            authenticated: matches!(r.mac, engram_server::backup::ManifestMac::Verified),
            keys_unasked: r.keys_unasked as u64,
        })
        .map_err(|e| not_restored(backup, e))
}

/// What a restore of a paged backup did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PagedRestoreReport {
    /// The segment files restored.
    pub segments: usize,
    /// Log records restored.
    pub entries: u64,
    /// The commit timestamp of the last of them. `None` where the backup's log
    /// held none: all it holds is in its segments.
    pub last_ts: Option<u64>,
    /// The write-ahead log that was written.
    pub wal: PathBuf,
    /// Whether the backup's manifest was authenticated under the store's keys:
    /// `false` of a backup in the clear, which nothing vouches for.
    pub authenticated: bool,
    /// See [`BackupReport::keys_unasked`].
    pub keys_unasked: u64,
}

/// What a restore does with a backup in the clear for a database that keeps its
/// data encrypted. Nothing authenticates such a backup: whoever can write to
/// where it is kept can have written it, and its data would be sealed as the
/// database's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unproved {
    /// It is refused, before anything is written.
    Refused,
    /// It is restored, and the report says that it was not
    /// [`authenticated`](PagedRestoreReport::authenticated): for a backup from
    /// before the database was encrypted, kept where nobody else writes.
    Accepted,
}

impl Unproved {
    /// For a database opened with `security`: one that keeps its data in the
    /// clear, by [`Security::Off`] or `at_rest = false`, has backups in the clear.
    fn under(self, security: &Security) -> Result<engram_server::backup::InTheClear, Error> {
        use engram_server::backup::InTheClear;
        let seals = configured(security)?.is_some_and(|sec| sec.at_rest != Some(false));
        Ok(if seals && self == Unproved::Refused { InTheClear::Refused } else { InTheClear::Taken })
    }
}

/// The keys `security` names: its `[keys]`, or, where it names none, the keystore
/// a database at `beside` keeps beside it, where there is one.
fn keys_named(
    security: &Security,
    beside: Option<&Path>,
) -> Result<Option<engram_server::config::KeySettings>, Error> {
    let beside = || {
        let keys = engram_server::at_rest::default_keys(beside?);
        keys.keystore.exists().then_some(keys)
    };
    Ok(configured(security)?.and_then(|sec| sec.keys.or_else(beside)))
}

/// Why a backup was not taken, verified or restored, in words that name `at`, the
/// caller's own path, and nothing of where a key is kept.
fn refused(what: &str, at: &Path, so: &str, why: engram_server::backup::BackupError) -> Error {
    use engram_server::backup::BackupError;
    let at = at.display();
    match why {
        BackupError::SealedNeedsKeys | BackupError::SealedWithoutKeys => failed(format!(
            "{what} {at} is encrypted at rest, and no keys were given for it: give the security configuration that \
             names them. {so}"
        )),
        BackupError::Keys(_) => failed(format!(
            "the keys the security configuration names could not be had, or do not open {what} {at}. {so}"
        )),
        other => failed(format!("{what} {at}: {other}")),
    }
}

/// Why a running database's backup to `to` failed.
pub(crate) fn not_backed_up(to: &Path, why: engram_server::backup::BackupError) -> Error {
    match why {
        engram_server::backup::BackupError::Keys(_) => failed(format!(
            "the backup to {}: the key its manifest is authenticated under could not be had. It is not whole",
            to.display()
        )),
        other => failed(format!("the backup to {}: {other}", to.display())),
    }
}

fn not_restored(backup: &Path, why: engram_server::backup::BackupError) -> Error {
    refused("the backup", backup, "Nothing was restored", why)
}

/// Restore `backup`, a directory `BACKUP STORE` wrote, into `paged_dir`, a
/// directory that is absent or empty: what
/// [`Options::paged`](crate::Options::paged) then opens. What
/// `engram-server restore --paged-dir` does, by the same code.
///
/// With `wal_dir` the write-ahead log goes there, as the setting `wal_dir`
/// keeps it; the open then names the same. With `as_of`, the graph as it was at
/// that commit timestamp, refused where the backup's segments are newer.
///
/// `security` is the configuration the database was backed up under: a backup
/// of one that is encrypted at rest opens only with its `[keys]`, or, where it
/// names none, with the keystore at `PAGED_DIR.keys`, where the database will
/// look for it. The keys are read, never written, and must be no older than the
/// backup: a tenant's key may have been rotated since they were copied, and then
/// the refusal names the generation that is missing, but for the keys of encrypted
/// properties, which are not asked for ([`verify_backup_with`]). With [`Security::Off`] only a
/// backup in the clear is restored; and one in the clear, for a database that
/// keeps its data encrypted, only where `unproved` accepts it.
///
/// Everything is verified before anything is put in place: the manifest under
/// the store's keys, each segment block by block, the log's chain; then it is
/// opened once as a database opens it, and put in place by one rename. A restore
/// that fails leaves `paged_dir` as it found it.
///
/// # The keys, and the original
///
/// A backup holds no key, wherever the keystore lies, in the database's own
/// directory too: back the keystore up as well, or the backup opens for nobody.
///
/// The keys beside a restored database may be older than the last ones its
/// original used, so its FIRST OPEN takes the key table as restored: every
/// tenant's data goes on under a fresh key, and the log says so. An encrypted
/// property takes no new value until its column key is rotated
/// (`ROTATE COLUMN KEY`); what is there can be read.
///
/// **Don't open the original again beside the restored one over the same
/// keystore.** Two databases never hold one keystore at once: the second open is
/// refused. One after the other they can, and then they share one table of keys:
/// the original's encrypted properties take no new value either until the
/// rotation, and a tenant whose keys are destroyed in one can be read in neither.
pub fn restore_paged(
    backup: &Path,
    paged_dir: &Path,
    wal_dir: Option<&Path>,
    as_of: Option<u64>,
    security: &Security,
    unproved: Unproved,
) -> Result<PagedRestoreReport, Error> {
    let at_rest = match keys_named(security, Some(paged_dir))? {
        Some(k) => Some(engram_server::paged_backup::keys_from(&k).map_err(|e| not_restored(backup, e))?),
        None => None,
    };
    let clear = unproved.under(security)?;
    engram_server::paged_backup::restore_paged_proved(backup, paged_dir, wal_dir, at_rest, as_of, clear)
        .map(|r| PagedRestoreReport {
            segments: r.segments,
            entries: r.entries,
            last_ts: r.last_ts,
            wal: r.wal,
            authenticated: r.authenticated,
            keys_unasked: r.keys_unasked as u64,
        })
        .map_err(|e| not_restored(backup, e))
}

/// The file format a dataset is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DatasetFormat {
    /// Apache Parquet.
    Parquet,
    /// The Apache Arrow IPC file format.
    Arrow,
}

/// What an export wrote, or an import loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DatasetReport {
    /// Rows written or nodes created.
    pub rows: u64,
    /// The columns, in order: the properties.
    pub columns: Vec<String>,
}

fn server_format(format: DatasetFormat) -> engram_server::dataset::Format {
    match format {
        DatasetFormat::Parquet => engram_server::dataset::Format::Parquet,
        DatasetFormat::Arrow => engram_server::dataset::Format::ArrowIpc,
    }
}

/// Export the nodes of `label` in `data_dir` to the file `out`: the
/// properties named in `properties`, or every property any of them carries.
/// With `as_of`, the graph as it was at that commit timestamp.
///
/// It opens no key ring: a directory encrypted at rest is refused, judged by
/// the key table generated beside it (see
/// [Sealed directories](crate::tools#sealed-directories)); [`export_with`]
/// opens one with the keys a security configuration names.
pub fn export(
    data_dir: &Path,
    out: &Path,
    label: &str,
    properties: Option<&[String]>,
    as_of: Option<u64>,
    format: DatasetFormat,
) -> Result<DatasetReport, Error> {
    engram_server::dataset::export(data_dir, out, label, properties, as_of, server_format(format))
        .map(|r| DatasetReport {
            rows: r.rows,
            columns: r.columns,
        })
        .map_err(failed)
}

/// Load the dataset file `input` into `data_dir` as nodes of `label`, one
/// per row, each column a property. The format is read from the file.
///
/// `plaintext` says the directory is meant to hold its values in the clear:
/// an import into a directory that holds no data yet is refused without it,
/// because a database opened over it later with encryption at rest on
/// would find values it did not seal.
///
/// It opens no key ring: a directory encrypted at rest is refused, judged by
/// the key table generated beside it (see
/// [Sealed directories](crate::tools#sealed-directories)); [`import_with`]
/// seals into one with the keys a security configuration names.
pub fn import(
    data_dir: &Path,
    input: &Path,
    label: &str,
    plaintext: bool,
) -> Result<DatasetReport, Error> {
    engram_server::dataset::import(data_dir, input, label, plaintext)
        .map(|r| DatasetReport {
            rows: r.rows,
            columns: r.columns,
        })
        .map_err(failed)
}

/// The security configuration `security` names, read as a database opening
/// the directory reads it, by the same code: `None` for [`Security::Off`],
/// which names no keys.
fn configured(security: &Security) -> Result<Option<engram_server::config::SecurityConfig>, Error> {
    security.configuration()
}

/// [`export`] for a key holder: the directory judged by the keys the
/// security configuration `security` names — the one a database opens the
/// directory with: its `[keys]`, or the keystore generated beside the
/// directory — and, encrypted at rest, opened with them (see
/// [Sealed directories](crate::tools#sealed-directories)). A configuration
/// that cannot be read or does not parse is refused with
/// [`ErrorCode::InvalidArgument`] before the directory is looked at, as
/// [`Database::open`](crate::Database::open) refuses it.
///
/// The export of a sealed directory is its values in the clear: `out` must be
/// a new file, outside every data directory the keys serve, and is made
/// readable by its owner only; the export is put on the configuration's
/// audit trail before a byte of it is written — one that refuses the record
/// stops it, with nothing written. Its key table is held while it runs, so a
/// database or a server holding these keys refuses it: close it first. A
/// directory in the clear is exported as [`export`] exports it, and with
/// [`Security::Off`] a sealed one is refused as [`export`] refuses it.
pub fn export_with(
    data_dir: &Path,
    out: &Path,
    label: &str,
    properties: Option<&[String]>,
    as_of: Option<u64>,
    format: DatasetFormat,
    security: &Security,
) -> Result<DatasetReport, Error> {
    let format = server_format(format);
    match configured(security)? {
        Some(sec) => engram_server::dataset::export_keyed(data_dir, out, label, properties, as_of, format, &sec),
        None => engram_server::dataset::export_with(data_dir, out, label, properties, as_of, format, None),
    }
    .map(|r| DatasetReport {
        rows: r.rows,
        columns: r.columns,
    })
    .map_err(failed)
}

/// [`import`] for a key holder: the directory judged by the keys the
/// security configuration `security` names, as [`export_with`] judges it,
/// and what is loaded sealed with them where a database opened over the
/// directory with that configuration would seal it (see
/// [Sealed directories](crate::tools#sealed-directories)).
///
/// A directory encrypted at rest takes the nodes sealed under its keys. One
/// that holds no data is encrypted at rest first, as a database's first
/// open of it would encrypt it — its keys generated beside it when the
/// configuration names none — unless `plaintext` accepts it in the clear. One
/// that holds plaintext takes plaintext, as [`import`] loads it. The key
/// table is held while it runs, so a database or a server holding these
/// keys refuses it: close it first. With [`Security::Off`] a sealed
/// directory is refused as [`import`] refuses it.
pub fn import_with(
    data_dir: &Path,
    input: &Path,
    label: &str,
    plaintext: bool,
    security: &Security,
) -> Result<DatasetReport, Error> {
    match configured(security)? {
        Some(sec) => engram_server::dataset::import_keyed(data_dir, input, label, plaintext, &sec),
        None => engram_server::dataset::import_with(data_dir, input, label, plaintext, None),
    }
    .map(|r| DatasetReport {
        rows: r.rows,
        columns: r.columns,
    })
    .map_err(failed)
}

/// Run the audit trail's operator command, as `engram-server audit …` does:
/// `["verify", DIR, …]` or `["quarantine", DIR, …]`. Returns its exit code —
/// 0 when the chain stands under the audit key (or was set aside), 1 when it
/// does not, is missing, or was not, 2 for a usage error (an argument the
/// command does not take among them, refused by name before anything is
/// read, as the command-line tool refuses it), and 3 when verify
/// found it standing against beacons compared without the audit key
/// (`--beacons` alone), which a forger's beacon for a cut chain would pass
/// too: `engram_server::audit::verdict_code` and its constants. An argument
/// the refusal does not repeat, in case it is a secret pasted in the wrong
/// place, is named by its place in `arguments`, the command (`verify`)
/// being the first: `["verify", DIR, "--config", FILE, x]` is told
/// "argument 5". Its report is its standard output, as the command-line
/// tool's is; its diagnostics go through the log sink.
pub fn audit(arguments: &[String]) -> i32 {
    // Places counted from the caller's own arguments, not from where they
    // would stand after `engram-server audit`.
    engram_server::audit::command_at(arguments, 1)
}

/// Run the keystore's ceremony, as `engram-server keystore …` does:
/// `["init", "--config", FILE, …]`. Returns its exit code. A split
/// keystore's shares are written to the directory it is told, never to a
/// log.
pub fn keystore(arguments: &[String]) -> i32 {
    engram_server::keystore::command(arguments)
}

/// The verifier for a local account's password: the argon2id string an
/// `[[auth.local]]` entry of the configuration references. What
/// `engram-server --hash-password` prints.
pub fn hash_password(password: &str) -> Result<String, Error> {
    if password.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "a password cannot be empty",
        ));
    }
    engram_authz::hash_password(
        password,
        &engram_crypto::SystemKeyRng::new(),
        engram_authz::authn::LOCAL_KDF,
    )
    .map_err(|e| {
        Error::new(
            ErrorCode::Internal,
            format!("the password could not be hashed: {e}"),
        )
    })
}
