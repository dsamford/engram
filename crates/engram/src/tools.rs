//! The operator's tools that need no running database.
//!
//! Each of these is what a subcommand of the server binary does —
//! `engram-server backup`, `restore`, `export`, `import`, `audit verify`,
//! `keystore init` — as a function, so a program can do it without
//! shelling out and without parsing a line of output.
//!
//! They work on a data directory that NO database has open: each takes the
//! directory's lock where it writes, and is refused while a database holds
//! it.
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
}

impl From<engram_server::backup::Manifest> for BackupReport {
    fn from(m: engram_server::backup::Manifest) -> BackupReport {
        BackupReport {
            entries: m.entries,
            first_seq: m.first_seq,
            last_seq: m.last_seq,
            last_ts: m.last_ts,
            head: m.head,
        }
    }
}

/// Back up the durable database in `data_dir` to the file `out`: a copy of
/// its write-ahead log's complete records, with a manifest beside it, both
/// verified before this returns.
pub fn backup(data_dir: &Path, out: &Path) -> Result<BackupReport, Error> {
    engram_server::backup::backup(data_dir, out)
        .map(BackupReport::from)
        .map_err(failed)
}

/// Check a backup file against its manifest: its hash chain, its record
/// count, its head.
pub fn verify_backup(backup: &Path) -> Result<BackupReport, Error> {
    engram_server::backup::verify_backup(backup)
        .map(BackupReport::from)
        .map_err(failed)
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
}

/// Restore `backup` into the EMPTY directory `data_dir` — every record, or,
/// with `as_of`, every record committed at or before that timestamp. The
/// restored store is opened and checked against the backup before this
/// returns. A directory that already holds data is refused.
pub fn restore(backup: &Path, data_dir: &Path, as_of: Option<u64>) -> Result<RestoreReport, Error> {
    engram_server::backup::restore(backup, data_dir, as_of)
        .map(|r| RestoreReport {
            entries: r.entries,
            last_ts: r.last_ts,
            wal: r.wal,
        })
        .map_err(failed)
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
