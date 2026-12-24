//! The operator's tools that need no running database: backup and restore,
//! dataset export and import, a password's verifier.
//!
//! Each is the library's function of the same name, called. What they find
//! and what they did comes back as a one-row result, read like any other —
//! the same decision as the database's reports, for the same reason: a new
//! field is a new column, not a new signature.
//!
//! This crate writes no file. The files these tools write are written by the
//! code the server binary's own subcommands run, which is where the
//! file-writer register lists them.

use std::path::Path;

use engram::tools::{self, BackupReport, DatasetFormat, DatasetReport};
use engram::{Error, ErrorCode};
use engram_cypher::Value;

use super::consts;
use super::eve;
use super::options;
use super::results;

fn seq(n: u64) -> Value {
    Value::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

fn optional_seq(n: Option<u64>) -> Value {
    n.map_or(Value::Null, seq)
}

fn backup_result(report: BackupReport) -> Result<u64, Error> {
    results::of_rows(
        &["entries", "first_seq", "last_seq", "last_ts", "head"],
        vec![vec![
            seq(report.entries),
            seq(report.first_seq),
            optional_seq(report.last_seq),
            optional_seq(report.last_ts),
            Value::Str(report.head),
        ]],
    )
}

fn dataset_result(report: DatasetReport) -> Result<u64, Error> {
    let columns = report.columns.into_iter().map(Value::Str).collect::<Vec<_>>();
    results::of_rows(
        &["rows", "columns"],
        vec![vec![seq(report.rows), Value::List(columns.into())]],
    )
}

/// Back up the durable database in `data_dir` to the file `out`.
pub(crate) fn backup(data_dir: &str, out: &str) -> Result<u64, Error> {
    backup_result(tools::backup(Path::new(data_dir), Path::new(out))?)
}

/// Check a backup file against its manifest.
pub(crate) fn verify_backup(backup: &str) -> Result<u64, Error> {
    backup_result(tools::verify_backup(Path::new(backup))?)
}

/// Restore `backup` into the empty directory `data_dir`.
pub(crate) fn restore(backup: &str, data_dir: &str, as_of: Option<u64>) -> Result<u64, Error> {
    let report = tools::restore(Path::new(backup), Path::new(data_dir), as_of)?;
    results::of_rows(
        &["entries", "last_ts", "wal"],
        vec![vec![
            seq(report.entries),
            optional_seq(report.last_ts),
            Value::Str(report.wal.to_string_lossy().into_owned()),
        ]],
    )
}

fn format(number: i32) -> Result<DatasetFormat, Error> {
    match number {
        consts::ENGRAM_FORMAT_PARQUET => Ok(DatasetFormat::Parquet),
        consts::ENGRAM_FORMAT_ARROW => Ok(DatasetFormat::Arrow),
        other => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("{other} is not a dataset format: ENGRAM_FORMAT_PARQUET (0) or ENGRAM_FORMAT_ARROW (1)"),
        )),
    }
}

/// No bytes at all is "every property"; an encoded list — an empty one
/// included — is exactly those.
fn properties(properties: &[u8]) -> Result<Option<Vec<String>>, Error> {
    if properties.is_empty() {
        Ok(None)
    } else {
        Ok(Some(eve::decode_strings("the properties", properties)?))
    }
}

/// Export the nodes of `label` in `data_dir` to the file `out`.
pub(crate) fn export(
    data_dir: &str,
    out: &str,
    label: &str,
    properties: &[u8],
    as_of: Option<u64>,
    format_number: i32,
) -> Result<u64, Error> {
    let format = format(format_number)?;
    let properties = self::properties(properties)?;
    dataset_result(tools::export(
        Path::new(data_dir),
        Path::new(out),
        label,
        properties.as_deref(),
        as_of,
        format,
    )?)
}

/// [`export`], with the directory judged by the keys the security
/// configuration of `options` names, as the server binary's
/// `export --config` judges it.
pub(crate) fn export_with(
    options: u64,
    data_dir: &str,
    out: &str,
    label: &str,
    properties: &[u8],
    as_of: Option<u64>,
    format_number: i32,
) -> Result<u64, Error> {
    // The options first: a configuration that would not be read is refused
    // before anything else is looked at.
    let security = options::security_of(options)?;
    let format = format(format_number)?;
    let properties = self::properties(properties)?;
    dataset_result(tools::export_with(
        Path::new(data_dir),
        Path::new(out),
        label,
        properties.as_deref(),
        as_of,
        format,
        &security,
    )?)
}

/// Load the dataset file `input` into `data_dir` as nodes of `label`.
pub(crate) fn import(data_dir: &str, input: &str, label: &str, plaintext: bool) -> Result<u64, Error> {
    dataset_result(tools::import(Path::new(data_dir), Path::new(input), label, plaintext)?)
}

/// [`import`], with the directory judged by the keys the security
/// configuration of `options` names, as [`export_with`] judges it.
pub(crate) fn import_with(options: u64, data_dir: &str, input: &str, label: &str, plaintext: bool) -> Result<u64, Error> {
    let security = options::security_of(options)?;
    dataset_result(tools::import_with(Path::new(data_dir), Path::new(input), label, plaintext, &security)?)
}

/// The verifier for a local account's password.
pub(crate) fn hash_password(password: &str) -> Result<String, Error> {
    tools::hash_password(password)
}
