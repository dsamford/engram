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

/// A result of one row: each column's name, and what stands in it. A new column
/// goes at the end, since a program may read them by their places.
fn one_row<const N: usize>(row: [(&'static str, Value); N]) -> Result<u64, Error> {
    let columns = row.each_ref().map(|(name, _)| *name);
    results::of_rows(&columns, vec![row.into_iter().map(|(_, value)| value).collect()])
}

fn backup_row(report: BackupReport) -> [(&'static str, Value); 8] {
    [
        ("entries", seq(report.entries)),
        ("first_seq", seq(report.first_seq)),
        ("last_seq", optional_seq(report.last_seq)),
        ("last_ts", optional_seq(report.last_ts)),
        ("head", Value::Str(report.head)),
        ("sealed", Value::Bool(report.sealed)),
        ("authenticated", Value::Bool(report.authenticated)),
        ("keys_unasked", seq(report.keys_unasked)),
    ]
}

pub(super) fn backup_result(report: BackupReport) -> Result<u64, Error> {
    one_row(backup_row(report))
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

/// [`backup`], under the keys the security configuration of `options` names.
pub(crate) fn backup_with(options: u64, data_dir: &str, out: &str) -> Result<u64, Error> {
    let security = options::security_of(options)?;
    backup_result(tools::backup_with(Path::new(data_dir), Path::new(out), &security)?)
}

/// [`verify_backup`], under the keys the security configuration of `options`
/// names.
pub(crate) fn verify_backup_with(options: u64, backup: &str) -> Result<u64, Error> {
    let security = options::security_of(options)?;
    backup_result(tools::verify_backup_with(Path::new(backup), &security)?)
}

fn restore_row(report: tools::RestoreReport) -> [(&'static str, Value); 5] {
    [
        ("entries", seq(report.entries)),
        ("last_ts", optional_seq(report.last_ts)),
        ("wal", Value::Str(report.wal.to_string_lossy().into_owned())),
        ("authenticated", Value::Bool(report.authenticated)),
        ("keys_unasked", seq(report.keys_unasked)),
    ]
}

fn paged_restore_row(report: tools::PagedRestoreReport) -> [(&'static str, Value); 6] {
    [
        ("segments", seq(report.segments as u64)),
        ("entries", seq(report.entries)),
        ("last_ts", optional_seq(report.last_ts)),
        ("wal", Value::Str(report.wal.to_string_lossy().into_owned())),
        ("authenticated", Value::Bool(report.authenticated)),
        ("keys_unasked", seq(report.keys_unasked)),
    ]
}

fn restore_result(report: tools::RestoreReport) -> Result<u64, Error> {
    one_row(restore_row(report))
}

fn unproved(accepted: bool) -> tools::Unproved {
    if accepted { tools::Unproved::Accepted } else { tools::Unproved::Refused }
}

/// Restore `backup` into the empty directory `data_dir`.
pub(crate) fn restore(backup: &str, data_dir: &str, as_of: Option<u64>) -> Result<u64, Error> {
    restore_result(tools::restore(Path::new(backup), Path::new(data_dir), as_of)?)
}

/// [`restore`], under the keys the security configuration of `options` names.
pub(crate) fn restore_with(
    options: u64,
    backup: &str,
    data_dir: &str,
    as_of: Option<u64>,
    accepted: bool,
) -> Result<u64, Error> {
    let security = options::security_of(options)?;
    restore_result(tools::restore_with(
        Path::new(backup),
        Path::new(data_dir),
        as_of,
        &security,
        unproved(accepted),
    )?)
}

/// Restore a paged database's backup into the new directory `paged_dir`, by the
/// keys the security configuration of `options` names. An empty `wal_dir` is
/// none.
pub(crate) fn restore_paged(
    options: u64,
    backup: &str,
    paged_dir: &str,
    wal_dir: &str,
    as_of: Option<u64>,
    accepted: bool,
) -> Result<u64, Error> {
    let security = options::security_of(options)?;
    let wal_dir = (!wal_dir.is_empty()).then(|| Path::new(wal_dir));
    let (backup, paged_dir) = (Path::new(backup), Path::new(paged_dir));
    let report = tools::restore_paged(backup, paged_dir, wal_dir, as_of, &security, unproved(accepted))?;
    one_row(paged_restore_row(report))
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

#[cfg(test)]
mod tests {
    use engram::{Database, Options, Security};

    use super::*;

    /// What the last column of `row` is called and holds.
    fn last<const N: usize>(row: [(&'static str, Value); N]) -> Option<(&'static str, Value)> {
        row.into_iter().next_back()
    }

    /// How many keys could not be asked is in the row of a backup and of both
    /// restores: a program that reads `authenticated` alone would take a backup
    /// for proved to its last value.
    #[test]
    fn keys_nobody_could_ask_are_counted_in_each_row() {
        let root = std::env::temp_dir().join(format!("engram-capi-keys-unasked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let at = |name: &str| root.join(name);
        std::fs::create_dir_all(&root).expect("a directory");
        let options = Options::durable(at("data")).workers(2);
        Database::open(options).expect("a database opens").close().expect("closed");
        let mut taken = tools::backup(&at("data"), &at("log.backup")).expect("backed up");
        let mut restored = tools::restore(&at("log.backup"), &at("restored"), None).expect("restored");
        let options = Options::paged(at("paged"), 16 << 20).workers(2).set("backup_reserve_mb", "0").expect("a setting");
        let db = Database::open(options).expect("a paged database opens");
        db.backup(at("paged.backup")).expect("backed up");
        db.close().expect("closed");
        let mut paged = tools::restore_paged(
            &at("paged.backup"),
            &at("paged.restored"),
            None,
            None,
            &Security::Off,
            tools::Unproved::Refused,
        )
        .expect("restored");
        let _ = std::fs::remove_dir_all(&root);

        // As where a key manager did not answer for three.
        (taken.keys_unasked, restored.keys_unasked, paged.keys_unasked) = (3, 3, 3);
        let three = Some(("keys_unasked", Value::Int(3)));
        assert_eq!(last(backup_row(taken)), three, "a backup's row does not say what could not be asked");
        assert_eq!(last(restore_row(restored)), three, "a restore's row does not say what could not be asked");
        assert_eq!(last(paged_restore_row(paged)), three, "a paged restore's row does not say what could not be asked");
    }
}
