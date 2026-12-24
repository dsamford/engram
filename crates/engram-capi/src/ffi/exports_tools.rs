//! The operator's tools that need no running database: backup and restore,
//! dataset export and import, a password's verifier.
//!
//! Each works on a data directory that NO database has open: it takes the
//! directory's lock where it writes, and is refused while a database holds
//! it. Paths are text, like everything else: UTF-8, with a length.
//!
//! What a tool did comes back as a result of one row, read like any other
//! and freed with `engram_result_free`.

use engram::{Error, ErrorCode};

use super::marshal::{Buffer, ErrorOut, Out, truth, with_bytes, with_text};
use super::{EngramError, EngramOptions, EngramResult};
use crate::safe::{guard, tools};

/// Back up the durable database in `data_dir` to the file `out`: a copy of
/// its write-ahead log's complete records, with a manifest beside it, both
/// verified before this returns.
///
/// The result's one row is `entries`, `first_seq`, `last_seq`, `last_ts` —
/// the latest point the backup can be restored to — and `head`, the hash a
/// restore must reproduce.
///
/// # Safety
///
/// `data_dir` and `out` are inputs of their lengths (rule 1). `result_out`
/// is a required out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_backup(
    data_dir: *const u8,
    data_dir_len: usize,
    out: *const u8,
    out_len: usize,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        0,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let result = unsafe { Out::new("result_out", result_out) }?;
            // SAFETY: `data_dir` is readable for `data_dir_len` bytes and
            // `out` for `out_len`, for the whole call, as this function's
            // contract in engram.h requires (rule 1); neither borrow leaves
            // its closure.
            let report = unsafe {
                with_text("data_dir", data_dir, data_dir_len, |data_dir| {
                    with_text("out", out, out_len, |out| tools::backup(data_dir, out))
                })
            }?;
            result.put(report);
            Ok(())
        },
    )
}

/// Check the backup file `backup` against its manifest: its hash chain, its
/// record count, its head. The result is `engram_backup`'s.
///
/// # Safety
///
/// `backup` is an input of `backup_len` bytes (rule 1). `result_out` is a
/// required out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_verify_backup(
    backup: *const u8,
    backup_len: usize,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        0,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let result = unsafe { Out::new("result_out", result_out) }?;
            // SAFETY: `backup` is readable for `backup_len` bytes for the
            // whole call, as this function's contract in engram.h requires
            // (rule 1); the borrow does not leave its closure.
            let report = unsafe { with_text("backup", backup, backup_len, tools::verify_backup) }?;
            result.put(report);
            Ok(())
        },
    )
}

/// Restore the backup file `backup` into the EMPTY directory `data_dir`:
/// every record, or — with `has_as_of` 1 — every record committed at or
/// before the timestamp `as_of`. The restored store is opened and checked
/// against the backup before this returns. A directory that already holds
/// data is refused.
///
/// The result's one row is `entries`, `last_ts` — the point the directory
/// is at — and `wal`, the write-ahead log that was written.
///
/// # Safety
///
/// `backup` and `data_dir` are inputs of their lengths (rule 1).
/// `result_out` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_restore(
    backup: *const u8,
    backup_len: usize,
    data_dir: *const u8,
    data_dir_len: usize,
    has_as_of: i32,
    as_of: u64,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        0,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let result = unsafe { Out::new("result_out", result_out) }?;
            let as_of = truth("has_as_of", has_as_of)?.then_some(as_of);
            // SAFETY: `backup` is readable for `backup_len` bytes and
            // `data_dir` for `data_dir_len`, for the whole call, as this
            // function's contract in engram.h requires (rule 1); neither
            // borrow leaves its closure.
            let report = unsafe {
                with_text("backup", backup, backup_len, |backup| {
                    with_text("data_dir", data_dir, data_dir_len, |data_dir| {
                        tools::restore(backup, data_dir, as_of)
                    })
                })
            }?;
            result.put(report);
            Ok(())
        },
    )
}

/// Export the nodes carrying `label` in `data_dir` to the file `out`, in
/// the format `format` (an `ENGRAM_FORMAT_*`).
///
/// `properties` is one encoded list of strings — the properties to export,
/// each a column — or no bytes at all for every property any of the nodes
/// carries. With `has_as_of` 1, the graph as it was at the commit timestamp
/// `as_of`.
///
/// The result's one row is `rows`, how many were written, and `columns`, a
/// list of their names. This call takes no security configuration and opens
/// no keys: a directory that is encrypted at rest is refused, and
/// `engram_export_with` exports it with the keys the options name. One whose
/// at-rest marker was deleted is refused when the key table generated
/// beside it records it, or when its own files show it was encrypted; a
/// directory whose keys are kept elsewhere, and that holds no data yet, is
/// not told apart.
///
/// # Safety
///
/// `data_dir`, `out`, `label` and `properties` are inputs of their lengths
/// (rule 1). `result_out` is a required out-parameter (rule 2).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_export(
    data_dir: *const u8,
    data_dir_len: usize,
    out: *const u8,
    out_len: usize,
    label: *const u8,
    label_len: usize,
    properties: *const u8,
    properties_len: usize,
    has_as_of: i32,
    as_of: u64,
    format: i32,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        0,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let result = unsafe { Out::new("result_out", result_out) }?;
            let as_of = truth("has_as_of", has_as_of)?.then_some(as_of);
            // SAFETY: `data_dir`, `out`, `label` and `properties` are each
            // readable for their length for the whole call, as this
            // function's contract in engram.h requires (rule 1); no borrow
            // leaves its closure.
            let report = unsafe {
                with_text("data_dir", data_dir, data_dir_len, |data_dir| {
                    with_text("out", out, out_len, |out| {
                        with_text("label", label, label_len, |label| {
                            with_bytes("properties", properties, properties_len, |properties| {
                                tools::export(data_dir, out, label, properties, as_of, format)
                            })
                        })
                    })
                })
            }?;
            result.put(report);
            Ok(())
        },
    )
}

/// Load the dataset file `input` into `data_dir` as nodes carrying `label`,
/// one a row, each column a property. The format is read from the file.
///
/// `plaintext` 1 says the directory is meant to hold its values in the
/// clear: an import into a directory that holds no data yet is refused
/// without it, because a database opened over it later with encryption at
/// rest on would find values it did not seal.
///
/// A directory that is encrypted at rest is refused, judged as
/// `engram_export` judges it: by its marker, by the key table generated
/// beside it, and by its own files; `engram_import_with` loads into it with
/// the keys the options name. A directory whose keys are kept elsewhere, and
/// that holds no data yet, is not told apart: the import writes, and a
/// database opened over the directory later with its configuration refuses
/// it.
///
/// The result's one row is `rows`, how many nodes were created, and
/// `columns`, a list of their names.
///
/// # Safety
///
/// `data_dir`, `input` and `label` are inputs of their lengths (rule 1).
/// `result_out` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_import(
    data_dir: *const u8,
    data_dir_len: usize,
    input: *const u8,
    input_len: usize,
    label: *const u8,
    label_len: usize,
    plaintext: i32,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        0,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let result = unsafe { Out::new("result_out", result_out) }?;
            let plaintext = truth("plaintext", plaintext)?;
            // SAFETY: `data_dir`, `input` and `label` are each readable for
            // their length for the whole call, as this function's contract
            // in engram.h requires (rule 1); no borrow leaves its closure.
            let report = unsafe {
                with_text("data_dir", data_dir, data_dir_len, |data_dir| {
                    with_text("input", input, input_len, |input| {
                        with_text("label", label, label_len, |label| {
                            tools::import(data_dir, input, label, plaintext)
                        })
                    })
                })
            }?;
            result.put(report);
            Ok(())
        },
    )
}

/// `engram_export` for a key holder: the directory judged by the keys the
/// security configuration of `options` names — its `[keys]`, or the
/// keystore generated beside the directory, as a database opened with those
/// options keeps them — and, encrypted at rest, exported with them.
///
/// Of the options, only `security`, `security.file` and `security.toml` are
/// read, and they are judged as `engram_database_open` judges them: a
/// configuration given and not read — `security.file` set and `security`
/// not `file` — is refused (`ENGRAM_ERR_BAD_OPTION_VALUE`) before anything
/// else is looked at, and one that cannot be read or does not parse with
/// `ENGRAM_ERR_INVALID_ARGUMENT`, the code `engram_database_open` refuses it
/// with. The options are read, not consumed. `security` `off` names no keys:
/// a directory encrypted at rest is then refused, as `engram_export`
/// refuses it.
///
/// A directory encrypted at rest is read under its keys, and its values are
/// written in the clear: `out` must be a new file, outside every data
/// directory the keys serve, and is made readable by its owner only; the
/// export is put on the configuration's audit trail before a byte of it
/// is written — one that refuses the record stops it, with nothing written.
/// Its key table is held while it runs: close a database holding these keys
/// first. A property encrypted as a column is not exported: its values open
/// only in a statement of a session holding `DECRYPT`. A directory in the
/// clear is exported as `engram_export` exports it.
///
/// A directory whose at-rest marker was deleted is refused, with its keys or
/// without, when the key table the configuration's `[keys]` names records
/// it encrypted at rest — the table generated beside the directory when it
/// names none — or when its own files show it was. So a directory whose
/// keys are kept elsewhere, and that holds no data yet, is told apart.
///
/// # Safety
///
/// `data_dir`, `out`, `label` and `properties` are inputs of their lengths
/// (rule 1). `result_out` is a required out-parameter (rule 2).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_export_with(
    options: EngramOptions,
    data_dir: *const u8,
    data_dir_len: usize,
    out: *const u8,
    out_len: usize,
    label: *const u8,
    label_len: usize,
    properties: *const u8,
    properties_len: usize,
    has_as_of: i32,
    as_of: u64,
    format: i32,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        // On no object: the options are read before the tool runs and let
        // go, and a panic in the tool is not theirs to be broken by.
        0,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let result = unsafe { Out::new("result_out", result_out) }?;
            let as_of = truth("has_as_of", has_as_of)?.then_some(as_of);
            // SAFETY: `data_dir`, `out`, `label` and `properties` are each
            // readable for their length for the whole call, as this
            // function's contract in engram.h requires (rule 1); no borrow
            // leaves its closure.
            let report = unsafe {
                with_text("data_dir", data_dir, data_dir_len, |data_dir| {
                    with_text("out", out, out_len, |out| {
                        with_text("label", label, label_len, |label| {
                            with_bytes("properties", properties, properties_len, |properties| {
                                tools::export_with(options, data_dir, out, label, properties, as_of, format)
                            })
                        })
                    })
                })
            }?;
            result.put(report);
            Ok(())
        },
    )
}

/// `engram_import` for a key holder: the directory judged by the keys the
/// security configuration of `options` names, as `engram_export_with`
/// judges it, and what is loaded sealed with them where a database opened
/// with those options would seal it.
///
/// Of the options, only `security`, `security.file` and `security.toml` are
/// read, judged as `engram_database_open` judges them, a configuration that
/// cannot be read or does not parse refused with
/// `ENGRAM_ERR_INVALID_ARGUMENT`; the options are read, not consumed. A
/// directory encrypted at rest takes the nodes sealed under
/// its keys. One that holds no data is encrypted at rest first, as a
/// database's first open of it would encrypt it — its keys generated beside
/// it when the configuration names none — unless `plaintext` 1 accepts it
/// in the clear. One that holds plaintext takes plaintext, as
/// `engram_import` loads it. The key table is held while it runs: close a
/// database holding these keys first. `security` `off` names no keys: a
/// directory encrypted at rest is then refused, and nothing is written.
///
/// # Safety
///
/// `data_dir`, `input` and `label` are inputs of their lengths (rule 1).
/// `result_out` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_import_with(
    options: EngramOptions,
    data_dir: *const u8,
    data_dir_len: usize,
    input: *const u8,
    input_len: usize,
    label: *const u8,
    label_len: usize,
    plaintext: i32,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        // On no object: the options are read before the tool runs and let
        // go, and a panic in the tool is not theirs to be broken by.
        0,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let result = unsafe { Out::new("result_out", result_out) }?;
            let plaintext = truth("plaintext", plaintext)?;
            // SAFETY: `data_dir`, `input` and `label` are each readable for
            // their length for the whole call, as this function's contract
            // in engram.h requires (rule 1); no borrow leaves its closure.
            let report = unsafe {
                with_text("data_dir", data_dir, data_dir_len, |data_dir| {
                    with_text("input", input, input_len, |input| {
                        with_text("label", label, label_len, |label| {
                            tools::import_with(options, data_dir, input, label, plaintext)
                        })
                    })
                })
            }?;
            result.put(report);
            Ok(())
        },
    )
}

/// The verifier for a local account's password: the argon2id string an
/// account in the security configuration references.
///
/// It is written into YOUR buffer: `verifier` points to `capacity` bytes.
/// `verifier_len` receives the verifier's length, and — when `capacity` is
/// at least one more than that — `verifier` receives the text and a NUL.
/// When the buffer is too small nothing is written to it, `verifier_len`
/// still receives the length needed, and the status is
/// `ENGRAM_ERR_INVALID_ARGUMENT`: call again with `verifier_len + 1` bytes.
/// 256 bytes is enough for every verifier this library makes today.
///
/// Hashing is deliberately slow, and every call uses a fresh salt: two
/// calls with one password return different verifiers.
///
/// # Safety
///
/// `password` is an input of `password_len` bytes (rule 1). `verifier`
/// must be writable for `capacity` bytes; it may be null only when
/// `capacity` is 0. `verifier_len` is a required out-parameter (rule 2).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_hash_password(
    password: *const u8,
    password_len: usize,
    verifier: *mut u8,
    capacity: usize,
    verifier_len: *mut usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        0,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `verifier_len` is writable, as this function's
            // contract in engram.h requires (rule 2).
            let len_out = unsafe { Out::new("verifier_len", verifier_len) }?;
            // SAFETY: `verifier` is writable for `capacity` bytes, and null
            // only when `capacity` is 0, as this function's contract in
            // engram.h requires.
            let buffer = unsafe { Buffer::new("verifier", verifier, capacity) }?;
            // SAFETY: `password` is readable for `password_len` bytes for
            // the whole call, as this function's contract in engram.h
            // requires (rule 1); the borrow does not leave its closure.
            let hashed = unsafe { with_text("password", password, password_len, tools::hash_password) }?;
            len_out.put(hashed.len());
            if !buffer.put_text(hashed.as_bytes()) {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "the buffer holds {capacity} byte(s) and the verifier needs {}: its {} bytes and a NUL",
                        hashed.len() + 1,
                        hashed.len()
                    ),
                ));
            }
            Ok(())
        },
    )
}
