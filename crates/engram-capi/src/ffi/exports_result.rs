//! Results: what a statement returned.
//!
//! A result holds every row from the moment it is returned — the engine
//! finishes a statement before it answers — so its row count is exact and
//! reading it never waits.
//!
//! Read it ONE of two ways. The first call decides, and the other way is
//! refused from then on with `ENGRAM_ERR_WRONG_MODE`:
//!
//! By chunk: `engram_result_fetch` hands back many rows at once, encoded.
//! One call crosses the boundary for thousands of rows; a binding decodes
//! them in its own language. Build bindings on this.
//!
//! By cursor: `engram_result_next_row` moves to a row and the
//! `engram_read_*` functions take its values one at a time. For a C program
//! that would rather not write a decoder.
//!
//! A result is used by one call at a time, and outlives the session it came
//! from: it is freed with `engram_result_free`, and nothing else frees it.

use super::marshal::{BytesOut, ErrorOut, Out, flag};
use super::{EngramError, EngramResult};
use crate::safe::{guard, results};

/// How many columns the result has.
///
/// # Safety
///
/// `count` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_result_column_count(
    result: EngramResult,
    count: *mut usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        result,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `count` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("count", count) }?;
            out.put(results::column_count(result)?);
            Ok(())
        },
    )
}

/// The name of column `index`, counting from 0.
///
/// `name` receives a pointer to it and `name_len` its length. The text
/// lives until the result is freed. An index past the last column is
/// refused with `ENGRAM_ERR_INVALID_ARGUMENT`.
///
/// # Safety
///
/// `name` and `name_len` are required out-parameters (rule 2). `error_out`
/// may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_result_column_name(
    result: EngramResult,
    index: usize,
    name: *mut *const u8,
    name_len: *mut usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        result,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `name` and `name_len` are writable, as this
            // function's contract in engram.h requires (rule 2).
            let out = unsafe { BytesOut::new("name", name, name_len) }?;
            results::column_name(result, index, |text| out.put(text))
        },
    )
}

/// How many rows the result has, in all: read or not.
///
/// # Safety
///
/// `count` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_result_row_count(
    result: EngramResult,
    count: *mut u64,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        result,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `count` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("count", count) }?;
            out.put(results::row_count(result)?);
            Ok(())
        },
    )
}

/// How many of one thing the statement changed: `which` is an
/// `ENGRAM_CHANGE_*`.
///
/// Counted as Neo4j counts them. A property is counted for each write of it,
/// whatever was there. A statement in a transaction counts its own changes,
/// whether the transaction then commits or not. A report changed nothing, and
/// neither did a statement that only read. A number that names no change is
/// refused with `ENGRAM_ERR_INVALID_ARGUMENT`.
///
/// # Safety
///
/// `value` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_result_change(
    result: EngramResult,
    which: u32,
    value: *mut u64,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        result,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `value` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("value", value) }?;
            out.put(results::change(result, which)?);
            Ok(())
        },
    )
}

/// Choose the encoding the result's rows are read in: `ENGRAM_ENC_FULL`,
/// the default, or `ENGRAM_ENC_COMPAT`.
///
/// Chosen before the first row is read. Once a chunk has been fetched or
/// the cursor moved, it is refused with `ENGRAM_ERR_WRONG_MODE`.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_result_set_encoding(
    result: EngramResult,
    encoding: u32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        result,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || results::set_encoding(result, encoding),
    )
}

/// Fetch the next rows, as one chunk.
///
/// `chunk` receives a pointer to `chunk_len` bytes: one encoded list of
/// rows, each row a list of its column values. `rows` receives how many
/// rows it holds. The chunk is at most `max_rows` rows (0: no limit) and at
/// most `max_bytes` bytes (0: no limit) — except that while a row is left a
/// chunk holds at least one, so a single row larger than `max_bytes` is
/// returned alone rather than never.
///
/// When no row is left, `rows` receives 0 and the chunk is the empty list.
///
/// A row holding a value that cannot be encoded — one nested deeper than
/// `ENGRAM_MAX_DEPTH` — ends the chunk before it. The fetch that would
/// begin with it fails (`ENGRAM_ERR_NOT_SUPPORTED`) and passes over it: the
/// fetch after that begins with the next row, so one unreadable row costs
/// one failed call and not the rest of the result.
///
/// The chunk's memory is asked for as it grows. With none for a further row
/// the chunk ends with the rows it has; with none for even one, the fetch
/// fails (`ENGRAM_ERR_INVALID_ARGUMENT`) and no row is passed over — fetch
/// again with a smaller limit.
///
/// The chunk is in a buffer the result reuses: it lives until the next
/// fetch on this result, or its free. Copy what you keep.
///
/// # Safety
///
/// `chunk`, `chunk_len` and `rows` are required out-parameters (rule 2).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_result_fetch(
    result: EngramResult,
    max_rows: usize,
    max_bytes: usize,
    chunk: *mut *const u8,
    chunk_len: *mut usize,
    rows: *mut usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        result,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `chunk`, `chunk_len` and `rows` are writable, as this
            // function's contract in engram.h requires (rule 2).
            let (chunk_out, rows_out) =
                unsafe { (BytesOut::new("chunk", chunk, chunk_len)?, Out::new("rows", rows)?) };
            results::fetch(result, max_rows, max_bytes, |bytes, count| {
                chunk_out.put(bytes);
                rows_out.put(count);
            })
        },
    )
}

/// Move the cursor to the next row.
///
/// `has_row` receives 1 when there is one, and the `engram_read_*`
/// functions then read its values, in column order, with the result's
/// handle as their reader. It receives 0 when the rows are finished.
///
/// Everything `engram_read_*` handed out for the row before is dead once
/// this is called.
///
/// A row holding a value that cannot be encoded — one nested deeper than
/// `ENGRAM_MAX_DEPTH` — fails this call (`ENGRAM_ERR_NOT_SUPPORTED`) and is
/// passed over: the cursor is then on no row, and the next call moves to
/// the row after it.
///
/// # Safety
///
/// `has_row` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_result_next_row(
    result: EngramResult,
    has_row: *mut i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        result,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `has_row` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("has_row", has_row) }?;
            out.put(flag(results::next_row(result)?));
            Ok(())
        },
    )
}

/// Free a result. Its column names, its chunk and everything read from its
/// rows are dead from here.
///
/// Refused with `ENGRAM_ERR_BUSY`, and the result kept, if a call on it is
/// running on another thread.
///
/// # Safety
///
/// Always safe to call: it takes no pointer. A handle that is not a live
/// result is refused, not used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_result_free(result: EngramResult) -> i32 {
    guard::status(result, || results::free(result))
}
