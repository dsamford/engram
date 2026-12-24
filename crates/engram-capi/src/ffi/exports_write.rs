//! Writing values, one at a time.
//!
//! A writer builds Engram Value Encoding 1 so that a C program can pass a
//! statement its parameters without knowing the encoding: say what comes
//! next, and it appends the bytes.
//!
//! ```text
//! engram_write_map(w, 2, NULL);              a map of two entries
//! engram_write_string(w, "name", 4, NULL);     a key
//! engram_write_string(w, "Ada", 3, NULL);      its value
//! engram_write_string(w, "born", 4, NULL);     a key
//! engram_write_int64(w, 1815, NULL);           its value
//! engram_writer_bytes(w, &params, &len, NULL);
//! ```
//!
//! A list is opened with its length and a map with its entry count, and the
//! writer then expects that many values — for a map, a key and a value each,
//! and a key is a string. There is nothing to close. `engram_writer_bytes`
//! refuses while a list or map is still owed values, and says how many.
//!
//! A writer is used by one call at a time. `engram_writer_reset` empties it
//! for the next statement's parameters, keeping its buffer.

use super::marshal::{BytesOut, ErrorOut, Out, copy_floats, truth, with_text};
use super::{EngramError, EngramWriter};
use crate::safe::{guard, writer};

/// A new, empty writer.
///
/// `writer_out` receives the handle. Free it with `engram_writer_free`.
///
/// # Safety
///
/// `writer_out` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_writer_new(writer_out: *mut EngramWriter, error_out: *mut EngramError) -> i32 {
    guard::call(
        0,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `writer_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let out = unsafe { Out::new("writer_out", writer_out) }?;
            out.put(writer::new()?);
            Ok(())
        },
    )
}

/// Empty the writer: forget everything written, and keep the buffer. Bytes
/// it handed out are dead from here.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_writer_reset(writer: EngramWriter, error_out: *mut EngramError) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            writer::with(writer, |w| {
                w.reset();
                Ok(())
            })
        },
    )
}

/// Free a writer. Bytes it handed out are dead from here.
///
/// # Safety
///
/// Always safe to call: it takes no pointer. A handle that is not a live
/// writer is refused, not used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_writer_free(writer: EngramWriter) -> i32 {
    guard::status(writer, || writer::free(writer))
}

/// What has been written.
///
/// `bytes` receives a pointer to it and `bytes_len` its length. Refused
/// with `ENGRAM_ERR_INVALID_ARGUMENT` while a list or a map is still owed
/// values: what it had so far would not decode.
///
/// The bytes are the writer's own buffer: they live until the next
/// `engram_write_*` call on it, its reset, or its free. A statement run
/// with them has finished with them when `engram_session_run` returns.
///
/// # Safety
///
/// `bytes` and `bytes_len` are required out-parameters (rule 2).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_writer_bytes(
    writer: EngramWriter,
    bytes: *mut *const u8,
    bytes_len: *mut usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `bytes` and `bytes_len` are writable, as this
            // function's contract in engram.h requires (rule 2).
            let out = unsafe { BytesOut::new("bytes", bytes, bytes_len) }?;
            writer::with(writer, |w| {
                out.put(w.bytes()?);
                Ok(())
            })
        },
    )
}

/// Write a null.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_write_null(writer: EngramWriter, error_out: *mut EngramError) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || writer::with(writer, |w| w.null()),
    )
}

/// Write a boolean: `value` is 1 or 0.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_write_bool(writer: EngramWriter, value: i32, error_out: *mut EngramError) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            let value = truth("value", value)?;
            writer::with(writer, |w| w.bool(value))
        },
    )
}

/// Write an integer.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_write_int64(writer: EngramWriter, value: i64, error_out: *mut EngramError) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || writer::with(writer, |w| w.int(value)),
    )
}

/// Write a float.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_write_float64(writer: EngramWriter, value: f64, error_out: *mut EngramError) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || writer::with(writer, |w| w.float(value)),
    )
}

/// Write a string: a value, or a map's key.
///
/// # Safety
///
/// `text` is an input of `text_len` bytes (rule 1). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_write_string(
    writer: EngramWriter,
    text: *const u8,
    text_len: usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `text` is readable for `text_len` bytes for the whole
            // call, as this function's contract in engram.h requires (rule
            // 1); the borrow does not leave its closure, which copies.
            unsafe { with_text("text", text, text_len, |text| writer::with(writer, |w| w.string(text))) }
        },
    )
}

/// Open a list of `count` values. The next `count` writes are its elements.
///
/// A count of more than 2^32 - 1 is refused
/// (`ENGRAM_ERR_INVALID_ARGUMENT`): the encoding sizes a list in 32 bits.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_write_list(writer: EngramWriter, count: usize, error_out: *mut EngramError) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || writer::with(writer, |w| w.list(count)),
    )
}

/// Open a map of `count` entries. The next writes are, `count` times, a key
/// (`engram_write_string`) and its value.
///
/// A count of more than 2^32 - 1 is refused
/// (`ENGRAM_ERR_INVALID_ARGUMENT`): the encoding sizes a map in 32 bits.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_write_map(writer: EngramWriter, count: usize, error_out: *mut EngramError) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || writer::with(writer, |w| w.map(count)),
    )
}

/// Write a date: `days` since 1970-01-01.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_write_date(writer: EngramWriter, days: i64, error_out: *mut EngramError) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || writer::with(writer, |w| w.date(days)),
    )
}

/// Write a time of day with a UTC offset: `nanoseconds` since midnight, and
/// the offset in seconds.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_write_time(
    writer: EngramWriter,
    nanoseconds: i64,
    offset_seconds: i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || writer::with(writer, |w| w.time(nanoseconds, offset_seconds)),
    )
}

/// Write a time of day with no offset: `nanoseconds` since midnight.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_write_local_time(
    writer: EngramWriter,
    nanoseconds: i64,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || writer::with(writer, |w| w.local_time(nanoseconds)),
    )
}

/// Write an instant: `epoch_seconds` since the epoch in UTC and
/// `nanoseconds` within the second, at `offset_seconds` from UTC — or, with
/// a non-empty `zone`, in that named zone.
///
/// A zoned instant is written as the structure a Bolt driver sends, which
/// carries the zone and no offset: with a zone, `offset_seconds` must be 0,
/// and anything else is refused rather than dropped.
///
/// # Safety
///
/// `zone` is an input of `zone_len` bytes (rule 1). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_write_datetime(
    writer: EngramWriter,
    epoch_seconds: i64,
    nanoseconds: u32,
    offset_seconds: i32,
    zone: *const u8,
    zone_len: usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `zone` is readable for `zone_len` bytes for the whole
            // call, as this function's contract in engram.h requires (rule
            // 1); the borrow does not leave its closure, which copies.
            unsafe {
                with_text("zone", zone, zone_len, |zone| {
                    writer::with(writer, |w| w.datetime(epoch_seconds, nanoseconds, offset_seconds, zone))
                })
            }
        },
    )
}

/// Write a date and time with no offset: `epoch_seconds` since the epoch as
/// if UTC, and `nanoseconds` within the second.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_write_local_datetime(
    writer: EngramWriter,
    epoch_seconds: i64,
    nanoseconds: u32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || writer::with(writer, |w| w.local_datetime(epoch_seconds, nanoseconds)),
    )
}

/// Write a duration: its four parts, kept apart.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_write_duration(
    writer: EngramWriter,
    months: i64,
    days: i64,
    seconds: i64,
    nanoseconds: i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || writer::with(writer, |w| w.duration(months, days, seconds, nanoseconds)),
    )
}

/// Write a vector of 32-bit floats: an embedding.
///
/// `coordinates` points to `count` floats in this machine's byte order. A
/// vector has at least one coordinate and every one is finite; anything
/// else is refused.
///
/// # Safety
///
/// `coordinates` must be readable for `count` 32-bit floats for the whole
/// call; it may be null only when `count` is 0, and need not be aligned.
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_write_vector_f32(
    writer: EngramWriter,
    coordinates: *const f32,
    count: usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        writer,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `coordinates` is readable for `count` floats for the
            // whole call, as this function's contract in engram.h requires;
            // they are copied out, unaligned, before anything else happens.
            let floats = unsafe { copy_floats("coordinates", coordinates, count) }?;
            writer::with(writer, |w| w.vector_f32(&floats))
        },
    )
}
