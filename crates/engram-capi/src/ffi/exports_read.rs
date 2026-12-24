//! Reading values, one at a time.
//!
//! A reader sits on the next value and each `engram_read_*` call takes one
//! and moves on. Two things are readers: a result that is being read by
//! cursor — after `engram_result_next_row`, its handle reads the row's
//! values in column order — and a reader opened over bytes of your own with
//! `engram_reader_open`.
//!
//! Ask `engram_read_kind` what the next value is, then read it with the
//! function for that kind. A read of the wrong kind is refused with
//! `ENGRAM_ERR_WRONG_KIND` and moves nothing: the value is still there to be
//! read as what it is. Reading past the end is `ENGRAM_ERR_END_OF_DATA`.
//!
//! Containers are ENTERED. `engram_read_list` says how many elements the
//! list has, and the next that-many reads are its elements; after the last,
//! the reader is back in whatever held the list. There is nothing to close.
//! A map is the same, with a key — a string — and then its value, for each
//! entry. A node, a relationship, a path and a peer are entered too; each
//! function says what follows it.
//!
//! Text and vectors a reader hands out are copies it keeps: from a result,
//! until the cursor moves to the next row; from an opened reader, until it
//! is freed. A reader is used by one call at a time.

use super::marshal::{BytesOut, ErrorOut, Out, empty_text, flag, with_bytes};
use super::{EngramError, EngramReader};
use crate::safe::{guard, reader};

/// Open a reader over bytes of your own: values in Engram Value Encoding 1,
/// one after another — a chunk you kept, a value from `engram_read_raw`.
///
/// The bytes are COPIED: yours may be freed as soon as this returns. If
/// there is no memory for the copy the call fails
/// (`ENGRAM_ERR_INVALID_ARGUMENT`) and nothing is opened.
/// `reader_out` receives the handle; free it with `engram_reader_free`.
/// Nothing is decoded until it is read, so malformed bytes are refused by
/// the read that reaches them (`ENGRAM_ERR_INVALID_ARGUMENT`, with the byte
/// offset).
///
/// A read that fails — for a value of another kind, for bytes that are
/// malformed or end early, for text that is not UTF-8 — moves nothing: the
/// reader is where it was before the call, and the same call fails the same
/// way again. `engram_read_skip` steps over a value that cannot be read as
/// what it claims to be, when its bytes are well formed.
///
/// # Safety
///
/// `bytes` is an input of `bytes_len` bytes (rule 1). `reader_out` is a
/// required out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_reader_open(
    bytes: *const u8,
    bytes_len: usize,
    reader_out: *mut EngramReader,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        0,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `reader_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let out = unsafe { Out::new("reader_out", reader_out) }?;
            // SAFETY: `bytes` is readable for `bytes_len` bytes for the
            // whole call, as this function's contract in engram.h requires
            // (rule 1); the borrow does not leave its closure, which copies.
            let opened = unsafe { with_bytes("bytes", bytes, bytes_len, reader::open) }?;
            out.put(opened);
            Ok(())
        },
    )
}

/// Free a reader opened with `engram_reader_open`. Everything it handed out
/// is dead from here. A result is not freed with this.
///
/// # Safety
///
/// Always safe to call: it takes no pointer. A handle that is not a live
/// reader is refused, not used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_reader_free(reader: EngramReader) -> i32 {
    guard::status(reader, || reader::free(reader))
}

/// What the next value is: an `ENGRAM_KIND_*`. Reads nothing.
///
/// `ENGRAM_KIND_END` when the row has no more values, or the reader's bytes
/// no more.
///
/// # Safety
///
/// `kind` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_kind(reader: EngramReader, kind: *mut i32, error_out: *mut EngramError) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `kind` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("kind", kind) }?;
            out.put(reader::with(reader, |r, _| r.kind())?);
            Ok(())
        },
    )
}

/// Step over the next value, whatever it is and however deep.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_skip(reader: EngramReader, error_out: *mut EngramError) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || reader::with(reader, |r, _| r.skip()),
    )
}

/// The next value's own encoded bytes, and step over it.
///
/// For a value no `engram_read_*` function reads — a matrix, a sparse
/// vector — or one to hand on whole: the bytes are one value of Engram Value
/// Encoding 1, and can be given to `engram_reader_open`. They live as long
/// as text read from the same reader does, and have no NUL after them.
///
/// # Safety
///
/// `bytes` and `bytes_len` are required out-parameters (rule 2).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_raw(
    reader: EngramReader,
    bytes: *mut *const u8,
    bytes_len: *mut usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `bytes` and `bytes_len` are writable, as this
            // function's contract in engram.h requires (rule 2).
            let out = unsafe { BytesOut::new("bytes", bytes, bytes_len) }?;
            reader::with(reader, |r, _| {
                out.put(r.raw()?);
                Ok(())
            })
        },
    )
}

/// Read a null.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_null(reader: EngramReader, error_out: *mut EngramError) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || reader::with(reader, |r, _| r.null()),
    )
}

/// Read a boolean: `value` receives 1 or 0.
///
/// # Safety
///
/// `value` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_bool(reader: EngramReader, value: *mut i32, error_out: *mut EngramError) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `value` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("value", value) }?;
            out.put(flag(reader::with(reader, |r, _| r.bool())?));
            Ok(())
        },
    )
}

/// Read an integer.
///
/// # Safety
///
/// `value` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_int64(reader: EngramReader, value: *mut i64, error_out: *mut EngramError) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `value` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("value", value) }?;
            out.put(reader::with(reader, |r, _| r.int())?);
            Ok(())
        },
    )
}

/// Read a float. An integer is not a float: the two are kept apart, as
/// Cypher keeps them, and an integer read with this is
/// `ENGRAM_ERR_WRONG_KIND`.
///
/// # Safety
///
/// `value` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_float64(
    reader: EngramReader,
    value: *mut f64,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `value` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("value", value) }?;
            out.put(reader::with(reader, |r, _| r.float())?);
            Ok(())
        },
    )
}

/// Read a string: a value, or a map's key.
///
/// `text` receives a pointer to it and `text_len` its length in bytes.
///
/// # Safety
///
/// `text` and `text_len` are required out-parameters (rule 2). `error_out`
/// may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_string(
    reader: EngramReader,
    text: *mut *const u8,
    text_len: *mut usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `text` and `text_len` are writable, as this
            // function's contract in engram.h requires (rule 2).
            let out = unsafe { BytesOut::new("text", text, text_len) }?;
            reader::with(reader, |r, scratch| {
                out.put(r.string(scratch)?);
                Ok(())
            })
        },
    )
}

/// Enter a list: `count` receives how many elements it has, and the next
/// `count` reads are they.
///
/// # Safety
///
/// `count` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_list(reader: EngramReader, count: *mut u64, error_out: *mut EngramError) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `count` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("count", count) }?;
            out.put(reader::with(reader, |r, _| r.list())?);
            Ok(())
        },
    )
}

/// Enter a map: `count` receives how many entries it has, and the next
/// reads are, `count` times, a key (`engram_read_string`) and its value.
/// Keys come in ascending byte order.
///
/// # Safety
///
/// `count` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_map(reader: EngramReader, count: *mut u64, error_out: *mut EngramError) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `count` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("count", count) }?;
            out.put(reader::with(reader, |r, _| r.map())?);
            Ok(())
        },
    )
}

/// Enter a node: `id` receives its id in its graph. The next two reads are
/// its labels — a list of strings — and its properties, a map.
///
/// A node is a snapshot: what the statement that returned it saw.
///
/// # Safety
///
/// `id` is a required out-parameter (rule 2). `error_out` may be null (rule
/// 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_node(reader: EngramReader, id: *mut u64, error_out: *mut EngramError) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `id` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("id", id) }?;
            out.put(reader::with(reader, |r, _| r.node())?);
            Ok(())
        },
    )
}

/// Enter a relationship: `id` receives its id, `start` and `end` the ids of
/// the nodes it starts and ends at, and `rel_type` and `rel_type_len` its
/// type. The next read is its properties, a map.
///
/// # Safety
///
/// `id`, `start`, `end`, `rel_type` and `rel_type_len` are required
/// out-parameters (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_relationship(
    reader: EngramReader,
    id: *mut u64,
    start: *mut u64,
    end: *mut u64,
    rel_type: *mut *const u8,
    rel_type_len: *mut usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `id`, `start`, `end`, `rel_type` and `rel_type_len`
            // are writable, as this function's contract in engram.h
            // requires (rule 2).
            let (id_out, start_out, end_out, type_out) = unsafe {
                (
                    Out::new("id", id)?,
                    Out::new("start", start)?,
                    Out::new("end", end)?,
                    BytesOut::new("rel_type", rel_type, rel_type_len)?,
                )
            };
            reader::with(reader, |r, scratch| {
                let (id, start, end, rel_type) = r.relationship(scratch)?;
                id_out.put(id);
                start_out.put(start);
                end_out.put(end);
                type_out.put(rel_type);
                Ok(())
            })
        },
    )
}

/// Enter a path: `count` receives how many nodes and relationships it
/// holds, and the next `count` reads are they — a node, then a relationship
/// and a node for every hop.
///
/// Only the full encoding has paths. In the compatible one a path is a
/// list, `engram_read_kind` says so, and it is read with
/// `engram_read_list`.
///
/// # Safety
///
/// `count` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_path(reader: EngramReader, count: *mut u64, error_out: *mut EngramError) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `count` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("count", count) }?;
            out.put(reader::with(reader, |r, _| r.path())?);
            Ok(())
        },
    )
}

/// Enter a peer — a node or relationship read from another namespace:
/// `realm` and `namespace` receive where it was read from. The next read is
/// the node or relationship itself, whose id is the OTHER graph's.
///
/// Only the full encoding has peers. In the compatible one a peer is its
/// node or relationship.
///
/// # Safety
///
/// `realm` and `namespace` are required out-parameters (rule 2).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_peer(
    reader: EngramReader,
    realm: *mut u32,
    namespace: *mut u32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `realm` and `namespace` are writable, as this
            // function's contract in engram.h requires (rule 2).
            let (realm_out, namespace_out) =
                unsafe { (Out::new("realm", realm)?, Out::new("namespace", namespace)?) };
            let (realm, namespace) = reader::with(reader, |r, _| r.peer())?;
            realm_out.put(realm);
            namespace_out.put(namespace);
            Ok(())
        },
    )
}

/// Read a date: `days` receives the days since 1970-01-01.
///
/// # Safety
///
/// `days` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_date(reader: EngramReader, days: *mut i64, error_out: *mut EngramError) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `days` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("days", days) }?;
            out.put(reader::with(reader, |r, _| r.date())?);
            Ok(())
        },
    )
}

/// Read a time of day with a UTC offset: `nanoseconds` receives the
/// nanoseconds since midnight and `offset_seconds` the offset.
///
/// # Safety
///
/// `nanoseconds` and `offset_seconds` are required out-parameters (rule 2).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_time(
    reader: EngramReader,
    nanoseconds: *mut i64,
    offset_seconds: *mut i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `nanoseconds` and `offset_seconds` are writable, as
            // this function's contract in engram.h requires (rule 2).
            let (nanos_out, offset_out) = unsafe {
                (
                    Out::new("nanoseconds", nanoseconds)?,
                    Out::new("offset_seconds", offset_seconds)?,
                )
            };
            let (nanos, offset) = reader::with(reader, |r, _| r.time())?;
            nanos_out.put(nanos);
            offset_out.put(offset);
            Ok(())
        },
    )
}

/// Read a time of day with no offset: `nanoseconds` receives the
/// nanoseconds since midnight.
///
/// # Safety
///
/// `nanoseconds` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_local_time(
    reader: EngramReader,
    nanoseconds: *mut i64,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `nanoseconds` is writable, as this function's
            // contract in engram.h requires (rule 2).
            let out = unsafe { Out::new("nanoseconds", nanoseconds) }?;
            out.put(reader::with(reader, |r, _| r.local_time())?);
            Ok(())
        },
    )
}

/// Read an instant: `epoch_seconds` receives the seconds since the epoch in
/// UTC, `nanoseconds` the nanoseconds within the second, `offset_seconds`
/// the offset from UTC it is shown at, and `zone` and `zone_len` the named
/// zone it was given in — empty when it has none.
///
/// In the full encoding a zoned instant has both its offset and its zone.
/// In the compatible one it has its zone and `offset_seconds` receives 0:
/// Bolt's zoned structure does not carry the offset.
///
/// # Safety
///
/// `epoch_seconds`, `nanoseconds`, `offset_seconds`, `zone` and `zone_len`
/// are required out-parameters (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_datetime(
    reader: EngramReader,
    epoch_seconds: *mut i64,
    nanoseconds: *mut u32,
    offset_seconds: *mut i32,
    zone: *mut *const u8,
    zone_len: *mut usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `epoch_seconds`, `nanoseconds`, `offset_seconds`,
            // `zone` and `zone_len` are writable, as this function's
            // contract in engram.h requires (rule 2).
            let (seconds_out, nanos_out, offset_out, zone_out) = unsafe {
                (
                    Out::new("epoch_seconds", epoch_seconds)?,
                    Out::new("nanoseconds", nanoseconds)?,
                    Out::new("offset_seconds", offset_seconds)?,
                    BytesOut::new("zone", zone, zone_len)?,
                )
            };
            reader::with(reader, |r, scratch| {
                let instant = r.datetime(scratch)?;
                seconds_out.put(instant.seconds);
                nanos_out.put(instant.nanos);
                offset_out.put(instant.offset);
                zone_out.put(instant.zone.unwrap_or(empty_text()));
                Ok(())
            })
        },
    )
}

/// Read a date and time with no offset: `epoch_seconds` receives the seconds
/// since the epoch as if UTC, and `nanoseconds` the nanoseconds within the
/// second.
///
/// # Safety
///
/// `epoch_seconds` and `nanoseconds` are required out-parameters (rule 2).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_local_datetime(
    reader: EngramReader,
    epoch_seconds: *mut i64,
    nanoseconds: *mut u32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `epoch_seconds` and `nanoseconds` are writable, as
            // this function's contract in engram.h requires (rule 2).
            let (seconds_out, nanos_out) = unsafe {
                (
                    Out::new("epoch_seconds", epoch_seconds)?,
                    Out::new("nanoseconds", nanoseconds)?,
                )
            };
            let (seconds, nanos) = reader::with(reader, |r, _| r.local_datetime())?;
            seconds_out.put(seconds);
            nanos_out.put(nanos);
            Ok(())
        },
    )
}

/// Read a duration. Its four parts are kept apart, as Cypher keeps them — a
/// month is not a number of days.
///
/// # Safety
///
/// `months`, `days`, `seconds` and `nanoseconds` are required
/// out-parameters (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_duration(
    reader: EngramReader,
    months: *mut i64,
    days: *mut i64,
    seconds: *mut i64,
    nanoseconds: *mut i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `months`, `days`, `seconds` and `nanoseconds` are
            // writable, as this function's contract in engram.h requires
            // (rule 2).
            let (months_out, days_out, seconds_out, nanos_out) = unsafe {
                (
                    Out::new("months", months)?,
                    Out::new("days", days)?,
                    Out::new("seconds", seconds)?,
                    Out::new("nanoseconds", nanoseconds)?,
                )
            };
            let (months, days, seconds, nanos) = reader::with(reader, |r, _| r.duration())?;
            months_out.put(months);
            days_out.put(days);
            seconds_out.put(seconds);
            nanos_out.put(nanos);
            Ok(())
        },
    )
}

/// Read a vector as 32-bit floats.
///
/// `coordinates` receives a pointer to `count` floats in this machine's
/// byte order, aligned for a `float`: cast it to `const float *`. They are
/// a copy the reader keeps, and live as long as text read from it does.
///
/// A vector held at another coordinate type is converted. One held wider
/// than a float — 64-bit floats, 64-bit integers — loses what a float
/// cannot hold; its exact coordinates are in its bytes (`engram_read_raw`).
///
/// Only the full encoding has vectors. In the compatible one a vector is a
/// list of numbers.
///
/// # Safety
///
/// `coordinates` and `count` are required out-parameters (rule 2).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_read_vector_f32(
    reader: EngramReader,
    coordinates: *mut *const u8,
    count: *mut usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        reader,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `coordinates` and `count` are writable, as this
            // function's contract in engram.h requires (rule 2).
            let (coordinates_out, count_out) =
                unsafe { (Out::new("coordinates", coordinates)?, Out::new("count", count)?) };
            reader::with(reader, |r, scratch| {
                let floats = r.vector_f32(scratch)?;
                coordinates_out.put(floats.as_ptr().cast::<u8>());
                count_out.put(floats.len());
                Ok(())
            })
        },
    )
}
