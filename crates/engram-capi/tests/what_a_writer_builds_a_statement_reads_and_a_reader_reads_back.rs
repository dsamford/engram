//! Parameters built with the writer reach a statement as the values that
//! were written, and come back through the reader as the same values — every
//! kind a parameter can be.
//!
//! # What this guards
//!
//! The writer and the reader are the two ends a C program holds, and the
//! engine is between them. A test of either alone proves it agrees with
//! itself. This one sends each kind of value all the way round: written
//! with `engram_write_*`, passed as a parameter, returned by `RETURN $p`,
//! read with `engram_read_*` — and compared with what was written.
//!
//! It also holds the writer to the two refusals that make it worth having
//! over a hand-rolled encoder: it will not hand out bytes for a container
//! that is still owed values, and it says how many; and a map's key that is
//! not a string is refused where it is written, not by the decoder later.
//!
//! And the reader over a caller's own bytes — `engram_reader_open` — is
//! shown reading what a result handed out, after that result is gone.

#![allow(unsafe_code)]

mod common;

use std::ptr;

use common::*;

/// Call a read that fills one out-parameter.
fn read<T: Copy>(initial: T, call: impl FnOnce(*mut T, *mut u64) -> i32) -> Result<T, Failure> {
    let mut value = initial;
    checked(|e| call(&mut value, e)).map(|()| value)
}

#[test]
fn what_a_writer_builds_a_statement_reads_and_a_reader_reads_back() {
    let db = open_memory();
    let s = session(db).expect("a session");
    let w = Writer::new();

    // One of everything a parameter can be, under the name `p`.
    let vector = [0.25f32, -1.5, 3.0];
    // SAFETY: every pointer below is to a live local or string.
    unsafe {
        w.map(1).string("p").list(15);
        w.null().bool(true).bool(false).int(-9_000_000_000).float(-2.5).string("text, with a \0 in it");
        w.list(2).int(1).list(1).string("nested");
        w.map(2).string("a").int(1).string("b").map(0);
        checked(|e| engram_write_date(w.0, 18_295, e)).expect("a date");
        checked(|e| engram_write_time(w.0, 36_672_000_000_000, 3_600, e)).expect("a time");
        checked(|e| engram_write_local_time(w.0, 1, e)).expect("a local time");
        checked(|e| engram_write_datetime(w.0, 1_577_829_600, 5, 7_200, ptr::null(), 0, e)).expect("a datetime");
        checked(|e| engram_write_local_datetime(w.0, 1_577_872_800, 250_000_000, e)).expect("a local datetime");
        checked(|e| engram_write_duration(w.0, 14, 3, 14_400, 7, e)).expect("a duration");
        checked(|e| engram_write_vector_f32(w.0, vector.as_ptr(), vector.len(), e)).expect("a vector");
    }
    let params = w.bytes().expect("the map is complete");

    let result = run_with(s, "RETURN $p AS p", &params, 0).expect("the parameters are taken");
    assert!(next_row(result).expect("a row"));
    let r = result;
    // SAFETY: every out-pointer is a local of the closure that fills it.
    unsafe {
        assert_eq!(read(0u64, |v, e| engram_read_list(r, v, e)).expect("the list"), 15);
        assert_eq!(kind(r), ENGRAM_KIND_NULL);
        checked(|e| engram_read_null(r, e)).expect("null");
        assert_eq!(read(-1i32, |v, e| engram_read_bool(r, v, e)).expect("true"), 1);
        assert_eq!(read(-1i32, |v, e| engram_read_bool(r, v, e)).expect("false"), 0);
        assert_eq!(read_int(r).expect("an integer"), -9_000_000_000);
        assert_eq!(read(0f64, |v, e| engram_read_float64(r, v, e)).expect("a float"), -2.5);
        assert_eq!(read_string(r).expect("a string"), "text, with a \0 in it");

        assert_eq!(read(0u64, |v, e| engram_read_list(r, v, e)).expect("a list"), 2);
        assert_eq!(read_int(r).expect("its first"), 1);
        assert_eq!(read(0u64, |v, e| engram_read_list(r, v, e)).expect("its second, a list"), 1);
        assert_eq!(read_string(r).expect("the innermost"), "nested");

        assert_eq!(kind(r), ENGRAM_KIND_MAP);
        assert_eq!(read(0u64, |v, e| engram_read_map(r, v, e)).expect("a map"), 2);
        assert_eq!(read_string(r).expect("a key"), "a");
        assert_eq!(read_int(r).expect("its value"), 1);
        assert_eq!(read_string(r).expect("a key"), "b");
        assert_eq!(read(9u64, |v, e| engram_read_map(r, v, e)).expect("an empty map"), 0);

        assert_eq!(kind(r), ENGRAM_KIND_DATE);
        assert_eq!(read(0i64, |v, e| engram_read_date(r, v, e)).expect("a date"), 18_295);
        let (mut nanos, mut offset) = (0i64, 0i32);
        checked(|e| engram_read_time(r, &mut nanos, &mut offset, e)).expect("a time");
        assert_eq!((nanos, offset), (36_672_000_000_000, 3_600));
        assert_eq!(read(0i64, |v, e| engram_read_local_time(r, v, e)).expect("a local time"), 1);

        assert_eq!(kind(r), ENGRAM_KIND_DATETIME);
        let (mut seconds, mut nanoseconds, mut zone, mut zone_len) = (0i64, 0u32, ptr::null(), 9usize);
        checked(|e| engram_read_datetime(r, &mut seconds, &mut nanoseconds, &mut offset, &mut zone, &mut zone_len, e))
            .expect("a datetime");
        assert_eq!((seconds, nanoseconds, offset, zone_len), (1_577_829_600, 5, 7_200, 0));
        assert!(!zone.is_null() && *zone == 0, "no zone is the empty text, which still ends in a NUL");

        checked(|e| engram_read_local_datetime(r, &mut seconds, &mut nanoseconds, e)).expect("a local datetime");
        assert_eq!((seconds, nanoseconds), (1_577_872_800, 250_000_000));

        let (mut months, mut days, mut secs, mut ns) = (0i64, 0i64, 0i64, 0i32);
        checked(|e| engram_read_duration(r, &mut months, &mut days, &mut secs, &mut ns, e)).expect("a duration");
        assert_eq!((months, days, secs, ns), (14, 3, 14_400, 7));

        assert_eq!(kind(r), ENGRAM_KIND_VECTOR);
        let (mut coordinates, mut count) = (ptr::null(), 0usize);
        checked(|e| engram_read_vector_f32(r, &mut coordinates, &mut count, e)).expect("a vector");
        assert_eq!(count, 3);
        assert_eq!(coordinates.align_offset(std::mem::align_of::<f32>()), 0, "the coordinates are aligned for a float");
        assert_eq!(std::slice::from_raw_parts(coordinates.cast::<f32>(), count), vector);
    }
    assert_eq!(kind(r), ENGRAM_KIND_END, "fifteen values were written and fifteen read");
    free_result(result);

    // A zoned datetime: written with its zone, it comes back with its zone.
    w_reset(&w);
    // SAFETY: the zone is a live `&str`, and the out-pointers are locals.
    unsafe {
        w.map(1).string("p");
        let zone = "Europe/Berlin";
        checked(|e| engram_write_datetime(w.0, 1_593_597_600, 0, 0, zone.as_ptr(), zone.len(), e)).expect("zoned");
        let zoned = run_with(s, "RETURN $p AS p", &w.bytes().expect("complete"), 0).expect("a zoned parameter");
        assert!(next_row(zoned).expect("a row"));
        let (mut seconds, mut nanoseconds, mut offset) = (0i64, 9u32, 9i32);
        let (mut at, mut len) = (ptr::null(), 0usize);
        checked(|e| engram_read_datetime(zoned, &mut seconds, &mut nanoseconds, &mut offset, &mut at, &mut len, e))
            .expect("a zoned datetime");
        assert_eq!((seconds, nanoseconds), (1_593_597_600, 0));
        assert_eq!(std::slice::from_raw_parts(at, len + 1), b"Europe/Berlin\0");
        free_result(zoned);

        // Both an offset and a zone: refused, and nothing written.
        w_reset(&w);
        w.map(1).string("p");
        let before = w.bytes().err().map(|e| e.message);
        let refused = checked(|e| engram_write_datetime(w.0, 1, 0, 3_600, zone.as_ptr(), zone.len(), e))
            .expect_err("an offset and a zone");
        assert_eq!(refused.code, code(ErrorCode::InvalidArgument));
        assert_eq!(w.bytes().err().map(|e| e.message), before, "a refused write changed the writer");
    }

    // The writer's refusals.
    w_reset(&w);
    w.list(3).int(1);
    let owed = w.bytes().expect_err("two values are owed");
    assert_eq!(owed.code, code(ErrorCode::InvalidArgument));
    assert!(owed.message.contains("owed 2"), "{}", owed.message);
    w_reset(&w);
    w.map(1);
    // SAFETY: it takes no pointer but the error's.
    let not_a_key = checked(|e| unsafe { engram_write_int64(w.0, 1, e) }).expect_err("a key is a string");
    assert_eq!(not_a_key.code, code(ErrorCode::InvalidArgument));
    assert!(not_a_key.message.contains("engram_write_string"), "{}", not_a_key.message);
    // SAFETY: it takes no pointer but the error's.
    let not_a_bool = checked(|e| unsafe { engram_write_bool(w.0, 2, e) }).expect_err("2 is no boolean");
    assert_eq!(not_a_bool.code, code(ErrorCode::InvalidArgument));
    // SAFETY: the vector is empty, so its pointer may be null.
    let empty = checked(|e| unsafe { engram_write_vector_f32(w.0, ptr::null(), 0, e) }).expect_err("an empty vector");
    assert_eq!(empty.code, code(ErrorCode::InvalidArgument));

    // Parameters that are not one map are refused by the statement.
    w_reset(&w);
    w.list(1).int(1);
    let not_a_map = run_with(s, "RETURN 1", &w.bytes().expect("a list"), 0).expect_err("parameters are a map");
    assert_eq!(not_a_map.code, code(ErrorCode::InvalidArgument));
    let cut_short = run_with(s, "RETURN 1", &[0xA1, 0x81], 0).expect_err("bytes that end early");
    assert_eq!(cut_short.code, code(ErrorCode::InvalidArgument));
    assert!(cut_short.message.contains("Engram Value Encoding 1"), "{}", cut_short.message);

    // A reader over the caller's own bytes: a chunk that was kept, read
    // after the result it came from is gone.
    let result = run(s, "UNWIND range(1, 3) AS i RETURN i, 'row ' + toString(i) AS s").expect("a result");
    let (chunk, count) = fetch(result, 0, 0).expect("a chunk");
    free_result(result);
    assert_eq!(count, 3);
    let mut reader = 0u64;
    // SAFETY: the chunk is a live slice, and `reader` is a local.
    checked(|e| unsafe { engram_reader_open(chunk.as_ptr(), chunk.len(), &mut reader, e) }).expect("a reader");
    drop(chunk);
    // SAFETY: the out-pointers are locals.
    unsafe {
        assert_eq!(read(0u64, |v, e| engram_read_list(reader, v, e)).expect("the rows"), 3);
        for i in 1..=3 {
            assert_eq!(read(0u64, |v, e| engram_read_list(reader, v, e)).expect("a row"), 2);
            assert_eq!(read_int(reader).expect("i"), i);
            assert_eq!(read_string(reader).expect("s"), format!("row {i}"));
        }
        assert_eq!(kind(reader), ENGRAM_KIND_END);
        // A reader is not a result.
        assert_eq!(engram_result_free(reader), code(ErrorCode::InvalidHandle));
        assert_eq!(engram_reader_free(reader), 0);
    }

    drop(w);
    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
    assert_eq!(live_handles(), 0);
}

fn w_reset(w: &Writer) {
    // SAFETY: it takes no pointer but the error's.
    checked(|e| unsafe { engram_writer_reset(w.0, e) }).expect("a reset");
}
