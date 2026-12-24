//! A temporal a C program writes as a parameter is held to the bounds the
//! wire holds one to (ledger L-2271).
//!
//! The writer writes what it is given: a C program can write a date past
//! any year, or a zone id that names no zone. The bytes are a statement's
//! parameters, which the engine reads with the decoder a connection's
//! bytes go through, so such a value is refused where the statement is
//! run, with the code and the message a driver gets, and the session goes
//! on. A zoned instant reads at its zone's wall clock.

#![allow(unsafe_code)]

mod common;

use std::ptr;

use common::*;

fn w_reset(w: &Writer) {
    // SAFETY: it takes no pointer but the error's.
    checked(|e| unsafe { engram_writer_reset(w.0, e) }).expect("a reset");
}

/// What writes one temporal: the writer's handle and the error's pointer in,
/// the call's status out.
type Write = dyn Fn(u64, *mut u64) -> i32;

/// One temporal written under the name `p`, by `write`.
fn parameter(w: &Writer, write: &Write) -> Vec<u8> {
    w_reset(w);
    w.map(1).string("p");
    checked(|e| write(w.0, e)).expect("the writer writes what it is given");
    w.bytes().expect("the map is complete")
}

#[test]
fn a_temporal_written_out_of_its_bounds_is_refused_and_the_session_goes_on() {
    let db = open_memory();
    let s = session(db).expect("a session");
    let w = Writer::new();
    let nowhere = "Nowhere/City";
    // SAFETY (every closure): the zone is null or a live `&str`, and the
    // error's pointer is `checked`'s.
    let cases: Vec<(&str, Box<Write>, &str)> = vec![
        ("a date past its years", Box::new(|w, e| unsafe { engram_write_date(w, i64::MAX, e) }), "days"),
        ("a time of two days", Box::new(|w, e| unsafe { engram_write_local_time(w, 172_800_000_000_000, e) }), "nanoseconds"),
        ("a time at an offset of 100 hours", Box::new(|w, e| unsafe { engram_write_time(w, 0, 360_000, e) }), "tz_offset_seconds"),
        (
            "a billion nanoseconds of a second",
            Box::new(|w, e| unsafe { engram_write_datetime(w, 0, 1_000_000_000, 0, ptr::null(), 0, e) }),
            "nanoseconds",
        ),
        (
            "a zone that is none",
            Box::new(move |w, e| unsafe { engram_write_datetime(w, 0, 0, 0, nowhere.as_ptr(), nowhere.len(), e) }),
            "tz_id",
        ),
        ("an instant past its years", Box::new(|w, e| unsafe { engram_write_local_datetime(w, i64::MAX, 0, e) }), "seconds"),
        (
            "a duration of too many days",
            Box::new(|w, e| unsafe { engram_write_duration(w, 0, 106_751_991_167_301, 0, 0, e) }),
            "days",
        ),
    ];
    for (what, write, field) in &cases {
        let params = parameter(&w, write.as_ref());
        let refused = run_with(s, "RETURN $p AS p", &params, 0).expect_err(what);
        assert_eq!(refused.neo4j, "Neo.ClientError.Statement.ArgumentError", "{what}: {refused:?}");
        assert!(refused.message.contains(&format!("`{field}`")), "{what}: {}", refused.message);
        assert!(!refused.retryable, "{what}: a refused value is not one to send again");
        // The session goes on.
        let result = run_with(s, "RETURN 1 AS n", &[], 0).unwrap_or_else(|e| panic!("after {what}: {e:?}"));
        assert!(next_row(result).expect("a row"), "after {what}");
        free_result(result);
    }

    // A zoned instant, its id in lower case: it comes back with the
    // table's spelling of its zone, and the instant it was written with.
    let paris = "europe/paris";
    // SAFETY: the zone is a live `&str`.
    let params = parameter(&w, &|w, e| unsafe { engram_write_datetime(w, 1_767_258_000, 0, 0, paris.as_ptr(), paris.len(), e) });
    let zoned = run_with(s, "RETURN $p AS p", &params, 0).expect("a zoned parameter");
    assert!(next_row(zoned).expect("a row"));
    let (mut seconds, mut nanoseconds, mut offset) = (0i64, 9u32, 9i32);
    let (mut at, mut len) = (ptr::null(), 0usize);
    // SAFETY: the out-pointers are locals; `at` is read for `len` bytes
    // while the result lives.
    unsafe {
        checked(|e| engram_read_datetime(zoned, &mut seconds, &mut nanoseconds, &mut offset, &mut at, &mut len, e))
            .expect("a zoned datetime");
        assert_eq!((seconds, nanoseconds), (1_767_258_000, 0));
        assert_eq!(std::slice::from_raw_parts(at, len), b"Europe/Paris");
    }
    free_result(zoned);

    drop(cases);
    drop(w);
    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
    assert_eq!(live_handles(), 0);
}
