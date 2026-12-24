//! A read that fails — for any reason — leaves the reader exactly where it
//! was: the same call fails the same way again, and never succeeds with a
//! wrong value.
//!
//! # What this guards
//!
//! A reader over a caller's bytes is reading untrusted input, and its reads
//! can fail in ways that have nothing to do with asking for the wrong kind:
//! the bytes end inside a value, a string is not UTF-8, a structure's field
//! is not what the structure says. Each of those is discovered AFTER some
//! bytes have been taken.
//!
//! A reader that stayed where the failure found it would answer the next
//! call from the middle of the value it refused. Over the two bytes `C9 05`
//! — a 16-bit integer with one of its two bytes — the first
//! `engram_read_int64` fails, and a second, starting after the marker, reads
//! `05`: status OK, value 5. A binding that retries, or that reads a kind
//! and then reads again, is handed a number that was never in the data.
//!
//! So every failed read is checked here to fail TWICE, identically, and to
//! leave the value after the bad one readable as itself.

#![allow(unsafe_code)]

mod common;

use common::*;

fn open_reader(bytes: &[u8]) -> u64 {
    let mut reader = 0u64;
    // SAFETY: the bytes are a live slice, and `reader` is a local.
    checked(|e| unsafe { engram_reader_open(bytes.as_ptr(), bytes.len(), &mut reader, e) }).expect("a reader");
    reader
}

fn skip(reader: u64) -> Result<(), Failure> {
    // SAFETY: it takes no pointer but the error's.
    checked(|e| unsafe { engram_read_skip(reader, e) })
}

fn free(reader: u64) {
    // SAFETY: it takes no pointer.
    assert_eq!(unsafe { engram_reader_free(reader) }, 0);
}

#[test]
fn a_read_that_fails_leaves_the_reader_where_it_was() {
    // The bytes end inside a value.
    let reader = open_reader(&[0xC9, 0x05]);
    for attempt in 0..3 {
        let refused = read_int(reader).expect_err("a 16-bit integer with one byte of its two");
        assert_eq!(refused.code, code(ErrorCode::InvalidArgument), "attempt {attempt}: {refused:?}");
        assert!(refused.message.contains("end in the middle"), "attempt {attempt}: {}", refused.message);
    }
    free(reader);

    // Text that is not UTF-8, then an integer.
    let reader = open_reader(&[0x82, 0xFF, 0xFE, 0x07]);
    for _ in 0..2 {
        assert_eq!(read_string(reader).expect_err("not UTF-8").code, code(ErrorCode::InvalidUtf8));
        assert_eq!(kind(reader), ENGRAM_KIND_STRING, "the refused string is still the next value");
    }
    skip(reader).expect("it can be stepped over: its bytes are well formed");
    assert_eq!(read_int(reader).expect("the value after it"), 7);
    assert_eq!(kind(reader), ENGRAM_KIND_END);
    free(reader);

    // A list of two: a time whose offset is no 32-bit number, then 9. The
    // time's fields were read — and the list had counted it — before the
    // offset was found wanting.
    let mut bytes = vec![0x92u8, 0xB2, 0x54, 0x01, 0xCB];
    bytes.extend_from_slice(&(1i64 << 32).to_be_bytes());
    bytes.push(0x09);
    let reader = open_reader(&bytes);
    let mut count = 0u64;
    // SAFETY: the out-parameters below are locals.
    unsafe {
        checked(|e| engram_read_list(reader, &mut count, e)).expect("the list");
        assert_eq!(count, 2);
        for _ in 0..2 {
            let (mut nanos, mut offset) = (-1i64, -1i32);
            let refused = checked(|e| engram_read_time(reader, &mut nanos, &mut offset, e))
                .expect_err("an offset of 2^32 seconds");
            assert_eq!(refused.code, code(ErrorCode::InvalidArgument), "{refused:?}");
            assert_eq!((nanos, offset), (-1, -1), "a refused read wrote its out-parameters");
            assert_eq!(kind(reader), ENGRAM_KIND_TIME, "the refused time is still the next value");
        }
    }
    skip(reader).expect("stepped over");
    assert_eq!(read_int(reader).expect("the list's second element, and not its first's leftovers"), 9);
    assert_eq!(kind(reader), ENGRAM_KIND_END);
    free(reader);

    // A node whose id is a string: refused in its first field.
    let reader = open_reader(&[0x91, 0xB4, 0x4E, 0x81, b'x', 0x90, 0xA0, 0x80, 0x2A]);
    // SAFETY: the out-parameters below are locals.
    unsafe {
        checked(|e| engram_read_list(reader, &mut count, e)).expect("the list");
        for _ in 0..2 {
            let mut id = 0u64;
            let refused = checked(|e| engram_read_node(reader, &mut id, e)).expect_err("a node's id is an integer");
            assert_eq!(refused.code, code(ErrorCode::InvalidArgument), "{refused:?}");
            assert_eq!(kind(reader), ENGRAM_KIND_NODE);
        }
    }
    skip(reader).expect("stepped over whole");
    // The list is finished, and the value after it is the next.
    assert_eq!(read_int(reader).expect("the value after the list"), 42);
    free(reader);

    // The same holds for a result's row: a read of the wrong kind, and then
    // the right one.
    let db = open_memory();
    let s = session(db).expect("a session");
    let result = run(s, "RETURN 'text' AS t, 5 AS n").expect("a result");
    assert!(next_row(result).expect("a row"));
    for _ in 0..2 {
        assert_eq!(read_int(result).expect_err("a string").code, code(ErrorCode::WrongKind));
    }
    assert_eq!(read_string(result).expect("still there"), "text");
    assert_eq!(read_int(result).expect("and the next"), 5);
    free_result(result);
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");

    assert_eq!(live_handles(), 0);
}
