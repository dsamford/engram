//! Text that is not UTF-8 is refused with `ENGRAM_ERR_INVALID_UTF8`, a
//! pointer that is null where one is needed with `ENGRAM_ERR_NULL_POINTER` —
//! and in both cases NOTHING is done.
//!
//! # What this guards
//!
//! The library's strings are Rust's, and a Rust string that is not UTF-8 is
//! undefined behaviour to make. Bytes from C are whatever the caller had,
//! so every string is checked where it crosses — and refused, never
//! "repaired": replacing the bad bytes would run a statement the caller did
//! not write, and store a property the caller did not send.
//!
//! "Nothing is done" is the half that is easy to get wrong. An out-pointer
//! that is checked AFTER the statement ran leaves a statement that ran and a
//! result with nowhere to go. So each refusal here is followed by a look at
//! the database: the write the refused call carried is not there.
//!
//! The reader is checked too, because its bytes are the caller's: a string
//! in a buffer handed to `engram_reader_open` is untrusted input.

#![allow(unsafe_code)]

mod common;

use std::ptr;

use common::*;

/// `MATCH`-able text with one byte that begins no UTF-8 character.
fn not_utf8(prefix: &str) -> Vec<u8> {
    let mut bytes = prefix.as_bytes().to_vec();
    bytes.push(0xFF);
    bytes.extend_from_slice(b"'})");
    bytes
}

#[test]
fn text_that_is_not_utf8_is_refused() {
    let db = open_memory();
    let s = session(db).expect("a session");

    // A statement: refused, with where, and not run.
    let statement = not_utf8("CREATE (:Marker {v: '");
    let mut result = 0u64;
    // SAFETY: the statement is a live slice, and the out-pointers are locals.
    let e = checked(|e| unsafe {
        engram_session_run(s, statement.as_ptr(), statement.len(), ptr::null(), 0, 0, &mut result, e)
    })
    .expect_err("a statement that is not UTF-8");
    assert_eq!(e.code, code(ErrorCode::InvalidUtf8));
    assert_eq!(e.category, ENGRAM_CATEGORY_MISUSE);
    assert!(
        e.message.contains("statement") && e.message.contains("byte 21"),
        "the refusal names the argument and the byte: {}",
        e.message
    );
    assert_eq!(result, 0, "a refused call wrote its out-parameter");
    assert_eq!(count(s, "MATCH (m:Marker) RETURN count(m)"), 0, "the statement ran anyway");

    // An option's key and its value.
    let options = options(&[]).expect("options");
    let bad = [b'w', 0xC3, 0x28];
    // SAFETY: the key and the value are live slices.
    unsafe {
        assert_eq!(
            checked(|e| engram_options_set(options, bad.as_ptr(), bad.len(), b"2".as_ptr(), 1, e))
                .expect_err("a key that is not UTF-8")
                .code,
            code(ErrorCode::InvalidUtf8)
        );
        assert_eq!(
            checked(|e| engram_options_set(options, b"workers".as_ptr(), 7, bad.as_ptr(), bad.len(), e))
                .expect_err("a value that is not UTF-8")
                .code,
            code(ErrorCode::InvalidUtf8)
        );
        assert_eq!(engram_options_free(options), 0);
    }

    // A string written to a writer: refused, and nothing written.
    let writer = Writer::new();
    // SAFETY: `bad` is a live slice.
    let e = checked(|e| unsafe { engram_write_string(writer.0, bad.as_ptr(), bad.len(), e) })
        .expect_err("a string that is not UTF-8");
    assert_eq!(e.code, code(ErrorCode::InvalidUtf8));
    assert_eq!(writer.bytes().expect("still empty"), b"");

    // A string in bytes handed to a reader: refused by the read that
    // reaches it, with its offset.
    let encoded = [0x92, 0x01, 0x82, 0xC3, 0x28];
    let mut reader = 0u64;
    // SAFETY: `encoded` is a live slice, and `reader` is a local.
    checked(|e| unsafe { engram_reader_open(encoded.as_ptr(), encoded.len(), &mut reader, e) }).expect("a reader");
    let mut entries = 0u64;
    // SAFETY: `entries` is a local.
    checked(|e| unsafe { engram_read_list(reader, &mut entries, e) }).expect("a list");
    assert_eq!(read_int(reader).expect("the integer before it"), 1);
    let e = read_string(reader).expect_err("a string that is not UTF-8");
    assert_eq!(e.code, code(ErrorCode::InvalidUtf8));
    assert!(e.message.contains("byte 2"), "{}", e.message);
    // SAFETY: it takes no pointer.
    assert_eq!(unsafe { engram_reader_free(reader) }, 0);

    // A null pointer with a length: refused. With no length it is the empty
    // text, which is allowed.
    // SAFETY: the pointers are null or to locals, as each call's contract
    // allows — which is the point of the test.
    unsafe {
        let mut result = 0u64;
        let e = checked(|e| engram_session_run(s, ptr::null(), 5, ptr::null(), 0, 0, &mut result, e))
            .expect_err("a null statement of five bytes");
        assert_eq!(e.code, code(ErrorCode::NullPointer));
        assert!(e.message.contains("statement"), "{}", e.message);

        let empty = checked(|e| engram_session_run(s, ptr::null(), 0, ptr::null(), 0, 0, &mut result, e));
        assert_ne!(
            empty.expect_err("an empty statement is a statement, and does not parse").code,
            code(ErrorCode::NullPointer),
            "a null pointer with no length is the empty text"
        );

        // A null out-pointer: refused BEFORE the statement runs.
        let create = "CREATE (:Marker)";
        let e = checked(|e| {
            engram_session_run(s, create.as_ptr(), create.len(), ptr::null(), 0, 0, ptr::null_mut(), e)
        })
        .expect_err("nowhere to put the result");
        assert_eq!(e.code, code(ErrorCode::NullPointer));
        assert!(e.message.contains("result_out"), "{}", e.message);
    }
    assert_eq!(
        count(s, "MATCH (m:Marker) RETURN count(m)"),
        0,
        "a statement ran whose result had nowhere to go"
    );

    drop(writer);
    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
    assert_eq!(live_handles(), 0);
}
