//! A handle that was freed, was never issued, or is zero is answered with
//! `ENGRAM_ERR_INVALID_HANDLE` — and is never the object that now sits where
//! it used to.
//!
//! # What this guards
//!
//! A C program frees a result and reads it again. With a pointer that is a
//! use after free: the read succeeds, on whatever the allocator has since
//! put there. With a handle that is only an index it is the same defect one
//! step removed — the slot has been reused, and the stale handle silently
//! names the NEW object: a program reads another statement's rows and never
//! knows.
//!
//! The handle carries a generation for exactly that case, and a lookup
//! compares all sixty-four bits. So the test does not stop at "the freed
//! handle is refused": it frees a result, makes results until one lands in
//! the SAME slot, and then requires the stale handle to be refused while its
//! slot-mate answers. A table that compared the index alone passes the first
//! half and fails here.

#![allow(unsafe_code)]

mod common;

use std::ptr;

use common::*;

const INDEX: u64 = 0xFFFF_FFFF;

fn refused(status: i32, what: &str) {
    assert_eq!(status, code(ErrorCode::InvalidHandle), "{what}");
}

#[test]
fn a_freed_handle_is_refused_not_dereferenced() {
    let db = open_memory();
    let s = session(db).expect("a session");
    let stale_before = counter(ENGRAM_COUNTER_STALE_HANDLES);

    let freed = run(s, "RETURN 'the first result' AS which").expect("a result");
    free_result(freed);

    // Every way of using it is refused, and says why.
    let e = set_encoding(freed, ENGRAM_ENC_COMPAT).expect_err("freed");
    assert_eq!(e.code, code(ErrorCode::InvalidHandle));
    assert!(e.message.contains("freed"), "{}", e.message);
    assert_eq!(e.category, ENGRAM_CATEGORY_MISUSE);
    assert_eq!(fetch(freed, 0, 0).expect_err("freed").code, code(ErrorCode::InvalidHandle));
    assert_eq!(next_row(freed).expect_err("freed").code, code(ErrorCode::InvalidHandle));
    assert_eq!(read_int(freed).expect_err("freed").code, code(ErrorCode::InvalidHandle));
    // SAFETY: the calls below take handles and pointers to locals only.
    unsafe {
        let mut n = 7usize;
        refused(
            engram_result_column_count(freed, &mut n, ptr::null_mut()),
            "the column count of a freed result",
        );
        assert_eq!(n, 7, "a refused call wrote its out-parameter");
        refused(engram_result_free(freed), "a result freed twice");
    }

    // The slot is reused: make results until one has the freed one's index.
    let mut made = Vec::new();
    let mate = loop {
        let next = run(s, "RETURN 'a later result' AS which").expect("a result");
        if next & INDEX == freed & INDEX {
            break next;
        }
        made.push(next);
        assert!(
            made.len() < 64,
            "the freed slot was never reused: the test cannot reach what it tests"
        );
    };
    assert_ne!(mate, freed, "a reused slot issued the very same handle");

    // The stale handle is still refused, and its slot-mate answers — with
    // its own rows, not the freed result's.
    assert_eq!(
        next_row(freed).expect_err("a stale handle whose slot is live again").code,
        code(ErrorCode::InvalidHandle),
        "a freed handle read the object that reused its slot"
    );
    assert!(next_row(mate).expect("the new result"));
    assert_eq!(read_string(mate).expect("its value"), "a later result");
    free_result(mate);
    made.into_iter().for_each(free_result);

    // Zero, and numbers the library never issued.
    // SAFETY: the calls below take handles and pointers to locals only.
    unsafe {
        let mut out = 0u64;
        refused(engram_session_open(0, &mut out, ptr::null_mut()), "the zero handle");
        refused(engram_session_open(u64::MAX, &mut out, ptr::null_mut()), "all ones");
        refused(
            engram_session_open(db ^ (1 << 40), &mut out, ptr::null_mut()),
            "the database's slot at another generation",
        );
        refused(
            engram_session_open(db + 1_000_000, &mut out, ptr::null_mut()),
            "an index never issued",
        );
        assert_eq!(out, 0, "a refused call wrote its out-parameter");
        refused(engram_error_free(0), "freeing the zero handle");
    }

    // A closed session is a freed handle too.
    assert_eq!(close_session(s), 0);
    assert_eq!(run(s, "RETURN 1").expect_err("closed").code, code(ErrorCode::InvalidHandle));
    refused(close_session(s), "a session closed twice");

    assert!(
        counter(ENGRAM_COUNTER_STALE_HANDLES) >= stale_before + 12,
        "every refusal is counted where a host can read it"
    );
    close(db).expect("the database closes");
    refused(
        // SAFETY: it takes no pointer but the error's, which is null.
        unsafe { engram_database_close(db, 0, ptr::null_mut()) },
        "a database closed twice",
    );
    assert_eq!(live_handles(), 0);
}
