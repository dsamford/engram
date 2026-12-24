//! What a caller passes in is bounded — in how deep it nests and in how
//! large the request is — and going past either bound is refused with
//! `ENGRAM_ERR_INVALID_ARGUMENT`, before anything is sent, with the session
//! still usable. A logon on a database that checks no credential is refused
//! too.
//!
//! # What this guards
//!
//! Each of these is a number or a refusal the header states, and a C
//! program plans around what the header states:
//!
//! * **A parameter nests at most 62 levels**, two fewer than
//!   `ENGRAM_MAX_DEPTH`: the request that carries it to the engine takes two
//!   levels of its own, and the engine's decoder is bounded at
//!   `ENGRAM_MAX_DEPTH`. A program that built a value 64 deep with the
//!   writer — which the writer allows, because a writer builds values, not
//!   only parameters — must be told at the call, not by a session that
//!   died.
//! * **A request larger than `max_message_bytes` is not sent.** Sent, it
//!   would be refused by the engine as a protocol violation, which ends the
//!   session; refused here, the session goes on.
//! * **A database that authenticates nobody refuses a logon.** It checks no
//!   credential, so a session it handed back for one would look like a
//!   login that had succeeded — whatever the password.
//!
//! "The session goes on" is checked each time by running a statement on it
//! afterwards.

#![allow(unsafe_code)]

mod common;

use common::*;

/// The most levels a parameter nests, as the header's prose says it.
const MOST_LEVELS: usize = 62;

/// `{p: [[[ … 1 … ]]]}` with `lists` lists around the integer.
fn nested(lists: usize) -> Vec<u8> {
    let w = Writer::new();
    w.map(1).string("p");
    for _ in 0..lists {
        w.list(1);
    }
    w.int(1);
    w.finish()
}

#[test]
fn what_a_caller_passes_in_is_bounded_and_a_refusal_leaves_the_session() {
    // The number in the header is the library's.
    assert_eq!(engram::MAX_PARAM_DEPTH, MOST_LEVELS);
    assert_eq!(MOST_LEVELS + 2, ENGRAM_MAX_DEPTH as usize);
    let header = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("include").join("engram.h"),
    )
    .expect("include/engram.h");
    assert!(
        header.contains(&format!("nests at most {MOST_LEVELS} levels")),
        "the header does not say how deep what is passed in may nest"
    );

    let db = open(&[("workers", "2"), ("max_message_bytes", "65536")]).expect("a database");
    let s = session(db).expect("a session");

    // ── Depth ───────────────────────────────────────────────────────────
    let result = run_with(s, "RETURN $p AS p", &nested(MOST_LEVELS), 0).expect("exactly as deep as is allowed");
    free_result(result);
    let refused = run_with(s, "RETURN $p AS p", &nested(MOST_LEVELS + 1), 0).expect_err("one level deeper");
    assert_eq!(refused.code, code(ErrorCode::InvalidArgument), "{refused:?}");
    assert!(refused.message.contains(&MOST_LEVELS.to_string()), "{}", refused.message);
    assert_eq!(count(s, "RETURN 7"), 7, "a parameter nested too deep cost the session");
    // A map, a temporal value and a vector are each a level, as a list is.
    for (what, innermost) in [
        ("a map", &[0xA1u8, 0x81, b'k', 0x01][..]),
        ("a date", &[0xB1, 0x44, 0x01]),
        ("a vector", &[0xB2, 0x56, 0xCC, 0x01, 0xC6, 0xCC, 0x04, 0, 0, 0, 0]),
    ] {
        let around = |lists: usize| {
            let mut params = vec![0xA1u8, 0x81, b'p'];
            params.extend(std::iter::repeat_n(0x91u8, lists));
            params.extend_from_slice(innermost);
            params
        };
        let result = run_with(s, "RETURN 1", &around(MOST_LEVELS - 1), 0)
            .unwrap_or_else(|e| panic!("{what} inside {} lists is {MOST_LEVELS} levels: {e:?}", MOST_LEVELS - 1));
        free_result(result);
        let refused = run_with(s, "RETURN 1", &around(MOST_LEVELS), 0)
            .expect_err("a level more than is allowed, the innermost counted");
        assert_eq!(refused.code, code(ErrorCode::InvalidArgument), "{what}: {refused:?}");
    }
    assert_eq!(count(s, "RETURN 8"), 8);

    // ── Size ────────────────────────────────────────────────────────────
    let large = Writer::new();
    large.map(1).string("p").string(&"x".repeat(100_000));
    let large = large.finish();
    let refused = run_with(s, "RETURN size($p)", &large, 0).expect_err("larger than max_message_bytes");
    assert_eq!(refused.code, code(ErrorCode::InvalidArgument), "{refused:?}");
    assert!(refused.message.contains("max_message_bytes"), "{}", refused.message);
    assert_eq!(count(s, "RETURN 9"), 9, "a request that was too large cost the session");
    // The same, as the statement's own text.
    let long_statement = format!("RETURN '{}'", "y".repeat(100_000));
    let refused = run(s, &long_statement).expect_err("larger than max_message_bytes");
    assert_eq!(refused.code, code(ErrorCode::InvalidArgument), "{refused:?}");
    // And one that fits is run.
    let fits = Writer::new();
    fits.map(1).string("p").string(&"x".repeat(10_000));
    let result = run_with(s, "RETURN size($p)", &fits.finish(), 0).expect("within the limit");
    assert!(next_row(result).expect("a row"));
    assert_eq!(read_int(result).expect("the size"), 10_000);
    free_result(result);

    // ── A logon, on a database that checks no credential ────────────────
    let mut nobody = 77u64;
    // SAFETY: every text is a live `&str`, and `nobody` is a local.
    let refused = checked(|e| unsafe {
        engram_session_authenticate(db, "basic".as_ptr(), 5, "ada".as_ptr(), 3, "anything".as_ptr(), 8, 0, 0, 0, &mut nobody, e)
    })
    .expect_err("this database authenticates nobody");
    assert_eq!(refused.code, code(ErrorCode::NotOffered), "{refused:?}");
    assert_eq!(nobody, 77, "a refused logon wrote its out-parameter");

    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
    assert_eq!(live_handles(), 0);
}
