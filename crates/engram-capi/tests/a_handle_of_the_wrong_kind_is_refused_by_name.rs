//! A live handle passed where another kind belongs is refused — by name: the
//! error says what the handle is and what the call takes.
//!
//! # What this guards
//!
//! Every handle is a `uint64_t`, so a C compiler cannot tell a session from
//! a result, and a binding's argument order is one transposition away from
//! passing each where the other belongs. A library that trusted the number
//! would run a statement "on" a result. The handle's kind is part of the
//! handle and is checked on every lookup.
//!
//! "By name" matters as much as "refused". `ENGRAM_ERR_INVALID_HANDLE` alone
//! sends a binding's author looking for a use after free that is not there.
//! "This is a result handle, and the call takes a session handle" names the
//! mistake actually made — so the test holds the message to saying both.
//!
//! And a refusal must leave the object it was handed alone: the result that
//! was passed as a session is still a result afterwards, and still readable.

#![allow(unsafe_code)]

mod common;

use std::ptr;

use common::*;

/// A call refused for its handle's kind: both kinds are in the message.
fn by_name(refused: Failure, is: &str, takes: &str) {
    assert_eq!(refused.code, code(ErrorCode::InvalidHandle), "{refused:?}");
    assert!(
        refused.message.contains(&format!("{is} handle")) && refused.message.contains(&format!("{takes} handle")),
        "the refusal names what the handle is ({is}) and what the call takes ({takes}): {}",
        refused.message
    );
}

#[test]
fn a_handle_of_the_wrong_kind_is_refused_by_name() {
    let db = open_memory();
    let s = session(db).expect("a session");
    let result = run(s, "RETURN 7 AS n").expect("a result");
    let writer = Writer::new();
    let options = options(&[]).expect("options");

    // A result where a session belongs, and a session where a result does.
    by_name(run(result, "RETURN 1").expect_err("a result is no session"), "a result", "a session");
    by_name(fetch(s, 0, 0).expect_err("a session is no result"), "a session", "a result");

    // A database where a session belongs: the commonest transposition.
    by_name(run(db, "RETURN 1").expect_err("a database is no session"), "a database", "a session");
    // And a session where a database does.
    by_name(session(s).expect_err("a session is no database"), "a session", "a database");

    // The reader functions take two kinds, and say so.
    let e = read_int(writer.0).expect_err("a writer is no reader");
    assert_eq!(e.code, code(ErrorCode::InvalidHandle));
    assert!(
        e.message.contains("a writer handle") && e.message.contains("a reader or a result handle"),
        "{}",
        e.message
    );

    // Options where a database belongs, and an error's accessor on a
    // session.
    // SAFETY: the calls below take handles and pointers to locals only.
    unsafe {
        let mut health = -1i32;
        by_name(
            checked(|e| engram_database_health(options, &mut health, e)).expect_err("options are no database"),
            "an options",
            "a database",
        );
        assert_eq!(health, -1, "a refused call wrote its out-parameter");
        let mut out = 0i32;
        assert_eq!(engram_error_code(s, &mut out), code(ErrorCode::InvalidHandle));

        // A free of the wrong kind frees nothing.
        assert_eq!(engram_result_free(s), code(ErrorCode::InvalidHandle));
        assert_eq!(engram_session_close(result), code(ErrorCode::InvalidHandle));
        assert_eq!(engram_options_free(db), code(ErrorCode::InvalidHandle));
        assert_eq!(engram_error_free(result), code(ErrorCode::InvalidHandle));
        assert_eq!(engram_database_close(s, 0, ptr::null_mut()), code(ErrorCode::InvalidHandle));
    }

    // Everything that was passed wrongly is what it was, and still works.
    assert!(next_row(result).expect("the result is still a result"));
    assert_eq!(read_int(result).expect("its value"), 7);
    free_result(result);
    assert_eq!(count(s, "RETURN 41 + 1"), 42, "the session is still a session");
    // SAFETY: it takes no pointer.
    assert_eq!(unsafe { engram_options_free(options) }, 0);
    drop(writer);
    assert_eq!(close_session(s), 0);
    close(db).expect("the database is still a database, and closes");
    assert_eq!(live_handles(), 0);
}
