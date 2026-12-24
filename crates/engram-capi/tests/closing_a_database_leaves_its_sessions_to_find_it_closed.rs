//! Closing a database with sessions and results still open: the close
//! succeeds, the sessions find their database closed, the results stay
//! readable, and every handle is still the caller's to free.
//!
//! # What this guards
//!
//! A C program's handles outlive each other in whatever order the program
//! frees them, and a garbage-collected host frees them in NO order. So
//! "close the database while a session is open" is not misuse to be refused:
//! it is the ordinary case, and the library has to say what it means.
//!
//! The answers that would be wrong are all tempting. Closing the sessions
//! for the caller frees handles the caller still holds — the next call on
//! one is a use after free that the library itself caused. Refusing the
//! close until every session is closed makes shutdown depend on the garbage
//! collector. Waiting for them is a hang.
//!
//! So: the database closes; a session's next call is answered with a code
//! that says the database is closed; the session is still closed by its own
//! function; a result, which is in memory, is still readable; and the
//! directory is unlocked — it can be opened again while those old handles
//! are still alive.
//!
//! The listener open at the close serves TLS, as production's does: the
//! database is opened with the test authority's `[tls]`
//! (`crates/engram-test-tls`), given as `security.toml`.

#![allow(unsafe_code)]

mod common;

use std::ptr;
use std::time::Duration;

use common::*;
use engram_cypher::Value;
use engram_test_tls::nothing_listens_at;

#[test]
fn closing_a_database_leaves_its_sessions_to_find_it_closed() {
    let root = scratch_dir("closing");
    // A directory inside the scratch one: under a configuration the audit
    // trail and the generated keys are kept beside the data directory, and
    // the scratch directory is what is removed at the end.
    let data = root.join("data");
    let path = data.to_str().expect("a UTF-8 path");
    let mut durable = vec![("storage", "durable"), ("path", path), ("workers", "2")];
    durable.extend(over_tls());

    let db = open(&durable).expect("a durable database");
    let idle = session(db).expect("a session");
    let in_transaction = session(db).expect("another");
    exec(idle, "CREATE (:Kept {n: 1})").expect("a write that is acknowledged");
    // SAFETY: the bookmark is empty, and the error pointer is `checked`'s.
    checked(|e| unsafe { engram_session_begin(in_transaction, 0, ptr::null(), 0, e) }).expect("a transaction");
    exec(in_transaction, "CREATE (:Unpublished)").expect("a write that is never committed");
    let result = run(idle, "MATCH (k:Kept) RETURN k.n AS n").expect("a result");
    let (server, address) = serve(db, ENGRAM_SERVE_ALLOW_UNAUTHENTICATED).expect("a listener");

    // The close: it succeeds, with two sessions, a transaction, a result
    // and a listener still open.
    close(db).expect("a database closes with sessions open");

    // The database's handle is ended.
    assert_eq!(session(db).expect_err("closed").code, code(ErrorCode::InvalidHandle));
    // SAFETY: the calls take handles, pointers to locals, and null where
    // the header allows it.
    unsafe {
        let mut health = -1i32;
        assert_eq!(
            engram_database_health(db, &mut health, ptr::null_mut()),
            code(ErrorCode::InvalidHandle)
        );
        assert_eq!(engram_database_close(db, 0, ptr::null_mut()), code(ErrorCode::InvalidHandle));
    }

    // Its sessions find it closed — by a code that says so — and stay
    // closed-but-live until the caller closes them.
    for session in [idle, in_transaction] {
        let refused = run(session, "RETURN 1").expect_err("the database is closed");
        assert!(
            refused.code == code(ErrorCode::Closed) || refused.code == code(ErrorCode::SessionClosed),
            "a session of a closed database says so: {refused:?}"
        );
        assert_eq!(refused.category, ENGRAM_CATEGORY_MISUSE);
        // And says the same thing again: it is not a one-off.
        assert_eq!(run(session, "RETURN 1").expect_err("still closed").code, refused.code);
    }

    // The result is in memory: it is read as if nothing had happened.
    assert_eq!(rows(result), vec![vec![Value::Int(1)]]);

    // The listener stopped with its database; its handle is still a handle.
    // SAFETY: the calls take a handle and pointers to locals.
    unsafe {
        let mut accepting = -1i32;
        checked(|e| engram_server_accepting(server, &mut accepting, e)).expect("a server handle");
        assert_eq!(accepting, 0, "closing the database stops its listeners");
        let socket: std::net::SocketAddr = address.parse().expect("an address");
        assert!(nothing_listens_at(socket, Duration::from_millis(500)), "nothing listens there any more");
    }

    // The directory is free again WHILE the old sessions are still open: the
    // close unlocked it, and did not wait for the caller to tidy up.
    let again = open(&durable).expect("the directory is unlocked by the close");
    let s = session(again).expect("a session");
    assert_eq!(count(s, "MATCH (k:Kept) RETURN count(k)"), 1, "what was acknowledged is there");
    assert_eq!(
        count(s, "MATCH (u:Unpublished) RETURN count(u)"),
        0,
        "a transaction that was open at the close published nothing"
    );
    assert_eq!(close_session(s), 0);
    close(again).expect("it closes again");

    // Every handle that was the caller's still is, and is freed by its own
    // function.
    assert_eq!(live_handles(), 3, "two sessions and a server");
    assert_eq!(close_session(idle), 0);
    assert_eq!(close_session(in_transaction), 0);
    // SAFETY: it takes no pointer.
    assert_eq!(unsafe { engram_server_free(server) }, 0);
    assert_eq!(live_handles(), 0);
    let _ = std::fs::remove_dir_all(&root);
}
