//! Every function that hands out a handle is matched by one that frees it,
//! and a program that calls both ends with no handle live.
//!
//! # What this guards
//!
//! A handle is memory the library keeps for the caller. One that has no
//! free — or whose free does not really free — is a leak that no tool in
//! the caller's language can see: the memory is on the far side of the
//! boundary. A binding's author needs a number to check, and
//! `engram_library_live_handles` is it.
//!
//! So this walks every way a handle is made — options, a database, sessions
//! of each kind, results from statements, from reports and from the typed
//! operations, a reader, a writer, a server, and errors — and holds the
//! count to rising by exactly one at each and falling by exactly one at
//! each free. One test in its binary, so the count is this test's alone.
//!
//! Errors are the easy one to get wrong, in both directions. A failure
//! reported to a caller who passed no `error_out` must make NO handle —
//! nobody would free it. And one who did pass it must get exactly one.

#![allow(unsafe_code)]

mod common;

use std::ptr;

use common::*;

/// Run `make`, which must add exactly one live handle, and return it.
fn one_more(what: &str, make: impl FnOnce() -> u64) -> u64 {
    let before = live_handles();
    let handle = make();
    assert_ne!(handle, 0, "{what}: zero is never a handle");
    assert_eq!(live_handles(), before + 1, "{what} is one handle");
    handle
}

/// Run `free`, which must remove exactly one live handle.
fn one_fewer(what: &str, free: impl FnOnce() -> i32) {
    let before = live_handles();
    assert_eq!(free(), 0, "{what}");
    assert_eq!(live_handles(), before - 1, "{what} frees one handle");
}

#[test]
fn every_handle_given_is_freed_and_the_table_ends_empty() {
    assert_eq!(live_handles(), 0, "a library that has done nothing holds nothing");
    let issued_before = counter(ENGRAM_COUNTER_HANDLES_ISSUED);

    // SAFETY: throughout, every pointer is to a local or to a live string,
    // or is null where the header allows it, and every handle is one a
    // call above returned.
    unsafe {
        let options = one_more("options", || {
            let mut h = 0u64;
            assert_eq!(engram_options_new(&mut h, ptr::null_mut()), 0);
            h
        });
        assert_eq!(engram_options_set(options, "workers".as_ptr(), 7, "2".as_ptr(), 1, ptr::null_mut()), 0);
        // The server below serves TLS, as production's does: the test
        // authority's `[tls]`, with authentication off, as `security.toml`.
        // Under a configuration only the graphs it declares are served, so
        // it declares `(1, 2)`, which a session is opened on below.
        let tls = format!(
            "{}\n[[namespace]]\nrealm = 1\nnamespace = 2\n",
            engram_test_tls::pki().unauthenticated_config()
        );
        for (key, value) in [("security", "toml"), ("security.toml", tls.as_str())] {
            assert_eq!(
                engram_options_set(options, key.as_ptr(), key.len(), value.as_ptr(), value.len(), ptr::null_mut()),
                0,
                "{key}"
            );
        }
        assert_eq!(live_handles(), 1, "setting an option makes nothing");

        let db = one_more("a database", || {
            let mut h = 0u64;
            assert_eq!(engram_database_open(options, &mut h, ptr::null_mut()), 0);
            h
        });
        let session = one_more("a session", || {
            let mut h = 0u64;
            assert_eq!(engram_session_open(db, &mut h, ptr::null_mut()), 0);
            h
        });
        let on_graph = one_more("a session on a graph", || {
            let mut h = 0u64;
            assert_eq!(engram_session_open_on(db, 1, 2, &mut h, ptr::null_mut()), 0);
            h
        });

        let run = |text: &str| {
            let mut h = 0u64;
            assert_eq!(
                engram_session_run(session, text.as_ptr(), text.len(), ptr::null(), 0, 0, &mut h, ptr::null_mut()),
                0
            );
            h
        };
        let statement = one_more("a statement's result", || run("CREATE (n:Thing {v: 1}) RETURN n"));
        let report = one_more("a report", || {
            let mut h = 0u64;
            assert_eq!(engram_database_report(db, "store".as_ptr(), 5, &mut h, ptr::null_mut()), 0);
            h
        });
        let node = one_more("a typed operation's result", || {
            let mut h = 0u64;
            assert_eq!(engram_graph_node_get(session, 1, &mut h, ptr::null_mut()), 0);
            h
        });
        let missing = one_more("a typed operation's empty result", || {
            let mut h = 0u64;
            assert_eq!(engram_graph_node_get(session, 999, &mut h, ptr::null_mut()), 0);
            h
        });

        let writer = one_more("a writer", || {
            let mut h = 0u64;
            assert_eq!(engram_writer_new(&mut h, ptr::null_mut()), 0);
            h
        });
        assert_eq!(engram_write_int64(writer, 7, ptr::null_mut()), 0);
        let (mut at, mut len) = (ptr::null(), 0usize);
        assert_eq!(engram_writer_bytes(writer, &mut at, &mut len, ptr::null_mut()), 0);
        let reader = one_more("a reader", || {
            let mut h = 0u64;
            assert_eq!(engram_reader_open(at, len, &mut h, ptr::null_mut()), 0);
            h
        });
        let server = one_more("a server", || {
            let mut h = 0u64;
            let address = "127.0.0.1:0";
            assert_eq!(
                engram_database_serve(
                    db,
                    address.as_ptr(),
                    address.len(),
                    ENGRAM_SERVE_ALLOW_UNAUTHENTICATED,
                    &mut h,
                    ptr::null_mut()
                ),
                0
            );
            h
        });

        // A failure with nowhere to put its error makes no handle.
        let before = live_handles();
        let mut nothing = 0u64;
        let bad = "MATCH (n RETURN n";
        assert_eq!(
            engram_session_run(session, bad.as_ptr(), bad.len(), ptr::null(), 0, 0, &mut nothing, ptr::null_mut()),
            code(ErrorCode::Syntax)
        );
        assert_eq!(live_handles(), before, "an error nobody asked for was made, and nobody will free it");
        assert_eq!(nothing, 0, "a failed statement handed back a result");

        // One that has somewhere makes exactly one, and it is freed.
        let error = one_more("an error", || {
            let mut e = 0u64;
            assert_eq!(
                engram_session_run(session, bad.as_ptr(), bad.len(), ptr::null(), 0, 0, &mut nothing, &mut e),
                code(ErrorCode::Syntax)
            );
            e
        });
        // Reading an error makes nothing.
        let (mut number, mut text, mut text_len) = (0i32, ptr::null(), 0usize);
        assert_eq!(engram_error_code(error, &mut number), 0);
        assert_eq!(engram_error_message(error, &mut text, &mut text_len), 0);
        assert_eq!(live_handles(), before + 1);

        // A call that succeeds sets its error to zero and makes none.
        let mut cleared = u64::MAX;
        let mut health = -1i32;
        assert_eq!(engram_database_health(db, &mut health, &mut cleared), 0);
        assert_eq!(cleared, 0);
        assert_eq!(live_handles(), before + 1);

        assert_eq!(live_handles(), 12, "everything made above, and nothing else");
        assert_eq!(
            counter(ENGRAM_COUNTER_HANDLES_ISSUED) - issued_before,
            12,
            "the count of handles issued is the count of handles made"
        );

        // And each is freed by the function its kind names.
        one_fewer("the error", || engram_error_free(error));
        one_fewer("the reader", || engram_reader_free(reader));
        one_fewer("the writer", || engram_writer_free(writer));
        one_fewer("the statement's result", || engram_result_free(statement));
        one_fewer("the report", || engram_result_free(report));
        one_fewer("the typed operation's result", || engram_result_free(node));
        one_fewer("the empty result", || engram_result_free(missing));
        one_fewer("the session", || engram_session_close(session));
        one_fewer("the session on a graph", || engram_session_close(on_graph));
        one_fewer("the server", || engram_server_free(server));
        one_fewer("the options", || engram_options_free(options));
        one_fewer("the database", || engram_database_close(db, 5_000, ptr::null_mut()));
    }
    assert_eq!(live_handles(), 0, "the table ends empty");
}
