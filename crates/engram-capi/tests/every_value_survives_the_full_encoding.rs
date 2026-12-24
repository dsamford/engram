//! Every kind of value a statement can return crosses the C ABI in the full
//! encoding and comes out as the value the library returned in Rust —
//! decoded by a decoder that shares no code with the encoder.
//!
//! # What this guards
//!
//! An encoding loses things quietly. Bolt's does, by design: a path arrives
//! as a list, a peer without its realm, a zoned instant without its offset,
//! a vector's coordinate type flattened to floats. `ENGRAM_ENC_FULL` exists
//! to lose nothing, and "nothing" is a claim about every variant of the
//! engine's value type — including the ones nobody returns in a quick test.
//!
//! So the same statements are run twice: through the library, in Rust, and
//! through the C ABI. What the C side hands back is decoded by the test's
//! own decoder — written from the encoding's documentation, not from its
//! encoder — and compared with `==` to the engine's own values. Both ways of
//! reading are checked: by chunk, and by cursor through `engram_read_raw`.
//!
//! The variants are counted. A value kind added to the engine and not
//! covered here fails the test by name, rather than passing untested.
//!
//! A peer — a node read from another namespace — exists only on a database
//! with security on, where one principal is granted another namespace: it
//! has a test of its own, beside this one.

#![allow(unsafe_code)]

mod common;

use std::collections::BTreeSet;

use common::*;
use engram::{Database, Options};
use engram_cypher::Value;

/// Statements the engine refuses, each for a different reason.
const REFUSED: &[&str] = &[
    "MATCH (n RETURN n",
    "RETURN 1 / 0",
    "RETURN $nobody_gave_this",
    "RETURN no_such_function(1)",
    "CALL no.such.procedure()",
];

/// A result's rows, read by cursor: each value's own bytes, from
/// `engram_read_raw`, decoded.
fn rows_by_cursor(result: u64) -> Vec<Vec<Value>> {
    let width = columns(result).len();
    let mut all = Vec::new();
    while next_row(result).expect("the cursor moves") {
        let mut row = Vec::with_capacity(width);
        for _ in 0..width {
            let mut error = 0u64;
            // SAFETY: the out-pointers are `bytes_of`'s locals and `error`.
            let raw = bytes_of(|at, len| unsafe { engram_read_raw(result, at, len, &mut error) })
                .unwrap_or_else(|status| panic!("a value could not be read: {:?}", take_error(status, error)));
            row.push(eve1::decode(&raw));
        }
        assert_eq!(kind(result), ENGRAM_KIND_END, "the row has no more values than its columns");
        all.push(row);
    }
    free_result(result);
    all
}

#[test]
fn every_value_survives_the_full_encoding() {
    // The same statements on two databases: one through the library, one
    // through the C ABI. Ids are assigned in order, so the two agree.
    let rust = Database::open(Options::in_memory().workers(2)).expect("a database");
    let mut rust_session = rust.session().expect("a session");
    let db = open_memory();
    let s = session(db).expect("a session");
    for statement in VALUE_SETUP {
        rust_session.run(statement, ()).expect("set up, in Rust");
        exec(s, statement).expect("set up, through C");
    }

    let mut seen = BTreeSet::new();
    let mut compared = 0usize;
    for statement in VALUE_STATEMENTS {
        let expected = rust_session
            .run(statement, ())
            .unwrap_or_else(|e| panic!("`{statement}` in Rust: {e}"))
            .into_result_set();
        let expected_rows: Vec<Vec<Value>> = expected.engine_rows().to_vec();
        for row in &expected_rows {
            row.iter().for_each(|v| kinds_in(v, &mut seen));
        }

        let result = run(s, statement).unwrap_or_else(|e| panic!("`{statement}` through C: {e:?}"));
        assert_eq!(columns(result), expected.columns(), "`{statement}`");
        assert_eq!(row_count(result), expected.len() as u64, "`{statement}`");
        let by_chunk = rows(result);
        assert!(
            same(&by_chunk, &expected_rows),
            "`{statement}` by chunk:\n  through C: {by_chunk:?}\n  in Rust:   {expected_rows:?}"
        );

        let by_cursor = rows_by_cursor(run(s, statement).expect("again"));
        assert!(
            same(&by_cursor, &expected_rows),
            "`{statement}` by cursor:\n  through C: {by_cursor:?}\n  in Rust:   {expected_rows:?}"
        );
        compared += expected_rows.iter().map(Vec::len).sum::<usize>();
    }

    // A statement that is refused is refused the same way: the code, the
    // message and the status a driver would have been sent.
    for statement in REFUSED {
        let refused = rust_session.run(statement, ()).map(|_| ()).expect_err("refused, in Rust");
        let through_c = run(s, statement).expect_err("refused, through C");
        assert_eq!(through_c.code, i32::from(refused.code().number()), "`{statement}`");
        assert_eq!(through_c.message, refused.message(), "`{statement}`");
        assert_eq!(through_c.neo4j, refused.status().unwrap_or(""), "`{statement}`");
        assert_eq!(through_c.retryable, refused.is_retryable(), "`{statement}`");
    }

    // Every kind there is, but the one that needs security on.
    let all = [
        "null", "bool", "int", "float", "string", "list", "path", "vector", "matrix", "sparse", "map", "node", "date",
        "time", "local time", "datetime", "zoned datetime", "local datetime", "duration", "relationship",
    ];
    let missing: Vec<&str> = all.iter().copied().filter(|k| !seen.contains(k)).collect();
    assert!(missing.is_empty(), "no statement returned a {missing:?}: the test claims more than it compared");
    assert!(compared > 2500, "only {compared} values were compared");

    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
    rust.close().expect("the Rust database closes");
    assert_eq!(live_handles(), 0);
}
