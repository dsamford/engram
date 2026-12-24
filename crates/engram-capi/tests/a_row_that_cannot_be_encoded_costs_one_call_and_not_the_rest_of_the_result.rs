//! A row holding a value that cannot be encoded fails the one call that
//! reaches it, and is passed over: the rows after it are still read.
//!
//! # What this guards
//!
//! The engine will build a value nested as deep as a statement asks; the
//! encoding takes `ENGRAM_MAX_DEPTH` levels and refuses more. So a result
//! can hold a row that cannot be handed out. What must not follow from that
//! is losing the rows AFTER it: a result that stays on the row it cannot
//! encode fails every later fetch, and every later `next_row`, on the same
//! row for ever — the caller is told the same error until it gives up, and
//! the rows behind it are unreachable though they are perfectly good.
//!
//! So the failure belongs to the row, once. This runs a statement whose
//! third row of five is too deep, and reads it both ways.

#![allow(unsafe_code)]

mod common;

use common::*;
use engram_cypher::Value;

/// Five rows; the third's second column is nested a hundred lists deep.
const STATEMENT: &str = "UNWIND range(1, 5) AS i \
     RETURN i, CASE i WHEN 3 THEN reduce(acc = [], x IN range(1, 100) | [acc]) ELSE null END AS v";

#[test]
fn a_row_that_cannot_be_encoded_costs_one_call_and_not_the_rest_of_the_result() {
    let db = open_memory();
    let s = session(db).expect("a session");

    // ── By chunk ────────────────────────────────────────────────────────
    let result = run(s, STATEMENT).expect("the statement runs: the engine holds the deep value");
    assert_eq!(row_count(result), 5);
    let first_column = |chunk: &[u8]| -> Vec<Value> { eve1::decode_chunk(chunk).into_iter().map(|row| row[0].clone()).collect() };

    // The chunk ends before the row it cannot hold.
    let (chunk, rows) = fetch(result, 0, 0).expect("the rows before it");
    assert_eq!((rows, first_column(&chunk)), (2, vec![Value::Int(1), Value::Int(2)]));
    // The fetch that begins with it fails, and says why.
    let refused = fetch(result, 0, 0).expect_err("the third row cannot be encoded");
    assert_eq!(refused.code, code(ErrorCode::NotSupported), "{refused:?}");
    assert!(refused.message.contains("ENGRAM_MAX_DEPTH"), "{}", refused.message);
    // Once: the next fetch is the rows after it.
    let (chunk, rows) = fetch(result, 0, 0).expect("the fetch after the one that failed");
    assert_eq!(
        (rows, first_column(&chunk)),
        (2, vec![Value::Int(4), Value::Int(5)]),
        "the result stayed on the row it could not encode"
    );
    assert_eq!(fetch(result, 0, 0).expect("the end").1, 0);
    free_result(result);

    // ── By cursor ───────────────────────────────────────────────────────
    let result = run(s, STATEMENT).expect("a result");
    let mut read = Vec::new();
    let mut failures = 0;
    loop {
        match next_row(result) {
            Ok(true) => read.push(read_int(result).expect("the row's first column")),
            Ok(false) => break,
            Err(e) => {
                assert_eq!(e.code, code(ErrorCode::NotSupported), "{e:?}");
                failures += 1;
                assert!(failures < 3, "next_row fails on the same row for ever");
                // The cursor is on no row.
                assert_eq!(kind(result), ENGRAM_KIND_END);
            }
        }
    }
    assert_eq!((read, failures), (vec![1, 2, 4, 5], 1));
    free_result(result);

    // In the compatible encoding too.
    let result = run(s, STATEMENT).expect("a result");
    set_encoding(result, ENGRAM_ENC_COMPAT).expect("chosen first");
    let mut rows_read = 0;
    let mut failures = 0;
    for _ in 0..10 {
        match fetch(result, 1, 0) {
            Ok((_, 0)) => break,
            Ok((_, n)) => rows_read += n,
            Err(e) => {
                assert_eq!(e.code, code(ErrorCode::NotSupported), "{e:?}");
                failures += 1;
            }
        }
    }
    assert_eq!((rows_read, failures), (4, 1));
    free_result(result);

    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
    assert_eq!(live_handles(), 0);
}
