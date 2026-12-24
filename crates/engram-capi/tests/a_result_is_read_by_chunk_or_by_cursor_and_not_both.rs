//! A result is read by chunk or by cursor — the first call decides — and
//! both ways hand out every row exactly once, with every pointer they hand
//! out alive for as long as the header says.
//!
//! # What this guards
//!
//! * **The two ways do not mix.** A chunk is "the next N rows" and a cursor
//!   is "this row, at this value". A result read both ways would have to
//!   say what a fetch means with a row half read; it says
//!   `ENGRAM_ERR_WRONG_MODE` instead, and stays readable the way it was
//!   being read.
//! * **Chunk limits are limits, and never a stall.** A row larger than the
//!   byte limit is still returned — alone — or a result with one large row
//!   could never be read at all.
//! * **A pointer lives as long as the header says.** Text read from a row is
//!   promised until the cursor MOVES, not until the next read: a C program
//!   reads a row's five strings and then uses all five. The test reads many
//!   strings from one row, then checks the first is still intact.
//! * **Reading the wrong kind moves nothing**, and reading past the end is a
//!   code, not garbage.

#![allow(unsafe_code)]

mod common;

use std::ptr;

use common::*;
use engram_cypher::Value;

#[test]
fn a_result_is_read_by_chunk_or_by_cursor_and_not_both() {
    let db = open_memory();
    let s = session(db).expect("a session");
    let statement = "UNWIND range(1, 1000) AS i RETURN i, 'row ' + toString(i) AS s";

    // ── By chunk ────────────────────────────────────────────────────────
    let result = run(s, statement).expect("a result");
    assert_eq!(columns(result), ["i", "s"]);
    assert_eq!(row_count(result), 1000);
    let mut seen = Vec::new();
    let mut chunks = 0;
    loop {
        let (chunk, count) = fetch(result, 128, 0).expect("a chunk");
        if count == 0 {
            assert_eq!(chunk, [0x90], "the end is the empty list");
            break;
        }
        assert!(count <= 128);
        seen.extend(eve1::decode_chunk(&chunk));
        chunks += 1;
    }
    assert_eq!(chunks, 8, "1000 rows in chunks of at most 128");
    let expected: Vec<Vec<Value>> = (1..=1000)
        .map(|i| vec![Value::Int(i), Value::Str(format!("row {i}"))])
        .collect();
    assert_eq!(seen, expected, "every row, once, in order");
    // The end is the end, however often it is asked for.
    assert_eq!(fetch(result, 0, 0).expect("still the end").1, 0);

    // The other way is refused, and the encoding can no longer be chosen.
    let refused = next_row(result).expect_err("this result is being read by chunk");
    assert_eq!(refused.code, code(ErrorCode::WrongMode));
    assert!(refused.message.contains("engram_result_fetch"), "{}", refused.message);
    assert_eq!(read_int(result).expect_err("no row to read").code, code(ErrorCode::WrongMode));
    assert_eq!(
        set_encoding(result, ENGRAM_ENC_COMPAT).expect_err("too late").code,
        code(ErrorCode::WrongMode)
    );
    free_result(result);

    // A byte limit: honoured when a row fits, and never a stall when one
    // does not.
    let result = run(s, statement).expect("a result");
    let (chunk, count) = fetch(result, 0, 200).expect("a chunk");
    assert!(count > 1 && chunk.len() <= 200, "{count} rows in {} bytes", chunk.len());
    let (chunk, count) = fetch(result, 0, 1).expect("a limit smaller than any row");
    assert_eq!(count, 1, "one row is returned alone rather than none");
    assert!(chunk.len() > 1);
    // A chunk's pointer lives until the next fetch: the same buffer is
    // reused.
    let (mut first, mut second, mut len, mut n) = (ptr::null(), ptr::null(), 0usize, 0usize);
    // SAFETY: the out-pointers are locals.
    unsafe {
        assert_eq!(engram_result_fetch(result, 1, 0, &mut first, &mut len, &mut n, ptr::null_mut()), 0);
        let kept = std::slice::from_raw_parts(first, len).to_vec();
        assert_eq!(engram_result_fetch(result, 1, 0, &mut second, &mut len, &mut n, ptr::null_mut()), 0);
        assert_ne!(
            kept,
            std::slice::from_raw_parts(second, len),
            "two fetches handed back the same row"
        );
    }
    free_result(result);

    // An encoding that is none.
    let result = run(s, "RETURN 1").expect("a result");
    assert_eq!(set_encoding(result, 2).expect_err("no such encoding").code, code(ErrorCode::InvalidArgument));
    set_encoding(result, ENGRAM_ENC_COMPAT).expect("chosen before a row is read");
    set_encoding(result, ENGRAM_ENC_FULL).expect("and chosen again: nothing has been read yet");
    free_result(result);

    // ── By cursor ───────────────────────────────────────────────────────
    let result = run(s, statement).expect("a result");
    // Before the cursor is on a row there is nothing to read.
    assert_eq!(kind(result), ENGRAM_KIND_END);
    assert_eq!(read_int(result).expect_err("no row yet").code, code(ErrorCode::EndOfData));
    let mut total = 0i64;
    let mut rows = 0;
    while next_row(result).expect("the cursor moves") {
        assert_eq!(kind(result), ENGRAM_KIND_INT);
        // The wrong kind is refused, and the value is still there.
        let wrong = read_string(result).expect_err("an integer is not a string");
        assert_eq!(wrong.code, code(ErrorCode::WrongKind));
        assert!(wrong.message.contains("an integer"), "{}", wrong.message);
        let i = read_int(result).expect("the integer the refused read left in place");
        assert_eq!(kind(result), ENGRAM_KIND_STRING);
        assert_eq!(read_string(result).expect("the string"), format!("row {i}"));
        // The row is finished: asking is answered, reading is refused.
        assert_eq!(kind(result), ENGRAM_KIND_END);
        assert_eq!(read_int(result).expect_err("past the row's end").code, code(ErrorCode::EndOfData));
        total += i;
        rows += 1;
    }
    assert_eq!((rows, total), (1000, 500_500));
    assert!(!next_row(result).expect("still finished"));
    assert_eq!(fetch(result, 0, 0).expect_err("read by cursor").code, code(ErrorCode::WrongMode));
    free_result(result);

    // Skipping: a row need not be read to be passed over, nor a value.
    let result = run(s, "UNWIND range(1, 3) AS i RETURN [i, [i, {deep: i}]] AS skipped, i * 10 AS wanted").expect("a result");
    let mut wanted = Vec::new();
    while next_row(result).expect("the cursor moves") {
        // SAFETY: it takes no pointer but the error's.
        checked(|e| unsafe { engram_read_skip(result, e) }).expect("a whole nested value is one skip");
        wanted.push(read_int(result).expect("the value after it"));
    }
    assert_eq!(wanted, [10, 20, 30]);
    free_result(result);

    // Text lives until the cursor moves: many strings from one row, and the
    // first is still what it was.
    let result = run(s, "RETURN [x IN range(1, 3000) | 'string number ' + toString(x)] AS many").expect("a result");
    assert!(next_row(result).expect("a row"));
    let mut entries = 0u64;
    // SAFETY: the out-pointers are locals, and each pointer read is one the
    // library handed out and promised until the cursor moves.
    unsafe {
        checked(|e| engram_read_list(result, &mut entries, e)).expect("a list");
        assert_eq!(entries, 3000);
        let mut kept: Vec<(*const u8, usize)> = Vec::new();
        for _ in 0..entries {
            let (mut at, mut len) = (ptr::null(), 0usize);
            checked(|e| engram_read_string(result, &mut at, &mut len, e)).expect("a string");
            kept.push((at, len));
        }
        for (i, (at, len)) in kept.iter().enumerate() {
            let text = std::slice::from_raw_parts(*at, *len + 1);
            assert_eq!(
                &text[..*len],
                format!("string number {}", i + 1).as_bytes(),
                "string {i} did not survive the reads after it"
            );
            assert_eq!(text[*len], 0);
        }
    }
    assert_eq!(kind(result), ENGRAM_KIND_END, "the list was left when its last element was read");
    free_result(result);

    // A result with no rows and one with no columns.
    let empty = run(s, "MATCH (n:Nothing) RETURN n").expect("a result");
    assert_eq!(row_count(empty), 0);
    assert!(!next_row(empty).expect("no rows"));
    free_result(empty);
    let no_columns = run(s, "CREATE (:Made)").expect("a result");
    assert!(columns(no_columns).is_empty());
    assert_eq!(fetch(no_columns, 0, 0).expect("a chunk").1, 0);
    // SAFETY: the out-pointers are locals.
    unsafe {
        let (mut at, mut len) = (ptr::null(), 0usize);
        let refused = checked(|e| engram_result_column_name(no_columns, 0, &mut at, &mut len, e))
            .expect_err("there is no column 0");
        assert_eq!(refused.code, code(ErrorCode::InvalidArgument));
    }
    free_result(no_columns);

    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
    assert_eq!(live_handles(), 0);
}
