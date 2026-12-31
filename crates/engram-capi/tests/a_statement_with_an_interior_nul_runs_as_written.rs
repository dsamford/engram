//! Text is a pointer and a LENGTH: a NUL inside it is a character, and the
//! text does not end there — going in, or coming out.
//!
//! # What this guards
//!
//! The C habit is a NUL-terminated string, and an interface built on it
//! cannot carry a NUL: `"ab\0cd"` is `"ab"`. For a database that is not a
//! cosmetic limit. A statement cut at its first NUL is a DIFFERENT statement
//! — `MATCH (n) DETACH DELETE n\0 WHERE n.owner = $me` deletes everything —
//! and a property value cut at one is silently not the value that was
//! stored. So this interface takes lengths, and the test holds it to them
//! in every direction a string travels: in a statement, in a parameter's
//! value, in a property stored and read back, by chunk and by cursor.
//!
//! What comes OUT also has a NUL after its last byte, for `%s` — and that
//! one is not counted in the length. The test checks both: the length says
//! where the text ends, and the byte after it is the terminator.

#![allow(unsafe_code)]

mod common;

use common::*;
use engram_cypher::Value;

#[test]
fn a_statement_with_an_interior_nul_runs_as_written() {
    let db = open_memory();
    let s = session(db).expect("a session");

    // In the statement's own text: inside a string literal, where it is
    // data. Everything after the NUL is still the statement.
    let statement = "RETURN 'ab\0cd' AS text, size('ab\0cd') AS length, 7 AS after";
    assert_eq!(statement.matches('\0').count(), 2, "the statement holds its NULs");
    assert_eq!(
        query(s, statement),
        vec![vec![Value::Str("ab\0cd".into()), Value::Int(5), Value::Int(7)]],
        "the statement was cut at its NUL, or the NUL was dropped"
    );

    // In a parameter's value, stored as a property, and read back.
    let params = Writer::new();
    params.map(1).string("v").string("x\0y\0");
    let params = params.finish();
    exec(s, "CREATE (:Kept {v: 'placeholder'})").expect("a node");
    free_result(run_with(s, "MATCH (k:Kept) SET k.v = $v", &params, 0).expect("the property is set"));
    assert_eq!(
        query(s, "MATCH (k:Kept) RETURN k.v, size(k.v)"),
        vec![vec![Value::Str("x\0y\0".into()), Value::Int(4)]]
    );
    // And found again BY it: a NUL is part of what is compared.
    assert_eq!(count(s, "MATCH (k:Kept) WHERE k.v = 'x\0y\0' RETURN count(k)"), 1);
    assert_eq!(count(s, "MATCH (k:Kept) WHERE k.v = 'x' RETURN count(k)"), 0);

    // By cursor: the length is the text's, and a NUL follows it.
    let result = run(s, "MATCH (k:Kept) RETURN k.v AS v").expect("a result");
    assert!(next_row(result).expect("a row"));
    let (mut at, mut len) = (std::ptr::null::<u8>(), 0usize);
    // SAFETY: the out-pointers are locals.
    checked(|e| unsafe { engram_read_string(result, &mut at, &mut len, e) }).expect("a string");
    assert_eq!(len, 4, "the length counts the interior NULs and not the terminator");
    // SAFETY: the read succeeded, so `at` points to `len` bytes and a NUL,
    // alive until the cursor moves — which is after this.
    let bytes = unsafe { std::slice::from_raw_parts(at, len + 1) };
    assert_eq!(bytes, b"x\0y\0\0", "the text, and then its terminator");
    free_result(result);

    // A column's name is text too: one with no alias is named by its source, the
    // quotes with it.
    let result = run(s, "RETURN 'a\0b'").expect("a result");
    assert_eq!(columns(result), ["'a\0b'"]);
    free_result(result);
    // An alias may not hold one, and is refused for it and not cut at it: `a` alone
    // would be an alias like any other.
    let refused = run(s, "RETURN 1 AS `a\0b`").expect_err("an alias with a NUL in it");
    assert_eq!(refused.neo4j, "Neo.ClientError.Statement.SyntaxError", "{}", refused.message);
    assert!(refused.message.contains("without the characters U+0000 and U+0001"), "{}", refused.message);

    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
    assert_eq!(live_handles(), 0);
}
