//! A CALL that is the whole statement may leave out the parentheses of a
//! procedure that takes no argument, and may say `YIELD *`: Neo4j's forms of a
//! STANDALONE call. Anywhere else both are refused.

use engram_cypher::{parse_any, parse_statement, plan_prefix};

#[test]
fn it_is_the_call_it_stands_for() {
    for (short, whole) in [
        ("CALL db.labels", "CALL db.labels()"),
        ("CALL db.labels;", "CALL db.labels()"),
        ("CALL db.labels YIELD label", "CALL db.labels() YIELD label"),
        ("CALL db.labels() YIELD *", "CALL db.labels()"),
        ("CALL db.labels YIELD *", "CALL db.labels()"),
    ] {
        assert_eq!(parse_statement(short).expect(short), parse_statement(whole).expect(whole), "`{short}`");
    }
}

/// AFTER `EXPLAIN` OR `PROFILE` the statement is what follows the word, so the
/// call still stands alone in it, and one that does not is still refused.
#[test]
fn it_stands_alone_behind_explain_and_profile() {
    for word in ["EXPLAIN", "PROFILE", "/* why */ explain"] {
        for (rest, alone) in [
            ("CALL db.labels", true),
            ("CALL db.labels() YIELD *", true),
            ("CALL db.labels RETURN 1 AS x", false),
            ("CALL db.labels() YIELD * RETURN 1 AS x", false),
        ] {
            let src = format!("{word} {rest}");
            let (_, statement) = plan_prefix(&src).expect("the word is read");
            assert_eq!(parse_any(statement).is_ok(), alone, "`{src}`");
        }
    }
}

#[test]
fn it_is_refused_anywhere_else() {
    for src in [
        "CALL db.labels YIELD label RETURN label",
        "CALL db.labels() YIELD * RETURN 1 AS x",
        "MATCH (n) CALL db.labels",
        "MATCH (n) CALL db.labels() YIELD *",
        "CALL { CALL db.labels() YIELD * } RETURN 1 AS x",
        "CALL db.labels() YIELD * UNION CALL db.labels() YIELD *",
        "CALL db.labels UNION CALL db.labels()",
        "CALL db.labels() UNION CALL db.labels",
        "CALL db.labels() UNION CALL db.labels() YIELD *",
        "CALL db.labels RETURN 1 AS x",
    ] {
        assert!(parse_statement(src).is_err(), "`{src}`");
    }
}
