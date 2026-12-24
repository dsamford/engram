//! `EXPLAIN` and `PROFILE` (ledger L-2195): each prefixes any statement,
//! case-insensitive, first in its text after whitespace and comments, as
//! Neo4j reads them; the statement after the word is parsed as itself.

use engram_cypher::{PlanMode, parse_any, plan_prefix};

#[test]
fn the_word_is_read_in_any_case_after_whitespace_and_comments() {
    let cases = [
        ("EXPLAIN MATCH (n) RETURN n", PlanMode::Explain, " MATCH (n) RETURN n"),
        ("explain MATCH (n) RETURN n", PlanMode::Explain, " MATCH (n) RETURN n"),
        ("  \r\n\tProfile MATCH (n) RETURN n", PlanMode::Profile, " MATCH (n) RETURN n"),
        ("// why\nEXPLAIN\nCREATE (:A)", PlanMode::Explain, "\nCREATE (:A)"),
        ("/* a note */ PROFILE/* x */MATCH (n) RETURN n", PlanMode::Profile, "/* x */MATCH (n) RETURN n"),
        ("EXPLAIN(n)", PlanMode::Explain, "(n)"),
        ("EXPLAIN", PlanMode::Explain, ""),
    ];
    for (src, mode, rest) in cases {
        assert_eq!(plan_prefix(src), Some((mode, rest)), "{src:?}");
    }
}

#[test]
fn text_without_the_word_first_has_no_prefix() {
    for src in [
        "MATCH (n) RETURN n",
        "EXPLAINED MATCH (n) RETURN n",
        "PROFILES",
        "EXPLAIN_ME",
        "EXPLAINé MATCH (n)",
        "RETURN 'EXPLAIN'",
        "MATCH (explain) RETURN explain",
        "/* EXPLAIN */ MATCH (n) RETURN n",
        "// EXPLAIN\nMATCH (n) RETURN n",
        "/* unterminated EXPLAIN",
        "",
        "   ",
    ] {
        assert_eq!(plan_prefix(src), None, "{src:?}");
    }
}

#[test]
fn the_statement_after_the_word_parses_as_itself() {
    for src in [
        "EXPLAIN MATCH (n:Person {name: $name})-[:KNOWS]->(m) RETURN m.name AS friend",
        "PROFILE CREATE (:A {x: 1})",
        "EXPLAIN CREATE INDEX person_name FOR (n:Person) ON (n.name)",
        "explain UNWIND [1, 2] AS x RETURN x;",
    ] {
        let (_, rest) = plan_prefix(src).expect("a prefix");
        let alone = src.split_once(' ').map(|(_, r)| r).expect("a word");
        assert_eq!(parse_any(rest).expect("parses"), parse_any(alone).expect("parses"), "{src:?}");
    }
    // A statement that does not parse is refused as itself.
    let (_, rest) = plan_prefix("EXPLAIN MATCH (n RETURN n").expect("a prefix");
    assert!(parse_any(rest).is_err());
}
