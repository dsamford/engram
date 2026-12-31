//! The engine names what a statement leaves without a name, each such name
//! holding U+0000 or U+0001, and looks for none like it in the statement: every
//! way into the parser refuses a variable so written. They are listed here by
//! name. A new one belongs in the list.

use engram_cypher::{parse_any, parse_any_hinted, parse_expression, parse_statement};

type Entry = (&'static str, fn(&str) -> Result<(), String>, &'static [&'static str]);

/// Each way in, and statements that take a variable where `NAME` stands.
const ENTRIES: [Entry; 4] = [
    ("parse_statement", |s| parse_statement(s).map(drop).map_err(|e| e.to_string()), &QUERIES),
    ("parse_any", |s| parse_any(s).map(drop).map_err(|e| e.to_string()), &ANY),
    ("parse_any_hinted", |s| parse_any_hinted(s).map(drop).map_err(|e| e.to_string()), &ANY),
    ("parse_expression", |s| parse_expression(s).map(drop).map_err(|e| e.to_string()), &EXPRESSIONS),
];

const QUERIES: [&str; 7] = [
    "MATCH (NAME) RETURN 1 AS x",
    "MATCH (:!A)-[NAME:R]->{1,3}() RETURN 1 AS x",
    "MATCH NAME = (:!A)-->() RETURN 1 AS x",
    "UNWIND [1] AS NAME RETURN 1 AS x",
    "MATCH (n) WHERE all(NAME IN n.xs WHERE NAME > 1) RETURN 1 AS x",
    "MATCH (n) CALL (n) { MATCH (NAME) RETURN 1 AS y } RETURN 1 AS x",
    "MATCH (n) FOREACH (NAME IN [1] | CREATE (:A))",
];

const ANY: [&str; 9] = [
    QUERIES[0],
    QUERIES[1],
    QUERIES[2],
    QUERIES[3],
    QUERIES[4],
    QUERIES[5],
    QUERIES[6],
    "CREATE INDEX i FOR (NAME:A) ON (NAME.x)",
    "CREATE CONSTRAINT c FOR (NAME:A) REQUIRE NAME.x IS UNIQUE",
];

const EXPRESSIONS: [&str; 4] = [
    "[NAME IN [1] | NAME]",
    "[(NAME:!A)-->() | 1]",
    "CASE rand() WHEN > 1 THEN NAME END",
    "EXISTS { (NAME)-->() }",
];

#[test]
fn every_way_in_refuses_a_variable_of_the_engines() {
    for (entry, parse, statements) in ENTRIES {
        for statement in statements {
            let plain = statement.replace("NAME", "`a name`");
            parse(&plain).unwrap_or_else(|e| panic!("{entry}: `{plain}`: {e}"));
            // The names it gives, and any other that holds one of the two.
            for name in ["\u{0}at2", "\u{0}at4", "\u{0}case", "a\u{0}", "\u{1}x"] {
                let src = statement.replace("NAME", &format!("`{name}`"));
                let words = parse(&src).expect_err(&format!("{entry}: {src:?}"));
                assert!(words.contains("U+0000"), "{entry}: {src:?}: {words}");
            }
        }
    }
}

/// What a graph may have stored under such a name can still be read by it.
#[test]
fn a_label_a_type_and_a_key_may_be_spelled_so() {
    for src in [
        "MATCH (n:`\u{0}at2`) RETURN n.x AS x",
        "MATCH ()-[r:`\u{0}at2`]->{1,3}() RETURN size(r) AS x",
        "MATCH (n:!A) RETURN n.`\u{0}at2` AS x",
    ] {
        parse_statement(src).unwrap_or_else(|e| panic!("{src:?}: {e}"));
    }
}
