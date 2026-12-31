//! The type a constraint asks for has one text, its union in Neo4j's order (5.26, `TypeRepresentation.Ordering`): the
//! single values from BOOLEAN to POINT, then the lists by what they hold. A type no constraint takes is refused in
//! Neo4j's words, which say whose property it is and which type.

use engram_cypher::stmt::{SchemaCmd, Stmt};
use engram_cypher::types::constraint::PropertyType;
use engram_cypher::{ParseError, parse_any};

/// Every type a constraint takes, as `SHOW CONSTRAINTS` writes their union.
const IN_ORDER: [&str; 22] = [
    "BOOLEAN",
    "STRING",
    "INTEGER",
    "FLOAT",
    "DATE",
    "LOCAL TIME",
    "ZONED TIME",
    "LOCAL DATETIME",
    "ZONED DATETIME",
    "DURATION",
    "POINT",
    "LIST<BOOLEAN NOT NULL>",
    "LIST<STRING NOT NULL>",
    "LIST<INTEGER NOT NULL>",
    "LIST<FLOAT NOT NULL>",
    "LIST<DATE NOT NULL>",
    "LIST<LOCAL TIME NOT NULL>",
    "LIST<ZONED TIME NOT NULL>",
    "LIST<LOCAL DATETIME NOT NULL>",
    "LIST<ZONED DATETIME NOT NULL>",
    "LIST<DURATION NOT NULL>",
    "LIST<POINT NOT NULL>",
];

fn declared(ty: &str) -> PropertyType {
    let src = format!("CREATE CONSTRAINT FOR (h:Heron) REQUIRE h.v IS :: {ty}");
    match parse_any(&src).unwrap_or_else(|e| panic!("`{src}`: {e}")) {
        Stmt::Schema(SchemaCmd::CreateConstraint { of_type: Some(t), .. }) => t,
        other => panic!("`{src}` asks for no type: {other:?}"),
    }
}

#[test]
fn every_two_types_stand_in_their_order_whichever_is_written_first() {
    for (i, first) in IN_ORDER.iter().enumerate() {
        for second in &IN_ORDER[i + 1..] {
            let want = format!("{first} | {second}");
            let turned = format!("{second} | {first}");
            for written in [&want, &turned] {
                assert_eq!(declared(written).text(), want, "a union is not in Neo4j's order: `{written}`");
                let read = PropertyType::from_text(written).unwrap_or_else(|e| panic!("`{written}`: {e}"));
                assert_eq!(read.text(), want, "a stored union is not in Neo4j's order: `{written}`");
            }
            assert_eq!(declared(&want), declared(&turned), "one rule in two orders is two: `{want}`");
        }
    }
}

#[test]
fn all_of_them_written_backwards_and_twice_are_one_list_in_order() {
    let mut written: Vec<&str> = IN_ORDER.iter().rev().copied().collect();
    written.extend(IN_ORDER);
    assert_eq!(declared(&written.join(" | ")).text(), IN_ORDER.join(" | "));
}

#[test]
fn a_type_no_constraint_takes_is_refused_in_neo4js_words() {
    for (written, named) in [
        ("ANY", "ANY"),
        ("INT NOT NULL", "INTEGER NOT NULL"),
        ("LIST<INT>", "LIST<INTEGER>"),
        ("STRING | MAP", "STRING | MAP"),
        ("LIST<LIST<FLOAT NOT NULL> NOT NULL>", "LIST<LIST<FLOAT NOT NULL> NOT NULL>"),
        ("VECTOR", "VECTOR"),
    ] {
        for (pattern, entity) in [("(h:Heron)", "node"), ("()-[h:Heron]-()", "relationship")] {
            let src = format!("CREATE CONSTRAINT FOR {pattern} REQUIRE h.v IS :: {written}");
            let e = match parse_any(&src) {
                Err(e @ ParseError::InvalidPropertyType { .. }) => e.to_string(),
                other => panic!("`{src}` was read, or refused otherwise: {other:?}"),
            };
            let words =
                format!("Failed to create {entity} property type constraint: Invalid property type `{named}`. ");
            assert!(e.starts_with(&words), "`{src}`: {e}");
            let at = src.find(written).expect("the type is in the statement");
            assert!(e.ends_with(&format!("(at byte {at})")), "`{src}`: {e}");
        }
    }
}
