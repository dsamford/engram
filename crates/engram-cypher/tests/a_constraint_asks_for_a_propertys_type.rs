//! `CREATE CONSTRAINT … REQUIRE n.x IS :: T`: a constraint may ask for a property's type, in each of Neo4j's spellings,
//! on a node or a relationship. Here is its grammar: what the statement becomes, the one form a type has, and what is
//! refused by name.

use std::sync::Arc;

use engram_cypher::stmt::{ConstraintKind, SchemaCmd, Stmt};
use engram_cypher::types::constraint::PropertyType;
use engram_cypher::{Value, parse_any, parse_expression};

/// The constraint a statement declares: its name, whether it is on relationships, its label, properties, kind and type.
type Declared = (Option<String>, bool, String, Vec<String>, ConstraintKind, Option<String>);

fn declared(src: &str) -> Declared {
    match parse_any(src).unwrap_or_else(|e| panic!("a constraint was not read: `{src}`: {e}")) {
        Stmt::Schema(SchemaCmd::CreateConstraint { name, label, props, kind, of_type, on_relationships, .. }) => {
            (name, on_relationships, label, props, kind, of_type.map(|t| t.text()))
        }
        other => panic!("`{src}` is no constraint: {other:?}"),
    }
}

fn asked(ty: &str) -> String {
    let (.., of_type) = declared(&format!("CREATE CONSTRAINT FOR (p:Otter) REQUIRE p.age IS :: {ty}"));
    of_type.unwrap_or_else(|| panic!("no type was asked: {ty}"))
}

#[test]
fn each_spelling_asks_for_the_type_of_a_node_or_a_relationship() {
    for require in [
        "p.age IS :: INTEGER",
        "p.age IS TYPED INTEGER",
        "p.age is typed integer",
        "p.age :: INTEGER",
        "p.age IS ::INT",
        "(p.age) IS :: SIGNED INTEGER",
        "(p.age) :: INTEGER",
    ] {
        for (pattern, on_relationships) in [("(p:Otter)", false), ("()-[p:Otter]-()", true)] {
            for name in ["", "otter_age ", "otter_age IF NOT EXISTS "] {
                let src = format!("CREATE CONSTRAINT {name}FOR {pattern} REQUIRE {require}");
                let want: Declared = (
                    (!name.is_empty()).then(|| "otter_age".to_string()),
                    on_relationships,
                    "Otter".into(),
                    vec!["age".into()],
                    ConstraintKind::Typed,
                    Some("INTEGER".into()),
                );
                assert_eq!(declared(&src), want, "`{src}`");
            }
        }
    }
}

#[test]
fn the_other_constraints_ask_for_no_type() {
    for (require, kind) in [
        ("p.age IS UNIQUE", ConstraintKind::Unique),
        ("p.age IS NOT NULL", ConstraintKind::NotNull),
        ("p.age IS NODE KEY", ConstraintKind::NodeKey),
    ] {
        let (.., got, of_type) = declared(&format!("CREATE CONSTRAINT FOR (p:Otter) REQUIRE {require}"));
        assert_eq!((got, of_type), (kind, None), "`{require}`");
    }
    for require in ["p.age INTEGER", "p.age TYPED INTEGER", "p.age IS INTEGER", "p.age IS NOT :: INTEGER", "p.age IS ::"] {
        let src = format!("CREATE CONSTRAINT FOR (p:Otter) REQUIRE {require}");
        assert!(parse_any(&src).is_err(), "`{src}` was read");
    }
}

#[test]
fn every_type_and_synonym_has_one_text_that_reads_back_as_itself() {
    let scalars = [
        ("BOOLEAN", "BOOLEAN"),
        ("BOOL", "BOOLEAN"),
        ("STRING", "STRING"),
        ("VARCHAR", "STRING"),
        ("INTEGER", "INTEGER"),
        ("INT", "INTEGER"),
        ("SIGNED INTEGER", "INTEGER"),
        ("INTEGER64", "INTEGER"),
        ("INT64", "INTEGER"),
        ("FLOAT", "FLOAT"),
        ("FLOAT64", "FLOAT"),
        ("DATE", "DATE"),
        ("LOCAL TIME", "LOCAL TIME"),
        ("TIME WITHOUT TIME ZONE", "LOCAL TIME"),
        ("ZONED TIME", "ZONED TIME"),
        ("TIME WITH TIME ZONE", "ZONED TIME"),
        ("LOCAL DATETIME", "LOCAL DATETIME"),
        ("TIMESTAMP WITHOUT TIME ZONE", "LOCAL DATETIME"),
        ("ZONED DATETIME", "ZONED DATETIME"),
        ("TIMESTAMP WITH TIME ZONE", "ZONED DATETIME"),
        ("DURATION", "DURATION"),
        ("POINT", "POINT"),
    ];
    for (written, text) in scalars {
        assert_eq!(asked(written), text, "`{written}`");
        let list = format!("LIST<{text} NOT NULL>");
        for word in ["LIST", "ARRAY"] {
            assert_eq!(asked(&format!("{word}<{written} NOT NULL>")), list, "`{word}` of `{written}`");
        }
        for text in [text, &list] {
            let back = PropertyType::from_text(text).unwrap_or_else(|e| panic!("`{text}` does not read back: {e}"));
            assert_eq!(back.text(), text);
        }
    }
}

#[test]
fn a_union_is_one_type_in_whatever_order_it_is_written() {
    for written in [
        "INTEGER | FLOAT",
        "FLOAT | INTEGER",
        "INT | FLOAT64 | INTEGER",
        "ANY<INTEGER | FLOAT>",
        "FLOAT | ANY<INTEGER>",
    ] {
        assert_eq!(asked(written), "INTEGER | FLOAT", "a union has more than one form: `{written}`");
    }
    assert_eq!(
        asked("STRING | LIST<STRING NOT NULL> | LIST<INT NOT NULL> | BOOL"),
        "BOOLEAN | STRING | LIST<STRING NOT NULL> | LIST<INTEGER NOT NULL>"
    );
    let text = asked("POINT | LIST<FLOAT NOT NULL> | DATE");
    assert_eq!(PropertyType::from_text(&text).expect("reads back").text(), text);
}

#[test]
fn what_no_property_can_be_held_to_is_refused_by_name() {
    for (ty, said) in [
        ("INTEGER NOT NULL", "A type is asked for without NOT NULL"),
        ("INTEGER NOT NULL | STRING", "A type is asked for without NOT NULL"),
        ("ANY<INTEGER | STRING> NOT NULL", "A type is asked for without NOT NULL"),
        ("LIST<INTEGER NOT NULL> NOT NULL", "A type is asked for without NOT NULL"),
        ("LIST<INTEGER>", "A list in a property holds no null: write `LIST<INTEGER NOT NULL>`"),
        ("STRING | ARRAY<VARCHAR>", "A list in a property holds no null: write `LIST<STRING NOT NULL>`"),
        ("LIST<LIST<INTEGER NOT NULL> NOT NULL>", "A list in a property holds no lists"),
        ("LIST<INTEGER NOT NULL | STRING NOT NULL>", "A list is held to one type"),
        ("LIST<ANY>", "No list in a property is held to ANY"),
        ("LIST<NODE NOT NULL>", "No list in a property is held to NODE"),
        ("ANY", "No property is held to ANY."),
        ("INTEGER | ANY VALUE", "No property is held to ANY."),
        ("NOTHING", "No property is held to NOTHING."),
        ("NULL", "No property is held to NULL."),
        ("PROPERTY VALUE", "No property is held to PROPERTY VALUE."),
        ("MAP", "No property is held to MAP."),
        ("NODE", "No property is held to NODE."),
        ("EDGE", "No property is held to RELATIONSHIP."),
        ("PATH", "No property is held to PATH."),
        ("VECTOR", "A vector is held to `LIST<FLOAT NOT NULL>`"),
        ("MATRIX", "No property is held to MATRIX."),
        ("SPARSE VECTOR", "No property is held to SPARSE VECTOR."),
        ("WIDGET", "a type, not `WIDGET`"),
    ] {
        for pattern in ["(p:Otter)", "()-[p:Otter]-()"] {
            let src = format!("CREATE CONSTRAINT FOR {pattern} REQUIRE p.age IS :: {ty}");
            match parse_any(&src) {
                Ok(_) => panic!("a type no constraint takes was let through: `{ty}`"),
                Err(e) => assert!(e.to_string().contains(said), "`{ty}`: {e}"),
            }
        }
        assert!(PropertyType::from_text(ty).is_err(), "a text no constraint takes was read: `{ty}`");
    }
}

#[test]
fn a_type_is_asked_of_one_property() {
    for require in ["p.age IS :: INTEGER", "p.age :: INTEGER", "(p.age, p.name) IS UNIQUE"] {
        declared(&format!("CREATE CONSTRAINT FOR (p:Otter) REQUIRE {require}"));
    }
    for require in ["(p.age, p.name) IS :: INTEGER", "(p.age, p.name) :: INTEGER"] {
        let src = format!("CREATE CONSTRAINT FOR (p:Otter) REQUIRE {require}");
        let e = parse_any(&src).expect_err("a type was asked of two properties").to_string();
        assert!(e.contains("a single property"), "`{src}`: {e}");
    }
}

/// `depth` types around INTEGER.
fn nested(open: &str, depth: usize) -> String {
    format!("{}INTEGER{}", open.repeat(depth), ">".repeat(depth))
}

/// The grammar recurses once a level, and a stack that runs out ends the process.
#[test]
fn a_type_nested_past_the_limit_is_refused() {
    for open in ["LIST<", "ANY<"] {
        parse_expression(&format!("1 IS :: {}", nested(open, 64))).unwrap_or_else(|e| panic!("64 of `{open}`: {e}"));
        for depth in [65, 200, 100_000] {
            let ty = nested(open, depth);
            for (what, read) in [
                ("a predicate", parse_expression(&format!("1 IS :: {ty}")).map(|_| ()).map_err(|e| e.to_string())),
                (
                    "a constraint",
                    parse_any(&format!("CREATE CONSTRAINT FOR (p:Otter) REQUIRE p.age IS :: {ty}"))
                        .map(|_| ())
                        .map_err(|e| e.to_string()),
                ),
                ("a stored text", PropertyType::from_text(&ty).map(|_| ())),
            ] {
                let e = read.err().unwrap_or_default();
                assert!(e.contains("nested no more than 64 deep"), "a type {depth} deep was read by {what}: {e}");
            }
        }
    }
}

#[test]
fn a_value_meets_a_type_or_does_not() {
    let ty = |t: &str| PropertyType::from_text(t).unwrap_or_else(|e| panic!("`{t}`: {e}"));
    let list = |xs: Vec<Value>| Value::List(Arc::new(xs));
    for (t, v, want) in [
        ("INTEGER", Value::Int(1), true),
        ("FLOAT", Value::Int(1), false),
        ("FLOAT | INTEGER", Value::Int(1), true),
        ("INTEGER", Value::Null, true),
        ("INTEGER", Value::Str("1".into()), false),
        ("LIST<INTEGER NOT NULL>", list(vec![]), true),
        ("LIST<STRING NOT NULL>", list(vec![]), true),
        ("STRING", list(vec![]), false),
        ("LIST<INTEGER NOT NULL>", list(vec![Value::Int(1), Value::Int(2)]), true),
        ("LIST<INTEGER NOT NULL>", list(vec![Value::Str("a".into())]), false),
        ("LIST<INTEGER NOT NULL>", Value::Int(1), false),
    ] {
        assert_eq!(ty(t).admits(&v), want, "{v:?} IS :: {t}");
    }
}
