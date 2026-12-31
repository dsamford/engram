//! `USE name`: what is taken for a database's name, where it may stand, and
//! what is left of the statement without it.

use engram_cypher::use_database::{DatabasesNamed, databases_named};

fn named(src: &str) -> Option<DatabasesNamed> {
    databases_named(src).unwrap_or_else(|e| panic!("{src}: {e}"))
}

fn head(src: &str) -> Option<String> {
    named(src).and_then(|n| n.head)
}

#[test]
fn the_name_at_the_head_is_taken_out_of_the_statement() {
    let said = named("USE harbor MATCH (n) RETURN n").expect("a name");
    assert_eq!(said.head.as_deref(), Some("harbor"));
    assert!(said.inner.is_empty());
    assert_eq!(said.text, "           MATCH (n) RETURN n", "what is left is not the statement in its place");
    assert_eq!(head("use Harbor.east RETURN 1").as_deref(), Some("Harbor.east"));
    assert_eq!(head("// which\n USE `har bor` RETURN 1").as_deref(), Some("har bor"));
    assert_eq!(head("USE harbor SHOW INDEXES").as_deref(), Some("harbor"));
    // What is left is parsed as itself, and a statement with a letter outside
    // ASCII keeps its bytes.
    let said = named("USE harbor RETURN 'é' AS x").expect("a name");
    assert!(engram_cypher::parse_any(&said.text).is_ok(), "{:?}", said.text);
    assert!(said.text.ends_with("RETURN 'é' AS x"));
}

#[test]
fn those_inside_are_told_apart_from_the_head() {
    let said = named("USE harbor CALL { USE quarry MATCH (n) RETURN n } RETURN n").expect("names");
    assert_eq!((said.head.as_deref(), said.inner), (Some("harbor"), vec!["quarry".to_string()]), "a name inside was passed over");
    let said = named("RETURN 1 AS a UNION ALL USE quarry RETURN 2 AS a").expect("names");
    assert_eq!((said.head, said.inner), (None, vec!["quarry".to_string()]), "a name inside was passed over");
    let said = named("MATCH (n) CALL (n) { USE quarry RETURN 1 AS a } RETURN a").expect("names");
    assert_eq!(said.inner, ["quarry"], "a name inside was passed over");
}

#[test]
fn what_is_no_use_of_a_database_is_left_alone() {
    for src in [
        "MATCH (n) RETURN n",
        "MATCH (use:Crate) RETURN use",
        "RETURN {use: 1} AS m",
        "RETURN 'USE harbor' AS t",
        "MATCH (n) WHERE n.use = 1 RETURN n",
        "USE NAMESPACE 2 MATCH (n) RETURN n",
        "CALL { USE NAMESPACE 2 MATCH (n) RETURN n } RETURN n",
        "MATCH (n) // USE harbor\nRETURN n",
        "RETURN 'open",
    ] {
        assert_eq!(databases_named(src), Ok(None), "{src} was taken to name a database");
    }
}

#[test]
fn what_cannot_be_taken_is_refused_by_name() {
    for src in ["USE harbor", "USE harbor;", "CALL { USE harbor } RETURN 1", "USE graph.byName('harbor') RETURN 1"] {
        assert!(databases_named(src).is_err(), "{src} was taken");
    }
}
