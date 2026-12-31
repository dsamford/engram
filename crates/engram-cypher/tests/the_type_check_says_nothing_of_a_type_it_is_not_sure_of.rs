//! The statement-wide type check refuses only what Neo4j 5.26.27's compiler
//! was measured to refuse (ledger L-2366). Three things its measurements do
//! not cover pass it: a column a UNION gives values of several types, a name
//! a subquery without a RETURN bound for itself, and a list or a map that is
//! worked out where a Boolean, a node or a relationship is wanted. Neo4j
//! takes a variable's or a parameter's list and map there and refuses a
//! literal's, and what it does with a function's was not asked.

use std::collections::BTreeMap;

use engram_cypher::{parse_any, typecheck};

fn passes(statement: &str) -> bool {
    let stmt = parse_any(statement).unwrap_or_else(|e| panic!("parse `{statement}`: {e}"));
    typecheck::check(&stmt, &BTreeMap::new()).is_ok()
}

#[test]
fn a_unions_column_is_of_every_type_its_arms_give() {
    for one_fits in [
        "CALL { RETURN 'a' AS x UNION RETURN 1 AS x } RETURN toUpper(x) AS r",
        "CALL { RETURN 1 AS x UNION RETURN 'a' AS x } RETURN toUpper(x) AS r",
        "CALL { RETURN 1 AS x UNION ALL RETURN 'a' AS x UNION ALL RETURN 2 AS x } RETURN toUpper(x) AS r",
    ] {
        assert!(passes(one_fits), "a UNION's column was typed by one of its arms: {one_fits}");
    }
    let none_fits = "CALL { RETURN 1 AS x UNION RETURN true AS x } RETURN toUpper(x) AS r";
    assert!(!passes(none_fits), "no arm's type fits: {none_fits}");
}

#[test]
fn a_subquery_without_a_return_leaves_the_names_around_it() {
    let own = "WITH 1 AS x CALL { MATCH (x:Duty) SET x.k = 1 } RETURN [7, 8, 9][x ..] AS r";
    assert!(passes(own), "a subquery's own name was taken for the one around it: {own}");
    let around = "WITH 'a' AS x CALL { MATCH (t:Duty) SET t.k = 1 } RETURN [7, 8, 9][x ..] AS r";
    assert!(!passes(around), "the name around it keeps its type: {around}");
}

#[test]
fn a_list_or_a_map_that_is_worked_out_is_not_held_to_a_literals_answer() {
    for worked_out in [
        "MATCH (n) WHERE labels(n) RETURN n",
        "RETURN NOT [x IN [1] | x] AS r",
        "MATCH (n) RETURN keys(n) OR false AS r",
        "MATCH (n) RETURN elementId(properties(n)) AS r",
    ] {
        assert!(passes(worked_out), "a list or a map that is worked out was refused as a literal is: {worked_out}");
    }
    for refused in [
        "MATCH (n) WHERE [1] RETURN n",
        "RETURN elementId({a: 1}) AS r",
        // Nothing a list may stand for fits these.
        "MATCH (n) RETURN toUpper(labels(n)) AS r",
        "RETURN NOT size('a') AS r",
    ] {
        assert!(!passes(refused), "Neo4j refuses it: {refused}");
    }
}
