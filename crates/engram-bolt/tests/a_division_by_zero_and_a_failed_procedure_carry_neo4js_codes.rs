//! What a client is sent for a statement that fails by its values or its names:
//! Neo4j's code for each cause, and for a write one of APOC's procedures could not
//! make the code of what refused it. A failed function of APOC's is
//! `Neo.ClientError.Procedure.ProcedureCallFailed`, whatever it failed by.

use std::collections::BTreeMap;

use engram_bolt::statement_failure_code;
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const ARITHMETIC: &str = "Neo.ClientError.Statement.ArithmeticError";
const ARGUMENT: &str = "Neo.ClientError.Statement.ArgumentError";
const PROCEDURE: &str = "Neo.ClientError.Procedure.ProcedureCallFailed";
const VIOLATED: &str = "Neo.ClientError.Schema.ConstraintValidationFailed";

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "CREATE CONSTRAINT crate_number FOR (n:Crate) REQUIRE n.number IS UNIQUE",
        "CREATE (:Crate {number: 1}), (:Shelf {at: 0})",
    ] {
        autocommit(&g, q).unwrap_or_else(|(code, e)| panic!("`{q}`: {code}: {e}"));
    }
    g
}

/// `q` as a server runs one with no transaction around it: its rows' count, or
/// the code and the words of what refused it, its commit included.
fn autocommit(g: &Graph, q: &str) -> Result<usize, (&'static str, String)> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let told = |e: RunError| (statement_failure_code(&e, &stmt), e.to_string());
    if !stmt.may_write() {
        return run_stmt(g, &stmt, params()).map(|r| r.rows.len()).map_err(told);
    }
    let (txn, ran) = g.with_autocommit_txn(g.open_txn(), || run_stmt(g, &stmt, params()));
    match ran {
        Ok(r) => g.commit_owned(txn).map(|()| r.rows.len()).map_err(|e| told(RunError::from(e))),
        Err(e) => {
            g.rollback_owned(txn);
            Err(told(e))
        }
    }
}

fn params() -> BTreeMap<String, Value> {
    BTreeMap::from([("nought".to_string(), Value::Int(0)), ("most".to_string(), Value::Int(i64::MAX))])
}

fn code(g: &Graph, q: &str) -> &'static str {
    match autocommit(g, q) {
        Ok(rows) => panic!("`{q}` answered {rows} row(s)"),
        Err((code, _)) => code,
    }
}

#[test]
fn whole_numbers_that_do_not_compute_are_an_arithmetic_error() {
    let g = graph();
    for q in ["RETURN 1 / 0 AS x", "RETURN 1 / $nought AS x", "RETURN 1 % $nought AS x", "MATCH (s:Shelf) WHERE 1 / s.at > 0 RETURN s"] {
        assert_eq!(code(&g, q), ARITHMETIC, "a division by zero: `{q}`");
    }
    for q in [
        "RETURN 9223372036854775807 + 1 AS x",
        "RETURN $most * 2 AS x",
        "RETURN -$most - 2 AS x",
        "UNWIND [$most, 1] AS x RETURN sum(x) AS x",
    ] {
        assert_eq!(code(&g, q), ARITHMETIC, "an overflow: `{q}`");
    }
    // Not of whole numbers, and no error at all.
    assert_eq!(autocommit(&g, "RETURN 1.0 / 0 AS x"), Ok(1));
    // Another error of an expression is what it was.
    assert_eq!(code(&g, "RETURN left('a', -1) AS x"), ARGUMENT, "a text's first -1 characters");
}

/// A violation inside a procedure keeps its own code, as Neo4j keeps the code of
/// whatever carries one.
#[test]
fn a_write_a_procedure_could_not_make_has_the_code_of_what_refused_it() {
    let g = graph();
    for q in [
        "CALL apoc.create.node(['Crate'], {number: 1}) YIELD node RETURN node",
        "UNWIND ['Crate'] AS l CALL apoc.create.node([l], {number: 1}) YIELD node RETURN node",
        "CALL apoc.merge.node(['Crate'], {number: 2}, {number: 1}) YIELD node RETURN node",
        "CREATE (:Crate {number: 1})",
    ] {
        assert_eq!(code(&g, q), VIOLATED, "a value that is taken: `{q}`");
    }
    for q in ["CALL apoc.merge.node(['Crate'], {number: null}) YIELD node RETURN node", "MERGE (c:Crate {number: null})"] {
        assert_eq!(code(&g, q), "Neo.ClientError.Statement.SemanticError", "a merge on a null: `{q}`");
    }
    assert_eq!(autocommit(&g, "MATCH (c:Crate) RETURN c"), Ok(1), "a refused statement left something");
}

#[test]
fn each_cause_has_neo4js_code() {
    let g = graph();
    autocommit(&g, "MATCH (s:Shelf) CREATE (s)-[:HOLDS]->(:Box)").expect("made");
    for (what, q, want) in [
        ("a boolean added to a number", "RETURN 1 + true AS x", "ClientError.Statement.TypeError"),
        ("a number cut as a text", "WITH 1 AS n RETURN substring(n, 0) AS x", "ClientError.Statement.TypeError"),
        ("a number in capitals", "WITH 1 AS n RETURN toUpper(n) AS x", "ClientError.Statement.TypeError"),
        ("how long a number is", "WITH 1 AS n RETURN size(n) AS x", "ClientError.Statement.TypeError"),
        ("a map as a property", "CREATE (:Crate {number: 2, box: {a: 1}})", "ClientError.Statement.TypeError"),
        ("a pattern that is none", "WITH '[' AS p RETURN 'a' =~ p AS x", "ClientError.Statement.SemanticError"),
        ("a function nobody has", "RETURN nobody_has_it(1) AS x", "ClientError.Statement.SyntaxError"),
        ("a procedure nobody has", "CALL nobody.hasIt()", "ClientError.Procedure.ProcedureNotFound"),
        (
            "a node read once it is deleted",
            "MATCH (c:Crate) DELETE c RETURN c.number AS x",
            "ClientError.Statement.EntityNotFound",
        ),
        ("a node that still has a relationship", "MATCH (s:Shelf) DELETE s", "ClientError.Schema.ConstraintValidationFailed"),
        ("an index nobody has", "DROP INDEX nobody_has_it", "DatabaseError.Schema.IndexDropFailed"),
        ("a constraint nobody has", "DROP CONSTRAINT nobody_has_it", "DatabaseError.Schema.ConstraintDropFailed"),
    ] {
        assert_eq!(code(&g, q), format!("Neo.{want}"), "{what}: `{q}`");
    }
}

/// A function of APOC's that fails is told as one that failed, by whatever: a
/// value it cannot take, a pattern that is none.
#[test]
fn a_function_of_apocs_that_fails_is_a_failed_call() {
    let g = graph();
    for q in ["RETURN apoc.text.join(1, ',') AS x", "RETURN apoc.text.replace('a', '[', 'b') AS x"] {
        assert_eq!(code(&g, q), PROCEDURE, "a function of APOC's: `{q}`");
    }
    assert_eq!(code(&g, "RETURN apoc.nobody.hasIt(1) AS x"), "Neo.ClientError.Statement.SyntaxError", "one nobody has");
}

/// None of them is an error a driver's managed transaction runs again.
#[test]
fn no_driver_runs_one_again() {
    for code in [ARITHMETIC, PROCEDURE, "Neo.ClientError.Statement.EntityNotFound"] {
        assert!(code.starts_with("Neo.ClientError."), "{code} is run again");
        assert_ne!(engram_bolt::failure_code_slot(code), engram_bolt::FAILURE_CODES.len(), "{code} is counted as `other`");
    }
}
