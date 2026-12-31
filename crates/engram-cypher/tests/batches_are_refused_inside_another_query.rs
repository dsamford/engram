//! `CALL { .. } IN TRANSACTIONS` commits as it runs, so it stands at the
//! statement's own level or nowhere (ledger L-2772): inside another subquery,
//! or in an arm of a UNION, a batch committed what the query around it had
//! written, and a failure after it left that behind.

use engram_cypher::{parse_any, parse_statement};

const BATCHES: &str = "CALL { WITH x CREATE (:Inner {x: x}) } IN TRANSACTIONS OF 2 ROWS";

fn refused(src: &str, words: &str) {
    for told in [parse_statement(src).map(|_| ()), parse_any(src).map(|_| ())] {
        let e = told.expect_err(src).to_string();
        assert!(e.contains("IN TRANSACTIONS") && e.contains(words), "`{src}`: {e}");
    }
}

#[test]
fn inside_another_query_batches_are_refused() {
    for src in [
        format!("UNWIND [1] AS x CALL {{ WITH x {BATCHES} RETURN 1 AS y }} RETURN y"),
        format!("UNWIND [1] AS x CALL (x) {{ {BATCHES} RETURN 1 AS y }} RETURN y"),
        format!("UNWIND [1] AS x CALL (*) {{ {BATCHES} RETURN 1 AS y }} RETURN y"),
        // Batches in a batch, and at a depth.
        format!("UNWIND [1] AS x CALL {{ WITH x {BATCHES} }} IN TRANSACTIONS"),
        format!("UNWIND [1] AS x CALL {{ WITH x CALL {{ WITH x {BATCHES} }} }} RETURN x"),
        // In an arm of a UNION that a body holds.
        format!("CALL {{ RETURN 1 AS y UNION UNWIND [1] AS x {BATCHES} RETURN 1 AS y }} RETURN y"),
    ] {
        refused(&src, "inside another subquery");
    }
}

/// A subquery in an expression reads, and holds none either.
#[test]
fn inside_a_subquery_of_an_expression_batches_are_refused() {
    let read = "CALL { WITH x RETURN x AS y } IN TRANSACTIONS";
    for word in ["EXISTS", "COUNT"] {
        let src = format!("UNWIND [1] AS x RETURN {word} {{ WITH x {read} RETURN y }} AS v");
        assert!(parse_statement(&src).is_err(), "{src}");
    }
}

#[test]
fn in_any_arm_of_a_union_batches_are_refused() {
    let arm = format!("UNWIND [1] AS x {BATCHES} RETURN 1 AS v");
    for union in ["UNION", "UNION ALL"] {
        refused(&format!("RETURN 1 AS v {union} {arm}"), "UNION");
        refused(&format!("{arm} {union} RETURN 1 AS v"), "UNION");
        refused(&format!("RETURN 1 AS v {union} {arm} {union} RETURN 2 AS v"), "UNION");
    }
}

/// THE CONTROL: at the statement's own level they stand, after another such
/// CALL, after a subquery that has closed, and with a body that is a UNION; and
/// a CALL in one transaction stands wherever it did.
#[test]
fn at_the_statements_own_level_batches_stand() {
    for src in [
        format!("UNWIND [1] AS x {BATCHES}"),
        format!("UNWIND [1] AS x {BATCHES} WITH x {BATCHES}"),
        format!("UNWIND [1] AS x CALL {{ WITH x RETURN 1 AS y }} {BATCHES} RETURN y"),
        format!("UNWIND [1] AS x WITH x WHERE EXISTS {{ MATCH (n) WHERE n.x = x }} {BATCHES}"),
        format!("UNWIND [1] AS x WITH x WHERE COUNT {{ (:A)-[:R]->(:B) }} = 0 {BATCHES}"),
        "UNWIND [1] AS x CALL { WITH x RETURN 1 AS y UNION WITH x RETURN 2 AS y } IN TRANSACTIONS RETURN y".to_string(),
        "UNWIND [1] AS x CALL { WITH x CALL { WITH x CREATE (:Inner) } RETURN 1 AS y } RETURN y".to_string(),
        "RETURN 1 AS v UNION CALL { RETURN 1 AS v } RETURN v".to_string(),
    ] {
        parse_statement(&src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
    }
}
