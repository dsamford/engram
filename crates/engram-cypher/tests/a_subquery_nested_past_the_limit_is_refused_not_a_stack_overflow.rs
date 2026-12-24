//! A query nested in a query — a `CALL { … }` body, a `FOREACH` body — is
//! bounded in depth exactly as a nested EXPRESSION is, and refused past the
//! bound rather than parsed until the stack runs out.
//!
//! The expression grammar has had a nesting limit since the first hostile
//! suite (`hostile.rs`): every nested expression re-enters the parser through
//! one guarded function. The CLAUSE grammar re-enters itself too, and did so
//! through nothing. A `CALL { … }` body is parsed by calling the query parser
//! again; a `FOREACH (x IN xs | …)` body by calling the clause parser again;
//! neither passed the guard, so
//!
//! ```text
//! CALL { CALL { CALL { CALL { … RETURN 1 … } } } }
//! ```
//!
//! recursed a frame-set per level until the process died — measured on the
//! declared stack, unoptimised, at 177 levels of `CALL` and 192 of `FOREACH`,
//! in the PARSER, before a single clause had run. Seven bytes a level. A stack
//! overflow is `abort()`, not a panic: no session boundary catches it, and the
//! statement text needs no credential to send.
//!
//! Every case here runs on a thread carrying exactly the stack the parser
//! declares it needs, as `hostile.rs` does and for its reason: the bound only
//! bounds anything if it is reached before the stack is.

use engram_cypher::{MIN_PARSER_STACK_BYTES, parse_any};

/// Run `f` on a thread with the parser's declared stack. The thread's death
/// by overflow would take the test process with it — which is the failure
/// these tests exist to catch, and why they cannot be written any other way.
#[allow(clippy::disallowed_methods)] // a test sizing its own stack, as `hostile.rs` does
fn on_a_sized_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(MIN_PARSER_STACK_BYTES)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("the parser must REFUSE a bomb, not overflow the stack")
}

fn nested_calls(depth: usize) -> String {
    format!("{}RETURN 1 AS v{} RETURN v", "CALL { ".repeat(depth), " }".repeat(depth))
}

fn nested_scoped_calls(depth: usize) -> String {
    format!(
        "WITH 1 AS v {}RETURN v AS v{} RETURN v",
        "CALL (v) { ".repeat(depth),
        " }".repeat(depth)
    )
}

fn nested_foreach(depth: usize) -> String {
    format!(
        "{}CREATE (:F){} RETURN 1 AS v",
        "FOREACH (i IN [1] | ".repeat(depth),
        ")".repeat(depth)
    )
}

/// The attack, in each of its three spellings. THE CANARY: before the bound,
/// each of these killed the test process rather than returning anything.
#[test]
fn a_bomb_of_nested_subqueries_is_refused() {
    on_a_sized_stack(|| {
        for (what, src) in [
            ("CALL { … }", nested_calls(100_000)),
            ("CALL (v) { … }", nested_scoped_calls(100_000)),
            ("FOREACH", nested_foreach(100_000)),
        ] {
            assert!(parse_any(&src).is_err(), "{what} nested 100,000 deep must be refused");
        }
    });
}

/// The cheaper attack: never closed, so it never reaches a token that could
/// be refused on its own merits.
#[test]
fn an_unclosed_bomb_of_nested_subqueries_is_refused() {
    on_a_sized_stack(|| {
        assert!(parse_any(&"CALL { ".repeat(100_000)).is_err());
        assert!(parse_any(&"FOREACH (i IN [1] | ".repeat(100_000)).is_err());
    });
}

/// The two nest in each other, so a bound on either alone bounds neither.
#[test]
fn subqueries_and_foreach_bodies_nested_in_each_other_are_refused() {
    on_a_sized_stack(|| {
        // A FOREACH body holds updating clauses, and `CALL { … }` is a clause.
        let src = format!(
            "{}CREATE (:F){} RETURN 1 AS v",
            "FOREACH (i IN [1] | CALL { ".repeat(50_000),
            " } )".repeat(50_000)
        );
        assert!(parse_any(&src).is_err(), "alternating nesting must be refused");
    });
}

/// They share ONE limit with expressions, because they share one parser stack:
/// a subquery inside an expression inside a subquery spends both. A bound per
/// construct would let each be spent in full, one inside the other.
#[test]
fn subqueries_nested_through_expressions_are_refused() {
    on_a_sized_stack(|| {
        let src = format!(
            "MATCH (n) WHERE {}true{} RETURN n",
            "EXISTS { MATCH (n) WHERE [[".repeat(50_000),
            "]] = [] }".repeat(50_000)
        );
        assert!(parse_any(&src).is_err(), "subqueries nested through lists must be refused");
        let src = format!(
            "{}RETURN 1 AS v{} RETURN v",
            "CALL { WITH 1 AS x WHERE EXISTS { ".repeat(50_000),
            " } }".repeat(50_000)
        );
        assert!(parse_any(&src).is_err(), "CALL nested through EXISTS must be refused");
    });
}

/// The refusal is the NESTING refusal, by name: the same thing an over-nested
/// expression is told, since it is the same limit.
#[test]
fn the_refusal_names_the_nesting_limit() {
    on_a_sized_stack(|| {
        for src in [nested_calls(1_000), nested_scoped_calls(1_000), nested_foreach(1_000)] {
            let e = parse_any(&src).expect_err("refused").to_string();
            assert!(e.contains("nested no deeper than the limit"), "not a nesting refusal: {e}");
        }
    });
}

/// Nesting anyone writes still parses. A limit real statements reach is a bug.
#[test]
fn subqueries_nested_as_statements_nest_them_still_parse() {
    on_a_sized_stack(|| {
        for depth in 1..=8 {
            for src in [nested_calls(depth), nested_scoped_calls(depth), nested_foreach(depth)] {
                assert!(
                    parse_any(&src).is_ok(),
                    "nesting {depth} deep must parse: {:?}",
                    parse_any(&src).err()
                );
            }
        }
        // And as real statements write it: a subquery per row, a FOREACH in
        // it, a subquery predicate in its WHERE.
        let src = "MATCH (p:Person) \
                   CALL (p) { \
                     MATCH (p)-[:KNOWS]->(f) WHERE EXISTS { MATCH (f)-[:LIKES]->(:Post) } \
                     CALL (f) { MATCH (f)-[:WROTE]->(m) RETURN count(m) AS posts } \
                     RETURN f, posts \
                   } \
                   FOREACH (x IN [1, 2] | FOREACH (y IN [3] | CREATE (:Mark {x: x, y: y}))) \
                   RETURN p, f, posts";
        assert!(parse_any(src).is_ok(), "{:?}", parse_any(src).err());
    });
}

/// A refused bomb must not poison the parse after it, and SIBLING subqueries
/// are not nesting: the depth is given back when a body closes.
#[test]
fn depth_is_given_back_when_a_subquery_closes() {
    on_a_sized_stack(|| {
        assert!(parse_any(&nested_calls(100_000)).is_err());
        assert!(parse_any("CALL { RETURN 1 AS v } RETURN v").is_ok());
        // 2,000 subqueries one after another are depth one, two thousand times.
        let src = format!("WITH 1 AS v {}RETURN v", "CALL { RETURN 1 AS q } ".repeat(2_000));
        let parsed = parse_any(&src);
        // Whether this many CLAUSES are accepted is the stack budget's
        // business, not the nesting limit's — what must not happen is a
        // nesting refusal for a statement that does not nest.
        if let Err(e) = parsed {
            assert!(
                !e.to_string().contains("nested no deeper"),
                "sibling subqueries were counted as nesting: {e}"
            );
        }
        let src = format!("{}RETURN 1 AS v", "FOREACH (i IN [1] | CREATE (:F)) ".repeat(2_000));
        assert!(parse_any(&src).is_ok(), "sibling FOREACH clauses: {:?}", parse_any(&src).err());
    });
}
