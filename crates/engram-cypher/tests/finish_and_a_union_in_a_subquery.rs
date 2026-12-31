//! `FINISH` ends a statement that answers nothing, and `EXISTS` and `COUNT`
//! take a `UNION`: each parses to what it stands for.

use engram_cypher::{Clause, Expr, Query, parse_expression, parse_statement};

/// Run `f` on a thread with the stack a parse is owed, as a server gives one:
/// a test's own thread has less, and a deep statement would overflow it before
/// the limit that refuses it.
#[allow(clippy::disallowed_methods)] // a test sizing its own stack
fn on_a_sized_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(engram_cypher::MIN_PARSER_STACK_BYTES)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("the parser must answer, not overflow the stack");
}

#[test]
fn finish_after_an_update_says_nothing() {
    for src in [
        "CREATE (n:A)",
        "MATCH (n:A) SET n.x = 1",
        "MERGE (n:A {x: 1}) ON CREATE SET n.y = 2",
        "MATCH (n) DETACH DELETE n",
        "UNWIND [1] AS i CALL { WITH i CREATE (:A {i: i}) }",
    ] {
        assert_eq!(parse_statement(&format!("{src} FINISH;")).expect(src), parse_statement(src).expect(src), "`{src}`");
    }
    // In a subquery and in an arm of a union too, where it says nothing either.
    parse_statement("UNWIND [1] AS i CALL { WITH i CREATE (:A {i: i}) FINISH } RETURN i").expect("a subquery");
}

#[test]
fn finish_after_a_read_is_its_last_clause() {
    for src in ["MATCH (n) FINISH", "MATCH (n) WITH n finish", "UNWIND [1] AS x FINISH", "CALL db.labels() YIELD label FINISH"] {
        let Query::Single(q) = parse_statement(src).expect(src) else {
            panic!("`{src}` is one query");
        };
        assert_eq!(q.clauses.last(), Some(&Clause::Finish), "`{src}`");
        assert!(!q.may_write(), "`{src}`");
    }
}

#[test]
fn finish_is_refused_elsewhere() {
    for src in [
        "FINISH",
        "MATCH (n) RETURN n FINISH",
        "MATCH (n) FINISH RETURN n",
        "CREATE (n) FINISH CREATE (m)",
        "CALL { MATCH (n) FINISH } RETURN 1 AS x",
        "MATCH (n) FINISH UNION MATCH (n) FINISH",
        "RETURN EXISTS { MATCH (n) FINISH } AS x",
        "FOREACH (x IN [1] | CREATE (:A) FINISH)",
    ] {
        assert!(parse_statement(src).is_err(), "`{src}`");
    }
    // And it is a name everywhere else.
    parse_statement("MATCH (finish) RETURN finish.finish AS finish").expect("a name");
}

#[test]
fn a_union_in_exists_is_an_exists_of_each() {
    let (a, b, c) = ("MATCH (n:A) RETURN 1 AS x", "MATCH (n:B) RETURN 1 AS x", "MATCH (n:C) RETURN 1 AS x");
    for word in ["UNION", "UNION ALL"] {
        assert_eq!(
            parse_expression(&format!("EXISTS {{ {a} {word} {b} {word} {c} }}")).expect("p"),
            parse_expression(&format!("EXISTS {{ {a} }} OR EXISTS {{ {b} }} OR EXISTS {{ {c} }}")).expect("p")
        );
    }
    assert_eq!(
        parse_expression(&format!("COUNT {{ {a} UNION ALL {b} }}")).expect("p"),
        parse_expression(&format!("COUNT {{ {a} }} + COUNT {{ {b} }}")).expect("p")
    );
    assert!(matches!(parse_expression(&format!("EXISTS {{ {a} }}")).expect("p"), Expr::ExistsSub(_)));
    assert!(matches!(parse_expression(&format!("COUNT {{ {a} }}")).expect("p"), Expr::CountSub(_)));
}

#[test]
fn a_union_that_is_none_or_is_not_answered_is_refused() {
    for src in [
        "EXISTS { MATCH (n:A) RETURN 1 AS x UNION MATCH (n:B) RETURN 1 AS y }",
        "EXISTS { MATCH (n:A) UNION MATCH (n:B) }",
        "EXISTS { (n)-->() UNION (n)<--() }",
        "EXISTS { MATCH (n:A) RETURN 1 AS x UNION CREATE (n) RETURN 1 AS x }",
        "EXISTS { MATCH (n:A) RETURN 1 AS x UNION MATCH (n) RETURN 1 AS x UNION ALL MATCH (n) RETURN 1 AS x }",
        "EXISTS { MATCH (n:A) RETURN 1 AS x UNION USE NAMESPACE 5 MATCH (n) RETURN 1 AS x }",
    ] {
        assert!(parse_expression(src).is_err(), "`{src}`");
    }
}

/// MANY ARMS are held to the limits every chain is.
#[test]
fn many_arms_are_a_shallow_chain() {
    on_a_sized_stack(|| {
        let arms = ["MATCH (n:A) RETURN 1 AS x"; 300];
        parse_expression(&format!("EXISTS {{ {} }}", arms.join(" UNION "))).expect("three hundred arms");
        parse_expression(&format!("COUNT {{ {} }}", arms.join(" UNION ALL "))).expect("three hundred arms");
    });
}
