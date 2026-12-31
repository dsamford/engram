//! Neo4j's extended simple CASE: after WHEN a value, an operator with its
//! value, `IS [NOT] NULL`, `IS [NOT] TYPED T`, or several of them between
//! commas. It is the searched CASE it stands for.

use engram_cypher::{Expr, Scope, Value, eval, parse_expression};

fn v(src: &str) -> Value {
    let e = parse_expression(src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
    eval(&e, &Scope::default()).unwrap_or_else(|e| panic!("`{src}`: {e}"))
}

fn text(s: &str) -> Value {
    Value::Str(s.to_string())
}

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
fn it_is_the_searched_case_it_stands_for() {
    for (extended, searched) in [
        ("CASE n.x WHEN > 3 THEN 1 END", "CASE WHEN n.x > 3 THEN 1 END"),
        ("CASE n.x WHEN IS NOT NULL THEN 1 ELSE 2 END", "CASE WHEN n.x IS NOT NULL THEN 1 ELSE 2 END"),
        ("CASE n.x WHEN 1, < 0 THEN 'a' END", "CASE WHEN n.x = 1 OR n.x < 0 THEN 'a' END"),
        ("CASE n.x WHEN IS TYPED INTEGER THEN 1 END", "CASE WHEN n.x IS TYPED INTEGER THEN 1 END"),
    ] {
        assert_eq!(parse_expression(extended).expect(extended), parse_expression(searched).expect(searched));
    }
}

/// A CASE WITH NO EXTENDED ARM is the simple form it always was, one inside an
/// extended one included.
#[test]
fn a_simple_case_is_left_as_it_was() {
    for src in [
        "CASE x WHEN 1 THEN 'a' WHEN 2 THEN 'b' END",
        "CASE x WHEN f(1, 2) THEN [1, 2] ELSE 3 END",
        "CASE x WHEN 1 THEN CASE y WHEN > 1 THEN 2 END END",
    ] {
        assert!(matches!(parse_expression(src).expect(src), Expr::Case { subject: Some(_), .. }), "`{src}`");
    }
}

#[test]
fn every_test_is_answered_as_its_operator() {
    for (src, want) in [
        ("CASE 5 WHEN > 9 THEN 'a' WHEN >= 5 THEN 'b' END", text("b")),
        ("CASE 5 WHEN <> 5 THEN 'a' WHEN = 5 THEN 'b' END", text("b")),
        ("CASE 'larch' WHEN STARTS WITH 'la' THEN 'a' END", text("a")),
        ("CASE 'larch' WHEN ENDS WITH 'ch' THEN 'a' END", text("a")),
        ("CASE 'larch' WHEN =~ 'l.*h' THEN 'a' END", text("a")),
        ("CASE 5 WHEN 1, 5 THEN 'a' ELSE 'b' END", text("a")),
        ("CASE 5 WHEN IS NOT TYPED INTEGER, = 7 THEN 'a' ELSE 'b' END", text("b")),
        ("CASE 1.5 WHEN IS TYPED INTEGER | FLOAT THEN 'a' END", text("a")),
        ("CASE 5 WHEN > 9 THEN 'a' END", Value::Null),
    ] {
        assert_eq!(v(src), want, "`{src}`");
    }
}

/// A NULL SUBJECT equals nothing and is found by IS NULL alone.
#[test]
fn a_null_subject_is_found_by_is_null() {
    assert_eq!(v("CASE null WHEN null THEN 1 WHEN > 0 THEN 2 WHEN IS NULL THEN 3 END"), Value::Int(3));
}

/// A SUBJECT THAT DRAWS IS DRAWN ONCE: a draw is under a half or not.
#[test]
fn a_subject_that_draws_is_drawn_once() {
    for _ in 0..200 {
        assert_eq!(v("CASE rand() WHEN < 0.5 THEN 1 WHEN >= 0.5 THEN 1 ELSE 0 END"), Value::Int(1));
    }
}

/// THE NAME IT IS BOUND BY HIDES NO VARIABLE of the statement, whatever the
/// statement calls its own, and one drawn CASE inside another reads its own.
#[test]
fn the_bound_subject_hides_no_variable() {
    for name in ["case subject", "case", "s"] {
        let mut scope = Scope::default();
        scope.bind(name, Value::Int(7));
        let src = format!("CASE rand() WHEN >= 0 THEN `{name}` ELSE 0 END");
        let e = parse_expression(&src).unwrap_or_else(|e| panic!("{src:?}: {e}"));
        assert_eq!(eval(&e, &scope).unwrap_or_else(|e| panic!("{src:?}: {e}")), Value::Int(7), "{src:?}");
    }
    // The name itself is one nobody can write.
    for name in ["\u{0}case", "\u{0}case_"] {
        let src = format!("CASE rand() WHEN >= 0 THEN `{name}` ELSE 0 END");
        assert!(parse_expression(&src).is_err(), "{src:?}");
    }
    let nested = "CASE rand() WHEN >= 0 THEN CASE rand() + 10 WHEN >= 10 THEN 1 ELSE 0 END ELSE 2 END";
    assert_eq!(v(nested), Value::Int(1));
}

#[test]
fn what_neo4j_refuses_is_refused() {
    for src in [
        "CASE WHEN > 3 THEN 1 END",
        "CASE x WHEN IS :: INTEGER THEN 1 END",
        "CASE x WHEN CONTAINS 'a' THEN 1 END",
        "CASE x WHEN > THEN 1 END",
        "CASE x WHEN 1, THEN 1 END",
    ] {
        assert!(parse_expression(src).is_err(), "`{src}`");
    }
}

/// NESTED IN ONE ANOTHER'S SUBJECT it is held to what a parse may copy.
#[test]
fn a_nest_of_subjects_is_held_to_the_bound_on_copies() {
    on_a_sized_stack(|| {
        let nest = |n: usize| format!("{}x{}", "CASE ".repeat(n), " WHEN > 1, < 0 THEN 1 ELSE 2 END".repeat(n));
        parse_expression(&nest(3)).expect("three levels");
        assert!(parse_expression(&nest(30)).is_err());
    });
}

/// `IS TYPED` is `IS ::` in words.
#[test]
fn is_typed_is_is_colons() {
    assert_eq!(parse_expression("x IS TYPED STRING").expect("p"), parse_expression("x IS :: STRING").expect("p"));
    assert_eq!(parse_expression("x IS NOT TYPED STRING").expect("p"), parse_expression("x IS NOT :: STRING").expect("p"));
}
