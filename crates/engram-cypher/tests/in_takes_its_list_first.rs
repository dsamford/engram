//! `IN` takes its list first (ledger L-2644): a null list is unknown and an
//! empty one false whatever the left side is, and the left side is not
//! evaluated; against a list with a member it is, and what it raises is
//! raised.
//!
//! The left side was evaluated first, so `size(5) IN []` raised where the
//! reference implementation answers false, and `size(5) IN null` where it
//! answers null: its IN evaluates the list, answers a null or an empty one
//! alone, and only then the left side. Held here: those answers; that a list
//! with a member still asks the left side, and raises what it raises; and
//! that the list, a list literal's every member included, is evaluated before
//! the left side, so of two errors the list's is raised.
//!
//! A right side that is no list is a list of that one value, as the
//! reference implementation takes it when the statement runs: `5 IN 5` is
//! true and `'x' IN 'xyz'` false. It was refused, `right side is integer`, and
//! this file held that refusal; the ruling of 2026-12-22 on the reference's
//! answers is why it holds the one value now.

use engram_cypher::{EvalError, Scope, Value, VarMap, eval, parse_expression};

fn answer(src: &str) -> Result<Value, EvalError> {
    let e = parse_expression(src).unwrap_or_else(|e| panic!("`{src}` must parse: {e}"));
    eval(&e, &Scope::default())
}

const T: Result<Value, EvalError> = Ok(Value::Bool(true));
const F: Result<Value, EvalError> = Ok(Value::Bool(false));
const NULL: Result<Value, EvalError> = Ok(Value::Null);
const DIV: Result<Value, EvalError> = Err(EvalError::DivisionByZero);

fn refused_by_size(r: &Result<Value, EvalError>) -> bool {
    matches!(r, Err(EvalError::Type { what, .. }) if what.starts_with("size()"))
}

/// A NULL OR AN EMPTY LIST DECIDES ALONE: the left side, which would raise,
/// is not evaluated.
#[test]
fn a_null_or_an_empty_list_decides_without_the_left_side() {
    for (src, want) in [
        ("size(5) IN []", F),
        ("size(5) IN null", NULL),
        ("1/0 IN []", F),
        ("(9223372036854775807 + 1) IN null", NULL),
        ("null IN []", F),
        ("null IN null", NULL),
        ("NOT (size(true) IN [])", T),
        ("(size(5) IN null) IS NULL", T),
    ] {
        assert_eq!(answer(src), want, "`{src}`");
    }
}

/// A LIST WITH A MEMBER ASKS THE LEFT SIDE, and what it raises is raised; a
/// left side that answers is tested as before.
#[test]
fn a_list_with_a_member_asks_the_left_side() {
    assert!(refused_by_size(&answer("size(5) IN [1]")), "{:?}", answer("size(5) IN [1]"));
    assert_eq!(answer("1/0 IN [1, 2]"), DIV);
    assert_eq!(answer("size('ab') IN [2, 3]"), T);
    assert_eq!(answer("size('ab') IN [3]"), F);
    assert_eq!(answer("null IN [1]"), NULL);
    assert_eq!(answer("1 IN [2, null]"), NULL);
}

/// THE LIST IS EVALUATED BEFORE THE LEFT SIDE: a list literal's every member,
/// so of two errors the list's is raised.
#[test]
fn the_list_is_evaluated_before_the_left_side() {
    assert_eq!(answer("1 IN [1, 1/0]"), DIV, "a list literal is evaluated whole, an early member or not");
    assert!(refused_by_size(&answer("1/0 IN [size(5)]")), "the list's error, not the left side's: {:?}", answer("1/0 IN [size(5)]"));
}

/// [`answer`] with `$x` bound to `x`: a value that is no list arrives as a
/// parameter's, not written in the statement.
fn with_x(src: &str, x: Value) -> Result<Value, EvalError> {
    let params = std::collections::BTreeMap::from([("x".to_string(), x)]);
    let vars = VarMap::new();
    let e = parse_expression(src).unwrap_or_else(|e| panic!("`{src}` must parse: {e}"));
    eval(&e, &Scope::over(&params, &vars, None, None))
}

/// A RIGHT SIDE THAT IS NO LIST IS A LIST OF THAT ONE VALUE, as the reference
/// implementation answers it when the statement runs (2026-12-22): equal,
/// true; unequal, false; a string is one value, not its characters; a map is
/// one value. It has a member, so the left side is asked, and what it raises
/// is raised; a null left side is unknown, and a null right side stays null.
/// This replaces the refusal, `right side is integer`, this test held before
/// the ruling.
#[test]
fn a_right_side_that_is_no_list_is_a_list_of_that_one_value() {
    let map = Value::Map(std::collections::BTreeMap::from([("k".to_string(), Value::Int(5))]));
    for (src, x, want) in [
        ("5 IN $x", Value::Int(5), T),
        ("5 IN $x", Value::Int(6), F),
        ("5 IN $x", Value::Float(5.0), T),
        ("'x' IN $x", Value::Str("xyz".to_string()), F),
        ("'xyz' IN $x", Value::Str("xyz".to_string()), T),
        ("5 IN $x", map, F),
        ("true IN $x", Value::Bool(true), T),
        ("null IN $x", Value::Int(5), NULL),
        ("NOT (5 IN $x)", Value::Int(6), T),
        ("5 IN toInteger($x)", Value::Str("5".to_string()), T),
        ("size(5) IN $x", Value::Null, NULL),
    ] {
        assert_eq!(with_x(src, x.clone()), want, "`{src}` with $x {x:?}");
    }
    assert_eq!(with_x("1/0 IN $x", Value::Int(5)), DIV, "the one value is a member: the left side is asked");
}

/// A LITERAL THAT IS NO LIST IS STILL REFUSED, before anything of the `IN` is
/// evaluated, as the reference refuses it before the statement runs (the
/// openCypher TCK's List5 [42]); null is no such literal.
#[test]
fn a_literal_that_is_no_list_is_refused_before_anything_is_evaluated() {
    for src in ["1 IN true", "1 IN 123", "1 IN 123.4", "1 IN 'foo'", "1 IN {x: []}", "1 IN -5", "1/0 IN 5", "null IN 5"] {
        assert!(matches!(answer(src), Err(EvalError::Type { .. })), "`{src}`: {:?}", answer(src));
    }
    assert_eq!(answer("1 IN null"), NULL, "a null is no such literal");
}
