//! `coalesce` answers its first argument that is not null and evaluates none
//! after it (ledger L-2642).
//!
//! Every argument was evaluated before the first non-null was picked, so a
//! later argument that raised refused the expression though its value was
//! never needed: `coalesce(size(toStringOrNull(v)), size(v))` over a number
//! or a boolean raised "size(): takes a string or list" from the second
//! argument, where the reference implementation answers the size of the
//! first. Held here: the arguments after the answer are not evaluated; an
//! error met before a non-null argument is still raised, left to right; all
//! null is null.

use engram_cypher::{EvalError, Scope, Value, eval, parse_expression};

fn answer(src: &str) -> Result<Value, EvalError> {
    let e = parse_expression(src).unwrap_or_else(|e| panic!("`{src}` must parse: {e}"));
    eval(&e, &Scope::default())
}

fn int(n: i64) -> Result<Value, EvalError> {
    Ok(Value::Int(n))
}

/// THE FINDING'S EXPRESSION ANSWERS OVER EVERY KIND OF VALUE: the size of
/// the value's text, and the second argument, which raises for a number and
/// a boolean, is never evaluated. A null value reaches the second argument,
/// whose size of null is null.
#[test]
fn the_findings_expression_answers_the_size_of_the_values_text() {
    for (v, want) in [("5", int(1)), ("'x'", int(1)), ("true", int(4)), ("false", int(5)), ("12345", int(5)), ("null", Ok(Value::Null))] {
        let src = format!("coalesce(size(toStringOrNull({v})), size({v}))");
        assert_eq!(answer(&src), want, "`{src}`");
    }
}

/// AN ARGUMENT AFTER THE FIRST THAT IS NOT NULL IS NOT EVALUATED, whatever
/// it would raise: a division by zero, an overflow, a function its argument
/// refuses.
#[test]
fn nothing_after_the_first_argument_that_is_not_null_is_evaluated() {
    for (src, want) in [
        ("coalesce(1, 1/0)", int(1)),
        ("coalesce(null, 2, 1/0)", int(2)),
        ("coalesce(null, null, 3, 9223372036854775807 + 1)", int(3)),
        ("coalesce('a', size(5))", Ok(Value::Str("a".to_string()))),
        ("coalesce(false, 1/0)", Ok(Value::Bool(false))),
    ] {
        assert_eq!(answer(src), want, "`{src}`");
    }
}

/// WHAT IS MET BEFORE AN ARGUMENT THAT IS NOT NULL STILL RAISES, left to
/// right: the error of the first argument evaluated that raises, though a
/// later argument is not null. All null is null.
#[test]
fn an_error_met_before_a_non_null_argument_still_raises() {
    assert_eq!(answer("coalesce(null, 1/0)"), Err(EvalError::DivisionByZero), "the second argument is reached");
    assert_eq!(answer("coalesce(null, 1/0, 1)"), Err(EvalError::DivisionByZero), "an error before the answer");
    assert!(
        matches!(answer("coalesce(size(5), 1/0)"), Err(EvalError::Type { ref what, .. }) if what.starts_with("size()")),
        "the first argument's error, not the second's: {:?}",
        answer("coalesce(size(5), 1/0)")
    );
    assert_eq!(answer("coalesce(null, null)"), Ok(Value::Null), "all null");
}

/// THE NAME IN ANY CASE TAKES THE SAME BRANCH: the parser names a call in
/// small letters, so `COALESCE` and `Coalesce` stop at their first argument
/// that is not null too, and what a later one would raise is never met.
#[test]
fn the_name_in_any_case_stops_at_the_first_argument_that_is_not_null() {
    for src in ["COALESCE(1, 1/0)", "Coalesce(1, 1/0)", "cOaLeScE(null, 1, size(5))"] {
        assert_eq!(answer(src), int(1), "`{src}`");
    }
    assert_eq!(answer("COALESCE(null, 1/0)"), Err(EvalError::DivisionByZero), "a reached argument still raises");
}
