//! `nullIf(a, b)` is `CASE WHEN a = b THEN null ELSE a END` (ledger L-2644),
//! as the reference implementation rewrites it before planning.
//!
//! engram had no `nullIf`: a statement calling it was refused as calling an
//! unknown function. Held here: the parser writes the call as that CASE, in
//! any case of its name; the answers follow Cypher's equality, so a null on
//! either side answers `a`, NaN equals nothing, `1` equals `1.0`, and lists
//! are compared member by member, a null member making the comparison
//! unknown; and a call with another number of arguments is refused by name.

use engram_cypher::{EvalError, Scope, Value, eval, parse_expression};

fn answer(src: &str) -> Result<Value, EvalError> {
    let e = parse_expression(src).unwrap_or_else(|e| panic!("`{src}` must parse: {e}"));
    eval(&e, &Scope::default())
}

fn int(n: i64) -> Result<Value, EvalError> {
    Ok(Value::Int(n))
}

/// THE CALL IS THE CASE: parsed, in any case of its name, to the expression
/// the reference implementation rewrites it to, `a` written twice.
#[test]
fn the_call_is_parsed_as_the_case_it_stands_for() {
    let case = parse_expression("CASE WHEN a.x = b THEN null ELSE a.x END").expect("parses");
    for src in ["nullIf(a.x, b)", "NULLIF(a.x, b)", "NullIf(a.x, b)"] {
        assert_eq!(parse_expression(src).expect("parses"), case, "`{src}`");
    }
}

/// THE ANSWERS ARE CYPHER'S EQUALITY'S: null where `a = b` is true, and `a`
/// where it is false or unknown.
#[test]
fn null_where_the_two_are_equal_and_the_first_otherwise() {
    let list = |xs: Vec<Value>| Ok(Value::List(xs.into()));
    for (src, want) in [
        ("nullIf(5, 5)", Ok(Value::Null)),
        ("nullIf(5, 6)", int(5)),
        ("nullIf('a', 'a')", Ok(Value::Null)),
        ("nullIf('1', 1)", Ok(Value::Str("1".to_string()))),
        // A null on either side: the comparison is unknown, and `a` answers.
        ("nullIf(null, 5)", Ok(Value::Null)),
        ("nullIf(5, null)", int(5)),
        ("nullIf(null, null)", Ok(Value::Null)),
        // Mixed numbers are equal by value.
        ("nullIf(1, 1.0)", Ok(Value::Null)),
        ("nullIf(1.0, 1)", Ok(Value::Null)),
        ("nullIf(1, 1.5)", int(1)),
        // Lists member by member; a null member leaves the comparison unknown.
        ("nullIf([1, 2], [1, 2])", Ok(Value::Null)),
        ("nullIf([1], [1.0])", Ok(Value::Null)),
        ("nullIf([1, 2], [1, 3])", list(vec![Value::Int(1), Value::Int(2)])),
        ("nullIf([1, null], [1, null])", list(vec![Value::Int(1), Value::Null])),
        ("nullIf(true, false)", Ok(Value::Bool(true))),
    ] {
        assert_eq!(answer(src), want, "`{src}`");
    }
    // NaN equals nothing, itself included: `a` answers.
    match answer("nullIf(sqrt(-1), sqrt(-1))") {
        Ok(Value::Float(f)) => assert!(f.is_nan(), "NaN answered {f}"),
        other => panic!("`nullIf(sqrt(-1), sqrt(-1))` answered {other:?}"),
    }
}

/// AN ERROR OF EITHER ARGUMENT IS RAISED: both are compared.
#[test]
fn an_error_of_either_argument_is_raised() {
    assert_eq!(answer("nullIf(1/0, 1)"), Err(EvalError::DivisionByZero));
    assert_eq!(answer("nullIf(1, 1/0)"), Err(EvalError::DivisionByZero));
}

/// ANOTHER NUMBER OF ARGUMENTS IS REFUSED BY NAME, never taken for another
/// function or for null.
#[test]
fn another_number_of_arguments_is_refused_by_name() {
    for src in ["nullIf(1)", "nullIf(1, 2, 3)"] {
        assert!(
            matches!(answer(src), Err(EvalError::Function { ref name, .. }) if name == "nullif"),
            "`{src}`: {:?}",
            answer(src)
        );
    }
}
