//! A Float where Cypher wants an integer is taken as Neo4j's run time takes it, and refused where Neo4j refuses it
//! (ledger L-2365).
//!
//! Neo4j truncates a Float toward zero, as Java's `(long)` cast does (NaN is 0, a value past an i64 saturates), at a
//! slice's bounds, `substring()`'s start and length, `left()`'s and `right()`'s length and `range()`'s start, end and
//! step. It refuses a Float as a list index and as a temporal's component, and a String or a Boolean at every one of
//! these sites. A slice's bounds and `substring()`'s start and length must also fit a 32-bit integer, an Integer as much
//! as a truncated Float.
//!
//! What mattered: the JavaScript driver sends every plain JS number as a Float, so an application's
//! `AlderNectar.recordHead` (`grown[size(grown) - $cap ..]`, `cap` a JS number) committed on Neo4j and was refused
//! by engram once a cursor's list was full ("type error in slice bound: got float"), a write lost to engram each time.
//!
//! Every answer below was measured on Neo4j 5.26.27 Community, 2026-11-29, as a constant `RETURN` with the value passed
//! as the parameter `$x`, as a driver passes it. A Float written as a literal is refused by Neo4j's compiler before it
//! runs; engram has no such pass yet, and these cases are the run time's.

use std::collections::BTreeMap;

use engram_cypher::{EvalError, ListAllowance, Scope, Value, VarMap, eval, parse_expression};

fn run(src: &str, x: Value) -> Result<Value, EvalError> {
    let mut params = BTreeMap::new();
    params.insert("x".to_string(), x);
    let vars = VarMap::new();
    let scope = Scope::over(&params, &vars, None, None);
    eval(&parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), &scope)
}

fn ints(xs: &[i64]) -> Value {
    Value::List(xs.iter().copied().map(Value::Int).collect::<Vec<_>>().into())
}

fn s(text: &str) -> Value {
    Value::Str(text.to_string())
}

/// What Neo4j answered, for a statement it took.
fn taken() -> Vec<(&'static str, Value, Value)> {
    vec![
        // An application's statement, its list full: 4 - 3.0 is 1.0, sliced from 1.
        (
            "CASE WHEN size([1, 2, 3, 4]) > $x THEN [1, 2, 3, 4][size([1, 2, 3, 4]) - $x ..] ELSE [1, 2, 3, 4] END",
            Value::Float(3.0),
            ints(&[2, 3, 4]),
        ),
        ("[1, 2, 3, 4][$x ..]", Value::Float(1.7), ints(&[2, 3, 4])),
        ("[1, 2, 3, 4][$x ..]", Value::Float(-1.7), ints(&[4])),
        ("[1, 2, 3, 4][$x ..]", Value::Float(f64::NAN), ints(&[1, 2, 3, 4])),
        ("[1, 2, 3, 4][$x ..]", Value::Float(-2_147_483_648.9), ints(&[1, 2, 3, 4])),
        ("[1, 2, 3, 4][$x ..]", Value::Int(-2_147_483_648), ints(&[1, 2, 3, 4])),
        ("[1, 2, 3, 4][.. $x]", Value::Float(2.5), ints(&[1, 2])),
        ("substring('abcd', $x)", Value::Float(1.0), s("bcd")),
        ("substring('abcd', $x)", Value::Float(1.7), s("bcd")),
        ("substring('abcd', $x)", Value::Float(9.5), s("")),
        ("substring('abcd', 1, $x)", Value::Float(2.7), s("bc")),
        ("left('abcd', $x)", Value::Float(2.0), s("ab")),
        ("left('abcd', $x)", Value::Float(2.7), s("ab")),
        ("left('abcd', $x)", Value::Float(-0.5), s("")),
        ("left('abcd', $x)", Value::Float(f64::NAN), s("")),
        ("left('abcd', $x)", Value::Float(f64::INFINITY), s("abcd")),
        ("left('abcd', $x)", Value::Int(3_000_000_000), s("abcd")),
        ("right('abcd', $x)", Value::Float(2.7), s("cd")),
        ("range(0, $x)", Value::Float(3.0), ints(&[0, 1, 2, 3])),
        ("range(0, $x)", Value::Float(3.7), ints(&[0, 1, 2, 3])),
        ("range($x, 3)", Value::Float(0.5), ints(&[0, 1, 2, 3])),
        ("range($x, 3)", Value::Float(f64::INFINITY), ints(&[])),
        ("range(0, 3, $x)", Value::Float(1.5), ints(&[0, 1, 2, 3])),
        ("range(0, 3, $x)", Value::Float(f64::INFINITY), ints(&[0])),
        ("range(0, -3, $x)", Value::Float(f64::NEG_INFINITY), ints(&[0])),
    ]
}

/// What Neo4j refused, and why (its words).
fn refused() -> Vec<(&'static str, Value, &'static str)> {
    vec![
        ("[1, 2, 3, 4][$x ..]", s("1"), "expected Integer but was String"),
        ("[1, 2, 3, 4][$x ..]", Value::Bool(true), "expected Integer but was Boolean"),
        ("[1, 2, 3, 4][$x ..]", Value::Float(f64::INFINITY), "Expected an integer between -2147483648 and 2147483647"),
        ("[1, 2, 3, 4][$x ..]", Value::Float(3_000_000_000.0), "Expected an integer between -2147483648 and 2147483647"),
        ("[1, 2, 3, 4][$x ..]", Value::Int(3_000_000_000), "Expected an integer between -2147483648 and 2147483647"),
        ("[1, 2, 3, 4][$x ..]", Value::Int(-2_147_483_649), "Expected an integer between -2147483648 and 2147483647"),
        ("[1, 2, 3, 4][$x]", Value::Float(1.0), "Cannot access a list using an non-integer number index"),
        ("[1, 2, 3, 4][$x]", s("1"), "list index must be given as Integer, but was String"),
        ("substring('abcd', $x)", Value::Float(f64::INFINITY), "Expected an integer between -2147483648 and 2147483647"),
        ("substring('abcd', 1, $x)", Value::Float(f64::INFINITY), "Expected an integer between -2147483648 and 2147483647"),
        ("substring('abcd', $x)", Value::Int(3_000_000_000), "Expected an integer between -2147483648 and 2147483647"),
        ("substring('abcd', $x)", Value::Float(-1.0), "Cannot handle negative start index nor negative length"),
        ("substring('abcd', $x)", s("1"), "expected Integer but was String"),
        ("left('abcd', $x)", Value::Float(-1.0), "Cannot handle negative start index nor negative length"),
        ("left('abcd', $x)", s("2"), "expected Integer but was String"),
        ("range(0, $x)", s("3"), "expected Integer but was String"),
        ("range(0, 3, $x)", Value::Float(0.5), "Step argument to 'range()' cannot be zero"),
        ("date({year: $x, month: 1, day: 2})", Value::Float(2026.0), "year must be an integer value, but was a DoubleValue"),
    ]
}

#[test]
fn a_float_is_taken_where_neo4j_takes_one_and_answered_as_neo4j_answers() {
    for (src, x, want) in taken() {
        let shown = format!("{x:?}");
        match run(src, x) {
            Ok(got) => assert_eq!(got, want, "`{src}` with $x = {shown}"),
            Err(e) => panic!("`{src}` with $x = {shown} was refused ({e}); Neo4j answers {want:?}"),
        }
    }
}

#[test]
fn what_neo4j_refuses_is_refused_as_an_error_of_the_value() {
    for (src, x, neo4j) in refused() {
        let shown = format!("{x:?}");
        match run(src, x) {
            Ok(got) => panic!("`{src}` with $x = {shown} answered {got:?}; Neo4j refuses it: {neo4j}"),
            // An error of the value, as every other refusal at these sites is: the statement's fault, and the batch
            // paths decline or skip it as they do any other.
            Err(e) => assert!(e.is_of_a_value(), "`{src}` with $x = {shown}: {e} is not an error of the value"),
        }
    }
}

/// `range()` is charged for the list it would build before it builds anything, and a Float bound is charged for the
/// list it truncates to: no Float reaches `range()` past the statement's list allowance.
#[test]
fn a_range_with_a_float_bound_is_charged_before_it_builds() {
    let _allowance = ListAllowance::install(Some(1_000));
    for x in [Value::Float(1e12), Value::Int(1_000_000_000_000)] {
        let shown = format!("{x:?}");
        match run("range(0, $x)", x) {
            Err(EvalError::ListBudget { what }) => {
                assert!(what.contains("range() of 1000000000001 values"), "$x = {shown}: {what}");
            }
            other => panic!("range(0, $x) with $x = {shown} past the allowance: {other:?}"),
        }
    }
    assert_eq!(run("range(0, $x)", Value::Float(3.9)).ok(), Some(ints(&[0, 1, 2, 3])));
}

/// A Float WRITTEN in the statement where a built-in wants an integer is refused, as Neo4j refuses it before the
/// statement runs ("Type mismatch: expected Integer but was Float") and as the openCypher TCK's List11 does for
/// `range()`; the same value given as a parameter is taken, truncated (above). Negated literals are literals.
#[test]
fn a_float_written_where_an_integer_is_wanted_is_refused_as_neo4j_refuses_it() {
    for src in [
        "range(0, 1.1)",
        "range(1.1, 3)",
        "range(-1.1, 1, 1)",
        "range(-0.0, 1, 1)",
        "range(0, 1, 1.1)",
        "range(0, 1, -1.1)",
        "[1, 2, 3][1.5 ..]",
        "[1, 2, 3][.. -0.0]",
        "substring('abcd', 1.0)",
        "substring('abcd', 1, 2.0)",
        "left('abcd', 2.0)",
        "right('abcd', -2.5)",
    ] {
        match run(src, Value::Null) {
            Err(e) => assert!(e.is_of_a_value(), "`{src}`: {e} is not an error of the value"),
            Ok(v) => panic!("`{src}` answered {v:?}; Neo4j refuses it before it runs"),
        }
    }
    // A Float written where no integer is wanted is no concern of this.
    assert_eq!(run("range(0, 2)[0] + 1.5", Value::Null).ok(), Some(Value::Float(1.5)));
    assert_eq!(run("[1.5, 2.5][1]", Value::Null).ok(), Some(Value::Float(2.5)));
}
