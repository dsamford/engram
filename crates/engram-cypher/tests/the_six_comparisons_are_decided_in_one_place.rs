//! The six comparisons (`=`, `<>`, `<`, `<=`, `>`, `>=`) are decided by
//! one function, `eval::comparison`, which the evaluator answers by and the
//! graph crate's column-at-a-time evaluator calls (ledger L-2261). A copy
//! of the arms in that crate lacked the NaN rule and kept a stored NaN
//! under `>=` and `<=`.
//!
//! A NaN is unordered: every ordering comparison of a NaN with a number is
//! False, `=` is never True of it, and a NaN against a non-number is a
//! comparison across kinds (Null). Neo4j 5.26.27 answers the same on all
//! sixteen lines below (measured with constant expressions on a production
//! server, 2026-11-11).

use engram_cypher::ast::BinOp;
use engram_cypher::eval::comparison;
use engram_cypher::{Scope, Value, eval, parse_expression};

fn v(src: &str) -> Value {
    eval(&parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), &Scope::default())
        .unwrap_or_else(|e| panic!("eval `{src}`: {e}"))
}

const NAN: &str = "(0.0 / 0.0)";

/// The sixteen measured lines: an expression over `nan`, and what Neo4j and
/// this engine both answer (`None`: Null).
const MEASURED: &[(&str, Option<bool>)] = &[
    ("nan >= 1", Some(false)),
    ("nan > 1", Some(false)),
    ("nan < 1", Some(false)),
    ("nan <= 1", Some(false)),
    ("1 <= nan", Some(false)),
    ("1 < nan", Some(false)),
    ("1 >= nan", Some(false)),
    ("1 > nan", Some(false)),
    ("nan = nan", Some(false)),
    ("nan >= nan", Some(false)),
    ("nan <= nan", Some(false)),
    ("nan <> nan", Some(true)),
    ("nan <> 1", Some(true)),
    ("nan >= 9007199254740992.0", Some(false)),
    ("nan > 'a'", None),
    ("nan IN [nan]", Some(false)),
];

#[test]
fn a_nan_answers_as_neo4j_measured() {
    for (expression, want) in MEASURED {
        let got = v(&expression.replace("nan", NAN));
        let want = want.map_or(Value::Null, Value::Bool);
        assert_eq!(got, want, "{expression}");
    }
}

/// The function itself, with a NaN on either side of each ordering
/// operator, against an integer, a float, an infinity and a NaN: False. And
/// against a non-number: Null, as any comparison across kinds.
#[test]
fn the_function_holds_a_nan_unordered_on_either_side() {
    let nan = Value::Float(f64::NAN);
    let negated = Value::Float(-f64::NAN);
    for a_nan in [&nan, &negated] {
        for number in [Value::Int(1), Value::Float(1.5), Value::Float(f64::INFINITY), Value::Float(f64::NEG_INFINITY), nan.clone()] {
            for op in [BinOp::Lt, BinOp::Le, BinOp::Gt, BinOp::Ge] {
                assert_eq!(comparison(op, a_nan, &number), Some(Value::Bool(false)), "NaN {op:?} {number:?}");
                assert_eq!(comparison(op, &number, a_nan), Some(Value::Bool(false)), "{number:?} {op:?} NaN");
            }
            assert_eq!(comparison(BinOp::Eq, a_nan, &number), Some(Value::Bool(false)), "NaN = {number:?}");
            assert_eq!(comparison(BinOp::Neq, &number, a_nan), Some(Value::Bool(true)), "{number:?} <> NaN");
        }
        for other in [Value::Str("a".into()), Value::Bool(true), Value::Null] {
            for op in [BinOp::Lt, BinOp::Le, BinOp::Gt, BinOp::Ge] {
                assert_eq!(comparison(op, a_nan, &other), Some(Value::Null), "NaN {op:?} {other:?}");
                assert_eq!(comparison(op, &other, a_nan), Some(Value::Null), "{other:?} {op:?} NaN");
            }
        }
    }
}

/// The evaluator's answer IS the function's, over a matrix of values of
/// every comparable kind, and no operator but the six is a comparison.
#[test]
fn the_evaluator_answers_by_the_function() {
    let values = [
        "null",
        "true",
        "false",
        "0",
        "-0.0",
        "1",
        "1.0",
        "2.5",
        "9007199254740993",
        "9007199254740992.0",
        NAN,
        "(1.0 / 0.0)",
        "'a'",
        "'b'",
        "''",
        "[1, 2]",
        "[1, null]",
        "{a: 1}",
        "date('2026-01-01')",
        "date('2026-01-02')",
        "datetime('2026-01-01T00:00:00Z')",
        "datetime('2026-01-01T01:00:00+01:00')",
        "localtime('10:00')",
        "duration('P1D')",
    ];
    let ops = [(BinOp::Eq, "="), (BinOp::Neq, "<>"), (BinOp::Lt, "<"), (BinOp::Le, "<="), (BinOp::Gt, ">"), (BinOp::Ge, ">=")];
    for a in values {
        for b in values {
            for (op, text) in ops {
                let by_the_function = comparison(op, &v(a), &v(b)).unwrap_or_else(|| panic!("{text} is a comparison"));
                // A NaN is never equal to itself, so two answers are compared
                // as text.
                assert_eq!(format!("{:?}", v(&format!("{a} {text} {b}"))), format!("{by_the_function:?}"), "{a} {text} {b}");
            }
        }
    }
    for op in [BinOp::Add, BinOp::Sub, BinOp::Mul, BinOp::Div, BinOp::Mod, BinOp::Pow, BinOp::Regex, BinOp::StartsWith, BinOp::EndsWith, BinOp::Contains] {
        assert_eq!(comparison(op, &Value::Int(1), &Value::Int(2)), None, "{op:?} is no comparison");
    }
}
