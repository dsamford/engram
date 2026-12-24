//! Every place the evaluator turns a float into text writes it the way
//! Neo4j does (ledger L-2259): `toString`, `toStringOrNull`, and `+` with a
//! string on either side. And `toFloat` reads back whatever was written.
//!
//! The answers here were measured on Neo4j 5.26.27 with constant
//! expressions, 2026-11-11. The function itself (`engram_cypher::float_text`)
//! holds the full list and the read-back property beside its source; this
//! file holds the SITES: a site that writes a float some other way fails
//! here whatever the function does.

use engram_cypher::{Scope, Value, eval, parse_expression};

fn v(src: &str) -> Value {
    eval(&parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), &Scope::default())
        .unwrap_or_else(|e| panic!("eval `{src}`: {e}"))
}

fn s(text: &str) -> Value {
    Value::Str(text.to_string())
}

/// A float as Cypher source, and what Neo4j answered for `toString` of it.
const MEASURED: &[(&str, &str)] = &[
    ("3.0", "3.0"),
    ("-0.0", "-0.0"),
    ("0.0", "0.0"),
    ("1.5", "1.5"),
    ("100.0", "100.0"),
    ("1e21", "1.0E21"),
    ("1e7", "1.0E7"),
    ("9999999.0", "9999999.0"),
    ("12345678.9", "1.23456789E7"),
    ("0.001", "0.001"),
    ("0.0001", "1.0E-4"),
    ("1e-7", "1.0E-7"),
    ("0.1 + 0.2", "0.30000000000000004"),
    ("1.0 / 3", "0.3333333333333333"),
    ("1e23", "1.0E23"),
    ("4.9e-324", "4.9E-324"),
    ("8.41e21", "8.41E21"),
    ("2.82879384806159E17", "2.82879384806159E17"),
    ("-1.5e10", "-1.5E10"),
    ("-7.0", "-7.0"),
    ("toFloat(7)", "7.0"),
    ("1.0 / 0.0", "Infinity"),
    ("-1.0 / 0.0", "-Infinity"),
    ("0.0 / 0.0", "NaN"),
];

#[test]
fn every_site_writes_a_float_as_neo4j_does() {
    for (f, text) in MEASURED {
        assert_eq!(v(&format!("toString({f})")), s(text), "toString({f})");
        assert_eq!(v(&format!("toStringOrNull({f})")), s(text), "toStringOrNull({f})");
        assert_eq!(v(&format!("'x' + ({f})")), s(&format!("x{text}")), "'x' + ({f})");
        assert_eq!(v(&format!("({f}) + 'x'")), s(&format!("{text}x")), "({f}) + 'x'");
    }
}

/// An integer is written as it was: no point, no exponent.
#[test]
fn an_integer_is_written_as_an_integer() {
    assert_eq!(v("toString(3)"), s("3"));
    assert_eq!(v("toStringOrNull(-7)"), s("-7"));
    assert_eq!(v("'x' + 10000000"), s("x10000000"));
    assert_eq!(v("9007199254740993 + 'x'"), s("9007199254740993x"));
}

/// `toFloat` reads back what `toString` wrote: the same float for every
/// measured value, and the three names.
#[test]
fn to_float_reads_back_what_to_string_wrote() {
    for (f, text) in MEASURED {
        if *text == "NaN" {
            continue;
        }
        assert_eq!(v(&format!("toFloat(toString({f})) = ({f})")), Value::Bool(true), "{f} by way of {text}");
        assert_eq!(v(&format!("toFloat('{text}') = ({f})")), Value::Bool(true), "toFloat('{text}')");
    }
    assert_eq!(v("toString(toFloat('NaN'))"), s("NaN"));
    assert_eq!(v("toString(toFloat('Infinity'))"), s("Infinity"));
    assert_eq!(v("toString(toFloat('-Infinity'))"), s("-Infinity"));
    assert_eq!(v("toFloat('1.0E7')"), Value::Float(1e7));
    assert_eq!(v("toFloat('4.9E-324')"), Value::Float(f64::from_bits(1)));
}
