//! `round(x)` sends a number half way between two whole ones up, as Neo4j's
//! manual has it: `round(-1.5)` is -1.0. It was sent away from zero, to -2.0.

use engram_cypher::{Scope, Value, eval, parse_expression};

fn float(src: &str) -> f64 {
    let e = parse_expression(src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
    match eval(&e, &Scope::default()) {
        Ok(Value::Float(f)) => f,
        other => panic!("`{src}`: {other:?}"),
    }
}

/// Bit for bit, so that -0.0 is not taken for 0.0.
fn rounds(cases: &[(&str, f64)]) {
    for (x, want) in cases {
        let got = float(&format!("round({x})"));
        assert_eq!(got.to_bits(), want.to_bits(), "round({x}): {got:?}, wanted {want:?}");
    }
}

#[test]
fn a_tie_goes_up_on_both_sides_of_zero() {
    rounds(&[
        ("0.5", 1.0),
        ("1.5", 2.0),
        ("2.5", 3.0),
        ("-1.5", -1.0),
        ("-2.5", -2.0),
        ("-1000000.5", -1_000_000.0),
        // And no negative zero.
        ("-0.5", 0.0),
        ("-0.4", 0.0),
        ("-0.0", 0.0),
    ]);
}

#[test]
fn what_is_no_tie_goes_to_the_nearer() {
    rounds(&[
        ("1.4", 1.0),
        ("1.6", 2.0),
        ("-1.4", -1.0),
        ("-1.51", -2.0),
        ("-0.6", -1.0),
        // The neighbours of a half, which adding a half to and cutting would
        // take over it.
        ("0.49999999999999994", 0.0),
        ("-0.5000000000000001", -1.0),
        ("-1.0e-300", 0.0),
    ]);
}

#[test]
fn a_large_number_is_itself() {
    rounds(&[
        ("4503599627370495.5", 4_503_599_627_370_496.0),
        ("-4503599627370495.5", -4_503_599_627_370_495.0),
        ("4503599627370497.0", 4_503_599_627_370_497.0),
        ("9007199254740993.0", 9_007_199_254_740_992.0),
        ("-1.0e300", -1.0e300),
    ]);
}

#[test]
fn what_is_no_number_to_round_is_itself() {
    assert!(float("round(0/0.0)").is_nan());
    rounds(&[("1/0.0", f64::INFINITY), ("-1/0.0", f64::NEG_INFINITY)]);
    // An integer is answered as a Float.
    rounds(&[("7", 7.0), ("-7", -7.0), ("0", 0.0)]);
    let null = eval(&parse_expression("round(null)").expect("parses"), &Scope::default());
    assert_eq!(null.expect("answers"), Value::Null);
}
