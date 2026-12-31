//! One `_` between two digits sets them apart and says nothing, as in Neo4j, and the least integer is written with its
//! sign. What is no such number is refused as it was.

use std::collections::BTreeMap;

use engram_cypher::{Scope, Value, VarMap, eval, parse_any, parse_expression};

fn run(src: &str) -> Value {
    let (params, vars) = (BTreeMap::new(), VarMap::new());
    let scope = Scope::over(&params, &vars, None, None);
    eval(&parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), &scope).unwrap_or_else(|e| panic!("`{src}`: {e}"))
}

#[test]
fn an_underscore_between_digits_says_nothing() {
    for (src, want) in [
        ("1_000", Value::Int(1_000)),
        ("1_0_0", Value::Int(100)),
        ("-1_000", Value::Int(-1_000)),
        ("0x_1F", Value::Int(31)),
        ("0xF_F", Value::Int(255)),
        ("0o1_7", Value::Int(15)),
        ("0o_17", Value::Int(15)),
        ("1_0.2_5", Value::Float(10.25)),
        (".2_5", Value::Float(0.25)),
        ("1_0e1_0", Value::Float(1e11)),
        ("9_223_372_036_854_775_807", Value::Int(i64::MAX)),
    ] {
        assert_eq!(run(src), want, "`{src}`");
    }
    // A name may begin with one, and a range is no number.
    assert!(parse_any("WITH 1 AS _1 RETURN _1 AS r").is_ok());
    assert!(parse_any("MATCH (a)-[:R*1..2]->(b) RETURN b").is_ok());
    assert_eq!(parse_any("MATCH (a)-[:R*1_0..2_0]->(b) RETURN b"), parse_any("MATCH (a)-[:R*10..20]->(b) RETURN b"));
    for src in ["1_", "1__0", "1_x", "0x_", "0x1__F", "0o_", "0o_8", "1e_5", "1_.5", "1_e5"] {
        assert!(parse_expression(src).is_err(), "`{src}` was read");
    }
}

#[test]
fn the_least_integer_is_written_with_its_sign() {
    for src in [
        "-9223372036854775808",
        "- 9223372036854775808",
        "-9_223_372_036_854_775_808",
        "(-9223372036854775808)",
        "0 + -9223372036854775808",
        "[-9223372036854775808][0]",
        "-9223372036854775807 - 1",
    ] {
        assert_eq!(run(src), Value::Int(i64::MIN), "`{src}`");
    }
    // Without its sign, or with another before it, it is past the greatest integer.
    for src in ["9223372036854775808", "0 - 9223372036854775808", "+9223372036854775808", "-9223372036854775809", "-(9223372036854775808)"] {
        let e = parse_expression(src).map(|_| ()).expect_err(src).to_string();
        assert!(e.contains("malformed number `92233720368547758"), "`{src}`: {e}");
    }
    // In hex and in octal it is read, and refused, wherever the decimal is; and the greatest is read without a sign.
    let ways = ["0x8000000000000000", "0X8000_0000_0000_0000", "0x08000000000000000", "0o1000000000000000000000", "0o_1_000000000000000000000"];
    for n in ways {
        for around in ["-#", "- #", "(-#)", "0 + -#", "[-#][0]", "-# IS NULL", "- -#", "#", "0 - #", "0 -#", "+#", "-(#)", "-+#"] {
            let read = |n: &str| parse_expression(&around.replace('#', n)).ok();
            assert_eq!(read(n), read("9223372036854775808"), "`{}`", around.replace('#', n));
        }
        assert_eq!(run(&format!("-{n}")), Value::Int(i64::MIN), "`-{n}`");
        assert!(parse_expression(n).is_err(), "`{n}` is past the greatest integer and was read");
    }
    for past in ["-0x8000000000000001", "-0x10000000000000000", "-0o1000000000000000000001", "-0x", "-0o"] {
        assert!(parse_expression(past).is_err(), "`{past}` was read");
    }
    for greatest in ["0x7FFFFFFFFFFFFFFF", "0o777777777777777777777"] {
        assert_eq!(run(greatest), Value::Int(i64::MAX), "`{greatest}`");
        assert_eq!(run(&format!("-{greatest}")), Value::Int(-i64::MAX), "`-{greatest}`");
    }
    // What may stand after a number may stand after it.
    for around in ["-# ^ 2", "-# IS NULL", "-# IS NOT NULL", "[7, 8, 9][-# .. 3]", "[-# .. 3]", "-# = 1", "-# IN [1]", "{a: -#}.a", "-# 1"] {
        let as_it_is = |n: &str| parse_expression(&around.replace('#', n)).is_ok();
        assert_eq!(as_it_is("9223372036854775808"), as_it_is("1"), "`{around}`");
    }
    assert_eq!(run("-9223372036854775808 ^ 2"), Value::Float(9_223_372_036_854_775_808f64 * 9_223_372_036_854_775_808f64));
    assert_eq!(run("-9223372036854775808 IS NULL"), Value::Bool(false));
    let (params, vars) = (BTreeMap::new(), VarMap::new());
    let twice = parse_expression("- -9223372036854775808").expect("a sign before the least integer");
    assert!(eval(&twice, &Scope::over(&params, &vars, None, None)).is_err(), "there is no such integer");
    for src in ["MATCH (n) RETURN n LIMIT -9223372036854775808", "MATCH (a)-[:R*-9223372036854775808]->(b) RETURN b"] {
        // Read or refused as any number below zero is there.
        assert_eq!(parse_any(src).is_ok(), parse_any(&src.replace("9223372036854775808", "1")).is_ok(), "`{src}`");
    }
}
