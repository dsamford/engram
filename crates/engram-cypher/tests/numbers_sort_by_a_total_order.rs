//! Numbers are sorted by a total order, `Value::number_order` (ledger
//! L-2263): what ORDER BY, `min`, `max` and the percentiles order numbers
//! by.
//!
//! `<` is not one. A NaN is neither below nor above anything, and an
//! integer meets a float as two doubles, so past 2^53 a float ties two
//! integers that do not tie each other. A sort by `<` answered in no order,
//! and the standard sort panics on such a comparator.
//!
//! The order is Neo4j 5.26.27's, measured with constant expressions on a
//! production server, 2026-11-11: a NaN is the greatest number and every
//! NaN alike; an integer against a float is compared exactly; `-0.0` is
//! below `0.0` and below `0`, and those two tie.

use std::cmp::Ordering;

use engram_cypher::Value;

fn order(a: &Value, b: &Value) -> Ordering {
    a.number_order(b).unwrap_or_else(|| panic!("{a:?} and {b:?} are numbers"))
}

const TWO_53: i64 = 9_007_199_254_740_992;

/// Numbers at every edge: the NaNs (plain, negated, of another payload),
/// the infinities, the zeroes, fractions either side of zero, integers and
/// floats around 2^53 and at the ends of the integers.
fn edges() -> Vec<Value> {
    let two_63 = 9_223_372_036_854_775_808.0_f64;
    let mut out = vec![
        Value::Float(f64::NAN),
        Value::Float(-f64::NAN),
        Value::Float(f64::from_bits(0x7FF8_0000_0000_0001)),
        Value::Float(f64::INFINITY),
        Value::Float(f64::NEG_INFINITY),
        Value::Float(0.0),
        Value::Float(-0.0),
        Value::Int(0),
        Value::Float(0.5),
        Value::Float(-0.5),
        Value::Float(1.0),
        Value::Int(1),
        Value::Int(-1),
        Value::Float(-1.0),
        Value::Float(1.5),
        Value::Float(-1.5),
        Value::Int(2),
        Value::Float(two_63),
        Value::Float(-two_63),
        Value::Float(two_63 * 2.0),
        Value::Float(two_63 - 2048.0),
        Value::Int(i64::MAX),
        Value::Int(i64::MAX - 1),
        Value::Int(i64::MIN),
        Value::Int(i64::MIN + 1),
        Value::Float(1e300),
        Value::Float(-1e300),
        Value::Float(5e-324),
    ];
    for i in [TWO_53 - 1, TWO_53, TWO_53 + 1, TWO_53 + 2, TWO_53 + 3, -TWO_53, -TWO_53 - 1, -TWO_53 - 2] {
        out.push(Value::Int(i));
        out.push(Value::Float(i as f64));
    }
    out
}

/// The edges, and two hundred more numbers from a fixed generator: floats
/// of every bit pattern (NaNs of both signs and many payloads, subnormals,
/// infinities), the integers of the same bits, and each one's neighbour as
/// the other kind.
fn many() -> Vec<Value> {
    let mut out = edges();
    let mut bits: u64 = 0x9E37_79B9_7F4A_7C15;
    for round in 0..50 {
        // xorshift64: no clock, no random source.
        bits ^= bits << 13;
        bits ^= bits >> 7;
        bits ^= bits << 17;
        // One round in five an exponent of all ones: an infinity or a NaN.
        let float = f64::from_bits(if round % 5 == 0 { bits | 0x7FF0_0000_0000_0000 } else { bits });
        let int = bits as i64 >> (round % 48);
        out.push(Value::Float(float));
        out.push(Value::Int(int));
        out.push(Value::Float(int as f64));
        if float.is_finite() && float.abs() < 9.0e18 {
            out.push(Value::Int(float as i64));
        } else {
            out.push(Value::Float(-float));
        }
    }
    out
}

/// It is an order: reflexive, antisymmetric, transitive over every triple
/// of a few hundred numbers.
#[test]
fn it_is_a_total_order() {
    let vs = many();
    assert!(vs.len() >= 240, "the premise: a few hundred values: {}", vs.len());
    for a in &vs {
        assert_eq!(order(a, a), Ordering::Equal, "{a:?} against itself");
        for b in &vs {
            assert_eq!(order(a, b), order(b, a).reverse(), "{a:?} against {b:?}, and back");
            for c in &vs {
                if order(a, b) != Ordering::Greater && order(b, c) != Ordering::Greater {
                    assert_ne!(order(a, c), Ordering::Greater, "{a:?} <= {b:?} <= {c:?}");
                }
                if order(a, b) == Ordering::Equal && order(b, c) == Ordering::Equal {
                    assert_eq!(order(a, c), Ordering::Equal, "{a:?} = {b:?} = {c:?}");
                }
            }
        }
    }
}

/// The standard sort stands on it, from every starting arrangement tried,
/// and what it leaves is sorted. (By `<` the same input panics the sort.)
#[test]
fn a_sort_by_it_stands_and_sorts() {
    let mut vs: Vec<Value> = Vec::new();
    for round in 0..40 {
        for (i, v) in many().into_iter().enumerate() {
            // A fixed scramble: no clock, no random source.
            if (i * 7 + round * 13) % 5 != 0 {
                vs.push(v);
            }
        }
    }
    for rotate in [0, 1, 17, 301, 700] {
        let mut sorted = vs.clone();
        sorted.rotate_left(rotate);
        sorted.sort_by(order);
        assert_eq!(sorted.len(), vs.len());
        for pair in sorted.windows(2) {
            assert_ne!(order(&pair[0], &pair[1]), Ordering::Greater, "{:?} before {:?}", pair[0], pair[1]);
        }
        let first_nan = sorted.iter().position(|v| matches!(v, Value::Float(f) if f.is_nan())).expect("NaNs among them");
        assert!(sorted[first_nan..].iter().all(|v| matches!(v, Value::Float(f) if f.is_nan())), "every NaN is last");
    }
}

/// THE MEASURED LINES. Each is a list as Neo4j's `ORDER BY` left it; a
/// stable sort of the input by this order leaves the same.
#[test]
fn it_sorts_as_neo4j_measured() {
    let i = Value::Int;
    let f = Value::Float;
    let (nan, inf) = (f64::NAN, f64::INFINITY);
    let two_53 = TWO_53 as f64;
    // 2^63: the float `9.223372036854775807e18` is read as.
    let two_63 = i64::MAX as f64;
    let cases: Vec<(Vec<Value>, Vec<Value>)> = vec![
        // A NaN is the greatest number, above the infinity.
        (vec![f(1.0), f(nan), f(inf), f(-inf), i(2), i(-3)], vec![f(-inf), i(-3), f(1.0), i(2), f(inf), f(nan)]),
        (vec![f(1.0), f(-nan), f(inf), i(2)], vec![f(1.0), i(2), f(inf), f(-nan)]),
        (vec![i(3), f(nan), i(1), i(2)], vec![i(1), i(2), i(3), f(nan)]),
        // An integer against a float, exactly: the float 2^53 ties the
        // integer 2^53 (they keep their arrival order) and is below 2^53 + 1.
        (vec![i(TWO_53 + 1), f(two_53), i(TWO_53)], vec![f(two_53), i(TWO_53), i(TWO_53 + 1)]),
        (vec![i(TWO_53), f(two_53), i(TWO_53 + 1)], vec![i(TWO_53), f(two_53), i(TWO_53 + 1)]),
        (vec![i(TWO_53 + 1), i(TWO_53), f(two_53)], vec![i(TWO_53), f(two_53), i(TWO_53 + 1)]),
        // 2^63 as a float is above the greatest integer.
        (vec![i(i64::MAX), f(two_63), i(i64::MAX - 1)], vec![i(i64::MAX - 1), i(i64::MAX), f(two_63)]),
        // The negative zero is below both other zeroes, which tie.
        (vec![f(0.0), f(-0.0), i(0), f(-0.0)], vec![f(-0.0), f(-0.0), f(0.0), i(0)]),
        (vec![i(0), f(-0.0), f(0.0)], vec![f(-0.0), i(0), f(0.0)]),
        // An integer and the float it is tie.
        (vec![i(1), f(1.0), i(1)], vec![i(1), f(1.0), i(1)]),
    ];
    for (input, want) in cases {
        let mut got = input.clone();
        got.sort_by(order);
        // A NaN is not equal to itself, and the two zeroes are: compare bits.
        let bits = |vs: &[Value]| -> Vec<String> {
            vs.iter()
                .map(|v| match v {
                    Value::Float(x) if x.is_nan() => "NaN".to_string(),
                    Value::Float(x) => format!("f{:016x}", x.to_bits()),
                    other => format!("{other:?}"),
                })
                .collect()
        };
        assert_eq!(bits(&got), bits(&want), "{input:?}");
    }
}

/// Away from the edges it is `<`: for two numbers neither of which is a
/// NaN, and not two zeroes, one is below the other by this order exactly
/// when `<` says so, unless an integer past 2^53 meets a float.
#[test]
fn away_from_the_edges_it_is_less_than() {
    let vs = edges();
    let plain = |v: &Value| match v {
        Value::Float(x) => !x.is_nan() && *x != 0.0 && x.abs() < 9.0e15,
        Value::Int(x) => *x != 0 && x.unsigned_abs() < 9_000_000_000_000_000,
        _ => false,
    };
    let mut compared = 0;
    for a in vs.iter().filter(|v| plain(v)) {
        for b in vs.iter().filter(|v| plain(v)) {
            let less = a.lt3(b) == engram_cypher::value::Truth::True;
            assert_eq!(order(a, b) == Ordering::Less, less, "{a:?} against {b:?}");
            compared += 1;
        }
    }
    assert!(compared >= 64, "the premise: pairs were compared: {compared}");
}

/// Only numbers have this order.
#[test]
fn only_two_numbers_are_ordered_by_it() {
    for other in [Value::Null, Value::Bool(true), Value::Str("1".into())] {
        assert_eq!(Value::Int(1).number_order(&other), None);
        assert_eq!(other.number_order(&Value::Float(1.0)), None);
    }
}
