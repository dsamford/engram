//! Numbers at the edge of a double: an integer and a float are compared
//! exactly, and the ordering comparisons and `IN` agree with `=` (ledgers
//! L-2314, L-2258).
//!
//! An integer against a float is compared as the numbers they are, never by
//! rounding the integer to the float nearest it: an integral float as the
//! integer it is (2^63 as 2^63 - 1, at the end of the integers, as Neo4j's
//! cast takes it), any other as a float. So `9007199254740993 =
//! 9007199254740992.0` is false and `>` is true. Here `a <= b` is true
//! exactly where `a < b` or `a = b` is, `a >= b` likewise, and `IN` is `=`
//! over the list. That is what lets an index seek answer what a scan
//! answers.
//!
//! Neo4j made the same comparison exact between 5.26.27, which production
//! ran when these lines were first measured (constant expressions on the
//! production server, 2026-11-11 and again 2026-11-13), and 5.26.33 (a
//! throwaway server, 2026-11-13). 5.26.27's `=` rounded the integer while
//! its `<=`, `>=` and `IN` did not; 5.26.33 agrees with this engine on every
//! line but one: it answers `-0.0 >= 0` false while `-0.0 = 0` is true, and
//! here the two zeroes are one number under every comparison. Each line
//! below carries both answers beside ours.
//!
//! A NaN is another matter and is pinned elsewhere: unordered in every
//! comparison (`the_six_comparisons_are_decided_in_one_place`), and the
//! greatest number in a sort (`numbers_sort_by_a_total_order`).

use engram_cypher::{Scope, Value, eval, parse_expression};

fn v(src: &str) -> Value {
    eval(&parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), &Scope::default())
        .unwrap_or_else(|e| panic!("eval `{src}`: {e}"))
}

/// An expression, what it answers here, what Neo4j 5.26.27 answered, and
/// what Neo4j 5.26.33 answered.
const EDGES: &[(&str, bool, bool, bool)] = &[
    ("9007199254740993 > 9007199254740992.0", true, false, true),
    ("9007199254740993 >= 9007199254740992.0", true, true, true),
    ("9007199254740993 < 9007199254740992.0", false, false, false),
    ("9007199254740993 <= 9007199254740992.0", false, false, false),
    ("9007199254740992.0 < 9007199254740993", true, false, true),
    ("9007199254740992.0 >= 9007199254740993", false, false, false),
    ("-0.0 >= 0", true, false, false),
    ("-0.0 < 0", false, false, false),
    ("0.0 > -0.0", false, false, false),
    ("0 > -0.0", false, false, false),
    ("-0.0 = 0.0", true, true, true),
    ("9007199254740993 = 9007199254740992.0", false, true, false),
    ("9007199254740992 < 9007199254740993", true, true, true),
    ("9007199254740994.0 > 9007199254740993", true, true, true),
    ("9007199254740993 IN [9007199254740992.0]", false, false, false),
    ("0.0 IN [-0.0]", true, true, true),
];

/// Each measured line answers here as pinned, and the lines where either
/// Neo4j differs are the ones named: 5.26.33 at the zeroes alone.
#[test]
fn the_measured_edges_answer_as_pinned() {
    let (mut from_27, mut from_33) = (Vec::new(), Vec::new());
    for (expression, here, neo4j_27, neo4j_33) in EDGES {
        assert_eq!(v(expression), Value::Bool(*here), "{expression} (Neo4j 5.26.27: {neo4j_27}, 5.26.33: {neo4j_33})");
        if here != neo4j_27 {
            from_27.push(*expression);
        }
        if here != neo4j_33 {
            from_33.push(*expression);
        }
    }
    assert_eq!(from_33, ["-0.0 >= 0"], "the lines where Neo4j 5.26.33's answer is not this engine's");
    assert_eq!(
        from_27,
        [
            "9007199254740993 > 9007199254740992.0",
            "9007199254740992.0 < 9007199254740993",
            "-0.0 >= 0",
            "9007199254740993 = 9007199254740992.0",
        ],
        "the lines where Neo4j 5.26.27's answer is not this engine's"
    );
}

/// Past 2^53 and at the end of the integers, as Neo4j 5.26.33 answers
/// (`9223372036854775807 = 9223372036854775807.0` is true there: the float
/// is 2^63, which its cast takes to 2^63 - 1), in lists and maps too.
#[test]
fn an_integer_and_a_float_are_compared_exactly() {
    for (src, want) in [
        ("9007199254740993 = 9007199254740992.0", false),
        ("9007199254740992 = 9007199254740992.0", true),
        ("1 = 1.0", true),
        ("-0.0 = 0", true),
        ("9007199254740993 <> 9007199254740992.0", true),
        ("9007199254740993 < 9007199254740994.0", true),
        ("9223372036854775807 = 9223372036854775807.0", true),
        ("9223372036854775807 < 9223372036854775807.0", false),
        ("9223372036854775806 = 9223372036854775807.0", false),
        ("[9007199254740992.0] = [9007199254740993]", false),
        ("{a: 9007199254740992.0} = {a: 9007199254740993}", false),
        ("toFloat(9007199254740993) = 9007199254740992.0", true),
        ("9007199254740993 = toInteger(9007199254740992.0)", false),
        ("-9007199254740993 < -9007199254740992.0", true),
        ("2.5 < 3", true),
        ("3 > 2.5", true),
        ("9007199254740993 > 0.5", true),
    ] {
        assert_eq!(v(src), Value::Bool(want), "{src}");
    }
}

/// THE RULE, over every pair of a matrix of numbers at the edges: `<=` is
/// `<` or `=`, `>=` is `>` or `=`, `IN` is `=` over the list, `<>` is not
/// `=`, and exactly one of `<`, `=`, `>` holds.
#[test]
fn the_comparisons_agree_with_equality_over_every_pair() {
    let numbers = [
        "0",
        "-0.0",
        "0.0",
        "1",
        "1.0",
        "0.5",
        "-7",
        "9007199254740991",
        "9007199254740992",
        "9007199254740993",
        "9007199254740994",
        "9007199254740992.0",
        "9007199254740994.0",
        "-9007199254740993",
        "-9007199254740992.0",
        "9223372036854775807",
        "9223372036854775806",
        "9.223372036854775807e18",
        "1e300",
        "-1e300",
        "(1.0 / 0.0)",
        "(-1.0 / 0.0)",
    ];
    let truth = |src: &str| match v(src) {
        Value::Bool(b) => b,
        other => panic!("{src} answered {other:?}"),
    };
    for a in numbers {
        for b in numbers {
            let (lt, eq, gt) = (truth(&format!("{a} < {b}")), truth(&format!("{a} = {b}")), truth(&format!("{a} > {b}")));
            assert_eq!(u8::from(lt) + u8::from(eq) + u8::from(gt), 1, "{a} against {b}: one of <, =, > ({lt}, {eq}, {gt})");
            assert_eq!(truth(&format!("{a} <= {b}")), lt || eq, "{a} <= {b}");
            assert_eq!(truth(&format!("{a} >= {b}")), gt || eq, "{a} >= {b}");
            assert_eq!(truth(&format!("{a} <> {b}")), !eq, "{a} <> {b}");
            assert_eq!(truth(&format!("{a} IN [{b}]")), eq, "{a} IN [{b}]");
            assert_eq!(truth(&format!("{a} IN [1e99, {b}]")), eq, "{a} IN [1e99, {b}]");
        }
    }
}
