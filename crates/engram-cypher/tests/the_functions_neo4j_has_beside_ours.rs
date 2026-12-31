//! Functions of Neo4j's manual that Engram lacked: GQL's other names, the
//! trims, `round` with places and a mode, `isNaN`, the lists of a type and the
//! hyperbolic functions. The answers are the manual's own examples where it
//! gives one.

use engram_cypher::{EvalError, Scope, Value, eval, parse_expression};

fn answer(src: &str) -> Result<Value, EvalError> {
    eval(&parse_expression(src).unwrap_or_else(|e| panic!("`{src}`: {e}")), &Scope::default())
}

/// `src` answers what `want` does.
fn same(src: &str, want: &str) {
    assert_eq!(answer(src), answer(want), "`{src}`");
}

fn refused(src: &str) {
    assert!(matches!(answer(src), Err(EvalError::Function { .. })), "`{src}`: {:?}", answer(src));
}

/// Refused for the kind of a value, which is a type error.
fn wrong_kind(src: &str) {
    assert!(matches!(answer(src), Err(EvalError::Type { .. })), "`{src}`: {:?}", answer(src));
}

#[test]
fn another_name_is_the_function() {
    for (other, name) in [
        ("upper('a')", "toUpper('a')"),
        ("LOWER('A')", "toLower('A')"),
        ("ceiling(1.2)", "ceil(1.2)"),
        ("ln(2)", "log(2)"),
        ("path_length(p)", "length(p)"),
        ("collect_list(DISTINCT x)", "collect(DISTINCT x)"),
        ("percentile_cont(x, 0.5)", "percentileCont(x, 0.5)"),
        ("percentile_disc(x, 0.5)", "percentileDisc(x, 0.5)"),
        ("stdev_samp(x)", "stDev(x)"),
        ("stdev_pop(x)", "stDevP(x)"),
    ] {
        assert_eq!(parse_expression(other).expect(other), parse_expression(name).expect(name), "`{other}`");
    }
    // A property or a variable of such a name is itself.
    assert!(parse_expression("n.upper + lower").is_ok());
}

#[test]
fn a_length_in_characters() {
    same("char_length('caf\u{e9}')", "4");
    same("character_length('')", "0");
    same("char_length(null)", "null");
    wrong_kind("char_length([1, 2])");
}

#[test]
fn the_trims_of_a_set_of_characters() {
    same("btrim('xxyyhelloxyxy', 'xy')", "'hello'");
    same("ltrim('xxyyhelloxyxy', 'xy')", "'helloxyxy'");
    same("rtrim('xxyyhelloxyxy', 'xy')", "'xxyyhello'");
    same("btrim('  hello  ')", "'hello'");
    same("btrim('hello', '')", "'hello'");
    for src in ["btrim(null)", "btrim('hello', null)", "btrim(null, ' ')", "ltrim(null, 'x')"] {
        same(src, "null");
    }
    wrong_kind("btrim('hello', 1)");
}

#[test]
fn trim_from_takes_a_side_and_one_character() {
    same("trim(BOTH 'x' FROM 'xxhelloxx')", "'hello'");
    same("trim(leading 'x' from 'xxhelloxx')", "'helloxx'");
    same("trim(TRAILING 'x' FROM 'xxhelloxx')", "'xxhello'");
    same("trim('x' FROM 'xxhelloxx')", "'hello'");
    same("trim(LEADING FROM '  hello  ')", "'hello  '");
    same("trim(BOTH FROM '  hello  ')", "'hello'");
    same("trim('  hello  ')", "'hello'");
    for src in ["trim(null)", "trim(null FROM 'hello')", "trim(' ' FROM null)", "trim(BOTH null FROM null)"] {
        same(src, "null");
    }
    refused("trim(BOTH 'xy' FROM 'xxhelloxx')");
    refused("trim(BOTH '' FROM 'xxhelloxx')");
    assert!(parse_expression("trim(MIDDLE 'x' FROM 'xhellox')").is_err());
    assert!(parse_expression("trim(BOTH 'x' 'xhellox')").is_err());
}

/// The words of a trim are names wherever a trim does not take them.
#[test]
fn the_words_of_a_trim_are_names() {
    let mut scope = Scope::default();
    for name in ["both", "leading", "from"] {
        scope.bind(name, Value::Str(" a ".to_string()));
    }
    for src in ["trim(both)", "trim(leading)", "trim(from)", "trim(both + '')", "trim(toLower(from))", "trim(BOTH ' ' FROM from)"] {
        let e = parse_expression(src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
        assert_eq!(eval(&e, &scope).unwrap_or_else(|e| panic!("`{src}`: {e}")), Value::Str("a".to_string()), "`{src}`");
    }
}

#[test]
fn round_alone_sends_a_tie_up() {
    for (src, want) in [
        ("round(3.141592)", "3.0"),
        ("round(1.5)", "2.0"),
        ("round(-1.5)", "-1.0"),
        ("round(-1.5, 0)", "-1.0"),
        ("round(-2.5)", "-2.0"),
        ("round(-1.51)", "-2.0"),
        ("round(0.49999999999999994)", "0.0"),
        ("round(4503599627370497.0)", "4503599627370497.0"),
        ("round(7)", "7.0"),
        ("round(null)", "null"),
    ] {
        same(src, want);
    }
}

#[test]
fn round_to_places_by_a_mode() {
    for (src, want) in [
        ("round(3.141592, 3)", "3.142"),
        ("round(-1.55, 1)", "-1.6"),
        ("round(1.55, 1)", "1.6"),
        ("round(9.99, 1)", "10.0"),
        ("round(1.249, 1, 'UP')", "1.3"),
        ("round(1.251, 1, 'DOWN')", "1.2"),
        ("round(-1.251, 1, 'UP')", "-1.3"),
        ("round(1.251, 1, 'CEILING')", "1.3"),
        ("round(-1.251, 1, 'CEILING')", "-1.2"),
        ("round(1.251, 1, 'FLOOR')", "1.2"),
        ("round(-1.251, 1, 'FLOOR')", "-1.3"),
        ("round(1.25, 1, 'HALF_UP')", "1.3"),
        ("round(1.25, 1, 'HALF_DOWN')", "1.2"),
        ("round(1.25, 1, 'HALF_EVEN')", "1.2"),
        ("round(1.35, 1, 'HALF_EVEN')", "1.4"),
        ("round(-1.5, 0, 'HALF_UP')", "-2.0"),
        ("round(-0.4, 0, 'DOWN')", "0.0"),
        ("round(1.5, 5)", "1.5"),
        ("round(12, 1)", "12.0"),
        ("round(1.0e300, 2)", "1.0e300"),
        ("round(1.0e-300, 2)", "0.0"),
        ("round(1.5, null)", "null"),
        ("round(1.5, 0, null)", "null"),
    ] {
        same(src, want);
    }
    refused("round(1.5, -1)");
    refused("round(1.5, 0, 'SIDEWAYS')");
    wrong_kind("round('a', 1)");
    refused("round(1, 2, 'UP', 4)");
}

#[test]
fn is_nan_asks_of_a_number() {
    same("isNaN(0/0.0)", "true");
    same("isNaN(1.5)", "false");
    same("isNaN(1)", "false");
    same("isNaN(null)", "null");
    wrong_kind("isNaN('NaN')");
}

#[test]
fn the_lists_of_a_type() {
    same("toBooleanList(['a string', true, 'false', null, ['A', 'B']])", "[null, true, false, null, null]");
    same("toStringList(['already', 2, 3.5, true, null])", "['already', '2', '3.5', 'true', null]");
    same("toStringList(null)", "null");
    same("toBooleanList([])", "[]");
    wrong_kind("toStringList('a')");
    wrong_kind("toBooleanList(1)");
}

#[test]
fn the_hyperbolic_functions() {
    same("sinh(0)", "0.0");
    same("cosh(0)", "1.0");
    same("tanh(0)", "0.0");
    same("isNaN(coth(0))", "true");
    same("abs(coth(1) - cosh(1) / sinh(1)) < 0.000000000001", "true");
    same("sinh(null)", "null");
    wrong_kind("sinh('a')");
}
