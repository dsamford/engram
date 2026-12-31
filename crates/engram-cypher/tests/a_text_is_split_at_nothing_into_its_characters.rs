//! `split()`, as Neo4j answers it: at an empty text into the characters, with no
//! empty piece at either end, and at any of a list of separators. A character past
//! U+FFFF stays whole.

use engram_cypher::{EvalError, Scope, Value, eval, parse_expression};

fn answer(src: &str) -> Result<Value, EvalError> {
    eval(&parse_expression(src).unwrap_or_else(|e| panic!("`{src}`: {e}")), &Scope::default())
}

fn texts(of: &[&str]) -> Value {
    Value::List(of.iter().map(|t| Value::Str((*t).to_string())).collect::<Vec<_>>().into())
}

#[test]
fn a_text_falls_into_the_pieces_neo4j_gives() {
    for (src, want) in [
        ("split('abc', '')", &["a", "b", "c"][..]),
        ("split('a\u{1F600}b', '')", &["a", "\u{1F600}", "b"][..]),
        ("split('', '')", &[""][..]),
        ("split('', 'x')", &[""][..]),
        ("split('x', 'x')", &["", ""][..]),
        ("split('a,b,,c', ',')", &["a", "b", "", "c"][..]),
    ] {
        assert_eq!(answer(src), Ok(texts(want)), "the pieces of `{src}`");
    }
}

/// Each worked out by hand from Neo4j's `StringValue.split(List<String>)`.
#[test]
fn a_text_is_split_at_any_of_a_list_of_separators() {
    for (src, want) in [
        ("split('a,b;c', [',', ';'])", &["a", "b", "c"][..]),
        ("split(';a,,b;', [',', ';'])", &["", "a", "", "b", ""][..]),
        // Two at one place: the first in the list, not the longer.
        ("split('xabcy', ['ab', 'abc'])", &["x", "cy"][..]),
        ("split('xabcy', ['abc', 'ab'])", &["x", "y"][..]),
        ("split('aaa', ['aa', 'a'])", &["", "", ""][..]),
        ("split('aaa', ['a', 'aa'])", &["", "", "", ""][..]),
        // Two that overlap: the nearer, and the other from behind it on.
        ("split('abcd', ['bc', 'ab'])", &["", "cd"][..]),
        ("split('abcbc', ['bc', 'ab'])", &["", "c", ""][..]),
        // One twice over is one, and none at all leaves the text whole.
        ("split('a,b', [',', ','])", &["a", "b"][..]),
        ("split('abc', [])", &["abc"][..]),
        ("split('abc', ['x', 'y'])", &["abc"][..]),
        // An empty one alone, and beside others, which are taken out first, in their order.
        ("split('abc', [''])", &["a", "b", "c"][..]),
        ("split('a-b-c', ['', '-'])", &["a", "b", "c"][..]),
        ("split('aabb-', ['-', 'ab', 'b', ''])", &["a"][..]),
        ("split('aabb-', ['b', 'ab', ''])", &["a", "a", "-"][..]),
        ("split('--', ['-', ''])", &[] as &[&str]),
        // The text itself, before all of these.
        ("split('abc', ['b', '', 'abc'])", &["", ""][..]),
        // Past U+FFFF.
        ("split('a\u{1F600}b', ['\u{1F600}'])", &["a", "b"][..]),
        ("split('a\u{1F600}b', ['b', ''])", &["a", "\u{1F600}"][..]),
    ] {
        assert_eq!(answer(src), Ok(texts(want)), "the pieces of `{src}`");
    }
}

/// A null first, then an empty text, and only then what the text is split at.
#[test]
fn an_empty_text_is_one_piece_whatever_it_is_split_at() {
    for src in ["split('', 1)", "split('', [])", "split('', [null])", "split('', [1])", "split('', ['', 'a'])"] {
        assert_eq!(answer(src), Ok(texts(&[""])), "the pieces of `{src}`");
    }
    for src in
        ["split(null, 1)", "split('', null)", "split(1, null)", "split('abc', ['b', null])", "split('a', [null, 1])"]
    {
        assert_eq!(answer(src), Ok(Value::Null), "`{src}`");
    }
    for src in
        ["split('a', 1)", "split('a', [1])", "split('a', [1, null])", "split('a', ['b', ['c']])", "split(1, [','])"]
    {
        assert!(matches!(answer(src), Err(EvalError::Type { .. })), "`{src}`: {:?}", answer(src));
    }
}

/// A value of a kind a function does not take is an error of its type, and says no value.
#[test]
fn a_value_of_a_kind_a_function_does_not_take_is_a_type_error() {
    for src in [
        "split(1, ',')",
        "left(1, 1)",
        "right(1, 1)",
        "substring(1, 0)",
        "toUpper(1)",
        "toLower(true)",
        "trim(1)",
        "btrim(1)",
        "ltrim([1])",
        "rtrim(1)",
        "btrim('a', 1)",
        "trim(BOTH 'a' FROM 1)",
        "replace('a', 1, 'b')",
        "reverse(1)",
        "size(1)",
        "size({a: 1})",
        "head('a')",
        "last(1)",
        "abs('a')",
        "isNaN('a')",
        "sign('a')",
        "sqrt('a')",
        "round('a')",
        "round('a', 1)",
        "atan2('a', 1)",
        "char_length(1)",
        "normalize(1)",
        "length(1)",
        "length([1, 2])",
        "nodes([1])",
        "relationships([])",
        "nodes(1)",
        "relationships('a')",
        "isEmpty(1)",
        "tail('a')",
        "toInteger([1])",
        "toFloat({a: 1})",
        "toBoolean(1.5)",
        "toString([1])",
        "toIntegerList(1)",
        "toFloatList('a')",
        "toStringList(1)",
        "toBooleanList(true)",
        "keys(1)",
        "properties(1)",
        "labels(1)",
        "type(1)",
        "id(1)",
        "elementId(1)",
        "startNode(1)",
        "endNode('a')",
    ] {
        match answer(src) {
            Err(e @ EvalError::Type { .. }) => assert!(e.to_string().contains("(), which takes"), "`{src}`: {e}"),
            other => panic!("`{src}` is no type error: {other:?}"),
        }
    }
    // A null is still a null.
    assert_eq!(answer("toUpper(null)"), Ok(Value::Null));
}

/// So is a LATER ARGUMENT's; one of the right kind that will not do is no type error.
#[test]
fn a_later_argument_is_judged_by_its_kind_and_then_by_its_value() {
    for (kind, value) in [
        ("left('ab', 'x')", "left('ab', -1)"),
        ("right('ab', true)", "right('ab', -1)"),
        ("substring('ab', 'x')", "substring('ab', -1)"),
        ("substring('ab', 0, 'x')", "substring('ab', 0, -1)"),
        ("range('a', 3)", "range(1, 3, 0)"),
        ("range(1, 3, 'x')", "range(1, 3, 0)"),
        ("round(1.5, 'x')", "round(1.5, -1)"),
        ("round(1.5, 0, 1)", "round(1.5, 0, 'SIDEWAYS')"),
    ] {
        assert!(matches!(answer(kind), Err(EvalError::Type { .. })), "the wrong kind, `{kind}`: {:?}", answer(kind));
        assert!(matches!(answer(value), Err(EvalError::Function { .. })), "the wrong value, `{value}`: {:?}", answer(value));
    }
}

/// What answers null for whatever it can't read answers null for every kind.
#[test]
fn what_is_null_for_what_it_cannot_read_stays_so() {
    for src in ["toIntegerOrNull([1])", "toFloatOrNull({a: 1})", "toBooleanOrNull(1.5)", "toStringOrNull([1])"] {
        assert_eq!(answer(src), Ok(Value::Null), "`{src}`");
    }
}
