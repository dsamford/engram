//! A value built from TEXT is held to the same nesting limit as a value built
//! any other way — and the text is read without recursing.
//!
//! `MAX_VALUE_DEPTH` bounds how deep a value may nest, because everything
//! that handles a value recurses per level and a stack overflow is not a
//! panic: it is the process. The evaluator checks where a level is ADDED, and
//! decides whether a function could have added one from its arguments: "one
//! given only scalars builds, at the most, a list of them". That is false of
//! the functions that PARSE. `apoc.convert.fromJsonList('[[[[…')` is given
//! one string, and returns whatever the string spells — and the JSON reader
//! recursed once per `[` to build it.
//!
//! So a string parameter of a few hundred thousand brackets, which PackStream
//! carries as one scalar (its own nesting limit never sees inside a string),
//! did one of two things on the declared 4 MiB stack. Measured unoptimised on
//! 2026-10-01, each in a process of its own:
//!
//! * 2,000 `[` or more, closed or not, and as many `{"k":`: the reader
//!   overflowed the stack — the process dead before the function returned
//!   (`STATUS_STACK_OVERFLOW`);
//! * 1,500 `[` and 1,500 `]`: the reader returned a list nested 1,500 deep,
//!   the function handed it back unmeasured, and it was a value twelve times
//!   past the limit that everything downstream then recursed into. So did
//!   129, one level past it.
//!
//! `vector('[[[[…', 3, FLOAT)` reads its string form through the same reader
//! and died the same way.
//!
//! Now the reader keeps its open containers in a list of its own, refuses the
//! document at the bracket that would open level `MAX_VALUE_DEPTH + 1`, and
//! the functions name the limit in their refusal as every other construct
//! does.

use std::collections::BTreeMap;

use engram_cypher::{
    EvalError, MAX_VALUE_DEPTH, MIN_PARSER_STACK_BYTES, Scope, Value, VarMap, eval, json,
    parse_expression,
};

/// Run `f` on a thread with exactly the declared stack: the assertion is that
/// THIS stack is enough, and an overflow would take the test process with it.
#[allow(clippy::disallowed_methods)] // a test sizing its own stack, as `hostile.rs` does
fn on_a_sized_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(MIN_PARSER_STACK_BYTES)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("a document must be answered or refused, not overflow the stack")
}

/// Evaluate `call` with `$s` bound to `text` — parsed, evaluated and its
/// answer DROPPED on the declared stack. What comes back is whether it nested
/// (measured there too) or how it was refused.
fn given(call: &'static str, text: String) -> Result<usize, EvalError> {
    on_a_sized_stack(move || {
        let params = BTreeMap::from([("s".to_string(), Value::Str(text))]);
        let vars = VarMap::new();
        let scope = Scope::over(&params, &vars, None, None);
        let e = parse_expression(call).expect("the call parses");
        eval(&e, &scope).map(|v| depth_of(&v))
    })
}

/// How deep a value nests — by a list of work, so that measuring a value the
/// reader should never have built does not itself overflow.
fn depth_of(v: &Value) -> usize {
    let mut deepest = 0;
    let mut pending = vec![(v, 0usize)];
    while let Some((v, above)) = pending.pop() {
        match v {
            Value::List(items) => {
                deepest = deepest.max(above + 1);
                pending.extend(items.iter().map(|i| (i, above + 1)));
            }
            Value::Map(m) => {
                deepest = deepest.max(above + 1);
                pending.extend(m.values().map(|i| (i, above + 1)));
            }
            _ => deepest = deepest.max(above),
        }
    }
    deepest
}

/// `levels` lists, one inside another, around a `1`.
fn lists(levels: usize) -> String {
    format!("{}1{}", "[".repeat(levels), "]".repeat(levels))
}

/// `levels` maps, one inside another, around a `1`.
fn maps(levels: usize) -> String {
    format!("{}1{}", "{\"k\":".repeat(levels), "}".repeat(levels))
}

/// Lists and maps alternately, `levels` in all, a list outermost.
fn lists_of_maps(levels: usize) -> String {
    let open: String = (0..levels).map(|i| if i % 2 == 0 { "[" } else { "{\"k\":" }).collect();
    let close: String = (0..levels).rev().map(|i| if i % 2 == 0 { "]" } else { "}" }).collect();
    format!("{open}1{close}")
}

fn refused_by_the_depth_limit(answered: &Result<usize, EvalError>) -> bool {
    matches!(answered, Err(e @ EvalError::Nesting { .. }) if e.to_string().contains("MAX_VALUE_DEPTH"))
}

/// THE CANARY. Before the reader was bounded, the documents of 2,000 levels
/// and more here overflowed the declared stack inside it and the test process
/// died; those of 129 and 1,500 came back as values that deep.
#[test]
fn a_document_nested_past_the_limit_is_refused_by_name() {
    type Shape = fn(usize) -> String;
    let cases: [(&'static str, Shape); 3] = [
        ("apoc.convert.fromJsonList($s)", lists),
        ("apoc.convert.fromJsonMap($s)", maps),
        ("apoc.convert.fromJsonList($s)", lists_of_maps),
    ];
    for (call, shape) in cases {
        for levels in [MAX_VALUE_DEPTH + 1, 1_500, 2_000, 300_000] {
            let answered = given(call, shape(levels));
            assert!(
                refused_by_the_depth_limit(&answered),
                "{call} of a document nested {levels} deep: {answered:?}"
            );
        }
    }
    // Never closed: the refusal is at the bracket that goes too deep, long
    // before the end of the text is found missing.
    for call in ["apoc.convert.fromJsonList($s)", "apoc.convert.fromJsonMap($s)"] {
        for text in ["[".repeat(300_000), "{\"k\":".repeat(300_000)] {
            let answered = given(call, text);
            assert!(refused_by_the_depth_limit(&answered), "{call} of 300,000 unclosed: {answered:?}");
        }
    }
    // The refusal says which function built it, as every other does.
    let refusal = given("apoc.convert.fromJsonList($s)", lists(2_000)).expect_err("refused");
    assert_eq!(
        refusal.to_string(),
        format!(
            "apoc.convert.fromjsonlist would build a value nested more than {MAX_VALUE_DEPTH} deep \
             (MAX_VALUE_DEPTH)"
        )
    );
}

/// The limit is the VALUE's limit, exactly: a document as deep as a value may
/// be is read, and one level more is not — the same line a list literal or a
/// `reduce` step is held to.
#[test]
fn a_document_at_the_limit_is_read_and_one_level_more_is_not() {
    assert_eq!(given("apoc.convert.fromJsonList($s)", lists(MAX_VALUE_DEPTH)), Ok(MAX_VALUE_DEPTH));
    assert_eq!(given("apoc.convert.fromJsonMap($s)", maps(MAX_VALUE_DEPTH)), Ok(MAX_VALUE_DEPTH));
    assert_eq!(given("apoc.convert.fromJsonList($s)", lists_of_maps(MAX_VALUE_DEPTH)), Ok(MAX_VALUE_DEPTH));
    // An EMPTY container is a level too: `[[]]` nests two deep.
    let hollow = |levels: usize| format!("{}{}", "[".repeat(levels), "]".repeat(levels));
    assert_eq!(given("apoc.convert.fromJsonList($s)", hollow(MAX_VALUE_DEPTH)), Ok(MAX_VALUE_DEPTH));
    assert!(refused_by_the_depth_limit(&given("apoc.convert.fromJsonList($s)", hollow(MAX_VALUE_DEPTH + 1))));
    let hollow_maps = |levels: usize| format!("{}{{}}{}", "{\"k\":".repeat(levels - 1), "}".repeat(levels - 1));
    assert_eq!(given("apoc.convert.fromJsonMap($s)", hollow_maps(MAX_VALUE_DEPTH)), Ok(MAX_VALUE_DEPTH));
    assert!(refused_by_the_depth_limit(&given("apoc.convert.fromJsonMap($s)", hollow_maps(MAX_VALUE_DEPTH + 1))));
    // And what was read is a value like any other: wrapping it once more is
    // the list literal's level to refuse.
    let wrapped = given("[apoc.convert.fromJsonList($s)]", lists(MAX_VALUE_DEPTH)).expect_err("one level over");
    assert_eq!(wrapped, EvalError::Nesting { what: "a list literal".to_string() });
    // …and it goes back to text and returns: the round trip is the identity.
    assert_eq!(
        on_a_sized_stack(|| {
            let text = lists_of_maps(MAX_VALUE_DEPTH);
            let params = BTreeMap::from([("s".to_string(), Value::Str(text.clone()))]);
            let vars = VarMap::new();
            let scope = Scope::over(&params, &vars, None, None);
            let e = parse_expression("apoc.convert.toJson(apoc.convert.fromJsonList($s)) = $s").expect("parses");
            eval(&e, &scope)
        }),
        Ok(Value::Bool(true))
    );
}

/// `vector()` reads the string form of a list through the same reader: a
/// string of brackets is refused as not being a list of numbers, whatever
/// its depth.
#[test]
fn a_vector_from_a_string_of_brackets_is_refused_not_a_stack_overflow() {
    for text in ["[".repeat(300_000), lists(300_000), lists(2_000), lists(2)] {
        let levels = text.bytes().filter(|b| *b == b'[').count();
        let answered = given("vector($s, 1, FLOAT)", text);
        assert!(
            matches!(&answered, Err(EvalError::Function { name, .. }) if name == "vector"),
            "vector() of {levels} brackets: {:?}",
            answered.map_err(|e| e.to_string().chars().take(120).collect::<String>())
        );
    }
    // The string form of a list of numbers is still a vector.
    assert_eq!(given("vector($s, 3, FLOAT)", "[1, 2.5, 3]".to_string()), Ok(0));
}

/// The reader itself, as the engine's own callers use it (the schema's
/// stored documents, the benchmark tools): the same limit, named in its
/// refusal, and no recursion — in depth or in width.
#[test]
fn the_reader_is_bounded_in_depth_and_unbounded_in_width() {
    on_a_sized_stack(|| {
        for text in [lists(300_000), maps(300_000), "[".repeat(300_000), "{\"k\":".repeat(300_000)] {
            let refused = json::from_json(&text).expect_err("nested 300,000 deep");
            assert!(
                refused.contains("MAX_VALUE_DEPTH") && refused.contains("128"),
                "refused, but not by the depth limit: {refused}"
            );
        }
        // The refusal is positioned at the bracket that opens level 129.
        assert_eq!(
            json::from_json(&lists(MAX_VALUE_DEPTH + 1)),
            Err(format!(
                "JSON nested more than {MAX_VALUE_DEPTH} deep (MAX_VALUE_DEPTH) at byte {MAX_VALUE_DEPTH}"
            ))
        );
        // Width is not depth: a million elements at one level, and a million
        // containers side by side, are read.
        let wide = format!("[{}1]", "1,".repeat(1_000_000));
        assert!(matches!(json::from_json(&wide), Ok(Value::List(items)) if items.len() == 1_000_001));
        let side_by_side = format!("[{}[]]", "[{}],".repeat(1_000_000));
        assert!(matches!(json::from_json(&side_by_side), Ok(Value::List(items)) if items.len() == 1_000_001));
    });
}

/// The reader was rewritten from a recursion into a loop. What it accepts,
/// what it builds and — to the byte — how it refuses are what they were.
#[test]
fn the_reader_accepts_builds_and_refuses_what_it_always_did() {
    let list = |items: Vec<Value>| Value::List(items.into());
    let map = |entries: Vec<(&str, Value)>| {
        Value::Map(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    };
    let read: [(&str, Value); 12] = [
        ("null", Value::Null),
        (" true ", Value::Bool(true)),
        ("-12", Value::Int(-12)),
        ("1.5e2", Value::Float(150.0)),
        ("\"a\\n\\u00e9\"", Value::Str("a\né".to_string())),
        ("[]", list(vec![])),
        (" [ ] ", list(vec![])),
        ("{}", map(vec![])),
        ("{ }", map(vec![])),
        ("[1, \"a\", null, [true, []], {}]", list(vec![
            Value::Int(1),
            Value::Str("a".to_string()),
            Value::Null,
            list(vec![Value::Bool(true), list(vec![])]),
            map(vec![]),
        ])),
        (
            " { \"k\" : { \"n\" : 1.5 , \"l\" : [ 1 , { \"m\" : [ ] } ] } , \"z\" : false } ",
            map(vec![
                ("k", map(vec![
                    ("n", Value::Float(1.5)),
                    ("l", list(vec![Value::Int(1), map(vec![("m", list(vec![]))])])),
                ])),
                ("z", Value::Bool(false)),
            ]),
        ),
        // A key given twice: the last one stands.
        ("{\"a\": 1, \"a\": [2]}", map(vec![("a", list(vec![Value::Int(2)]))])),
    ];
    for (text, value) in read {
        assert_eq!(json::from_json(text), Ok(value), "`{text}`");
    }
    let refused: [(&str, &str); 16] = [
        ("", "unexpected end of JSON"),
        ("   ", "unexpected end of JSON"),
        ("[", "unexpected end of JSON"),
        ("[1", "expected `,` or `]` at byte 2"),
        ("[1,", "unexpected end of JSON"),
        ("[1,]", "malformed number at byte 3"),
        ("[1 2]", "expected `,` or `]` at byte 3"),
        ("[[1] 2]", "expected `,` or `]` at byte 5"),
        ("{", "expected `\"` at byte 1"),
        ("{a: 1}", "expected `\"` at byte 1"),
        ("{\"a\" 1}", "expected `:` at byte 5"),
        ("{\"a\":", "unexpected end of JSON"),
        ("{\"a\": 1 \"b\": 2}", "expected `,` or `}` at byte 8"),
        ("{\"a\": 1,}", "expected `\"` at byte 8"),
        ("[] x", "trailing input at byte 3"),
        ("[nul]", "malformed literal at byte 1"),
    ];
    for (text, refusal) in refused {
        assert_eq!(json::from_json(text), Err(refusal.to_string()), "`{text}`");
    }
}
