//! `||` joins two strings or two lists, as Neo4j's does: `+` without its
//! conversions.

use engram_cypher::{EvalError, Scope, Value, eval, parse_expression};

fn answer(src: &str) -> Result<Value, EvalError> {
    eval(&parse_expression(src).unwrap_or_else(|e| panic!("`{src}`: {e}")), &Scope::default())
}

/// Run `f` on a thread with the stack a parse is owed, as a server gives one:
/// a test's own thread has less, and a deep statement would overflow it before
/// the limit that refuses it.
#[allow(clippy::disallowed_methods)] // a test sizing its own stack
fn on_a_sized_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(engram_cypher::MIN_PARSER_STACK_BYTES)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("the parser must answer, not overflow the stack");
}

#[test]
fn it_joins_as_plus_does() {
    for (bars, plus) in [
        ("'a' || 'b'", "'a' + 'b'"),
        ("'a' || 'b' || 'c'", "'abc'"),
        ("[1, 2] || [3]", "[1, 2, 3]"),
        ("[1, null] || [null]", "[1, null, null]"),
        ("[] || []", "[]"),
        // Beside `+`, from the left.
        ("'a' || 'b' + 1", "'ab1'"),
        ("'a' + 1 || 'b'", "'a1b'"),
        ("'a' || 'b' = 'ab'", "true"),
        ("[x IN ['a'] | x || 'b']", "['ab']"),
        ("reduce(s = '', x IN ['a', 'b'] | s || x)", "'ab'"),
    ] {
        assert_eq!(answer(bars), answer(plus), "`{bars}`");
    }
}

#[test]
fn a_null_side_is_null() {
    for src in ["'a' || null", "null || [1]", "null || null"] {
        assert_eq!(answer(src), Ok(Value::Null), "`{src}`");
    }
}

/// WHAT `+` CONVERTS IT REFUSES.
#[test]
fn it_converts_nothing() {
    for src in ["'a' || 1", "1 || 2", "[1] || 2", "[1] || 'a'", "'a' || true"] {
        assert!(matches!(answer(src), Err(EvalError::Type { ref what, .. }) if what == "||"), "`{src}`");
    }
}

/// A LONG CHAIN is as shallow as a short one.
#[test]
fn a_long_chain_is_joined() {
    on_a_sized_stack(|| {
        let src = ["'a'"; 5_000].join(" || ");
        assert_eq!(answer(&src), Ok(Value::Str("a".repeat(5_000))));
    });
}

/// Its function cannot be named by a statement.
#[test]
fn its_function_cannot_be_called_by_name() {
    assert!(matches!(answer("engram.Concat('a', 'b')"), Err(EvalError::UnknownFunction(_))));
}
