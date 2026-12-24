//! Found by the fuzzing lane on its first run (security milestone §10, step 0).
//!
//! An unknown string escape is carried through VERBATIM — the backslash kept,
//! then the character after it. The lexer implemented "the character after it"
//! as ONE BYTE: `other as char`, then a two-byte step. When that byte is the
//! lead byte of a multi-byte UTF-8 character the pushed character is wrong (a
//! Latin-1 reading of the lead byte), and the scan resumes INSIDE the next
//! character, where re-slicing the source panicked. Any client reaches the
//! lexer with any statement text, so `RETURN '\é'` was a panic on demand.
//!
//! The documented behaviour is now what happens for every character width:
//! the backslash, then the whole character.

use engram_cypher::{Scope, Value, eval, parse_any, parse_expression};

fn v(src: &str) -> Value {
    eval(
        &parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")),
        &Scope::default(),
    )
    .unwrap_or_else(|e| panic!("eval `{src}`: {e}"))
}

#[test]
fn an_ascii_unknown_escape_is_carried_verbatim() {
    // The control: the behaviour the multi-byte case must match.
    assert_eq!(v(r"'\d'"), Value::Str(r"\d".to_string()));
}

#[test]
fn a_backslash_before_a_character_of_every_utf8_width_is_carried_verbatim() {
    for (ch, width) in [('é', 2), ('€', 3), ('𝄞', 4)] {
        assert_eq!(ch.len_utf8(), width);
        for quote in ['\'', '"'] {
            let src = format!("{quote}a\\{ch}b{quote}");
            assert_eq!(
                v(&src),
                Value::Str(format!("a\\{ch}b")),
                "{width}-byte character after a backslash, in {quote}-quotes"
            );
        }
    }
}

#[test]
fn the_fuzzers_shape_parses_as_a_statement() {
    // The statement-level form the fuzzer reached: several escapes before
    // multi-byte characters, back to back, at the end of the literal.
    let src = "RETURN '\\é\\€\\𝄞' AS s";
    assert!(parse_any(src).is_ok(), "{src}");
}
