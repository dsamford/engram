//! The Cypher front end: every statement text a client can send reaches the
//! lexer and parser, and the parser's expression nesting is bounded so that a
//! deep input is refused rather than overflowing the stack. It may refuse; it
//! must never panic. And the parameters a statement names, read from its text
//! (`parameter_names`, ledger L-2288), are the ones its tokens name wherever
//! the text tokenizes: a name the scan missed would let a statement run
//! without a parameter it names.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(src) = std::str::from_utf8(data) else {
        return;
    };
    let src = src.to_string();
    // On a stack the size the server gives its workers: the nesting bound is
    // reachable only there, and an overflow below it would be a finding this
    // engine cannot have in production.
    std::thread::Builder::new()
        .stack_size(engram_cypher::MIN_PARSER_STACK_BYTES)
        .spawn(move || {
            let _ = engram_cypher::parse_any(&src);
            let _ = engram_cypher::parse_statement(&src);
            let by_text: Vec<&str> = engram_cypher::parameter_names(&src).collect();
            if let Ok(tokens) = engram_cypher::tokenize(&src) {
                let by_tokens: Vec<&str> = tokens
                    .iter()
                    .filter_map(|t| match &t.kind {
                        engram_cypher::TokenKind::Param(p) => Some(p.as_str()),
                        _ => None,
                    })
                    .collect();
                assert_eq!(by_text, by_tokens, "the parameters {src:?} names");
            }
        })
        .expect("spawn")
        .join()
        .expect("the parser panicked");
});
