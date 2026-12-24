//! The parameters a statement names are read from its text as its tokens
//! name them (ledger L-2288).
//!
//! A server refuses a statement that names a parameter its client did not
//! send, before any of it runs, and asks the statement's text for the names
//! (`parameter_names`): the statement is parsed by then, most often by a
//! cache that kept no token. The text's answer must be the tokens': a
//! `$name` inside a string, a comment or a backtick identifier is no
//! parameter, and one the scan missed would let a statement run without it.
//! Held here by the tokenizer itself, over statements written to tell the
//! two apart and over generated ones.

use engram_cypher::{TokenKind, parameter_names, tokenize};

/// The names `src`'s tokens hold, in their order; `None` where it does not
/// tokenize.
fn by_tokens(src: &str) -> Option<Vec<String>> {
    let tokens = tokenize(src).ok()?;
    Some(
        tokens
            .into_iter()
            .filter_map(|t| match t.kind {
                TokenKind::Param(p) => Some(p),
                _ => None,
            })
            .collect(),
    )
}

/// The names `src`'s text holds.
fn by_text(src: &str) -> Vec<String> {
    parameter_names(src).map(str::to_string).collect()
}

/// WRITTEN TO TELL THEM APART: each statement, and the names it holds.
#[test]
fn a_statements_text_names_the_parameters_its_tokens_name() {
    let cases: &[(&str, &[&str])] = &[
        ("RETURN 1", &[]),
        ("RETURN $a", &["a"]),
        ("RETURN $a, $b, $a", &["a", "b", "a"]),
        ("MATCH (n:L {k: $k}) WHERE n.x IN $xs AND n.y = $y RETURN n LIMIT $n", &["k", "xs", "y", "n"]),
        ("RETURN $a1_b, $_, $A, $0", &["a1_b", "_", "A", "0"]),
        ("RETURN $a$b", &["a", "b"]),
        ("RETURN [$i, $j][0], {k: $v}.k", &["i", "j", "v"]),
        // A string, of either quote, and its escapes.
        ("RETURN '$a'", &[]),
        ("RETURN \"$a\"", &[]),
        ("RETURN '$a' + $b + \"$c\"", &["b"]),
        ("RETURN 'it\\'s $a' + $b", &["b"]),
        ("RETURN \"say \\\"$a\\\"\" + $b", &["b"]),
        ("RETURN '\\\\' + $c", &["c"]),
        ("RETURN '\\\\\\'' + $c + '$d'", &["c"]),
        ("RETURN '\\u0027 $a' + $d", &["d"]),
        ("RETURN '\\U00000027 $a' + $d", &["d"]),
        ("RETURN 'a \\q $a' + $e", &["e"]),
        ("RETURN 'caf\u{e9} \\\u{e9} $a \u{4e2d}' + $f", &["f"]),
        ("RETURN \"it's $a\" + $g", &["g"]),
        ("RETURN 'say \"$a\"' + $h", &["h"]),
        // A comment, to its line's end or to its close.
        ("RETURN 1 // $a", &[]),
        ("RETURN 1 // $a\n + $b", &["b"]),
        ("RETURN 1 /* $a */ + $b", &["b"]),
        ("RETURN 1 /* $a\n $c */ + $b /* $d */", &["b"]),
        ("RETURN 1 /*/ $a */ + $b", &["b"]),
        ("RETURN 1 /* ' */ + $b /* ' */", &["b"]),
        ("RETURN '/*' + $a + '*/'", &["a"]),
        ("RETURN '//' + $a", &["a"]),
        ("RETURN 4 / 2 / $a", &["a"]),
        // A backtick identifier.
        ("RETURN 1 AS `$a`", &[]),
        ("MATCH (`$n`:`$L`) RETURN `$n`.`$p` + $q", &["q"]),
        ("RETURN 1 AS `'`, $a AS `\"`", &["a"]),
        ("RETURN 1 AS `//`, $a AS `/*`", &["a"]),
        // The words around it change nothing.
        ("EXPLAIN RETURN $a", &["a"]),
        ("RETURN 1.5e-3 + 0x1F + 1..2 + $a", &["a"]),
        ("RETURN $a<>$b=~$c", &["a", "b", "c"]),
    ];
    for (src, want) in cases {
        assert_eq!(by_tokens(src).as_deref(), Some(&want.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()[..]), "the premise: `{src}`'s tokens");
        assert_eq!(by_text(src), *want, "`{src}`");
    }
}

/// The pieces the generated statements are made of: what a statement is
/// written with, what hides a `$` from the tokenizer, and what opens one of
/// those and does not close it.
const PIECES: &[&str] = &[
    "MATCH (n:L) ",
    "WHERE n.x = $p ",
    "RETURN n ",
    "$a",
    "$a1_b",
    "$_",
    "$0",
    "$a$b",
    " ",
    "\n",
    ", ",
    "'plain'",
    "'a $x b'",
    "\"q $y\"",
    "'\\''",
    "\"\\\"\"",
    "'\\\\'",
    "'\\u0027 $u'",
    "'\\U00000027'",
    "'\\q'",
    "'\u{e9}\\\u{e9}$z'",
    "`$tick`",
    "`a b`",
    "// $c\n",
    "// $c",
    "/* $d */",
    "/* $e\n */",
    "/*/ $f */",
    "1.5e-3",
    "0x1F",
    "..",
    "<>",
    "=~",
    "->",
    "<-",
    "+=",
    "/",
    "*",
    "{k: $v}",
    "[$i, $j]",
    "x.y",
    // What opens and does not close, what `tokenize` refuses, and a
    // character of several bytes where none belongs.
    "'",
    "\"",
    "`",
    "/*",
    "*/",
    "$",
    "\\",
    "\u{e9}",
    "#",
];

/// A statement of `1 + n % 12` pieces, chosen by a generator of fixed seed.
fn generated(state: &mut u64) -> String {
    let mut next = || {
        *state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (*state >> 33) as usize
    };
    let n = 1 + next() % 12;
    (0..n).map(|_| PIECES[next() % PIECES.len()]).collect()
}

/// GENERATED: sixty thousand statements of those pieces. Whatever one is,
/// the text is read without a fault; and where it tokenizes, the text's
/// names are the tokens'. The pieces that open a string, a comment or an
/// identifier and do not close it make what follows them, up to the next
/// such piece, the inside of one: a `$name` there is hidden from the
/// tokenizer in ways no written case lists.
#[test]
fn a_generated_statement_names_the_same_parameters_by_its_text_and_by_its_tokens() {
    let mut state = 0x2288_u64;
    let (mut tokenized, mut with_names, mut with_one_hidden) = (0u32, 0u32, 0u32);
    for _ in 0..60_000 {
        let src = generated(&mut state);
        let text = by_text(&src);
        let Some(tokens) = by_tokens(&src) else {
            continue;
        };
        assert_eq!(text, tokens, "`{src}`");
        tokenized += 1;
        if !tokens.is_empty() {
            with_names += 1;
        }
        // A `$` the tokens do not hold as a parameter: inside a string, a
        // comment or an identifier.
        if src.bytes().filter(|b| *b == b'$').count() > tokens.len() {
            with_one_hidden += 1;
        }
    }
    // The generator's reach, so that the comparison above is of something.
    assert!(tokenized >= 6_000, "only {tokenized} generated statements tokenize");
    assert!(with_names >= 3_000, "only {with_names} name a parameter");
    assert!(with_one_hidden >= 2_000, "only {with_one_hidden} hide a `$` from the tokenizer");
}

/// EVERY PREFIX OF A STATEMENT IS READ WITHOUT A FAULT, a statement cut
/// inside a string, a comment, an escape or a name among them; and a prefix
/// that tokenizes names what its tokens name.
#[test]
fn every_prefix_of_a_statement_is_read_without_a_fault() {
    let whole = [
        "MATCH (n:L {k: $k}) WHERE n.s = 'it\\'s $a \\u0027' AND n.t = \"\\\"$b\\\"\" // $c\n RETURN n.`$d` /* $e */ + $f, '\u{e9}\\\u{e9}' + $g",
        "RETURN $a, '\\\\', $b, `x`, $c /* */ // \n, $d",
        "RETURN '\u{4e2d}\u{6587} $a' + $b + \"\u{1F600} $c\" + $d",
    ];
    let mut compared = 0u32;
    for src in whole {
        for (at, _) in src.char_indices().chain(std::iter::once((src.len(), ' '))) {
            let prefix = &src[..at];
            let text = by_text(prefix);
            if let Some(tokens) = by_tokens(prefix) {
                assert_eq!(text, tokens, "`{prefix}`");
                compared += 1;
            }
        }
    }
    assert!(compared >= 60, "only {compared} prefixes tokenize");
}

/// OF A TEXT THE TOKENIZER REFUSES the names before the fault are answered,
/// and nothing after it: such a statement is refused for its syntax.
#[test]
fn a_text_the_tokenizer_refuses_is_read_up_to_its_fault() {
    for (src, want) in [
        ("RETURN $a + 'open $b", &["a"][..]),
        ("RETURN $a /* open $b", &["a"][..]),
        ("RETURN $a AS `open $b", &["a"][..]),
        ("RETURN $a + $ + $b", &["a"][..]),
        ("RETURN $a + 'x\\", &["a"][..]),
        ("$", &[][..]),
        ("", &[][..]),
    ] {
        assert!(tokenize(src).is_err() || src.is_empty(), "the premise: `{src}` is refused");
        assert_eq!(by_text(src), want, "`{src}`");
    }
}
