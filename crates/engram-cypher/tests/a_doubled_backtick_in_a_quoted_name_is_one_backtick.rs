//! A doubled backtick inside a quoted name is one backtick of the name, as
//! Neo4j reads `a``b` as a`b (ledger L-2387). A name holding a backtick could
//! be stored through a parameter map and listed, but no statement could say
//! it: the lexer ended a quoted name at its first backtick.

use engram_cypher::token::{TokenKind, tokenize};
use engram_cypher::{parameter_names, parse_any};

fn idents(src: &str) -> Vec<String> {
    tokenize(src)
        .unwrap_or_else(|e| panic!("`{src}`: {e:?}"))
        .into_iter()
        .filter_map(|t| match t.kind {
            TokenKind::Ident(s) => Some(s),
            _ => None,
        })
        .collect()
}

#[test]
fn a_doubled_backtick_is_one_backtick_of_the_name() {
    assert_eq!(idents("`a``b`"), ["a`b"]);
    assert_eq!(idents("````"), ["`"], "a name that is one backtick");
    assert_eq!(idents("```a`"), ["`a"], "at the start");
    assert_eq!(idents("`a```"), ["a`"], "at the end");
    assert_eq!(idents("`a````b`"), ["a``b"], "two in a row are two");
    assert_eq!(idents("`a` `b`"), ["a", "b"], "two names a space apart stay two");
    assert_eq!(idents("``"), [""], "an empty quoted name, as before");
}

#[test]
fn an_unterminated_quoted_name_is_still_refused() {
    for src in ["`a", "`a``", "`a``b", "```"] {
        assert!(tokenize(src).is_err(), "`{src}` has no closing backtick");
    }
}

#[test]
fn a_statement_names_a_label_and_a_key_holding_a_backtick() {
    let src = "MATCH (n:`Odd``Label`) WHERE n.`a``b` = $v RETURN n.`a``b` AS `x``y`";
    parse_any(src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
    assert!(idents(src).iter().any(|s| s == "Odd`Label"));
    assert!(idents(src).iter().any(|s| s == "a`b"));
    assert!(idents(src).iter().any(|s| s == "x`y"));
}

#[test]
fn a_parameter_inside_a_quoted_name_is_text_and_one_after_it_is_named() {
    let names: Vec<&str> = parameter_names("RETURN 1 AS `a``$hidden``b`, $shown").collect();
    assert_eq!(names, ["shown"]);
}
