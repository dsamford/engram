//! `normalize(text[, form])` and `text IS [NOT] [form] NORMALIZED`. That the forms are Unicode's own is held by
//! `unicode::tests::the_forms_are_unicodes_own`, over Unicode's test file.

use std::collections::BTreeMap;

use engram_cypher::{EvalError, ListAllowance, Scope, Value, VarMap, eval, parse_expression};

fn with(src: &str, params: &[(&str, Value)]) -> Result<Value, EvalError> {
    let params: BTreeMap<String, Value> = params.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect();
    let vars = VarMap::new();
    let scope = Scope::over(&params, &vars, None, None);
    eval(&parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), &scope)
}

#[test]
fn each_form_and_its_test_answer() {
    // An angstrom sign; a letter with its ring in one character and in two; a ligature.
    let texts = [("sign", "\u{212B}"), ("one", "\u{C5}"), ("two", "A\u{30A}"), ("fi", "\u{FB01}")];
    let params: Vec<(&str, Value)> = texts.iter().map(|(k, v)| (*k, Value::Str((*v).into()))).collect();
    for (src, want) in [
        ("normalize($sign) = $one", Some(true)),
        ("normalize($two) = $one", Some(true)),
        ("normalize($sign, NFC) = $one", Some(true)),
        ("normalize($one, nfd) = $two", Some(true)),
        ("normalize($fi) = $fi", Some(true)),
        ("normalize($fi, NFKC) = 'fi'", Some(true)),
        ("normalize($fi, NFKD) = 'fi'", Some(true)),
        ("normalize('plain') = 'plain'", Some(true)),
        ("$one IS NORMALIZED", Some(true)),
        ("$two IS NORMALIZED", Some(false)),
        ("$two IS NOT NORMALIZED", Some(true)),
        ("$two IS NFD NORMALIZED", Some(true)),
        ("$one IS NOT NFD NORMALIZED", Some(true)),
        ("$fi IS NFC NORMALIZED", Some(true)),
        ("$fi IS nfkc normalized", Some(false)),
        ("'plain' IS NFKD NORMALIZED AND true", Some(true)),
        ("CASE $two WHEN IS NORMALIZED THEN false WHEN IS NFD NORMALIZED THEN true END", Some(true)),
        // Of what is no text nothing is known.
        ("null IS NORMALIZED", None),
        ("1 IS NORMALIZED", None),
        ("1 IS NOT NORMALIZED", None),
        ("normalize(null)", None),
        ("normalize(null, NFD)", None),
    ] {
        assert_eq!(with(src, &params), Ok(want.map_or(Value::Null, Value::Bool)), "`{src}`");
    }
}

/// The words are no keywords: each stays a variable's name everywhere else.
#[test]
fn the_words_of_it_are_names_elsewhere() {
    let mut vars = VarMap::new();
    vars.insert("NFC".into(), Value::Int(1));
    vars.insert("normalized".into(), Value::Int(2));
    let none = BTreeMap::new();
    let scope = Scope::over(&none, &vars, None, None);
    let e = parse_expression("NFC + normalized").expect("two names");
    assert_eq!(eval(&e, &scope), Ok(Value::Int(3)));
}

#[test]
fn what_is_no_form_or_no_text_is_refused() {
    for (src, wrong) in [
        ("normalize(1)", "takes a string: got integer"),
        ("normalize()", "got 0"),
        ("normalize('a', 'NFX')", "NFC, NFD, NFKC and NFKD"),
        ("normalize('a', 'NFC', 'NFC')", "NFC, NFD, NFKC and NFKD"),
        // The word is a form's name in its one place alone: here it is a variable, and there is none.
        ("normalize('a', NFC, NFC)", "NFC"),
    ] {
        let said = with(src, &[]).expect_err(src).to_string();
        assert!(said.contains(wrong), "`{src}`: {said}");
    }
    for src in ["'a' IS NFX NORMALIZED", "'a' IS NFC", "'a' IS NOT NFC NULL"] {
        assert!(parse_expression(src).is_err(), "`{src}`");
    }
}

/// ONE CHARACTER CAN BE EIGHTEEN: a text is charged for the most it may become before it becomes it.
#[test]
fn it_is_charged_for_the_most_it_may_become() {
    // 21,000 bytes, which come to 231,000.
    let long = [("s", Value::Str("\u{FDFA}".repeat(7_000)))];
    for src in ["size(normalize($s, NFKD))", "$s IS NFKC NORMALIZED"] {
        let _allowance = ListAllowance::install(Some(231_000 / 64));
        match with(src, &long) {
            Err(EvalError::ListBudget { what }) => assert!(what.contains("NORMALIZED") || what.contains("normalize()"), "`{src}`: {what}"),
            other => panic!("`{src}`: {}", other.map_or_else(|e| e.to_string(), |_| "answered".into())),
        }
    }
    assert_eq!(with("size(normalize($s, NFKD))", &long), Ok(Value::Int(126_000)));
}
