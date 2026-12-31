//! `apoc.text.*`: what each answers, by the rules of `java.util.regex`, `String.split` and `String.replaceAll` that
//! APOC 5.26 hands its arguments to; what is refused by name; and that each is charged before it builds.

use std::collections::BTreeMap;

use engram_cypher::{EvalError, ListAllowance, Scope, Value, VarMap, eval, parse_expression};

fn with(src: &str, params: &[(&str, Value)]) -> Result<Value, EvalError> {
    let params: BTreeMap<String, Value> = params.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect();
    let vars = VarMap::new();
    let scope = Scope::over(&params, &vars, None, None);
    eval(&parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), &scope)
}

fn run(src: &str) -> Value {
    with(src, &[]).unwrap_or_else(|e| panic!("`{src}`: {e}"))
}

#[test]
fn a_text_function_answers_as_apoc_does() {
    for (call, want) in [
        ("apoc.text.join(['a', 'b', 'c'], ', ')", "'a, b, c'"),
        ("apoc.text.join(['a', null], '-')", "'a-null'"),
        ("apoc.text.join([], '-')", "''"),
        ("apoc.text.join(null, '-')", "null"),
        ("apoc.text.join(['a'], null)", "null"),
        ("apoc.text.replace('Hello World!', '[^a-zA-Z]', '')", "'HelloWorld'"),
        ("apoc.text.replace('John Smith', '(\\\\w+) (\\\\w+)', '$2, $1')", "'Smith, John'"),
        ("apoc.text.replace('ab', '(?<x>a)', '[${x}]')", "'[a]b'"),
        // One group: `$12` is group 1, then a 2.
        ("apoc.text.replace('ab', '(a)', '$12')", "'a2b'"),
        ("apoc.text.replace('ab', '(a)|b', '<$1>')", "'<a><>'"),
        ("apoc.text.replace('5', '5', '\\\\$5')", "'$5'"),
        ("apoc.text.replace('a', 'b', 'c')", "'a'"),
        ("apoc.text.replace(null, 'b', 'c')", "null"),
        // An empty match stands after each match too: Java's rule.
        ("apoc.text.replace('baac', 'a*', '-')", "'-b--c-'"),
        ("apoc.text.replace('é', '', '-')", "'-é-'"),
        ("apoc.text.split('a, b,c', ', ?')", "['a', 'b', 'c']"),
        ("apoc.text.split('a,b,,', ',')", "['a', 'b']"),
        ("apoc.text.split('a,b,,', ',', -1)", "['a', 'b', '', '']"),
        ("apoc.text.split('a,b,c', ',', 2)", "['a', 'b,c']"),
        ("apoc.text.split('a,b,c', ',', 1)", "['a,b,c']"),
        ("apoc.text.split(',a', ',')", "['', 'a']"),
        ("apoc.text.split('abc', '')", "['a', 'b', 'c']"),
        ("apoc.text.split(',,a,,b,,', ',')", "['', '', 'a', '', 'b']"),
        ("apoc.text.split(',,a', ',', 2)", "['', ',a']"),
        ("apoc.text.split(',,', ',', 2)", "['', ',']"),
        ("apoc.text.split('', ',')", "['']"),
        ("apoc.text.split(',', ',')", "[]"),
        ("apoc.text.split('abc', ',')", "['abc']"),
        ("apoc.text.split('abc', null)", "null"),
        ("apoc.text.regexGroups('a1 b2', '([a-z])(\\\\d)')", "[['a1', 'a', '1'], ['b2', 'b', '2']]"),
        ("apoc.text.regexGroups('b', '(a)|b')", "[['b', null]]"),
        ("apoc.text.regexGroups('b', 'x')", "[]"),
        ("apoc.text.regexGroups(null, 'x')", "[]"),
        // What stands before a match is seen by it.
        ("apoc.text.regexGroups('aa', '\\\\ba')", "[['a']]"),
        ("apoc.text.capitalize('neo4j')", "'Neo4j'"),
        ("apoc.text.capitalize('')", "''"),
        ("apoc.text.capitalize('école')", "'École'"),
        ("apoc.text.capitalize(null)", "null"),
        ("apoc.text.clean('Hello, World! 42')", "'helloworld42'"),
        ("apoc.text.clean('Größe Ångström Éa')", "'groesseangstroemea'"),
        // A letter and its mark in two characters is no umlaut to it.
        ("apoc.text.clean('a\\u0308')", "'a'"),
        ("apoc.text.clean('-- _')", "''"),
        ("apoc.text.clean(null)", "null"),
    ] {
        assert_eq!(run(call), run(want), "`{call}` is `{want}`");
    }
}

/// By the digests any SHA-256 gives of the text written beside each.
#[test]
fn sha256_is_of_the_texts_one_after_another() {
    for (call, digest) in [
        // ""
        ("apoc.util.sha256([])", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        ("apoc.util.sha256([null])", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        // "abc"
        ("apoc.util.sha256(['abc'])", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        ("apoc.util.sha256(['a', null, 'bc'])", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        // "12.5true[1, , x]{a=1, b=[]}2026-01-02"
        ("apoc.util.sha256([1, 2.5, true, [1, null, 'x'], {b: [], a: 1}, date('2026-01-02')])", "dad2dac1cc616446d7c8f3a7126748d887b7a492041fa0f02b67e32856a3644c"),
    ] {
        assert_eq!(run(call), Value::Str(digest.into()), "`{call}`");
    }
    for (src, wrong) in [("apoc.util.sha256(null)", "got null"), ("apoc.util.sha256('abc')", "takes a list"), ("apoc.util.sha256([point({x: 1, y: 2})])", "no text to hash")] {
        assert!(with(src, &[]).expect_err(src).to_string().contains(wrong), "`{src}`");
    }
}

/// `=~` holds the whole text to a pattern and a search does not, though one cache keeps both.
#[test]
fn a_pattern_searched_for_is_not_the_one_a_text_is_held_to() {
    for _ in 0..2 {
        assert_eq!(run("'foo' =~ 'oo'"), Value::Bool(false));
        assert_eq!(run("apoc.text.replace('foo', 'oo', '')"), Value::Str("f".into()));
    }
}

#[test]
fn what_a_pattern_or_a_replacement_cannot_say_is_refused_by_name() {
    for (src, wrong) in [
        ("apoc.text.replace('aa', '(a)\\\\1', 'b')", "backreferences"),
        ("apoc.text.split('aa', '(?=a)')", "lookahead"),
        ("apoc.text.regexGroups('aa', 'a++')", "possessive"),
        ("apoc.text.split('aa', '(ab{500}){500}')", "size"),
        ("apoc.text.replace('a', 'a', '$1')", "a group the pattern does not have"),
        ("apoc.text.replace('a', 'a', '${x}')", "a group the pattern does not have"),
        ("apoc.text.replace('a', 'a', '$')", "names no group"),
        ("apoc.text.replace('a', 'a', 'b\\\\')", "ends in a"),
        ("apoc.text.join([1], ',')", "takes a string"),
        ("apoc.text.split('a', ',', 'x')", "an integer for its limit"),
        ("apoc.text.capitalize()", "got 0"),
    ] {
        match with(src, &[]) {
            Err(e) => assert!(e.to_string().contains(wrong), "`{src}`: {e}"),
            Ok(v) => panic!("`{src}` answered {v:?}"),
        }
    }
}

#[test]
fn each_is_charged_before_it_builds() {
    let s = |t: String| Value::Str(t);
    for (src, params, least) in [
        // A thousand matches, each a 640-byte replacement.
        ("size(apoc.text.replace($s, 'a', $t))", vec![("s", s("a".repeat(1000))), ("t", s("x".repeat(640)))], 10_000),
        // A group taken a hundred times over.
        ("size(apoc.text.replace($s, '(.*)x', $t))", vec![("s", s("a".repeat(6400) + "x")), ("t", s("$1".repeat(100)))], 10_000),
        ("size(apoc.text.split($s, ''))", vec![("s", s("a".repeat(5000)))], 5_000),
        ("size(apoc.text.regexGroups($s, '((a))'))", vec![("s", s("a".repeat(1000)))], 4_000),
        (
            "size(apoc.text.join($l, $t))",
            vec![("l", Value::List(vec![s(String::new()); 100].into())), ("t", s("x".repeat(6400)))],
            9_000,
        ),
    ] {
        {
            let _allowance = ListAllowance::install(Some(least - 1));
            match with(src, &params) {
                Err(EvalError::ListBudget { what }) => assert!(what.contains("apoc.text."), "`{src}` is named: {what}"),
                other => panic!("`{src}` under an allowance of {}: {}", least - 1, other.map_or_else(|e| e.to_string(), |_| "answered".into())),
            }
        }
        let _allowance = ListAllowance::install(Some(least * 3));
        if let Err(e) = with(src, &params) {
            panic!("`{src}` under an allowance of {}: {e}", least * 3);
        }
    }
}
