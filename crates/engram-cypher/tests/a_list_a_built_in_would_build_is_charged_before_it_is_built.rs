//! A built-in whose result can be many times what it is handed is charged what it would build BEFORE it builds it,
//! and one past the evaluation's list allowance is refused with nothing built (ledger L-2367): `range()`, `split()`,
//! `replace()`, `engram.matrix.toList()`, `toFloatList()` of a VECTOR, and `apoc.convert.fromJsonList()` and
//! `fromJsonMap()`, whose arrays are counted at every depth.
//!
//! Each is held at its boundary: under an allowance of exactly what it builds it answers, and under one value less it
//! is refused. So the charge is what the call builds, neither more (a call refused that builds within the allowance)
//! nor less (one built past it).

use std::collections::BTreeMap;

use engram_cypher::{EvalError, ListAllowance, Scope, Value, VarMap, eval, parse_expression};

fn run(src: &str, params: &[(&str, Value)]) -> Result<Value, EvalError> {
    let params: BTreeMap<String, Value> = params.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect();
    let vars = VarMap::new();
    let scope = Scope::over(&params, &vars, None, None);
    eval(&parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), &scope)
}

fn s(text: &str) -> Value {
    Value::Str(text.to_string())
}

fn floats(n: usize) -> Value {
    Value::List((0..n).map(|i| Value::Float(i as f64)).collect::<Vec<_>>().into())
}

/// `src` builds exactly `values`: answered under an allowance of that many, and refused before it builds under one
/// value less.
fn held_at(src: &str, params: &[(&str, Value)], values: usize) {
    {
        let _allowance = ListAllowance::install(Some(values));
        if let Err(e) = run(src, params) {
            panic!("`{src}` builds {values} values and was refused under an allowance of {values}: {e}");
        }
    }
    let _allowance = ListAllowance::install(Some(values - 1));
    match run(src, params) {
        Err(EvalError::ListBudget { what }) => {
            assert!(what.contains(&values.to_string()), "`{src}`: the refusal names what it would build: {what}");
        }
        other => panic!("`{src}` builds {values} values; under an allowance of {}: {other:?}", values - 1),
    }
}

#[test]
fn each_built_in_is_charged_what_it_builds_before_it_builds_it() {
    held_at("size(range(1, $n))", &[("n", Value::Int(100))], 100);
    // A piece a delimiter, and one more.
    held_at("size(split($s, ','))", &[("s", s(&",".repeat(99)))], 100);
    // Ten matches, each a 640-byte replacement: 6,400 bytes, at 64 bytes a value.
    held_at("size(replace($s, 'a', $t))", &[("s", s(&"a".repeat(10))), ("t", s(&"x".repeat(640)))], 100);
    // An empty search matches before every character and at the end: 2 + 3 x 640 bytes.
    held_at("size(replace('ab', '', $t))", &[("t", s(&"x".repeat(640)))], 30);
    // Three rows of four, and the three rows.
    let rows = Value::List(vec![floats(4), floats(4), floats(4)].into());
    held_at("size(engram.matrix.toList(engram.matrix($rows, 4, 'FLOAT16')))", &[("rows", rows)], 15);
    held_at("size(toFloatList(vector($f, 100, 'FLOAT32')))", &[("f", floats(100))], 100);
    held_at("size(toIntegerList(vector($f, 100, 'FLOAT32')))", &[("f", floats(100))], 100);
}

#[test]
fn a_json_document_is_charged_every_array_value_at_every_depth() {
    // The outer list's three, the first inner list's three and the second's one; the empty list holds none.
    held_at("size(apoc.convert.fromJsonList($j))", &[("j", s("[[0, 0, 0], [1], []]"))], 7);
    // A map's entries are not list values; its arrays' are.
    held_at("apoc.convert.fromJsonMap($j) IS NULL", &[("j", s(r#"{"a": [1, 2], "b": {"c": [3]}}"#))], 3);
    // A string's contents are no structure, its escapes included.
    held_at("size(apoc.convert.fromJsonList($j))", &[("j", s(r#"["a,b", "[c]", "d\"e,]", {"k": [1]}]"#))], 5);
    // A list nested in a list, built from two bytes of text a value, is charged in full, not as the one value the
    // outer list holds.
    let nested = format!("[[{}0]]", "0,".repeat(199));
    held_at("size(apoc.convert.fromJsonList($j))", &[("j", s(&nested))], 201);
}

/// At a list of separators the pieces are what is charged, as at one.
#[test]
fn a_split_at_several_separators_is_charged_its_pieces() {
    let at = |of: &[&str]| Value::List(of.iter().map(|t| s(t)).collect::<Vec<_>>().into());
    held_at("size(split($t, $at))", &[("t", s("a,b;c,d")), ("at", at(&[",", ";"]))], 4);
    // Into characters, with two of the five taken out.
    held_at("size(split($t, $at))", &[("t", s("a-b-c")), ("at", at(&["-", ""]))], 3);
    held_at("size(split($t, $at))", &[("t", s(&",;".repeat(2_000))), ("at", at(&[";", ","]))], 4_001);
}

/// A malformed call is refused for what is wrong with it, and never judged for a size it would not build.
#[test]
fn a_malformed_call_is_refused_for_what_is_wrong_with_it() {
    let _allowance = ListAllowance::install(Some(1));
    for (src, wrong) in [
        ("split(1, ',')", "takes a string and what to split it at"),
        ("split('a', [1])", "separators must be strings"),
        ("replace('a', 1, 'b')", "takes three strings"),
        ("range(1, 1000000, 0)", "step must not be zero"),
        ("apoc.convert.fromJsonList(1)", "takes a string"),
    ] {
        match run(src, &[]) {
            Err(e) => assert!(e.to_string().contains(wrong), "`{src}`: {e}"),
            Ok(v) => panic!("`{src}` answered {v:?}"),
        }
    }
}
