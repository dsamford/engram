//! `apoc.coll.*` and `apoc.map.*`: what each answers, from APOC 5.26's source; that each is charged for what it
//! builds before it builds it; and that a malformed call is refused for what is wrong with it.

use std::collections::BTreeMap;

use engram_cypher::eval::is_known_function;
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

/// Each `(call, what it answers)`, the answer written as an expression. Compared as they print, which tells a null
/// from a null and `1` from `1.0`.
fn answers(cases: &[(&str, &str)]) {
    for (call, want) in cases {
        assert_eq!(format!("{:?}", run(call)), format!("{:?}", run(want)), "`{call}` is `{want}`");
    }
}

#[test]
fn a_list_function_answers_as_apoc_does() {
    answers(&[
        ("apoc.coll.max([1, 3.5, 2])", "3.5"),
        ("apoc.coll.max([null, 1, null])", "1"),
        ("apoc.coll.max([])", "null"),
        ("apoc.coll.max(null)", "null"),
        ("apoc.coll.max(['a', 'c', 'b'])", "'c'"),
        // `<` can't put a string beside a number: the first stays.
        ("apoc.coll.max([1, 'a'])", "1"),
        ("apoc.coll.sum([1, 2.5])", "3.5"),
        ("apoc.coll.sum([1, 2])", "3.0"),
        ("apoc.coll.sum([])", "null"),
        ("apoc.coll.avg([1, 2])", "1.5"),
        ("apoc.coll.avg(null)", "null"),
        ("apoc.coll.contains([1, 2], 2.0)", "true"),
        ("apoc.coll.contains([1, null], null)", "false"),
        ("apoc.coll.contains(null, 1)", "false"),
        ("apoc.coll.contains([[1, null]], [1, null])", "true"),
        ("apoc.coll.indexOf([5, 6, 6], 6)", "1"),
        ("apoc.coll.indexOf([5], 6)", "-1"),
        ("apoc.coll.indexOf(null, 6)", "-1"),
        ("apoc.coll.sort([3, 1.5, 2])", "[1.5, 2, 3]"),
        ("apoc.coll.sort(['b', 'B', 'a'])", "['B', 'a', 'b']"),
        ("apoc.coll.sort(null)", "[]"),
        ("apoc.coll.flatten([1, [2, [3]], []])", "[1, 2, [3]]"),
        ("apoc.coll.flatten([1, [2, [3]]], true)", "[1, 2, 3]"),
        ("apoc.coll.flatten(null)", "[]"),
        ("apoc.coll.union([1, 2, 1], [2.0, 3])", "[1, 2, 3]"),
        ("apoc.coll.union(null, [1, 1])", "[1, 1]"),
        ("apoc.coll.union([1, 1], null)", "[1, 1]"),
        ("apoc.coll.union([null, null], [null])", "[null]"),
        ("apoc.coll.intersection([1, 2, 2, 3], [3, 2])", "[2, 3]"),
        ("apoc.coll.intersection(null, [1])", "[]"),
        ("apoc.coll.subtract([1, 2, 2, 3, 3], [2])", "[1, 3]"),
        ("apoc.coll.subtract(null, [1])", "null"),
        ("apoc.coll.subtract([1, 1], null)", "[1, 1]"),
        ("apoc.coll.zip([1, 2, 3], ['a', 'b'])", "[[1, 'a'], [2, 'b'], [3, null]]"),
        ("apoc.coll.zip([1], ['a', 'b'])", "[[1, 'a']]"),
        ("apoc.coll.zip([1], [])", "[]"),
        ("apoc.coll.zip(null, [1])", "null"),
        ("apoc.coll.pairs([1, 2, 3])", "[[1, 2], [2, 3], [3, null]]"),
        ("apoc.coll.pairs([1])", "[]"),
        ("apoc.coll.pairs(null)", "null"),
        ("apoc.coll.frequencies([1, 'a', 1.0])", "[{item: 1, count: 2}, {item: 'a', count: 1}]"),
        ("apoc.coll.frequencies(null)", "[]"),
    ]);
}

#[test]
fn a_map_function_answers_as_apoc_does() {
    answers(&[
        ("apoc.map.fromPairs([['a', 1], ['b', 2], ['a', 3]])", "{a: 3, b: 2}"),
        ("apoc.map.fromPairs([[], [null, 1], ['c'], [1, 2], [true, 3]])", "{c: null, `1`: 2, `true`: 3}"),
        ("apoc.map.fromLists(['a', 'b'], [1, null])", "{a: 1, b: null}"),
        ("apoc.map.merge({a: 1, b: 1}, {b: 2})", "{a: 1, b: 2}"),
        ("apoc.map.merge(null, {b: 2})", "{b: 2}"),
        ("apoc.map.merge(null, null)", "{}"),
        ("apoc.map.mergeList([{a: 1}, {b: 2}, {a: 3}])", "{a: 3, b: 2}"),
        ("apoc.map.setKey({a: 1}, 'a', 2)", "{a: 2}"),
        ("apoc.map.setKey(null, 'a', 2)", "{a: 2}"),
        ("apoc.map.setKey({a: 1}, null, 2)", "{a: 1}"),
        ("apoc.map.removeKey({a: 1, b: {a: 2}}, 'a')", "{b: {a: 2}}"),
        ("apoc.map.removeKey({a: 1, b: {a: 2}, c: {a: 1, d: 1}}, 'a', {recursive: true})", "{c: {d: 1}}"),
        ("apoc.map.removeKey({b: {a: 2}}, 'a', {recursive: true})", "{b: {a: 2}}"),
        ("apoc.map.removeKeys({a: 1, b: 2, c: 3}, ['a', 'c'])", "{b: 2}"),
        (
            "apoc.map.removeKeys({l: [{a: 1}, {a: 1, b: 2}, 5], m: [{a: 1}]}, ['a'], {recursive: true})",
            "{l: [{b: 2}, 5]}",
        ),
        ("apoc.map.submap({a: 1, b: 2}, ['a'])", "{a: 1}"),
        ("apoc.map.submap({a: 1}, ['a', 'b'], [8, 9])", "{a: 1, b: 9}"),
        ("apoc.map.submap({a: 1}, ['a', 'b'], [], false)", "{a: 1, b: null}"),
        ("apoc.map.submap(null, ['a'])", "null"),
        ("apoc.map.values({a: 1, b: 2}, ['b', 'x', 'a'])", "[2, 1]"),
        ("apoc.map.values({a: 1}, ['x', 'a'], true)", "[null, 1]"),
        ("apoc.map.values({a: 1})", "[]"),
        ("apoc.map.groupBy([{id: 1, v: 'a'}, {id: 1, v: 'b'}, {v: 'c'}, 7], 'id')", "{`1`: {id: 1, v: 'b'}}"),
    ]);
}

#[test]
fn two_of_apocs_functions_are_the_built_ins_they_name() {
    assert_eq!(parse_expression("apoc.create.uuid()").unwrap(), parse_expression("randomUUID()").unwrap());
    assert!(parse_expression("apoc.create.uuid()").unwrap().draws(), "so each row draws its own");
    assert_eq!(parse_expression("apoc.date.currentTimestamp()").unwrap(), parse_expression("timestamp()").unwrap());
}

/// Every function here is known before a row is read, and under no argument at all is refused for having none.
#[test]
fn each_is_known_by_its_name() {
    for name in [
        "coll.max", "coll.sum", "coll.avg", "coll.contains", "coll.indexof", "coll.sort", "coll.flatten", "coll.union",
        "coll.intersection", "coll.subtract", "coll.zip", "coll.pairs", "coll.frequencies", "map.frompairs",
        "map.fromlists", "map.merge", "map.mergelist", "map.setkey", "map.removekey", "map.removekeys", "map.submap",
        "map.values", "map.groupby",
    ] {
        assert!(is_known_function(&format!("apoc.{name}")), "{name}");
        let e = with(&format!("apoc.{name}()"), &[]).expect_err(name);
        assert!(e.to_string().contains("argument(s), got 0"), "{name}: {e}");
    }
    assert!(!is_known_function("apoc.coll.nosuch"));
}

#[test]
fn a_malformed_call_is_refused_for_what_is_wrong_with_it() {
    for (src, wrong) in [
        ("apoc.coll.sum([1, 'a'])", "a list of numbers, got string"),
        ("apoc.coll.sum(['a'])", "a list of numbers"),
        ("apoc.coll.sort([1, 'a'])", "values of one type"),
        ("apoc.coll.sort([1, null])", "can't sort"),
        ("apoc.coll.sort([duration('P1D')])", "can't sort"),
        ("apoc.coll.zip(1, [])", "takes a list"),
        ("apoc.coll.flatten([1], 'yes')", "takes a boolean"),
        ("apoc.map.fromLists(['a'], [])", "of one length"),
        ("apoc.map.fromLists([1], [1])", "a string for a key"),
        ("apoc.map.fromPairs([[[1], 2]])", "for a key"),
        ("apoc.map.mergeList([{a: 1}, null])", "got null"),
        ("apoc.map.submap({a: 1}, ['a', 'secret'])", "at place 1"),
        ("apoc.map.removeKey({a: 1}, 'a', {recursve: true})", "no option `recursve`"),
        ("apoc.map.merge(1, {})", "takes a map"),
    ] {
        match with(src, &[]) {
            Err(e) => assert!(e.to_string().contains(wrong) && !e.to_string().contains("secret"), "`{src}`: {e}"),
            Ok(v) => panic!("`{src}` answered {v:?}"),
        }
    }
    let node = Value::Node { id: 1, labels: vec![], props: BTreeMap::from([("a".to_string(), Value::Int(1))]) };
    let e = with("apoc.map.removeKey($n, 'a')", &[("n", node)]).expect_err("a node is no map");
    assert!(e.to_string().contains("properties(…)"), "{e}");
}

/// Refused under an allowance of less than it builds, and answered under one of twice that: a call that could build
/// far more than it is handed is stopped before it does.
#[test]
fn each_is_charged_before_it_builds() {
    let ints = |n: i64| Value::List((0..n).map(Value::Int).collect::<Vec<_>>().into());
    let texts = |n: usize| Value::List((0..n).map(|i| Value::Str(format!("{i:0>640}"))).collect::<Vec<_>>().into());
    let nested = Value::List(vec![ints(500); 4].into());
    let wide = Value::Map(BTreeMap::from([("k".to_string(), Value::Str("x".repeat(6400)))]));
    let again = Value::List(vec![Value::Str("k".into()); 50].into());
    for (src, params, least) in [
        ("size(apoc.coll.flatten($a))", vec![("a", nested.clone())], 2_000),
        ("size(apoc.coll.flatten($a, true))", vec![("a", nested)], 2_000),
        ("size(apoc.coll.zip($a, $a))", vec![("a", ints(500))], 1_500),
        ("size(apoc.coll.pairs($a))", vec![("a", ints(500))], 1_500),
        ("size(apoc.coll.union($a, $b))", vec![("a", ints(500)), ("b", ints(900))], 900),
        ("size(apoc.coll.frequencies($a))", vec![("a", ints(500))], 1_500),
        ("size(apoc.coll.sort($a))", vec![("a", texts(100))], 1_000),
        ("size(apoc.map.values($m, $k))", vec![("m", wide.clone()), ("k", again)], 5_000),
        ("apoc.map.mergeList($a) IS NULL", vec![("a", Value::List(vec![wide.clone(); 20].into()))], 2_000),
        ("apoc.map.merge($m, $m) IS NULL", vec![("m", wide)], 100),
    ] {
        {
            let _allowance = ListAllowance::install(Some(least - 1));
            match with(src, &params) {
                Err(EvalError::ListBudget { what }) => assert!(what.contains("apoc."), "`{src}` is named: {what}"),
                other => panic!("`{src}` under an allowance of {}: {other:?}", least - 1),
            }
        }
        let _allowance = ListAllowance::install(Some(least * 4));
        if let Err(e) = with(src, &params) {
            panic!("`{src}` under an allowance of {}: {e}", least * 4);
        }
    }
}

/// Values no number tells apart by itself: a point by its place, a vector by what it holds, and the two zeroes as one.
#[test]
fn points_and_vectors_are_told_apart_in_a_set() {
    for (src, want) in [
        ("size(apoc.coll.union([point({x: 1, y: 2}), point({x: 1, y: 3})], [point({x: 1.0, y: 2.0})]))", 2),
        ("size(apoc.coll.union([point({x: 0.0, y: 2})], [point({x: -0.0, y: 2})]))", 1),
        ("size(apoc.coll.union([point({x: 1, y: 2})], [point({longitude: 1, latitude: 2})]))", 2),
        ("size(apoc.coll.union([vector([1, 2], 2, 'FLOAT32')], [vector([1, 2], 2, 'FLOAT32'), vector([1, 3], 2, 'FLOAT32')]))", 2),
        ("size(apoc.coll.union([vector([1, 2], 2, 'FLOAT32')], [vector([1, 2], 2, 'FLOAT64')]))", 2),
        ("size(apoc.coll.union([0.0], [-0.0, 0]))", 1),
    ] {
        assert_eq!(run(src), Value::Int(want), "`{src}`");
    }
}

/// Removing many keys from a large map asks a set, not a list, for each entry.
#[test]
fn many_keys_are_removed_from_a_large_map_in_one_pass() {
    let names: Vec<String> = (0..50_000).map(|i| format!("k{i}")).collect();
    let map = Value::Map(names.iter().map(|k| (k.clone(), Value::Int(1))).collect());
    let keys = Value::List(names.iter().skip(1).map(|k| Value::Str(k.clone())).collect::<Vec<_>>().into());
    let got = with("apoc.map.removeKeys($m, $k)", &[("m", map), ("k", keys)]).unwrap();
    assert_eq!(got, Value::Map(BTreeMap::from([("k0".to_string(), Value::Int(1))])));
}

/// Fifty thousand different values are told apart by a number each, not each against every other.
#[test]
fn a_large_set_is_told_apart_without_comparing_all_pairs() {
    let ints = Value::List((0..50_000).map(Value::Int).collect::<Vec<_>>().into());
    let floats = Value::List((0..50_000).map(|i| Value::Float(f64::from(i))).collect::<Vec<_>>().into());
    let got = with("size(apoc.coll.union($a, $b))", &[("a", ints), ("b", floats)]).unwrap();
    assert_eq!(got, Value::Int(50_000), "an integer and the float it equals are one value");
}
