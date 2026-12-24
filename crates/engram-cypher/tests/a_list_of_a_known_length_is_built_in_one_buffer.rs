//! A list whose length is known before its first value is built in one
//! buffer of that length (ledger L-2622). A vector that grows copies its
//! values into a buffer of twice its capacity and lets the old one go, which
//! the allocator gives back only some time later: grown value by value, a
//! list of 2^21 + 1 values stood at 2.6 times what it was charged. Where the
//! length is known — `range()`, a comprehension nothing filters, a shared
//! list's concatenation — nothing is grown; where a filter decides, a bound
//! is no length, and the list grows, charged.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Scope, Value, VarMap, eval, parse_expression};

fn eval_of(text: &str, params: &BTreeMap<String, Value>) -> Value {
    let vars = VarMap::new();
    let scope = Scope::over(params, &vars, None, None);
    let e = parse_expression(text).expect("parses");
    eval(&e, &scope).expect("evaluates")
}

/// A list's length and capacity.
fn sized(v: &Value) -> (usize, usize) {
    match v {
        Value::List(items) => (items.len(), items.capacity()),
        other => panic!("not a list: {other:?}"),
    }
}

fn numbers(n: i64) -> BTreeMap<String, Value> {
    let mut params = BTreeMap::new();
    params.insert("xs".to_string(), Value::List(Arc::new((0..n).map(Value::Int).collect())));
    params
}

/// `range()` OF A KNOWN LENGTH IS ONE BUFFER OF IT: just past a power of
/// two, where growing value by value leaves the most room unused.
#[test]
fn a_range_is_built_in_one_buffer_of_its_length() {
    for n in [4_097usize, 65_537, 100_000] {
        let (len, cap) = sized(&eval_of(&format!("range(1, {n})"), &BTreeMap::new()));
        assert_eq!(len, n, "the fixture: range(1, {n})");
        assert_eq!(cap, n, "range(1, {n}) was built in a buffer of {cap} values, grown past its length");
    }
}

/// A COMPREHENSION NOTHING FILTERS IS ONE BUFFER OF ITS SOURCE'S LENGTH;
/// one a filter decides grows, holding what it keeps.
#[test]
fn a_comprehension_nothing_filters_is_built_in_one_buffer_of_its_source() {
    let params = numbers(70_001);
    let (len, cap) = sized(&eval_of("[x IN $xs | x + 1]", &params));
    assert_eq!(len, 70_001, "the fixture: every value comes out");
    assert_eq!(cap, 70_001, "a comprehension nothing filters was built in a buffer of {cap} values, grown");
    let (len, cap) = sized(&eval_of("[x IN $xs WHERE x % 2 = 0 | x]", &params));
    assert_eq!(len, 35_001, "the fixture: half come out");
    assert!(cap >= len, "a filtered comprehension holds what it keeps");
}

/// A SHARED LIST'S CONCATENATION IS A NEW LIST OF EXACTLY BOTH: the list a
/// parameter holds is left as it was, and the new one is not grown.
#[test]
fn a_shared_lists_concatenation_is_a_new_list_of_exactly_both() {
    let params = numbers(50_000);
    let (len, cap) = sized(&eval_of("$xs + [1, 2, 3]", &params));
    assert_eq!((len, cap), (50_003, 50_003), "a shared list joined to another was not a list of exactly both");
    let (len, cap) = sized(&eval_of("$xs + 7", &params));
    assert_eq!((len, cap), (50_001, 50_001), "a value appended to a shared list was not a list of exactly both");
    let (len, cap) = sized(&eval_of("7 + $xs", &params));
    assert_eq!((len, cap), (50_001, 50_001), "a value prepended to a shared list was not a list of exactly both");
    assert_eq!(sized(&params["xs"]).0, 50_000, "the shared list was changed");
}
