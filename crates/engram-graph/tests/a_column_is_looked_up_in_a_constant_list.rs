//! `x.v IN <a constant list>` over a column: the needles are looked up in the list's sorted
//! values, and answered as the list read item by item answers them, and as the general plan
//! does. Values and lists of numbers, strings, booleans, dates, lists and nulls, a value that is
//! no number, and integers past what a float tells apart.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::pipeline::set_column_in_lookup;
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const LOOKED_UP: &str = "interp.columnar IN looked its needles up in the list's sorted values";
const FLOAT_END: i64 = 1 << 53;

/// The values asked of and listed: `i` past them is none.
fn value(i: usize) -> Option<Value> {
    Some(match i {
        0..=19 => Value::Int(i as i64),
        20 => Value::Float(3.0),
        21 => Value::Float(-0.0),
        22 => Value::Float(2.5),
        23 => Value::Int(FLOAT_END + 1),
        24 => Value::Int(FLOAT_END),
        25 => Value::Float(FLOAT_END as f64),
        26 => Value::Str("3".into()),
        27 => Value::Str("a".into()),
        28 => Value::Bool(true),
        29 => Value::Bool(false),
        30 => Value::Date(18_262),
        31 => Value::List(vec![Value::Int(3)].into()),
        32 => Value::Int(-7),
        _ => return None,
    })
}

const VALUES: usize = 33;

/// `P {id}` with a `HAS` to each of `n` `A {id, v}`, `v` each of [`value`] in turn and then none.
fn graph(n: usize) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let p = g.create_node(&["P".to_string()], &BTreeMap::from([("id".to_string(), Value::Int(0))])).expect("P");
    for i in 0..n {
        let mut props = BTreeMap::from([("id".to_string(), Value::Int(i as i64))]);
        if let Some(v) = value(i % (VALUES + 2)) {
            props.insert("v".to_string(), v);
        }
        let a = g.create_node(&["A".to_string()], &props).expect("an A");
        g.create_rel(p, "HAS", a, &none).expect("a HAS");
    }
    g
}

/// The ids `test` keeps of a hop's ends with `l` the list, and how many needles were looked up. The end has
/// no label in the pattern: a label's nodes are filtered one at a time from its columns, where the evaluator
/// looks each needle up itself.
fn kept(g: &Graph, test: &str, l: &Value) -> (Vec<Vec<Value>>, u64) {
    let q = format!("MATCH (p:P)-[:HAS]->(a) WHERE {test} RETURN a.id AS i ORDER BY i LIMIT 9000");
    let parsed = parse_statement(&q).expect("parses");
    let (r, trace) = engram_observe::with_trace(|| run_query(g, &parsed, BTreeMap::from([("l".to_string(), l.clone())])));
    let rows = r.unwrap_or_else(|e| panic!("`{q}`: {e:?}")).rows;
    (rows, trace.counters().get(LOOKED_UP).copied().unwrap_or(0))
}

/// `test` over `l` three ways: how many needles the lookup answered.
fn alike(g: &Graph, case: &str, test: &str, l: &Value) -> u64 {
    g.set_columnar_scans(false);
    let (general, _) = kept(g, test, l);
    g.set_columnar_scans(true);
    set_column_in_lookup(false);
    let (compared, none) = kept(g, test, l);
    set_column_in_lookup(true);
    let (found, n) = kept(g, test, l);
    assert_eq!(none, 0, "{case}: looked up with the switch off");
    assert_eq!(compared, general, "{case}: compared, apart from the general plan: {test}");
    assert_eq!(found, general, "{case}: looked up, apart from the general plan: {test}");
    n
}

fn list(items: impl IntoIterator<Item = Value>) -> Value {
    Value::List(items.into_iter().collect::<Vec<Value>>().into())
}

const TESTS: [&str; 3] = ["a.v IN $l", "NOT a.v IN $l", "(a.v IN $l) IS NULL"];

#[test]
fn a_column_is_looked_up_as_its_list_is_read() {
    let g = graph(200);
    let ints = || (0..40).map(|i| Value::Int(i * 3));
    let every = || (0..VALUES).filter_map(value);
    for (case, l, looks) in [
        ("integers", list(ints()), true),
        ("integers and a null", list(ints().chain([Value::Null])), true),
        ("every kind", list(every()), true),
        ("every kind and a null", list(every().chain([Value::Null])), true),
        ("floats and no number", list((0..40).map(|i| Value::Float(f64::from(i) / 2.0)).chain([Value::Float(f64::NAN)])), true),
        ("strings and a null", list((0..20).map(|i| Value::Str(i.to_string())).chain([Value::Null])), true),
        ("nulls", list((0..20).map(|_| Value::Null)), true),
        ("strings", list((0..20).map(|i| Value::Str(i.to_string()))), false),
        ("a few", list([Value::Int(3), Value::Float(2.5)]), false),
        ("none", list([]), false),
        ("a null for a list", Value::Null, false),
        ("one value for a list", Value::Int(3), false),
    ] {
        for test in TESTS {
            let n = alike(&g, case, test, &l);
            if test == TESTS[0] {
                assert_eq!(n > 0, looks, "{case}: looked up {n} needles");
            }
        }
    }
}

/// Fewer needles than the steps of a lookup: the list isn't sorted for them.
#[test]
fn a_few_needles_are_compared() {
    let g = graph(5);
    let l = list((0..4_000).map(Value::Int));
    assert_eq!(alike(&g, "five needles", TESTS[0], &l), 0, "a list of 4,000 was sorted for five needles");
}

#[test]
fn looked_up_in_random_lists_the_answers_are_the_same() {
    let g = graph(120);
    let mut at = 11u64;
    let mut below = |n: usize| {
        at = at.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((at >> 33) % n as u64) as usize
    };
    let mut looked = 0;
    for turn in 0..150 {
        let len = below(60);
        let l = list((0..len).map(|_| value(below(VALUES + 1)).unwrap_or(Value::Null)).collect::<Vec<Value>>());
        looked += alike(&g, &format!("turn {turn}"), TESTS[below(TESTS.len())], &l);
    }
    assert!(looked > 1_000, "the premise: {looked} needles were looked up");
}
