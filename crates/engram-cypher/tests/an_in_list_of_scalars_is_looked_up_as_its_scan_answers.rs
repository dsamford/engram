//! `IN` over a long list of scalars, held by a parameter or a bound variable,
//! is a lookup in the list's sorted values, and answers exactly what
//! comparing the needle with each item answers (ledger L-2308).
//!
//! The scan compared the needle with every item for every row: a writing
//! statement that walked 200,000 members for a list of 5,000 ids compared a
//! thousand million pairs, 12.5 s in a debug build. Held here: for every
//! value a lookup could get wrong (an integer past 2^53 beside the float it
//! converts to, the two zeroes, a NaN, a null, a string that reads as a
//! number, a list, a map, a date) as the needle, against two hundred lists
//! of those values, the answer is the scan's, true, false or null; the
//! lookup is taken for a scalar needle and a held list of 16 items or more,
//! and not for a shorter list, a list built for the row, or another needle;
//! and a list changed in place or dropped is never answered from what it
//! held.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Scope, Truth, Value, VarMap, eval, parse_expression};

const SORTED: &str = "cypher.IN sorted a held list's scalars once for lookups";
const LOOKED_UP: &str = "cypher.IN looked a scalar up in its held list's sorted values";

/// The values a lookup could get wrong, beside each other.
fn edges() -> Vec<Value> {
    vec![
        Value::Null,
        Value::Bool(true),
        Value::Bool(false),
        Value::Int(0),
        Value::Int(1),
        Value::Int(-1),
        Value::Int(9_007_199_254_740_992),
        Value::Int(9_007_199_254_740_993),
        Value::Int(i64::MAX),
        Value::Int(i64::MIN),
        Value::Float(0.0),
        Value::Float(-0.0),
        Value::Float(1.0),
        Value::Float(1.5),
        Value::Float(f64::NAN),
        Value::Float(f64::INFINITY),
        Value::Float(f64::NEG_INFINITY),
        Value::Float(9_007_199_254_740_992.0),
        Value::Float(9_223_372_036_854_775_808.0),
        Value::Str(String::new()),
        Value::Str("a".into()),
        Value::Str("A".into()),
        Value::Str("1".into()),
        Value::Str("1.0".into()),
        Value::Str("true".into()),
        Value::Str("é".into()),
        Value::List(Arc::new(vec![Value::Int(1)])),
        Value::List(Arc::new(vec![Value::Null])),
        Value::Map(BTreeMap::new()),
        Value::Date(0),
    ]
}

/// What comparing the needle with each item answers: any equal is true,
/// else any unknown is null, else false.
fn scanned(needle: &Value, list: &[Value]) -> Value {
    let mut unknown = false;
    for item in list {
        match needle.eq3(item) {
            Truth::True => return Value::Bool(true),
            Truth::Unknown => unknown = true,
            Truth::False => {}
        }
    }
    if unknown { Value::Null } else { Value::Bool(false) }
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// `src` with `$n` the needle and `$xs` the list, through the evaluator, and
/// its counters.
fn asked(src: &str, needle: &Value, list: &Arc<Vec<Value>>) -> (Value, BTreeMap<String, u64>) {
    let params = BTreeMap::from([("n".to_string(), needle.clone()), ("xs".to_string(), Value::List(list.clone()))]);
    let vars = VarMap::new();
    let scope = Scope::over(&params, &vars, None, None);
    let e = parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, c) = engram_observe::with_counters(|| eval(&e, &scope));
    (r.unwrap_or_else(|e| panic!("eval `{src}`: {e}")), c.into_iter().collect())
}

fn is_scalar(v: &Value) -> bool {
    matches!(v, Value::Bool(_) | Value::Int(_) | Value::Float(_) | Value::Str(_))
}

/// Two hundred lists of 16 to 40 of the edge values, drawn by a fixed
/// sequence; one in three holds no null.
fn lists() -> Vec<Arc<Vec<Value>>> {
    let e = edges();
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    (0..200)
        .map(|k| {
            let len = 16 + (next() % 25) as usize;
            let mut l: Vec<Value> = (0..len).map(|_| e[(next() % e.len() as u64) as usize].clone()).collect();
            if k % 3 == 0 {
                for v in &mut l {
                    if matches!(v, Value::Null) {
                        *v = Value::Str("no null here".into());
                    }
                }
            }
            Arc::new(l)
        })
        .collect()
}

/// EVERY NEEDLE AGAINST EVERY LIST answers what the scan answers, and the
/// lookup is taken exactly for a scalar needle.
#[test]
fn every_needle_against_every_list_answers_what_the_scan_answers() {
    let mut looked_up = 0;
    for list in lists() {
        for needle in edges() {
            let (got, c) = asked("$n IN $xs", &needle, &list);
            assert_eq!(got, scanned(&needle, &list), "{needle:?} IN {list:?}");
            let want = u64::from(is_scalar(&needle));
            assert_eq!(count(&c, LOOKED_UP), want, "{needle:?}: the lookup taken for a scalar needle alone");
            looked_up += want;
        }
    }
    assert!(looked_up > 3_000, "{looked_up}");
}

/// THE EDGES OF A DOUBLE, ONE AT A TIME (the security session's read): the
/// integer 2^53 + 1 equals neither the float 2^53 it converts to nor the
/// integer 2^53 (ledger L-2314); the two zeroes are one; a NaN equals
/// nothing, and a null in the list makes each miss null.
#[test]
fn the_edges_of_a_double_answer_as_eq3_does() {
    let with = |v: Value, null: bool| -> Arc<Vec<Value>> {
        let mut l: Vec<Value> = (0..20).map(|i| Value::Str(format!("filler-{i}"))).collect();
        l.push(v);
        if null {
            l.push(Value::Null);
        }
        Arc::new(l)
    };
    let big = 9_007_199_254_740_993i64;
    let cases: [(Value, Value, bool, Value); 9] = [
        (Value::Int(big), Value::Float(9_007_199_254_740_992.0), false, Value::Bool(false)),
        (Value::Int(big), Value::Int(big - 1), false, Value::Bool(false)),
        (Value::Int(big), Value::Int(big - 1), true, Value::Null),
        (Value::Float(9_007_199_254_740_992.0), Value::Int(big), false, Value::Bool(false)),
        (Value::Int(0), Value::Float(-0.0), false, Value::Bool(true)),
        (Value::Float(-0.0), Value::Int(0), false, Value::Bool(true)),
        (Value::Float(f64::NAN), Value::Float(f64::NAN), false, Value::Bool(false)),
        (Value::Float(f64::NAN), Value::Float(f64::NAN), true, Value::Null),
        (Value::Str("1".into()), Value::Int(1), false, Value::Bool(false)),
    ];
    for (needle, item, null, want) in cases {
        let list = with(item.clone(), null);
        let (got, c) = asked("$n IN $xs", &needle, &list);
        assert_eq!(got, want, "{needle:?} IN [.., {item:?}{}]", if null { ", null" } else { "" });
        assert_eq!(got, scanned(&needle, &list), "{needle:?}: the scan's answer");
        assert_eq!(count(&c, LOOKED_UP), 1, "{needle:?}: looked up");
    }
}

/// A LIST IS SORTED ONCE: the first scalar needle builds its values, and
/// the needles after it on the thread look up what was built.
#[test]
fn a_held_list_is_sorted_once_for_every_needle() {
    let list: Arc<Vec<Value>> = Arc::new((0..1_000).map(|i| Value::Str(format!("id-{i}"))).collect());
    let (first, c) = asked("$n IN $xs", &Value::Str("id-999".into()), &list);
    assert_eq!((first, count(&c, SORTED), count(&c, LOOKED_UP)), (Value::Bool(true), 1, 1));
    for (needle, want) in [("id-0", true), ("id-500", true), ("id-1000", false), ("ID-1", false)] {
        let (got, c) = asked("$n IN $xs", &Value::Str(needle.into()), &list);
        assert_eq!((got, count(&c, SORTED), count(&c, LOOKED_UP)), (Value::Bool(want), 0, 1), "{needle}");
    }
    // NOT IN, as an application writes it.
    let (got, _) = asked("NOT $n IN $xs", &Value::Str("id-7".into()), &list);
    assert_eq!(got, Value::Bool(false));
}

/// THE SCAN IS KEPT where nothing is held to build from, or too little: a
/// list of 15, a list the expression builds, and a list held by a variable
/// of the row, which is held and looked up.
#[test]
fn a_short_list_or_one_built_for_the_row_is_scanned() {
    let short: Arc<Vec<Value>> = Arc::new((0..15).map(Value::Int).collect());
    let (got, c) = asked("$n IN $xs", &Value::Int(14), &short);
    assert_eq!((got, count(&c, LOOKED_UP)), (Value::Bool(true), 0));

    let literal = format!("$n IN [{}]", (0..40).map(|i| i.to_string()).collect::<Vec<_>>().join(", "));
    let (got, c) = asked(&literal, &Value::Int(39), &short);
    assert_eq!((got, count(&c, SORTED), count(&c, LOOKED_UP)), (Value::Bool(true), 0, 0));

    let long: Arc<Vec<Value>> = Arc::new((0..40).map(Value::Int).collect());
    let params = BTreeMap::from([("n".to_string(), Value::Float(39.0))]);
    let vars = VarMap::new();
    let mut scope = Scope::over(&params, &vars, None, None);
    scope.locals.push(("xs".to_string(), Value::List(long)));
    let e = parse_expression("$n IN xs").expect("parse");
    let (got, c) = engram_observe::with_counters(|| eval(&e, &scope));
    let c: BTreeMap<String, u64> = c.into_iter().collect();
    assert_eq!((got.expect("eval"), count(&c, LOOKED_UP)), (Value::Bool(true), 1));
}

/// A LIST CHANGED IN PLACE OR DROPPED is never answered from what it held:
/// the memo holds the list weakly, and a change in place parts it from the
/// memo. Five lists in turn, one more than the memo keeps, answer right.
#[test]
fn a_list_changed_or_dropped_is_never_answered_from_what_it_held() {
    let ids = |tag: &str| -> Arc<Vec<Value>> { Arc::new((0..20).map(|i| Value::Str(format!("{tag}-{i}"))).collect()) };
    let mut xs = ids("a");
    assert_eq!(asked("$n IN $xs", &Value::Str("a-3".into()), &xs).0, Value::Bool(true));
    Arc::make_mut(&mut xs)[3] = Value::Str("changed".into());
    assert_eq!(asked("$n IN $xs", &Value::Str("a-3".into()), &xs).0, Value::Bool(false));
    assert_eq!(asked("$n IN $xs", &Value::Str("changed".into()), &xs).0, Value::Bool(true));
    drop(xs);
    for round in 0..3 {
        let fresh = ids(&format!("b{round}"));
        assert_eq!(asked("$n IN $xs", &Value::Str("a-4".into()), &fresh).0, Value::Bool(false));
        assert_eq!(asked("$n IN $xs", &Value::Str(format!("b{round}-4")), &fresh).0, Value::Bool(true));
    }
    let five: Vec<Arc<Vec<Value>>> = (0..5).map(|k| ids(&format!("c{k}"))).collect();
    for _ in 0..3 {
        for (k, l) in five.iter().enumerate() {
            assert_eq!(asked("$n IN $xs", &Value::Str(format!("c{k}-19")), l).0, Value::Bool(true));
            assert_eq!(asked("$n IN $xs", &Value::Str(format!("c{}-19", (k + 1) % 5)), l).0, Value::Bool(false));
        }
    }
}
