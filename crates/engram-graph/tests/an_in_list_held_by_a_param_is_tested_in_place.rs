#![allow(non_snake_case)]
//! Fix 110: `x IN $list` and `x IN xs` test the held list in place — the
//! evaluator cloned the whole list for every evaluation.
//!
//! The production NOT-IN story pick (`… AND NOT s.chestnutBark IN $existingIds
//! … LIMIT 5`) cloned its `$existingIds` for each candidate: on the mirror
//! a 3,000-id list added 73 ms to an 85 ms statement, ~24 µs per id.
//!
//! The rows are pinned against hand-computed answers under the
//! three-valued rule (a null needle, a null in the list, an empty list); a
//! list built by the statement (`collect`) is tested the same way.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const IN_PLACE: &str = "cypher.IN tested a held list in place";

fn rows(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, params)
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

fn traced(
    g: &Graph,
    src: &str,
    params: BTreeMap<String, Value>,
) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (r, trace) = engram_observe::with_trace(|| rows(g, src, params));
    (r, trace.counters().clone())
}

fn count_of(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

/// Forty stories, `chestnutBark` "s-00".."s-39", `topic` crime/business by
/// parity, `rank` 0..39; three carry no chestnutBark.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for i in 0..40i64 {
        let mut m = BTreeMap::new();
        if i % 13 != 12 {
            m.insert("chestnutBark".to_string(), Value::Str(format!("s-{i:02}")));
        }
        m.insert(
            "topic".to_string(),
            Value::Str(if i % 2 == 0 {
                "crime".into()
            } else {
                "business".into()
            }),
        );
        m.insert("rank".to_string(), Value::Int(i));
        g.create_node(&["Brook".into()], &m).expect("story");
    }
    g
}

fn ids(v: &[&str]) -> Value {
    Value::List(v.iter().map(|x| s(x)).collect::<Vec<_>>().into())
}

fn p(list: Value) -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert("existingIds".to_string(), list);
    p.insert("topic".to_string(), s("crime"));
    p
}

/// The production pick over a parameter list: the excluded ids are gone,
/// a story without a chestnutBark is Unknown (dropped by WHERE), and the list is
/// tested in place per candidate. Each list is asked of a graph of its own, whose
/// columns are cold: by the batch, by each candidate by itself, and again over
/// the columns the first run kept.
#[test]
fn a_a_param_list_is_tested_in_place_with_the_three_valued_rule() {
    const BY_BATCHES: &str = "interp.columnar walk judged a batch of its members";
    let src = "MATCH (st:Brook) WHERE st.topic = $topic AND NOT st.chestnutBark IN $existingIds RETURN st.chestnutBark AS id ORDER BY st.rank";
    let but = |gone: &[i64]| -> Vec<Vec<Value>> {
        let kept = (0..40i64).filter(|i| i % 2 == 0 && i % 13 != 12 && !gone.contains(i));
        kept.map(|i| vec![Value::Str(format!("s-{i:02}"))]).collect()
    };
    let list = |of: Vec<Value>| Value::List(of.into());
    // An empty list keeps every crime story: a null needle against `[]` is false,
    // not Unknown, so NOT keeps the two without a chestnutBark too, each at its rank.
    let bark = |i: i64| if i % 13 == 12 { Value::Null } else { Value::Str(format!("s-{i:02}")) };
    let every: Vec<Vec<Value>> = (0..40).step_by(2).map(|i| vec![bark(i)]).collect();
    let cases = [
        ("a list", ids(&["s-00", "s-04", "s-38", "nope"]), but(&[0, 4, 38])),
        // A needle not found is Unknown, so NOT … IN drops every candidate, and the
        // ones found are excluded still: nothing stays.
        ("a null in the list", list(vec![s("s-02"), Value::Null]), Vec::new()),
        ("an empty list", list(Vec::new()), every),
        ("a null list", Value::Null, Vec::new()),
    ];
    for (case, held, want) in cases {
        for by_batches in [true, false] {
            let g = corpus();
            g.set_judged_by_batches(by_batches);
            let (got, c) = traced(&g, src, p(held.clone()));
            assert_eq!(got, want, "{case}, by batches: {by_batches}");
            assert_eq!(count_of(&c, BY_BATCHES) > 0, by_batches, "the premise, {case}: {c:?}");
            if case == "a list" {
                assert!(count_of(&c, IN_PLACE) >= if by_batches { 1 } else { 20 }, "by batches: {by_batches}: {c:?}");
            }
            let (again, _) = traced(&g, src, p(held.clone()));
            assert_eq!(again, want, "{case}, over the columns kept, by batches: {by_batches}");
        }
    }
}

/// A list the statement built (`collect`) is tested in place too; an
/// unknown parameter still raises.
#[test]
fn b_a_collected_list_is_tested_in_place_and_an_unknown_param_raises() {
    let g = corpus();
    let src = "MATCH (b:Brook {topic: 'business'}) WITH collect(b.rank) AS ranks MATCH (st:Brook) WHERE st.rank + 1 IN ranks RETURN count(st) AS n";
    let (got, c) = traced(&g, src, BTreeMap::new());
    assert_eq!(got, vec![vec![Value::Int(20)]]);
    assert!(count_of(&c, IN_PLACE) >= 40, "{c:?}");
    let q =
        parse_statement("MATCH (st:Brook) WHERE st.chestnutBark IN $missing RETURN count(st) AS n")
            .expect("parse");
    let err = run_query(&g, &q, BTreeMap::new()).expect_err("an unknown parameter raises");
    assert!(format!("{err}").contains("missing"), "{err}");
}
