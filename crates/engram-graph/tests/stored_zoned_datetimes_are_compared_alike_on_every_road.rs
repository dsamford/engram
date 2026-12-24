// A real thread and a real clock: a MERGE that might not end runs on a thread
// of its own and is waited on for thirty seconds; nothing here runs in the
// simulation.
#![allow(clippy::disallowed_methods)]
//! Stored zoned datetimes are compared by every field on every road to a
//! WHERE and to an ORDER BY (ledger L-2254).
//!
//! A comparison against a datetime is judged from the label's columns, or a
//! member at a time where the columnar scans are off; an ORDER BY sorts, or
//! reads an index's end. Each must answer by the instant, then the offset,
//! then the zone, for values that were written, stored and read back: a
//! zone-id value among them, which takes its offset from its zone when it
//! is read. (The index's own key order is held in the store's suite, and
//! through the index-ordered top-k in `pipeline_ic9_index_topk.rs`.) And a
//! uniqueness constraint, whose marker holds a datetime by its instant,
//! still holds one instant as one value.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e:?}"));
}

fn names(rows: Vec<Vec<Value>>) -> Vec<String> {
    rows.into_iter()
        .map(|r| match &r[0] {
            Value::Str(s) => s.clone(),
            other => panic!("a name: {other:?}"),
        })
        .collect()
}

/// Seven values of ONE instant, noon UTC on the first of June, in the order
/// the comparison gives them: the offset, a bare offset before a zone, the
/// zones by name. London is an hour ahead in June, Berlin and Paris two.
const NOON: [(&str, &str); 7] = [
    ("noon-1-minus-two", "datetime('2026-06-01T10:00:00-02:00')"),
    ("noon-2-z", "datetime('2026-06-01T12:00:00Z')"),
    ("noon-3-plus-one", "datetime('2026-06-01T13:00:00+01:00')"),
    ("noon-4-london", "datetime('2026-06-01T13:00:00[Europe/London]')"),
    ("noon-5-plus-two", "datetime('2026-06-01T14:00:00+02:00')"),
    ("noon-6-berlin", "datetime('2026-06-01T14:00:00[Europe/Berlin]')"),
    ("noon-7-paris", "datetime('2026-06-01T14:00:00[Europe/Paris]')"),
];

/// Six hundred events of January, a minute apart; the seven of noon on the
/// first of June, written in another order than theirs; and two after
/// them. `at` is declared. With `columnar` off, a predicate is judged a
/// member at a time, by the evaluator, and with it on from the label's
/// columns.
fn events(columnar: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(columnar);
    ddl(&g, "CREATE INDEX event_at FOR (e:Event) ON (e.at)");
    rows(&g, "UNWIND range(0, 599) AS i CREATE (:Event {k: 'jan-' + toString(1000 + i), at: datetime({epochSeconds: 1767225600 + i * 60})})");
    for i in [4usize, 0, 6, 2, 5, 1, 3] {
        let (k, at) = NOON[i];
        rows(&g, &format!("CREATE (:Event {{k: '{k}', at: {at}}})"));
    }
    rows(&g, "CREATE (:Event {k: 'past-noon-1', at: datetime('2026-06-01T12:00:01Z')})");
    rows(&g, "CREATE (:Event {k: 'past-noon-2', at: datetime('2026-06-01T12:00:02Z')})");
    g
}

/// EVERY COMPARISON AGAINST EACH OF THE SEVEN ANSWERS FROM THE COLUMNS WHAT
/// THE WALK ANSWERS, and what the order says. FAILING FIRST, as it was: `=`
/// against any of the seven answered all seven, and `>` against the first
/// answered the two past noon and none of the other six.
#[test]
fn every_comparison_against_each_of_seven_values_of_one_instant_answers_alike_on_both_roads() {
    let (subject, oracle) = (events(true), events(false));
    let past = ["past-noon-1", "past-noon-2"];
    for (i, (k, at)) in NOON.iter().enumerate() {
        let noon = |range: std::ops::Range<usize>| NOON[range].iter().map(|(k, _)| *k);
        let above: Vec<String> = noon(i + 1..7).chain(past).map(str::to_string).collect();
        let from: Vec<String> = noon(i..7).chain(past).map(str::to_string).collect();
        for (op, want) in [("=", Some(vec![(*k).to_string()])), (">", Some(above)), (">=", Some(from)), ("<", None), ("<=", None)] {
            let q = format!("MATCH (e:Event) WHERE e.at {op} {at} RETURN e.k AS k ORDER BY k");
            let got = names(rows(&subject, &q));
            assert_eq!(got, names(rows(&oracle, &q)), "{q}");
            match want {
                Some(want) => assert_eq!(got, want, "{q}"),
                // Every event of January, and those of noon before this one.
                None => assert_eq!(got.len(), 600 + i + usize::from(op == "<="), "{q}"),
            }
        }
    }
    // The premise: the two arms are two roads.
    let q = parse_statement(&format!("MATCH (e:Event) WHERE e.at >= {} RETURN e.k AS k ORDER BY k", NOON[1].1)).expect("parses");
    let from_columns = "interp.columnar projection predicate evaluated column-at-a-time";
    let (_, trace) = engram_observe::with_trace(|| run_query(&subject, &q, BTreeMap::new()).expect("runs"));
    assert!(trace.counters().get(from_columns).copied().unwrap_or(0) > 0, "the premise: judged from columns: {:#?}", trace.counters());
    let (_, trace) = engram_observe::with_trace(|| run_query(&oracle, &q, BTreeMap::new()).expect("runs"));
    assert_eq!(trace.counters().get(from_columns).copied().unwrap_or(0), 0, "the premise: judged by the walk: {:#?}", trace.counters());
}

/// THE NEWEST AND THE OLDEST OF THEM, a page at a time, are the order's on
/// both roads.
#[test]
fn an_ordered_page_of_them_is_the_orders() {
    let (subject, oracle) = (events(true), events(false));
    let newest = "MATCH (e:Event) RETURN e.k AS k ORDER BY e.at DESC LIMIT 5";
    let want = ["past-noon-2", "past-noon-1", "noon-7-paris", "noon-6-berlin", "noon-5-plus-two"];
    assert_eq!(names(rows(&subject, newest)), want);
    assert_eq!(names(rows(&oracle, newest)), want);
    let of_noon = "MATCH (e:Event) WHERE e.at >= datetime('2026-06-01T00:00:00Z') RETURN e.k AS k ORDER BY e.at LIMIT 7";
    let want: Vec<&str> = NOON.iter().map(|(k, _)| *k).collect();
    assert_eq!(names(rows(&subject, of_noon)), want);
    assert_eq!(names(rows(&oracle, of_noon)), want);
}

/// UNDER A UNIQUENESS CONSTRAINT ONE INSTANT UNDER TWO OFFSETS OR ZONES IS
/// TWO VALUES, as Neo4j 5.26.33 holds them (ledger L-2254, step 2; a
/// throwaway server, 2026-11-13): it kept 12:00Z, 13:00+01:00,
/// 14:00[Europe/Paris] and a MERGE of 15:00+03:00, and refused only 12:00Z
/// again. The marker's key holds every field, and a MERGE beside the first
/// value matches nothing by `=`, creates, and ends.
#[test]
fn a_merge_beside_one_instant_under_another_offset_makes_another_value() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    ddl(&g, "CREATE CONSTRAINT unique_at FOR (u:Unique) REQUIRE u.at IS UNIQUE");
    rows(&g, "CREATE (:Unique {at: datetime('2026-06-01T12:00:00Z')})");
    let (tx, rx) = std::sync::mpsc::channel();
    let merging = Arc::clone(&g);
    std::thread::spawn(move || {
        let q = parse_statement("MERGE (u:Unique {at: datetime('2026-06-01T13:00:00+01:00')}) RETURN count(u) AS n").expect("parses");
        let _ = tx.send(run_query(&merging, &q, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string()));
    });
    let outcome = rx.recv_timeout(std::time::Duration::from_secs(30)).expect("the MERGE ended");
    assert_eq!(outcome.expect("another value of the instant is made"), vec![vec![Value::Int(1)]]);
    rows(&g, "CREATE (:Unique {at: datetime('2026-06-01T14:00:00[Europe/Paris]')})");
    rows(&g, "MERGE (u:Unique {at: datetime('2026-06-01T15:00:00+03:00')})");
    // The same value again is refused, under each form.
    for again in ["datetime('2026-06-01T12:00:00Z')", "datetime('2026-06-01T13:00:00+01:00')", "datetime('2026-06-01T14:00:00[Europe/Paris]')"] {
        let q = parse_statement(&format!("CREATE (:Unique {{at: {again}}})")).expect("parses");
        let refused = run_query(&g, &q, BTreeMap::new()).expect_err(again).to_string();
        assert!(refused.contains("constraint violation") && refused.contains("already exists"), "{again}: {refused}");
    }
    assert_eq!(rows(&g, "MATCH (u:Unique) RETURN count(u) AS n"), vec![vec![Value::Int(4)]], "four values of one instant");
    // A time under two offsets is two values too.
    ddl(&g, "CREATE CONSTRAINT unique_t FOR (t:T) REQUIRE t.t IS UNIQUE");
    rows(&g, "CREATE (:T {t: time('12:00:00Z')}), (:T {t: time('13:00:00+01:00')})");
    let q = parse_statement("CREATE (:T {t: time('13:00:00+01:00')})").expect("parses");
    assert!(run_query(&g, &q, BTreeMap::new()).is_err(), "the same time again");
    // Another instant is another value; and without the constraint one
    // instant under three offsets is three members, which `=` tells apart.
    rows(&g, "CREATE (:Unique {at: datetime('2026-06-01T12:00:01Z')})");
    let free = Graph::new(Store::new(), Realm(1), Namespace(1));
    for at in ["datetime('2026-06-01T12:00:00Z')", "datetime('2026-06-01T13:00:00+01:00')", "datetime('2026-06-01T14:00:00+02:00')"] {
        rows(&free, &format!("MERGE (u:Unique {{at: {at}}})"));
    }
    assert_eq!(rows(&free, "MATCH (u:Unique) RETURN count(u) AS n"), vec![vec![Value::Int(3)]]);
    assert_eq!(
        rows(&free, "MATCH (u:Unique) WHERE u.at = datetime('2026-06-01T13:00:00+01:00') RETURN u.at.offsetSeconds AS o"),
        vec![vec![Value::Int(3600)]]
    );
}
