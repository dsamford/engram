// A real thread and a real clock: a MERGE that might not end runs on a thread
// of its own and is waited on for thirty seconds; nothing here runs in the
// simulation.
#![allow(clippy::disallowed_methods)]
//! Stored zoned datetimes are compared by every field on every road to a
//! WHERE and to an ORDER BY (ledger L-2254).
//!
//! A comparison against a datetime is answered by the declared index, or
//! judged from the label's columns, or a member at a time where the columnar
//! scans are off too; an ORDER BY sorts, or reads an index's end. Each must
//! answer by the instant, then the offset, then the zone, for values that
//! were written, stored and read back: a zone-id value among them, which
//! takes its offset from its zone when it is read. (The index's own key order
//! is held in the store's suite, and through the index-ordered top-k in
//! `pipeline_ic9_index_topk.rs`.) And a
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

/// The roads to one answer.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Road {
    /// The declared index finds the nodes, or gives the page in its order.
    Index,
    /// The predicate is judged from the label's columns.
    Columns,
    /// It is judged a member at a time, by the evaluator.
    Walk,
}

const ROADS: [Road; 3] = [Road::Index, Road::Columns, Road::Walk];

const FROM_COLUMNS: &str = "interp.columnar projection predicate evaluated column-at-a-time";
const A_RANGE: &str = "graph.index range probes";
const AN_EQUALITY: &str = "graph.index equality probe took a time";
const A_PAGE: &str = "interp.recogniser claimed: a page in its index's order";

/// A graph whose statements take `road`, and an index declared over the time of its events.
fn on(road: Road) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_property_seek(road == Road::Index);
    g.set_index_order_page(road == Road::Index);
    g.set_columnar_scans(road != Road::Walk);
    ddl(&g, "CREATE INDEX event_at FOR (e:Event) ON (e.at)");
    g
}

/// The names `src` answers, and how often each was counted: the columns, a range and an equality of the
/// index, a page of it.
fn told(g: &Graph, src: &str) -> (Vec<String>, [u64; 4]) {
    let (got, trace) = engram_observe::with_trace(|| names(rows(g, src)));
    (got, [FROM_COLUMNS, A_RANGE, AN_EQUALITY, A_PAGE].map(|k| trace.counters().get(k).copied().unwrap_or(0)))
}

/// Six hundred events of January, a minute apart; the seven of noon on the
/// first of June, written in another order than theirs; and two after
/// them.
fn events(road: Road) -> Graph {
    let g = on(road);
    rows(&g, "UNWIND range(0, 599) AS i CREATE (:Event {k: 'jan-' + toString(1000 + i), at: datetime({epochSeconds: 1767225600 + i * 60})})");
    for i in [4usize, 0, 6, 2, 5, 1, 3] {
        let (k, at) = NOON[i];
        rows(&g, &format!("CREATE (:Event {{k: '{k}', at: {at}}})"));
    }
    rows(&g, "CREATE (:Event {k: 'past-noon-1', at: datetime('2026-06-01T12:00:01Z')})");
    rows(&g, "CREATE (:Event {k: 'past-noon-2', at: datetime('2026-06-01T12:00:02Z')})");
    g
}

/// EVERY COMPARISON AGAINST EACH OF THE SEVEN ANSWERS ON EACH OF THE THREE
/// ROADS what the order says. FAILING FIRST, as it was: `=` against any of
/// the seven answered all seven, and `>` against the first answered the two
/// past noon and none of the other six.
///
/// What is less than one of them is all of January too, more than an index is
/// asked for: from May on it is few, and the index's to find.
#[test]
fn every_comparison_against_each_of_seven_values_of_one_instant_answers_alike_on_every_road() {
    let graphs = ROADS.map(|road| (road, events(road)));
    let past = ["past-noon-1", "past-noon-2"];
    for (i, (k, at)) in NOON.iter().enumerate() {
        let noon = |range: std::ops::Range<usize>| NOON[range].iter().map(|(k, _)| *k);
        let asked: [(&str, Vec<&str>); 6] = [
            ("=", vec![*k]),
            (">", noon(i + 1..7).chain(past).collect()),
            (">=", noon(i..7).chain(past).collect()),
            ("<", noon(0..i).collect()),
            ("<=", noon(0..i + 1).collect()),
            ("<>", noon(0..i).chain(noon(i + 1..7)).chain(past).collect()),
        ];
        for (op, want) in &asked {
            for (road, g) in &graphs {
                let q = format!("MATCH (e:Event) WHERE e.at {op} {at} RETURN e.k AS k ORDER BY k");
                let (january, others): (Vec<String>, Vec<String>) = names(rows(g, &q)).into_iter().partition(|k| k.starts_with("jan-"));
                assert_eq!(&others, want, "{road:?}: {q}");
                assert_eq!(january.len(), if op.starts_with('<') { 600 } else { 0 }, "{road:?}: {q}");
                let q = format!("MATCH (e:Event) WHERE e.at > datetime('2026-05-01T00:00:00Z') AND e.at {op} {at} RETURN e.k AS k ORDER BY k");
                let (got, [columns, ranges, equalities, _]) = told(g, &q);
                assert_eq!(&got, want, "{road:?}: {q}");
                let its_own = match road {
                    Road::Index => ranges > 0 || (*op == "=" && equalities > 0),
                    Road::Columns => ranges + equalities == 0 && (columns > 0 || *op == "="),
                    Road::Walk => columns + ranges + equalities == 0,
                };
                assert!(its_own, "the premise: {road:?} is a road of its own: columns {columns}, ranges {ranges}, equalities {equalities}: {q}");
            }
        }
    }
}

/// AN INSTANT AT OFFSET ZERO WITH NO ZONE, AND IN A ZONE THAT IS AT OFFSET ZERO, is two values too, the one
/// with no zone the less: an index has a form of key for the one and another for the other.
#[test]
fn an_instant_at_offset_zero_in_a_zone_and_in_none_is_told_apart_on_every_road() {
    const ZERO: [&str; 4] = [
        "datetime('2026-06-01T11:59:59Z')",
        "datetime('2026-06-01T12:00:00Z')",
        "datetime('2026-06-01T12:00:00[Africa/Abidjan]')",
        "datetime('2026-06-01T12:00:01Z')",
    ];
    for road in ROADS {
        let g = on(road);
        rows(&g, "UNWIND range(0, 599) AS i CREATE (:Event {k: 'jan-' + toString(1000 + i), at: datetime({epochSeconds: 1767225600 + i * 60})})");
        for (i, at) in ZERO.iter().enumerate() {
            rows(&g, &format!("CREATE (:Event {{k: '{i}', at: {at}}})"));
        }
        for (i, at) in ZERO.iter().enumerate() {
            for (op, want) in [("=", i..i + 1), ("<", 0..i), ("<=", 0..i + 1), (">", i + 1..4), (">=", i..4)] {
                let q = format!("MATCH (e:Event) WHERE e.at > datetime('2026-05-01T00:00:00Z') AND e.at {op} {at} RETURN e.k AS k ORDER BY k");
                assert_eq!(names(rows(&g, &q)), want.map(|i| i.to_string()).collect::<Vec<_>>(), "{road:?}: {q}");
            }
        }
    }
}

/// THE NEWEST AND THE OLDEST OF THEM, a page at a time, are the order's on
/// every road: read in the index's order, or sorted.
#[test]
fn an_ordered_page_of_them_is_the_orders() {
    let newest = "MATCH (e:Event) RETURN e.k AS k ORDER BY e.at DESC LIMIT 5";
    let of_noon = "MATCH (e:Event) WHERE e.at >= datetime('2026-06-01T00:00:00Z') RETURN e.k AS k ORDER BY e.at LIMIT 7";
    for road in ROADS {
        let g = events(road);
        // The index is made by what seeks by it, and a page makes none.
        rows(&g, "MATCH (e:Event) WHERE e.at = datetime('2026-06-01T12:00:02Z') RETURN e.k AS k");
        for (page, want) in [
            (newest, vec!["past-noon-2", "past-noon-1", "noon-7-paris", "noon-6-berlin", "noon-5-plus-two"]),
            (of_noon, NOON.iter().map(|(k, _)| *k).collect()),
        ] {
            let (got, [.., pages]) = told(&g, page);
            assert_eq!(got, want, "{road:?}: {page}");
            assert_eq!(pages > 0, road == Road::Index, "the premise: {road:?} reads a page in its index's order, or sorts: {page}");
        }
    }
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
