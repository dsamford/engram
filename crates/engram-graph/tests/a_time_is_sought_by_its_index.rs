//! A DATE, A TIME AND A DATETIME ARE SOUGHT BY THEIR INDEX: by `=`, by IN and by a range, with the
//! answer the label gives without one. One instant under two offsets, or in two zones, is two
//! values; two kinds are never equal and never ordered; and a stored value that is none of them
//! beside the rest is found where it is asked for.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;
type Counts = BTreeMap<String, u64>;

/// Values of every kind, by which the nodes are filled and the questions are asked: one instant
/// and one UTC time several ways among them, and the hour a zone has twice.
const TIMES: [&str; 19] = [
    "date('2026-03-29')",
    "date('1969-12-31')",
    "localtime('09:30:00.5')",
    "time('09:30:00Z')",
    "time('10:30:00+01:00')",
    "time('23:59:59-08:00')",
    "datetime('2026-03-29T01:00:00Z')",
    "datetime('2026-03-29T03:00:00+02:00')",
    "datetime('2026-03-29T03:00:00+02:00[Europe/Paris]')",
    "datetime('2026-03-29T03:00:00+02:00[Europe/Berlin]')",
    "datetime('2026-10-25T02:30:00+02:00[Europe/Paris]')",
    "datetime('2026-10-25T02:30:00+01:00[Europe/Paris]')",
    "datetime('1969-12-31T23:59:59.999999999Z')",
    "localdatetime('2026-03-29T01:00:00')",
    "localdatetime('1969-12-31T23:59:59.5')",
    "duration('P1D')",
    "'2026-03-29T01:00:00Z'",
    "1774746000",
    "true",
];

fn run(g: &Graph, src: &str) -> Rows {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// `src` by the index, held to the answer without one; what was counted on the way.
fn held(g: &Graph, src: &str, when: &str) -> Counts {
    g.set_property_seek(false);
    let is = run(g, src);
    g.set_property_seek(true);
    let (got, c) = engram_observe::with_counters(|| run(g, src));
    assert_eq!(got, is, "{when}: the index answers otherwise than the label: `{src}`");
    c
}

/// A thousand events: fifty-three hold the times above, some of them twice, and the rest dates
/// and datetimes in another year, so that an index is worth asking.
fn events(index: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if index {
        run(&g, "CREATE INDEX event_at FOR (e:Event) ON (e.at)");
    }
    run(
        &g,
        "UNWIND range(1, 1000) AS i CREATE (:Event {k: i, at: CASE i % 3 WHEN 0 THEN date('2030-01-01') + duration({days: i}) \
         WHEN 1 THEN datetime('2030-01-01T00:00:00Z') + duration({hours: i}) ELSE null END})",
    );
    for (i, v) in TIMES.iter().chain(&TIMES).chain(&TIMES[..15]).enumerate() {
        run(&g, &format!("MATCH (e:Event {{k: {}}}) SET e.at = {v}", 7 * i + 1));
    }
    g
}

/// Every question over every value: how often a time was sought, by `=` and by a range.
fn ask_all(g: &Graph, when: &str) -> (u64, u64) {
    let mut sought = (0, 0);
    let mut ask = |src: String| {
        let c = held(g, &src, when);
        let n = |k: &str| c.get(k).copied().unwrap_or(0);
        sought.0 += n("graph.index equality probe took a time");
        sought.1 += n("graph.index range probe took a time's bound");
    };
    let rows = "RETURN e.k AS k ORDER BY k";
    for v in TIMES {
        ask(format!("MATCH (e:Event) WHERE e.at = {v} {rows}"));
        ask(format!("MATCH (e:Event {{at: {v}}}) {rows}"));
        for op in ["<", "<=", ">", ">="] {
            ask(format!("MATCH (e:Event) WHERE e.at {op} {v} {rows}"));
            ask(format!("MATCH (e:Event) WHERE {v} {op} e.at RETURN count(e) AS n"));
        }
        ask(format!("MATCH (e:Event) WHERE e.at IN [{v}, date('2030-01-04'), null, 'x'] {rows}"));
    }
    for (lo, hi) in TIMES.iter().flat_map(|lo| TIMES.iter().map(move |hi| (lo, hi))) {
        ask(format!("MATCH (e:Event) WHERE e.at >= {lo} AND e.at < {hi} {rows}"));
    }
    ask(format!("UNWIND [{}] AS v MATCH (e:Event) WHERE e.at = v {rows}", TIMES.join(", ")));
    sought
}

#[test]
fn a_time_is_found_by_its_index_as_the_label_has_it() {
    for index in [true, false] {
        let g = events(index);
        let (equal, within) = ask_all(&g, "built");
        assert!(equal > 0, "no time was sought by an equality (an index declared: {index})");
        assert!(within > 0 || !index, "no time was sought by a range");
        // Moved: a zone for an offset, one kind for another, away, and one more.
        for w in [
            "MATCH (e:Event {k: 50}) SET e.at = datetime('2026-03-29T02:00:00+01:00[Europe/London]')",
            "MATCH (e:Event {k: 57}) SET e.at = date('2026-03-29')",
            "MATCH (e:Event {k: 64}) REMOVE e.at",
            "MATCH (e:Event) WHERE e.at = datetime('2026-03-29T01:00:00Z') SET e.at = datetime('2026-03-29T03:00:00+02:00')",
            "MATCH (e:Event {k: 1}) DELETE e",
            "CREATE (:Event {k: 2000, at: time('09:30:00Z')})",
        ] {
            run(&g, w);
        }
        ask_all(&g, "moved");
        // What its own transaction wrote is found in it, and is gone when it is.
        let ask = |g: &Graph| run(g, "MATCH (e:Event) WHERE e.at = date('2026-03-29') RETURN count(e) AS n");
        let before = ask(&g);
        let (txn, ()) = g.with_txn(g.open_txn(), || {
            run(&g, "MATCH (e:Event {k: 100}) SET e.at = date('2026-03-29')");
            held(&g, "MATCH (e:Event) WHERE e.at = date('2026-03-29') RETURN e.k AS k ORDER BY k", "in its transaction");
            held(&g, "MATCH (e:Event) WHERE e.at <= date('2026-03-29') RETURN e.k AS k ORDER BY k", "in its transaction");
            assert_ne!(ask(&g), before, "its own write is not found");
        });
        g.rollback_owned(txn);
        assert_eq!(ask(&g), before, "after it was undone");
    }
}

/// One instant and one UTC time several ways, in the order `<` has them, between one before and
/// one after: by the smaller offset, then one with no zone, then the zones by name.
const ONE_INSTANT: [&str; 7] = [
    "datetime('2026-03-29T00:59:59Z')",
    "datetime('2026-03-28T17:00:00-08:00')",
    "datetime('2026-03-29T01:00:00Z')",
    "datetime('2026-03-29T03:00:00+02:00')",
    "datetime('2026-03-29T03:00:00+02:00[Europe/Berlin]')",
    "datetime('2026-03-29T03:00:00+02:00[Europe/Paris]')",
    "datetime('2026-03-29T01:00:01Z')",
];
const ONE_TIME: [&str; 5] =
    ["time('09:29:59Z')", "time('01:30:00-08:00')", "time('09:30:00Z')", "time('10:30:00+01:00')", "time('09:30:01Z')"];

/// A thousand shifts, numbered in the order of their datetimes and of their times.
const SHIFTS: i64 = 1_000;

fn shifts() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX shift_at FOR (s:Shift) ON (s.at)");
    run(&g, "CREATE INDEX shift_t FOR (s:Shift) ON (s.t)");
    run(
        &g,
        &format!("UNWIND range(1, {SHIFTS}) AS i CREATE (:Shift {{k: i, at: datetime('2030-01-01T00:00:00Z'), t: time('12:00:00Z')}})"),
    );
    for (key, values) in [("at", &ONE_INSTANT[..]), ("t", &ONE_TIME[..])] {
        for (i, v) in values.iter().enumerate() {
            run(&g, &format!("MATCH (s:Shift {{k: {}}}) SET s.{key} = {v}", i + 1));
        }
    }
    g
}

/// WHAT IS COUNTED FROM THE INDEX IS ASKED OF NO ROW AFTERWARDS, so the count is right by the
/// order of the keys alone: one instant under several offsets and in two zones, and one UTC time
/// under several offsets, before and after each of them, with it and without it.
#[test]
fn one_instant_under_several_offsets_is_counted_in_its_order() {
    let g = shifts();
    for (key, values) in [("at", &ONE_INSTANT[..]), ("t", &ONE_TIME[..])] {
        for (at, v) in (1..).zip(values) {
            for (op, want) in [("<", 1..=at - 1), ("<=", 1..=at), (">", at + 1..=SHIFTS), (">=", at..=SHIFTS)] {
                let src = format!("MATCH (s:Shift) WHERE s.{key} {op} {v}");
                let numbers: Rows = want.map(|k| vec![Value::Int(k)]).collect();
                let count = format!("{src} RETURN count(s) AS n");
                for index in [false, true] {
                    g.set_property_seek(index);
                    let got = run(&g, &format!("{src} RETURN s.k AS k ORDER BY k"));
                    assert_eq!(got, numbers, "with the index {index}: `{src}`");
                    let (n, c) = engram_observe::with_counters(|| run(&g, &count));
                    assert_eq!(n, [vec![Value::Int(numbers.len() as i64)]], "with the index {index}: `{count}`");
                    let by_the_index = c.get("interp.columnar covered count sought a range").copied().unwrap_or(0) > 0;
                    assert_eq!(by_the_index, index, "the premise: counted from the index alone: `{count}`: {c:?}");
                }
            }
        }
    }
}

/// A TIME NO KEY CAN BE MADE OF, which no client can send: its UTC time is under the least a key
/// holds. It is held against each row, and before every time there is.
#[test]
fn a_time_with_no_key_is_answered_without_the_index() {
    let g = shifts();
    let params = || BTreeMap::from([("v".to_string(), Value::Time { nanos: i64::MIN, offset_seconds: 3_600 })]);
    for (where_, want) in [
        ("s.t < $v", 0),
        ("s.t <= $v", 0),
        ("s.t > $v", SHIFTS),
        ("s.t >= $v", SHIFTS),
        ("s.t > $v AND s.t <= time('09:30:00Z')", 3),
        ("s.t = $v", 0),
        ("s.t IN [$v, time('09:30:00Z')]", 1),
    ] {
        let src = format!("MATCH (s:Shift) WHERE {where_} RETURN count(s) AS n");
        let s = parse_any(&src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
        for index in [false, true] {
            g.set_property_seek(index);
            let got = run_stmt(&g, &s, params()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows;
            assert_eq!(got, [vec![Value::Int(want)]], "with the index {index}: `{src}`");
        }
    }
}
