//! A DECLARED INDEX OVER TWO OR THREE PROPERTIES answers an equality on its first two or on all of
//! them as the label does without one, whatever kind each value is, beside nodes that lack the
//! second or the third; built over them, moved after, in a transaction's own view, and as an index
//! of strings alone.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;
type Counts = BTreeMap<String, u64>;

/// Of every kind an index has a key for, two of them equal and written two ways, strings one of
/// which begins as the other does, and none.
const VALUES: [&str; 16] = [
    "'a'",
    "'a\\u0000b'",
    "''",
    "1",
    "1.0",
    "2.5",
    "-1",
    "true",
    "false",
    "date('2026-03-29')",
    "datetime('2026-03-29T03:00:00+02:00[Europe/Paris]')",
    "time('09:30:00+01:00')",
    "duration('P1D')",
    "[1, 2]",
    "point({x: 1, y: 2})",
    "null",
];

/// Under no key of an index: a list with a NaN in it.
const UNDER_NO_KEY: &str = "[0.0 / 0.0]";

fn run(g: &Graph, src: &str) -> Rows {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// How often a composite was sought.
fn sought(c: &Counts) -> u64 {
    [
        "interp.seed probed a declared composite",
        "interp.columnar seek probed a declared composite",
        "interp.columnar covered count sought a composite",
    ]
    .iter()
    .filter_map(|k| c.get(*k))
    .sum()
}

/// `src` by the index, held to the answer without one; how often a composite was sought.
fn held(g: &Graph, src: &str, when: &str) -> (Rows, u64) {
    g.set_property_seek(false);
    let is = run(g, src);
    g.set_property_seek(true);
    let (got, c) = engram_observe::with_counters(|| run(g, src));
    assert_eq!(got, is, "{when}: the composite answers otherwise than the label: `{src}`");
    (is, sought(&c))
}

/// A thing for each three of the values, in a label of 4,096.
fn things(declare: &str, values: &[&str]) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, declare);
    let n = values.len();
    run(
        &g,
        &format!(
            "WITH [{}] AS vs UNWIND range(0, {}) AS i CREATE (:Thing {{k: i, a: vs[i % {n}], b: vs[i / {n} % {n}], c: vs[i / {}]}})",
            values.join(", "),
            n * n * n - 1,
            n * n
        ),
    );
    g
}

/// Every pair on the first two, by a map or counted by a WHERE, and a quarter as many on all three:
/// how often the composite was sought by a pair, and by three.
fn ask_all(g: &Graph, when: &str) -> (u64, u64) {
    let (mut pairs, mut threes) = (0, 0);
    for (i, a) in VALUES.iter().enumerate() {
        for (j, b) in VALUES.iter().enumerate() {
            let src = match (i + j) % 2 {
                0 => format!("MATCH (t:Thing {{a: {a}, b: {b}}}) RETURN t.k AS k ORDER BY k"),
                _ => format!("MATCH (t:Thing) WHERE t.b = {b} AND t.a = {a} RETURN count(t) AS n"),
            };
            pairs += held(g, &src, when).1;
            let c = VALUES[(i * 5 + j * 3) % VALUES.len()];
            let src = match (i + 3 * j) % 8 {
                0 => format!("MATCH (t:Thing {{a: {a}, b: {b}, c: {c}}}) RETURN t.k AS k ORDER BY k"),
                4 => format!("MATCH (t:Thing) WHERE t.a = {a} AND t.c = {c} AND t.b = {b} RETURN count(t) AS n"),
                _ => continue,
            };
            threes += held(g, &src, when).1;
        }
    }
    (pairs, threes)
}

#[test]
fn a_composite_answers_for_every_kind_and_by_its_first_keys() {
    let (rows, _) = held(&things("CREATE INDEX t FOR (t:Thing) ON (t.a, t.b)", &VALUES), "MATCH (t:Thing {a: 1, b: true}) RETURN t.k", "the premise");
    assert_eq!(rows.len(), 32, "the premise: 1 and 1.0 are one value, beside each c");
    for (declare, keys) in [("CREATE INDEX t FOR (t:Thing) ON (t.a, t.b)", 2), ("CREATE INDEX t FOR (t:Thing) ON (t.a, t.b, t.c)", 3)] {
        for every in [true, false] {
            let g = things(declare, &VALUES);
            g.set_composites_of_every_kind(every);
            let when = |what: &str| format!("{what}, {keys} keys, every kind {every}");
            let (pairs, threes) = ask_all(&g, &when("built"));
            assert_eq!((pairs > 0, threes > 0), (every || keys == 2, true), "{}: sought {pairs} and {threes}", when("built"));
            for w in [
                "MATCH (t:Thing) WHERE t.k % 97 = 0 REMOVE t.b",
                "MATCH (t:Thing) WHERE t.k % 89 = 0 SET t.b = 1.0",
                "MATCH (t:Thing) WHERE t.k % 83 = 0 SET t.a = true",
                "MATCH (t:Thing) WHERE t.k % 79 = 0 SET t.c = [1.0, 2.0]",
                "MATCH (t:Thing) WHERE t.k % 73 = 0 REMOVE t.a",
                "MATCH (t:Thing) WHERE t.k % 71 = 0 DELETE t",
                "MATCH (t:Thing) WHERE t.k % 67 = 0 REMOVE t:Thing",
                "CREATE (:Thing {k: 5000, a: 1, b: true}), (:Thing {k: 5001, a: 1.0, b: true, c: 'a'}), (:Thing {k: 5002, b: true})",
            ] {
                run(&g, w);
            }
            ask_all(&g, &when("moved"));
        }
    }
}

/// WHAT ITS OWN TRANSACTION WROTE is found by a pair and by the first two of three, as the
/// transaction leaves it, and is gone when it is.
#[test]
fn a_transactions_own_things_are_found_by_every_kind() {
    let g = things("CREATE INDEX t FOR (t:Thing) ON (t.a, t.b, t.c)", &VALUES);
    let asks = [
        "MATCH (t:Thing {a: 1, b: true}) RETURN t.k AS k ORDER BY k",
        "MATCH (t:Thing {a: 1, b: true, c: 'a'}) RETURN t.k AS k ORDER BY k",
        "MATCH (t:Thing {a: 'a', b: [1, 2]}) RETURN t.k AS k ORDER BY k",
    ];
    let before: Vec<Rows> = asks.iter().map(|a| held(&g, a, "before").0).collect();
    let (txn, ()) = g.with_txn(g.open_txn(), || {
        for w in [
            "CREATE (:Thing {k: 6000, a: 1.0, b: true}), (:Thing {k: 6001, a: 1, b: true, c: 'a'}), (:Thing {k: 6002, a: 'a', b: [1.0, 2.0], c: 7})",
            "MATCH (t:Thing {k: 6001}) SET t.a = 'a', t.b = [1, 2]",
            "MATCH (t:Thing {k: 6000}) REMOVE t.b",
            "MATCH (t:Thing {k: 6000}) SET t.b = true",
        ] {
            run(&g, w);
            asks.iter().for_each(|a| drop(held(&g, a, w)));
        }
        let now: Vec<usize> = asks.iter().map(|a| held(&g, a, "in it").0.len()).collect();
        assert_eq!(now, [before[0].len() + 1, before[1].len(), before[2].len() + 2], "its own writes are not what is found");
    });
    g.rollback_owned(txn);
    for (a, is) in asks.iter().zip(&before) {
        assert_eq!(&held(&g, a, "after it was undone").0, is);
    }
}

/// A VALUE UNDER NO KEY has nothing in its place, as a missing one has, and what is sought is found
/// beside it; for a value with no order the index is not asked while it holds one.
#[test]
fn a_value_under_no_key_hides_nothing() {
    let mut values = VALUES;
    values[2] = UNDER_NO_KEY;
    let g = things("CREATE INDEX t FOR (t:Thing) ON (t.a, t.b)", &values);
    let (pairs, _) = ask_all(&g, "beside one under no key");
    assert!(pairs > 0);
    let (rows, asked) = held(&g, "MATCH (t:Thing {a: true, b: [1, 2]}) RETURN t.k AS k ORDER BY k", "beside one under no key");
    assert_eq!((rows.len(), asked), (16, 0), "a composite that left a value out was asked for one by its digest");
    run(&g, "MATCH (t:Thing) WHERE t.k < 200 SET t.b = [0.0 / 0.0, 1.0]");
    ask_all(&g, "given more of them");
}

/// WHOLE NUMBERS NO DOUBLE TELLS APART, the ends of what a double and a whole number share, and the
/// zeroes: found and COUNTED by a pair as the rows are. A count asks no row again, so it rests on the
/// keys alone: two values have one key exactly where `=` holds of them, and `=` holds a whole number
/// against a fraction exactly.
#[test]
fn numbers_at_the_ends_of_a_double_are_counted_as_the_rows_are() {
    const COVERED: &str = "interp.columnar covered count sought a composite";
    // Each beside how many of the ten it equals, itself among them.
    const NUMBERS: [(&str, usize); 10] = [
        ("9007199254740992", 2),
        ("9007199254740993", 1),
        ("9007199254740992.0", 2),
        ("9007199254740994", 1),
        ("-9007199254740993", 1),
        ("9223372036854775807", 2),
        ("9223372036854775808.0", 2),
        ("0", 3),
        ("0.0", 3),
        ("-0.0", 3),
    ];
    let g = things("CREATE INDEX t FOR (t:Thing) ON (t.a, t.b)", &NUMBERS.map(|(v, _)| v));
    let mut covered = 0;
    for (a, like_a) in NUMBERS {
        for (b, like_b) in NUMBERS {
            let (rows, _) = held(&g, &format!("MATCH (t:Thing {{a: {a}, b: {b}}}) RETURN t.k AS k ORDER BY k"), "numbers");
            assert_eq!(rows.len(), like_a * like_b * 10, "the premise: {a} and {b}");
            let count = format!("MATCH (t:Thing) WHERE t.a = {a} AND t.b = {b} RETURN count(t) AS n");
            let (n, _) = held(&g, &count, "numbers, counted");
            assert_eq!(n, [[Value::Int((like_a * like_b * 10) as i64)]], "{a} and {b}, counted");
            let (_, c) = engram_observe::with_counters(|| run(&g, &count));
            covered += c.get(COVERED).copied().unwrap_or(0);
        }
    }
    assert!(covered > 0, "the premise: a count is taken from the composite alone");
}
