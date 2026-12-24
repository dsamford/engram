//! ORDER BY, `min`, `max` and the percentiles order numbers by a total
//! order (ledger L-2263).
//!
//! The sort comparators compared two numbers by `<` alone. A NaN is
//! neither below nor above anything, so it was equal to every number: a
//! sort answered in no order (`ORDER BY x LIMIT 2` over 3, NaN, 1, 2
//! answered 3 and NaN), `min` and `max` depended on the order of arrival,
//! and from a few hundred rows on the standard sort panics on such a
//! comparator, so one stored NaN failed every ORDER BY over its property.
//!
//! Every expectation is Neo4j 5.26.27's answer, measured with constant
//! expressions on a production server, 2026-11-11: a NaN is the greatest
//! number; an integer against a float is compared exactly; `-0.0` is below
//! `0.0` and `0`.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn ask(g: &Graph, src: &str) -> QueryResult {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e:?}"))
}

fn text(g: &Graph, src: &str) -> String {
    format!("{:?}", ask(g, src).rows)
}

fn empty() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

/// The lanes a stored column is sorted and folded on: the columnar scans
/// and the per-member walk, each with a declared index on the property and
/// with none.
fn lanes() -> Vec<(String, Graph)> {
    let mut out = Vec::new();
    for columnar in [true, false] {
        for declared in [true, false] {
            let g = empty();
            if declared {
                ask(&g, "CREATE INDEX n_v IF NOT EXISTS FOR (n:N) ON (n.v)");
                ask(&g, "CREATE INDEX big_v IF NOT EXISTS FOR (n:Big) ON (n.v)");
            }
            g.set_columnar_scans(columnar);
            out.push((format!("columnar scans: {columnar}; declared index: {declared}"), g));
        }
    }
    out
}

/// THE DEFECT AT SIZE: four thousand floats, fifty of them NaN. Each of
/// these statements panicked the sort or answered unsorted.
#[test]
fn a_large_sort_over_nans_stands_and_is_sorted() {
    for (lane, g) in lanes() {
        ask(&g, "UNWIND range(1, 4000) AS i CREATE (:Big {k: i, v: CASE WHEN i % 80 = 7 THEN 0.0 / 0.0 ELSE toFloat((i * 7919) % 4001) END})");
        let floats = |src: &str| -> Vec<f64> {
            ask(&g, src)
                .rows
                .iter()
                .map(|row| match row[0] {
                    Value::Float(f) => f,
                    ref other => panic!("{other:?}"),
                })
                .collect()
        };
        for _ in 0..2 {
            let up = floats("MATCH (n:Big) RETURN n.v ORDER BY n.v");
            assert_eq!(up.len(), 4000, "{lane}");
            assert!(up[..3950].windows(2).all(|w| w[0] <= w[1]), "{lane}: the numbers ascend");
            assert!(up[3950..].iter().all(|f| f.is_nan()), "{lane}: the fifty NaNs are last");
            let down = floats("MATCH (n:Big) RETURN n.v ORDER BY n.v DESC");
            assert!(down[..50].iter().all(|f| f.is_nan()), "{lane}: descending, the fifty NaNs are first");
            assert!(down[50..].windows(2).all(|w| w[0] >= w[1]), "{lane}: the numbers descend");
            // The limited forms: a heap, not a sort of everything.
            assert_eq!(floats("MATCH (n:Big) RETURN n.v ORDER BY n.v LIMIT 3"), up[..3], "{lane}: the least three");
            let top = floats("MATCH (n:Big) RETURN n.v ORDER BY n.v DESC LIMIT 53");
            assert!(top[..50].iter().all(|f| f.is_nan()) && top[50..] == down[50..53], "{lane}: the greatest fifty-three");
            assert_eq!(floats("MATCH (n:Big) WITH n.v AS v ORDER BY v SKIP 3948 LIMIT 2 RETURN v"), up[3948..3950], "{lane}: the two below the NaNs");
        }
        assert_eq!(
            text(&g, "MATCH (n:Big) RETURN toString(min(n.v)) AS lo, toString(max(n.v)) AS hi, count(n.v) AS n"),
            r#"[[Str("1.0"), Str("NaN"), Int(4000)]]"#,
            "{lane}: min and max"
        );
        assert_eq!(
            text(&g, "MATCH (n:Big) RETURN toString(percentileDisc(n.v, 1.0)) AS top, toString(percentileCont(n.v, 1.0)) AS top_c, percentileDisc(n.v, 0.0) AS bottom"),
            r#"[[Str("NaN"), Str("NaN"), Float(1.0)]]"#,
            "{lane}: the percentiles' ends"
        );
    }
}

/// Six stored numbers, a NaN and both infinities among them, by `k`:
/// 1: 1.0, 2: NaN, 3: Infinity, 4: -Infinity, 5: 2, 6: -3.
#[test]
fn a_stored_nan_sorts_last_and_is_the_maximum() {
    for (lane, g) in lanes() {
        ask(&g, "CREATE (:N {k: 1, v: 1.0}), (:N {k: 2, v: 0.0 / 0.0}), (:N {k: 3, v: 1.0 / 0.0}), (:N {k: 4, v: -1.0 / 0.0}), (:N {k: 5, v: 2}), (:N {k: 6, v: -3})");
        for (statement, want) in [
            ("MATCH (n:N) RETURN n.k ORDER BY n.v", "[[Int(4)], [Int(6)], [Int(1)], [Int(5)], [Int(3)], [Int(2)]]"),
            ("MATCH (n:N) RETURN n.k ORDER BY n.v DESC", "[[Int(2)], [Int(3)], [Int(5)], [Int(1)], [Int(6)], [Int(4)]]"),
            ("MATCH (n:N) RETURN n.k ORDER BY n.v LIMIT 2", "[[Int(4)], [Int(6)]]"),
            ("MATCH (n:N) RETURN n.k ORDER BY n.v DESC LIMIT 2", "[[Int(2)], [Int(3)]]"),
            ("MATCH (n:N) WHERE n.k > 0 RETURN n.k ORDER BY n.v DESC LIMIT 3", "[[Int(2)], [Int(3)], [Int(5)]]"),
            ("MATCH (n:N) RETURN toString(min(n.v)) AS lo, toString(max(n.v)) AS hi", r#"[[Str("-Infinity"), Str("NaN")]]"#),
            ("MATCH (n:N) WHERE n.k <> 4 RETURN toString(min(n.v)) AS lo, toString(max(n.v)) AS hi", r#"[[Str("-3"), Str("NaN")]]"#),
            ("MATCH (n:N) WHERE n.k IN [2, 3] RETURN toString(min(n.v)) AS lo, toString(max(n.v)) AS hi", r#"[[Str("Infinity"), Str("NaN")]]"#),
            ("MATCH (n:N) WHERE n.k = 2 RETURN toString(min(n.v)) AS lo, toString(max(n.v)) AS hi", r#"[[Str("NaN"), Str("NaN")]]"#),
            ("MATCH (n:N) RETURN n.k % 2 AS g, toString(max(n.v)) AS hi ORDER BY g", r#"[[Int(0), Str("NaN")], [Int(1), Str("Infinity")]]"#),
        ] {
            assert_eq!(text(&g, statement), want, "{statement} ({lane})");
            assert_eq!(text(&g, statement), want, "{statement}, asked again ({lane})");
        }
    }
}

/// Rows that are not stored, in the order written: every line is Neo4j's.
#[test]
fn rows_sort_as_neo4j_measured() {
    let g = empty();
    for (statement, want) in [
        (
            "UNWIND [1.0, 0.0 / 0.0, 1.0 / 0.0, -1.0 / 0.0, 2, -3] AS x WITH x ORDER BY x RETURN collect(toString(x)) AS xs",
            r#"["-Infinity", "-3", "1.0", "2", "Infinity", "NaN"]"#,
        ),
        (
            "UNWIND [1.0, 0.0 / 0.0, 1.0 / 0.0, -1.0 / 0.0, 2, -3] AS x WITH x ORDER BY x DESC RETURN collect(toString(x)) AS xs",
            r#"["NaN", "Infinity", "2", "1.0", "-3", "-Infinity"]"#,
        ),
        ("UNWIND [1.0, -(0.0 / 0.0), 1.0 / 0.0, 2] AS x WITH x ORDER BY x RETURN collect(toString(x)) AS xs", r#"["1.0", "2", "Infinity", "NaN"]"#),
        ("UNWIND [1.0, toFloat('NaN'), 1.0 / 0.0, 2] AS x WITH x ORDER BY x RETURN collect(toString(x)) AS xs", r#"["1.0", "2", "Infinity", "NaN"]"#),
        ("UNWIND [3, 0.0 / 0.0, 1, 2] AS x WITH x ORDER BY x LIMIT 2 RETURN collect(toString(x)) AS xs", r#"["1", "2"]"#),
        ("UNWIND [3, 0.0 / 0.0, 1, 2] AS x WITH x ORDER BY x DESC LIMIT 2 RETURN collect(toString(x)) AS xs", r#"["NaN", "3"]"#),
        // An integer against a float, exactly; the two that tie keep their arrival order.
        (
            "UNWIND [9007199254740993, 9007199254740992.0, 9007199254740992] AS x WITH x ORDER BY x RETURN collect(toString(x)) AS xs",
            r#"["9.007199254740992E15", "9007199254740992", "9007199254740993"]"#,
        ),
        (
            "UNWIND [9007199254740992, 9007199254740992.0, 9007199254740993] AS x WITH x ORDER BY x RETURN collect(toString(x)) AS xs",
            r#"["9007199254740992", "9.007199254740992E15", "9007199254740993"]"#,
        ),
        (
            "UNWIND [9007199254740993, 9007199254740992, 9007199254740992.0] AS x WITH x ORDER BY x RETURN collect(toString(x)) AS xs",
            r#"["9007199254740992", "9.007199254740992E15", "9007199254740993"]"#,
        ),
        (
            "UNWIND [9007199254740992.0, 9007199254740993, 9007199254740992] AS x WITH x ORDER BY x DESC RETURN collect(toString(x)) AS xs",
            r#"["9007199254740993", "9.007199254740992E15", "9007199254740992"]"#,
        ),
        (
            "UNWIND [9223372036854775807, 9.223372036854775807e18, 9223372036854775806] AS x WITH x ORDER BY x RETURN collect(toString(x)) AS xs",
            r#"["9223372036854775806", "9223372036854775807", "9.223372036854776E18"]"#,
        ),
        // The zeroes.
        ("UNWIND [0.0, -0.0, 0, -0.0] AS x WITH x ORDER BY x RETURN collect(toString(x)) AS xs", r#"["-0.0", "-0.0", "0.0", "0"]"#),
        ("UNWIND [0, -0.0, 0.0] AS x WITH x ORDER BY x RETURN collect(toString(x)) AS xs", r#"["-0.0", "0", "0.0"]"#),
        ("UNWIND [0.0, -0.0, 0] AS x WITH x ORDER BY x DESC RETURN collect(toString(x)) AS xs", r#"["0.0", "0", "-0.0"]"#),
        ("UNWIND [1, 1.0, 1] AS x WITH x ORDER BY x RETURN collect(toString(x)) AS xs", r#"["1", "1.0", "1"]"#),
        // Lists, element by element: a NaN the greatest of its place.
        (
            "UNWIND [[1, 0.0 / 0.0], [1, 2], [0.0 / 0.0], [1]] AS x WITH x ORDER BY x RETURN collect(toString(size(x)) + ':' + toString(x[size(x) - 1])) AS xs",
            r#"["1:1", "2:2", "2:NaN", "1:NaN"]"#,
        ),
    ] {
        // `["a", "b"]`, as the one row's one list of strings is printed.
        let items: Vec<String> = want.trim_start_matches('[').trim_end_matches(']').split(", ").map(|s| format!("Str({s})")).collect();
        assert_eq!(text(&g, statement), format!("[[List([{}])]]", items.join(", ")), "{statement}");
    }
}

/// `min` and `max` are the ends of that order, whatever order the rows
/// arrive in; so are the percentiles' ranks. Every line is Neo4j's.
#[test]
fn min_max_and_the_percentiles_follow_the_same_order() {
    let g = empty();
    for (list, min, max) in [
        ("[1.0, 0.0 / 0.0, 1.0 / 0.0, -1.0 / 0.0, 2, -3]", "-Infinity", "NaN"),
        ("[0.0 / 0.0, 1.0 / 0.0, -1.0 / 0.0, 2, -3, 1.0]", "-Infinity", "NaN"),
        ("[1.0, -(0.0 / 0.0), 2]", "1.0", "NaN"),
        ("[0.0 / 0.0]", "NaN", "NaN"),
        ("[0.0 / 0.0, 1.0 / 0.0]", "Infinity", "NaN"),
        ("[1.0 / 0.0, 0.0 / 0.0]", "Infinity", "NaN"),
        ("[9007199254740993, 9007199254740992.0, 9007199254740992]", "9.007199254740992E15", "9007199254740993"),
        ("[9007199254740992.0, 9007199254740993]", "9.007199254740992E15", "9007199254740993"),
        ("[9007199254740993, 9007199254740992.0]", "9.007199254740992E15", "9007199254740993"),
        ("[0.0, -0.0]", "-0.0", "0.0"),
        ("[-0.0, 0.0]", "-0.0", "0.0"),
        ("[1.0, 1]", "1.0", "1.0"),
    ] {
        assert_eq!(
            text(&g, &format!("UNWIND {list} AS x RETURN toString(min(x)) AS lo, toString(max(x)) AS hi")),
            format!("[[Str({min:?}), Str({max:?})]]"),
            "min and max of {list}"
        );
    }
    for (statement, want) in [
        (
            "UNWIND [1.0, 0.0 / 0.0, 3.0] AS x RETURN toString(percentileDisc(x, 0.5)) AS d50, toString(percentileCont(x, 0.5)) AS c50, toString(percentileDisc(x, 1.0)) AS d100, toString(percentileCont(x, 1.0)) AS c100, toString(percentileDisc(x, 0.0)) AS d0",
            r#"[[Str("3.0"), Str("3.0"), Str("NaN"), Str("NaN"), Str("1.0")]]"#,
        ),
        (
            "UNWIND [0.0 / 0.0, 3.0, 1.0, 2] AS x RETURN toString(percentileCont(x, 0.5)) AS c50, toString(percentileDisc(x, 1.0)) AS d100",
            r#"[[Str("2.5"), Str("NaN")]]"#,
        ),
        // The percentiles sort each number as a double: 2^53 + 1 ties 2^53
        // and stays before it, as it arrived.
        (
            "UNWIND [9007199254740993, 9007199254740992, 9007199254740995] AS x RETURN toString(percentileDisc(x, 0.5)) AS d, toString(percentileCont(x, 0.25)) AS q",
            r#"[[Str("9007199254740992"), Str("9.007199254740992E15")]]"#,
        ),
        ("RETURN toString(apoc.coll.min([0.0 / 0.0, 2.0, 1.0])) AS a, toString(apoc.coll.min([2.0, 0.0 / 0.0])) AS b, toString(apoc.coll.min([0.0, -0.0])) AS c", r#"[[Str("1.0"), Str("2.0"), Str("-0.0")]]"#),
    ] {
        assert_eq!(text(&g, statement), want, "{statement}");
    }
}
