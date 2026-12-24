//! A stored NaN is kept by no ordering comparison, whichever lane judges
//! the predicate (ledger L-2261).
//!
//! The column-at-a-time evaluator wrote `>=` as the negation of `<` and
//! `<=` likewise, so `MATCH (n:N) WHERE n.v >= 99` answered the member
//! whose `v` is NaN, and `count` counted it; the per-row evaluator, which
//! has the rule, and Neo4j answer False for every ordering comparison of a
//! NaN with a number. The column lane now asks the evaluator's own
//! function (`engram_cypher::eval::comparison`).
//!
//! THREE ARMS, as in the staged predicate's tests: the staged columnar
//! evaluation (the default), the predicate whole over every member
//! (`Graph::set_staged_conjuncts(false)`), and the per-member walk
//! (`Graph::set_columnar_scans(false)`); each with a declared index on the
//! property and with none. Every statement is asked twice, so that the
//! second asking finds its columns kept.

use std::collections::BTreeMap;

use engram_cypher::parse_any;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const PROJECTED: &str = "interp.columnar projection predicate evaluated column-at-a-time";
const CLAIMED_ROWS: &str = "interp.recogniser claimed: a columnar projection";
const CLAIMED_COUNT: &str = "interp.recogniser claimed: a columnar aggregate";

type Counters = BTreeMap<String, u64>;

/// The statement asked twice: the second asking's rows, as text, and its
/// counters.
fn warm(g: &Graph, src: &str) -> (String, Counters) {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let _ = engram_observe::with_counters(|| run_stmt(g, &q, BTreeMap::new()));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &q, BTreeMap::new()));
    (format!("{:?}", r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows), c)
}

fn count(c: &Counters, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// `:N`, by `k`. 1 to 100: `v` the float of `k`. 200: a NaN. 201 and 202:
/// the infinities. 203: a string. 204: no `v`. 205: `v` 60.0 beside a `w`
/// that is NaN. 206: `v` the integer 7. `w` is 50 on every other member.
fn estate(declared: bool, staged: bool, columnar: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if declared {
        warm(&g, "CREATE INDEX n_v IF NOT EXISTS FOR (n:N) ON (n.v)");
    }
    for q in [
        "UNWIND range(1, 100) AS i CREATE (:N {k: i, v: toFloat(i), w: 50})",
        "CREATE (:N {k: 200, v: 0.0 / 0.0, w: 50}), (:N {k: 201, v: 1.0 / 0.0, w: 50}), (:N {k: 202, v: -1.0 / 0.0, w: 50})",
        "CREATE (:N {k: 203, v: 'text', w: 50}), (:N {k: 204, w: 50}), (:N {k: 205, v: 60.0, w: 0.0 / 0.0}), (:N {k: 206, v: 7, w: 50})",
    ] {
        let s = parse_any(q).unwrap();
        run_stmt(&g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e:?}"));
    }
    g.set_staged_conjuncts(staged);
    g.set_columnar_scans(columnar);
    g
}

/// The arms: a name, the staged evaluation, the columnar scans.
const ARMS: [(&str, bool, bool); 3] = [("staged", true, true), ("whole", false, true), ("per member", true, false)];

fn span(from: i64, to: i64) -> Vec<i64> {
    (from..=to).collect()
}

fn with(mut ks: Vec<i64>, more: &[i64]) -> Vec<i64> {
    ks.extend_from_slice(more);
    ks.sort_unstable();
    ks
}

/// Each predicate over `n`, and the `k` of every member it keeps. Member
/// 200, whose `v` is NaN, is kept by an ordering comparison nowhere: only
/// by the negation of one, which is the negation of False.
fn cases() -> Vec<(&'static str, Vec<i64>)> {
    vec![
        // The four comparisons, the column on the left and on the right.
        ("n.v >= 99", vec![99, 100, 201]),
        ("n.v > 99", vec![100, 201]),
        ("n.v <= 2", vec![1, 2, 202]),
        ("n.v < 2", vec![1, 202]),
        ("99 <= n.v", vec![99, 100, 201]),
        ("99 < n.v", vec![100, 201]),
        ("2 >= n.v", vec![1, 2, 202]),
        ("2 > n.v", vec![1, 202]),
        // A column against a column: a NaN on the left (200), on the right (205).
        ("n.v >= n.w", with(span(50, 100), &[201])),
        ("n.v <= n.w", with(span(1, 50), &[202, 206])),
        ("n.w >= n.v", with(span(1, 50), &[202, 206])),
        ("n.w < n.v", with(span(51, 100), &[201])),
        // The bound itself a NaN: nothing is at, above or below it.
        ("n.v >= 0.0 / 0.0", vec![]),
        ("n.v <= 0.0 / 0.0", vec![]),
        ("n.v < 0.0 / 0.0", vec![]),
        ("0.0 / 0.0 <= n.v", vec![]),
        // Against a non-number a NaN is a comparison across kinds: Null.
        ("n.v >= 'a'", vec![203]),
        ("n.v <= 'zzz'", vec![203]),
        // The negation of an ordering comparison keeps a NaN: NOT False.
        ("NOT n.v < 99", vec![99, 100, 200, 201]),
        ("NOT n.v >= 99", with(span(1, 98), &[200, 202, 205, 206])),
        // Beside other conjuncts and disjuncts.
        ("n.v >= 99 AND n.k > 0", vec![99, 100, 201]),
        ("n.k > 0 AND n.v <= 2", vec![1, 2, 202]),
        ("n.v <= 2 OR n.k = 100", vec![1, 2, 100, 202]),
        // Equality was never wrong, and is pinned beside them.
        ("n.v = n.v", with(span(1, 100), &[201, 202, 203, 205, 206])),
        ("n.v <> n.v", vec![200]),
    ]
}

/// Every predicate, as rows and as a count, on every arm, with a declared
/// index and with none.
#[test]
fn a_nan_is_kept_by_no_ordering_comparison_on_any_arm() {
    for declared in [true, false] {
        for (arm, staged, columnar) in ARMS {
            let g = estate(declared, staged, columnar);
            let (mut by_columns, mut counted_by_columns) = (0, 0);
            for (predicate, keeps) in cases() {
                let at = format!("{predicate} ({arm}; declared index: {declared})");
                let (rows, c) = warm(&g, &format!("MATCH (n:N) WHERE {predicate} RETURN n.k ORDER BY n.k"));
                let want: Vec<String> = keeps.iter().map(|k| format!("[Int({k})]")).collect();
                assert_eq!(rows, format!("[{}]", want.join(", ")), "the rows of {at}");
                by_columns += count(&c, PROJECTED) + count(&c, CLAIMED_ROWS);
                let (n, c) = warm(&g, &format!("MATCH (n:N) WHERE {predicate} RETURN count(n) AS n"));
                assert_eq!(n, format!("[[Int({})]]", keeps.len()), "the count of {at}");
                counted_by_columns += count(&c, CLAIMED_COUNT);
                let (n, _) = warm(&g, &format!("MATCH (n:N) WHERE {predicate} RETURN count(*) AS n, sum(n.k) AS s"));
                assert_eq!(n, format!("[[Int({}), Int({})]]", keeps.len(), keeps.iter().sum::<i64>()), "the fold of {at}");
            }
            // The premise of the columnar arms: the column lane judged them.
            if columnar {
                assert!(by_columns >= 8, "{arm}: the rows were judged from columns: {by_columns}");
                assert!(counted_by_columns >= 8, "{arm}: the counts were judged from columns: {counted_by_columns}");
            } else {
                assert_eq!(by_columns + counted_by_columns, 0, "{arm}: no column lane");
            }
        }
    }
}

/// A WRITE that selects by an ordering comparison does not write the
/// member whose value is NaN.
#[test]
fn a_write_selected_by_an_ordering_comparison_leaves_the_nan_alone() {
    for declared in [true, false] {
        for (arm, staged, columnar) in ARMS {
            let g = estate(declared, staged, columnar);
            for (predicate, keeps) in [("n.v >= 99", vec![99, 100, 201]), ("n.v <= 2", vec![1, 2, 202])] {
                let at = format!("{predicate} ({arm}; declared index: {declared})");
                let s = parse_any(&format!("MATCH (n:N) WHERE {predicate} SET n.seen = true RETURN count(n) AS n")).unwrap();
                let r = run_stmt(&g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("{at}: {e:?}"));
                assert_eq!(format!("{:?}", r.rows), format!("[[Int({})]]", keeps.len()), "written by {at}");
                let (rows, _) = warm(&g, "MATCH (n:N) WHERE n.seen RETURN n.k ORDER BY n.k");
                let want: Vec<String> = keeps.iter().map(|k| format!("[Int({k})]")).collect();
                assert_eq!(rows, format!("[{}]", want.join(", ")), "the members written by {at}");
                let s = parse_any("MATCH (n:N) REMOVE n.seen").unwrap();
                run_stmt(&g, &s, BTreeMap::new()).unwrap();
            }
        }
    }
}
