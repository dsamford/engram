//! A read whose `MATCH` scans a label once a driving row, joined to the row
//! by an equality, keeps the label's candidates after its first row and
//! indexes them by the equated values (the clause scan memo). A candidate is
//! then found for a row only through its bucket, so the bucket's key must
//! never be finer than `=`: wherever `=` is True of a candidate's value and
//! a row's, the two share a key, and the WHERE decides each one found
//! (ledger L-2253).
//!
//! The first driving row streams, with no memo; the second builds it; the
//! third reuses it. So the oracle of every case is the statement itself: THE
//! SAME VALUE MUST ANSWER ALIKE AS THE FIRST ROW, THE SECOND AND THE THIRD,
//! and as it answers a statement of that one row, which keeps no memo.
//!
//! The index took the grouping key, which keeps `9007199254740993` apart
//! from `9007199254740992.0`, as `=` now does too (ledger L-2314), and the
//! zeroes apart, where `=` joins them: the member was returned for the first
//! row and lost for the rest.
//!
//! An inline map `{v: x}` is the same equality, and the memo holds its rows
//! to `=` likewise. Its FIRST row is answered by a seek of the key's index,
//! which is never finer than `=` either (ledger L-2258).

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, QueryResult, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BUILT: &str = "interp.clause scan memos built";
const INDEXED: &str = "interp.clause scan memo indexed";
const SOUGHT: &str = "interp.seed answered by an undeclared key's index";

fn counted(g: &Graph, src: &str) -> (QueryResult, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")), c)
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// Members at the edges of `=`: forty plain integers; an integer past 2^53,
/// the float beside it and the integer that float is; the three zeroes;
/// lists that differ by a float where the other holds an integer; one
/// instant under two offsets; a boolean, 1 and '1'; a date and a duration;
/// and a member with no `v` at all. `g` is an integer on the even members
/// and the same number as a float on the odd.
fn edges() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "UNWIND range(1, 40) AS i CREATE (:Edge {k: i, v: i})",
        "CREATE (:Edge {k: 101, v: 9007199254740993}), (:Edge {k: 102, v: 9007199254740992.0}), (:Edge {k: 103, v: 9007199254740992})",
        "CREATE (:Edge {k: 104, v: -0.0}), (:Edge {k: 105, v: 0}), (:Edge {k: 106, v: 0.0})",
        "CREATE (:Edge {k: 107, v: [1, 2]}), (:Edge {k: 108, v: [1.0, 2]}), (:Edge {k: 109, v: [1, 2.5]})",
        "CREATE (:Edge {k: 110, v: datetime('2026-01-01T00:00:00Z')}), (:Edge {k: 111, v: datetime('2026-01-01T01:00:00+01:00')})",
        "CREATE (:Edge {k: 112, v: true}), (:Edge {k: 113, v: 1}), (:Edge {k: 114, v: '1'})",
        "CREATE (:Edge {k: 115, v: date('2026-01-01')}), (:Edge {k: 116, v: duration('P1D')}), (:Edge {k: 117})",
        "MATCH (e:Edge) SET e.g = CASE WHEN e.k % 2 = 0 THEN e.k % 3 ELSE toFloat(e.k % 3) END",
    ] {
        counted(&g, q);
    }
    g
}

/// The values asked for: each edge from both sides, a null and a NaN (which
/// join nothing), and two plain ones.
const PROBES: [&str; 21] = [
    "9007199254740993",
    "9007199254740992.0",
    "9007199254740992",
    "-0.0",
    "0",
    "0.0",
    "[1, 2]",
    "[1.0, 2]",
    "[1, 2.5]",
    "datetime('2026-01-01T00:00:00Z')",
    "datetime('2026-01-01T01:00:00+01:00')",
    "true",
    "1",
    "1.0",
    "'1'",
    "date('2026-01-01')",
    "duration('P1D')",
    "null",
    "sqrt(-1)",
    "7",
    "7.0",
];

/// The `k` of every row whose first column is `i`, in the order returned.
fn ks_of(r: &QueryResult, i: i64) -> Vec<String> {
    r.rows
        .iter()
        .filter(|row| matches!(&row[0], Value::Int(n) if *n == i))
        .map(|row| format!("{:?}", row[1]))
        .collect()
}

/// The values of `k` in ascending order, whatever order they were found in.
fn sorted(mut ks: Vec<String>) -> Vec<String> {
    ks.sort();
    ks
}

/// What `WHERE e.v = x` answers a statement of one row: `=` itself, with no
/// memo and no index.
fn by_equality(g: &Graph, v: &str) -> Vec<String> {
    let (r, c) = counted(g, &format!("WITH 0 AS i, {v} AS x MATCH (e:Edge) WHERE e.v = x RETURN i, e.k AS k"));
    assert_eq!(count(&c, BUILT), 0, "the premise: one row keeps no memo: {v}");
    ks_of(&r, 0)
}

/// Every value, joined by `e.v = x`: as the one row of its statement, and as
/// the first, the second and the third driving row of a statement that keeps
/// the memo. The rows come in the scan's order each time.
#[test]
fn a_value_answers_alike_as_the_first_row_and_as_a_later_one() {
    let g = edges();
    let mut answered = 0;
    for v in PROBES {
        let alone = by_equality(&g, v);
        let (thrice, c) = counted(
            &g,
            &format!("WITH [{v}, {v}, {v}] AS xs UNWIND range(0, 2) AS i WITH i, xs[i] AS x MATCH (e:Edge) WHERE e.v = x RETURN i, e.k AS k"),
        );
        assert_eq!(count(&c, BUILT), 1, "the premise: the memo is built: {v}: {c:#?}");
        assert_eq!(count(&c, INDEXED), 1, "and indexed by the equality: {v}: {c:#?}");
        for i in 0..3 {
            assert_eq!(ks_of(&thrice, i), alone, "{v} as driving row {i} against the statement of one row");
        }
        answered += usize::from(!alone.is_empty());
    }
    assert!(answered >= 17, "the probes find their members: {answered}");
}

/// THE INLINE MAP `{v: x}` IS THE SAME EQUALITY. The first driving row is
/// answered by a seek and the rows after it by the memo, where the bucket
/// finds and the map's own equality decides; each answers what `WHERE e.v =
/// x` answers a statement of one row.
#[test]
fn a_correlated_map_answers_its_later_rows_as_the_equality_does() {
    let g = edges();
    for v in PROBES {
        let equal = sorted(by_equality(&g, v));
        let (thrice, c) = counted(
            &g,
            &format!("WITH [{v}, {v}, {v}] AS xs UNWIND range(0, 2) AS i WITH i, xs[i] AS x MATCH (e:Edge {{v: x}}) RETURN i, e.k AS k"),
        );
        assert_eq!(count(&c, BUILT), 1, "the premise: the memo is built: {v}: {c:#?}");
        assert_eq!(count(&c, INDEXED), 1, "and indexed by the map's key: {v}: {c:#?}");
        for i in 0..3 {
            assert_eq!(sorted(ks_of(&thrice, i)), equal, "{v} as driving row {i}");
        }
    }
}

/// A statement of one row is answered by a seek of the key's index, not by
/// the memo, and the seek is never finer than `=` (ledger L-2258: it kept
/// -0.0 apart from 0 and 0.0, and an integer past 2^53 apart from the float
/// `=` joins it to). Every probe answers by the map as it answers by `WHERE
/// e.v = x`.
#[test]
fn a_seek_by_a_maps_key_answers_as_equality_does() {
    let g = edges();
    let mut sought = 0;
    for v in PROBES {
        let equal = sorted(by_equality(&g, v));
        let (r, c) = counted(&g, &format!("WITH 0 AS i, {v} AS x MATCH (e:Edge {{v: x}}) RETURN i, e.k AS k"));
        assert_eq!(sorted(ks_of(&r, 0)), equal, "{v}: by the map against `=`");
        sought += count(&c, SOUGHT);
    }
    assert!(sought >= 8, "the premise: the numbers' rows were sought: {sought}");
}

/// At the edge of the float's range: the float 2^53 finds the integer 2^53
/// and not the one past it (`=` compares them exactly, ledger L-2314), as
/// the first driving row and as every later one; and the reverse.
#[test]
fn the_integer_past_two_to_the_53_is_found_at_every_row() {
    let g = edges();
    let (r, c) = counted(
        &g,
        "UNWIND range(0, 3) AS i WITH i, [9007199254740992.0, 9007199254740992.0, 9007199254740993, 9007199254740993][i] AS x \
         MATCH (e:Edge) WHERE e.v = x RETURN i, e.k AS k",
    );
    assert_eq!(count(&c, INDEXED), 1, "{c:#?}");
    for i in 0..2 {
        assert_eq!(ks_of(&r, i), ["Int(102)", "Int(103)"], "the float, driving row {i}");
    }
    for i in 2..4 {
        assert_eq!(ks_of(&r, i), ["Int(101)"], "the integer past 2^53, driving row {i}");
    }
}

/// Every value in ONE statement, in the order given and reversed: each row
/// answers as its value answers alone, whatever rows came before it and
/// whichever built the memo.
#[test]
fn rows_of_many_values_answer_as_each_does_alone() {
    let g = edges();
    let alone: Vec<Vec<String>> = PROBES
        .iter()
        .map(|v| ks_of(&counted(&g, &format!("WITH 0 AS i, {v} AS x MATCH (e:Edge) WHERE e.v = x RETURN i, e.k AS k")).0, 0))
        .collect();
    for reversed in [false, true] {
        let order: Vec<usize> = if reversed { (0..PROBES.len()).rev().collect() } else { (0..PROBES.len()).collect() };
        let list: Vec<&str> = order.iter().map(|&p| PROBES[p]).collect();
        let (r, c) = counted(
            &g,
            &format!("WITH [{}] AS xs UNWIND range(0, 20) AS i WITH i, xs[i] AS x MATCH (e:Edge) WHERE e.v = x RETURN i, e.k AS k", list.join(", ")),
        );
        assert_eq!(count(&c, INDEXED), 1, "{c:#?}");
        for (i, &p) in order.iter().enumerate() {
            assert_eq!(ks_of(&r, i as i64), alone[p], "{} as driving row {i} (reversed: {reversed})", PROBES[p]);
        }
    }
}

/// Two equalities are one composite key, each value coarse by itself: `g`
/// is an integer on some members and the same number as a float on others,
/// and a row's `g` of either kind joins both. A second conjunct that is no
/// equality is still the WHERE's to decide.
#[test]
fn a_composite_key_joins_as_its_equalities_do() {
    let g = edges();
    let pairs = ["[7, 1]", "[7.0, 1.0]", "[8.0, 2]", "[8, 2.0]", "[8, 1]", "[9007199254740992.0, 2.0]", "[9007199254740992.0, 2]"];
    for conjuncts in ["e.v = p[0] AND e.g = p[1]", "e.g = p[1] AND p[0] = e.v AND e.k < 102"] {
        let alone: Vec<Vec<String>> = pairs
            .iter()
            .map(|p| ks_of(&counted(&g, &format!("WITH 0 AS i, {p} AS p MATCH (e:Edge) WHERE {conjuncts} RETURN i, e.k AS k")).0, 0))
            .collect();
        let (r, c) = counted(
            &g,
            &format!("WITH [{}] AS ps UNWIND range(0, 6) AS i WITH i, ps[i] AS p MATCH (e:Edge) WHERE {conjuncts} RETURN i, e.k AS k", pairs.join(", ")),
        );
        assert_eq!(count(&c, INDEXED), 1, "{conjuncts}: {c:#?}");
        for (i, p) in pairs.iter().enumerate() {
            assert_eq!(ks_of(&r, i as i64), alone[i], "{conjuncts}: {p} as driving row {i}");
        }
        assert!(alone.iter().filter(|a| !a.is_empty()).count() >= 4, "{conjuncts}: the pairs find their members: {alone:?}");
    }
}

/// An OPTIONAL MATCH keeps its null row exactly where nothing joins: at the
/// first row and at a later one alike.
#[test]
fn an_optional_match_keeps_its_null_row_where_nothing_joins() {
    let g = edges();
    let (r, c) = counted(
        &g,
        "WITH [9007199254740992.0, 'none', 9007199254740992.0, null, 'none'] AS xs UNWIND range(0, 4) AS i WITH i, xs[i] AS x \
         OPTIONAL MATCH (e:Edge) WHERE e.v = x RETURN i, e.k AS k",
    );
    assert_eq!(count(&c, INDEXED), 1, "{c:#?}");
    let found = ["Int(102)", "Int(103)"];
    assert_eq!(ks_of(&r, 0), found);
    assert_eq!(ks_of(&r, 1), ["Null"]);
    assert_eq!(ks_of(&r, 2), found);
    assert_eq!(ks_of(&r, 3), ["Null"]);
    assert_eq!(ks_of(&r, 4), ["Null"]);
}
