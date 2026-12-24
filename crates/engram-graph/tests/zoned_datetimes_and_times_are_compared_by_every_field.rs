//! Two zoned datetimes, and two zoned times, are compared by every field
//! (ledger L-2254).
//!
//! `datetime('2026-01-01T00:00:00Z') = datetime('2026-01-01T01:00:00+01:00')`
//! was true here: a datetime was compared by its instant and a time by its
//! UTC time, the offset taken for presentation. Neo4j 5.26.27 holds one
//! instant under two offsets as two values, and one offset with and without
//! a zone's name as two, and orders them: the instant, then the smaller
//! offset, then a bare offset before a named zone, then the zones by their
//! names; a time by its UTC time and then its offset. Every answer here is
//! one measured there, by constants (the library session's battery,
//! 2026-11-11, lines 29 to 39).

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

/// The one row `src` answers.
fn row(g: &Graph, src: &str) -> Vec<Value> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let mut rows = run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows;
    assert_eq!(rows.len(), 1, "{src}");
    rows.remove(0)
}

fn bools(xs: &[bool]) -> Vec<Value> {
    xs.iter().map(|b| Value::Bool(*b)).collect()
}

fn strs(xs: &[&str]) -> Value {
    Value::List(xs.iter().map(|x| Value::Str((*x).into())).collect::<Vec<_>>().into())
}

/// `=`, `<>`, `<`, `<=`, `>` and `>=` of `a` against `b`.
fn six(g: &Graph, a: &str, b: &str) -> Vec<Value> {
    row(g, &format!("RETURN {a} = {b} AS eq, {a} <> {b} AS ne, {a} < {b} AS lt, {a} <= {b} AS le, {a} > {b} AS gt, {a} >= {b} AS ge"))
}

const LESS: [bool; 6] = [false, true, true, true, false, false];
const GREATER: [bool; 6] = [false, true, false, false, true, true];
const SAME: [bool; 6] = [true, false, false, true, false, true];

const Z: &str = "datetime('2026-01-01T00:00:00Z')";
const PLUS_ONE: &str = "datetime('2026-01-01T01:00:00+01:00')";
const PARIS: &str = "datetime('2026-01-01T01:00:00[Europe/Paris]')";
const BERLIN: &str = "datetime('2026-01-01T01:00:00[Europe/Berlin]')";
const LONDON: &str = "datetime('2026-01-01T00:00:00[Europe/London]')";
const UTC: &str = "datetime('2026-01-01T00:00:00[UTC]')";
const PLUS_ONE_PARIS: &str = "datetime('2026-01-01T01:00:00+01:00[Europe/Paris]')";
const TIME_Z: &str = "time('00:00:00Z')";
const TIME_PLUS_ONE: &str = "time('01:00:00+01:00')";

/// THE SIX COMPARISONS OF TWO VALUES OF ONE INSTANT ARE NEO4J'S. FAILING
/// FIRST, as it was: `=`, `<=` and `>=` true and the three others false for
/// every pair.
#[test]
fn the_six_comparisons_of_one_instant_under_two_offsets_or_zones_are_neo4js() {
    let g = graph();
    let pairs: &[(&str, &str, &str, [bool; 6])] = &[
        ("29: Z against +01:00", Z, PLUS_ONE, LESS),
        ("33a: [Europe/Paris] against +01:00", PARIS, PLUS_ONE, GREATER),
        ("34a: a time at +01:00 against one at Z", TIME_PLUS_ONE, TIME_Z, GREATER),
        ("36: Z against [Europe/London]", Z, LONDON, LESS),
        ("37: Z against [UTC]", Z, UTC, LESS),
        ("38: [Europe/Paris] against [Europe/Berlin]", PARIS, BERLIN, GREATER),
        ("39: +01:00 against +01:00[Europe/Paris]", PLUS_ONE, PLUS_ONE_PARIS, LESS),
    ];
    for (what, a, b, want) in pairs {
        assert_eq!(six(&g, a, b), bools(want), "{what}");
        let turned = if *want == LESS { GREATER } else { LESS };
        assert_eq!(six(&g, b, a), bools(&turned), "{what}, turned round");
        assert_eq!(six(&g, a, a), bools(&SAME), "{what}: the first against itself");
        assert_eq!(six(&g, b, b), bools(&SAME), "{what}: the second against itself");
    }
}

/// IN, LIST EQUALITY AND DISTINCT HOLD THEM APART (lines 30, 31, 33b, 33c,
/// 34b, 34c).
#[test]
fn in_a_lists_equality_and_distinct_hold_one_instant_under_two_offsets_apart() {
    let g = graph();
    for (what, a, b) in [("Z and +01:00", Z, PLUS_ONE), ("[Europe/Paris] and +01:00", PARIS, PLUS_ONE), ("two times", TIME_PLUS_ONE, TIME_Z)] {
        assert_eq!(row(&g, &format!("RETURN {a} IN [{b}] AS isin, [{a}] = [{b}] AS lists")), bools(&[false, false]), "{what}");
        assert_eq!(row(&g, &format!("RETURN {a} IN [{b}, {a}] AS isin, [{a}] = [{a}] AS lists")), bools(&[true, true]), "{what}");
        assert_eq!(row(&g, &format!("UNWIND [{a}, {b}, {a}] AS d RETURN count(DISTINCT d) AS n")), vec![Value::Int(2)], "{what}");
    }
}

/// ORDER BY, MIN AND MAX FOLLOW THE ORDER, whichever way the input runs
/// (lines 32c, 32d, 33d, 33e, 34d, 34e, 36s, 38s). It kept the input's
/// order, every pair being a tie.
#[test]
fn order_by_min_and_max_follow_the_total_order_whichever_way_the_input_runs() {
    let g = graph();
    let orders: &[(&str, &[(&str, &str)])] = &[
        ("32: Z, then +01:00", &[("z", Z), ("plus-one", PLUS_ONE)]),
        ("33: +01:00, then [Europe/Paris]", &[("plus-one", PLUS_ONE), ("paris", PARIS)]),
        ("34: the time at Z, then the one at +01:00", &[("z", TIME_Z), ("plus-one", TIME_PLUS_ONE)]),
        ("36s: Z, [Europe/London], [UTC]", &[("z", Z), ("london", LONDON), ("utc", UTC)]),
        ("38s: +01:00, [Europe/Berlin], [Europe/Paris]", &[("plus-one", PLUS_ONE), ("berlin", BERLIN), ("paris", PARIS)]),
    ];
    for (what, ordered) in orders {
        let want = strs(&ordered.iter().map(|(k, _)| *k).collect::<Vec<_>>());
        let mut turned: Vec<(&str, &str)> = ordered.to_vec();
        turned.reverse();
        for (way, input) in [("as ordered", ordered.to_vec()), ("turned round", turned)] {
            let list = input.iter().map(|(k, d)| format!("{{k: '{k}', d: {d}}}")).collect::<Vec<_>>().join(", ");
            assert_eq!(
                row(&g, &format!("UNWIND [{list}] AS x WITH x ORDER BY x.d RETURN collect(x.k) AS ordered")),
                vec![want.clone()],
                "{what}, the input {way}"
            );
            let values = input.iter().map(|(_, d)| *d).collect::<Vec<_>>().join(", ");
            let (least, greatest) = (ordered[0].1, ordered[ordered.len() - 1].1);
            assert_eq!(
                row(&g, &format!("UNWIND [{values}] AS d RETURN min(d) = {least} AS least, max(d) = {greatest} AS greatest")),
                bools(&[true, true]),
                "{what}, the input {way}"
            );
        }
    }
}

/// DURATIONS ARE AS THEY WERE (line 35): equal by their four parts, and not
/// ordered.
#[test]
fn durations_are_compared_as_they_were() {
    let g = graph();
    assert_eq!(
        row(&g, "RETURN duration('P1D') = duration('PT24H') AS a, duration('P1M') = duration('P30D') AS b"),
        bools(&[false, false])
    );
}
