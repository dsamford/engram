//! A statement remembers which ends of a path's first hop passed the
//! conjuncts tested there, and serves them to a later row from the same
//! start: the row's own values are part of what it remembers them under.
//! THE SAME VALUES, not values the grouping key takes as one: `v / 2` is 1
//! of 3 and 1.5 of 3.0, and `1.0 / v` is one infinity of 0.0 and the other
//! of -0.0 (ledger L-2255).
//!
//! The oracle of every case is the statement asked of each value alone: one
//! driving row, which nothing was remembered for.
//!
//! The memo keyed its rows by the grouping key, and `MATCH (a:A) UNWIND [3,
//! 3.0] AS v MATCH (a)-[:R]->(b:B)-[:S]->(c:C) WHERE b.x = v / 2 RETURN v,
//! b.x` answered one row of its two.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, QueryResult, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SERVED: &str = "interp.hop end served from the statement's memo of its WHERE survivors";
const DECLINED: &str = "interp.hop end memo declined: its row's values are past its key's bound";

fn counted(g: &Graph, src: &str) -> (QueryResult, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")), c)
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// One start with six ends, each with a further hop: `x` is 1, 1.5, the two
/// infinities, 9 and 0.5; `s` a letter.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    counted(
        &g,
        "CREATE (a:A {k: 1}) WITH a UNWIND [[1, 1, 'a'], [2, 1.5, 'b'], [3, 1.0 / 0.0, 'c'], [4, -1.0 / 0.0, 'd'], [5, 9, 'e'], [6, 0.5, 'f']] AS e \
         CREATE (a)-[:R]->(b:B {k: e[0], x: e[1], s: e[2]})-[:S]->(:C {k: e[0]})",
    );
    g
}

/// The `k` of every row whose first column is `i`, ascending.
fn ks_of(r: &QueryResult, i: i64) -> Vec<String> {
    let mut ks: Vec<String> =
        r.rows.iter().filter(|row| matches!(&row[0], Value::Int(n) if *n == i)).map(|row| format!("{:?}", row[1])).collect();
    ks.sort();
    ks
}

/// The statement over `values` (written as Cypher), its conjunct reading
/// the row's `v`: what each driving row answered, and the counters.
fn asked(g: &Graph, values: &[&str], conjunct: &str) -> (Vec<Vec<String>>, BTreeMap<String, u64>) {
    let (r, c) = counted(
        g,
        &format!(
            "MATCH (a:A) UNWIND range(0, {}) AS i WITH a, i, [{}][i] AS v MATCH (a)-[:R]->(b:B)-[:S]->(c:C) WHERE {conjunct} RETURN i, b.k AS k",
            values.len() - 1,
            values.join(", ")
        ),
    );
    ((0..values.len()).map(|i| ks_of(&r, i as i64)).collect(), c)
}

/// Each case: values the grouping key takes as one and the conjunct tells
/// apart. Every row answers as its value alone does, in either order, and
/// nothing is served from the other's survivors.
#[test]
fn values_an_expression_tells_apart_share_nothing() {
    let g = estate();
    for (conjunct, a, b) in [
        ("b.x = v / 2", "3", "3.0"),
        ("b.x = 1.0 / v", "0.0", "-0.0"),
        ("b.x = v[0] / 2", "[3]", "[3.0]"),
        ("b.x = v.n / 2", "{n: 3}", "{n: 3.0}"),
        ("b.x = v / 2 AND b.s IN ['a', 'b']", "3", "3.0"),
    ] {
        let (alone_a, _) = asked(&g, &[a], conjunct);
        let (alone_b, _) = asked(&g, &[b], conjunct);
        assert_ne!(alone_a[0], alone_b[0], "the premise: {conjunct} tells {a} from {b}");
        assert!(!alone_a[0].is_empty() && !alone_b[0].is_empty(), "and each finds an end: {conjunct}");
        for (first, second, want) in [(a, b, [&alone_a[0], &alone_b[0]]), (b, a, [&alone_b[0], &alone_a[0]])] {
            let (rows, c) = asked(&g, &[first, second], conjunct);
            assert_eq!(count(&c, SERVED), 0, "{conjunct}: {second} was served {first}'s survivors: {c:#?}");
            assert_eq!(&rows[0], want[0], "{conjunct}: {first} first");
            assert_eq!(&rows[1], want[1], "{conjunct}: {second} after {first}");
        }
    }
}

/// THE MEMO STILL SERVES rows of the same values: a value asked again is
/// answered from what its first asking remembered, and a value between two
/// askings of another takes nothing from them.
#[test]
fn rows_of_the_same_values_are_served() {
    let g = estate();
    let conjunct = "b.x = v / 2";
    let (three, _) = asked(&g, &["3"], conjunct);
    let (float, _) = asked(&g, &["3.0"], conjunct);
    let (rows, c) = asked(&g, &["3", "3", "3.0", "3", "3.0"], conjunct);
    assert_eq!(count(&c, SERVED), 3, "the second and third 3, and the second 3.0: {c:#?}");
    assert_eq!(rows, [&three[0], &three[0], &float[0], &three[0], &float[0]].map(Clone::clone));
}

/// A row whose values are long keys no memo, and answers as it does alone:
/// a string of two thousand characters, asked twice.
#[test]
fn a_row_of_long_values_keys_no_memo() {
    let g = estate();
    let long = "reduce(s = '', n IN range(1, 2000) | s + 'a')";
    let conjunct = "b.s = substring(v, 0, 1)";
    let (alone, _) = asked(&g, &[long], conjunct);
    assert_eq!(alone[0], ["Int(1)"]);
    let (rows, c) = asked(&g, &[long, long], conjunct);
    assert_eq!(count(&c, SERVED), 0, "{c:#?}");
    assert_eq!(count(&c, DECLINED), 2, "{c:#?}");
    assert_eq!(rows, [alone[0].clone(), alone[0].clone()]);
    // A short one is served.
    let (rows, c) = asked(&g, &["'a'", "'a'"], conjunct);
    assert_eq!(count(&c, SERVED), 1, "{c:#?}");
    assert_eq!(rows, [alone[0].clone(), alone[0].clone()]);
}
