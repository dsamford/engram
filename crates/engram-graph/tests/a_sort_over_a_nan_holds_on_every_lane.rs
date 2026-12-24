//! A sort over a column that holds NaNs stands, and is in order, on every
//! lane that sorts (ledger L-2263): the columnar projection and its
//! limited form, the columnar aggregate, the columnar pipeline over a hop,
//! the interpreter's sort, its top-k heap and its grouping.
//!
//! Four thousand `:Big` members, fifty of them NaN, each a hop from one of
//! forty `:A`. THE ORACLE is the same values sorted here by the order
//! Neo4j measured: ascending, the numbers and then every NaN. Every lane
//! is proved taken by its counter. Before the change each of these
//! statements answered unsorted or failed in the sort's own panic.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const COLUMNAR_ROWS: &str = "interp.recogniser claimed: a columnar projection";
const COLUMNAR_FOLD: &str = "interp.recogniser claimed: a columnar aggregate";
const PIPELINE: &str = "interp.recogniser claimed: the columnar pipeline";
const HEAP: &str = "interp.top-k keyed its rows and projected the survivors alone";
const SORTED_ROWS: &str = "interp.projection ordered by keys read from its row";

type Counters = BTreeMap<String, u64>;

/// The statement asked twice: the second asking's answer and counters.
fn warm(g: &Graph, src: &str) -> (QueryResult, Counters) {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let _ = engram_observe::with_counters(|| run_stmt(g, &q, BTreeMap::new()));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run `{src}`: {e:?}")), c)
}

fn count(c: &Counters, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// Member `i`'s value: a NaN one time in eighty, else a float no other
/// member has (7919 and 4001 are primes).
fn value_of(i: i64) -> f64 {
    if i % 80 == 7 { f64::NAN } else { ((i * 7919) % 4001) as f64 }
}

/// The measured order: numbers ascending, then the NaNs.
fn measured(a: &f64, b: &f64) -> Ordering {
    match (a.is_nan(), b.is_nan()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => a.partial_cmp(b).expect("two numbers"),
    }
}

fn estate(columnar: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "UNWIND range(1, 4000) AS i CREATE (:Big {k: i, v: CASE WHEN i % 80 = 7 THEN 0.0 / 0.0 ELSE toFloat((i * 7919) % 4001) END})",
        "UNWIND range(1, 40) AS i CREATE (:A {k: i})",
        "MATCH (a:A), (n:Big) WHERE n.k % 40 = a.k % 40 CREATE (a)-[:R]->(n)",
    ] {
        // Once: these write.
        let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
        run_stmt(&g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e:?}"));
    }
    g.set_columnar_scans(columnar);
    g
}

/// A column of floats, with every NaN written as one text.
fn column(r: &QueryResult, at: usize) -> Vec<String> {
    r.rows
        .iter()
        .map(|row| match row[at] {
            Value::Float(f) if f.is_nan() => "NaN".to_string(),
            Value::Float(f) => format!("{f}"),
            ref other => panic!("{other:?}"),
        })
        .collect()
}

fn written(vs: &[f64]) -> Vec<String> {
    vs.iter().map(|f| if f.is_nan() { "NaN".to_string() } else { format!("{f}") }).collect()
}

#[test]
fn every_lane_sorts_a_column_of_nans_as_measured() {
    let mut up: Vec<f64> = (1..=4000).map(value_of).collect();
    up.sort_by(measured);
    let down: Vec<f64> = up.iter().rev().copied().collect();
    assert!(up[3950..].iter().all(|f| f.is_nan()) && !up[3949].is_nan(), "the premise: fifty NaNs, last");
    for columnar in [true, false] {
        let g = estate(columnar);
        let lane = format!("columnar scans: {columnar}");
        // (statement, the column it answers, the counter of the lane it takes with columnar scans and without)
        let cases: Vec<(&str, Vec<String>, &str, &str)> = vec![
            ("MATCH (n:Big) RETURN n.v ORDER BY n.v", written(&up), COLUMNAR_ROWS, SORTED_ROWS),
            ("MATCH (n:Big) RETURN n.v ORDER BY n.v DESC", written(&down), COLUMNAR_ROWS, SORTED_ROWS),
            ("MATCH (n:Big) RETURN n.v ORDER BY n.v LIMIT 5", written(&up[..5]), COLUMNAR_ROWS, HEAP),
            ("MATCH (n:Big) RETURN n.v ORDER BY n.v DESC LIMIT 53", written(&down[..53]), COLUMNAR_ROWS, HEAP),
            ("MATCH (n:Big) WHERE n.k > 0 RETURN n.v ORDER BY n.v DESC LIMIT 53", written(&down[..53]), COLUMNAR_ROWS, HEAP),
            ("MATCH (n:Big) RETURN DISTINCT n.v ORDER BY n.v DESC LIMIT 60", written(&down[..60]), COLUMNAR_ROWS, SORTED_ROWS),
            ("MATCH (n:Big) RETURN n.v AS v, count(*) AS c ORDER BY v DESC LIMIT 55", written(&down[..55]), COLUMNAR_FOLD, ""),
            ("MATCH (n:Big) RETURN n.v AS v, count(*) AS c ORDER BY v LIMIT 55", written(&up[..55]), COLUMNAR_FOLD, ""),
            ("MATCH (n:Big) WITH n.v AS v ORDER BY v DESC SKIP 48 LIMIT 4 RETURN v", written(&down[48..52]), "", ""),
            ("MATCH (n:Big) WITH n.v AS v ORDER BY v SKIP 3948 LIMIT 4 RETURN v", written(&up[3948..3952]), "", ""),
            ("MATCH (a:A)-[:R]->(n:Big) RETURN n.v ORDER BY n.v", written(&up), SORTED_ROWS, SORTED_ROWS),
            ("MATCH (a:A)-[:R]->(n:Big) RETURN n.v ORDER BY n.v DESC LIMIT 53", written(&down[..53]), PIPELINE, HEAP),
            ("MATCH (a:A)-[:R]->(n:Big) RETURN n.v ORDER BY n.v LIMIT 53", written(&up[..53]), PIPELINE, HEAP),
            ("MATCH (a:A)-[:R]->(n:Big) WITH a, n ORDER BY n.v DESC LIMIT 60 RETURN n.v", written(&down[..60]), HEAP, HEAP),
        ];
        for (statement, want, with_columns, without) in cases {
            let (r, c) = warm(&g, statement);
            assert_eq!(column(&r, 0), want, "{statement} ({lane})");
            let proof = if columnar { with_columns } else { without };
            if !proof.is_empty() {
                assert!(count(&c, proof) >= 1, "{statement} ({lane}): the premise, its lane `{proof}`: {c:?}");
            }
        }
    }
}

/// `max` and `min` of each `:A`'s hundred members, grouped on every lane,
/// and the groups ordered by a maximum that is NaN for one of them.
#[test]
fn every_lane_folds_a_column_of_nans_as_measured() {
    // By `a.k`: its members' greatest and least in the measured order.
    let mut groups: Vec<(i64, f64, f64)> = (1..=40)
        .map(|k| {
            let mut of: Vec<f64> = (1..=4000).filter(|i| i % 40 == k % 40).map(value_of).collect();
            of.sort_by(measured);
            (k, of[of.len() - 1], of[0])
        })
        .collect();
    assert!(groups.iter().filter(|g| g.1.is_nan()).count() == 1, "the premise: one group's maximum is NaN");
    // Greatest maximum first, the NaN before every number; then by `k`.
    groups.sort_by(|a, b| measured(&b.1, &a.1).then(a.0.cmp(&b.0)));
    let want: Vec<String> = groups.iter().take(6).map(|(k, hi, lo)| format!("{k} {} {}", written(&[*hi])[0], written(&[*lo])[0])).collect();
    for columnar in [true, false] {
        let g = estate(columnar);
        let lane = format!("columnar scans: {columnar}");
        let statement = "MATCH (a:A)-[:R]->(n:Big) RETURN a.k AS k, max(n.v) AS hi, min(n.v) AS lo ORDER BY hi DESC, k LIMIT 6";
        let (r, c) = warm(&g, statement);
        let got: Vec<String> = (0..r.rows.len())
            .map(|i| format!("{} {} {}", match r.rows[i][0] { Value::Int(k) => k, ref o => panic!("{o:?}") }, column(&r, 1)[i], column(&r, 2)[i]))
            .collect();
        assert_eq!(got, want, "{statement} ({lane})");
        if columnar {
            assert!(count(&c, PIPELINE) >= 1, "{lane}: the premise, the columnar pipeline: {c:?}");
        }
        // The whole label, by a computed key, on the columnar aggregate.
        let statement = "MATCH (n:Big) RETURN n.k % 40 AS g, max(n.v) AS hi, min(n.v) AS lo ORDER BY hi DESC, g LIMIT 6";
        let (r, c) = warm(&g, statement);
        let mut by_g: Vec<(i64, f64, f64)> = groups.iter().map(|(k, hi, lo)| (k % 40, *hi, *lo)).collect();
        by_g.sort_by(|a, b| measured(&b.1, &a.1).then(a.0.cmp(&b.0)));
        let want_g: Vec<String> = by_g.iter().take(6).map(|(k, hi, lo)| format!("{k} {} {}", written(&[*hi])[0], written(&[*lo])[0])).collect();
        let got: Vec<String> = (0..r.rows.len())
            .map(|i| format!("{} {} {}", match r.rows[i][0] { Value::Int(k) => k, ref o => panic!("{o:?}") }, column(&r, 1)[i], column(&r, 2)[i]))
            .collect();
        assert_eq!(got, want_g, "{statement} ({lane})");
        if columnar {
            assert!(count(&c, COLUMNAR_FOLD) >= 1, "{lane}: the premise, the columnar aggregate: {c:?}");
        }
    }
}
