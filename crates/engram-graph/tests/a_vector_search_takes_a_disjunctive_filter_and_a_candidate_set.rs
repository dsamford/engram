#![allow(non_snake_case)]
//! `engram.vector.search`'s Engram-only surfaces (the remediation plan's D2):
//! `anyOf`, a disjunction of filter conjunctions, and `ids`, a candidate set
//! the search ranks by the index's metric.
//!
//! `ids` is what makes an application's "exact arm" one statement: match the
//! nodes a question is constrained to, then rank exactly those —
//! `MATCH … WITH collect(n) AS c CALL engram.vector.search(i, k, $q, {ids: c})`.
//!
//! What it is held to, against scoring by hand with the index's formula:
//!
//! * `anyOf` answers the rows passing ANY disjunct, each combined with a
//!   shared `filter` when both are given;
//! * `ids` answers the best of exactly those nodes the index holds, given as
//!   ids or as nodes, duplicates and nulls ignored, and combines with a filter;
//! * on the HNSW arm the answer still holds `min(k, passing)` rows, all
//!   passing;
//! * malformed options are refused by name.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DIM: usize = 24;
const LANGS: [&str; 4] = ["en", "de", "fr", "es"];

fn run_with(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn refused(g: &Graph, src: &str) -> String {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, qp(1)).expect_err("refused").to_string()
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn coords(seed: u64) -> Vec<f64> {
    (0..DIM)
        .map(|j| {
            let x = splitmix(seed.wrapping_mul(1_000_003).wrapping_add(j as u64));
            ((x >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0
        })
        .collect()
}

fn list(v: &[f64]) -> Value {
    Value::List(v.iter().map(|x| Value::Float(*x)).collect::<Vec<_>>().into())
}

fn qp(seed: u64) -> BTreeMap<String, Value> {
    BTreeMap::from([("q".to_string(), list(&coords(10_000 + seed)))])
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run_with(&g, "CREATE VECTOR INDEX v FOR (d:Doc) ON d.e WITH [d.lang, d.year]", BTreeMap::new());
    for i in 0..600u64 {
        let lang = LANGS[(splitmix(i) % 4) as usize];
        let year = 2000 + (splitmix(i ^ 7) % 25) as i64;
        run_with(
            &g,
            &format!("CREATE (:Doc {{i: {i}, lang: '{lang}', year: {year}, e: $e}})"),
            BTreeMap::from([("e".to_string(), list(&coords(i)))]),
        );
    }
    // A node the index does not hold, to be named in `ids`.
    run_with(&g, "CREATE (:Other {i: -1, e: [1.0]})", BTreeMap::new());
    g
}

/// Which rows a case keeps, by hand.
type Keep = Box<dyn Fn(&Row) -> bool>;

/// A Doc as scored by hand.
struct Row {
    id: i64,
    i: i64,
    lang: String,
    year: i64,
    e: Vec<f64>,
}

fn rows(g: &Graph) -> Vec<Row> {
    run_with(g, "MATCH (d:Doc) RETURN id(d), d.i, d.lang, d.year, d.e", BTreeMap::new())
        .rows
        .iter()
        .map(|r| match (&r[0], &r[1], &r[2], &r[3], &r[4]) {
            (Value::Int(id), Value::Int(i), Value::Str(l), Value::Int(y), Value::List(e)) => Row {
                id: *id,
                i: *i,
                lang: l.clone(),
                year: *y,
                e: e.iter()
                    .map(|x| match x {
                        Value::Float(f) => *f,
                        other => panic!("{other:?}"),
                    })
                    .collect(),
            },
            other => panic!("{other:?}"),
        })
        .collect()
}

/// `(i, score bits)` of the best `k` passing `keep`, by the index's formula.
fn by_hand(docs: &[Row], seed: u64, k: usize, keep: &dyn Fn(&Row) -> bool) -> Vec<(i64, u64)> {
    let q = coords(10_000 + seed);
    let qnorm = q.iter().map(|x| x * x).sum::<f64>().sqrt();
    let mut scored: Vec<(i64, i64, f64)> = docs
        .iter()
        .filter(|d| keep(d))
        .map(|d| {
            let dot: f64 = d.e.iter().zip(&q).map(|(a, b)| a * b).sum();
            let cos = dot / (d.e.iter().map(|x| x * x).sum::<f64>().sqrt() * qnorm);
            (d.id, d.i, ((1.0 + cos) / 2.0).max(0.0))
        })
        .collect();
    scored.sort_by(|a, b| b.2.total_cmp(&a.2).then(a.0.cmp(&b.0)));
    scored.into_iter().take(k).map(|(_, i, s)| (i, s.to_bits())).collect()
}

fn search(g: &Graph, seed: u64, k: usize, opts: &str, extra: BTreeMap<String, Value>) -> Vec<(i64, u64)> {
    let mut p = qp(seed);
    p.extend(extra);
    run_with(
        g,
        &format!("CALL engram.vector.search('v', {k}, $q, {opts}) YIELD node, score RETURN node.i AS i, score"),
        p,
    )
    .rows
    .iter()
    .map(|r| match (&r[0], &r[1]) {
        (Value::Int(i), Value::Float(s)) => (*i, s.to_bits()),
        other => panic!("{other:?}"),
    })
    .collect()
}

#[test]
fn any_of_answers_the_rows_passing_any_disjunct() {
    let g = graph();
    let docs = rows(&g);
    let cases: Vec<(&str, Keep)> = vec![
        (
            "{anyOf: [[['lang', '=', 'de'], ['year', '>=', 2020]], {lang: 'fr'}]}",
            Box::new(|r: &Row| (r.lang == "de" && r.year >= 2020) || r.lang == "fr"),
        ),
        (
            "{filter: [['year', '<', 2010]], anyOf: [{lang: 'en'}, {lang: 'es'}]}",
            Box::new(|r: &Row| r.year < 2010 && (r.lang == "en" || r.lang == "es")),
        ),
        (
            "{anyOf: [[['year', '=', 2003]], [['year', '=', 2017], ['lang', 'IN', ['de', 'en']]]]}",
            Box::new(|r: &Row| r.year == 2003 || (r.year == 2017 && (r.lang == "de" || r.lang == "en"))),
        ),
    ];
    for (opts, keep) in &cases {
        for s in 0..4u64 {
            assert_eq!(search(&g, s, 12, opts, BTreeMap::new()), by_hand(&docs, s, 12, keep), "{opts}, query {s}");
        }
    }
}

#[test]
fn ids_rank_exactly_the_nodes_given() {
    let g = graph();
    let docs = rows(&g);
    let other = run_with(&g, "MATCH (o:Other) RETURN id(o)", BTreeMap::new()).rows[0][0].clone();
    // Every seventh Doc, one twice, the Other node, and a null.
    let chosen: Vec<i64> = docs.iter().filter(|d| d.i % 7 == 0).map(|d| d.id).collect();
    let mut ids: Vec<Value> = chosen.iter().map(|id| Value::Int(*id)).collect();
    ids.push(Value::Int(chosen[0]));
    ids.push(other);
    ids.push(Value::Null);
    let p = BTreeMap::from([("ids".to_string(), Value::List(ids.into()))]);
    for s in 0..4u64 {
        let want = by_hand(&docs, s, 10, &|r| r.i % 7 == 0);
        assert_eq!(search(&g, s, 10, "{ids: $ids}", p.clone()), want, "query {s}");
    }
    // More asked for than given: every given node the index holds.
    assert_eq!(search(&g, 0, 500, "{ids: $ids}", p.clone()).len(), chosen.len());
    // With a filter too.
    let want = by_hand(&docs, 1, 8, &|r| r.i % 7 == 0 && r.lang == "de");
    assert_eq!(search(&g, 1, 8, "{ids: $ids, filter: {lang: 'de'}}", p.clone()), want);
    // The exact arm over a MATCHed candidate set, in one statement.
    let r = run_with(
        &g,
        "MATCH (d:Doc) WHERE d.year = 2005 WITH collect(d) AS candidates \
         CALL engram.vector.search('v', 5, $q, {ids: candidates}) YIELD node, score \
         RETURN node.i AS i, score",
        qp(2),
    );
    let got: Vec<(i64, u64)> = r
        .rows
        .iter()
        .map(|r| match (&r[0], &r[1]) {
            (Value::Int(i), Value::Float(s)) => (*i, s.to_bits()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(got, by_hand(&docs, 2, 5, &|r| r.year == 2005));
}

#[test]
fn on_the_ann_arm_a_restricted_search_still_fills_k_with_passing_rows() {
    let g = graph();
    let docs = rows(&g);
    // Low enough that the exact scan's allowance, which grows with the beam
    // a filtered search would run, stays below the ~100 passing rows.
    g.set_vector_exact_max(4);
    let keep = |r: &Row| (r.lang == "de" && r.year >= 2012) || r.year == 2001;
    let passing: Vec<i64> = docs.iter().filter(|r| keep(r)).map(|r| r.i).collect();
    assert!(passing.len() > 20, "a passing set past the crossover");
    let got = search(
        &g,
        3,
        15,
        "{anyOf: [[['lang', '=', 'de'], ['year', '>=', 2012]], {year: 2001}]}",
        BTreeMap::new(),
    );
    assert_eq!(got.len(), 15);
    assert!(got.iter().all(|(i, _)| passing.contains(i)));
    let exact = by_hand(&docs, 3, 15, &keep);
    let found = got.iter().filter(|h| exact.contains(h)).count();
    assert!(found >= 13, "recall@15 on the ANN arm: {found}");
}

#[test]
fn malformed_restrictions_are_refused_by_name() {
    let g = graph();
    for (opts, says) in [
        ("{anyOf: {lang: 'de'}}", "anyOf must be a list of filters"),
        ("{ids: 7}", "ids must be a list"),
        ("{ids: ['x']}", "ids are node ids or nodes"),
        ("{anyOf: [{title: 'x'}]}", "not an additional property"),
        ("{nearest: true}", "not a vector search option (filter, anyOf, ids, space, ownWrites, exact, efSearch)"),
    ] {
        let e = refused(&g, &format!("CALL engram.vector.search('v', 3, $q, {opts}) YIELD node RETURN node"));
        assert!(e.contains(says), "{opts}: {e}");
    }
}
