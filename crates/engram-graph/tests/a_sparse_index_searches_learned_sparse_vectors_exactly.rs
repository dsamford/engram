#![allow(non_snake_case)]
//! Learned sparse retrieval (the remediation plan's D8): a SPARSE value —
//! term ids with weights, as BGE-M3's lexical weights or SPLADE emit them —
//! and `CREATE SPARSE INDEX`, an inverted index searched exactly by dot
//! product.
//!
//! What the engine is held to:
//!
//! * the value: built from a `{term: weight}` map or two lists, zero weights
//!   dropped, a repeated term refused; stored at 8 bytes a term and read back
//!   equal;
//! * the search answers exactly what scoring every document by hand answers,
//!   score bits included — on a fresh index and after catch-up;
//! * catch-up, not rebuild: writes, label changes and deletes reach the index
//!   as pending changes over its base;
//! * `{idf: true}` weighs each query term by its IDF over the LIVE documents;
//! * `SPARSE` is a soft keyword: `sparse` is still a name.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{SparseValue, Value, parse_any};
use engram_graph::{Graph, QueryResult, encode_prop, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn refused(g: &Graph, src: &str) -> String {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).expect_err("refused").to_string()
}

fn none() -> BTreeMap<String, Value> {
    BTreeMap::new()
}

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

#[test]
fn the_value_is_built_checked_stored_and_read_back() {
    let g = graph();
    let r = run(
        &g,
        "RETURN engram.sparse({`7`: 0.5, `3`: 1.25, `9`: 0.0}) AS a, \
                engram.sparse([3, 7], [1.25, 0.5]) AS b",
        none(),
    );
    assert_eq!(r.rows[0][0], r.rows[0][1], "the two spellings are one value");
    let Value::Sparse(s) = &r.rows[0][0] else { panic!("{:?}", r.rows[0][0]) };
    assert_eq!((s.terms.clone(), s.weights.clone()), (vec![3, 7], vec![1.25, 0.5]), "sorted, zero dropped");
    // Stored at 8 bytes a term, and read back equal.
    assert_eq!(encode_prop(&r.rows[0][0]).expect("encodes").len(), 1 + 4 + 4 + 2 * 8);
    run(&g, "CREATE (:D {s: engram.sparse({`3`: 1.25, `7`: 0.5})})", none());
    assert_eq!(run(&g, "MATCH (d:D) RETURN d.s", none()).rows[0][0], r.rows[0][0]);
    let r = run(
        &g,
        "MATCH (d:D) RETURN engram.sparse.dot(d.s, {`7`: 2, `8`: 1}), toString(d.s), \
                            engram.sparse.toMap(d.s)",
        none(),
    );
    assert_eq!(r.rows[0][0], Value::Float(1.0));
    assert_eq!(r.rows[0][1], Value::Str("engram.sparse(2 terms)".into()));
    assert_eq!(
        r.rows[0][2],
        Value::Map(BTreeMap::from([
            ("3".to_string(), Value::Float(1.25)),
            ("7".to_string(), Value::Float(0.5)),
        ]))
    );
    for (src, says) in [
        ("RETURN engram.sparse([1, 1], [0.5, 0.5])", "given twice"),
        ("RETURN engram.sparse({x: 1.0})", "not a term id"),
        ("RETURN engram.sparse([1], [0.5, 0.5])", "1 term ids and 2 weights"),
        ("RETURN engram.sparse.dot('x', {`1`: 1})", "SPARSE or a {term: weight} map"),
    ] {
        let e = refused(&g, src);
        assert!(e.contains(says), "{src}: {e}");
    }
    // A soft keyword: still a name.
    assert_eq!(run(&g, "WITH 1 AS sparse RETURN sparse", none()).rows[0][0], Value::Int(1));
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// A seeded learned-sparse vector: 5–30 terms of a 300-term vocabulary.
fn doc(seed: u64) -> SparseValue {
    let n = 5 + splitmix(seed) % 26;
    let mut pairs = BTreeMap::new();
    for i in 0..n {
        let r = splitmix(seed.wrapping_mul(1_000_003).wrapping_add(i));
        let term = (r % 300) as u32;
        let w = ((r >> 32) % 1000) as f64 / 400.0 + 0.01;
        pairs.insert(term, w);
    }
    SparseValue::from_pairs(pairs.into_iter().collect()).expect("valid")
}

fn load(g: &Graph, n: u64, seed: u64) {
    run(g, "CREATE SPARSE INDEX lex FOR (d:Doc) ON (d.s)", none());
    for i in 0..n {
        let mut p = BTreeMap::new();
        p.insert("i".to_string(), Value::Int(i as i64));
        p.insert("s".to_string(), Value::Sparse(Arc::new(doc(seed + i))));
        g.create_node(&["Doc".to_string()], &p).expect("node");
    }
}

/// `(i, score bits)` of the index's answer.
fn search(g: &Graph, q: &SparseValue, k: usize, idf: bool) -> Vec<(i64, u64)> {
    g.sparse_search("lex", q, k, idf)
        .expect("search")
        .into_iter()
        .map(|(n, s)| match n {
            Value::Node { props, .. } => match props.get("i") {
                Some(Value::Int(i)) => (*i, s.to_bits()),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        })
        .collect()
}

/// The same answer by hand: every live Doc sharing a term, scored in term
/// order, ranked by score then node id.
fn by_hand(g: &Graph, q: &SparseValue, k: usize, idf: bool) -> Vec<(i64, u64)> {
    let r = run(g, "MATCH (d:Doc) WHERE d.s IS NOT NULL RETURN id(d), d.i, d.s", none());
    let docs: Vec<(i64, i64, SparseValue)> = r
        .rows
        .iter()
        .filter_map(|row| match (&row[0], &row[1], &row[2]) {
            (Value::Int(id), Value::Int(i), Value::Sparse(s)) => Some((*id, *i, (**s).clone())),
            _ => None,
        })
        .collect();
    let n = docs.len() as f64;
    let weights: Vec<(u32, f64)> = q
        .terms
        .iter()
        .zip(&q.weights)
        .map(|(t, w)| {
            let w = f64::from(*w);
            if idf {
                let df = docs.iter().filter(|d| d.2.terms.binary_search(t).is_ok()).count() as f64;
                (*t, w * (1.0 + (n - df + 0.5) / (df + 0.5)).ln())
            } else {
                (*t, w)
            }
        })
        .collect();
    let mut scored: Vec<(i64, i64, f64)> = docs
        .iter()
        .filter_map(|(id, i, d)| {
            let mut s = 0.0;
            let mut hit = false;
            for (t, qw) in &weights {
                if let Ok(j) = d.terms.binary_search(t) {
                    s += qw * f64::from(d.weights[j]);
                    hit = true;
                }
            }
            hit.then_some((*id, *i, s))
        })
        .collect();
    scored.sort_by(|a, b| b.2.total_cmp(&a.2).then(a.0.cmp(&b.0)));
    scored.into_iter().take(k).map(|(_, i, s)| (i, s.to_bits())).collect()
}

#[test]
fn the_search_answers_exactly_what_scoring_by_hand_answers() {
    let g = graph();
    load(&g, 300, 1);
    for s in 0..15u64 {
        let q = doc(90_000 + s);
        for idf in [false, true] {
            assert_eq!(search(&g, &q, 10, idf), by_hand(&g, &q, 10, idf), "query {s}, idf {idf}");
        }
    }
    // Through Cypher, with the map form of the query.
    let r = run(
        &g,
        "CALL engram.sparse.search('lex', {`1`: 1.0, `2`: 0.5}, 3) YIELD node, score RETURN node.i, score",
        none(),
    );
    let q = SparseValue::from_pairs(vec![(1, 1.0), (2, 0.5)]).expect("q");
    let want = by_hand(&g, &q, 3, false);
    assert_eq!(r.rows.len(), want.len());
    for (row, (i, bits)) in r.rows.iter().zip(want) {
        assert_eq!(row[0], Value::Int(i));
        assert_eq!(row[1], Value::Float(f64::from_bits(bits)));
    }
}

#[test]
fn writes_reach_the_index_as_catch_up_not_a_rebuild() {
    let g = graph();
    load(&g, 200, 7);
    let q = doc(55_555);
    let _ = search(&g, &q, 10, false);
    assert_eq!(g.sparse_index_stats("lex"), Some((200, 0)));
    // Rewrite some, delete some, take the label off one, add new ones, and
    // give one a value that is not SPARSE (it leaves the index).
    for i in 0..20 {
        let p = BTreeMap::from([("s".to_string(), Value::Sparse(Arc::new(doc(10_000 + i))))]);
        run(&g, &format!("MATCH (d:Doc {{i: {i}}}) SET d.s = $s"), p);
    }
    run(&g, "MATCH (d:Doc) WHERE d.i >= 20 AND d.i < 25 DETACH DELETE d", none());
    run(&g, "MATCH (d:Doc {i: 25}) REMOVE d:Doc", none());
    run(&g, "MATCH (d:Doc {i: 26}) SET d.s = 'not sparse'", none());
    for i in 200..210 {
        let p = BTreeMap::from([("s".to_string(), Value::Sparse(Arc::new(doc(7 + i))))]);
        run(&g, &format!("CREATE (:Doc {{i: {i}, s: $s}})"), p);
    }
    for idf in [false, true] {
        assert_eq!(search(&g, &q, 15, idf), by_hand(&g, &q, 15, idf), "idf {idf}");
    }
    let (live, pending) = g.sparse_index_stats("lex").expect("stats");
    assert_eq!(live, 200 - 5 - 1 - 1 + 10);
    assert!(pending > 0, "caught up over the base, not rebuilt");
}

#[test]
fn the_index_is_listed_dropped_and_refused_by_name() {
    let g = graph();
    load(&g, 5, 3);
    let r = run(&g, "SHOW INDEXES YIELD name, type, labelsOrTypes, properties RETURN *", none());
    assert!(
        r.rows.iter().any(|row| row.contains(&Value::Str("SPARSE".into()))),
        "{:?}",
        r.rows
    );
    run(&g, "CREATE INDEX plain FOR (d:Doc) ON (d.i)", none());
    let e = refused(&g, "CALL engram.sparse.search('plain', {`1`: 1.0}, 3) YIELD node RETURN node");
    assert!(e.contains("not a sparse index"), "{e}");
    let e = refused(&g, "CALL engram.sparse.search('lex', {`1`: 1.0}, 3, {bm25: true}) YIELD node RETURN node");
    assert!(e.contains("not an option"), "{e}");
    run(&g, "DROP INDEX lex", none());
    let e = refused(&g, "CALL engram.sparse.search('lex', {`1`: 1.0}, 3) YIELD node RETURN node");
    assert!(e.contains("not a sparse index"), "{e}");
}
