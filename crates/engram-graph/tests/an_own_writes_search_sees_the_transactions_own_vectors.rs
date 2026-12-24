#![allow(non_snake_case)]
//! The own-writes overlay (the remediation plan's A3):
//! `engram.vector.search(…, {ownWrites: true})` inside a transaction answers
//! over the transaction's OWN view — its new nodes, its new vectors and filter
//! values, its deletes and label removals — where the default answers over the
//! committed index, as Neo4j's index search does.
//!
//! What it is held to, against scoring every node by hand in the
//! transaction's view with the index's own formula (so the bits compare):
//!
//! * a new node near the query is found; a node whose vector moved away, a
//!   deleted node and an unlabelled node are not;
//! * a filter reads the transaction's filter values;
//! * the default in the same transaction still answers the committed ranking;
//! * outside a transaction, and in one that has written nothing, the option
//!   changes nothing.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DIM: usize = 16;

fn run_with(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn run(g: &Graph, src: &str) -> QueryResult {
    run_with(g, src, BTreeMap::new())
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

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE VECTOR INDEX v FOR (d:Doc) ON d.e WITH [d.lang]");
    for i in 0..200u64 {
        let lang = ["en", "de"][(i % 2) as usize];
        run_with(
            &g,
            &format!("CREATE (:Doc {{i: {i}, lang: '{lang}', e: $e}})"),
            BTreeMap::from([("e".to_string(), list(&coords(i)))]),
        );
    }
    g
}

/// `(i, score bits)` of a search, via the procedure.
fn search(g: &Graph, q: &[f64], k: usize, opts: &str) -> Vec<(i64, u64)> {
    run_with(
        g,
        &format!(
            "CALL engram.vector.search('v', {k}, $q{opts}) YIELD node, score RETURN node.i AS i, score"
        ),
        BTreeMap::from([("q".to_string(), list(q))]),
    )
    .rows
    .iter()
    .map(|r| match (&r[0], &r[1]) {
        (Value::Int(i), Value::Float(s)) => (*i, s.to_bits()),
        other => panic!("{other:?}"),
    })
    .collect()
}

/// The same by hand over what THIS view sees: every `:Doc` with a vector of
/// the index's dimension (and passing `lang`, when given), scored with the
/// index's cosine formula, ranked by score then node id.
fn by_hand(g: &Graph, q: &[f64], k: usize, lang: Option<&str>) -> Vec<(i64, u64)> {
    let qnorm = q.iter().map(|x| x * x).sum::<f64>().sqrt();
    let rows = run(g, "MATCH (d:Doc) RETURN id(d), d.i, d.e, d.lang").rows;
    let mut scored: Vec<(i64, i64, f64)> = rows
        .iter()
        .filter_map(|r| {
            let (Value::Int(id), Value::Int(i), Value::List(e)) = (&r[0], &r[1], &r[2]) else {
                return None;
            };
            if lang.is_some_and(|l| r[3] != Value::Str(l.into())) {
                return None;
            }
            let v: Vec<f64> = e
                .iter()
                .map(|x| match x {
                    Value::Float(f) => *f,
                    other => panic!("{other:?}"),
                })
                .collect();
            if v.len() != DIM {
                return None;
            }
            let dot: f64 = v.iter().zip(q).map(|(a, b)| a * b).sum();
            let cos = dot / (v.iter().map(|x| x * x).sum::<f64>().sqrt() * qnorm);
            Some((*id, *i, ((1.0 + cos) / 2.0).max(0.0)))
        })
        .collect();
    scored.sort_by(|a, b| b.2.total_cmp(&a.2).then(a.0.cmp(&b.0)));
    scored.into_iter().take(k).map(|(_, i, s)| (i, s.to_bits())).collect()
}

#[test]
fn a_transactions_own_writes_are_searched_when_asked_for() {
    let g = graph();
    let q = coords(777);
    let committed = search(&g, &q, 10, "");
    assert_eq!(committed, by_hand(&g, &q, 10, None));
    // Outside a transaction the option changes nothing.
    assert_eq!(search(&g, &q, 10, ", {ownWrites: true}"), committed);
    let top: Vec<i64> = committed.iter().map(|h| h.0).take(3).collect();
    let committed11 = search(&g, &q, 11, "");
    let near: Vec<f64> = q.iter().map(|x| x * 1.001).collect();
    let away: Vec<f64> = q.iter().map(|x| -x).collect();
    let txn = g.open_txn();
    let (txn, ()) = g.with_txn(txn, || {
        // Written nothing yet: the same answer either way.
        assert_eq!(search(&g, &q, 10, ", {ownWrites: true}"), committed);
        run_with(
            &g,
            "CREATE (:Doc {i: 1000, lang: 'en', e: $e})",
            BTreeMap::from([("e".to_string(), list(&near))]),
        );
        run_with(
            &g,
            &format!("MATCH (d:Doc {{i: {}}}) SET d.e = $e", top[0]),
            BTreeMap::from([("e".to_string(), list(&away))]),
        );
        run(&g, &format!("MATCH (d:Doc {{i: {}}}) DETACH DELETE d", top[1]));
        run(&g, &format!("MATCH (d:Doc {{i: {}}}) REMOVE d:Doc", top[2]));
        run(&g, "MATCH (d:Doc) WHERE d.i >= 100 AND d.i < 110 SET d.lang = 'fr'");

        let own = search(&g, &q, 10, ", {ownWrites: true}");
        assert_eq!(own, by_hand(&g, &q, 10, None), "the transaction's view, exactly");
        assert_eq!(own[0].0, 1000, "the new near node leads");
        for gone in &top {
            assert!(!own.iter().any(|h| h.0 == *gone), "{gone} moved, deleted or unlabelled");
        }
        // The default still answers the committed ranking: committed vectors
        // and labels, less the node this transaction deleted (a deleted node
        // is no hit in any view).
        let expected: Vec<(i64, u64)> =
            committed11.iter().copied().filter(|h| h.0 != top[1]).take(10).collect();
        assert_eq!(search(&g, &q, 10, ""), expected);
        // A filter reads the transaction's values.
        for lang in ["en", "de", "fr"] {
            assert_eq!(
                search(&g, &q, 8, &format!(", {{ownWrites: true, filter: {{lang: '{lang}'}}}}")),
                by_hand(&g, &q, 8, Some(lang)),
                "lang {lang}"
            );
        }
    });
    drop(txn);
    // Rolled back: the committed ranking.
    assert_eq!(search(&g, &q, 10, ""), committed);
    let stmt = parse_any("CALL engram.vector.search('v', 1, [1.0], {ownWrites: 'yes'}) YIELD node RETURN node")
        .expect("parses");
    let e = run_stmt(&g, &stmt, BTreeMap::new()).expect_err("refused").to_string();
    assert!(e.contains("ownWrites must be a boolean"), "{e}");
}
