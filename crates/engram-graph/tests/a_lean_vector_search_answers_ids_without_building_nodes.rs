#![allow(non_snake_case)]
//! The lean vector search (the remediation plan's D3 "lean results"):
//! `CALL engram.vector.search(…) YIELD id, elementId, score` — no `node` —
//! answers ids and scores without building a node per hit.
//!
//! A node carries every property, the embedding included as a list of
//! numbers, and the node form builds one per candidate just to read that one
//! property for the exact rescore. The lean form reads the vector (and any
//! filter values) from the committed record instead. What it is held to:
//!
//! * the same ids, element ids and scores as the node form, in the same
//!   order, with and without a filter, and inside a transaction with writes;
//! * it is taken exactly when `node` is not yielded;
//! * `id` is also yielded beside `node`.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const LEAN: &str = "graph.vector lean searches";

fn run_with(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> (QueryResult, u64) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, t) = engram_observe::with_trace(|| run_stmt(g, &stmt, params));
    let r = r.unwrap_or_else(|e| panic!("run `{src}`: {e}"));
    (r, t.counters().get(LEAN).copied().unwrap_or(0))
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn vector(seed: u64, dim: usize) -> Value {
    Value::List(
        (0..dim)
            .map(|j| {
                let x = splitmix(seed.wrapping_mul(1_000_003).wrapping_add(j as u64));
                Value::Float(((x >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0)
            })
            .collect::<Vec<_>>()
            .into(),
    )
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run_with(
        &g,
        "CREATE VECTOR INDEX v FOR (d:Doc) ON d.e WITH [d.lang]",
        BTreeMap::new(),
    );
    for i in 0..300u64 {
        let p = BTreeMap::from([("e".to_string(), vector(i, 64))]);
        let lang = ["en", "de", "fr"][(i % 3) as usize];
        run_with(
            &g,
            &format!("CREATE (:Doc {{i: {i}, lang: '{lang}', body: '{}', e: $e}})", "x".repeat(200)),
            p,
        );
    }
    g
}

fn q(seed: u64) -> BTreeMap<String, Value> {
    BTreeMap::from([("q".to_string(), vector(seed, 64))])
}

#[test]
fn the_lean_form_answers_what_the_node_form_answers() {
    let g = graph();
    for (opts, label) in [("", "unfiltered"), (", {filter: {lang: 'de'}}", "filtered")] {
        for s in 0..5u64 {
            let (full, fired) = run_with(
                &g,
                &format!(
                    "CALL engram.vector.search('v', 10, $q{opts}) YIELD node, elementId, score \
                     RETURN id(node) AS id, elementId, score"
                ),
                q(9_000 + s),
            );
            assert_eq!(fired, 0, "the node form is not the lean one");
            let (lean, fired) = run_with(
                &g,
                &format!(
                    "CALL engram.vector.search('v', 10, $q{opts}) YIELD id, elementId, score \
                     RETURN id, elementId, score"
                ),
                q(9_000 + s),
            );
            assert_eq!(fired, 1, "{label}: the lean form ran");
            assert_eq!(lean.rows, full.rows, "{label}, query {s}");
            assert_eq!(lean.rows.len(), 10);
        }
    }
    // `id` beside `node`: the node's own id.
    let (both, fired) = run_with(
        &g,
        "CALL engram.vector.search('v', 3, $q) YIELD node, id RETURN id(node) = id AS same",
        q(1),
    );
    assert_eq!(fired, 0);
    assert!(both.rows.iter().all(|r| r[0] == Value::Bool(true)));
}

#[test]
fn inside_a_transaction_with_writes_both_forms_score_the_committed_rows() {
    let g = graph();
    let txn = g.open_txn();
    let (txn, (full, lean)) = g.with_txn(txn, || {
        // A buffered write the index does not see, as Neo4j's does not, and a
        // delete neither form may answer.
        run_with(&g, "MATCH (d:Doc {i: 7}) SET d.e = $q", q(4));
        let (top, _) = run_with(
            &g,
            "CALL engram.vector.search('v', 1, $q) YIELD id RETURN id",
            q(4),
        );
        run_with(
            &g,
            "MATCH (d) WHERE id(d) = $id DETACH DELETE d",
            BTreeMap::from([("id".to_string(), top.rows[0][0].clone())]),
        );
        let (full, _) = run_with(
            &g,
            "CALL engram.vector.search('v', 10, $q) YIELD node, score RETURN id(node) AS id, score",
            q(4),
        );
        let (lean, fired) = run_with(
            &g,
            "CALL engram.vector.search('v', 10, $q) YIELD id, score RETURN id, score",
            q(4),
        );
        assert_eq!(fired, 1);
        (full, lean)
    });
    drop(txn);
    assert_eq!(lean.rows, full.rows);
    assert_eq!(lean.rows.len(), 10);
}
