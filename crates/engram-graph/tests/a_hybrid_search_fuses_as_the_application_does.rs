#![allow(non_snake_case)]
//! Hybrid search (the remediation plan's D9): vector and fulltext rankings of
//! one query, fused by reciprocal rank in one procedure — held to reproduce
//! the application's fusion (`persistence/retrieval/seed.ts`) exactly:
//!
//! * `rrfFuse`: `Σ weight / (60 + rank)`, 1-based ranks, contributions summed
//!   in source order, a weight that is absent or not positive counting as 1,
//!   and a STABLE sort — ties keep first-seen order, not id order;
//! * `mergeByScore`: several indexes of one space merged best-score first,
//!   the better of two scores kept, ties in first-seen order;
//! * `toCandidates` / `seedOverlap`: max-normalised score and overlap;
//! * through Cypher: the procedure answers as fusing the two searches by hand
//!   does, a limit keeps the normalisation of the whole result, and merging
//!   two embedding spaces by score is refused.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::hybrid::{RankedList, merge_by_score, normalised, overlap, rrf_fuse};
use engram_graph::{FulltextWindow, Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn list(source: &str, weight: Option<f64>, ids: &[u64]) -> RankedList {
    RankedList {
        source: source.into(),
        weight,
        ids: ids.to_vec(),
    }
}

#[test]
fn rrf_is_the_sum_of_weight_over_k_plus_rank_in_source_order() {
    let fused = rrf_fuse(
        &[list("dense", None, &[1, 2, 3]), list("lexical", None, &[3, 1])],
        60.0,
    );
    let ids: Vec<u64> = fused.iter().map(|f| f.id).collect();
    assert_eq!(ids, vec![1, 3, 2]);
    // The same additions, in the same order, as the application makes them.
    assert_eq!(fused[0].rrf.to_bits(), (1.0 / 61.0 + 1.0 / 62.0f64).to_bits());
    assert_eq!(fused[1].rrf.to_bits(), (1.0 / 63.0 + 1.0 / 61.0f64).to_bits());
    assert_eq!(fused[2].rrf.to_bits(), (1.0 / 62.0f64).to_bits());
    assert_eq!(fused[0].sources, ["dense", "lexical"]);
    assert_eq!(fused[1].sources, ["dense", "lexical"]);
    assert_eq!(fused[0].ranks, BTreeMap::from([("dense".into(), 1), ("lexical".into(), 2)]));
    assert_eq!(overlap(&fused).to_bits(), (2.0 / 3.0f64).to_bits());
    let norm = normalised(&fused);
    assert_eq!(norm[0], 1.0);
    assert_eq!(norm[2].to_bits(), ((1.0 / 62.0) / (1.0 / 61.0 + 1.0 / 62.0f64)).to_bits());
}

#[test]
fn ties_keep_first_seen_order_and_a_bad_weight_counts_as_one() {
    // Both at 1/61: the stable sort keeps the order they were first seen in.
    let a = rrf_fuse(&[list("a", None, &[5]), list("b", None, &[6])], 60.0);
    assert_eq!(a.iter().map(|f| f.id).collect::<Vec<_>>(), [5, 6]);
    let b = rrf_fuse(&[list("b", None, &[6]), list("a", None, &[5])], 60.0);
    assert_eq!(b.iter().map(|f| f.id).collect::<Vec<_>>(), [6, 5], "not id order");
    // A weight of 0 or less is 1, not a source that silently vanishes.
    for w in [Some(0.0), Some(-2.0), None, Some(1.0)] {
        let f = rrf_fuse(&[list("x", w, &[9])], 60.0);
        assert_eq!(f[0].rrf.to_bits(), (1.0 / 61.0f64).to_bits(), "{w:?}");
    }
    let weighted = rrf_fuse(&[list("x", Some(2.0), &[9]), list("y", None, &[8])], 60.0);
    assert_eq!(weighted[0].id, 9);
    assert_eq!(weighted[0].rrf.to_bits(), (2.0 / 61.0f64).to_bits());
    assert!(rrf_fuse(&[], 60.0).is_empty());
    assert_eq!(overlap(&[]), 0.0);
}

#[test]
fn merge_by_score_keeps_the_better_score_and_first_seen_ties() {
    let merged = merge_by_score(&[
        vec![(1, 0.9), (2, 0.5), (3, 0.7)],
        vec![(2, 0.95), (4, 0.7), (1, 0.1)],
    ]);
    // 2 took its better 0.95; 3 and 4 tie at 0.7 and keep first-seen order.
    assert_eq!(merged, vec![2, 1, 3, 4]);
}

// ── Through Cypher ─────────────────────────────────────────────────────────

fn run(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(
        &g,
        "CREATE VECTOR INDEX dense_a FOR (d:Doc) ON d.e OPTIONS {indexConfig: {`engram.space`: 's@1'}}",
        BTreeMap::new(),
    );
    run(
        &g,
        "CREATE VECTOR INDEX dense_b FOR (d:Note) ON d.e OPTIONS {indexConfig: {`engram.space`: 's@1'}}",
        BTreeMap::new(),
    );
    run(
        &g,
        "CREATE VECTOR INDEX other_space FOR (d:Doc) ON d.f OPTIONS {indexConfig: {`engram.space`: 't@1'}}",
        BTreeMap::new(),
    );
    run(&g, "CREATE FULLTEXT INDEX text FOR (d:Doc|Note) ON EACH [d.body]", BTreeMap::new());
    let words = ["graph", "vector", "search", "tenant", "index"];
    for i in 0..30u64 {
        let label = if i % 3 == 0 { "Note" } else { "Doc" };
        let x = (i as f64 * 0.37).sin();
        let y = (i as f64 * 0.37).cos();
        run(
            &g,
            &format!(
                "CREATE (:{label} {{i: {i}, e: [{x}, {y}, 0.5], f: [{y}, {x}], body: '{} {}'}})",
                words[(i % 5) as usize],
                words[((i / 5) % 5) as usize]
            ),
            BTreeMap::new(),
        );
    }
    g
}

fn i_of(v: &Value) -> i64 {
    match v {
        Value::Node { props, .. } => match props.get("i") {
            Some(Value::Int(i)) => *i,
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

fn node_id(v: &Value) -> u64 {
    match v {
        Value::Node { id, .. } => *id,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_procedure_answers_as_fusing_the_two_searches_by_hand() {
    let g = corpus();
    let q = [0.2, 0.9, 0.5];
    let mut p = BTreeMap::new();
    p.insert("q".to_string(), Value::List(q.iter().map(|x| Value::Float(*x)).collect::<Vec<_>>().into()));
    let r = run(
        &g,
        "CALL engram.search.hybrid({sources: [
            {name: 'dense', vector: [{index: 'dense_a', query: $q, k: 8}, {index: 'dense_b', query: $q, k: 8}]},
            {name: 'lexical', weight: 0.5, fulltext: {index: 'text', query: 'graph search', k: 8}}
         ], limit: 5})
         YIELD node, score, rrf, sources, ranks, overlap
         RETURN node, score, rrf, sources, ranks, overlap",
        p,
    );
    // By hand: the two dense indexes merged by score, then fused with lexical.
    let a = g.vector_search("dense_a", 8, &q, &[]).expect("a").0;
    let b = g.vector_search("dense_b", 8, &q, &[]).expect("b").0;
    let dense = merge_by_score(&[
        a.iter().map(|(n, s)| (node_id(n), *s)).collect(),
        b.iter().map(|(n, s)| (node_id(n), *s)).collect(),
    ]);
    let lexical: Vec<u64> = g
        .fulltext_query("text", "graph search", FulltextWindow { limit: Some(8), ..FulltextWindow::default() })
        .expect("text")
        .iter()
        .map(|(n, _)| node_id(n))
        .collect();
    let want = rrf_fuse(
        &[list("dense", None, &dense), list("lexical", Some(0.5), &lexical)],
        60.0,
    );
    let norm = normalised(&want);
    assert_eq!(r.rows.len(), 5, "the limit");
    for (row, (w, s)) in r.rows.iter().zip(want.iter().zip(&norm)) {
        assert_eq!(node_id(&row[0]), w.id);
        assert_eq!(row[1], Value::Float(*s), "normalised over the WHOLE result, not the page");
        assert_eq!(row[2], Value::Float(w.rrf));
        assert_eq!(
            row[3],
            Value::List(w.sources.iter().cloned().map(Value::Str).collect::<Vec<_>>().into())
        );
        assert_eq!(row[5], Value::Float(overlap(&want)));
    }
    assert!(r.rows.iter().all(|row| i_of(&row[0]) >= 0));
}

#[test]
fn merging_two_embedding_spaces_by_score_is_refused() {
    let g = corpus();
    let stmt = parse_any(
        "CALL engram.search.hybrid({sources: [
            {name: 'dense', vector: [{index: 'dense_a', query: [0.1, 0.2, 0.3], k: 5},
                                     {index: 'other_space', query: [0.1, 0.2], k: 5}]}
         ]}) YIELD node RETURN node",
    )
    .expect("parses");
    let e = run_stmt(&g, &stmt, BTreeMap::new()).expect_err("refused").to_string();
    assert!(e.contains("different embedding spaces"), "{e}");
    for (spec, says) in [
        ("{sources: [{name: 'x'}]}", "exactly one of `vector` or `fulltext`"),
        ("{sources: [{vector: {index: 'dense_a', query: [1.0, 0.0, 0.0], k: 3}}]}", "has a `name`"),
        ("{sorces: []}", "not a spec key"),
        ("{sources: [], rrfK: 0}", "rrfK must be positive"),
    ] {
        let stmt = parse_any(&format!("CALL engram.search.hybrid({spec}) YIELD node RETURN node")).expect("parses");
        let e = run_stmt(&g, &stmt, BTreeMap::new()).expect_err("refused").to_string();
        assert!(e.contains(says), "{spec}: {e}");
    }
}
