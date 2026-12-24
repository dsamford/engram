#![allow(non_snake_case)]
//! `vector.quantization.enabled`, APPLIED (the remediation plan's D3): an
//! index that declares it holds `int8` codes with one scale per vector — the
//! X2 scheme — in its HNSW and its exact arm, instead of `f32`. It was stored
//! and reported but not applied.
//!
//! What the engine is held to:
//!
//! * the vectors take about a quarter of the bytes;
//! * scores are unchanged — every candidate is rescored exactly from the
//!   stored property, so a quantized index and an unquantized one over the
//!   same data give the same top k with the same score bits on the exact arm;
//! * the HNSW over codes keeps recall@10 at 0.95 or better;
//! * writing the same embedding again is still not a change (compared in
//!   code space, not against the decoded vector), and a fold keeps the codes;
//! * a euclidean index quantizes too;
//! * the codes themselves: decoding and re-encoding is the identity, and a
//!   code-space dot product stays within the rounding the scale allows.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::hnsw::Vectors;
use engram_graph::{Graph, QueryResult, VectorArm, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run(g: &Graph, src: &str) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn seeded_vec(seed: u64, dim: usize) -> Vec<f64> {
    (0..dim)
        .map(|i| {
            let r = splitmix(seed.wrapping_mul(31).wrapping_add(i as u64));
            ((r >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0
        })
        .collect()
}

fn list(v: &[f64]) -> Value {
    Value::List(v.iter().copied().map(Value::Float).collect::<Vec<_>>().into())
}

/// Two indexes over the same rows — `plain` and `int8` — on properties
/// `e` and `q` holding the same vectors.
fn twin(n: u64, dim: usize, similarity: &str) -> Graph {
    let g = graph();
    run(
        &g,
        &format!(
            "CREATE VECTOR INDEX plain FOR (d:Doc) ON d.e \
             OPTIONS {{indexConfig: {{`vector.similarity_function`: '{similarity}'}}}}"
        ),
    );
    run(
        &g,
        &format!(
            "CREATE VECTOR INDEX int8 FOR (d:Doc) ON d.q \
             OPTIONS {{indexConfig: {{`vector.similarity_function`: '{similarity}', \
                                      `vector.quantization.enabled`: true}}}}"
        ),
    );
    for i in 0..n {
        let v = list(&seeded_vec(i, dim));
        let mut p = BTreeMap::new();
        p.insert("i".to_string(), Value::Int(i as i64));
        p.insert("e".to_string(), v.clone());
        p.insert("q".to_string(), v);
        g.create_node(&["Doc".to_string()], &p).expect("node");
    }
    g
}

/// `(i, score bits)` of each hit.
fn hits(g: &Graph, index: &str, k: usize, q: &[f64]) -> (Vec<(i64, u64)>, VectorArm) {
    let (hits, plan) = g.vector_query(index, k, q).expect("query");
    let out = hits
        .iter()
        .map(|(n, s)| match n {
            Value::Node { props, .. } => match props.get("i") {
                Some(Value::Int(i)) => (*i, s.to_bits()),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        })
        .collect();
    (out, plan.arm)
}

#[test]
fn a_quantized_index_holds_a_quarter_of_the_vector_bytes() {
    let dim = 256;
    let g = twin(300, dim, "cosine");
    let q = seeded_vec(9_000, dim);
    let _ = hits(&g, "plain", 5, &q);
    let _ = hits(&g, "int8", 5, &q);
    let (plain, int8) = (g.vector_index_stats("plain"), g.vector_index_stats("int8"));
    assert!(!plain[0].quantized && int8[0].quantized, "{plain:?} {int8:?}");
    // Same ids either way; the vectors are 4·dim bytes against dim + 4.
    let ids = 300 * 8;
    let (pv, iv) = (plain[0].bytes - ids, int8[0].bytes - ids);
    assert_eq!(pv, 300 * dim * 4);
    assert_eq!(iv, 300 * (dim + 4));
}

#[test]
fn the_exact_arm_answers_exactly_as_the_unquantized_index() {
    for similarity in ["cosine", "euclidean"] {
        let dim = 64;
        let g = twin(500, dim, similarity);
        for s in 0..20 {
            let q = seeded_vec(20_000 + s, dim);
            let (plain, arm_p) = hits(&g, "plain", 10, &q);
            let (int8, arm_q) = hits(&g, "int8", 10, &q);
            assert_eq!((arm_p, arm_q), (VectorArm::Exact, VectorArm::Exact));
            assert_eq!(int8, plain, "{similarity} query {s}: same rows, same score bits");
        }
    }
}

#[test]
fn the_hnsw_over_codes_keeps_recall_at_ten_above_095() {
    let dim = 32;
    let n = 3_000;
    let g = twin(n, dim, "cosine");
    g.set_vector_exact_max(64);
    let mut found = 0usize;
    let mut wanted = 0usize;
    for s in 0..30 {
        let q = seeded_vec(40_000 + s, dim);
        // Ground truth: brute force over every row, by cosine.
        let qn = q.iter().map(|x| x * x).sum::<f64>().sqrt();
        let mut all: Vec<(f64, i64)> = (0..n)
            .map(|i| {
                let v = seeded_vec(i, dim);
                let dot: f64 = v.iter().zip(&q).map(|(a, b)| a * b).sum();
                (dot / (v.iter().map(|x| x * x).sum::<f64>().sqrt() * qn), i as i64)
            })
            .collect();
        all.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        let truth: Vec<i64> = all.iter().take(10).map(|e| e.1).collect();
        let (got, arm) = hits(&g, "int8", 10, &q);
        assert!(matches!(arm, VectorArm::Ann { .. }), "{arm:?}");
        found += got.iter().filter(|(i, _)| truth.contains(i)).count();
        wanted += truth.len();
    }
    let recall = found as f64 / wanted as f64;
    assert!(recall >= 0.95, "recall@10 over int8 codes: {recall}");
    assert!(g.vector_index_stats("int8")[0].has_ann);
}

#[test]
fn the_same_embedding_written_again_is_not_a_change_and_a_fold_keeps_the_codes() {
    let dim = 16;
    let g = twin(100, dim, "cosine");
    let q = seeded_vec(5, dim);
    let before = hits(&g, "int8", 5, &q).0;
    // Rewrite every vector with itself: in code space nothing changed.
    run(&g, "MATCH (d:Doc) SET d.q = d.q");
    let _ = hits(&g, "int8", 5, &q);
    assert_eq!(g.vector_index_stats("int8")[0].pending, 0, "the same codes are not a change");
    // Real changes, then a fold.
    for i in 0..60 {
        let v = seeded_vec(1_000 + i, dim);
        let text: Vec<String> = v.iter().map(|x| format!("{x}")).collect();
        run(&g, &format!("MATCH (d:Doc {{i: {i}}}) SET d.q = [{}]", text.join(", ")));
    }
    let after = hits(&g, "int8", 5, &q).0;
    assert_ne!(after, before);
    let stats = g.vector_index_stats("int8");
    assert!(stats[0].quantized && stats[0].pending > 0, "{stats:?}");
    // Crossing the crossover folds the pending changes into a new base with
    // an HNSW. A hundred rows is inside the beam, so the answer is unchanged.
    g.set_vector_exact_max(10);
    assert_eq!(hits(&g, "int8", 5, &q).0, after, "a fold changes no answer");
    let stats = g.vector_index_stats("int8");
    assert!(
        stats[0].quantized && stats[0].has_ann && stats[0].pending == 0,
        "a fold keeps the codes: {stats:?}"
    );
}

#[test]
fn the_codes_decode_and_reencode_to_themselves() {
    let dim = 48;
    let mut store = Vectors::new(dim, true);
    let mut plain = Vectors::new(dim, false);
    let rows: Vec<Vec<f32>> = (0..40)
        .map(|s| seeded_vec(s, dim).iter().map(|x| *x as f32).collect())
        .collect();
    for r in &rows {
        store.push(r);
        plain.push(r);
    }
    assert_eq!((store.len(), store.is_quantized()), (40, true));
    let q: Vec<f32> = seeded_vec(99, dim).iter().map(|x| *x as f32).collect();
    for (i, r) in rows.iter().enumerate() {
        // The codes hold `r`, and hold their own decoding.
        assert!(store.holds(i, r, 1e-6));
        assert!(store.holds(i, &store.get(i), 1e-6), "decode then encode is the identity");
        // A dot product in code space is within the rounding the scale allows:
        // each component is off by at most scale / 2.
        let max = r.iter().fold(0f32, |m, x| m.max(x.abs()));
        let bound = (max / 127.0 / 2.0) * q.iter().map(|x| x.abs()).sum::<f32>() + 1e-4;
        let (exact, coded) = (plain.dot(i, &q), store.dot(i, &q));
        assert!((exact - coded).abs() <= bound, "row {i}: {exact} vs {coded} (bound {bound})");
    }
    assert_eq!(store.bytes(), 40 * (dim + 4));
    assert_eq!(plain.bytes(), 40 * dim * 4);
}
