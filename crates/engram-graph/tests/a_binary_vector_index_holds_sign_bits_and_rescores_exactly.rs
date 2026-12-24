#![allow(non_snake_case)]
//! `vector.quantization.type: 'binary'` (the remediation plan's D3): an index
//! that declares it holds ONE SIGN BIT per component — a thirty-second of the
//! `f32` bytes — and ranks candidates by the query's cosine with each stored
//! vector's unit sign vector. More candidates are fetched than asked for
//! (`vector.default_search_expansion_factor`, 3 by default for binary, as in
//! Neo4j) and every one is rescored exactly from the stored property.
//!
//! What the engine is held to:
//!
//! * the vectors take a thirty-second of the bytes;
//! * every score is EXACT — the number the `f32` index gives for that node;
//! * with an expansion that covers every row, the answer is the `f32`
//!   answer, bit for bit; at the default it keeps a measured recall;
//! * the options are Neo4j's, validated, stored and reported as applied, and
//!   the combinations that cannot mean anything are refused;
//! * signs are the codes: an embedding rewritten with the same signs is not a
//!   change to the index — and its score still moves, being read from the
//!   stored property.
//! * a PREPARED query (one table of signed sums per byte of sign bits,
//!   built once per search) scores every row as the plain query does — for
//!   sign bits, `int8` codes and `f32` alike, at dimensions that are and are
//!   not multiples of eight and sixty-four.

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

fn refusal(g: &Graph, src: &str) -> String {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).expect_err("refused").to_string()
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn uniform(seed: u64, i: u64) -> f64 {
    let r = splitmix(seed.wrapping_mul(0x1_0000_0001).wrapping_add(i));
    ((r >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0
}

/// A corpus shaped like embeddings: `clusters` topics, each row its topic's
/// centre plus noise, so near neighbours are near for a reason.
fn clustered(row: u64, dim: usize, clusters: u64) -> Vec<f64> {
    let c = row % clusters;
    (0..dim)
        .map(|j| uniform(c, j as u64) + 0.6 * uniform(1_000_000 + row, j as u64))
        .collect()
}

fn list(v: &[f64]) -> Value {
    Value::List(v.iter().copied().map(Value::Float).collect::<Vec<_>>().into())
}

/// Two indexes over the same rows — `plain` (`f32`) on `e`, `bin` on `b` —
/// with the given extra `bin` config.
fn twin(rows: &[Vec<f64>], extra: &str) -> Graph {
    let g = graph();
    run(&g, "CREATE VECTOR INDEX plain FOR (d:Doc) ON d.e");
    run(
        &g,
        &format!(
            "CREATE VECTOR INDEX bin FOR (d:Doc) ON d.b \
             OPTIONS {{indexConfig: {{`vector.quantization.type`: 'binary'{extra}}}}}"
        ),
    );
    for (i, r) in rows.iter().enumerate() {
        let v = list(r);
        let mut p = BTreeMap::new();
        p.insert("i".to_string(), Value::Int(i as i64));
        p.insert("e".to_string(), v.clone());
        p.insert("b".to_string(), v);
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

fn options_of(g: &Graph, name: &str) -> BTreeMap<String, Value> {
    let r = run(g, "SHOW VECTOR INDEXES YIELD name, options RETURN name, options");
    for row in r.rows {
        if row[0] == Value::Str(name.into()) {
            let Value::Map(o) = &row[1] else { panic!("{:?}", row[1]) };
            let Some(Value::Map(cfg)) = o.get("indexConfig") else { panic!("{o:?}") };
            return cfg.clone();
        }
    }
    panic!("no index {name}");
}

#[test]
fn a_binary_index_holds_a_thirty_second_of_the_vector_bytes() {
    let dim = 256;
    let rows: Vec<Vec<f64>> = (0..300).map(|i| clustered(i, dim, 10)).collect();
    let g = twin(&rows, "");
    let q = clustered(9_000, dim, 10);
    let _ = hits(&g, "plain", 5, &q);
    let _ = hits(&g, "bin", 5, &q);
    let (plain, bin) = (g.vector_index_stats("plain"), g.vector_index_stats("bin"));
    assert!(bin[0].quantized && bin[0].binary && !plain[0].binary, "{plain:?} {bin:?}");
    let ids = 300 * 8;
    assert_eq!(plain[0].bytes - ids, 300 * dim * 4);
    assert_eq!(bin[0].bytes - ids, 300 * dim / 8, "one bit per component");
}

#[test]
fn every_score_is_the_exact_score() {
    let dim = 64;
    let rows: Vec<Vec<f64>> = (0..400).map(|i| clustered(i, dim, 8)).collect();
    let g = twin(&rows, "");
    for s in 0..10 {
        let q = clustered(50_000 + s, dim, 8);
        let (plain, _) = hits(&g, "plain", 400, &q);
        let exact: BTreeMap<i64, u64> = plain.into_iter().collect();
        let (bin, arm) = hits(&g, "bin", 10, &q);
        assert_eq!(arm, VectorArm::Exact);
        for (i, bits) in bin {
            assert_eq!(exact.get(&i), Some(&bits), "query {s}, row {i}: the f32 index's score");
        }
    }
}

#[test]
fn an_expansion_covering_every_row_answers_exactly_as_f32() {
    let dim = 48;
    let rows: Vec<Vec<f64>> = (0..400).map(|i| clustered(i, dim, 8)).collect();
    // 5 results × 100 = 500 candidates ≥ 400 rows: every row is rescored.
    let g = twin(&rows, ", `vector.default_search_expansion_factor`: 100");
    for s in 0..20 {
        let q = clustered(60_000 + s, dim, 8);
        assert_eq!(hits(&g, "bin", 5, &q).0, hits(&g, "plain", 5, &q).0, "query {s}");
    }
}

/// Recall@10 of `index` against `plain`'s exact answer, over `queries`.
fn recall(g: &Graph, index: &str, dim: usize, clusters: u64, queries: u64) -> (f64, VectorArm) {
    let (mut found, mut wanted) = (0usize, 0usize);
    let mut last = VectorArm::Exact;
    for s in 0..queries {
        let q = clustered(70_000 + s, dim, clusters);
        let truth: Vec<i64> = hits(g, "plain", 10, &q).0.into_iter().map(|h| h.0).collect();
        let (got, arm) = hits(g, index, 10, &q);
        last = arm;
        found += got.iter().filter(|(i, _)| truth.contains(i)).count();
        wanted += truth.len();
    }
    (found as f64 / wanted as f64, last)
}

#[test]
fn recall_at_ten_is_kept_and_the_expansion_buys_it_back() {
    let (dim, n, clusters) = (128, 1_000, 25);
    let rows: Vec<Vec<f64>> = (0..n).map(|i| clustered(i, dim, clusters)).collect();
    let g = twin(&rows, ", `vector.hnsw.ef_construction`: 64");
    run(
        &g,
        "CREATE VECTOR INDEX bin10 FOR (d:Doc) ON d.b OPTIONS {indexConfig: { \
         `vector.quantization.type`: 'binary', `vector.hnsw.ef_construction`: 64, \
         `vector.default_search_expansion_factor`: 10}}",
    );
    let mut measured = Vec::new();
    for exact_max in [usize::MAX, 64] {
        g.set_vector_exact_max(exact_max);
        for index in ["bin", "bin10"] {
            let (r, arm) = recall(&g, index, dim, clusters, 20);
            let ann = matches!(arm, VectorArm::Ann { .. });
            assert_eq!(ann, exact_max == 64, "{index}: {arm:?}");
            measured.push((index, ann, r));
        }
    }
    // Measured on this seeded corpus (2026-09-29): 0.925 at the default 3,
    // 1.0 at 10, the same on both arms. The floors leave room for a change
    // to the graph's construction, not for a change to what the arm means.
    for (index, ann, r) in measured {
        let floor = if index == "bin" { 0.85 } else { 0.99 };
        assert!(r >= floor, "{index} (hnsw {ann}): recall@10 {r} under {floor}");
    }
}

#[test]
fn the_options_are_neo4js_and_report_what_is_applied() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, "CREATE VECTOR INDEX b FOR (d:Doc) ON d.e OPTIONS {indexConfig: {`vector.quantization.type`: 'BINARY'}}");
    run(
        &g,
        "CREATE VECTOR INDEX s FOR (d:Doc) ON d.f OPTIONS {indexConfig: {\
           `vector.quantization.enabled`: true, `vector.quantization.type`: 'scalar', \
           `vector.default_search_expansion_factor`: 1.5}}",
    );
    run(&g, "CREATE VECTOR INDEX p FOR (d:Doc) ON d.g");
    let b = options_of(&g, "b");
    assert_eq!(b.get("vector.quantization.type"), Some(&Value::Str("binary".into())));
    assert_eq!(b.get("vector.quantization.enabled"), Some(&Value::Bool(true)));
    assert_eq!(b.get("vector.default_search_expansion_factor"), Some(&Value::Float(3.0)));
    let s = options_of(&g, "s");
    assert_eq!(s.get("vector.quantization.type"), Some(&Value::Str("scalar".into())));
    assert_eq!(s.get("vector.default_search_expansion_factor"), Some(&Value::Float(1.5)));
    let p = options_of(&g, "p");
    assert_eq!(p.get("vector.quantization.type"), Some(&Value::Str("none".into())));
    assert_eq!(p.get("vector.quantization.enabled"), Some(&Value::Bool(false)));
    assert_eq!(p.get("vector.default_search_expansion_factor"), Some(&Value::Float(2.0)));
    // Stored: a graph over the same store reads the same definition back.
    let again = Graph::new(store, Realm(1), Namespace(1));
    assert_eq!(options_of(&again, "b"), b);
    assert_eq!(options_of(&again, "s"), s);

    for (i, (cfg, says)) in [
        ("`vector.quantization.type`: 'int4'", "'none', 'scalar' or 'binary'"),
        ("`vector.quantization.enabled`: false, `vector.quantization.type`: 'binary'", "enabled` is false"),
        ("`vector.quantization.enabled`: true, `vector.quantization.type`: 'none'", "enabled` is true"),
        ("`vector.quantization.type`: 'binary', `vector.similarity_function`: 'euclidean'", "euclidean"),
        ("`vector.default_search_expansion_factor`: 0.5", "from 1 to 100"),
        ("`vector.default_search_expansion_factor`: 101", "from 1 to 100"),
        ("`vector.default_search_expansion_factor`: 'x'", "from 1 to 100"),
    ]
    .iter()
    .enumerate()
    {
        let why = refusal(
            &g,
            &format!("CREATE VECTOR INDEX bad{i} FOR (d:Doc) ON d.e OPTIONS {{indexConfig: {{{cfg}}}}}"),
        );
        assert!(why.contains(says), "{cfg}: {why}");
    }
}

#[test]
fn the_same_signs_are_not_a_change_but_the_score_still_moves() {
    let dim = 32;
    let rows: Vec<Vec<f64>> = (0..100).map(|i| clustered(i, dim, 5)).collect();
    let g = twin(&rows, "");
    let q = clustered(7, dim, 5);
    let before = hits(&g, "bin", 5, &q).0;
    run(&g, "MATCH (d:Doc) SET d.b = d.b");
    let _ = hits(&g, "bin", 5, &q);
    assert_eq!(g.vector_index_stats("bin")[0].pending, 0, "the same vector again");
    // Row 0 rewritten with every component's MAGNITUDE changed and no sign:
    // the same codes, so nothing pending — and a different, exact, score.
    let moved: Vec<f64> = rows[0].iter().map(|x| x * (1.0 + x.abs())).collect();
    let text: Vec<String> = moved.iter().map(|x| format!("{x}")).collect();
    run(&g, &format!("MATCH (d:Doc {{i: 0}}) SET d.b = [{}]", text.join(", ")));
    let (hit, _) = hits(&g, "bin", 100, &q);
    assert_eq!(g.vector_index_stats("bin")[0].pending, 0, "the same signs are the same codes");
    let score_of = |h: &[(i64, u64)]| h.iter().find(|x| x.0 == 0).map(|x| f64::from_bits(x.1));
    let now = score_of(&hit).expect("row 0 is still found");
    let then = score_of(&hits(&g, "plain", 100, &q).0).expect("in plain");
    assert_ne!(now.to_bits(), then.to_bits(), "the score is read from the stored property");
    assert_eq!(before.len(), 5);
}

#[test]
fn the_sign_store() {
    let dim = 70; // not a multiple of 64: the last word's spare bits stay zero
    let mut store = Vectors::binary(dim);
    let rows: Vec<Vec<f32>> = (0..20)
        .map(|s| (0..dim).map(|j| uniform(s, j as u64) as f32).collect())
        .collect();
    for r in &rows {
        store.push(r);
    }
    assert!(store.is_binary() && store.is_quantized());
    assert_eq!(store.len(), 20);
    assert_eq!(store.bytes(), 20 * 2 * 8, "two words per 70-bit vector");
    let unit = 1.0 / (dim as f32).sqrt();
    for (i, r) in rows.iter().enumerate() {
        assert!(store.holds(i, r, 0.0));
        let decoded = store.get(i);
        assert!(store.holds(i, &decoded, 0.0), "decode then encode is the identity");
        for (x, d) in r.iter().zip(&decoded) {
            assert_eq!(*d, if *x > 0.0 { unit } else { -unit });
        }
        assert!((store.dot_pair(i, i) - 1.0).abs() < 1e-6);
        // The asymmetric score is the query's dot with the decoded vector.
        let q: Vec<f32> = (0..dim).map(|j| uniform(99, j as u64) as f32).collect();
        let want: f32 = decoded.iter().zip(&q).map(|(a, b)| a * b).sum();
        assert!((store.dot(i, &q) - want).abs() < 1e-4);
    }
    // Opposite signs: cosine -1.
    let neg: Vec<f32> = rows[0].iter().map(|x| -x).collect();
    store.push(&neg);
    assert!((store.dot_pair(0, 20) + 1.0).abs() < 1e-6);
}

#[test]
fn a_prepared_query_scores_every_row_as_the_plain_query_does() {
    for dim in [1usize, 7, 8, 9, 63, 64, 65, 100, 1024] {
        let rows: Vec<Vec<f32>> = (0..12)
            .map(|s| (0..dim).map(|j| uniform(300 + s, j as u64) as f32).collect())
            .collect();
        let q: Vec<f32> = (0..dim).map(|j| uniform(777, j as u64) as f32).collect();
        for (what, mut store) in [
            ("binary", Vectors::binary(dim)),
            ("int8", Vectors::new(dim, true)),
            ("f32", Vectors::new(dim, false)),
        ] {
            for r in &rows {
                store.push(r);
            }
            let prepared = store.prepare(&q);
            assert_eq!(prepared.vector(), q.as_slice());
            for i in 0..rows.len() {
                // The reference: the decoded row's dot with the query, in f64.
                let want: f64 = store.get(i).iter().zip(&q).map(|(a, b)| f64::from(*a) * f64::from(*b)).sum();
                let magnitude: f64 =
                    store.get(i).iter().zip(&q).map(|(a, b)| (f64::from(*a) * f64::from(*b)).abs()).sum();
                let tol = 1e-5 * (magnitude + 1.0);
                let (plain, fast) = (store.dot(i, &q), store.dot_query(i, &prepared));
                assert!((f64::from(plain) - want).abs() <= tol, "{what} dim {dim} row {i}: dot {plain}, want {want}");
                assert!((f64::from(fast) - want).abs() <= tol, "{what} dim {dim} row {i}: prepared {fast}, want {want}");
            }
        }
    }
}
