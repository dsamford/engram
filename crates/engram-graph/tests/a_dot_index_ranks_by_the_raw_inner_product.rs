#![allow(non_snake_case)]
//! The `dot` similarity (the remediation plan's D7, MUVERA): a vector index
//! that ranks and scores by the raw inner product.
//!
//! MUVERA reduces a late-interaction model's token matrix to one
//! fixed-dimensional encoding whose INNER PRODUCT with the query's encoding
//! estimates their MaxSim. Magnitude is the signal there: a passage with
//! more matching tokens has a longer encoding. A cosine index normalises that
//! away, so the encoding needs an index that keeps it.
//!
//! What the engine is held to:
//!
//! * a dot index ranks by the inner product, not the angle, and the score is
//!   the inner product itself: unbounded, negative when opposed;
//! * it answers exactly what scoring every vector by hand answers, score bits
//!   included, at any size (the HNSW measures cosine, so dot is answered by
//!   the exact scan) and over `int8` codes (rescored from the stored value);
//! * the setting is stored, survives a reopen, and is listed as `DOT`;
//! * sign bits are refused for it (they keep no magnitude);
//! * retrieval by encoding and an exact MaxSim rerank run in one statement.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, IndexDef, QueryResult, RunError, Similarity, VectorArm, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run_with(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn run(g: &Graph, src: &str) -> QueryResult {
    run_with(g, src, BTreeMap::new())
}

fn try_run(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
}

fn float(v: &Value) -> f64 {
    match v {
        Value::Float(f) => *f,
        other => panic!("expected a float, got {other:?}"),
    }
}

fn list(v: &[f64]) -> Value {
    Value::List(v.iter().map(|x| Value::Float(*x)).collect::<Vec<_>>().into())
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// A seeded vector in [-1, 1)^dim, scaled by a seeded length in [0.5, 4) so
/// that magnitude varies as it does in an encoding.
fn vector(seed: u64, dim: usize) -> Vec<f64> {
    let len = 0.5 + (splitmix(seed ^ 0xD07) >> 11) as f64 / (1u64 << 53) as f64 * 3.5;
    (0..dim)
        .map(|j| {
            let x = splitmix(seed.wrapping_mul(1_000_003).wrapping_add(j as u64));
            (((x >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0) * len
        })
        .collect()
}

fn dot(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

/// `(name, score)` rows of a queryNodes call.
fn hits(g: &Graph, index: &str, k: usize, q: &[f64]) -> Vec<(String, f64)> {
    run_with(
        g,
        &format!(
            "CALL db.index.vector.queryNodes('{index}', {k}, $q) YIELD node, score \
             RETURN node.name, score"
        ),
        BTreeMap::from([("q".to_string(), list(q))]),
    )
    .rows
    .iter()
    .map(|r| {
        let Value::Str(n) = &r[0] else { panic!("{r:?}") };
        (n.clone(), float(&r[1]))
    })
    .collect()
}

#[test]
fn a_dot_index_ranks_by_magnitude_as_well_as_direction() {
    let g = graph();
    for (index, sim) in [("ip", "dot"), ("cos", "cosine")] {
        run(
            &g,
            &format!(
                "CREATE VECTOR INDEX {index} FOR (d:Doc) ON d.e \
                 OPTIONS {{indexConfig: {{`vector.similarity_function`: '{sim}'}}}}"
            ),
        );
    }
    for (name, e) in [
        ("aligned", "[1.0, 0.0]"),
        ("near", "[0.9, 0.1]"),
        ("long", "[3.0, 3.0]"),
        ("opposed", "[-2.0, 0.0]"),
    ] {
        run(&g, &format!("CREATE (:Doc {{name: '{name}', e: {e}}})"));
    }
    // The angle ranks the aligned vector first; the inner product ranks the
    // long one first, and scores it by its length along the query.
    let names = |h: Vec<(String, f64)>| h.into_iter().map(|(n, _)| n).collect::<Vec<_>>();
    assert_eq!(names(hits(&g, "cos", 4, &[1.0, 0.0])), ["aligned", "near", "long", "opposed"]);
    let got = hits(&g, "ip", 4, &[1.0, 0.0]);
    assert_eq!(
        got,
        [
            ("long".to_string(), 3.0),
            ("aligned".to_string(), 1.0),
            ("near".to_string(), 0.9),
            ("opposed".to_string(), -2.0),
        ]
    );
    // A zero query has no direction but a well-defined inner product: every
    // score is 0, where a cosine index refuses it.
    assert!(hits(&g, "ip", 4, &[0.0, 0.0]).iter().all(|(_, s)| *s == 0.0));
    let e = try_run(&g, "CALL db.index.vector.queryNodes('cos', 1, [0.0, 0.0]) YIELD node RETURN node")
        .expect_err("a cosine index refuses a zero query")
        .to_string();
    assert!(e.contains("zero query vector"), "{e}");
}

/// `(name, score bits)` of the best `k` by the inner product, by hand:
/// ranked by score, ties by node id.
fn by_hand(g: &Graph, q: &[f64], k: usize) -> Vec<(String, u64)> {
    let r = run(g, "MATCH (d:Doc) RETURN id(d), d.name, d.e");
    let mut scored: Vec<(i64, String, f64)> = r
        .rows
        .iter()
        .map(|row| {
            let (Value::Int(id), Value::Str(n), Value::List(e)) = (&row[0], &row[1], &row[2]) else {
                panic!("{row:?}")
            };
            let e: Vec<f64> = e.iter().map(float).collect();
            (*id, n.clone(), dot(&e, q))
        })
        .collect();
    scored.sort_by(|a, b| b.2.total_cmp(&a.2).then(a.0.cmp(&b.0)));
    scored.into_iter().take(k).map(|(_, n, s)| (n, s.to_bits())).collect()
}

fn load(g: &Graph, n: u64, dim: usize, seed: u64) {
    for i in 0..n {
        run_with(
            g,
            &format!("CREATE (:Doc {{name: 'n{i}', e: $e}})"),
            BTreeMap::from([("e".to_string(), list(&vector(seed + i, dim)))]),
        );
    }
}

#[test]
fn it_answers_exactly_what_scoring_by_hand_answers_at_any_size() {
    let g = graph();
    run(
        &g,
        "CREATE VECTOR INDEX ip FOR (d:Doc) ON d.e \
         OPTIONS {indexConfig: {`vector.similarity_function`: 'dot', `vector.dimensions`: 24}}",
    );
    load(&g, 300, 24, 11);
    // Far above the crossover: a cosine index would take the HNSW here.
    g.set_vector_exact_max(2);
    for s in 0..12u64 {
        let q = vector(70_000 + s, 24);
        let (rows, plan) = g.vector_query("ip", 10, &q).expect("query");
        assert_eq!(plan.arm, VectorArm::Exact, "the HNSW measures cosine only");
        let got: Vec<(String, u64)> = rows
            .into_iter()
            .map(|(n, s)| match n {
                Value::Node { props, .. } => match props.get("name") {
                    Some(Value::Str(n)) => (n.clone(), s.to_bits()),
                    other => panic!("{other:?}"),
                },
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(got, by_hand(&g, &q, 10), "query {s}");
    }
    // After writes, the caught-up index still answers the same.
    run(&g, "MATCH (d:Doc) WHERE d.name IN ['n1', 'n2', 'n3'] DETACH DELETE d");
    load(&g, 20, 24, 50_000);
    let q = vector(99, 24);
    let got: Vec<(String, u64)> =
        hits(&g, "ip", 10, &q).into_iter().map(|(n, s)| (n, s.to_bits())).collect();
    assert_eq!(got, by_hand(&g, &q, 10));
}

#[test]
fn over_int8_codes_every_returned_score_is_the_exact_inner_product() {
    let g = graph();
    for (index, extra) in [("q8", ""), ("q8wide", ", `vector.default_search_expansion_factor`: 100")] {
        run(
            &g,
            &format!(
                "CREATE VECTOR INDEX {index} FOR (d:Doc) ON d.e OPTIONS {{indexConfig: {{\
                   `vector.similarity_function`: 'dot', `vector.quantization.enabled`: true{extra}}}}}"
            ),
        );
    }
    load(&g, 400, 32, 3);
    let mut found = 0usize;
    for s in 0..20u64 {
        let q = vector(80_000 + s, 32);
        let want = by_hand(&g, &q, 10);
        // Every score is recomputed from the stored vector: bit for bit what
        // the inner product by hand gives, whichever rows the codes proposed.
        let got: Vec<(String, u64)> =
            hits(&g, "q8", 10, &q).into_iter().map(|(n, s)| (n, s.to_bits())).collect();
        let exact: BTreeMap<String, u64> = by_hand(&g, &q, 400).into_iter().collect();
        for (n, bits) in &got {
            assert_eq!(exact[n], *bits, "query {s}: {n}'s score");
        }
        found += got.iter().filter(|h| want.contains(h)).count();
        // An expansion that proposes every row makes the answer exact.
        let wide: Vec<(String, u64)> =
            hits(&g, "q8wide", 10, &q).into_iter().map(|(n, s)| (n, s.to_bits())).collect();
        assert_eq!(wide, want, "query {s}");
    }
    // At the default oversample the codes find the true top 10 (X2's result
    // for cosine holds for the inner product: the codes keep each vector's
    // scale).
    assert!(found >= 196, "recall@10 over int8 codes: {found}/200");
}

#[test]
fn the_setting_is_stored_listed_and_refused_where_it_cannot_hold() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(
        &g,
        "CREATE VECTOR INDEX ip FOR (d:Doc) ON d.e \
         OPTIONS {indexConfig: {`vector.similarity_function`: 'DOT', `vector.dimensions`: 8}}",
    );
    let reopened = Graph::new(store, Realm(1), Namespace(1));
    for g in [&g, &reopened] {
        let Some(IndexDef::Vector { config, .. }) = g.index_def("ip").expect("reads") else {
            panic!("a vector index");
        };
        assert_eq!(config.similarity, Similarity::Dot);
    }
    let res = run(&g, "SHOW INDEXES YIELD name, options");
    let at = res.columns.iter().position(|c| c == "options").expect("an options column");
    let row = res.rows.iter().find(|r| r[0] == Value::Str("ip".into())).expect("listed");
    let Value::Map(options) = &row[at] else { panic!("{:?}", row[at]) };
    let Some(Value::Map(cfg)) = options.get("indexConfig") else { panic!("{options:?}") };
    assert_eq!(cfg.get("vector.similarity_function"), Some(&Value::Str("DOT".into())));

    for (src, says) in [
        (
            "CREATE VECTOR INDEX b FOR (d:Doc) ON d.f OPTIONS {indexConfig: {\
               `vector.similarity_function`: 'dot', `vector.quantization.type`: 'binary'}}",
            "cannot estimate a dot score",
        ),
        (
            "CREATE VECTOR INDEX b FOR (d:Doc) ON d.f OPTIONS {indexConfig: {\
               `vector.similarity_function`: 'inner_product'}}",
            "'cosine', 'euclidean' or 'dot'",
        ),
    ] {
        let e = try_run(&g, src).expect_err("refused").to_string();
        assert!(e.contains(says), "{src}: {e}");
    }
}

/// Token vectors for a passage or query: `rows` unit vectors of `dim`.
fn tokens(seed: u64, rows: usize, dim: usize) -> Vec<Vec<f64>> {
    (0..rows)
        .map(|r| {
            let v = vector(seed.wrapping_mul(7_919).wrapping_add(r as u64), dim);
            let n = v.iter().map(|x| x * x).sum::<f64>().sqrt();
            v.iter().map(|x| x / n).collect()
        })
        .collect()
}

/// MUVERA's fixed-dimensional encoding, reduced to its core: SimHash each
/// token into one of 2^BITS buckets by the signs of its projections on BITS
/// seeded hyperplanes, and concatenate the per-bucket SUM (query) or MEAN
/// (passage). The inner product of a query's and a passage's encodings then
/// sums, per bucket, the query tokens against the passage's average token
/// there: an estimate of MaxSim.
fn fde(tokens: &[Vec<f64>], dim: usize, mean: bool) -> Vec<f64> {
    const BITS: usize = 3;
    let planes: Vec<Vec<f64>> = (0..BITS).map(|b| vector(0xF_DE00 + b as u64, dim)).collect();
    let mut out = vec![0.0; (1 << BITS) * dim];
    let mut count = [0usize; 1 << BITS];
    for t in tokens {
        let bucket = planes
            .iter()
            .enumerate()
            .fold(0usize, |acc, (b, p)| acc | (usize::from(dot(t, p) > 0.0) << b));
        count[bucket] += 1;
        for (j, x) in t.iter().enumerate() {
            out[bucket * dim + j] += x;
        }
    }
    if mean {
        for (bucket, n) in count.iter().enumerate() {
            if *n > 0 {
                for x in &mut out[bucket * dim..(bucket + 1) * dim] {
                    *x /= *n as f64;
                }
            }
        }
    }
    out
}

fn matrix(rows: &[Vec<f64>]) -> Value {
    Value::List(rows.iter().map(|r| list(r)).collect::<Vec<_>>().into())
}

#[test]
fn retrieval_by_encoding_and_an_exact_maxsim_rerank_run_in_one_statement() {
    const DIM: usize = 16;
    let g = graph();
    run(
        &g,
        "CREATE VECTOR INDEX passage_fde FOR (p:Passage) ON p.fde \
         OPTIONS {indexConfig: {`vector.similarity_function`: 'dot'}}",
    );
    for i in 0..200u64 {
        let t = tokens(i, 4 + (splitmix(i) % 12) as usize, DIM);
        run_with(
            &g,
            &format!("CREATE (:Passage {{i: {i}, fde: $fde, m: engram.matrix($m, {DIM}, FLOAT16)}})"),
            BTreeMap::from([
                ("fde".to_string(), list(&fde(&t, DIM, true))),
                ("m".to_string(), matrix(&t)),
            ]),
        );
    }
    let q = tokens(123_456, 6, DIM);
    let params = BTreeMap::from([
        ("q".to_string(), matrix(&q)),
        ("qfde".to_string(), list(&fde(&q, DIM, false))),
    ]);
    // One statement: the best 30 by encoding, reranked to 5 by MaxSim over
    // the stored token matrices.
    let one = run_with(
        &g,
        "CALL db.index.vector.queryNodes('passage_fde', 30, $qfde) YIELD node \
         WITH collect(node) AS candidates \
         CALL engram.rerank.maxsim($q, candidates, {property: 'm', k: 5}) YIELD node, score \
         RETURN node.i AS i, score",
        params.clone(),
    );
    // The same by hand: the 30 best encodings, then MaxSim over each.
    let by_fde = run_with(
        &g,
        "MATCH (p:Passage) \
         WITH p, reduce(s = 0.0, j IN range(0, size($qfde) - 1) | s + $qfde[j] * p.fde[j]) AS ip \
         ORDER BY ip DESC, id(p) LIMIT 30 RETURN collect(p.i) AS top",
        params.clone(),
    );
    let mut p2 = params.clone();
    p2.insert("top".to_string(), by_fde.rows[0][0].clone());
    let by_hand = run_with(
        &g,
        "MATCH (p:Passage) WHERE p.i IN $top \
         RETURN p.i AS i, engram.maxsim($q, p.m) AS s ORDER BY s DESC, id(p) LIMIT 5",
        p2,
    );
    assert_eq!(one.rows.len(), 5);
    assert_eq!(one.rows, by_hand.rows);
}
