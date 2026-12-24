#![allow(non_snake_case)]
//! The vector functions (`vector.similarity.*`, `vector_distance`,
//! `vector_norm`, `vector_dimension_count`) and the `engram.bits.*`
//! extensions answer through the graph — over stored properties, with
//! parameters, in the per-row walk AND the columnar fold — and the similarity
//! agrees with `db.index.vector.queryNodes` to the bit.
//!
//! The columnar path computes a scalar call through the same registry as the
//! walk (`apply_scalar_fn`) and declines on any error, so the walk then raises
//! it. These tests hold both halves: the same numbers cold (walked) and warm
//! (folded over cached columns), and the same refusal on either.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const FOLDED: &str = "interp.columnar aggregate folded over cached columns";
const COUNTED: &str = "interp.columnar aggregate counted over cached columns";

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn try_run(
    g: &Graph,
    src: &str,
    params: &BTreeMap<String, Value>,
) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params.clone())
}

fn rows(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    try_run(g, src, params)
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

fn traced(
    g: &Graph,
    src: &str,
    params: &BTreeMap<String, Value>,
) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (r, trace) = engram_observe::with_trace(|| rows(g, src, params));
    (r, trace.counters().clone())
}

fn count_of(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

fn no_params() -> BTreeMap<String, Value> {
    BTreeMap::new()
}

fn floats(xs: &[f64]) -> Value {
    Value::List(
        xs.iter()
            .map(|x| Value::Float(*x))
            .collect::<Vec<_>>()
            .into(),
    )
}

fn float(v: &Value) -> f64 {
    match v {
        Value::Float(f) => *f,
        other => panic!("expected a FLOAT, got {other:?}"),
    }
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// The similarity's own f64 arithmetic, for expected values: the dot product
/// and the norms summed left to right, `(1 + dot / (|a| |b|)) / 2`, floored
/// at 0.
fn cosine_score(a: &[f64], b: &[f64]) -> f64 {
    let dot: f64 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let n = |v: &[f64]| v.iter().map(|x| x * x).sum::<f64>().sqrt();
    ((1.0 + dot / (n(a) * n(b))) / 2.0).max(0.0)
}

/// A node per angle round the unit circle: `e = [cos θ, sin θ]`.
fn ring(g: &Graph, n: usize) -> Vec<Vec<f64>> {
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let t = i as f64 * std::f64::consts::TAU / n as f64;
        let e = vec![t.cos(), t.sin()];
        let mut m = BTreeMap::new();
        m.insert("i".to_string(), Value::Int(i as i64));
        m.insert("e".to_string(), floats(&e));
        g.create_node(&["V".into()], &m).expect("node");
        out.push(e);
    }
    out
}

// ─── The row path ───────────────────────────────────────────────────────────

#[test]
fn a_similarity_over_a_stored_embedding_answers_through_the_graph() {
    let g = graph();
    rows(
        &g,
        "CREATE (:V {name: 'same', e: [1.0, 0.0]}), (:V {name: 'diag', e: [1.0, 1.0]}), \
                (:V {name: 'right', e: [0, 1]}), (:V {name: 'opposite', e: [-2.0, 0.0]})",
        &no_params(),
    );
    let got = rows(
        &g,
        "MATCH (v:V) RETURN v.name, vector.similarity.cosine(v.e, [1.0, 0.0]) AS s, \
                vector.similarity.euclidean(v.e, [1.0, 0.0]) AS d ORDER BY s DESC",
        &no_params(),
    );
    let diag = (1.0 + std::f64::consts::FRAC_1_SQRT_2) / 2.0;
    let want = [
        ("same", 1.0, 1.0),
        ("diag", diag, 1.0 / 2.0),
        ("right", 0.5, 1.0 / 3.0),
        ("opposite", 0.0, 1.0 / 10.0),
    ];
    assert_eq!(got.len(), 4, "{got:?}");
    for (row, (name, cos, euc)) in got.iter().zip(want) {
        assert_eq!(row[0], s(name), "{got:?}");
        assert!((float(&row[1]) - cos).abs() < 1e-15, "{name}: {row:?}");
        assert!((float(&row[2]) - euc).abs() < 1e-15, "{name}: {row:?}");
    }
}

/// A constrained search's exact prefilter arm, as the application sends it: a member
/// set, then `vector.similarity.cosine(node.<prop>, $embedding) AS score`,
/// best first, `LIMIT toInteger($k)`.
#[test]
fn the_constrained_search_exact_arm_runs_with_a_parameter_embedding() {
    let g = graph();
    rows(
        &g,
        "CREATE (:Doc {name: 'a', tenant: 't1', embedding: [0.9, 0.1, 0.0]}), \
                (:Doc {name: 'b', tenant: 't1', embedding: [0.1, 0.9, 0.0]}), \
                (:Doc {name: 'c', tenant: 't1', embedding: [0.6, 0.6, 0.1]}), \
                (:Doc {name: 'd', tenant: 't2', embedding: [1.0, 0.0, 0.0]})",
        &no_params(),
    );
    let mut p = BTreeMap::new();
    p.insert("embedding".to_string(), floats(&[1.0, 0.0, 0.0]));
    p.insert("tenant".to_string(), s("t1"));
    p.insert("k".to_string(), Value::Float(2.0));
    let got = rows(
        &g,
        "MATCH (node:Doc) WHERE node.tenant = $tenant WITH DISTINCT node \
         WITH node, vector.similarity.cosine(node.embedding, $embedding) AS score \
         RETURN node.name AS name, score ORDER BY score DESC LIMIT toInteger($k)",
        &p,
    );
    let q = [1.0, 0.0, 0.0];
    let want = [
        ("a", cosine_score(&[0.9, 0.1, 0.0], &q)),
        ("c", cosine_score(&[0.6, 0.6, 0.1], &q)),
    ];
    assert_eq!(got.len(), 2, "{got:?}");
    for (row, (name, score)) in got.iter().zip(want) {
        assert_eq!(row, &vec![s(name), Value::Float(score)], "{got:?}");
    }
}

/// The statement exactly as the retrieval catalogue records it,
/// against data: the unquoted `vector.similarity.cosine`, a `$embedding` and a
/// `$k`, best first.
#[test]
fn the_catalogued_exact_arm_statement_runs_as_it_is_sent() {
    let g = graph();
    rows(
        &g,
        "CREATE (:Doc {name: 'a', embedding: [0.9, 0.1]}), (:Doc {name: 'b', embedding: [0.1, 0.9]}), \
                (:Doc {name: 'c', embedding: [0.7, 0.7]}), (:Doc {name: 'none'})",
        &no_params(),
    );
    let mut p = BTreeMap::new();
    p.insert("embedding".to_string(), floats(&[1.0, 0.0]));
    p.insert("k".to_string(), Value::Int(2));
    let got = rows(
        &g,
        "MATCH (n:Doc) WHERE n.embedding IS NOT NULL \
         RETURN n.name, vector.similarity.cosine(n.embedding, $embedding) AS score \
         ORDER BY score DESC LIMIT $k",
        &p,
    );
    let q = [1.0, 0.0];
    assert_eq!(
        got,
        vec![
            vec![s("a"), Value::Float(cosine_score(&[0.9, 0.1], &q))],
            vec![s("c"), Value::Float(cosine_score(&[0.7, 0.7], &q))],
        ]
    );
}

#[test]
fn the_cypher_25_functions_answer_through_the_graph() {
    let g = graph();
    rows(
        &g,
        "CREATE (:P {name: 'origin', e: [0, 0]}), (:P {name: 'unit', e: [1.0, 0.0]}), \
                (:P {name: 'far', e: [3, 4]})",
        &no_params(),
    );
    let want = vec![
        vec![
            s("origin"),
            Value::Float(0.0),
            Value::Float(0.0),
            Value::Int(2),
        ],
        vec![
            s("unit"),
            Value::Float(1.0),
            Value::Float(1.0),
            Value::Int(2),
        ],
        vec![
            s("far"),
            Value::Float(5.0),
            Value::Float(7.0),
            Value::Int(2),
        ],
    ];
    // The metric as Cypher 25 writes it — a bare keyword, which the semantic
    // check must not take for an undefined variable — and as a string.
    for (euclidean, manhattan) in [("EUCLIDEAN", "MANHATTAN"), ("'EUCLIDEAN'", "'manhattan'")] {
        let got = rows(
            &g,
            &format!(
                "MATCH (p:P) RETURN p.name, vector_distance(p.e, [0.0, 0.0], {euclidean}) AS d, \
                        vector_norm(p.e, {manhattan}) AS l1, vector_dimension_count(p.e) AS n \
                 ORDER BY d"
            ),
            &no_params(),
        );
        assert_eq!(got, want, "{euclidean}, {manhattan}");
    }
    // A bare metric is the KEYWORD, as in Neo4j's grammar, even where a
    // variable of that name is bound: this is COSINE (1.0), not the
    // EUCLIDEAN the variable holds (√2).
    let got = rows(
        &g,
        "WITH 'EUCLIDEAN' AS cosine RETURN vector_distance([1.0, 0.0], [0.0, 1.0], cosine) AS d",
        &no_params(),
    );
    assert_eq!(got, vec![vec![Value::Float(1.0)]]);
    // An unknown bare metric is refused, not answered.
    assert!(
        try_run(
            &g,
            "MATCH (p:P) RETURN vector_distance(p.e, [0.0, 0.0], CHEBYSHEV)",
            &no_params()
        )
        .is_err()
    );
}

/// A Hamming nearest-code search on the bit extensions: each code's distance
/// to the query is `popcount(xor(code, $q))`.
#[test]
fn a_hamming_nearest_code_search_runs_on_the_bit_functions() {
    let g = graph();
    rows(
        &g,
        "CREATE (:Code {name: 'exact', code: [255, 0]}), (:Code {name: 'one-off', code: [254, 0]}), \
                (:Code {name: 'far', code: [0, -1]})",
        &no_params(),
    );
    let mut p = BTreeMap::new();
    p.insert(
        "q".to_string(),
        Value::List(vec![Value::Int(255), Value::Int(0)].into()),
    );
    let got = rows(
        &g,
        "MATCH (c:Code) RETURN c.name, engram.bits.popcount(engram.bits.xor(c.code, $q)) AS h \
         ORDER BY h",
        &p,
    );
    assert_eq!(
        got,
        vec![
            vec![s("exact"), Value::Int(0)],
            vec![s("one-off"), Value::Int(1)],
            vec![s("far"), Value::Int(8 + 64)],
        ]
    );
}

// ─── The columnar path ──────────────────────────────────────────────────────

/// Answer `stmt` on a graph whose columns are not cached yet — the WALK, which
/// binds each member and evaluates the call per row — then again until it
/// answers from the cached columns — the FOLD, which evaluates the call
/// column-at-a-time. (A neighbouring test can evict a column under the shared
/// cache budget, so a few tries are allowed.) Both must give `want`.
fn walked_then_folded(g: &Graph, stmt: &str, counter: &str, want: &[Vec<Value>]) {
    let (got, c) = traced(g, stmt, &no_params());
    assert_eq!(got, want, "walked: {stmt}");
    assert_eq!(count_of(&c, counter), 0, "the first run must walk: {c:?}");
    for _ in 0..3 {
        let (got, c) = traced(g, stmt, &no_params());
        assert_eq!(got, want, "folded: {stmt}");
        if count_of(&c, counter) == 1 {
            return;
        }
    }
    panic!("`{stmt}` never answered from the cached columns");
}

/// The same numbers from the walk and the columnar fold, over a predicate, a
/// grouping key and aggregate arguments that each call a vector function —
/// each on a fresh graph, so its first run is a genuine walk.
#[test]
fn the_columnar_fold_and_the_row_walk_give_the_same_answers() {
    const N: usize = 240;
    let q = [0.6, 0.8];
    let fresh_with_ring = || {
        let g = graph();
        let ring = ring(&g, N);
        let scores: Vec<f64> = ring.iter().map(|e| cosine_score(e, &q)).collect();
        (g, ring, scores)
    };
    let fresh = || {
        let (g, _, scores) = fresh_with_ring();
        (g, scores)
    };

    // A predicate: the count shortcut evaluates it column-at-a-time.
    let (g, scores) = fresh();
    let near = scores.iter().filter(|x| **x > 0.75).count() as i64;
    assert!(near > 0 && near < N as i64, "{near}");
    walked_then_folded(
        &g,
        "MATCH (v:V) WHERE vector.similarity.cosine(v.e, [0.6, 0.8]) > 0.75 RETURN count(*) AS n",
        COUNTED,
        &[vec![Value::Int(near)]],
    );

    // A grouping key: the grouped fold evaluates it column-at-a-time.
    let (g, scores) = fresh();
    let upper = scores.iter().filter(|x| x.round() == 1.0).count() as i64;
    assert!(upper > 0 && upper < N as i64, "{upper}");
    walked_then_folded(
        &g,
        "MATCH (v:V) RETURN round(vector.similarity.cosine(v.e, [0.6, 0.8])) AS half, \
                count(*) AS n ORDER BY half",
        FOLDED,
        &[
            vec![Value::Float(0.0), Value::Int(N as i64 - upper)],
            vec![Value::Float(1.0), Value::Int(upper)],
        ],
    );

    // Aggregate ARGUMENTS, compared exactly: the extremes of the scores and
    // of an f32 distance (Neo4j's arithmetic: f32 coordinates, summed from 0).
    let (g, ring, scores) = fresh_with_ring();
    let lo = scores.iter().copied().fold(f64::INFINITY, f64::min);
    let hi = scores.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let l1 = ring
        .iter()
        .map(|e| {
            let mut sum = 0.0f32;
            for x in e {
                // |x - 0| is |x| exactly, in f32 as in f64.
                sum += (*x as f32).abs();
            }
            f64::from(sum)
        })
        .fold(f64::NEG_INFINITY, f64::max);
    walked_then_folded(
        &g,
        "MATCH (v:V) RETURN min(vector.similarity.cosine(v.e, [0.6, 0.8])) AS lo, \
                max(vector.similarity.cosine(v.e, [0.6, 0.8])) AS hi, \
                max(vector_distance(v.e, [0.0, 0.0], 'MANHATTAN')) AS l1",
        FOLDED,
        &[vec![Value::Float(lo), Value::Float(hi), Value::Float(l1)]],
    );
    // |cos θ| + |sin θ| peaks at √2, on the diagonals.
    assert!((l1 - std::f64::consts::SQRT_2).abs() < 1e-6, "{l1}");

    // A Cypher 25 function over a varying dimension, as a grouping key.
    let g = graph();
    for i in 0..30 {
        let mut m = BTreeMap::new();
        m.insert("e".to_string(), floats(&vec![0.5; 1 + i % 4]));
        g.create_node(&["W".into()], &m).expect("node");
    }
    walked_then_folded(
        &g,
        "MATCH (w:W) RETURN vector_dimension_count(w.e) AS d, count(*) AS n ORDER BY d",
        FOLDED,
        &[
            vec![Value::Int(1), Value::Int(8)],
            vec![Value::Int(2), Value::Int(8)],
            vec![Value::Int(3), Value::Int(7)],
            vec![Value::Int(4), Value::Int(7)],
        ],
    );
}

/// A stored vector the function refuses — a zero vector under cosine, a
/// dimension that does not match the query — is an ERROR on every path: the
/// fold declines on it and the walk raises it. Never a null, never a row
/// quietly dropped.
#[test]
fn a_vector_the_function_refuses_is_an_error_on_every_path() {
    let g = graph();
    ring(&g, 60);
    let mut m = BTreeMap::new();
    m.insert("e".to_string(), floats(&[0.0, 0.0]));
    g.create_node(&["V".into()], &m).expect("zero");
    // Cache the `e` column (zero vector included) through a statement that
    // succeeds, so the refusing statements below reach the columnar fold
    // before the walk.
    walked_then_folded(
        &g,
        "MATCH (v:V) RETURN vector_dimension_count(v.e) AS d, count(*) AS n",
        FOLDED,
        &[vec![Value::Int(2), Value::Int(61)]],
    );
    let refused = |stmt: &str, why: &str| {
        for pass in ["first", "second"] {
            match try_run(&g, stmt, &no_params()) {
                Err(e) => assert!(e.to_string().contains(why), "{pass}: {stmt}: {e}"),
                Ok(r) => panic!("{pass}: `{stmt}` must be refused, got {:?}", r.rows),
            }
        }
    };
    refused(
        "MATCH (v:V) RETURN vector.similarity.cosine(v.e, [1.0, 0.0]) AS s",
        "l2-norm",
    );
    refused(
        "MATCH (v:V) WHERE vector.similarity.cosine(v.e, [1.0, 0.0]) > 0.75 RETURN count(*) AS n",
        "l2-norm",
    );
    refused(
        "MATCH (v:V) RETURN round(vector.similarity.cosine(v.e, [1.0, 0.0])) AS h, count(*) AS n",
        "l2-norm",
    );
    refused(
        "MATCH (v:V) RETURN vector.similarity.euclidean(v.e, [1.0, 0.0, 0.0]) AS s",
        "same dimension",
    );
    // Euclidean has no direction to lose: the zero vector is a position, and
    // the origin scores 1 against itself.
    let got = rows(
        &g,
        "MATCH (v:V) RETURN max(vector.similarity.euclidean(v.e, [0.0, 0.0])) AS s",
        &no_params(),
    );
    assert_eq!(got, vec![vec![Value::Float(1.0)]]);
}

// ─── The index ──────────────────────────────────────────────────────────────

/// A fixed-seed xorshift64: the same vectors on every run and every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn vector(&mut self, dim: usize) -> Vec<f64> {
        (0..dim)
            .map(|_| (self.next() >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0)
            .collect()
    }
}

/// `vector.similarity.cosine` and `db.index.vector.queryNodes` give the SAME
/// number for the same pair — not merely close. An application's constrained search
/// merges an exact arm (this function) with the index arm by score, and
/// dedupes a node both arms return; one formula in one order makes the two
/// scores identical, so ties break the same way whichever arm produced them.
/// Held on both of the index's arms (exact below the crossover, HNSW above
/// it — whose candidates are rescored exactly).
#[test]
fn the_function_and_the_vector_index_score_a_pair_identically() {
    let g = graph();
    rows(
        &g,
        "CREATE VECTOR INDEX vi FOR (d:Doc) ON (d.e)",
        &no_params(),
    );
    let mut rng = Rng(0x5EED_0FD1_2026_0001);
    for i in 0..40 {
        let mut m = BTreeMap::new();
        m.insert("name".to_string(), Value::Str(format!("d{i}")));
        m.insert("e".to_string(), floats(&rng.vector(8)));
        g.create_node(&["Doc".into()], &m).expect("doc");
    }
    let named = |r: Vec<Vec<Value>>| -> BTreeMap<String, f64> {
        r.into_iter()
            .map(|row| match (&row[0], &row[1]) {
                (Value::Str(n), Value::Float(x)) => (n.clone(), *x),
                other => panic!("{other:?}"),
            })
            .collect()
    };
    for arm in ["exact", "ann"] {
        if arm == "ann" {
            g.set_vector_exact_max(0);
        }
        for round in 0..5 {
            let mut p = BTreeMap::new();
            p.insert("q".to_string(), floats(&rng.vector(8)));
            let from_index = named(rows(
                &g,
                "CALL db.index.vector.queryNodes('vi', 40, $q) YIELD node, score \
                 RETURN node.name, score",
                &p,
            ));
            let from_function = named(rows(
                &g,
                "MATCH (d:Doc) RETURN d.name, vector.similarity.cosine(d.e, $q)",
                &p,
            ));
            assert!(!from_index.is_empty(), "{arm} round {round}");
            for (name, score) in &from_index {
                assert_eq!(
                    from_function[name].to_bits(),
                    score.to_bits(),
                    "{arm} round {round}: {name}: function {} vs index {score}",
                    from_function[name]
                );
            }
        }
    }
}
