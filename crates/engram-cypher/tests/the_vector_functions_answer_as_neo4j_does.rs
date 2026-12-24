#![allow(non_snake_case)]
//! The vector functions — `vector.similarity.cosine`, `vector.similarity.
//! euclidean`, and Cypher 25's `vector_distance`, `vector_norm` and
//! `vector_dimension_count` — answer as Neo4j's do.
//!
//! The rules are Neo4j's, read from its source (`CypherFunctions`,
//! `Neo4jVectorSimilarityFunction`, `GQLVectorDistanceFunction`,
//! `DefaultVectorUtilSupport`): null in, null out; every other unusable input
//! (a non-list, an empty list, a non-number, mismatched dimensions, an unknown
//! metric, a zero vector under cosine similarity) is an ERROR, never a silent
//! null; the similarity scores are Neo4j's index scores on [0, 1].
//!
//! An application's constrained search merges an exact arm (`vector.similarity.
//! cosine`) with an approximate one (`db.index.vector.queryNodes`) by score,
//! which is only sound when both are on Neo4j's `(1 + cos) / 2` scale — the
//! reason the scale has a test of its own below.

use std::collections::BTreeMap;

use engram_cypher::eval::is_known_function;
use engram_cypher::{EvalError, Scope, Value, VarMap, eval, parse_expression};

fn try_eval(src: &str, params: &BTreeMap<String, Value>) -> Result<Value, EvalError> {
    let e = parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let vars = VarMap::new();
    eval(&e, &Scope::over(params, &vars, None, None))
}

fn v(src: &str) -> Value {
    try_eval(src, &BTreeMap::new()).unwrap_or_else(|e| panic!("eval `{src}`: {e}"))
}

fn f(src: &str) -> f64 {
    match v(src) {
        Value::Float(x) => x,
        other => panic!("`{src}` must be a FLOAT, got {other:?}"),
    }
}

/// The refusal `src` must raise — an Err, never an Ok(Null).
fn err(src: &str) -> EvalError {
    match try_eval(src, &BTreeMap::new()) {
        Err(e) => e,
        Ok(got) => panic!("`{src}` must be refused, got {got:?}"),
    }
}

fn close(got: f64, want: f64, tol: f64, what: &str) {
    assert!(
        (got - want).abs() <= tol,
        "{what}: got {got:?}, want {want:?} (±{tol})"
    );
}

fn list(xs: &[f64]) -> String {
    let parts: Vec<String> = xs.iter().map(|x| format!("{x:?}")).collect();
    format!("[{}]", parts.join(", "))
}

// ─── Known values ───────────────────────────────────────────────────────────

#[test]
fn cosine_similarity_of_identical_vectors_is_one() {
    assert_eq!(f("vector.similarity.cosine([1.0, 0.0], [1.0, 0.0])"), 1.0);
    assert_eq!(f("vector.similarity.cosine([1, 2, 3], [1, 2, 3])"), 1.0);
    // Parallel but of different lengths: the angle is what is compared.
    assert_eq!(f("vector.similarity.cosine([2.0, 0.0], [5.0, 0.0])"), 1.0);
    close(
        f("vector.similarity.cosine([0.3, -0.7, 0.2], [0.3, -0.7, 0.2])"),
        1.0,
        1e-15,
        "a non-trivial vector against itself",
    );
}

#[test]
fn cosine_similarity_of_orthogonal_vectors_is_one_half() {
    assert_eq!(f("vector.similarity.cosine([1.0, 0.0], [0.0, 1.0])"), 0.5);
    // Dot product 1·-2 + 2·1 + 0·5 = 0.
    assert_eq!(f("vector.similarity.cosine([1, 2, 0], [-2, 1, 5])"), 0.5);
}

#[test]
fn cosine_similarity_of_opposite_vectors_is_zero_and_never_below_it() {
    assert_eq!(f("vector.similarity.cosine([1.0, 0.0], [-1.0, 0.0])"), 0.0);
    assert_eq!(f("vector.similarity.cosine([2, 0], [-3, 0])"), 0.0);
    // Here the f64 cosine rounds to -1.0000000000000002, so `(1 + cos) / 2`
    // is -1.1e-16. Neo4j floors its score at 0 (`Math.max(…, 0)`); so does
    // Engram, and a score is never negative.
    assert_eq!(
        f("vector.similarity.cosine([0.1, 0.1, 0.3], [-0.1, -0.1, -0.3])"),
        0.0
    );
}

#[test]
fn euclidean_similarity_is_one_over_one_plus_the_squared_distance() {
    assert_eq!(
        f("vector.similarity.euclidean([1.0, 2.0], [1.0, 2.0])"),
        1.0
    );
    // Distance 5, so 1 / (1 + 25).
    assert_eq!(f("vector.similarity.euclidean([0, 0], [3, 4])"), 1.0 / 26.0);
    // (1-4)² + (2-0)² + (3+1)² = 9 + 4 + 16 = 29.
    assert_eq!(
        f("vector.similarity.euclidean([1, 2, 3], [4, 0, -1])"),
        1.0 / 30.0
    );
}

/// `a = [1, 2, 3]`, `b = [4, 0, -1]`, by hand:
///
/// - differences `(-3, 2, 4)`: squared sum 29, absolute sum 9;
/// - dot product `4 + 0 - 3 = 1`, norms `√14` and `√17`;
/// - no coordinate equal.
#[test]
fn every_vector_distance_metric_matches_a_hand_computed_value() {
    let d = |m: &str| f(&format!("vector_distance([1, 2, 3], [4, 0, -1], '{m}')"));
    assert_eq!(d("EUCLIDEAN_SQUARED"), 29.0);
    close(d("EUCLIDEAN"), 29f64.sqrt(), 1e-6, "EUCLIDEAN");
    assert_eq!(d("MANHATTAN"), 9.0);
    close(
        d("COSINE"),
        1.0 - 1.0 / (14f64.sqrt() * 17f64.sqrt()),
        1e-6,
        "COSINE is one minus the cosine",
    );
    // Neo4j's DOT distance is the NEGATED dot product: smaller is closer.
    assert_eq!(d("DOT"), -1.0);
    assert_eq!(d("HAMMING"), 3.0);
    assert_eq!(
        f("vector_distance([1, 2, 3], [1, 5, 3], 'HAMMING')"),
        1.0,
        "HAMMING counts the differing dimensions"
    );
    // Every metric is a distance: identical vectors are 0 apart (DOT aside,
    // which is the negated squared norm).
    for m in [
        "EUCLIDEAN",
        "EUCLIDEAN_SQUARED",
        "MANHATTAN",
        "COSINE",
        "HAMMING",
    ] {
        assert_eq!(
            f(&format!("vector_distance([0.5, -2.0], [0.5, -2.0], '{m}')")),
            0.0,
            "{m} of a vector and itself"
        );
    }
    assert_eq!(f("vector_distance([3, 4], [3, 4], 'DOT')"), -25.0);
}

#[test]
fn vector_norm_is_the_distance_from_the_origin() {
    assert_eq!(f("vector_norm([3, 4], 'EUCLIDEAN')"), 5.0);
    assert_eq!(f("vector_norm([3, -4], 'MANHATTAN')"), 7.0);
    assert_eq!(f("vector_norm([0.0, 0.0], 'EUCLIDEAN')"), 0.0);
    close(
        f("vector_norm([1, 2, 3], 'EUCLIDEAN')"),
        14f64.sqrt(),
        1e-6,
        "√14",
    );
}

#[test]
fn vector_dimension_count_counts_the_coordinates() {
    assert_eq!(v("vector_dimension_count([1, 2, 3])"), Value::Int(3));
    assert_eq!(v("vector_dimension_count([0.5])"), Value::Int(1));
    assert_eq!(
        v("vector_dimension_count([1, 2.5, -3, 0.0])"),
        Value::Int(4)
    );
}

/// The manual's published outputs (Cypher manual, "Vector functions"), which
/// Neo4j computes in float32 ("Floating point operations are performed with
/// float32 arithmetic"). `vector_distance` and `vector_norm` follow Neo4j's
/// arithmetic exactly — f32 coordinates, summed left to right, as its only
/// `VectorUtilSupport` does — so the numbers match to the last bit.
#[test]
fn the_manuals_examples_are_reproduced_to_the_bit() {
    assert_eq!(
        f("vector_distance([1, 2, 3], [1, 2, 4], 'COSINE')"),
        0.008539855480194092
    );
    assert_eq!(
        f("vector_distance([1.0, 5.0, 3.0, 6.7], [5.0, 2.5, 3.1, 9.0], 'EUCLIDEAN')"),
        5.248809337615967
    );
    assert_eq!(
        f("vector_norm([1.0, 5.0, 3.0, 6.7], 'EUCLIDEAN')"),
        8.93812084197998
    );
    assert_eq!(
        f("vector_norm([1.0, 5.0, 3.0, 6.7], 'MANHATTAN')"),
        15.699999809265137
    );
}

// ─── The scale ──────────────────────────────────────────────────────────────

/// THE SCORE SCALE IS NEO4J'S `(1 + cos) / 2`, ON [0, 1] — NOT THE RAW COSINE.
///
/// An application's constrained search runs two arms and merges
/// them by score: an EXACT arm, `vector.similarity.cosine(node.embedding,
/// $embedding)` over a prefiltered set, and an APPROXIMATE arm,
/// `db.index.vector.queryNodes`. Neo4j scores both `(1 + cos) / 2`, so a merge
/// is a comparison of like with like. Were this function to return the raw
/// cosine on [-1, 1], an orthogonal exact hit (raw 0.0) would rank below every
/// weakly-related index hit (0.5 and up), and an opposite one would go
/// negative: the merge would be silently wrong, with no error anywhere.
///
/// The euclidean score has the same shape: `1 / (1 + d²)`, 1 for identical.
#[test]
fn the_score_scale_is_neo4js_one_plus_cosine_over_two() {
    let diag = f("vector.similarity.cosine([1.0, 0.0], [1.0, 1.0])");
    let want = (1.0 + std::f64::consts::FRAC_1_SQRT_2) / 2.0;
    close(diag, want, 1e-15, "45 degrees scores (1 + 1/√2) / 2");
    assert!(
        (diag - std::f64::consts::FRAC_1_SQRT_2).abs() > 0.1,
        "the raw cosine is not the score: {diag}"
    );
    // The three landmarks, each where the raw cosine would NOT be.
    assert_eq!(f("vector.similarity.cosine([1.0, 0.0], [1.0, 0.0])"), 1.0);
    assert_eq!(f("vector.similarity.cosine([1.0, 0.0], [0.0, 1.0])"), 0.5);
    assert_eq!(f("vector.similarity.cosine([1.0, 0.0], [-1.0, 0.0])"), 0.0);
    // And the score is monotone in the angle, so ranking by it ranks by
    // cosine: the scale changes the numbers, never the order.
    let mut last = 2.0;
    for deg in (0..=180).step_by(15) {
        let r = f64::from(deg).to_radians();
        let s = f(&format!(
            "vector.similarity.cosine([1.0, 0.0], [{:?}, {:?}])",
            r.cos(),
            r.sin()
        ));
        assert!((0.0..=1.0).contains(&s), "{deg}°: {s}");
        assert!(s < last, "{deg}°: {s} is not below {last}");
        last = s;
    }
    assert_eq!(
        f("vector.similarity.euclidean([1.0, 1.0], [1.0, 1.0])"),
        1.0
    );
}

// ─── Types, nulls and refusals ──────────────────────────────────────────────

#[test]
fn integers_and_floats_mix_freely() {
    assert_eq!(f("vector.similarity.cosine([1, 0], [1.0, 0.0])"), 1.0);
    assert_eq!(
        f("vector.similarity.cosine([1, 2, 3], [4, 0, -1])"),
        f("vector.similarity.cosine([1.0, 2.0, 3.0], [4.0, 0.0, -1.0])"),
        "an integer coordinate is its float, bit for bit"
    );
    assert_eq!(
        f("vector.similarity.euclidean([1, 2.5], [1.0, 2])"),
        1.0 / 1.25
    );
    assert_eq!(f("vector_distance([1, 2], [1.5, 2], 'MANHATTAN')"), 0.5);
    assert_eq!(
        f("vector_distance([1, 2], [1.0, 2.0], 'HAMMING')"),
        0.0,
        "1 and 1.0 are the same coordinate"
    );
    assert_eq!(f("vector_norm([3, 4.0], 'EUCLIDEAN')"), 5.0);
}

#[test]
fn a_null_vector_answers_null() {
    for src in [
        "vector.similarity.cosine(null, [1.0])",
        "vector.similarity.cosine([1.0], null)",
        "vector.similarity.cosine(null, null)",
        "vector.similarity.euclidean(null, [1.0])",
        "vector.similarity.euclidean([1.0], null)",
        "vector_distance(null, [1.0], 'COSINE')",
        "vector_distance([1.0], null, 'EUCLIDEAN')",
        "vector_distance(null, null, 'DOT')",
        "vector_norm(null, 'EUCLIDEAN')",
        "vector_dimension_count(null)",
    ] {
        assert_eq!(v(src), Value::Null, "{src}");
    }
    // A null beside an invalid vector is still null: the null is looked at
    // first, as in Neo4j.
    assert_eq!(v("vector.similarity.cosine(null, 'nope')"), Value::Null);
}

#[test]
fn an_unknown_metric_is_an_error_even_over_null_vectors() {
    // Neo4j rejects the metric at compile time, so no data can make an
    // unknown one answer null.
    for src in [
        "vector_distance([1.0], [2.0], 'CHEBYSHEV')",
        "vector_distance(null, [2.0], 'CHEBYSHEV')",
        "vector_distance([1.0], [2.0], null)",
        "vector_distance([1.0], [2.0], 1)",
        "vector_distance([1.0], [2.0], '')",
        "vector_norm([1.0], 'NOPE')",
        "vector_norm(null, 'NOPE')",
        "vector_norm([1.0], null)",
    ] {
        let e = err(src);
        assert!(
            matches!(e, EvalError::Function { .. }),
            "{src} raised {e:?}"
        );
    }
    // A norm is taken under EUCLIDEAN or MANHATTAN only.
    for m in ["EUCLIDEAN_SQUARED", "COSINE", "DOT", "HAMMING"] {
        let e = err(&format!("vector_norm([1.0, 2.0], '{m}')"));
        assert!(e.to_string().contains("EUCLIDEAN, MANHATTAN"), "{m}: {e}");
    }
}

#[test]
fn metric_names_are_matched_case_insensitively() {
    let want = f("vector_distance([1, 2], [3, 5], 'EUCLIDEAN_SQUARED')");
    for m in [
        "euclidean_squared",
        "Euclidean_Squared",
        "EUCLIDEAN_squared",
    ] {
        assert_eq!(
            f(&format!("vector_distance([1, 2], [3, 5], '{m}')")),
            want,
            "{m}"
        );
    }
    assert_eq!(f("vector_norm([3, 4], 'manhattan')"), 7.0);
    assert_eq!(f("vector_distance([1, 0], [0, 1], 'cosine')"), 1.0);
}

#[test]
fn function_names_are_matched_case_insensitively() {
    // The parser lower-cases every function name, dotted ones included — and
    // `VECTOR`, a reserved word, is read as the namespace it is here.
    assert_eq!(f("VECTOR.Similarity.COSINE([1.0, 0.0], [0.0, 1.0])"), 0.5);
    assert_eq!(f("Vector.similarity.Euclidean([0, 0], [3, 4])"), 1.0 / 26.0);
    // A backticked namespace names the same function.
    assert_eq!(f("`vector`.similarity.cosine([1.0, 0.0], [0.0, 1.0])"), 0.5);
    assert_eq!(f("Vector_Distance([0, 0], [3, 4], 'EUCLIDEAN')"), 5.0);
    assert_eq!(f("VECTOR_NORM([3, 4], 'EUCLIDEAN')"), 5.0);
    assert_eq!(v("Vector_Dimension_Count([1, 2])"), Value::Int(2));
    // And the static registry knows every one, so a semantic check accepts a
    // call no row ever evaluates.
    for name in [
        "vector.similarity.cosine",
        "vector.similarity.euclidean",
        "vector_distance",
        "vector_norm",
        "vector_dimension_count",
    ] {
        assert!(is_known_function(name), "{name}");
    }
    assert!(!is_known_function("vector.similarity.manhattan"));
}

#[test]
fn mismatched_dimensions_are_an_error_not_a_null() {
    for src in [
        "vector.similarity.cosine([1.0, 0.0], [1.0, 0.0, 0.0])",
        "vector.similarity.euclidean([1.0], [1.0, 2.0])",
        "vector_distance([1, 2, 3], [1, 2], 'EUCLIDEAN')",
        "vector_distance([1], [1, 2], 'HAMMING')",
        "vector_distance([1, 2], [1, 2, 3], 'DOT')",
    ] {
        let e = err(src);
        assert!(e.to_string().contains("same dimension"), "{src}: {e}");
    }
}

#[test]
fn an_empty_list_is_not_a_vector() {
    for src in [
        "vector.similarity.cosine([], [])",
        "vector.similarity.cosine([], [1.0])",
        "vector.similarity.euclidean([1.0], [])",
        "vector_distance([], [], 'EUCLIDEAN')",
        "vector_norm([], 'MANHATTAN')",
        "vector_dimension_count([])",
    ] {
        let e = err(src);
        assert!(e.to_string().contains("empty"), "{src}: {e}");
    }
}

#[test]
fn a_non_numeric_element_is_refused() {
    // Neo4j reads a non-number as NaN and refuses the vector; a null element
    // is a non-number, not a null vector.
    for bad in [
        "['a', 1.0]",
        "[1.0, null]",
        "[true, 1.0]",
        "[[1.0], 1.0]",
        "[{x: 1}, 1.0]",
    ] {
        for src in [
            format!("vector.similarity.cosine({bad}, [1.0, 2.0])"),
            format!("vector.similarity.euclidean([1.0, 2.0], {bad})"),
            format!("vector_distance({bad}, [1.0, 2.0], 'EUCLIDEAN')"),
            format!("vector_norm({bad}, 'EUCLIDEAN')"),
            format!("vector_dimension_count({bad})"),
        ] {
            let e = err(&src);
            assert!(e.to_string().contains("not a number"), "{src}: {e}");
        }
    }
}

#[test]
fn a_non_list_argument_is_refused() {
    for bad in ["'1, 2'", "1", "1.5", "true", "{x: 1.0}"] {
        for src in [
            format!("vector.similarity.cosine({bad}, [1.0])"),
            format!("vector.similarity.euclidean([1.0], {bad})"),
            format!("vector_distance({bad}, [1.0], 'COSINE')"),
            format!("vector_norm({bad}, 'EUCLIDEAN')"),
            format!("vector_dimension_count({bad})"),
        ] {
            let e = err(&src);
            assert!(
                e.to_string().contains("LIST<INTEGER | FLOAT>"),
                "{src}: {e}"
            );
        }
    }
}

#[test]
fn a_non_finite_coordinate_is_refused() {
    let mut p = BTreeMap::new();
    p.insert(
        "inf".to_string(),
        Value::List(vec![Value::Float(f64::INFINITY), Value::Float(1.0)].into()),
    );
    p.insert(
        "nan".to_string(),
        Value::List(vec![Value::Float(1.0), Value::Float(f64::NAN)].into()),
    );
    for bad in ["$inf", "$nan"] {
        for src in [
            format!("vector.similarity.cosine({bad}, [1.0, 2.0])"),
            format!("vector.similarity.euclidean([1.0, 2.0], {bad})"),
            format!("vector_distance({bad}, [1.0, 2.0], 'MANHATTAN')"),
            format!("vector_norm({bad}, 'MANHATTAN')"),
            format!("vector_dimension_count({bad})"),
        ] {
            let e = try_eval(&src, &p).expect_err(&src);
            assert!(e.to_string().contains("not a finite number"), "{src}: {e}");
        }
    }
}

/// Neo4j's cosine similarity refuses a zero vector — it has no direction —
/// with "Argument a is not a valid vector for this similarity function"
/// (`L2_NORM_COSINE.maybeToValidVector` returns null for a non-positive
/// l2-norm; `CypherFunctions.toFloatArrayVector` turns that into an
/// `InvalidArgumentException`). It is an error, not a null.
///
/// Euclidean similarity has no such rule: the origin is a position.
///
/// `vector_distance(…, COSINE)` on a zero vector is different again: Neo4j
/// computes `1 - 0/0` without a validity check and returns NaN, so Engram
/// returns NaN there too.
#[test]
fn a_zero_vector_is_refused_by_cosine_similarity_as_neo4j_does() {
    for (src, which) in [
        ("vector.similarity.cosine([0.0, 0.0], [1.0, 0.0])", "`a`"),
        ("vector.similarity.cosine([1.0, 0.0], [0, 0])", "`b`"),
        ("vector.similarity.cosine([0.0], [0.0])", "`a`"),
    ] {
        let e = err(src);
        let text = e.to_string();
        assert!(
            text.contains(which) && text.contains("l2-norm"),
            "{src}: {e}"
        );
    }
    assert_eq!(
        f("vector.similarity.euclidean([0.0, 0.0], [3.0, 4.0])"),
        1.0 / 26.0
    );
    assert!(f("vector_distance([0.0, 0.0], [1.0, 0.0], 'COSINE')").is_nan());
    assert_eq!(
        f("vector_distance([0.0, 0.0], [3.0, 4.0], 'EUCLIDEAN')"),
        5.0
    );
}

#[test]
fn the_wrong_number_of_arguments_is_refused() {
    for src in [
        "vector.similarity.cosine([1.0])",
        "vector.similarity.euclidean([1.0], [1.0], [1.0])",
        "vector_distance([1.0], [1.0])",
        "vector_norm([1.0])",
        "vector_dimension_count([1.0], [1.0])",
    ] {
        let e = err(src);
        assert!(e.to_string().contains("argument"), "{src}: {e}");
    }
}

#[test]
fn a_parameter_query_vector_is_read_like_a_literal() {
    // The shape such an application sends: the node's embedding against `$embedding`.
    let mut p = BTreeMap::new();
    p.insert(
        "embedding".to_string(),
        Value::List(vec![Value::Float(0.6), Value::Float(0.8)].into()),
    );
    let got = |src: &str| match try_eval(src, &p) {
        Ok(Value::Float(x)) => x,
        other => panic!("`{src}` must be a FLOAT, got {other:?}"),
    };
    // 0.6 and 0.8 are not exact in binary, so neither side is exactly 1.
    close(
        got("vector.similarity.cosine([0.6, 0.8], $embedding)"),
        1.0,
        1e-15,
        "a literal against the same parameter",
    );
    assert_eq!(
        got("vector.similarity.cosine([0.6, 0.8], $embedding)"),
        f("vector.similarity.cosine([0.6, 0.8], [0.6, 0.8])"),
        "a parameter is read exactly as the literal is"
    );
    close(
        got("vector_distance($embedding, [0.0, 0.0], 'EUCLIDEAN')"),
        1.0,
        1e-6,
        "the unit vector's distance from the origin",
    );
}

// ─── Agreement ──────────────────────────────────────────────────────────────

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

    /// Uniform on [-1, 1), rounded to 4 decimals so it prints as a short
    /// literal that parses back to exactly the same float.
    fn coord(&mut self) -> f64 {
        let u = (self.next() >> 11) as f64 / (1u64 << 53) as f64;
        ((u * 2.0 - 1.0) * 1e4).round() / 1e4
    }

    fn vector(&mut self, dim: usize) -> Vec<f64> {
        (0..dim).map(|_| self.coord()).collect()
    }
}

/// The functions agree with one another over random vectors: the similarity
/// is `(1 + (1 - COSINE distance)) / 2` and `1 / (1 + EUCLIDEAN_SQUARED)`, a
/// norm is the distance from the origin, and a distance is symmetric.
///
/// The similarity functions compute in f64 (the arithmetic of the vector
/// index's scores) and `vector_distance` in Neo4j's f32, so cross-function
/// agreement is to f32 precision — as it is in Neo4j, whose similarity and
/// distance functions are separate implementations too. Within one family
/// the identities are exact.
#[test]
fn the_functions_agree_with_one_another_over_random_vectors() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for round in 0..300 {
        let dim = 1 + (rng.next() % 48) as usize;
        let a = rng.vector(dim);
        // Every fifth pair shares a direction, so the extremes are visited.
        let b = if round % 5 == 0 {
            a.iter().map(|x| -2.0 * x).collect()
        } else {
            rng.vector(dim)
        };
        if a.iter().all(|x| *x == 0.0) || b.iter().all(|x| *x == 0.0) {
            continue; // no direction; the refusal is tested above
        }
        let (la, lb) = (list(&a), list(&b));
        let zeros = list(&vec![0.0; dim]);
        let dist = |x: &str, y: &str, m: &str| f(&format!("vector_distance({x}, {y}, '{m}')"));

        let cos_sim = f(&format!("vector.similarity.cosine({la}, {lb})"));
        let cos_dist = dist(&la, &lb, "COSINE");
        close(
            cos_sim,
            ((1.0 + (1.0 - cos_dist)) / 2.0).max(0.0),
            2e-6,
            &format!("round {round}: cosine similarity vs distance"),
        );
        assert!((0.0..=1.0).contains(&cos_sim), "round {round}: {cos_sim}");

        let euc_sim = f(&format!("vector.similarity.euclidean({la}, {lb})"));
        let square = dist(&la, &lb, "EUCLIDEAN_SQUARED");
        close(
            euc_sim,
            1.0 / (1.0 + square),
            2e-6 * euc_sim,
            &format!("round {round}: euclidean similarity vs squared distance"),
        );
        assert!(euc_sim > 0.0 && euc_sim <= 1.0, "round {round}: {euc_sim}");

        // Within the f32 family: EUCLIDEAN is the square root of
        // EUCLIDEAN_SQUARED, narrowed, to the bit.
        assert_eq!(
            dist(&la, &lb, "EUCLIDEAN"),
            f64::from(square.sqrt() as f32),
            "round {round}"
        );
        // A norm is the distance from the origin, to the bit.
        for m in ["EUCLIDEAN", "MANHATTAN"] {
            assert_eq!(
                f(&format!("vector_norm({la}, '{m}')")),
                dist(&la, &zeros, m),
                "round {round}: {m} norm"
            );
        }
        // Symmetry, to the bit, for every metric and both similarities.
        for m in [
            "EUCLIDEAN",
            "EUCLIDEAN_SQUARED",
            "MANHATTAN",
            "COSINE",
            "DOT",
            "HAMMING",
        ] {
            assert_eq!(dist(&la, &lb, m), dist(&lb, &la, m), "round {round}: {m}");
        }
        assert_eq!(
            cos_sim,
            f(&format!("vector.similarity.cosine({lb}, {la})")),
            "round {round}"
        );
        assert_eq!(
            euc_sim,
            f(&format!("vector.similarity.euclidean({lb}, {la})")),
            "round {round}"
        );
        // DOT is the negated dot product.
        let dot: f64 = a.iter().zip(&b).map(|(x, y)| x * y).sum();
        close(
            dist(&la, &lb, "DOT"),
            -dot,
            1e-4,
            &format!("round {round}: DOT"),
        );
        assert_eq!(
            v(&format!("vector_dimension_count({la})")),
            Value::Int(dim as i64)
        );
    }
}

/// The similarity is the f64 formula the vector index scores with — the dot
/// product and both norms summed left to right, `(1 + dot / (|a| |b|)) / 2` —
/// to the bit, so an exact arm and an index arm give the same number for the
/// same pair.
#[test]
fn the_similarity_is_the_index_formula_to_the_bit() {
    let mut rng = Rng(0x0DDB_A11C_AFE5_EED5);
    for round in 0..100 {
        let dim = 1 + (rng.next() % 32) as usize;
        let (a, b) = (rng.vector(dim), rng.vector(dim));
        if a.iter().all(|x| *x == 0.0) || b.iter().all(|x| *x == 0.0) {
            continue;
        }
        let dot: f64 = a.iter().zip(&b).map(|(x, y)| x * y).sum();
        let n = |v: &[f64]| v.iter().map(|x| x * x).sum::<f64>().sqrt();
        let want = ((1.0 + dot / (n(&a) * n(&b))) / 2.0).max(0.0);
        let got = f(&format!(
            "vector.similarity.cosine({}, {})",
            list(&a),
            list(&b)
        ));
        assert_eq!(got, want, "round {round}");
        let square: f64 = a.iter().zip(&b).map(|(x, y)| (x - y) * (x - y)).sum();
        let got = f(&format!(
            "vector.similarity.euclidean({}, {})",
            list(&a),
            list(&b)
        ));
        assert_eq!(got, 1.0 / (1.0 + square), "round {round}");
    }
}

// ─── vector(value, dimension, coordinateType) ───────────────────────────────

fn vec_of(v: engram_cypher::VectorValue) -> Value {
    Value::Vector(std::sync::Arc::new(v))
}

#[test]
fn the_vector_constructor_builds_a_vector_of_its_coordinate_type() {
    use engram_cypher::VectorValue as V;
    // Neo4j's own SEARCH examples write `vector([1, 2, 3], 3, INTEGER)`.
    assert_eq!(v("vector([1, 2, 3], 3, INTEGER)"), vec_of(V::I64(vec![1, 2, 3])));
    // The coordinate type is a bare keyword, case-insensitively, aliases too.
    for (ty, want) in [
        ("INTEGER", V::I64(vec![1, -2])),
        ("integer", V::I64(vec![1, -2])),
        ("INT", V::I64(vec![1, -2])),
        ("INT64", V::I64(vec![1, -2])),
        ("INTEGER64", V::I64(vec![1, -2])),
        ("INT32", V::I32(vec![1, -2])),
        ("INT16", V::I16(vec![1, -2])),
        ("INT8", V::I8(vec![1, -2])),
        ("FLOAT", V::F64(vec![1.0, -2.0])),
        ("FLOAT64", V::F64(vec![1.0, -2.0])),
        ("FLOAT32", V::F32(vec![1.0, -2.0])),
    ] {
        assert_eq!(v(&format!("vector([1, -2], 2, {ty})")), vec_of(want), "{ty}");
    }
    // A float coerces into an integer type by truncation, as Neo4j coerces.
    assert_eq!(v("vector([4.0, 1.9, -1.9], 3, INT8)"), vec_of(V::I8(vec![4, 1, -1])));
    // FLOAT32 holds the value rounded to f32.
    assert_eq!(v("vector([0.1], 1, FLOAT32)"), vec_of(V::F32(vec![0.1])));
    // The string form of a list, and a vector itself.
    assert_eq!(v("vector('[1.5, 2.5]', 2, FLOAT64)"), vec_of(V::F64(vec![1.5, 2.5])));
    assert_eq!(
        v("vector(vector([1, 2], 2, INT8), 2, FLOAT32)"),
        vec_of(V::F32(vec![1.0, 2.0]))
    );
    // The result is a vector the other functions take.
    close(f("vector.similarity.cosine(vector([1, 0], 2, INT8), [1.0, 0.0])"), 1.0, 0.0, "cosine");
    assert_eq!(v("vector_dimension_count(vector([1, 2, 3], 3, FLOAT32))"), Value::Int(3));
    // Null in, null out.
    assert_eq!(v("vector(null, 3, INTEGER)"), Value::Null);
}

#[test]
fn a_vector_is_a_value_of_its_own_type() {
    // Equal to a vector of the same type, dimension and coordinates only.
    assert_eq!(v("vector([1, 2], 2, INT8) = vector([1, 2], 2, INT8)"), Value::Bool(true));
    assert_eq!(v("vector([1, 2], 2, INT8) = vector([1, 2], 2, INT16)"), Value::Bool(false));
    assert_eq!(v("vector([1, 2], 2, INT8) = vector([1, 3], 2, INT8)"), Value::Bool(false));
    assert_eq!(v("vector([1, 2], 2, INT8) = [1, 2]"), Value::Bool(false), "not a list");
    // Not comparable with `<`: null, as for any two incomparable values.
    assert_eq!(v("vector([1], 1, INT8) < vector([2], 1, INT8)"), Value::Null);
    // Neo4j's string form.
    assert_eq!(
        v("toString(vector([1, 2, 3], 3, INTEGER))"),
        Value::Str("vector([1, 2, 3], 3, INTEGER NOT NULL)".into())
    );
    assert_eq!(
        v("toString(vector([1.05, 0.123, 5], 3, FLOAT32))"),
        Value::Str("vector([1.05, 0.123, 5.0], 3, FLOAT32 NOT NULL)".into())
    );
    assert_eq!(
        v("toString(vector([-1], 1, INT8))"),
        Value::Str("vector([-1], 1, INTEGER8 NOT NULL)".into())
    );
    // Its coordinates as a list: the way to read one.
    assert_eq!(
        v("toFloatList(vector([1, 2], 2, INT8))"),
        Value::List(vec![Value::Float(1.0), Value::Float(2.0)].into())
    );
    assert_eq!(
        v("toIntegerList(vector([1.9, -2.5], 2, FLOAT))"),
        Value::List(vec![Value::Int(1), Value::Int(-2)].into())
    );
    // On lists, element by element, null where one does not convert.
    assert_eq!(
        v("toIntegerList([1.5, '7', 'x', null])"),
        Value::List(vec![Value::Int(1), Value::Int(7), Value::Null, Value::Null].into())
    );
    assert_eq!(v("toFloatList(null)"), Value::Null);
    // It is not a list: not sized, not indexed.
    assert!(err("size(vector([1, 2], 2, INT8))").to_string().contains("vector"));
    assert!(is_known_function("tofloatlist") && is_known_function("tointegerlist"));
}

#[test]
fn the_vector_constructor_refuses_what_the_type_cannot_hold() {
    for (src, says) in [
        ("vector([1, 2], 3, INTEGER)", "dimension is 3"),
        ("vector([1, 2], 0, INTEGER)", "from 1 to 4096"),
        ("vector([1e300], 1, INTEGER)", "not a INTEGER64"),
        ("vector([128], 1, INT8)", "not a INTEGER8"),
        ("vector([40000], 1, INT16)", "not a INTEGER16"),
        ("vector([1e40], 1, FLOAT32)", "not a FLOAT32"),
        ("vector([1, null], 2, FLOAT)", "coordinate 1"),
        ("vector(['a'], 1, FLOAT)", "coordinate 0"),
        ("vector({a: 1}, 1, FLOAT)", "a list or its string form"),
        ("vector('nope', 1, FLOAT)", "not a list of numbers"),
        ("vector([1], 1, 'DECIMAL')", "not a vector coordinate type"),
    ] {
        let e = err(src).to_string();
        assert!(e.contains(says), "`{src}`: {e}");
    }
    assert!(is_known_function("vector"));
}
