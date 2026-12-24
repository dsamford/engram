#![allow(non_snake_case)]
//! Late interaction's storage and search after embedding (the remediation
//! plan's D7): a passage's token vectors as ONE compact MATRIX value, ColBERT's
//! MaxSim as a function, and a rerank that scores candidates next to the data.
//!
//! What the engine is held to:
//!
//! * the half-float conversion is IEEE 754 binary16: every finite half round
//!   trips, and the known encodings come out;
//! * each code type is stored at its width — FLOAT16 two bytes a coordinate,
//!   INTEGER8 one plus a scale per row, BINARY one bit — and reads back equal;
//! * `engram.maxsim` is the sum over query rows of the best dot product, as a
//!   brute force computes it from the decoded rows;
//! * `engram.rerank.maxsim` returns what scoring each candidate by hand and
//!   sorting returns — inline and across an executor alike;
//! * what cannot be a matrix is refused, by name.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::value::{f16_to_f32, f32_to_f16};
use engram_cypher::{MatrixValue, Value, parse_any};
use engram_graph::{Graph, QueryResult, SerialExec, encode_prop, run_stmt};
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

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

#[test]
fn the_half_float_conversion_is_binary16() {
    for h in 0u16..=u16::MAX {
        if h & 0x7C00 == 0x7C00 {
            continue; // infinities and NaNs
        }
        let x = f16_to_f32(h);
        assert_eq!(f32_to_f16(x), h, "{h:#06x} → {x} → back");
    }
    for (x, h) in [
        (1.0f32, 0x3C00u16),
        (-2.0, 0xC000),
        (65504.0, 0x7BFF),
        (0.1, 0x2E66),
        (5.960_464_5e-8, 0x0001),
        (65520.0, 0x7C00),
        (1e-8, 0x0000),
        (-0.0, 0x8000),
    ] {
        assert_eq!(f32_to_f16(x), h, "{x}");
    }
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// `rows` unit token vectors of `dim`, seeded.
fn tokens(seed: u64, rows: usize, dim: usize) -> Vec<Vec<f64>> {
    (0..rows)
        .map(|r| {
            let v: Vec<f64> = (0..dim)
                .map(|j| {
                    let x = splitmix(seed.wrapping_mul(1_000_003).wrapping_add((r * dim + j) as u64));
                    ((x >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0
                })
                .collect();
            let n = v.iter().map(|x| x * x).sum::<f64>().sqrt();
            v.iter().map(|x| x / n).collect()
        })
        .collect()
}

fn rows_value(rows: &[Vec<f64>]) -> Value {
    Value::List(
        rows.iter()
            .map(|r| Value::List(r.iter().map(|x| Value::Float(*x)).collect::<Vec<_>>().into()))
            .collect::<Vec<_>>()
            .into(),
    )
}

#[test]
fn each_code_type_is_stored_at_its_width_and_reads_back_equal() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let rows = tokens(1, 3, 70);
    let p = BTreeMap::from([("rows".to_string(), rows_value(&rows))]);
    for (i, (kind, code_bytes)) in
        [("FLOAT16", 3 * 70 * 2), ("INTEGER8", 3 * 4 + 3 * 70), ("BINARY", 3 * 2 * 8)].iter().enumerate()
    {
        run(&g, &format!("CREATE (:P {{i: {i}, m: engram.matrix($rows, 70, {kind})}})"), p.clone());
        let r = run(&g, &format!("MATCH (p:P {{i: {i}}}) RETURN p.m, toString(p.m)"), BTreeMap::new());
        let Value::Matrix(m) = &r.rows[0][0] else { panic!("{:?}", r.rows[0][0]) };
        assert_eq!((m.rows, m.dim, m.kind()), (3, 70, *kind));
        assert_eq!(r.rows[0][1], Value::Str(format!("engram.matrix(3 x 70, {kind})")));
        // Tag, byte length, rows, dim, then the codes.
        assert_eq!(encode_prop(&r.rows[0][0]).expect("encodes").len(), 1 + 4 + 8 + code_bytes);
        // Another graph over the store reads the same value.
        let again = Graph::new(store.clone(), Realm(1), Namespace(1));
        let r2 = run(&again, &format!("MATCH (p:P {{i: {i}}}) RETURN p.m"), BTreeMap::new());
        assert_eq!(r2.rows[0][0], r.rows[0][0]);
        // Decoded rows are near the originals, as the codes allow.
        let tol = match *kind {
            "FLOAT16" => 1e-3,
            "INTEGER8" => 1e-2,
            _ => 1.0,
        };
        for (a, b) in m.rows_f32().iter().zip(&rows) {
            for (x, y) in a.iter().zip(b) {
                if *kind == "BINARY" {
                    assert_eq!(*x > 0.0, *y > 0.0);
                } else {
                    assert!((f64::from(*x) - y).abs() <= tol, "{kind}: {x} vs {y}");
                }
            }
        }
    }
    let r = run(
        &g,
        "MATCH (p:P {i: 0}) RETURN engram.matrix.rows(p.m), engram.matrix.dimension(p.m), \
         size(engram.matrix.toList(p.m))",
        BTreeMap::new(),
    );
    assert_eq!(r.rows[0], vec![Value::Int(3), Value::Int(70), Value::Int(3)]);
}

fn brute(q: &[Vec<f32>], d: &[Vec<f32>]) -> f64 {
    q.iter()
        .map(|a| {
            d.iter()
                .map(|b| a.iter().zip(b).map(|(x, y)| x * y).sum::<f32>())
                .fold(f32::NEG_INFINITY, f32::max) as f64
        })
        .sum()
}

#[test]
fn maxsim_is_the_sum_of_each_query_rows_best_dot_product() {
    let g = graph();
    let (q, d) = (tokens(2, 4, 16), tokens(3, 9, 16));
    let p = BTreeMap::from([("q".to_string(), rows_value(&q)), ("d".to_string(), rows_value(&d))]);
    let r = run(
        &g,
        "RETURN engram.maxsim($q, $d), engram.maxsim.normalized($q, $d), \
                engram.maxsim($q, engram.matrix($d, 16, FLOAT16)), \
                engram.maxsim(engram.matrix($q, 16, INT8), engram.matrix($d, 16, BINARY))",
        p,
    );
    let f = |v: &Value| match v {
        Value::Float(x) => *x,
        other => panic!("{other:?}"),
    };
    let q32: Vec<Vec<f32>> = q.iter().map(|r| r.iter().map(|x| *x as f32).collect()).collect();
    let d32: Vec<Vec<f32>> = d.iter().map(|r| r.iter().map(|x| *x as f32).collect()).collect();
    let exact = brute(&q32, &d32);
    assert!((f(&r.rows[0][0]) - exact).abs() < 1e-9, "{} vs {exact}", f(&r.rows[0][0]));
    assert!((f(&r.rows[0][1]) - exact / 4.0).abs() < 1e-9);
    assert!((f(&r.rows[0][2]) - exact).abs() < 1e-2, "half floats: {}", f(&r.rows[0][2]));
    // Codes against codes: exactly the brute force over the DECODED rows.
    let qi = MatrixValue::from_rows(&q, 16, "INTEGER8").expect("q").rows_f32();
    let db = MatrixValue::from_rows(&d, 16, "BINARY").expect("d").rows_f32();
    assert!((f(&r.rows[0][3]) - brute(&qi, &db)).abs() < 1e-9);
}

fn corpus(g: &Graph, n: u64, dim: usize) {
    for i in 0..n {
        let p = BTreeMap::from([("rows".to_string(), rows_value(&tokens(100 + i, 5 + (i % 7) as usize, dim)))]);
        run(g, &format!("CREATE (:Passage {{i: {i}, m: engram.matrix($rows, {dim}, FLOAT16)}})"), p);
    }
    // One passage of another dimension, and one with no matrix.
    let p = BTreeMap::from([("rows".to_string(), rows_value(&tokens(7, 3, dim + 1)))]);
    run(g, &format!("CREATE (:Passage {{i: 999, m: engram.matrix($rows, {}, FLOAT16)}})", dim + 1), p);
    run(g, "CREATE (:Passage {i: 1000})", BTreeMap::new());
}

#[test]
fn the_rerank_returns_what_scoring_each_candidate_by_hand_returns() {
    let dim = 24;
    let g = graph();
    corpus(&g, 60, dim);
    let q = BTreeMap::from([("q".to_string(), rows_value(&tokens(5, 4, dim)))]);
    let by_hand = run(
        &g,
        "MATCH (p:Passage) WHERE engram.matrix.dimension(p.m) = 24 \
         RETURN p.i AS i, engram.maxsim($q, p.m) AS s ORDER BY s DESC, id(p) LIMIT 10",
        q.clone(),
    );
    let rerank = "MATCH (p:Passage) WITH collect(p) AS ps \
                  CALL engram.rerank.maxsim($q, ps, {property: 'm', k: 10}) YIELD node, score \
                  RETURN node.i AS i, score";
    let inline = run(&g, rerank, q.clone());
    assert_eq!(inline.rows, by_hand.rows);
    // Across an executor, the same answer.
    g.set_exec(Some(Arc::new(SerialExec)));
    assert_eq!(run(&g, rerank, q.clone()).rows, by_hand.rows);
    g.set_exec(None);
    // Candidates as node ids; normalized divides by the query's rows.
    let r = run(
        &g,
        "MATCH (p:Passage) WITH collect(id(p)) AS ids \
         CALL engram.rerank.maxsim($q, ids, {property: 'm', k: 1, normalized: true}) \
         YIELD score RETURN score",
        q.clone(),
    );
    let top = match (&r.rows[0][0], &by_hand.rows[0][1]) {
        (Value::Float(a), Value::Float(b)) => (a * 4.0 - b).abs(),
        other => panic!("{other:?}"),
    };
    assert!(top < 1e-9);
}

#[test]
fn what_cannot_be_a_matrix_is_refused_by_name() {
    let g = graph();
    for (src, says) in [
        ("RETURN engram.matrix([[1.0, 2.0], [1.0]], 2, FLOAT16)", "row 1 has 1 coordinates"),
        ("RETURN engram.matrix([], 2, FLOAT16)", "at least one row"),
        ("RETURN engram.matrix([[1.0, 2.0]], 2, 'FLOAT32')", "not a matrix code type"),
        ("RETURN engram.matrix([[1e6]], 1, FLOAT16)", "beyond the FLOAT16 range"),
        ("RETURN engram.matrix([[1.0]], 1025, FLOAT16)", "from 1 to 1024"),
        ("RETURN engram.maxsim([[1.0, 0.0]], [[1.0, 0.0, 0.0]])", "dimension"),
        ("RETURN engram.maxsim('x', [[1.0]])", "MATRIX or a non-empty list"),
        ("CALL engram.rerank.maxsim([[1.0]], [], {k: 3}) YIELD node RETURN node", "`property` option"),
        ("CALL engram.rerank.maxsim([[1.0]], [], {property: 'm', kk: 3}) YIELD node RETURN node", "not an option"),
    ] {
        let e = refused(&g, src);
        assert!(e.contains(says), "{src}: {e}");
    }
    let rows: Vec<Value> = (0..2049).map(|_| Value::List(vec![Value::Float(1.0)].into())).collect();
    let stmt = parse_any("RETURN engram.matrix($r, 1, BINARY)").expect("parses");
    let e = run_stmt(&g, &stmt, BTreeMap::from([("r".to_string(), Value::List(rows.into()))]))
        .expect_err("too many rows")
        .to_string();
    assert!(e.contains("more than 2048"), "{e}");
    // A matrix is its own type: equal only to itself, rendered as its rows in JSON.
    let m = MatrixValue::from_rows(&[vec![0.5, -1.0]], 2, "FLOAT16").expect("m");
    assert_eq!(engram_cypher::json::to_json(&Value::Matrix(Arc::new(m))), "[[0.5,-1.0]]");
}
