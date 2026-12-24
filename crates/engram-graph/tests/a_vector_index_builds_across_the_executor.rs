#![allow(non_snake_case)]
//! The parallel HNSW build (the remediation plan's D3): with a morsel
//! executor installed, a large graph is built in fixed batches — each batch's
//! neighbour searches run across the executor, read-only over the graph as it
//! stood, and its links are made in order.
//!
//! What the engine is held to:
//!
//! * ONE GRAPH, whatever the width: an inline executor and a pool of real
//!   threads build the same structure, byte for byte (by its digest), and so
//!   answer every query identically;
//! * the batched graph keeps the recall of the one-at-a-time graph;
//! * every build keeps the graph's structural rules — no list over its cap,
//!   no neighbour twice, none absent at its level — including the batched
//!   build's prune, which cuts each list once per batch with every back-link
//!   request it received (a batch-mate that chose a row the row had already
//!   chosen is not listed twice);
//! * a vector index builds across the graph's installed executor, and
//!   without one it is built exactly as it always was.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::hnsw::Hnsw;
use engram_graph::{Graph, QueryResult, ScopedExec, SerialExec, VectorArm, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn seeded(seed: u64, dim: usize) -> Vec<f32> {
    (0..dim)
        .map(|i| {
            let r = splitmix(seed.wrapping_mul(31).wrapping_add(i as u64));
            (((r >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0) as f32
        })
        .collect()
}

/// A pool of real threads, as the server's is: `width` workers over
/// `std::thread::scope`, each taking every `width`-th index.
struct Pool(usize);

impl ScopedExec for Pool {
    fn width(&self) -> usize {
        self.0
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        std::thread::scope(|s| {
            for w in 0..self.0 {
                s.spawn(move || {
                    let mut i = w;
                    while i < n {
                        f(i);
                        i += self.0;
                    }
                });
            }
        });
    }
}

fn rows(n: u64, dim: usize) -> Vec<(u64, Vec<f32>)> {
    (0..n).map(|i| (i, seeded(i, dim))).collect()
}

fn batched(rows: &[(u64, Vec<f32>)], dim: usize, exec: &dyn ScopedExec) -> Hnsw {
    let mut h = Hnsw::new(dim, 7);
    let refs: Vec<(u64, &[f32])> = rows.iter().map(|(i, v)| (*i, v.as_slice())).collect();
    h.insert_all(&refs, exec);
    h
}

fn one_at_a_time(rows: &[(u64, Vec<f32>)], dim: usize) -> Hnsw {
    let mut h = Hnsw::new(dim, 7);
    for (i, v) in rows {
        h.insert(*i, v);
    }
    h
}

#[test]
fn one_worker_and_eight_build_the_same_graph() {
    let dim = 24;
    let data = rows(1_500, dim);
    let serial = batched(&data, dim, &SerialExec);
    let pooled = batched(&data, dim, &Pool(8));
    assert_eq!(serial.len(), 1_500);
    assert_eq!(serial.graph_digest(), pooled.graph_digest(), "the same structure");
    for s in 0..40 {
        let q = seeded(90_000 + s, dim);
        let a: Vec<(u64, u64)> = serial.search(&q, 10).into_iter().map(|(i, x)| (i, x.to_bits())).collect();
        let b: Vec<(u64, u64)> = pooled.search(&q, 10).into_iter().map(|(i, x)| (i, x.to_bits())).collect();
        assert_eq!(a, b, "query {s}");
    }
    // And it IS batched: not the one-at-a-time graph.
    assert_ne!(serial.graph_digest(), one_at_a_time(&data, dim).graph_digest());
}

#[test]
fn every_build_keeps_the_graphs_structural_rules() {
    // Enough rows for many batches past the one-at-a-time seed, in a
    // dimension low enough that batch-mates choose each other often.
    let dim = 8;
    let data = rows(3_000, dim);
    for (what, h) in [
        ("batched, one worker", batched(&data, dim, &SerialExec)),
        ("batched, eight workers", batched(&data, dim, &Pool(8))),
        ("one at a time", one_at_a_time(&data, dim)),
    ] {
        assert_eq!(h.len(), 3_000, "{what}");
        h.validate().unwrap_or_else(|e| panic!("{what}: {e}"));
    }
    // A small cap over many rows: the prune is exercised on nearly every
    // list, at every level.
    let mut tight = Hnsw::with_params(dim, 3, 4, 8, 32);
    let refs: Vec<(u64, &[f32])> = data.iter().map(|(i, v)| (*i, v.as_slice())).collect();
    tight.insert_all(&refs, &Pool(4));
    tight.validate().unwrap_or_else(|e| panic!("tight caps: {e}"));
}

fn recall(h: &Hnsw, data: &[(u64, Vec<f32>)], dim: usize) -> f64 {
    let (mut found, mut wanted) = (0usize, 0usize);
    for s in 0..40 {
        let q = seeded(50_000 + s, dim);
        let qn = q.iter().map(|x| x * x).sum::<f32>().sqrt();
        let mut all: Vec<(f32, u64)> = data
            .iter()
            .map(|(i, v)| {
                let dot: f32 = v.iter().zip(&q).map(|(a, b)| a * b).sum();
                (dot / (v.iter().map(|x| x * x).sum::<f32>().sqrt() * qn), *i)
            })
            .collect();
        all.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        let truth: Vec<u64> = all.iter().take(10).map(|e| e.1).collect();
        found += h.search(&q, 10).iter().filter(|(i, _)| truth.contains(i)).count();
        wanted += 10;
    }
    found as f64 / wanted as f64
}

#[test]
fn the_batched_graph_keeps_the_recall_of_the_one_at_a_time_graph() {
    let dim = 32;
    let data = rows(2_000, dim);
    let seq = recall(&one_at_a_time(&data, dim), &data, dim);
    let par = recall(&batched(&data, dim, &Pool(8)), &data, dim);
    eprintln!("recall@10: one at a time {seq}, batched {par}");
    assert!(par >= 0.95, "batched recall@10 {par}");
    assert!(par >= seq - 0.02, "batched {par} against one at a time {seq}");
}

fn run(g: &Graph, src: &str) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn index_over(n: u64, dim: usize) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE VECTOR INDEX v FOR (d:Doc) ON d.e");
    for (i, v) in rows(n, dim) {
        let mut p = BTreeMap::new();
        p.insert("i".to_string(), Value::Int(i as i64));
        p.insert(
            "e".to_string(),
            Value::List(v.iter().map(|x| Value::Float(f64::from(*x))).collect::<Vec<_>>().into()),
        );
        g.create_node(&["Doc".to_string()], &p).expect("node");
    }
    g.set_vector_exact_max(64);
    g
}

fn answers(g: &Graph, dim: usize) -> Vec<Vec<(u64, u64)>> {
    (0..20)
        .map(|s| {
            let q: Vec<f64> = seeded(70_000 + s, dim).iter().map(|x| f64::from(*x)).collect();
            let (hits, plan) = g.vector_query("v", 10, &q).expect("query");
            assert!(matches!(plan.arm, VectorArm::Ann { .. }), "{:?}", plan.arm);
            hits.iter()
                .map(|(n, s)| match n {
                    Value::Node { id, .. } => (*id, s.to_bits()),
                    other => panic!("{other:?}"),
                })
                .collect()
        })
        .collect()
}

#[test]
fn an_index_builds_across_the_installed_executor_and_only_then() {
    let dim = 24;
    let with = index_over(1_200, dim);
    with.set_exec(Some(Arc::new(Pool(4))));
    let (a, trace) = engram_observe::with_trace(|| answers(&with, dim));
    assert!(
        trace.counters().contains_key("graph.vector hnsw built across the executor"),
        "{:?}",
        trace.counters()
    );
    // The same rows and an inline executor: the same graph, so the same answers.
    let inline = index_over(1_200, dim);
    inline.set_exec(Some(Arc::new(SerialExec)));
    assert_eq!(answers(&inline, dim), a);
    // Without an executor the build is the one-at-a-time build it always was.
    let without = index_over(1_200, dim);
    let (_, trace) = engram_observe::with_trace(|| answers(&without, dim));
    assert!(!trace.counters().contains_key("graph.vector hnsw built across the executor"));
}
