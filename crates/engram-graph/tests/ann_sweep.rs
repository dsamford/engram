#![allow(non_snake_case)]
//! Manual parameter sweeps — `cargo test --release --test ann_sweep -- --ignored --nocapture`.
//!
//! * `sweep`: `(m, ef)` over uniform 128-d vectors, the adversarial regime the
//!   defaults were chosen in;
//! * `sweep_lowrank_1024`: the search beam over an embedding stand-in at the
//!   plan's D3 scale (intrinsic dimension 32 in 1024, 5% noise), built in
//!   batches across eight threads as an index builds on a server: recall@10
//!   and the latency of the HNSW search ALONE, so a query path's own cost can
//!   be told apart from the graph's. `ENGRAM_SWEEP_N` sets the size (default
//!   100,000);
//! * `sweep_query_path_1024`: where a vector query's time goes, layer by
//!   layer, on one corpus: the HNSW alone at the beam the index uses, the lean
//!   search (`vector_search_ids`, ids and exact scores), and the full query
//!   (`vector_query`, nodes built). `ENGRAM_SWEEP_N` (default 20,000);
//! * `sweep_filtered_1024`: the D3 filtered budgets — recall@10 against an
//!   exact FILTERED ground truth, latency, and whether every search returned
//!   `min(k, |F|)` rows — at 0.1%, 1% and 10% selectivity, for a RANDOM filter
//!   (independent of position) and a CORRELATED one (on the latent's first
//!   coordinate, so for most queries the passing rows lie elsewhere).
//!   `ENGRAM_SWEEP_N` (default 100,000).

use engram_graph::hnsw::Hnsw;

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn vecf(seed: u64, dim: usize) -> Vec<f32> {
    (0..dim)
        .map(|d| {
            let r = splitmix(seed.wrapping_mul(131).wrapping_add(d as u64));
            (((r >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0) as f32
        })
        .collect()
}

#[test]
#[ignore = "manual instrument: sweeps (m, ef) at n=50k, dim=128"]
fn sweep() {
    const N: usize = 50_000;
    const DIM: usize = 128;
    let data: Vec<Vec<f32>> = (0..N as u64).map(|i| vecf(i, DIM)).collect();
    let queries: Vec<Vec<f32>> = (0..20u64).map(|q| vecf(1_000_000 + q, DIM)).collect();
    // Exact ground truth.
    let exact: Vec<Vec<usize>> = queries
        .iter()
        .map(|q| {
            let qn: f32 = q.iter().map(|x| x * x).sum::<f32>().sqrt();
            let mut scored: Vec<(usize, f32)> = data
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    let d: f32 = v.iter().zip(q).map(|(a, b)| a * b).sum();
                    let n: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
                    (i, d / (n * qn))
                })
                .collect();
            scored.sort_by(|a, b| b.1.total_cmp(&a.1));
            scored.truncate(10);
            scored.into_iter().map(|(i, _)| i).collect()
        })
        .collect();
    for (m, m0, efc) in [(16, 32, 200), (24, 48, 200), (32, 64, 300)] {
        let mut h = Hnsw::with_params(DIM, 42, m, m0, efc);
        for (i, v) in data.iter().enumerate() {
            h.insert(i as u64, v);
        }
        for ef in [200usize, 400, 800] {
            let mut hit = 0usize;
            for (q, want) in queries.iter().zip(&exact) {
                let got = h.search_with_ef(q, 10, ef);
                hit += want
                    .iter()
                    .filter(|w| got.iter().any(|(id, _)| *id == **w as u64))
                    .count();
            }
            eprintln!(
                "m={m} m0={m0} efc={efc} ef={ef}: recall@10 = {:.3}",
                hit as f64 / 200.0
            );
        }
    }
}

/// A pool of real threads: `width` workers, each taking every `width`-th index.
struct Pool(usize);

impl engram_graph::ScopedExec for Pool {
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

/// `n` vectors of intrinsic dimension `rank` in `dim`: `A z / sqrt(rank)` plus
/// 5% uniform noise, `A` fixed by `seed`, `z` drawn per row from `stream`.
fn lowrank(n: usize, dim: usize, rank: usize, seed: u64, stream: u64) -> Vec<Vec<f32>> {
    let map: Vec<f32> = (0..dim * rank)
        .map(|i| {
            let r = splitmix(seed.wrapping_mul(7).wrapping_add(i as u64));
            (((r >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0) as f32
        })
        .collect();
    let scale = 1.0 / (rank as f32).sqrt();
    (0..n as u64)
        .map(|row| {
            let z = vecf(stream.wrapping_mul(1_000_003).wrapping_add(row), rank);
            let noise = vecf(stream.wrapping_mul(2_000_003).wrapping_add(row) ^ 0xA5A5, dim);
            (0..dim)
                .map(|j| {
                    let a = &map[j * rank..(j + 1) * rank];
                    a.iter().zip(&z).map(|(x, y)| x * y).sum::<f32>() * scale + 0.05 * noise[j]
                })
                .collect()
        })
        .collect()
}

#[test]
#[ignore = "manual instrument: the search beam at 1024-d over an embedding stand-in"]
// Wall-clock time is what this instrument measures; it runs by hand, never in
// the simulation, so the clock rule's reason does not apply.
#[allow(clippy::disallowed_methods)]
fn sweep_lowrank_1024() {
    const DIM: usize = 1024;
    let n: usize = std::env::var("ENGRAM_SWEEP_N").ok().and_then(|v| v.parse().ok()).unwrap_or(100_000);
    let data = lowrank(n, DIM, 32, 11, 1);
    let queries = lowrank(200, DIM, 32, 11, 2);
    let cos = |a: &[f32], b: &[f32]| {
        let d: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
        d / (a.iter().map(|x| x * x).sum::<f32>().sqrt() * b.iter().map(|x| x * x).sum::<f32>().sqrt())
    };
    let exact: Vec<Vec<u64>> = queries
        .iter()
        .map(|q| {
            let mut scored: Vec<(u64, f32)> =
                data.iter().enumerate().map(|(i, v)| (i as u64, cos(v, q))).collect();
            scored.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
            scored.truncate(10);
            scored.into_iter().map(|(i, _)| i).collect()
        })
        .collect();
    let mut h = Hnsw::new(DIM, 42);
    let rows: Vec<(u64, &[f32])> = data.iter().enumerate().map(|(i, v)| (i as u64, v.as_slice())).collect();
    let t = std::time::Instant::now();
    h.insert_all(&rows, &Pool(8));
    eprintln!("n={n} dim={DIM}: built across 8 threads in {:.1} s", t.elapsed().as_secs_f64());
    h.validate().expect("the built graph keeps its rules");
    for ef in [50usize, 100, 200, 400] {
        let mut hit = 0usize;
        let mut lat: Vec<f64> = Vec::new();
        for (q, want) in queries.iter().zip(&exact) {
            let t = std::time::Instant::now();
            let got = h.search_with_ef(q, 10, ef);
            lat.push(t.elapsed().as_secs_f64() * 1e3);
            hit += want.iter().filter(|w| got.iter().any(|(id, _)| id == *w)).count();
        }
        lat.sort_by(f64::total_cmp);
        let at = |p: f64| lat[((p / 100.0) * (lat.len() - 1) as f64).round() as usize];
        eprintln!(
            "ef={ef}: recall@10 = {:.4}, p50 {:.3} ms, p99 {:.3} ms",
            hit as f64 / (10 * queries.len()) as f64,
            at(50.0),
            at(99.0)
        );
    }
}

fn percentiles(mut lat: Vec<f64>) -> (f64, f64) {
    lat.sort_by(f64::total_cmp);
    let at = |p: f64| lat[((p / 100.0) * (lat.len() - 1) as f64).round() as usize];
    (at(50.0), at(99.0))
}

#[test]
#[ignore = "manual instrument: a vector query's time, layer by layer"]
// Wall-clock time is what this instrument measures (see sweep_lowrank_1024).
#[allow(clippy::disallowed_methods)]
fn sweep_query_path_1024() {
    use std::collections::BTreeMap;
    const DIM: usize = 1024;
    let n: usize = std::env::var("ENGRAM_SWEEP_N").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000);
    let data = lowrank(n, DIM, 32, 11, 1);
    let queries = lowrank(200, DIM, 32, 11, 2);
    let g = engram_graph::Graph::new(
        engram_store::Store::new(),
        engram_key::Realm(1),
        engram_key::Namespace(1),
    );
    g.set_exec(Some(std::sync::Arc::new(Pool(8))));
    g.set_vector_exact_max(0);
    let ddl = engram_cypher::parse_any("CREATE VECTOR INDEX v FOR (d:V) ON d.e").expect("parse");
    engram_graph::run_stmt(&g, &ddl, BTreeMap::new()).expect("create the index");
    let labels = vec!["V".to_string()];
    for (i, v) in data.iter().enumerate() {
        let mut props = BTreeMap::new();
        props.insert("i".to_string(), engram_cypher::Value::Int(i as i64));
        props.insert(
            "e".to_string(),
            engram_cypher::Value::List(
                v.iter().map(|x| engram_cypher::Value::Float(f64::from(*x))).collect::<Vec<_>>().into(),
            ),
        );
        g.create_node(&labels, &props).expect("node");
    }
    let q64: Vec<Vec<f64>> = queries.iter().map(|q| q.iter().map(|x| f64::from(*x)).collect()).collect();
    let t = std::time::Instant::now();
    g.vector_query("v", 10, &q64[0]).expect("the first query builds the index");
    eprintln!("n={n}: index built by the first query in {:.1} s", t.elapsed().as_secs_f64());

    let mut h = Hnsw::new(DIM, 42);
    let rows: Vec<(u64, &[f32])> = data.iter().enumerate().map(|(i, v)| (i as u64, v.as_slice())).collect();
    h.insert_all(&rows, &Pool(8));

    // k = 10 at the default expansion of 2: the index asks its HNSW for 20,
    // at the beam floor.
    let time = |f: &dyn Fn(usize)| {
        let lat: Vec<f64> = (0..queries.len())
            .map(|qi| {
                let t = std::time::Instant::now();
                f(qi);
                t.elapsed().as_secs_f64() * 1e3
            })
            .collect();
        percentiles(lat)
    };
    let (a50, a99) = time(&|qi| {
        let _ = h.search(&queries[qi], 20);
    });
    let (b50, b99) = time(&|qi| {
        let _ = g.vector_search_ids("v", 10, &q64[qi], &[]).expect("lean");
    });
    let (c50, c99) = time(&|qi| {
        let _ = g.vector_query("v", 10, &q64[qi]).expect("full");
    });
    eprintln!("hnsw alone:        p50 {a50:.3} ms, p99 {a99:.3} ms");
    eprintln!("vector_search_ids: p50 {b50:.3} ms, p99 {b99:.3} ms");
    eprintln!("vector_query:      p50 {c50:.3} ms, p99 {c99:.3} ms");
}

#[test]
#[ignore = "manual instrument: filtered vector search at 0.1%, 1% and 10%, random and correlated"]
// Wall-clock time is what this instrument measures (see sweep_lowrank_1024).
#[allow(clippy::disallowed_methods)]
fn sweep_filtered_1024() {
    use engram_cypher::Value;
    use engram_graph::{FilterOp, VectorArm, VectorFilter};
    use std::collections::BTreeMap;
    const DIM: usize = 1024;
    const K: usize = 10;
    let n: usize = std::env::var("ENGRAM_SWEEP_N").ok().and_then(|v| v.parse().ok()).unwrap_or(100_000);
    let data = lowrank(n, DIM, 32, 11, 1);
    let queries = lowrank(200, DIM, 32, 11, 2);
    // `lowrank`'s latent for row `row` of stream 1, first coordinate: a filter
    // on it is correlated with where the row lies.
    let bucket = |row: u64| {
        let z0 = vecf(1u64.wrapping_mul(1_000_003).wrapping_add(row), 32)[0];
        ((((z0 + 1.0) / 2.0) * 1000.0) as i64).clamp(0, 999)
    };
    let random = |row: u64| (splitmix(row ^ 0x5EED_5EED) % 1000) as i64;

    let g = engram_graph::Graph::new(
        engram_store::Store::new(),
        engram_key::Realm(1),
        engram_key::Namespace(1),
    );
    g.set_exec(Some(std::sync::Arc::new(Pool(8))));
    let ddl = engram_cypher::parse_any("CREATE VECTOR INDEX v FOR (d:V) ON d.e WITH [d.r, d.c]").expect("parse");
    engram_graph::run_stmt(&g, &ddl, BTreeMap::new()).expect("create the index");
    let labels = vec!["V".to_string()];
    let mut ids: Vec<u64> = Vec::with_capacity(n);
    let mut attrs: Vec<(i64, i64)> = Vec::with_capacity(n);
    for (i, v) in data.iter().enumerate() {
        let (r, c) = (random(i as u64), bucket(i as u64));
        let mut props = BTreeMap::new();
        props.insert("r".to_string(), Value::Int(r));
        props.insert("c".to_string(), Value::Int(c));
        props.insert(
            "e".to_string(),
            Value::List(v.iter().map(|x| Value::Float(f64::from(*x))).collect::<Vec<_>>().into()),
        );
        ids.push(g.create_node(&labels, &props).expect("node"));
        attrs.push((r, c));
    }
    let q64: Vec<Vec<f64>> = queries.iter().map(|q| q.iter().map(|x| f64::from(*x)).collect()).collect();
    let t = std::time::Instant::now();
    g.vector_query("v", K, &q64[0]).expect("the first query builds the index");
    eprintln!("n={n}: index built by the first query in {:.1} s", t.elapsed().as_secs_f64());

    // The exact cosine of every query to every row, in f64, outside the engine.
    let norm = |v: &[f32]| v.iter().map(|x| f64::from(*x) * f64::from(*x)).sum::<f64>().sqrt();
    let norms: Vec<f64> = data.iter().map(|v| norm(v)).collect();
    let cosines: Vec<Vec<f64>> = queries
        .iter()
        .map(|q| {
            let qn = norm(q);
            data.iter()
                .zip(&norms)
                .map(|(v, vn)| v.iter().zip(q).map(|(a, b)| f64::from(*a) * f64::from(*b)).sum::<f64>() / (vn * qn))
                .collect()
        })
        .collect();

    let cases: [(&str, bool, i64); 6] = [
        ("random 0.1%", false, 1),
        ("random 1%", false, 10),
        ("random 10%", false, 100),
        ("correlated 0.1%", true, 1),
        ("correlated 1%", true, 10),
        ("correlated 10%", true, 100),
    ];
    for (name, correlated, below) in cases {
        let prop = if correlated { "c" } else { "r" };
        let passes = |i: usize| (if correlated { attrs[i].1 } else { attrs[i].0 }) < below;
        let passing: Vec<usize> = (0..n).filter(|i| passes(*i)).collect();
        let want = K.min(passing.len());
        let filter = [VectorFilter {
            prop: prop.to_string(),
            op: FilterOp::Lt,
            operand: Value::Int(below),
        }];
        let (mut found, mut short, mut lat) = (0usize, 0usize, Vec::new());
        let (mut exact, mut ann, mut topped) = (0usize, 0usize, 0usize);
        let mut worst = 1.0f64;
        for (qi, cos) in cosines.iter().enumerate() {
            let mut truth: Vec<(f64, usize)> = passing.iter().map(|&i| (cos[i], i)).collect();
            truth.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
            truth.truncate(want);
            let truth: std::collections::BTreeSet<u64> = truth.iter().map(|(_, i)| ids[*i]).collect();
            let t = std::time::Instant::now();
            let (hits, plan) = g.vector_search_ids("v", K, &q64[qi], &filter).expect("filtered search");
            lat.push(t.elapsed().as_secs_f64() * 1e3);
            match plan.arm {
                VectorArm::Exact => exact += 1,
                VectorArm::Ann { .. } => ann += 1,
                VectorArm::AnnThenExact { .. } => topped += 1,
            }
            if hits.len() < want {
                short += 1;
            }
            let hit = hits.iter().filter(|(id, _)| truth.contains(id)).count();
            found += hit;
            if want > 0 {
                worst = worst.min(hit as f64 / want as f64);
            }
        }
        let (p50, p99) = percentiles(lat);
        eprintln!(
            "{name:16} |F| {:>6}: recall@10 {:.4} (worst {:.2}), p50 {p50:.3} ms, p99 {p99:.3} ms, short {short}, arms exact {exact} / ann {ann} / ann-then-exact {topped}",
            passing.len(),
            found as f64 / (want * queries.len()).max(1) as f64,
            worst
        );
    }
}
