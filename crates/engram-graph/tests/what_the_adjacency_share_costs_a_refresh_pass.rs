#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! What letting adjacency take the membership half no snapshot needs costs a
//! refresh pass (L-1397; the owner's decision of 2026-10-17, item 12): one
//! binary, the lever `Graph::set_adjacency_takes_unneeded_membership_half` on
//! against off, arms interleaved with their order alternating by round,
//! medians of seven with ranges.
//!
//! The fixture is six typed adjacency tables made stale by a burst, every
//! repair over the pass's slice of it, and no membership snapshot that needs
//! rows: the case the halves rule left half of each pass unspent on. A sample
//! runs bounded passes on a fresh copy until every table is current, and
//! reports the first pass's rows and wall time, the passes it took to
//! converge and the wall time of them all — the trade the lever makes: more
//! rows a pass, so fewer passes, each holding its thread longer.
//!
//! Arm identity, both ways, on every sample: the on arm's passes give
//! adjacency the whole budget (`graph.derived refresh gave adjacency the
//! membership half no snapshot needed`), the off arm's never do.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`,
//! `cargo test --release -p engram-graph --test
//! what_the_adjacency_share_costs_a_refresh_pass -- --ignored --nocapture`.

use std::collections::BTreeMap;
use std::time::Instant;

use engram_graph::{Dir, Graph};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const NODES: u64 = 4_000;
/// Distinct relationship types, each with a cached table of its own.
const TYPES: [&str; 6] = ["T0", "T1", "T2", "T3", "T4", "T5"];
/// Relationships per type when the tables are built.
const PER_TYPE: u64 = 1_500;
/// Changed nodes per type in the burst: under the repair cap, so every table
/// stays repairable and the budget is the only thing that bounds a repair.
const BURST: u64 = 600;
/// A pass's rows: a slice of it holds no table's whole repair, so every pass
/// before the last spends all it gives adjacency.
const PASS_ROWS: usize = 60_000;
const ROUNDS: usize = 7;

/// One sample: the first pass's rows and milliseconds, the passes taken to
/// converge, and their milliseconds in all.
type Sample = (usize, f64, usize, f64);

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// A graph with one cached table per type, then a burst that makes every one
/// of them stale but repairable.
fn staled_graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_degree_table_after(0);
    let label = vec!["N".to_string()];
    let none = BTreeMap::new();
    let ids: Vec<u64> = (0..NODES).map(|_| g.create_node(&label, &none).expect("node")).collect();
    let mut rng = Lcg(0x2545_F491_4F6C_DD1D);
    for t in TYPES {
        for i in 0..PER_TYPE {
            let dst = ids[(rng.next() % NODES) as usize];
            g.create_rel(ids[i as usize], t, dst, &none).expect("rel");
        }
    }
    g.shared_store().seal();
    for t in TYPES {
        let tok = g.type_tokens_peek(&[t.to_string()]).expect("minted")[0];
        let _ = g.adjacent_slim(ids[0], Dir::Out, &Some(vec![tok])).len();
    }
    for (ti, t) in TYPES.iter().enumerate() {
        for i in 0..BURST {
            let src = ids[((i + ti as u64 * 7) % NODES) as usize];
            let dst = ids[(rng.next() % NODES) as usize];
            g.create_rel(src, t, dst, &none).expect("burst rel");
        }
    }
    g
}

/// One sample: bounded passes until nothing is repaired. The first pass's
/// rows and milliseconds, the passes taken, their milliseconds in all, and
/// how many passes gave adjacency the whole budget.
fn converge(on: bool) -> (usize, f64, usize, f64, u64) {
    let g = staled_graph();
    g.set_adjacency_takes_unneeded_membership_half(on);
    let ((first_rows, first_ms, passes, total_ms), trace) = engram_observe::with_trace(|| {
        let (mut first_rows, mut first_ms, mut passes, mut total_ms) = (0, 0.0, 0, 0.0);
        loop {
            let t = Instant::now();
            let r = g.refresh_stale_derived_within(PASS_ROWS, 1, &|| 0);
            let ms = t.elapsed().as_secs_f64() * 1e3;
            if passes == 0 {
                (first_rows, first_ms) = (r.rows_spent, ms);
            }
            if r.adjacency_repaired == 0 && r.adjacency_rebuilt == 0 {
                break;
            }
            passes += 1;
            total_ms += ms;
            assert!(passes < 100, "the passes never converged: {r:?}");
        }
        (first_rows, first_ms, passes, total_ms)
    });
    let gave = trace
        .counters()
        .get("graph.derived refresh gave adjacency the membership half no snapshot needed")
        .copied()
        .unwrap_or(0);
    (first_rows, first_ms, passes, total_ms, gave)
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_adjacency_share_costs_a_refresh_pass() {
    let arms = [("on: adjacency takes the unneeded half", true), ("off: the halves", false)];
    let mut samples: [Vec<Sample>; 2] = [Vec::new(), Vec::new()];
    for round in 0..=ROUNDS {
        let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for i in order {
            let (name, on) = arms[i];
            let (first_rows, first_ms, passes, total_ms, gave) = converge(on);
            assert_eq!(gave > 0, on, "round {round}, {name}: {gave} passes gave adjacency the whole budget");
            // The first round warms the process and is dropped.
            if round > 0 {
                samples[i].push((first_rows, first_ms, passes, total_ms));
            }
        }
    }
    println!(
        "L-1397 — a refresh pass over {} stale tables, {PASS_ROWS} rows a pass, median of {ROUNDS} [range]:",
        TYPES.len()
    );
    for ((name, _), s) in arms.iter().zip(&samples) {
        let col = |f: &dyn Fn(&Sample) -> f64| median(s.iter().map(f).collect());
        let (rows, rlo, rhi) = col(&|x| x.0 as f64);
        let (ms, mlo, mhi) = col(&|x| x.1);
        let (passes, plo, phi) = col(&|x| x.2 as f64);
        let (total, tlo, thi) = col(&|x| x.3);
        println!(
            "  {name:40} first pass {rows:>8.0} rows [{rlo:.0} .. {rhi:.0}] {ms:>8.2} ms [{mlo:.2} .. {mhi:.2}]   \
             passes to converge {passes:.0} [{plo:.0} .. {phi:.0}]   all passes {total:>8.2} ms [{tlo:.2} .. {thi:.2}]"
        );
    }
}
