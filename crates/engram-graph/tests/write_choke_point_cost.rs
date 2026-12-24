#![allow(clippy::disallowed_methods)]
//! What the write choke point costs (remediation plan §4, RP1): one binary,
//! arms interleaved, medians of 11 with ranges, each sample three executions on
//! a graph of its own loaded the same way.
//!
//! - no write scope, against an unrestricted one installed: they must be the
//!   same path — the unrestricted session's whole cost is the one
//!   thread-local read every mutation primitive makes, which both arms pay
//!   and no arm of this binary can leave out;
//! - a write scope denying a property the writes do not name, and one hiding
//!   a label they do not carry: every primitive then reads its target's
//!   labels or type and asks the scope — the write-scoped budget, ≤5% on a
//!   write shape.
//!
//! Arm identity is read from a counter, both ways: the scoped arms hold every
//! write to their scope, the other two hold none.
//!
//! The second measurement is what a `COMMIT` whose grants changed since its
//! transaction wrote pays to decide those writes again (L-1163), against the
//! same transaction decided by nothing: the write path is the same in both.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

use engram_cypher::parse_statement;
use engram_graph::{Graph, Visibility, WriteScope, run_query, with_write_scope};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const ROWS: usize = 10_000;

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

fn loaded() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    let load = parse_statement(&format!(
        "UNWIND range(1, {ROWS}) AS i CREATE (:P {{a: i, b: toString(i)}})-[:R {{w: i}}]->(:Q {{a: i}})"
    ))
    .expect("parses");
    run_query(&g, &load, Default::default()).expect("load");
    g
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_write_choke_point_costs() {
    let set = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
    let arms: Vec<(&str, Option<Arc<WriteScope>>)> = vec![
        ("no write scope", None),
        ("unrestricted scope", Some(Arc::new(WriteScope::unrestricted()))),
        (
            "a property denied",
            Some(Arc::new(WriteScope { denied_props: set(&["zzz"]), ..WriteScope::default() })),
        ),
        (
            "a label hidden",
            Some(Arc::new(WriteScope {
                labels: Visibility { only: None, hidden: set(&["Z"]) },
                types: Visibility { only: None, hidden: set(&["Z"]) },
                ..WriteScope::default()
            })),
        ),
    ];
    for (shape, q) in [
        ("CREATE 10,000 nodes, 5 props", format!("UNWIND range(1, {ROWS}) AS i CREATE (:N {{a: i, b: i, c: i, d: i, e: i}})")),
        ("SET 10,000 nodes", "MATCH (n:P) SET n.x = n.a + 1".to_string()),
        ("CREATE 10,000 relationships", "MATCH (a:P)-[:R]->(b:Q) CREATE (b)-[:S {w: 1}]->(a)".to_string()),
        ("SET a label on 10,000", "MATCH (n:Q) SET n:Seen".to_string()),
    ] {
        let q = parse_statement(&q).expect("parses");
        // Arm identity: the scoped arms hold every write, the others none.
        for (name, s) in &arms {
            let g = loaded();
            let (r, t) = engram_observe::with_trace(|| {
                with_write_scope(s.clone(), || run_query(&g, &q, Default::default()))
            });
            r.expect("runs");
            let held = t.counters().get("access.writes held to a scope").copied().unwrap_or(0);
            let scoped = s.as_ref().is_some_and(|w| !w.is_unrestricted());
            assert_eq!(held > 0, scoped, "{shape}: {name} held {held} writes to a scope");
        }
        // Each sample: the statement three times on one loaded graph, per
        // execution; the first round warms and is dropped.
        const REPS: usize = 3;
        let mut samples: Vec<Vec<f64>> = vec![Vec::new(); arms.len()];
        for round in 0..12 {
            for (i, (_, s)) in arms.iter().enumerate() {
                let g = loaded();
                let t = Instant::now();
                for _ in 0..REPS {
                    with_write_scope(s.clone(), || run_query(&g, &q, Default::default())).expect("run");
                }
                if round > 0 {
                    samples[i].push(t.elapsed().as_secs_f64() * 1e3 / REPS as f64);
                }
            }
        }
        let base = median(samples[0].clone()).0;
        for ((name, _), s) in arms.iter().zip(samples) {
            let (m, lo, hi) = median(s);
            println!("{shape:28} {name:20} {m:8.2} ms ({lo:.2}-{hi:.2})  {:+.1}%", (m / base - 1.0) * 100.0);
        }
    }
}

/// What deciding a transaction's writes again at its `COMMIT` costs
/// (remediation plan M1, L-1163): the `COMMIT` of a session whose grants
/// changed while its transaction was open reads the transaction's buffered
/// node and relationship records and the same records at its snapshot, and
/// decides what they change under the write scope then in force
/// (`Graph::recheck_writes`). Nothing is noted while the writes are made, so
/// the write path is the same code in both arms and pays nothing for a
/// re-check (budget RP1); the cost is the `COMMIT`'s, and only a `COMMIT`
/// whose grants moved pays it.
///
/// Same shapes, interleaving and medians as above. Each sample runs the
/// statement three times, each in a transaction of its own on a graph of its
/// own: one arm rolls the transaction back, the other decides it again under
/// a scope hiding a label nothing writes, then rolls it back, so the graph
/// each repetition writes is the one the last left. The re-check alone is
/// timed too, inside the deciding arm.
///
/// Arm identity, both ways: neither arm holds a write to a scope while it
/// writes (`access.writes held to a scope`), and the deciding arm decides
/// every record its writes buffered (`graph.buffered records decided again
/// at a commit`, at least the statement's rows) where the other decides none.
#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_deciding_a_transactions_writes_again_at_its_commit_costs() {
    let unrelated = WriteScope {
        labels: Visibility { only: None, hidden: ["Z".to_string()].into_iter().collect() },
        ..WriteScope::default()
    };
    for (shape, q) in [
        ("CREATE 10,000 nodes, 5 props", format!("UNWIND range(1, {ROWS}) AS i CREATE (:N {{a: i, b: i, c: i, d: i, e: i}})")),
        ("SET 10,000 nodes", "MATCH (n:P) SET n.x = n.a + 1".to_string()),
        ("CREATE 10,000 relationships", "MATCH (a:P)-[:R]->(b:Q) CREATE (b)-[:S {w: 1}]->(a)".to_string()),
        ("SET a label on 10,000", "MATCH (n:Q) SET n:Seen".to_string()),
    ] {
        let q = parse_statement(&q).expect("parses");
        // The statement in a transaction of its own, decided again at its
        // COMMIT (`decides`) or not, then rolled back: the time the re-check
        // took, if it ran.
        let run = |g: &Graph, decides: bool| -> f64 {
            let txn = g.open_txn();
            let (txn, r) = g.with_txn(txn, || run_query(g, &q, Default::default()));
            r.expect("runs");
            let mut took = 0.0;
            if decides {
                let t = Instant::now();
                g.recheck_writes(&txn, Some(&unrelated)).expect("a scope narrowed on nothing written admits it");
                took = t.elapsed().as_secs_f64() * 1e3;
            }
            g.rollback_owned(txn);
            took
        };
        for decides in [false, true] {
            let g = loaded();
            let (_, t) = engram_observe::with_trace(|| run(&g, decides));
            let counter = |name: &str| t.counters().get(name).copied().unwrap_or(0);
            assert_eq!(counter("access.writes held to a scope"), 0, "{shape}: decides={decides} held a write to a scope");
            let decided = counter("graph.buffered records decided again at a commit");
            if decides {
                assert!(decided >= ROWS as u64, "{shape}: the deciding arm decided {decided} buffered records, fewer than its {ROWS} rows");
            } else {
                assert_eq!(decided, 0, "{shape}: the arm that decides nothing decided {decided} buffered records");
            }
        }
        const REPS: usize = 3;
        let mut samples: [Vec<f64>; 2] = [Vec::new(), Vec::new()];
        let mut rechecks: Vec<f64> = Vec::new();
        for round in 0..12 {
            for (i, decides) in [false, true].into_iter().enumerate() {
                let g = loaded();
                let t = Instant::now();
                let mut recheck = 0.0;
                for _ in 0..REPS {
                    recheck += run(&g, decides);
                }
                if round > 0 {
                    samples[i].push(t.elapsed().as_secs_f64() * 1e3 / REPS as f64);
                    if decides {
                        rechecks.push(recheck / REPS as f64);
                    }
                }
            }
        }
        let base = median(samples[0].clone()).0;
        for (name, s) in ["a transaction", "one decided again at COMMIT"].into_iter().zip(samples) {
            let (m, lo, hi) = median(s);
            println!("{shape:28} {name:28} {m:8.2} ms ({lo:.2}-{hi:.2})  {:+.1}%", (m / base - 1.0) * 100.0);
        }
        let (m, lo, hi) = median(rechecks);
        println!("{shape:28} {:28} {m:8.2} ms ({lo:.2}-{hi:.2})  {:.1}% of a transaction", "the re-check alone", m / base * 100.0);
    }
}
