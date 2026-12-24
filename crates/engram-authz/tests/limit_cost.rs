#![allow(clippy::disallowed_methods)]
//! What the limiter costs a statement (security milestone §8.1, step 14): one
//! admit and one finish, alone, across threads of distinct principals, and
//! across threads of one principal — the worst case for a principal's
//! shard's lock. Each with the realm's limits off and on (remediation plan
//! M37): on, every statement is counted in its realm's tally too, and every
//! thread here acts in one realm — the worst case for the realm's atomics.
//!
//! The two arms are interleaved, alternating which goes first, and reported
//! as medians of seven with their ranges, in two figures: the time one
//! thread waits for one admit-and-finish, and the wall time per statement of
//! all the threads together (the inverse of their throughput). Each arm is
//! checked to be what it says, both ways: past its realm's concurrency the
//! `on` arm refuses a statement, and the `off` arm does not. A measurement,
//! not a gate: run with `--ignored --nocapture` in release.

use std::time::Instant;

use engram_authz::{LimitConfig, Limited, Limiter};
use engram_key::Realm;

const OPS: usize = 200_000;

const ROUNDS: usize = 7;

fn limiter(realm: bool, threads: usize) -> Limiter {
    // Limits too high to refuse anything the timed loop does: the cost
    // measured is the bookkeeping's. The realm's concurrency is the threads'
    // count — each runs one statement at a time — so it is weighed at every
    // admission and refuses only the arm-identity probe.
    let (rate, concurrency) = if realm { (u64::MAX / 4, threads as u32) } else { (0, 0) };
    Limiter::new(LimitConfig {
        statements_per_sec: u64::MAX / 4,
        statement_burst: u64::MAX / 4,
        rows_per_sec: u64::MAX / 4,
        rows_burst: u64::MAX / 4,
        concurrent_statements: u32::MAX,
        realm_statements_per_sec: rate,
        realm_statement_burst: rate,
        realm_rows_per_sec: rate,
        realm_rows_burst: rate,
        realm_concurrent_statements: concurrency,
        ..LimitConfig::default()
    })
}

/// One round on `l`: `(ns one thread waits per statement, ns of wall per
/// statement across every thread)`, each thread naming its own principal
/// unless `shared`.
fn round(l: &Limiter, threads: usize, shared: bool) -> (f64, f64) {
    let subjects: Vec<String> = (0..threads)
        .map(|i| if shared { "one".to_string() } else { format!("p{i}") })
        .collect();
    let t = Instant::now();
    std::thread::scope(|s| {
        for who in &subjects {
            s.spawn(move || {
                for i in 0..OPS {
                    let now = i as u64;
                    let ticket = l.admit("local", who, Realm(1), now).expect("unlimited");
                    l.finish(ticket, 1, now);
                }
            });
        }
    });
    let ns = t.elapsed().as_nanos() as f64;
    (ns / OPS as f64, ns / (OPS * threads) as f64)
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

/// Whether `l` refuses a statement past its realm's concurrency: every one
/// of `threads` distinct principals holding one, the next refused.
fn refuses_past_its_realms_concurrency(l: &Limiter, threads: usize) -> bool {
    let held: Vec<_> = (0..threads)
        .map(|i| l.admit("local", &format!("probe-{i}"), Realm(1), 0).expect("within the realm's concurrency"))
        .collect();
    let refused = matches!(l.admit("local", "probe-past", Realm(1), 0), Err(r) if r.why == Limited::RealmConcurrency);
    drop(held);
    refused
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_limiter_costs_a_statement() {
    for (label, threads, shared) in [
        ("1 thread", 1, false),
        ("8 threads, 8 principals", 8, false),
        ("8 threads, 1 principal", 8, true),
    ] {
        let (off, on) = (limiter(false, threads), limiter(true, threads));
        let _warm = (round(&off, threads, shared), round(&on, threads, shared));
        let (mut a, mut b) = (Vec::new(), Vec::new());
        for r in 0..ROUNDS {
            if r % 2 == 0 {
                b.push(round(&off, threads, shared));
                a.push(round(&on, threads, shared));
            } else {
                a.push(round(&on, threads, shared));
                b.push(round(&off, threads, shared));
            }
        }
        for (arm, rounds) in [("realm limits off", &b), ("realm limits on", &a)] {
            let (w, wlo, whi) = median(rounds.iter().map(|r| r.0).collect());
            let (t, tlo, thi) = median(rounds.iter().map(|r| r.1).collect());
            println!(
                "{label:24} {arm:17} {w:7.1} ns a thread waits per statement ({wlo:.1}-{whi:.1}), \
                 {t:7.1} ns of wall per statement, all threads ({tlo:.1}-{thi:.1})"
            );
        }
        // Arm identity, both ways.
        assert!(refuses_past_its_realms_concurrency(&on, threads), "{label}: the `on` arm counted nothing in its realm");
        assert!(!refuses_past_its_realms_concurrency(&off, threads), "{label}: the `off` arm counted its realm");
    }
}
