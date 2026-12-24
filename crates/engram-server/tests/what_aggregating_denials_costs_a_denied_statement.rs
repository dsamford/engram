#![allow(clippy::disallowed_methods)]
//! What aggregating denials (remediation plan M28) costs a denied statement
//! when many sessions of one realm are denied at once (§4, RP7: the denial
//! path no worse than before M28). Every repetition one realm's sessions make
//! is counted under one shard lock of the trail's counting and charged to one
//! share, so concurrency is where that lock would show.
//!
//! One binary, two servers in the process — `audit_aggregation` on, the
//! default, and off, the lever that takes every record on its own and
//! uncharged, as before M28 — arms interleaved, their order alternating by
//! round, and medians of seven with ranges. Each sample is `CLIENTS`
//! sessions of realm 7, each its own principal, each denied `PER_CLIENT`
//! times at once: every denial's time from its RUN to its FAILURE (p50, p99)
//! and the sample's denials a second.
//!
//! Arm identity is asserted both ways on every sample: on, the trail counted
//! every denial but one at most a principal (`REPEATS_COUNTED`) and made at
//! most two records a principal; off, it counted none and made a record of
//! every one (`RECORDS`). `SHARE_REFUSED` and `DURABLE_REFUSED` move in no
//! sample.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`,
//! once with each server built first (`ENGRAM_BUILD_ORDER=on-first`, the
//! default, and `off-first`; ledger L-1181).

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[path = "support/audit_wire.rs"]
mod audit_wire;

use std::time::Instant;

use audit_wire::{Counted, DENIED, Dirs, FORBIDDEN, Reply, Shape, compare, config, median, run_n, seed, serve, session};
use engram_test_tls::Stream;

const ROUNDS: usize = 7;
const CLIENTS: usize = 8;
const PER_CLIENT: usize = 100;
const WARMUP: usize = 20;

struct Arm {
    name: &'static str,
    on: bool,
    sessions: Vec<Stream>,
    _dirs: Dirs,
}

fn arm(name: &'static str, on: bool) -> Arm {
    let dirs = Dirs::new(name);
    let who: Vec<String> = (0..CLIENTS).map(|i| format!("d{i}")).collect();
    let addr = serve(config(&dirs, &who), on);
    seed(addr);
    Arm {
        name,
        on,
        sessions: who.iter().map(|w| session(addr, w)).collect(),
        _dirs: dirs,
    }
}

/// Every session denied `n` times at once: every denial's latency, and the
/// wall time the sample took, in microseconds.
fn at_once(sessions: &mut [Stream], n: usize) -> (Vec<f64>, f64) {
    let denied = Reply::Failed(FORBIDDEN.into());
    let started = Instant::now();
    let all = std::thread::scope(|s| {
        let running: Vec<_> = sessions
            .iter_mut()
            .map(|sock| {
                let denied = denied.clone();
                s.spawn(move || run_n(sock, DENIED, n, &denied))
            })
            .collect();
        running.into_iter().flat_map(|h| h.join().expect("a client")).collect::<Vec<f64>>()
    });
    (all, started.elapsed().as_secs_f64() * 1e6)
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_aggregating_denials_costs_a_denied_statement() {
    // Built in the order ENGRAM_BUILD_ORDER says (L-1181), held on then off.
    let mut arms = audit_wire::built_in_order(|on| arm(if on { "on" } else { "off" }, on));
    for a in arms.iter_mut() {
        at_once(&mut a.sessions, WARMUP);
    }
    let mut shapes: [Shape; 2] = Default::default();
    let mut rates: [Vec<f64>; 2] = Default::default();
    for round in 0..ROUNDS {
        let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for i in order {
            let a = &mut arms[i];
            let before = Counted::now();
            let (us, wall) = at_once(&mut a.sessions, PER_CLIENT);
            let moved = before.moved();
            let (n, c) = ((CLIENTS * PER_CLIENT) as u64, CLIENTS as u64);
            if a.on {
                assert!(
                    moved.repeats + c >= n && moved.records <= 2 * c,
                    "round {round}, arm {}: {moved:?} — the denials were not counted",
                    a.name
                );
            } else {
                assert!(
                    moved.repeats == 0 && moved.records >= n,
                    "round {round}, arm {}: {moved:?} — the lever did not reach the trail",
                    a.name
                );
            }
            assert_eq!((moved.share_refused, moved.durable_refused), (0, 0), "round {round}, arm {}", a.name);
            shapes[i].add(&us);
            rates[i].push(n as f64 / (wall / 1e6));
        }
    }
    println!(
        "RP7 — {CLIENTS} sessions of one realm denied {PER_CLIENT} times each at once, aggregation on against off, \
         median of {ROUNDS} [range]:"
    );
    compare("a denied statement's reply (budget: no worse than off)", &shapes[0], &shapes[1]);
    let ((on, on_lo, on_hi), (off, off_lo, off_hi)) = (median(&rates[0]), median(&rates[1]));
    println!("  denials a second: on {on:>9.0} [{on_lo:.0} .. {on_hi:.0}]   off {off:>9.0} [{off_lo:.0} .. {off_hi:.0}]");
}
