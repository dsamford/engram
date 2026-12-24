#![allow(clippy::disallowed_methods)]
//! What a denied statement's reply costs with audit aggregation (remediation
//! plan M28) against the per-record path before it (§4, RP7: no worse than
//! before M28). One binary, two servers in the process — `audit_aggregation`
//! on, the default, and off, the lever that takes every record on its own and
//! uncharged — arms interleaved, their order alternating by round, and
//! medians of seven with ranges. Two kinds of denial, each timed from its
//! RUN to its FAILURE:
//!
//! - **a repetition**: one principal's denied write, over and over on one
//!   session. On, all but its interval's first are counted, and their
//!   replies wait for no record; off, every one is a record its reply waits
//!   on;
//! - **a first**: `FIRSTS` principals, each logging on afresh and denied
//!   once — its interval's first, so a record its reply waits on in both
//!   arms, which on also costs the counting a SHA-256 of its actor, a shard
//!   lock and a tally, and the record its share. This is where aggregation
//!   can only cost.
//!
//! Arm identity is asserted both ways on every repetition sample: on, the
//! trail counted all but one at most (`REPEATS_COUNTED`) and made at most
//! two records; off, it counted none and made a record of each (`RECORDS`).
//! On every first sample it counted none, in either arm: each was a first.
//! `SHARE_REFUSED` and `DURABLE_REFUSED` move in no sample.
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

use std::net::SocketAddr;

use audit_wire::{Counted, DENIED, Dirs, FORBIDDEN, Reply, Shape, close, compare, config, run_n, seed, serve, session};

const ROUNDS: usize = 7;
const REPEATS: usize = 200;
const FIRSTS: usize = 25;
const WARMUP: usize = 50;

struct Arm {
    name: &'static str,
    on: bool,
    addr: SocketAddr,
    eve: engram_test_tls::Stream,
    /// The next fresh principal's number.
    fresh: usize,
    _dirs: Dirs,
}

fn arm(name: &'static str, on: bool) -> Arm {
    let dirs = Dirs::new(name);
    let fresh: Vec<String> = std::iter::once("eve".to_string())
        .chain((0..(ROUNDS + 1) * FIRSTS).map(|i| format!("f{i}")))
        .collect();
    let addr = serve(config(&dirs, &fresh), on);
    seed(addr);
    Arm {
        name,
        on,
        addr,
        eve: session(addr, "eve"),
        fresh: 0,
        _dirs: dirs,
    }
}

/// `FIRSTS` denials, each by a principal that has made none: each logs on,
/// is left a moment so its LOGON's pass of the trail is done, and is timed
/// from its RUN to its FAILURE.
fn firsts(a: &mut Arm) -> Vec<f64> {
    (0..FIRSTS)
        .map(|_| {
            let who = format!("f{}", a.fresh);
            a.fresh += 1;
            let mut s = session(a.addr, &who);
            std::thread::sleep(std::time::Duration::from_millis(30));
            let us = run_n(&mut s, DENIED, 1, &Reply::Failed(FORBIDDEN.into()))[0];
            close(s);
            us
        })
        .collect()
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_a_denial_costs_its_reply() {
    // Built in the order ENGRAM_BUILD_ORDER says (L-1181), held on then off.
    let mut arms = audit_wire::built_in_order(|on| arm(if on { "on" } else { "off" }, on));
    let denied = Reply::Failed(FORBIDDEN.into());
    for a in arms.iter_mut() {
        run_n(&mut a.eve, DENIED, WARMUP, &denied);
        firsts(a);
    }
    let mut repeated: [Shape; 2] = Default::default();
    let mut first: [Shape; 2] = Default::default();
    for round in 0..ROUNDS {
        let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for i in order {
            let a = &mut arms[i];
            let before = Counted::now();
            let us = run_n(&mut a.eve, DENIED, REPEATS, &denied);
            let moved = before.moved();
            let n = REPEATS as u64;
            if a.on {
                assert!(
                    moved.repeats + 1 >= n && moved.records <= 2,
                    "round {round}, arm {}: {moved:?} — the repetitions were not counted",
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
            repeated[i].add(&us);

            let before = Counted::now();
            let us = firsts(a);
            let moved = before.moved();
            assert!(
                moved.repeats == 0 && moved.records >= FIRSTS as u64,
                "round {round}, arm {}: {moved:?} — a fresh principal's denial was not a record of its own",
                a.name
            );
            assert_eq!((moved.share_refused, moved.durable_refused), (0, 0), "round {round}, arm {}", a.name);
            first[i].add(&us);
        }
    }
    println!("RP7 — a denied statement's reply, aggregation on against off, median of {ROUNDS} [range]:");
    compare(&format!("a repetition, {REPEATS} a sample (budget: no worse than off)"), &repeated[0], &repeated[1]);
    compare(&format!("an interval's first, {FIRSTS} principals a sample (budget: no worse than off)"), &first[0], &first[1]);
}
