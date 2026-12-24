#![allow(clippy::disallowed_methods)]
//! What audit aggregation (remediation plan M28) costs, against the trail as
//! it was before it (§4, RP7: the allowed path none; the denial path no worse
//! than before M28). One binary, two servers in the process, arms interleaved
//! — their order alternating by round — and medians of seven with ranges,
//! each sample the p50 and p99 of `PER_SAMPLE` statements on one session:
//!
//! - **on**: `audit_aggregation: true`, the default. A denial repeated
//!   within its interval is counted into the interval's record — a SHA-256 of
//!   its actor and a shard lock, and its reply not held for a record — and
//!   every record is charged to its session's share of the trail;
//! - **off**: `audit_aggregation: false`, the lever that takes every record
//!   on its own and uncharged, as before M28: each denial a record its reply
//!   waits on.
//!
//! Three shapes, each a statement of one session over and over: a denied write
//! (`eve`, who may only read), a read of a column under `AUDIT READS` (a record
//! either way, charged to the realm's share only when on), and an allowed read
//! of a property that is not encrypted (no record either way: the allowed
//! path).
//!
//! Arm identity is asserted both ways on every denial sample: on, the trail
//! counted all its denials but one at most (`REPEATS_COUNTED`) and made at
//! most two records (an interval's first and the count of the one before it,
//! should an interval end inside the sample); off, it counted none and made a
//! record of every one (`RECORDS`). The lever switches the counting and the
//! charging in one branch, so the denial sample's identity is its server's.
//! `SHARE_REFUSED` and `DURABLE_REFUSED` move in no sample of either arm, so
//! no timing includes a refusal.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.
//! The pod run is the same test, once with each server built first
//! (`ENGRAM_BUILD_ORDER=on-first`, the default, and `off-first`): on a busy
//! host the server built first measured slower on shapes the lever does not
//! touch (ledger L-1181).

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

use audit_wire::{
    AUDITED, Counted, DENIED, Dirs, FORBIDDEN, PLAIN, Reply, Shape, compare, config, run_n, seed, serve, session,
};

const ROUNDS: usize = 7;
const PER_SAMPLE: usize = 200;
const WARMUP: usize = 50;

/// One arm: its server, and the sessions its samples run on.
struct Arm {
    name: &'static str,
    on: bool,
    eve: engram_test_tls::Stream,
    alice: engram_test_tls::Stream,
    _dirs: Dirs,
}

fn arm(name: &'static str, on: bool) -> Arm {
    let dirs = Dirs::new(name);
    let addr = serve(config(&dirs, &["eve".to_string()]), on);
    seed(addr);
    Arm {
        name,
        on,
        eve: session(addr, "eve"),
        alice: session(addr, "alice"),
        _dirs: dirs,
    }
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_m28_costs_a_denial() {
    // Built in the order ENGRAM_BUILD_ORDER says (L-1181), held on then off.
    let mut arms = audit_wire::built_in_order(|on| arm(if on { "on" } else { "off" }, on));
    let denied = Reply::Failed(FORBIDDEN.into());
    let one = Reply::Rows(1);
    // Warm each arm's caches and its trail: the denial's first of this
    // interval is taken here, so a sample's denials repeat it.
    for a in arms.iter_mut() {
        run_n(&mut a.eve, DENIED, WARMUP, &denied);
        run_n(&mut a.alice, AUDITED, WARMUP, &one);
        run_n(&mut a.alice, PLAIN, WARMUP, &one);
    }
    let mut shapes: [[Shape; 3]; 2] = Default::default();
    for round in 0..ROUNDS {
        let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for i in order {
            let a = &mut arms[i];
            let before = Counted::now();
            let us = run_n(&mut a.eve, DENIED, PER_SAMPLE, &denied);
            let moved = before.moved();
            let n = PER_SAMPLE as u64;
            if a.on {
                assert!(
                    moved.repeats + 1 >= n && moved.records <= 2,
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
            shapes[i][0].add(&us);

            for (k, q) in [(1, AUDITED), (2, PLAIN)] {
                let before = Counted::now();
                let us = run_n(&mut a.alice, q, PER_SAMPLE, &one);
                let moved = before.moved();
                assert_eq!(
                    (moved.repeats, moved.share_refused, moved.durable_refused),
                    (0, 0, 0),
                    "round {round}, arm {}, {q}",
                    a.name
                );
                if k == 1 {
                    assert!(moved.records >= n, "round {round}, arm {}: an audited read made no record", a.name);
                } else {
                    // An allowed statement writes no record. One may land all
                    // the same: the count of the on arm's interval, should it
                    // end inside the sample.
                    assert!(moved.records <= 1, "round {round}, arm {}: {moved:?} for an allowed read", a.name);
                }
                shapes[i][k].add(&us);
            }
        }
    }
    println!("RP7 — what audit aggregation (M28) costs, on against off, {PER_SAMPLE} statements a sample, median of {ROUNDS} [range]:");
    for (k, what) in [
        "a denied statement, repeated (budget: no worse than off)",
        "a read of an AUDIT READS column (a record either way)",
        "an allowed read, no record (budget: none)",
    ]
    .iter()
    .enumerate()
    {
        compare(what, &shapes[0][k], &shapes[1][k]);
    }
}

/// The build order is a parameter, read by name: `on-first`, the default
/// when unset, or `off-first`; anything else is refused by name, never
/// taken as the default.
#[test]
fn the_build_order_is_a_parameter_and_anything_else_is_refused_by_name() {
    assert_eq!(audit_wire::on_first(None), Ok(true));
    assert_eq!(audit_wire::on_first(Some("on-first")), Ok(true));
    assert_eq!(audit_wire::on_first(Some("off-first")), Ok(false));
    let refused = audit_wire::on_first(Some("off")).expect_err("an unknown order");
    assert!(refused.contains(audit_wire::BUILD_ORDER) && refused.contains("off-first"), "{refused}");
}

/// Either order builds the arms in that order and hands them back by what
/// they are, the arm with the lever on first: a harness that labelled its
/// arms by when they were built would quote one order's figures under the
/// other's names.
#[test]
fn either_build_order_builds_in_that_order_and_hands_the_arms_back_by_what_they_are() {
    for first_on in [true, false] {
        let mut built = Vec::new();
        let arms = audit_wire::in_order(first_on, |on| {
            built.push(on);
            if on { "on" } else { "off" }
        });
        assert_eq!(built, vec![first_on, !first_on], "the arms were not built in the order asked for");
        assert_eq!(arms, ["on", "off"], "with the {} arm built first", if first_on { "on" } else { "off" });
    }
}
