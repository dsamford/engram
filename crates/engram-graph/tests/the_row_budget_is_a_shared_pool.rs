#![allow(non_snake_case)]
//! The row budget is a SHARED POOL, not a per-statement grant.
//!
//! Before this, `row_budget` was handed in full to every concurrent statement.
//! The server derives it from the cgroup ceiling (`ceiling / 4 / 96 B`), so at
//! the 160Gi benchmark machine four concurrent statements were entitled to the whole
//! container and 32 to EIGHT TIMES it. That over-commit OOM-killed two bench
//! pods on 2026-09-11, and bounding the budget by hand closed only half the SF10
//! write-path gap (0.27 -> 0.55 of SF3).
//!
//! It cannot be fixed by dividing harder up front: LSQB q7 at SF10 needs
//! 447,392,426 rows, which is EXACTLY what 160Gi derives, so any constant that
//! bounds 8 concurrent statements refuses q7
//! (engram-server/tests/the_row_budget_cannot_bound_concurrency_and_admit_q7.rs
//! proves no divisor in 1..=64 satisfies both). Dividing by the statements
//! ACTUALLY IN FLIGHT satisfies both, and that is what these tests pin.
//!
//! The share is a pure function of the budget and the statements sharing it
//! (`row_budget_share`); which statements share it — a realm's own, never
//! every tenant's — is `a_busy_realm_does_not_shrink_another_realms_row_budget`'s.

use engram_graph::interp::row_budget_share;

/// q7 at SF10, live-verified, and exactly what a 160Gi container derives.
const Q7_ROWS: usize = 447_392_426;

#[test]
fn one_statement_alone_still_gets_the_whole_pool() {
    // REQUIREMENT A. q7 ran with no flag at SF10 and must continue to: alone, a
    // statement's share is the entire configured grant.
    for n in [0usize, 1] {
        let share = row_budget_share(Q7_ROWS, n);
        assert_eq!(
            share, Q7_ROWS,
            "with {n} in flight a statement must keep the whole pool, else q7 regresses"
        );
    }
}

#[test]
fn n_concurrent_statements_cannot_exceed_the_pool() {
    // REQUIREMENT B, the one that was violated. The SUM of every in-flight
    // statement's share must not exceed the configured grant.
    for n in [2usize, 4, 8, 16, 32, 64] {
        let share = row_budget_share(Q7_ROWS, n);
        let committed = share.saturating_mul(n);
        assert!(
            committed <= Q7_ROWS,
            "{n} statements x {share} rows = {committed} exceeds the pool of {Q7_ROWS}"
        );
        println!("{n:>3} in flight: share {share:>12}, committed {committed:>13} of {Q7_ROWS}");
    }
}

#[test]
fn the_share_never_falls_to_zero() {
    // A statement that materialises a handful of rows must not be refused just
    // because the server is busy — the floor keeps trivial work servable.
    let share = row_budget_share(Q7_ROWS, 100_000);
    assert!(share > 0, "the share must never reach zero");
    assert!(
        share >= 1_000_000.min(Q7_ROWS),
        "the floor must hold at extreme concurrency (got {share})"
    );
}

#[test]
fn a_tiny_configured_budget_is_never_raised_by_the_floor() {
    // The floor is `min(MIN_SHARED_SHARE, configured)`, so a deliberately tiny
    // budget stays tiny: the pool may never hand out MORE than was configured,
    // which would be the floor quietly overriding an operator's choice.
    let configured = 1_000usize;
    for n in [1usize, 2, 32] {
        let share = row_budget_share(configured, n);
        assert!(
            share <= configured,
            "with {n} in flight the share {share} exceeded the configured {configured}"
        );
    }
}
