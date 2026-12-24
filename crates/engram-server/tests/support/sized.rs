//! The size of a statement that runs about as long as a test needs it to,
//! on this machine and in this build (ledger L-1673):
//! `what_a_session_was_given_is_answered_or_its_connection_closed`,
//! `a_close_waits_its_grace_for_a_running_statement_and_then_cancels_it` and
//! `a_writer_and_a_new_connection_are_answered_while_reads_hold_every_worker`
//! include this file by path.
//!
//! A test that needs a statement still running at some moment sizes it by
//! running it. Doubling its size until a run took long enough lands
//! anywhere from the mark to four times it when the statement's cost grows
//! as the square of its size, by which side of a doubling this machine's
//! rate falls: on one host the same binaries ran a 1.5 s statement for
//! 3.55 s or for 13 s, eleven seconds of noise in a suite's time that hid
//! any real change in these files. Sized from the rate of a run long enough
//! to read one, it lands a quarter past the mark.

#![allow(dead_code)]

use std::time::Duration;

/// How far past the mark a size read from a run's rate is aimed, so the
/// next run of it is the mark at least for all the noise between two runs.
const AIM: f64 = 1.25;

/// A run shorter than this share of the mark is too short to read a rate
/// from: the next is twice its size, and under half the mark's cost (four
/// times a run under an eighth of it), so probing never overshoots.
const READABLE: u32 = 8;

/// The size of a statement whose cost grows as the square of its size that
/// runs for at least `at_least`, sized from `first` and no larger than
/// `most`: `took(n)` runs the statement at size `n` and says how long it
/// took. Returns the size and how long its last run took.
///
/// Runs shorter than an eighth of the mark double the size. A longer one
/// that is still short of the mark gives the rate, and the next size is
/// the one that rate runs [`AIM`] times the mark in; should noise leave that
/// run short of it too, its rate sizes the next. So the last run is between
/// the mark and a quarter past it, give or take one run's noise, where
/// doubling left it anywhere up to four times the mark.
pub fn quadratic_size(at_least: Duration, first: u32, most: u32, took: impl FnMut(u32) -> Duration) -> (u32, Duration) {
    sized_by(at_least, first, most, took, f64::sqrt)
}

/// [`quadratic_size`] for a statement whose cost grows in step with its
/// size: a transaction's `COMMIT` of `n` writes, say.
pub fn linear_size(at_least: Duration, first: u32, most: u32, took: impl FnMut(u32) -> Duration) -> (u32, Duration) {
    sized_by(at_least, first, most, took, std::convert::identity)
}

/// The sizing both share: `root` takes the ratio of the cost wanted to the
/// cost read to the ratio of the sizes.
fn sized_by(
    at_least: Duration,
    first: u32,
    most: u32,
    mut took: impl FnMut(u32) -> Duration,
    root: impl Fn(f64) -> f64,
) -> (u32, Duration) {
    let mut n = first.max(1);
    loop {
        let t = took(n);
        if t >= at_least || n >= most {
            return (n, t);
        }
        let next = if t < at_least / READABLE {
            n.saturating_mul(2)
        } else {
            let scale = root(at_least.as_secs_f64() * AIM / t.as_secs_f64());
            ((f64::from(n) * scale).ceil() as u32).max(n + 1)
        };
        n = next.min(most);
    }
}
