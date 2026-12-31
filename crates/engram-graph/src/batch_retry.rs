//! `CALL { .. } IN TRANSACTIONS ON ERROR RETRY`: whether a batch another
//! session's commit undid is tried again, and the wait before it is.
//!
//! - THE TIME IS THE STATEMENT'S, shared by all its batches and spent by none but
//!   those tried again: from a batch's first conflict to its end, the waits and
//!   the repeats' own runs both ([`Repeats`]), [`MOST_SECONDS`] at the most. Once
//!   it is spent a batch is still tried again once, as one with no time at all is.
//! - The waits double, from [`FIRST_MS`] to [`LONGEST_MS`], each with a part that
//!   differs between two that wait: those that lost to each other would else meet
//!   again at once.
//! - A WAIT SLEEPS ON AN ENGINE WORKER. It looks every [`LOOKS_EVERY_MS`] whether
//!   its statement was stopped, and it is refused where half the workers wait
//!   already ([`crate::waits::place`]): that statement ends with the
//!   conflict, saying why, whatever its THEN says.
//! - It holds nothing a commit waits for: the batch's transaction is undone
//!   before it, and the next is opened after it.
//!
//! Without RETRY a conflict is tried again at once, and by a count.

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use engram_cypher::Value;
use engram_observe::counted;

use crate::stmt_memory::process_ms;
use crate::{Graph, GraphError, RunError};

/// The most a statement may ask for.
const MOST_SECONDS: f64 = 300.0;
/// What it has where it says no time.
const UNLESS_GIVEN_MS: u64 = 30_000;
const FIRST_MS: u64 = 1;
const LONGEST_MS: u64 = 1_000;
const LOOKS_EVERY_MS: u64 = 10;

thread_local! {
    static WAITED: Cell<bool> = const { Cell::new(false) };
}

/// Run `f`, a statement, and say whether a batch of it waited to be tried again,
/// or was refused the wait. Such a statement has had its time: an adapter that
/// ran it again after a conflict would give it that time once more, as often as
/// it runs one again.
pub fn noting_waits_to_retry<R>(f: impl FnOnce() -> R) -> (R, bool) {
    WAITED.with(|w| w.set(false));
    let r = f();
    (r, WAITED.with(|w| w.replace(false)))
}

/// The time a statement asked for, in milliseconds.
pub(crate) fn asked_ms(given: Option<&Value>) -> Result<u64, RunError> {
    let seconds = match given {
        None => return Ok(UNLESS_GIVEN_MS),
        Some(Value::Int(n)) => *n as f64,
        Some(Value::Float(x)) => *x,
        Some(_) => f64::NAN,
    };
    if !(0.0..=MOST_SECONDS).contains(&seconds) {
        return Err(RunError::Semantic(format!(
            "Invalid input. The time to retry for must be a number of seconds from 0 to {MOST_SECONDS}."
        )));
    }
    // One that is not none is not taken for none.
    Ok(((seconds * 1_000.0).round() as u64).max(u64::from(seconds > 0.0)))
}

/// What a statement has spent on trying batches again, in milliseconds.
#[derive(Debug, Default)]
pub(crate) struct Repeats {
    /// On those that have ended.
    spent: u64,
    /// When the one under way first met a conflict.
    since: Option<u64>,
}

impl Repeats {
    /// Whether a batch that met a conflict is tried again after `tries` repeats:
    /// answered once it has waited, where it waits. `for_ms`: RETRY's time,
    /// `None` without one, where `limit` attempts are made.
    pub(crate) fn again(&mut self, graph: &Graph, tries: u32, limit: u32, for_ms: Option<u64>) -> Result<bool, RunError> {
        let Some(for_ms) = for_ms else {
            return Ok(tries + 1 < limit);
        };
        let now = process_ms();
        let on_this = now.saturating_sub(*self.since.get_or_insert(now));
        let left = for_ms.saturating_sub(self.spent.saturating_add(on_this));
        if tries > 0 && left == 0 {
            counted!("interp.a batch was not tried again: its statement's time for it was up");
            return Ok(false);
        }
        // Its snapshot would keep every version since from being let go of for
        // as long as it waits.
        if graph.in_txn() {
            return Err(GraphError::Txn("a batch would wait to be tried again with its transaction open".into()).into());
        }
        WAITED.with(|w| w.set(true));
        let Some(_place) = crate::waits::place() else {
            counted!("interp.a batch was not tried again: half the workers wait");
            return Err(GraphError::TooManyWait.into());
        };
        counted!("interp.a batch waited to be tried again");
        if wait(pause_ms(tries).min(left.max(FIRST_MS)), &crate::cancel::cancel_requested) {
            crate::cancel::check()?;
        }
        Ok(true)
    }

    /// The batch has ended, committed or given up: what comes before the next
    /// one's conflict is not spent.
    pub(crate) fn ended(&mut self) {
        if let Some(since) = self.since.take() {
            self.spent = self.spent.saturating_add(process_ms().saturating_sub(since));
        }
    }
}

/// The wait before the repeat after `tries` of them.
fn pause_ms(tries: u32) -> u64 {
    static DRAWS: AtomicU64 = AtomicU64::new(0);
    let top = (FIRST_MS << tries.min(16)).min(LONGEST_MS);
    let least = top.div_ceil(2);
    least + crate::hnsw::splitmix(DRAWS.fetch_add(1, Relaxed)) % (top - least + 1)
}

/// Sleep for `ms`, or until `stopped`: whether it was.
fn wait(ms: u64, stopped: &dyn Fn() -> bool) -> bool {
    let until = process_ms().saturating_add(ms);
    let (nobodys, never) = (Mutex::new(()), Condvar::new());
    loop {
        if stopped() {
            return true;
        }
        let left = until.saturating_sub(process_ms());
        if left == 0 {
            return false;
        }
        let held = nobodys.lock().unwrap_or_else(|e| e.into_inner());
        drop(never.wait_timeout(held, Duration::from_millis(left.min(LOOKS_EVERY_MS))));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::waits::{Waits, here_for_test, place};
    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    fn graph() -> Graph {
        Graph::new(Store::new(), Realm(1), Namespace(1))
    }

    #[test]
    fn the_time_is_a_number_of_seconds_up_to_five_minutes() {
        for (given, ms) in [
            (None, 30_000),
            (Some(Value::Int(0)), 0),
            (Some(Value::Int(300)), 300_000),
            (Some(Value::Float(0.007)), 7),
            (Some(Value::Float(0.000_1)), 1),
        ] {
            assert_eq!(asked_ms(given.as_ref()).expect("a time"), ms, "{given:?}");
        }
        let none = [
            Value::Int(-1),
            Value::Int(301),
            Value::Int(i64::MAX),
            Value::Float(-0.5),
            Value::Float(300.001),
            Value::Float(f64::NAN),
            Value::Float(f64::INFINITY),
            Value::Str("3".into()),
            Value::Null,
        ];
        for given in none {
            assert!(asked_ms(Some(&given)).is_err(), "taken for a time to retry for: {given:?}");
        }
    }

    #[test]
    fn the_waits_double_up_to_a_second_and_differ() {
        for (tries, least, most) in [(0, 1, 1), (1, 1, 2), (4, 8, 16), (9, 256, 512), (10, 500, 1_000), (90, 500, 1_000)] {
            for _ in 0..50 {
                let ms = pause_ms(tries);
                assert!((least..=most).contains(&ms), "after {tries} repeats a wait of {ms} ms");
            }
        }
        let first = pause_ms(20);
        assert!((0..50).any(|_| pause_ms(20) != first), "every wait is the same");
    }

    #[test]
    fn a_wait_looks_whether_its_statement_was_stopped() {
        let looks = Cell::new(0u32);
        let began = process_ms();
        let stopped = wait(5_000, &|| {
            looks.set(looks.get() + 1);
            looks.get() == 4
        });
        assert!(stopped, "a stop during the wait was not heard");
        assert!(process_ms() - began < 4_000, "the wait was slept out before the stop was heard");
        assert!(!wait(1, &|| false));
    }

    /// Half the workers wait: the next statement ends with the conflict, and waits for no
    /// place. One is free again once a wait has ended.
    #[test]
    fn no_more_than_half_the_workers_wait() {
        static OF_THREE: Waits = Waits::new();
        OF_THREE.serve(3);
        here_for_test(&OF_THREE);
        let g = graph();
        let mut repeats = Repeats::default();
        assert!(matches!(repeats.again(&g, 0, 1, Some(0)), Ok(true)), "one of three may wait");
        let held = place().expect("a place");
        let (r, waited) = noting_waits_to_retry(|| repeats.again(&g, 0, 1, Some(0)));
        assert!(
            matches!(r, Err(RunError::Graph(GraphError::TooManyWait))) && waited,
            "a second of three workers waited: {r:?}"
        );
        let told = GraphError::TooManyWait.to_string();
        assert!(told.contains("half of the server's workers wait") && told.contains("run the query again"), "{told}");
        drop(held);
        assert!(matches!(repeats.again(&g, 0, 1, Some(0)), Ok(true)));
        assert_eq!(OF_THREE.now(), 0, "a place was not given back");
    }

    #[test]
    fn without_retry_a_count_decides_and_nothing_waits() {
        let g = graph();
        let mut repeats = Repeats::default();
        let (r, waited) = noting_waits_to_retry(|| [0, 1, 2].map(|tries| repeats.again(&g, tries, 3, None).expect("no wait")));
        assert_eq!((r, waited, repeats.since), ([true, true, false], false, None));
    }
}
