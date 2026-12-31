//! What a memo of a run holds, on the meter of the statement it is kept for.
//!
//! A MEMO IS ONLY SPEED, SO IT NEVER COSTS ITS STATEMENT ITS ANSWER. It is told what it will
//! hold before it holds it, and may not where the statement would stand past three quarters
//! of its share with it: the entry is then not kept, and the rows walk as they would have
//! without a memo. And where a sizing would refuse the statement all the same, what this
//! thread keeps goes first, and the sizing looks again ([`give_up_where`]). A row that is
//! reading an entry then reads it to its end: off its statement's meter, whose share is for
//! its rows, and on the server's total until the row is done, so that the reclaim and every
//! other sizing know of it ([`SharedHeld`]).
//!
//! What another thread of the statement keeps is out of this one's reach. The quarter that
//! no memo takes is what stands between it and a refusal.

use std::cell::Cell;
use std::sync::{Arc, Mutex};

use engram_observe::counted;

use crate::stmt_memory::{Charge, OnTheTotal};

/// A memo that grows an entry at a time tells its meter of so many bytes at once: what it
/// holds untold is under this.
const TOLD_AT: u64 = 64 * 1024;

thread_local! {
    /// Whether a memo of this thread's is charged to a statement, or was since they last went.
    static STANDS: Cell<bool> = const { Cell::new(false) };
}

/// What one memo, or one entry of it, holds: given back as it is dropped. Where nothing
/// meters the statement it counts nothing, and everything may be held.
#[derive(Debug)]
pub(crate) struct MemoHeld {
    charge: Charge,
    /// What the meter was told of.
    told: u64,
    sum: u64,
    /// Given up, what the meter was told of stands here until this is dropped.
    _given_up: Option<OnTheTotal>,
}

impl MemoHeld {
    pub(crate) fn new() -> MemoHeld {
        MemoHeld {
            charge: Charge::new(),
            told: 0,
            sum: 0,
            _given_up: None,
        }
    }

    /// An entry of `bytes`, told at once: `None` where it is not to be kept.
    pub(crate) fn of(bytes: u64) -> Option<MemoHeld> {
        let mut held = MemoHeld::new();
        held.sum = bytes;
        held.tell().then_some(held)
    }

    /// Whether anything is counted: what holds nothing to a bound needs no sizing.
    pub(crate) fn counting(&self) -> bool {
        self.charge.counting()
    }

    /// Whether it may hold `bytes` more. Where not, it holds what it did.
    pub(crate) fn more(&mut self, bytes: u64) -> bool {
        let was = self.sum;
        self.sum = was.saturating_add(bytes);
        if self.sum - self.told < TOLD_AT || self.tell() {
            return true;
        }
        self.sum = was;
        false
    }

    fn tell(&mut self) -> bool {
        if !self.charge.counting() {
            return true;
        }
        if !self.charge.hold_for_a_memo(self.sum - self.told) {
            return false;
        }
        self.told = self.sum;
        STANDS.with(|s| s.set(true));
        true
    }

    /// Off its statement's meter, and on the server's total for as long as it is held.
    /// Once: whoever gives an entry up has taken it out of its memo, and a second time would
    /// put nothing where its bytes stand.
    fn give_up(&mut self) {
        debug_assert!(self._given_up.is_none(), "an entry of a memo is given up twice");
        self._given_up = self.charge.pass_on();
    }
}

/// What a memo's entry holds, shared with the rows that read the entry: whichever lets go of
/// it last gives it back.
#[derive(Debug, Clone)]
pub(crate) struct SharedHeld(Arc<Mutex<MemoHeld>>);

impl SharedHeld {
    pub(crate) fn new(held: MemoHeld) -> SharedHeld {
        SharedHeld(Arc::new(Mutex::new(held)))
    }

    /// The memo lets go of the entry for its statement's rows: what a row still reads of it is
    /// the statement's no longer, and on the server's total until that row is done.
    pub(crate) fn give_up(&self) {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).give_up();
    }
}

/// A sizing is about to judge the statement on this thread: where it would be `refused`, the
/// memos the thread keeps for it go first.
pub(crate) fn give_up_where(refused: impl FnOnce() -> bool) {
    if STANDS.with(Cell::get) && refused() {
        counted!("interp.a run's memos were given up for its statement's rows");
        // One in use further up the stack stays, and is asked for again.
        let all = crate::interp::let_go_of_run_memos();
        STANDS.with(|s| s.set(!all));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, alone, test_meter, with_meter};
    use std::sync::atomic::Ordering::Relaxed;

    const MIB: u64 = 1024 * 1024;

    /// A pool and a share of `bytes`, put back however the test ends.
    struct Pool(u64, u64);

    impl Pool {
        fn of(bytes: u64) -> Pool {
            Pool(STATEMENT_POOL.swap(bytes, Relaxed), STATEMENT_SHARE_FLOOR.swap(bytes, Relaxed))
        }
    }

    impl Drop for Pool {
        fn drop(&mut self) {
            STATEMENT_POOL.store(self.0, Relaxed);
            STATEMENT_SHARE_FLOOR.store(self.1, Relaxed);
        }
    }

    #[test]
    fn a_memo_holds_no_more_than_leaves_a_quarter_of_the_share() {
        let _alone = alone();
        let _pool = Pool::of(8 * MIB);
        let meter = test_meter(36);
        with_meter(Some(Arc::clone(&meter)), || {
            let mut memo = MemoHeld::new();
            assert!(memo.more(5 * MIB), "five of eight fit");
            assert!(!memo.more(2 * MIB), "a memo leaves a quarter of the share alone");
            assert_eq!(meter.held(), 5 * MIB, "what was not kept is not charged");
            assert!(memo.more(MIB), "and what fits after it is");
            assert!(MemoHeld::of(MIB).is_none());
            // Little by little it is told all the same.
            drop(memo);
            assert_eq!(meter.held(), 0, "a memo let go of gives its charge back");
            let mut memo = MemoHeld::new();
            assert!((0..1_000).all(|_| memo.more(1_000)));
            assert!(meter.held() > 1_000_000 - TOLD_AT, "told {} of a million", meter.held());
        });
        // Where nothing is metered nothing is counted, and everything is kept.
        let mut free = MemoHeld::new();
        assert!(!free.counting() && free.more(u64::MAX) && MemoHeld::of(u64::MAX).is_some());
    }

    #[test]
    fn a_sizing_that_would_be_refused_takes_the_memos_room_first() {
        let _alone = alone();
        let _pool = Pool::of(8 * MIB);
        let meter = test_meter(37);
        with_meter(Some(Arc::clone(&meter)), || {
            crate::interp::keep_a_run_memo_for_test(MemoHeld::of(5 * MIB).expect("five of eight fit"));
            let mut rows = Charge::new();
            assert!(rows.set(6 * MIB).is_ok(), "a statement is not refused for what a memo of its own holds");
            assert_eq!(meter.held(), 6 * MIB, "the memo went");
            // The control: rows past the share are refused.
            assert!(rows.set(9 * MIB).is_err());
        });
    }
}
