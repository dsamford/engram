//! How long a purge of the store's history has been owed
//! (`counters::HISTORY_PURGE_OWED_MS`).
//!
//! The store folds every purge that is asked into the one it owes, so there
//! is one age: from the first note that found one owed, or from the last
//! purge that finished, which served all that was asked before it began. The
//! statement watchdog takes the notes, on a thread that runs no purge: one
//! that hangs grows old here.
//!
//! **And one that nobody tries is asked again.** The maintenance tries a pass
//! that failed again by itself. One that ended without saying how, as by a
//! panic, it hears nothing of: that purge would wait for somebody's next one
//! or for the next start. The watchdog sees it, owed and in nobody's hand
//! ([`PurgeHand`]), and has it asked again after a pause that grows
//! ([`PurgeAgain`]). It only sets a mark: the maintenance asks, since asking
//! writes to the disk, and no time limit may wait for that.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// How long a purge is in nobody's hand before it is asked again, the first
/// time; doubled at each.
const PAUSE_MS: u64 = 60_000;

/// The longest such pause.
const PAUSE_MOST_MS: u64 = 60 * 60_000;

/// What the maintenance has in hand of the purge that is owed, and what the
/// watchdog asks of it.
#[derive(Debug, Default)]
pub(crate) struct PurgeHand {
    /// A pass runs, or the maintenance tries one by itself once its wait is
    /// over.
    in_hand: AtomicBool,
    /// A paged merge runs on its own thread, a purge's or another.
    merging: Arc<AtomicBool>,
    /// The try the watchdog asks for, by its number; 0 for none.
    again: AtomicU32,
}

impl PurgeHand {
    /// The flag of a running paged merge, the maintenance's to set.
    pub(crate) fn merging(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.merging)
    }

    /// The maintenance says at each wake whether it has the purge in hand.
    /// What it handed to a merge stays so while the merge runs.
    pub(crate) fn has(&self, now: bool) {
        let still = self.in_hand.load(Ordering::Acquire) && self.merging.load(Ordering::Acquire);
        self.in_hand.store(now || still, Ordering::Release);
    }

    /// Whether nobody runs a purge or is about to.
    pub(crate) fn is_empty(&self) -> bool {
        !self.in_hand.load(Ordering::Acquire) && self.again.load(Ordering::Acquire) == 0
    }

    pub(crate) fn merges(&self) -> bool {
        self.merging.load(Ordering::Acquire)
    }

    /// Have the maintenance ask for the purge again, for the `n`th time.
    pub(crate) fn ask_again(&self, n: u32) {
        self.again.store(n, Ordering::Release);
    }

    /// The try that was asked for since this was last called.
    pub(crate) fn asked_again(&self) -> Option<u32> {
        Some(self.again.swap(0, Ordering::AcqRel)).filter(|n| *n > 0)
    }
}

/// Whether a purge is owed that nobody runs, is about to run, or will ask for:
/// one whose caller still works is that caller's, and has only an age. `None`
/// while what is owed is being changed.
pub(crate) fn is_lost(store: &engram_store::Store, hand: &PurgeHand) -> Option<bool> {
    let due = store.owes_a_history_purge_that_is_due()?;
    Some(due && hand.is_empty() && !store.history_purge_asked())
}

/// When a purge in nobody's hand is asked again.
#[derive(Debug, Default)]
pub(crate) struct PurgeAgain {
    /// Since when it is in nobody's hand.
    since: Option<u64>,
    /// How often this one was asked again.
    tries: u32,
    /// The purges finished as of the last note.
    finished: u64,
}

impl PurgeAgain {
    /// The pause before the next try.
    fn pause(&self) -> u64 {
        (PAUSE_MS << self.tries.min(6)).min(PAUSE_MOST_MS)
    }

    /// Note at `at_ms` whether a purge is owed and in nobody's hand (`lost`)
    /// and how many have finished, and say which try is due, if one is.
    /// `may`: no merge runs and the server does not stop; until then a try
    /// that is due waits.
    pub(crate) fn note(&mut self, lost: bool, finished: u64, may: bool, at_ms: u64) -> Option<u32> {
        if finished != self.finished {
            *self = PurgeAgain { finished, ..PurgeAgain::default() };
        }
        if !lost {
            self.since = None;
            return None;
        }
        let since = *self.since.get_or_insert(at_ms);
        if !may || at_ms.saturating_sub(since) < self.pause() {
            return None;
        }
        self.since = None;
        self.tries = self.tries.saturating_add(1);
        Some(self.tries)
    }
}

/// Since when a purge is owed, by the server's monotonic milliseconds.
#[derive(Debug, Default)]
pub(crate) struct PurgeAge {
    since: Option<u64>,
    /// The purges finished as of the last note.
    finished: u64,
}

impl PurgeAge {
    /// Note at `at_ms` whether a purge is owed and how many have finished,
    /// and say for how many milliseconds one has been owed: at least 1 while
    /// one is, 0 while none is.
    pub(crate) fn note(&mut self, owed: bool, finished: u64, at_ms: u64) -> u64 {
        if !owed || finished != self.finished {
            self.since = None;
            self.finished = finished;
        }
        if !owed {
            return 0;
        }
        at_ms.saturating_sub(*self.since.get_or_insert(at_ms)).max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_age_grows_while_a_purge_is_owed_and_begins_anew_once_one_finishes() {
        let mut age = PurgeAge::default();
        assert_eq!(age.note(false, 0, 1_000), 0);
        assert_eq!(age.note(true, 0, 2_000), 1, "one just owed");
        assert_eq!(age.note(true, 0, 9_000), 7_000, "one that is not done grows old");
        // It is done, and another was asked meanwhile.
        assert_eq!(age.note(true, 1, 10_000), 1);
        assert_eq!(age.note(true, 1, 12_000), 2_000);
        assert_eq!(age.note(false, 2, 13_000), 0);
        assert_eq!(age.note(true, 2, 20_000), 1, "one owed again counts from now");
    }

    #[test]
    fn a_purge_in_nobodys_hand_is_asked_again_after_pauses_that_grow_to_an_hour() {
        let mut again = PurgeAgain::default();
        let mut now = 1_000;
        for (n, minutes) in (1u32..).zip([1u64, 2, 4, 8, 16, 32, 60, 60]) {
            assert_eq!(again.note(true, 0, true, now), None, "try {n} came at once");
            now += minutes * 60_000;
            assert_eq!(again.note(true, 0, true, now - 1), None, "try {n} came before its pause was over");
            assert_eq!(again.note(true, 0, true, now), Some(n), "try {n} did not come after {minutes} minute(s)");
        }
        // One finished: the next that is lost waits a minute again.
        assert_eq!(again.note(true, 1, true, now), None);
        assert_eq!(again.note(true, 1, true, now + 60_000), Some(1), "a purge done did not set the pause back");
        // Somebody has it in hand again: the pause begins anew.
        assert_eq!(again.note(true, 1, true, now + 61_000), None);
        assert_eq!(again.note(false, 1, true, now + 120_000), None);
        assert_eq!(again.note(true, 1, true, now + 200_000), None, "one somebody had in hand was asked again");
    }

    #[test]
    fn no_try_comes_beside_a_merge_or_as_the_server_stops() {
        let mut again = PurgeAgain::default();
        for at in [0, 60_000, 600_000] {
            assert_eq!(again.note(true, 0, false, at), None, "a purge was asked again beside a merge or a stop");
        }
        let after = again.note(true, 0, true, 601_000);
        assert_eq!(after, Some(1), "one that was due does not come once the merge is over");
    }

    #[test]
    fn a_purge_is_in_hand_until_its_merge_has_ended() {
        let hand = PurgeHand::default();
        assert!(hand.is_empty());
        hand.has(true);
        hand.merging().store(true, Ordering::Release);
        hand.has(false);
        assert!(!hand.is_empty() && hand.merges(), "a purge whose merge runs is in nobody's hand");
        // It ended, by whatever way: the next wake finds it in nobody's.
        hand.merging().store(false, Ordering::Release);
        hand.has(false);
        assert!(hand.is_empty());
        hand.ask_again(2);
        assert!(!hand.is_empty(), "one asked again is asked twice");
        assert_eq!((hand.asked_again(), hand.asked_again()), (Some(2), None));
    }

    const A: (engram_key::Realm, engram_key::Namespace) = (engram_key::Realm(1), engram_key::Namespace(1));
    const B: (engram_key::Realm, engram_key::Namespace) = (engram_key::Realm(2), engram_key::Namespace(1));

    /// A store with the watchdog's look and the maintenance's pass over it, on
    /// a clock of the test's own.
    struct Watched {
        store: engram_store::Store,
        hand: PurgeHand,
        again: PurgeAgain,
        now: u64,
        /// The times a purge was taken for lost and asked again.
        asked_again: u32,
        folds: u64,
    }

    impl Watched {
        fn new() -> Watched {
            Watched {
                store: engram_store::Store::new(),
                hand: PurgeHand::default(),
                again: PurgeAgain::default(),
                now: 1_000,
                asked_again: 0,
                folds: 0,
            }
        }

        fn minutes(&mut self, n: u64) {
            for _ in 0..n * 6 {
                self.now += 10_000;
                let lost = is_lost(&self.store, &self.hand).expect("nobody changes it meanwhile");
                if let Some(n) = self.again.note(lost, self.folds, true, self.now) {
                    self.asked_again += 1;
                    self.hand.ask_again(n);
                }
                if self.hand.asked_again().is_some() {
                    self.store.request_history_purge_again();
                }
                if self.store.take_history_purge() {
                    let pass = self.store.history_purge_pass();
                    let _ = self.store.compact_all();
                    assert!(self.store.history_purge_done(pass), "nothing pins a point below it");
                    self.folds += 1;
                }
            }
        }
    }

    #[test]
    fn a_purge_whose_caller_still_works_is_not_lost() {
        let mut w = Watched::new();
        let owed = w.store.owe_history_purge_of(A.0, A.1);
        w.minutes(30);
        assert_eq!((w.asked_again, w.folds), (0, 0), "a purge was taken for lost while its caller still works");
        assert_eq!(w.store.owes_history_purge(), Some(true), "its age is still to be seen");
        owed.ask();
        w.minutes(30);
        assert_eq!((w.asked_again, w.folds), (0, 1), "a caller that is done asks once, and one pass serves it");
        assert_eq!(w.store.owes_history_purge(), Some(false));
    }

    /// A caller that goes without asking has asked: what it owes asks as it is
    /// dropped, by an error's way out and by a panic's.
    #[test]
    fn a_caller_that_fails_or_panics_has_asked() {
        fn work(store: &engram_store::Store, how: &str) -> Result<(), String> {
            let owed = store.owe_history_purge_of(A.0, A.1);
            match how {
                "fails" => return Err("the test's own".into()),
                "panics" => panic!("the test's own"),
                _ => {}
            }
            owed.ask();
            Ok(())
        }
        for how in ["fails", "panics"] {
            let mut w = Watched::new();
            let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&w.store, how)));
            assert!(!matches!(ended, Ok(Ok(()))), "the premise: a caller that {how} does not reach its ask");
            assert!(w.store.history_purge_asked(), "a caller that {how} leaves its purge to nobody");
            w.minutes(30);
            assert_eq!((w.asked_again, w.folds), (0, 1), "the purge of a caller that {how} is not served once");
            assert_eq!(w.store.owes_history_purge(), Some(false));
        }
    }

    /// One caller's long work hides no other graph's purge that is lost.
    #[test]
    fn a_purge_lost_beside_a_caller_that_works_is_asked_again() {
        let mut w = Watched::new();
        let owed = w.store.owe_history_purge_of(A.0, A.1);
        w.store.request_history_purge_of(B.0, B.1);
        assert!(w.store.take_history_purge(), "a pass took it, and ended without a word");
        w.minutes(30);
        assert_eq!((w.asked_again, w.folds), (1, 1), "a purge lost beside a caller that works is asked again once");
        owed.ask();
        w.minutes(30);
        assert_eq!((w.asked_again, w.folds), (1, 2));
    }
}
