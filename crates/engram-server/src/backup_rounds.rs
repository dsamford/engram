//! When a backup schedule's next round is tried, and what it waits for.
//!
//! **A round refused is tried again within the hour.** One with no room for
//! its copy, or that waited for a paged merge in vain, is tried again after
//! five minutes, and after a pause twice as long each time, up to an hour
//! ([`Calendar`]). The next regular round stays due when it was. One that then
//! finishes puts the next a period after itself, as any round that finishes.
//!
//! **A round waits for a paged merge.** While one runs, the store's volume
//! holds what it reads and what it writes; both are there until it has ended.
//! A round due meanwhile begins once it has, and waits [`MERGE_WAIT_MOST`] at
//! the most ([`wait_out_the_merge`]). A merge that runs waits for no round.
//!
//! **A paged merge leaves a round its room.** One that begins while a round is
//! due within the hour asks its volume for the backups' reserve too, and while
//! a round runs for the copy as well; without that room it is put off
//! ([`MergesBesideRounds`]). An urgent one goes ahead and says so ([`Urgent`]):
//! a history purge, a store of too many segments, or one put off for
//! [`PUT_OFF_MOST_MS`].
//!
//! **Neither waits for the other without an end.** A round waits only for a
//! merge that runs, and a merge that runs waits for nothing; one that is put
//! off does not run, so no round waits for it. Which of two goes first is
//! settled under one lock, and both waits have a bound of their own.
//!
//! **A backup asked for by hand is seen as a round that runs**, from the moment
//! it is asked for until it has ended ([`AskedByHand`]). It waits for no merge.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// The first pause before a refused round is tried again; doubled at each.
const PAUSE_MS: u64 = 5 * 60_000;

/// The longest such pause.
const PAUSE_MOST_MS: u64 = 60 * 60_000;

/// The longest a round waits for a paged merge to end.
pub(crate) const MERGE_WAIT_MOST: Duration = Duration::from_secs(2 * 3600);

/// How often a waiting round asks whether the merge has ended.
const MERGE_ASKED_EVERY: Duration = Duration::from_secs(5);

/// A round due within this holds a merge to the reserve.
const DUE_SOON_MS: u64 = 60 * 60_000;

/// A round this long past its moment, and not begun, holds no merge: a round
/// waits for a merge for less.
const PAST_DUE_MS: u64 = 3 * 60 * 60_000;

/// The longest a merge is put off for the sake of rounds.
const PUT_OFF_MOST_MS: u64 = 3 * 60 * 60_000;

/// So many times the segments that ask for a merge (`--compact-after`) make
/// one urgent: every read looks into each segment.
const URGENT_SEGMENTS: usize = 4;

/// Why the schedule's last round did not back the store up, in the order of
/// [`NOT_RUN`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotRun {
    /// It did, or a backup asked for by statement was running; or none was
    /// due yet.
    No = 0,
    /// The backups' volume has no room for it, or its room cannot be read.
    Room = 1,
    /// A paged merge ran for as long as a round waits for one.
    Merge = 2,
    /// It was begun and failed, or could not be begun for another reason.
    Failed = 3,
}

/// The name each [`NotRun`] has as a metric's label.
pub(crate) const NOT_RUN: [&str; 4] = ["none", "room", "merge", "failed"];

/// When a schedule's rounds are due, by the server's clock in Unix
/// milliseconds. It reads no clock: each call is told the moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Calendar {
    every_ms: u64,
    /// The next regular round.
    regular_ms: u64,
    /// The next try: the regular round, or an earlier one of a refused round.
    due_ms: u64,
    /// Rounds refused, one after another.
    refused: u32,
}

/// What a round's end adds to the figures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tally {
    /// The round that was due had not backed the store up when its first try
    /// ended: once a round, however often it is tried again.
    pub(crate) failed: bool,
    /// This was a later try of a round that was refused.
    pub(crate) tried_again: bool,
}

impl Calendar {
    /// A schedule that starts at `now_ms` with its first round `first` away.
    pub(crate) fn starting(now_ms: u64, first: Duration, every: Duration) -> Calendar {
        let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let due_ms = now_ms.saturating_add(ms(first));
        Calendar { every_ms: ms(every), regular_ms: due_ms, due_ms, refused: 0 }
    }

    /// When the next try is due.
    pub(crate) fn due_ms(&self) -> u64 {
        self.due_ms
    }

    /// How long from `now_ms` until then: never more than a period, so a
    /// clock set back holds no round up for longer.
    pub(crate) fn wait(&self, now_ms: u64) -> Duration {
        Duration::from_millis(self.due_ms.saturating_sub(now_ms).min(self.every_ms))
    }

    /// The round that was due has ended, at `now_ms`: it `finished`, or did
    /// not, for `why`.
    pub(crate) fn after(&mut self, now_ms: u64, finished: bool, why: NotRun) -> Tally {
        let first = self.due_ms == self.regular_ms;
        let tally = Tally {
            failed: first && why != NotRun::No,
            tried_again: !first,
        };
        if finished || first {
            self.regular_ms = now_ms.saturating_add(self.every_ms);
        }
        self.due_ms = self.regular_ms;
        if matches!(why, NotRun::Room | NotRun::Merge) {
            let pause = PAUSE_MS.saturating_mul(1 << self.refused.min(10)).min(PAUSE_MOST_MS);
            self.refused = self.refused.saturating_add(1);
            self.due_ms = now_ms.saturating_add(pause).min(self.regular_ms);
        } else {
            self.refused = 0;
        }
        tally
    }
}

/// What one database's backup rounds and its paged merges know of each other.
#[derive(Debug, Default)]
pub(crate) struct Rounds {
    state: Mutex<State>,
    #[cfg(test)]
    meeting: Mutex<Option<Arc<tests::Meeting>>>,
}

#[derive(Debug, Default)]
struct State {
    /// The paged merges that run.
    merges: u32,
    /// The next round, where its backups lie on the store's own volume.
    next: Option<NextRound>,
    /// The bytes the round that runs copies onto that volume.
    copying: Option<u64>,
    /// The backups asked for by hand onto that volume, each with the room it
    /// asks for: one runs at a time, but a second is there until it is refused.
    by_hand: BTreeMap<u64, u64>,
    /// How many have been asked for.
    asked: u64,
}

/// The next round of a schedule whose backups lie on the store's volume.
#[derive(Debug, Clone, Copy)]
struct NextRound {
    /// When it is due, in Unix milliseconds.
    due_ms: u64,
    /// What it leaves free on the volume.
    reserve: u64,
}

/// What holds a merge that begins to more room than its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Beside {
    pub(crate) why: Why,
    /// The room it leaves beside its own.
    pub(crate) bytes: u64,
}

/// A round that is due soon, or a backup that runs, in the order of [`WHY`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Why {
    Due = 0,
    Running = 1,
}

/// The name each [`Why`] has as a metric's label.
pub(crate) const WHY: [&str; 2] = ["due", "running"];

impl State {
    /// What a merge that begins at `now_ms` leaves free for the rounds.
    fn beside(&self, now_ms: u64) -> Option<Beside> {
        let round = self.next.and_then(|n| self.copying.map(|copy| n.reserve.saturating_add(copy)));
        if let Some(bytes) = round.max(self.by_hand.values().copied().max()) {
            return Some(Beside { why: Why::Running, bytes });
        }
        let next = self.next?;
        let soon = next.due_ms.saturating_sub(now_ms) <= DUE_SOON_MS && now_ms.saturating_sub(next.due_ms) <= PAST_DUE_MS;
        soon.then_some(Beside { why: Why::Due, bytes: next.reserve })
    }
}

/// A round that runs, until it is dropped.
#[derive(Debug)]
pub(crate) struct RoundRuns<'a>(&'a Rounds);

impl Drop for RoundRuns<'_> {
    fn drop(&mut self) {
        self.0.lock().copying = None;
    }
}

/// A backup asked for by hand, until it is dropped: held by the backup's own
/// run and not by the session that asked, which may go before it ends.
#[derive(Debug)]
pub(crate) struct AskedByHand {
    rounds: Arc<Rounds>,
    number: u64,
}

impl Drop for AskedByHand {
    fn drop(&mut self) {
        self.rounds.lock().by_hand.remove(&self.number);
    }
}

/// A paged merge that runs, until it is dropped: one that ends by a panic is
/// over like any other.
#[derive(Debug)]
pub(crate) struct Merging(Arc<Rounds>);

impl Drop for Merging {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.merges = state.merges.saturating_sub(1);
    }
}

impl Rounds {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A paged merge begins, whatever the rounds.
    #[cfg(test)]
    pub(crate) fn merge_begins(self: &Arc<Self>) -> Merging {
        self.lock().merges += 1;
        Merging(Arc::clone(self))
    }

    /// The next round is due at `due_ms`; `reserve` is what it leaves free on
    /// the store's volume, or `None` where its backups lie on another.
    pub(crate) fn next_round(&self, due_ms: u64, reserve: Option<u64>) {
        self.lock().next = reserve.map(|reserve| NextRound { due_ms, reserve });
    }

    /// A backup is asked for by hand that asks for `room` bytes of the store's
    /// volume, its copy and its reserve.
    pub(crate) fn asked_by_hand(self: &Arc<Self>, room: u64) -> AskedByHand {
        let mut state = self.lock();
        state.asked += 1;
        let number = state.asked;
        state.by_hand.insert(number, room);
        drop(state);
        AskedByHand {
            rounds: Arc::clone(self),
            number,
        }
    }

    /// What a merge that begins at `now_ms` leaves free.
    #[cfg(test)]
    pub(crate) fn beside(&self, now_ms: u64) -> Option<Beside> {
        self.lock().beside(now_ms)
    }

    /// A round that copies `copy` bytes begins, or a paged merge runs and it
    /// may not yet.
    pub(crate) fn round_begins(&self, copy: u64) -> Option<RoundRuns<'_>> {
        #[cfg(test)]
        let _met = tests::Meeting::arrive(self, tests::Who::Round);
        self.round_marks(copy)
    }

    /// [`Rounds::round_begins`], under the lock.
    fn round_marks(&self, copy: u64) -> Option<RoundRuns<'_>> {
        let mut state = self.lock();
        if state.merges > 0 {
            return None;
        }
        state.copying = Some(copy);
        Some(RoundRuns(self))
    }
}

/// How a round's wait for a paged merge ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Waited<R> {
    /// None runs: the round begins, after this long.
    Begins(R, Duration),
    /// One ran for all of [`MERGE_WAIT_MOST`].
    InVain,
    /// The server stops.
    Stopped,
}

/// Wait until `begins` lets a round begin. `wait` sleeps, and says whether the
/// server stops meanwhile. The time is what was slept, so no clock set back
/// makes the wait longer.
pub(crate) fn wait_out_the_merge<R>(
    begins: &mut dyn FnMut() -> Option<R>,
    wait: &mut dyn FnMut(Duration) -> bool,
) -> Waited<R> {
    let mut waited = Duration::ZERO;
    loop {
        if let Some(round) = begins() {
            return Waited::Begins(round, waited);
        }
        if waited >= MERGE_WAIT_MOST {
            return Waited::InVain;
        }
        if wait(MERGE_ASKED_EVERY) {
            return Waited::Stopped;
        }
        waited += MERGE_ASKED_EVERY;
    }
}

/// Why a merge goes ahead into the room it would leave a round, in the order
/// of [`URGENT`]. Memory is no reason: a merge gives none back, and what does,
/// a spill, is never put off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Urgent {
    /// It serves a history purge: what was dropped is in the files until then.
    Purge = 0,
    /// The store has [`URGENT_SEGMENTS`] times the segments that ask for one.
    Segments = 1,
    /// It was put off for [`PUT_OFF_MOST_MS`].
    Waited = 2,
}

/// The name each [`Urgent`] has as a metric's label.
pub(crate) const URGENT: [&str; 3] = ["purge", "segments", "waited"];

/// A paged merge that would begin.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MergeAsks {
    /// What it writes, and its own margin.
    pub(crate) room: u64,
    /// What the store's volume has free, or `None` where that cannot be read:
    /// no merge is stopped by a guard that cannot judge it.
    pub(crate) free: Option<u64>,
    pub(crate) purge: bool,
    pub(crate) segments: usize,
    /// The segments that ask for a merge.
    pub(crate) compact_after: usize,
    /// The server's clock, in Unix milliseconds: what a round is due by.
    pub(crate) now_ms: u64,
    /// A clock nobody sets, in milliseconds: what a merge is put off by.
    pub(crate) steady_ms: u64,
}

/// Whether a paged merge begins.
#[derive(Debug)]
pub(crate) enum MergeMay {
    /// It does, and leaves the rounds their room.
    Begin(Merging),
    /// It does, into the room it would leave a round.
    IntoTheReserve(Merging, Urgent, Beside),
    /// Not now. `first` of the times it is put off for this reason, so it is
    /// said and counted once.
    PutOff { beside: Beside, first: bool },
}

/// The maintenance thread's merges beside the rounds: since when one has been
/// put off.
#[derive(Debug, Default)]
pub(crate) struct MergesBesideRounds {
    put_off: Option<(u64, Why)>,
}

impl MergesBesideRounds {
    /// Whether the merge that `asks` begins now.
    pub(crate) fn ask(&mut self, rounds: &Arc<Rounds>, asks: &MergeAsks) -> MergeMay {
        #[cfg(test)]
        let _met = tests::Meeting::arrive(rounds, tests::Who::Merge);
        self.settle(rounds, asks)
    }

    /// [`MergesBesideRounds::ask`], under the lock.
    fn settle(&mut self, rounds: &Arc<Rounds>, asks: &MergeAsks) -> MergeMay {
        let waited = self.put_off.is_some_and(|(since, _)| asks.steady_ms.saturating_sub(since) >= PUT_OFF_MOST_MS);
        let urgent = if asks.purge {
            Some(Urgent::Purge)
        } else if asks.segments >= asks.compact_after.saturating_mul(URGENT_SEGMENTS) {
            Some(Urgent::Segments)
        } else {
            waited.then_some(Urgent::Waited)
        };
        // One lock from the look at the rounds to the merge's own mark: no
        // round begins in between.
        let mut state = rounds.lock();
        let short = state
            .beside(asks.now_ms)
            .filter(|beside| asks.free.is_some_and(|free| free < asks.room.saturating_add(beside.bytes)));
        if let (Some(beside), None) = (short, urgent) {
            let first = self.put_off.is_none_or(|(_, why)| why != beside.why);
            let since = self.put_off.map_or(asks.steady_ms, |(since, _)| since);
            self.put_off = Some((since, beside.why));
            return MergeMay::PutOff { beside, first };
        }
        self.put_off = None;
        state.merges += 1;
        drop(state);
        let merging = Merging(Arc::clone(rounds));
        match (short, urgent) {
            (Some(beside), Some(urgent)) => MergeMay::IntoTheReserve(merging, urgent, beside),
            _ => MergeMay::Begin(merging),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

    use super::*;

    /// Which of the two comes to the lock.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Who {
        Round,
        Merge,
    }

    /// A round and a merge that come to the lock at the same moment: neither
    /// goes on until both stand before it, and then `first` takes it, and the
    /// other once `first` has let it go.
    #[derive(Debug)]
    pub(super) struct Meeting {
        first: Who,
        both: Barrier,
        passed: Barrier,
    }

    /// One that stands at the lock, until it has let it go.
    pub(super) struct Met(Option<Arc<Meeting>>);

    impl Meeting {
        fn arranged(rounds: &Rounds, first: Who) {
            *rounds.meeting.lock().expect("the meeting") = Some(Arc::new(Meeting {
                first,
                both: Barrier::new(2),
                passed: Barrier::new(2),
            }));
        }

        pub(super) fn arrive(rounds: &Rounds, who: Who) -> Met {
            let meeting = rounds.meeting.lock().expect("the meeting").clone();
            if let Some(m) = &meeting {
                m.both.wait();
                if who != m.first {
                    m.passed.wait();
                }
            }
            Met(meeting.filter(|m| who == m.first))
        }
    }

    impl Drop for Met {
        fn drop(&mut self) {
            if let Some(m) = &self.0 {
                m.passed.wait();
            }
        }
    }

    const MINUTE: u64 = 60_000;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: Duration = Duration::from_secs(24 * 3600);
    /// Any moment.
    const T0: u64 = 1_798_761_600_000;

    /// Refused again and again, a round is tried after 5, 10, 20, 40 and 60
    /// minutes and then hourly, and the regular round is neither moved nor
    /// passed over.
    #[test]
    fn a_refused_round_is_tried_again_within_the_hour_and_the_regular_one_stays() {
        let mut c = Calendar::starting(T0, Duration::ZERO, DAY);
        assert_eq!(c.wait(T0), Duration::ZERO, "a first round due at once waits");
        c.after(T0, false, NotRun::Room);
        let regular = T0 + 24 * HOUR;
        let mut now = T0;
        for minutes in [5, 10, 20, 40, 60, 60, 60] {
            assert_eq!(
                c.wait(now),
                Duration::from_millis(minutes * MINUTE),
                "a refused round is not tried again after a pause that grows to an hour"
            );
            now = c.due_ms();
            c.after(now, false, NotRun::Merge);
        }
        while c.due_ms() < regular {
            now = c.due_ms();
            c.after(now, false, NotRun::Room);
        }
        assert_eq!(c.due_ms(), regular, "the regular round did not stay due when it was");
        c.after(regular, false, NotRun::Room);
        assert_eq!(c.due_ms(), regular + HOUR, "a regular round refused is tried within the hour too");
        assert_eq!(c.regular_ms, regular + 24 * HOUR);
    }

    /// A round tried again that finishes sets the clock as any that finishes,
    /// and the next refusal begins with the short pause again. One that fails
    /// leaves the regular round where it is.
    #[test]
    fn one_that_then_finishes_sets_the_clock() {
        let mut c = Calendar::starting(T0, Duration::ZERO, DAY);
        c.after(T0, false, NotRun::Room);
        c.after(T0 + 5 * MINUTE, false, NotRun::Failed);
        assert_eq!(c.due_ms(), T0 + 24 * HOUR, "a try that failed moved the regular round");
        let mut c = Calendar::starting(T0, Duration::ZERO, DAY);
        c.after(T0, false, NotRun::Room);
        c.after(T0 + 7 * MINUTE, true, NotRun::No);
        assert_eq!(c.due_ms(), T0 + 7 * MINUTE + 24 * HOUR, "a round that finished did not set the clock");
        c.after(c.due_ms(), false, NotRun::Room);
        assert_eq!(c.wait(T0 + 7 * MINUTE + 24 * HOUR), Duration::from_millis(5 * MINUTE));
    }

    /// A period shorter than the pause is not made longer by it, and a clock
    /// set back holds a round up for a period at the most.
    #[test]
    fn a_short_period_and_a_clock_set_back_hold_no_round_up() {
        let mut c = Calendar::starting(T0, Duration::ZERO, Duration::from_secs(60));
        c.after(T0, false, NotRun::Room);
        assert_eq!(c.wait(T0), Duration::from_secs(60));
        assert_eq!(c.wait(T0 - 10 * HOUR), Duration::from_secs(60));
    }

    /// A round due while a merge runs begins once it has ended.
    #[test]
    fn a_round_waits_for_a_merge_to_end() {
        let rounds = Arc::new(Rounds::default());
        let mut merge = Some(rounds.merge_begins());
        let mut slept = Duration::ZERO;
        let began = wait_out_the_merge(&mut || rounds.round_begins(1).map(drop), &mut |d| {
            slept += d;
            if slept >= Duration::from_secs(600) {
                drop(merge.take());
            }
            false
        });
        assert_eq!(
            began,
            Waited::Begins((), Duration::from_secs(600)),
            "a round begins beside a merge that runs, or not once it has ended"
        );
        let at_once = wait_out_the_merge(&mut || rounds.round_begins(1).map(drop), &mut |_| panic!("no merge runs"));
        assert_eq!(at_once, Waited::Begins((), Duration::ZERO));
    }

    /// It waits two hours for one that does not end, and not once the server
    /// stops.
    #[test]
    fn a_round_does_not_wait_for_ever() {
        let rounds = Arc::new(Rounds::default());
        let _merge = rounds.merge_begins();
        let mut slept = Duration::ZERO;
        let ended = wait_out_the_merge(&mut || rounds.round_begins(1).map(drop), &mut |d| {
            slept += d;
            assert!(slept <= Duration::from_secs(3 * 3600), "a round waits for a merge without an end");
            false
        });
        assert_eq!((ended, slept), (Waited::InVain, Duration::from_secs(2 * 3600)));
        assert_eq!(wait_out_the_merge(&mut || rounds.round_begins(1).map(drop), &mut |_| true), Waited::Stopped);
    }
    const GIB: u64 = 1 << 30;

    /// A merge of 50 GiB on a volume with 100 free, at the moment `at`.
    fn asks(at: u64) -> MergeAsks {
        MergeAsks {
            room: 50 * GIB,
            free: Some(100 * GIB),
            purge: false,
            segments: 9,
            compact_after: 8,
            now_ms: at,
            steady_ms: at,
        }
    }

    /// Rounds whose next is due at `due` and leaves 70 GiB free.
    fn due(due: u64) -> Arc<Rounds> {
        let rounds = Arc::new(Rounds::default());
        rounds.next_round(due, Some(70 * GIB));
        rounds
    }

    /// The merge came first: the round waits for it, and begins once it ends.
    #[test]
    fn the_merge_first() {
        let rounds = due(T0 + 2 * HOUR);
        let mut merges = MergesBesideRounds::default();
        let MergeMay::Begin(merge) = merges.ask(&rounds, &asks(T0)) else {
            panic!("a merge is held to the reserve of a round two hours away");
        };
        assert!(rounds.round_begins(50 * GIB).is_none(), "a round begins beside the merge that came first");
        drop(merge);
        assert!(rounds.round_begins(50 * GIB).is_some(), "a round does not begin once the merge has ended");
    }

    /// The backup came first: the merge asks for its copy and its reserve, is
    /// put off without them, and begins once it has ended.
    #[test]
    fn the_backup_first() {
        let rounds = due(T0);
        let round = rounds.round_begins(60 * GIB).expect("no merge runs");
        rounds.next_round(T0 + 24 * HOUR, Some(70 * GIB));
        let mut merges = MergesBesideRounds::default();
        let short = MergeAsks { free: Some(180 * GIB - 1), ..asks(T0) };
        let beside = Beside { why: Why::Running, bytes: 130 * GIB };
        assert!(
            matches!(merges.ask(&rounds, &short), MergeMay::PutOff { beside: b, first: true } if b == beside),
            "a merge takes the room of a backup that runs"
        );
        assert!(matches!(merges.ask(&rounds, &short), MergeMay::PutOff { first: false, .. }), "it is said again");
        let room = MergeAsks { free: Some(180 * GIB), ..short };
        assert!(matches!(merges.ask(&rounds, &room), MergeMay::Begin(_)), "a merge with room for both is put off");
        drop(round);
        assert!(matches!(merges.ask(&rounds, &short), MergeMay::Begin(_)), "a merge is put off after the backup");
    }

    /// Both at the same moment: one of them goes, never both and never
    /// neither, whichever is first.
    #[test]
    fn both_at_once() {
        // In a fixed order, the merge first.
        let rounds = due(T0);
        let may = MergesBesideRounds::default().ask(&rounds, &MergeAsks { free: Some(120 * GIB), ..asks(T0) });
        assert!(matches!(may, MergeMay::Begin(_)));
        assert!(rounds.round_begins(60 * GIB).is_none(), "a merge that began is not seen by the round due with it");
        drop(may);
        for turn in 0..200 {
            let rounds = due(T0);
            let start = std::sync::Barrier::new(2);
            let done = std::sync::Barrier::new(2);
            let (merged, backed_up) = std::thread::scope(|s| {
                let merge = s.spawn(|| {
                    start.wait();
                    let may = MergesBesideRounds::default().ask(&rounds, &MergeAsks { free: Some(120 * GIB), ..asks(T0) });
                    done.wait();
                    matches!(may, MergeMay::Begin(_))
                });
                let round = s.spawn(|| {
                    start.wait();
                    let round = rounds.round_begins(60 * GIB);
                    done.wait();
                    round.is_some()
                });
                (merge.join().expect("the merge"), round.join().expect("the round"))
            });
            assert!(merged != backed_up, "turn {turn}: the merge began: {merged}, and the round: {backed_up}");
        }
    }

    /// A round due within the hour holds a merge to its reserve; one further
    /// away, long past, or on another volume holds none.
    #[test]
    fn a_round_due_within_the_hour_is_left_its_reserve() {
        let ask = |rounds: &Arc<Rounds>| MergesBesideRounds::default().ask(rounds, &asks(T0));
        for soon in [T0 + HOUR, T0, T0 - 2 * HOUR] {
            assert!(
                matches!(ask(&due(soon)), MergeMay::PutOff { beside: Beside { why: Why::Due, bytes }, .. } if bytes == 70 * GIB),
                "a merge takes the reserve of a round that is due"
            );
        }
        for not in [T0 + HOUR + 1, T0 - 4 * HOUR] {
            assert!(matches!(ask(&due(not)), MergeMay::Begin(_)), "a round at {not} holds a merge");
        }
        let elsewhere = Arc::new(Rounds::default());
        elsewhere.next_round(T0, None);
        assert!(matches!(ask(&elsewhere), MergeMay::Begin(_)), "a round on another volume holds a merge");
        let unread = MergeAsks { free: None, ..asks(T0) };
        assert!(matches!(MergesBesideRounds::default().ask(&due(T0), &unread), MergeMay::Begin(_)));
    }

    /// A history purge and a store of too many segments go ahead, and it is
    /// said which.
    #[test]
    fn an_urgent_merge_goes_ahead() {
        let went = |a: MergeAsks| match MergesBesideRounds::default().ask(&due(T0), &a) {
            MergeMay::IntoTheReserve(_, urgent, _) => Some(urgent),
            _ => None,
        };
        assert_eq!(went(MergeAsks { purge: true, ..asks(T0) }), Some(Urgent::Purge), "a purge is put off for a backup");
        assert_eq!(went(MergeAsks { segments: 32, ..asks(T0) }), Some(Urgent::Segments));
        assert_eq!(went(MergeAsks { segments: 31, ..asks(T0) }), None);
        let room = MergeAsks { purge: true, free: Some(120 * GIB), ..asks(T0) };
        assert_eq!(went(room), None, "a merge with room for the reserve is said to take it");
    }

    /// A round refused again and again is due within the hour for ever: the
    /// merge goes ahead after three hours, and the round after it.
    #[test]
    fn neither_waits_for_the_other_without_an_end() {
        let rounds = due(T0);
        let mut calendar = Calendar::starting(T0, Duration::ZERO, DAY);
        let mut merges = MergesBesideRounds::default();
        let mut now = T0;
        let merge = loop {
            assert!(now <= T0 + 4 * HOUR, "a merge is put off for as long as rounds are refused");
            if now >= calendar.due_ms() {
                assert!(rounds.round_begins(60 * GIB).is_some(), "a round waits for a merge that is put off");
                calendar.after(now, false, NotRun::Room);
                rounds.next_round(calendar.due_ms(), Some(70 * GIB));
            }
            match merges.ask(&rounds, &asks(now)) {
                MergeMay::PutOff { .. } => now += MINUTE,
                MergeMay::IntoTheReserve(merge, Urgent::Waited, _) => break merge,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(now, T0 + 3 * HOUR);
        assert!(rounds.round_begins(60 * GIB).is_none());
        drop(merge);
        assert!(rounds.round_begins(60 * GIB).is_some());
    }
    /// A round and a merge that stand at the lock at the same moment, each
    /// having looked at all it looks at before: the one that takes it first
    /// goes, and the other sees it. In both orders.
    #[test]
    fn at_the_same_moment_the_first_goes_and_the_other_sees_it() {
        for first in [Who::Merge, Who::Round] {
            let rounds = due(T0);
            Meeting::arranged(&rounds, first);
            let asks = MergeAsks { free: Some(120 * GIB), ..asks(T0) };
            let (may, round) = std::thread::scope(|s| {
                let merge = s.spawn(|| MergesBesideRounds::default().ask(&rounds, &asks));
                let round = s.spawn(|| rounds.round_begins(60 * GIB));
                // Both marks are held until both have been to the lock.
                (merge.join().expect("the merge"), round.join().expect("the round"))
            });
            let merged = matches!(may, MergeMay::Begin(_));
            assert!(
                merged == (first == Who::Merge) && round.is_some() == (first == Who::Round),
                "{first:?} came first: the merge began, {merged}, and the round, {}: the other does not see it",
                round.is_some()
            );
            if first == Who::Round {
                let beside = Beside { why: Why::Running, bytes: 130 * GIB };
                assert!(matches!(may, MergeMay::PutOff { beside: b, .. } if b == beside), "{may:?}");
            }
        }
    }

    /// A round that has not backed the store up when its first try ends is one
    /// failure, however often it is tried again; the next round is another.
    #[test]
    fn a_round_that_does_not_stand_is_one_failure() {
        let mut c = Calendar::starting(T0, Duration::ZERO, DAY);
        let (mut failures, mut again) = (0, 0);
        let mut one_more = |c: &mut Calendar, finished: bool, why: NotRun| {
            let tally = c.after(c.due_ms(), finished, why);
            failures += u32::from(tally.failed);
            again += u32::from(tally.tried_again);
            (failures, again)
        };
        let mut counted = one_more(&mut c, false, NotRun::Room);
        while c.due_ms() < T0 + 24 * HOUR {
            counted = one_more(&mut c, false, NotRun::Merge);
        }
        // 5, 15, 35 and 75 minutes after it, and then hourly.
        assert_eq!(counted, (1, 26), "a round refused all day is not one failure, with its later tries beside it");
        assert_eq!(one_more(&mut c, false, NotRun::Room), (2, 26), "the next round that is refused is not counted");
        assert_eq!(one_more(&mut c, true, NotRun::No), (2, 27), "a later try that finished");
        assert_eq!(one_more(&mut c, true, NotRun::No), (2, 27), "a round that ran");
        assert_eq!(one_more(&mut c, false, NotRun::Failed), (3, 27), "a round that was begun and failed");
    }

    /// A backup asked for by hand holds a merge as a round that runs does,
    /// with no schedule at all, until it has ended.
    #[test]
    fn a_backup_by_hand_is_seen_as_a_round_is() {
        let rounds = Arc::new(Rounds::default());
        let mut merges = MergesBesideRounds::default();
        let by_hand = rounds.asked_by_hand(60 * GIB);
        let refused = rounds.asked_by_hand(10 * GIB);
        let beside = Beside { why: Why::Running, bytes: 60 * GIB };
        assert_eq!(rounds.beside(T0), Some(beside));
        drop(refused);
        assert!(
            matches!(merges.ask(&rounds, &asks(T0)), MergeMay::PutOff { beside: b, .. } if b == beside),
            "a merge takes the room of a backup asked for by hand"
        );
        drop(by_hand);
        assert!(matches!(merges.ask(&rounds, &asks(T0)), MergeMay::Begin(_)), "a backup that ended holds a merge");
    }
}
