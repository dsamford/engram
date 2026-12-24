//! How long ago the store's clock passed its oldest pinned point: how long
//! versions have gathered behind the oldest pin, whether a running or a
//! parked statement, an open transaction or a point-in-time read holds it
//! (`counters::OLDEST_SNAPSHOT_PIN_AGE_MS`).
//!
//! The store keeps the pinned points, not when each was pinned, and a point
//! is a commit timestamp, not a time. So the statement watchdog notes the
//! store's clock once a second, with the server's monotonic milliseconds
//! beside it, and the age is read from those notes: the time since the last
//! note at which the clock had not yet passed the oldest pinned point
//! (`gc_watermark`). It is 0 while the clock has not passed it, as when
//! nothing is pinned. It is over by at most the time between two notes,
//! about a second: the clock passed the point after that note and by the
//! next.
//!
//! An hour of notes is kept, a note a second at most. A point older than
//! every note held reads as the age of the oldest note: at least that.

use std::collections::VecDeque;

/// How often a note is taken, in milliseconds: what the age is right to.
pub(crate) const EVERY_MS: u64 = 1_000;

/// The notes kept: an hour of them, one every [`EVERY_MS`].
const NOTES: usize = 3_600;

/// The store's clock as it read at a server time, a note at most every
/// [`EVERY_MS`], the oldest first.
pub(crate) struct PinAges {
    notes: VecDeque<(u64, u64)>,
}

impl Default for PinAges {
    /// No notes yet, room for an hour of them.
    fn default() -> PinAges {
        PinAges {
            notes: VecDeque::with_capacity(NOTES),
        }
    }
}

impl PinAges {
    /// Note that the store's clock read `clock` at `at_ms`, and say how many
    /// milliseconds ago the clock passed `oldest_pin`, the store's oldest
    /// pinned point (or its clock, where nothing is pinned) read after
    /// `clock`. Read in that order, a commit between the two reads cannot
    /// make a server with nothing pinned read an age.
    pub(crate) fn note(&mut self, clock: u64, oldest_pin: u64, at_ms: u64) -> u64 {
        match self.notes.back().copied() {
            // The clock has not moved since the newest note: it still read
            // that at `at_ms`.
            Some((newest, _)) if newest == clock => {
                if let Some(note) = self.notes.back_mut() {
                    note.1 = at_ms;
                }
            }
            Some((_, noted_at)) if at_ms.saturating_sub(noted_at) < EVERY_MS => {}
            _ => {
                if self.notes.len() == NOTES {
                    self.notes.pop_front();
                }
                self.notes.push_back((clock, at_ms));
            }
        }
        if oldest_pin >= clock {
            return 0;
        }
        // The last note at which the clock had not passed the pin; before
        // every note, the oldest note.
        let passed = self.notes.partition_point(|&(c, _)| c <= oldest_pin);
        let since = self.notes.get(passed.saturating_sub(1)).map_or(at_ms, |&(_, at)| at);
        at_ms.saturating_sub(since)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nothing pinned, or a pin the clock has not passed, reads 0; a pin the
    /// clock passed reads the time since the last note at or below it, and
    /// grows while it is held; let go, it reads 0 again.
    #[test]
    fn the_age_grows_while_the_clock_is_past_the_pin_and_is_0_once_it_goes() {
        let mut ages = PinAges::default();
        // Nothing pinned: the oldest pin reads as the clock.
        assert_eq!(ages.note(10, 10, 0), 0);
        // Pinned at 10, the clock not moved.
        assert_eq!(ages.note(10, 10, 1_000), 0);
        // The clock passes the pin; the last note at 10 was at 1 s.
        assert_eq!(ages.note(12, 10, 2_000), 1_000);
        assert_eq!(ages.note(15, 10, 3_000), 2_000);
        assert_eq!(ages.note(15, 10, 10_000), 9_000);
        // Let go.
        assert_eq!(ages.note(16, 16, 11_000), 0);
    }

    /// A note within a second of the newest is not kept, unless the clock
    /// has not moved, when the newest moves up to it: what the age reads is
    /// over by a second at most.
    #[test]
    fn notes_are_a_second_apart_and_the_age_is_over_by_a_second_at_most() {
        let mut ages = PinAges::default();
        ages.note(10, 10, 0);
        // Within the second: not kept.
        ages.note(11, 11, 400);
        ages.note(12, 12, 1_000);
        assert_eq!(ages.notes.len(), 2);
        // Pinned at 11, which no note holds: the last note at or below it is
        // the one at 0 ms.
        assert_eq!(ages.note(13, 11, 1_500), 1_500);
        // A note at 2 s; the clock unmoved at 2.5 s: that note moves up.
        ages.note(13, 13, 2_000);
        ages.note(13, 13, 2_500);
        assert_eq!(ages.notes.back(), Some(&(13, 2_500)));
    }

    /// An hour of notes is kept; a pin older than all of them reads the age
    /// of the oldest held.
    #[test]
    fn a_pin_older_than_every_note_reads_the_oldest_notes_age() {
        let mut ages = PinAges::default();
        for i in 0..(NOTES as u64 + 10) {
            ages.note(100 + i, 100 + i, i * EVERY_MS);
        }
        assert_eq!(ages.notes.len(), NOTES);
        let newest = 100 + NOTES as u64 + 9;
        let now = (NOTES as u64 + 10) * EVERY_MS;
        let oldest = ages.notes.front().map(|&(_, at)| at).expect("a note");
        // Pinned at 50, below every note held, the clock unmoved since the
        // newest note.
        assert_eq!(ages.note(newest, 50, now), now - oldest);
        assert_eq!(ages.notes.len(), NOTES);
    }
}
