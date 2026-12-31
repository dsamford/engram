//! How long a commit publishes: from the moment a reader can see that one does
//! (`Graph::cache_vintage` answers none) until it has ended; and what of it the
//! publisher waited for the property-column cache's lock.
//!
//! While a commit publishes no kept cache of its graph is served, and a reader
//! that wants one waits, or reads what the cache holds from the store. So the
//! time is the reader's as much as the writer's, and nothing told it.
//!
//! WHAT IS TIMED. A transaction's commit, refused ones too, as the reader saw
//! them publish; a direct write, once for its outermost fence however many rows
//! it puts; a row put outside both. A wait for the cache's lock is timed for a
//! publisher alone, and only where the lock was found taken.
//!
//! WHAT IT COSTS. Two reads of the server's clock a commit
//! ([`crate::set_spent_clock`]) and two counters, a third past 10 us; two reads
//! more for a wait. No lock, and nothing allocated. With no clock given nothing
//! is measured or counted.

use std::sync::atomic::Ordering::Relaxed;

use crate::counters;
use crate::spent::now_micros;

/// What is timed, in the order of [`counters::COMMITS_PUBLISHING_PARTS`].
#[derive(Clone, Copy, Debug)]
enum Part {
    Whole,
    ColumnCacheLock,
}

/// The time from its making to its drop, told then.
#[must_use]
pub(crate) struct Timed {
    part: Part,
    from: Option<u64>,
}

impl Timed {
    /// A commit is seen to publish from here on.
    pub(crate) fn publishes() -> Timed {
        Timed { part: Part::Whole, from: now_micros() }
    }

    /// A publisher found the column cache's lock taken, and waits.
    pub(crate) fn waits_for_the_column_cache() -> Timed {
        Timed { part: Part::ColumnCacheLock, from: now_micros() }
    }

    /// Nothing is timed: what is within a publishing timed already.
    pub(crate) fn nothing() -> Timed {
        Timed { part: Part::Whole, from: None }
    }
}

impl Drop for Timed {
    fn drop(&mut self) {
        let Some(from) = self.from else { return };
        let Some(now) = now_micros() else { return };
        let (part, took) = (self.part as usize, now.saturating_sub(from));
        counters::COMMITS_PUBLISHING_TIMED[part].fetch_add(1, Relaxed);
        counters::COMMITS_PUBLISHING_MICROS[part].fetch_add(took, Relaxed);
        for (at_least, reached) in counters::COMMITS_PUBLISHING_AT_LEAST_US.iter().zip(&counters::COMMITS_PUBLISHING_AT_LEAST[part]) {
            if took < *at_least {
                break;
            }
            reached.fetch_add(1, Relaxed);
        }
    }
}
