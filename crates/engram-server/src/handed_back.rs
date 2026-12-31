//! Freed memory handed back to the platform where memory is short and nobody works.
//!
//! The allocator the server binary runs on (mimalloc, on musl) hands freed memory back a
//! second after it was freed, and has no thread and no timer for it: some thread has to come
//! by once that second is over. One does as it lets go of a page of small blocks, or as it
//! ends. While statements run, that is all the time. After the last of them nobody comes by:
//! what it freed stands in the process's memory until the next one, and counts there against
//! the ceiling, against the room statements are given, and as memory a reclaim let go of
//! that has yet to show.
//!
//! So the memory reclaim has a thread start, allocate a few bytes and end. As a thread ends,
//! the allocator looks over every arena and hands back what has waited its second.
//!
//! NO OTHER WAY IS IN REACH. The allocator offers no timer to set. A purge comes from a
//! thread's own work or its end and from nothing else, and work made up for it looks over a
//! part of the arenas alone. The call that asks for one, `mi_collect`, is a C function: this
//! crate forbids unsafe code on the platform it would be made on, and forced it also takes
//! what was freed a moment ago, which a server at work is about to use again.
//!
//! WHEN: once a second while memory is past the restore line, or a reclaim waits for its
//! let-go to show, and no statement and no build runs. It ends with that, and after
//! three turns in a row that moved nothing: what stands then is held, not freed. It begins
//! anew once somebody has worked, a reclaim has let go of more, or memory has moved.
//!
//! Memory that is really held and wanders by more than a hundredth of the ceiling reads as
//! memory that moved, each time. There it asks once a second for as long as that lasts, with
//! nothing to hand back: a thread's start each second, and no other harm.

use std::thread::{Builder, JoinHandle};

/// Turns in a row that may bring nothing: the first can come before the allocator's second
/// is over, and one more is for a thread the platform refused or that is at it still.
const TURNS: u32 = 3;

/// The part of the ceiling memory has to move by to count as moved: a hundredth, as the
/// governor reckons memory that falls while it refuses.
const MOVED_PART: u64 = 100;

/// Whether a thread's end hands memory back here: with the allocator the server binary has
/// on musl. Elsewhere none is started, but in this crate's own tests.
const BY_A_THREADS_END: bool = cfg!(any(test, target_env = "musl"));

/// The stack of the thread that ends: it calls the allocator and nothing else.
const STACK: usize = 128 * 1024;

/// What the reclaim knows at a wake.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Seen {
    /// Memory is past the restore line, or a let-go has yet to show.
    pub(crate) short: bool,
    /// A statement or a build runs.
    pub(crate) works: bool,
    /// When a reclaim last let go of something that has yet to show.
    pub(crate) let_go: Option<u64>,
    /// The process's memory and its ceiling, in bytes.
    pub(crate) rss: u64,
    pub(crate) ceiling: u64,
    /// Whether this wake is the one of its second that may ask.
    pub(crate) asks: bool,
}

/// Who asks for freed memory, and the thread that is at it.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct HandedBack {
    at_it: Option<JoinHandle<()>>,
    /// The turns in a row that moved nothing so far, and where memory stood at the last.
    turns: u32,
    stood_at: u64,
    /// The let-go the last turns were for.
    let_go: Option<u64>,
}

impl HandedBack {
    /// A wake of the reclaim: asks where it is time to.
    pub(crate) fn wake(&mut self, seen: Seen) {
        if !seen.short || seen.works {
            self.turns = 0;
            return;
        }
        if seen.let_go.is_some() && seen.let_go != self.let_go {
            self.let_go = seen.let_go;
            self.turns = 0;
        }
        if !seen.asks {
            return;
        }
        if seen.rss.abs_diff(self.stood_at) >= seen.ceiling / MOVED_PART {
            self.turns = 0;
        }
        if self.turns < TURNS {
            self.turns += 1;
            self.stood_at = seen.rss;
            self.ask();
        }
    }

    /// Have what was freed a second ago or longer handed back, on a thread of its own, unless
    /// one is still at it. Waits for nothing.
    pub fn ask(&mut self) {
        if !BY_A_THREADS_END || self.at_it.as_ref().is_some_and(|t| !t.is_finished()) {
            return;
        }
        let _ = self.ended();
        self.at_it = Builder::new()
            .name("freed-memory".to_string())
            .stack_size(STACK)
            // Its end does the work, and only where it has used the allocator.
            .spawn(|| drop(std::hint::black_box(vec![0u8; 64])))
            .ok();
    }

    /// Wait for the thread that is at it, and say whether there was one. What it had to hand
    /// back is gone by then.
    pub fn ended(&mut self) -> bool {
        self.at_it.take().is_some_and(|t| t.join().is_ok())
    }
}

impl Drop for HandedBack {
    /// No thread of it outlives the database it was started for.
    fn drop(&mut self) {
        let _ = self.ended();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    /// Memory short at 750 MiB of 1,000, and nobody at work.
    const QUIET: Seen =
        Seen { short: true, works: false, let_go: None, rss: 750 * MIB, ceiling: 1_000 * MIB, asks: true };

    /// How often `seconds` wakes that see `seen` ask.
    fn asked(by: &mut HandedBack, seen: Seen, seconds: usize) -> usize {
        (0..seconds)
            .filter(|_| {
                by.wake(seen);
                by.ended()
            })
            .count()
    }

    /// Asked for while memory is short and nobody works, and no more once three turns in a
    /// row moved nothing. What starts it anew is work, memory that moved, and a new let-go.
    #[test]
    fn it_is_asked_for_only_while_memory_is_short_and_nobody_works_and_not_for_ever() {
        let beside = Seen { works: true, ..QUIET };
        assert_eq!(asked(&mut HandedBack::default(), beside, 60), 0, "it was asked for beside a statement");
        let mut by = HandedBack::default();
        assert_eq!(asked(&mut by, QUIET, 60), 3, "a minute of nobody asked as often as it would bring nothing");
        assert_eq!(asked(&mut by, beside, 60), 0, "a statement began and it was asked for beside it");
        assert_eq!(asked(&mut by, QUIET, 60), 3, "nothing was asked for after the statement");
        assert_eq!(asked(&mut by, Seen { rss: 600 * MIB, short: false, ..QUIET }, 60), 0, "memory was not short");
        assert_eq!(asked(&mut by, QUIET, 60), 3, "nothing was asked for once memory was short again");
        assert_eq!(asked(&mut by, Seen { rss: 745 * MIB, ..QUIET }, 60), 0, "half a hundredth is no movement");
        assert_eq!(asked(&mut by, Seen { rss: 735 * MIB, ..QUIET }, 60), 3, "memory moved and nothing was asked for");
        let let_go = Seen { rss: 735 * MIB, let_go: Some(7), ..QUIET };
        assert_eq!(asked(&mut by, let_go, 60), 3, "a reclaim let go of more and nothing was asked for");
        assert_eq!(asked(&mut by, Seen { asks: false, works: true, ..let_go }, 1), 0, "between two seconds");
        assert_eq!(asked(&mut by, let_go, 60), 3, "work between two seconds was not seen");
    }

    /// While memory falls, it goes on: each fall may have uncovered more.
    #[test]
    fn it_goes_on_while_memory_falls() {
        let mut by = HandedBack::default();
        let falling = (0..5u64).map(|s| asked(&mut by, Seen { rss: (900 - 20 * s) * MIB, ..QUIET }, 1)).sum::<usize>();
        assert_eq!(falling, 5, "it stopped while memory fell");
    }
}
