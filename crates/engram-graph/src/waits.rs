//! How many statements of a server wait on another's work at once (ledger
//! L-2709): ONE count for the process, over every graph and whatever they
//! wait for.
//!
//! A statement that waits sleeps on its engine worker. With every worker
//! asleep a one-row seek is answered by nobody, so half of them at most may
//! wait ([`serve_with`]). The gathers' turns ([`crate::gather_gate`]) and the
//! undeclared indexes asked of the build thread ([`crate::index_asks`]) each
//! let half wait by a count of its own, the second's one a graph: together,
//! or with two tenants, that was all of them. Both ask here now ([`place`]),
//! and a statement refused a place goes on by itself: it gathers, or reads
//! its label.
//!
//! THE STANDBY WORKERS COUNT. One is called while every worker's turn runs and a
//! session waits, so a worker that sleeps is stood in for: half of the workers
//! and the standby workers together may wait ([`serve_with_standby`]). While
//! memory is short none is called to add a statement ([`memory_is_short`]), and
//! half of the workers alone may begin to wait. Those that wait already go on,
//! and the server calls a standby worker for a sleeping one then too, up to the
//! half of its workers that is to stay awake.
//!
//! EVERY SERVER HAS THE BOUND, whatever it was asked for. Two kinds of wait
//! there is no flag for, and a client brings about either: a commit older than
//! the store's window waits for its turn to walk ([`crate::walk_turns`]), and a
//! batch of a CALL waits to be tried again ([`crate::batch_retry`]). Refused a
//! place, each ends with the conflict, which is run again. No bound where there
//! is no server: no worker is kept from anybody then.
//!
//! COUNTED BUT NOT REFUSED ([`counted_on_a_worker`]): a worker that waits for
//! another's build at a slot's guard (`derived::SingleFlight`), of a declared
//! index, a composite, a membership, an adjacency table or a full-text,
//! trigram, vector or sparse index. It has nothing it could do instead that
//! would cost less: each would build the same thing, or read every record of
//! a label. It takes a place all the same, so that those who can do without
//! one are refused sooner, and the count can pass half by it alone.

use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering::Relaxed;

use crate::counters::{STATEMENTS_MAY_WAIT, STATEMENTS_WAITING, STATEMENTS_WAITING_MAX};

pub(crate) struct Waits {
    waiting: AtomicUsize,
    /// Half of the workers: the most that may wait while memory is short.
    most: AtomicUsize,
    /// Half of the workers and the standby workers together.
    with_standby: AtomicUsize,
}

impl Waits {
    pub(crate) const fn new() -> Waits {
        Waits {
            waiting: AtomicUsize::new(0),
            most: AtomicUsize::new(usize::MAX),
            with_standby: AtomicUsize::new(usize::MAX),
        }
    }

    #[cfg(test)]
    pub(crate) fn serve(&self, workers: usize) {
        self.serve_with_standby(workers, 0);
    }

    pub(crate) fn serve_with_standby(&self, workers: usize, standby: usize) {
        let most = workers.saturating_add(standby) / 2;
        self.most.store(workers / 2, Relaxed);
        self.with_standby.store(most, Relaxed);
        if self.is_the_servers() {
            STATEMENTS_MAY_WAIT.store(most as u64, Relaxed);
        }
    }

    /// The most that may wait at once, memory being `short` or not.
    pub(crate) fn most_while(&self, short: bool) -> usize {
        if short { self.most.load(Relaxed) } else { self.with_standby.load(Relaxed) }
    }

    /// The process's count, which the gauges tell; not a test's own.
    fn is_the_servers(&self) -> bool {
        std::ptr::eq(self, &SERVERS)
    }

    /// The place of the `nth` that waits, counted already.
    fn taken(&'static self, nth: usize) -> Place {
        if self.is_the_servers() {
            STATEMENTS_WAITING.fetch_add(1, Relaxed);
            STATEMENTS_WAITING_MAX.fetch_max(nth as u64, Relaxed);
        }
        Place(self)
    }

    #[cfg(test)]
    pub(crate) fn now(&self) -> usize {
        self.waiting.load(Relaxed)
    }
}

/// The process's.
static SERVERS: Waits = Waits::new();

#[cfg(test)]
std::thread_local! {
    static HERE: std::cell::Cell<Option<&'static Waits>> = const { std::cell::Cell::new(None) };
}

/// Have this thread count itself in `waits`, a test's own: the process's is
/// shared with the tests beside it.
#[cfg(test)]
pub(crate) fn here_for_test(waits: &'static Waits) {
    HERE.with(|h| h.set(Some(waits)));
}

fn here() -> &'static Waits {
    #[cfg(test)]
    if let Some(waits) = HERE.with(std::cell::Cell::get) {
        return waits;
    }
    &SERVERS
}

/// The process serves statements on `workers` workers: no more than half of
/// them wait on another's work at once, none where there is one, and a quarter
/// of them walk for a commit.
pub fn serve_with(workers: usize) {
    serve_with_standby(workers, 0);
}

/// [`serve_with`], with `standby` workers called while every one of the others
/// has a turn that runs and a session waits: half of all of them may wait, and
/// a quarter of `workers` walk for a commit, which reads and does not sleep.
/// Told by every server as it starts.
pub fn serve_with_standby(workers: usize, standby: usize) {
    SERVERS.serve_with_standby(workers, standby);
    crate::walk_turns::serve(workers);
}

/// Whether memory is short: the reclaim at work, admission narrowed, or the
/// ceiling reached. A server calls no standby worker then to add a statement to
/// those that run.
#[must_use]
pub fn memory_is_short() -> bool {
    use std::sync::atomic::Ordering::Acquire;
    crate::build_budget::RECLAIM_ACTIVE.load(Acquire)
        || crate::interp::MEMORY_NARROWED.load(Acquire)
        || crate::interp::MEMORY_CEILING_REACHED.load(Acquire)
}

/// A statement's place among those waiting, given back as it drops.
pub(crate) struct Place(&'static Waits);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, Relaxed);
        if self.0.is_the_servers() {
            STATEMENTS_WAITING.fetch_sub(1, Relaxed);
        }
    }
}

/// The most that may wait at once.
pub(crate) fn most() -> usize {
    here().most_while(memory_is_short())
}

/// A place to wait in, unless as many wait already as may.
pub(crate) fn place() -> Option<Place> {
    place_within(most())
}

/// [`place`], `most` waiting at once.
pub(crate) fn place_within(most: usize) -> Option<Place> {
    let here = here();
    here.waiting
        .fetch_update(Relaxed, Relaxed, |n| (n < most).then_some(n + 1))
        .ok()
        .map(|before| here.taken(before + 1))
}

/// A place whatever wait already, for a server's worker about to wait where
/// it cannot do without; none for any other thread, whose sleep keeps no
/// statement from being answered.
pub(crate) fn counted_on_a_worker() -> Option<Place> {
    crate::gather_gate::is_a_servers_worker().then(|| {
        let here = here();
        let before = here.waiting.fetch_add(1, Relaxed);
        here.taken(before + 1)
    })
}
