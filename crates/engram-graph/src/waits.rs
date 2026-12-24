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
//! its label. A server with neither ([`crate::Graph::set_gathers_in_turn`],
//! [`crate::Graph::set_index_build_on_thread`]), the default, sets no bound:
//! nothing asks for a place.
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
    most: AtomicUsize,
}

impl Waits {
    pub(crate) const fn new() -> Waits {
        Waits {
            waiting: AtomicUsize::new(0),
            most: AtomicUsize::new(usize::MAX),
        }
    }

    pub(crate) fn serve(&self, workers: usize) {
        self.most.store(workers / 2, Relaxed);
        if self.is_the_servers() {
            STATEMENTS_MAY_WAIT.store((workers / 2) as u64, Relaxed);
        }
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
/// them wait on another's work at once. No bound where this is never called.
pub fn serve_with(workers: usize) {
    SERVERS.serve(workers);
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
    here().most.load(Relaxed)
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
