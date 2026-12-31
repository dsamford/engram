//! A commit's walk of the store takes its turn (ledger L-2773).
//!
//! A commit whose transaction is older than the store's commit window reads
//! its namespace's node records for what was changed since
//! ([`engram_store::Transaction::walk_ahead`]), which after a full compaction
//! is a read of every one of them. ONE AT A TIME FOR EACH TENANT, and across
//! tenants at most a quarter of the server's workers, at least one
//! ([`serve`]): a tenant that opens many long transactions reads for one of
//! them, and leaves the workers and the disk to the others.
//!
//! TURNS ARE GIVEN IN THE ORDER THEY WERE ASKED FOR, passed only by a tenant
//! that may walk while the older askers' may not: one tenant's queue holds back
//! nobody else.
//!
//! WHAT A WAITER HOLDS, AND WHY NOTHING STANDS STILL. It sleeps with no latch
//! of the store's held: not the commit latch, nor a shard's. It may hold its
//! transaction's entity locks, and, in the rare walk a commit makes itself, its
//! graph's write fence. One that has its turn waits for none of those: it reads
//! records, and asks for no lock, no fence, no commit latch and no other turn
//! until it has given this one back. So a turn ends whatever the waiters hold,
//! and each end lets the next begin. A waiter hears its statement's stop, by
//! its client or its time limit, every [`LOOKS_EVERY_MS`].
//!
//! NO MORE THAN HALF THE WORKERS WAIT, for this or anything else
//! ([`crate::waits`]): a waiter sleeps on its worker. One past that is not
//! given a turn out of order, which would leave the bound on walks to nothing:
//! its commit is refused with the retryable conflict, and run again its
//! transaction is a new one, inside the window.

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

use engram_observe::counted;
use engram_store::StoreError;

/// A realm and a namespace of it.
pub(crate) type Tenant = (u32, u32);

/// How often a waiter looks whether its statement was stopped.
const LOOKS_EVERY_MS: u64 = 100;

struct Line {
    asked: u64,
    waiting: Vec<(u64, Tenant)>,
    walking: Vec<Tenant>,
}

pub(crate) struct Turns {
    line: Mutex<Line>,
    ended: Condvar,
    most: AtomicUsize,
}

/// The process's.
static TURNS: Turns = Turns::new();

/// The process serves statements on `workers` workers: a quarter of them, at
/// least one, may walk at once. One where this is never called.
pub(crate) fn serve(workers: usize) {
    TURNS.most.store((workers / 4).max(1), Relaxed);
}

/// `tenant`'s turn to walk, waited for: [`StoreError::Stopped`] where the
/// statement was stopped as it waited, and [`StoreError::Conflict`] where as
/// many wait already as may.
pub(crate) fn take(tenant: Tenant) -> Result<Turn, StoreError> {
    TURNS.take(tenant, &crate::cancel::cancel_requested)
}

impl Turns {
    pub(crate) const fn new() -> Turns {
        Turns {
            line: Mutex::new(Line {
                asked: 0,
                waiting: Vec::new(),
                walking: Vec::new(),
            }),
            ended: Condvar::new(),
            most: AtomicUsize::new(1),
        }
    }

    fn line(&self) -> MutexGuard<'_, Line> {
        self.line.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn take(&'static self, tenant: Tenant, stopped: &dyn Fn() -> bool) -> Result<Turn, StoreError> {
        let mut line = self.line();
        line.asked += 1;
        let mine = line.asked;
        let mut place = None;
        let turn = loop {
            let free = |t: &Tenant| !line.walking.contains(t);
            let passed = line.waiting.iter().any(|(n, t)| *n < mine && free(t));
            if line.walking.len() < self.most.load(Relaxed) && free(&tenant) && !passed {
                line.walking.push(tenant);
                break Ok(Turn { turns: self, tenant });
            }
            if stopped() {
                counted!("graph.a commit was stopped while it waited for its turn to walk");
                break Err(StoreError::Stopped);
            }
            if place.is_none() {
                place = crate::waits::place();
                if place.is_none() {
                    counted!("graph.a commit was refused: half the workers wait, and it would have waited to walk");
                    break Err(StoreError::Conflict);
                }
                counted!("graph.a commit waited for its turn to walk");
                line.waiting.push((mine, tenant));
            }
            line = self.ended.wait_timeout(line, Duration::from_millis(LOOKS_EVERY_MS)).unwrap_or_else(|e| e.into_inner()).0;
        };
        if place.is_some() {
            // Out of the line, and those behind it look again: it may have been
            // the one that held them back.
            line.waiting.retain(|(n, _)| *n != mine);
            self.ended.notify_all();
        }
        turn
    }

    /// Who walks now, and how many wait.
    #[cfg(test)]
    fn now(&self) -> (Vec<Tenant>, usize) {
        let line = self.line();
        (line.walking.clone(), line.waiting.len())
    }
}

/// A turn to walk, given back as it drops.
pub(crate) struct Turn {
    turns: &'static Turns,
    tenant: Tenant,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut line = self.turns.line();
        if let Some(i) = line.walking.iter().position(|t| *t == self.tenant) {
            line.walking.swap_remove(i);
        }
        self.turns.ended.notify_all();
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;

    fn turns(most: usize) -> &'static Turns {
        let turns: &'static Turns = Box::leak(Box::new(Turns::new()));
        turns.most.store(most, Relaxed);
        turns
    }

    /// Until `turns` has `n` waiting, or `went` that one did not wait.
    fn waiting(turns: &Turns, n: usize, went: &dyn Fn() -> bool) {
        while turns.now().1 < n && !went() {
            std::thread::yield_now();
        }
    }

    const ON: &(dyn Fn() -> bool + Sync) = &|| false;

    /// One a tenant however many might walk, as many tenants as might, and the
    /// next as one ends: the eldest that may.
    #[test]
    fn one_walks_for_a_tenant_and_so_many_across_them() {
        let t = turns(2);
        let one = t.take((1, 1), ON).expect("a turn");
        let order = Mutex::new(Vec::new());
        std::thread::scope(|s| {
            let ask = |name: &'static str, tenant: Tenant| {
                let order = &order;
                s.spawn(move || {
                    let turn = t.take(tenant, ON).expect("a turn");
                    order.lock().expect("order").push(name);
                    drop(turn);
                });
            };
            let went = || !order.lock().expect("order").is_empty();
            ask("the same tenant's second", (1, 1));
            waiting(t, 1, &went);
            assert!(!went(), "a tenant walked twice at once");
            // Another tenant passes it, since it could not walk.
            let other = t.take((1, 2), ON).expect("another tenant waits for nobody");
            ask("a third tenant's", (2, 1));
            waiting(t, 2, &went);
            assert!(!went(), "more walked than might");
            drop(other);
            waiting(t, usize::MAX, &went);
            assert_eq!(*order.lock().expect("order"), ["a third tenant's"], "a tenant's queue held another back");
            drop(one);
        });
        assert_eq!(order.into_inner().expect("order"), ["a third tenant's", "the same tenant's second"]);
        assert_eq!(t.now(), (Vec::new(), 0), "a turn or a place was not given back");
    }

    /// A waiter told to stop ends, and leaves the line to those behind it.
    #[test]
    fn a_waiter_hears_its_stop() {
        let t = turns(1);
        let one = t.take((1, 1), ON).expect("a turn");
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            let waiter = s.spawn(|| t.take((1, 1), &|| stop.load(Relaxed)).map(drop));
            waiting(t, 1, &|| waiter.is_finished());
            stop.store(true, Relaxed);
            assert_eq!(waiter.join().expect("the waiter"), Err(StoreError::Stopped));
        });
        assert_eq!(t.now().1, 0, "it stands in the line still");
        drop(one);
        assert!(t.take((1, 1), ON).is_ok());
    }

    /// Where as many wait as may, a commit is refused and does not walk.
    #[test]
    fn one_past_the_waiters_bound_is_refused() {
        let waits: &'static crate::waits::Waits = Box::leak(Box::new(crate::waits::Waits::new()));
        waits.serve(0);
        crate::waits::here_for_test(waits);
        let t = turns(1);
        let one = t.take((1, 1), ON).expect("a turn needs no place");
        assert_eq!(t.take((1, 1), ON).map(drop), Err(StoreError::Conflict));
        assert_eq!(t.now().1, 0);
        drop(one);
    }
}
