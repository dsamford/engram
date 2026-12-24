//! The results a socket's writer has still to write, charged to their
//! principal until it has (remediation plan M40).
//!
//! A principal's unpulled results are held to an allowance
//! ([`engram_bolt::ResultLedger`]). Pulling one does not give its memory
//! back: its records are encoded bytes then, queued for the connection's
//! writer, and that queue has no bound — a reply is never refused for want
//! of room, or a worker would wait on a client. So a client that pipelined
//! RUN and PULL and never read its socket had each result charged and
//! released in turn while the encoded copies piled up behind a writer
//! blocked on its full socket: the allowance, passed through a path the
//! ledger did not see.
//!
//! So what the records a PULL sends were charged outlives their rows
//! ([`engram_bolt::BoltServer::set_results_held_until_written`]): the worker
//! takes it with the reply that carried them — a part of the stream's hold,
//! or the whole of it with the stream's last records — and leaves it here,
//! riding on that reply's place in the connection's order, and the writer
//! gives it back as it writes that reply. However the stream ends — its last
//! record pulled, a RESET with records still to pull, or its session going —
//! what it sent stays charged so. Until then the principal's next result is
//! weighed against it, on every connection the principal holds, and refused
//! by name past the allowance. A session that ends leaves the holds it has
//! not handed over riding on the last reply it produced (`Session::drop`).
//!
//! # When a hold is given back
//!
//! Before the client can have read the whole of the reply it rides on, so a
//! client that reads a result to its end and runs its next statement is
//! never refused for the one it has just read:
//!
//! - a small reply's holds go before it is written. What is then written
//!   uncharged is at most [`RELEASED_BEFORE_WRITTEN`] bytes a connection;
//! - a larger reply is written but for its last byte, freed, its holds
//!   given back, and the last byte written then. What a client that stops
//!   reading holds uncharged is one byte.
//!
//! When the writer ends — its socket failed, its write timed out, or the
//! connection closed — every hold still riding goes with it: the bytes were
//! dropped with the writer's queue.
//!
//! An in-process connection has no writer: its caller has each reply as it
//! is produced, and its sessions keep no hold past a stream's end.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use engram_bolt::ResultHold;

/// A reply of at most this many bytes gives its holds back before it is
/// written — see the module docs.
pub(crate) const RELEASED_BEFORE_WRITTEN: usize = 64 * 1024;

/// One socket connection's result holds riding on replies its writer has
/// not written yet. See the module docs.
#[derive(Default)]
pub(crate) struct Unwritten {
    riding: Mutex<Riding>,
    /// How many replies have holds riding: read by the writer before it
    /// takes the lock, so a reply with none costs it one load.
    replies: AtomicUsize,
    /// How many replies the writer has written: a hold that comes to ride
    /// on one of them has nothing left to wait for.
    written: AtomicU64,
}

#[derive(Default)]
struct Riding {
    /// The holds, by their reply's place in the connection's order.
    holds: BTreeMap<u64, Vec<ResultHold>>,
    /// The writer has ended: nothing more is written, and nothing rides.
    gone: bool,
}

impl Unwritten {
    /// Nothing riding, for a connection whose writer is about to start.
    pub(crate) fn new() -> Arc<Unwritten> {
        Arc::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Riding> {
        self.riding.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `holds` ride on the reply at `at` in the connection's order, until
    /// the writer writes it. Called before that reply is handed on, so the
    /// writer finds them when it comes to it — or, for a session that ends,
    /// with the last reply it produced, which the writer may have written
    /// already: the holds then go at once.
    pub(crate) fn ride(&self, at: u64, holds: Vec<ResultHold>) {
        if holds.is_empty() {
            return;
        }
        // Given back outside this lock, as everywhere: a hold going takes
        // the ledger's.
        let passed = {
            let mut riding = self.lock();
            if riding.gone {
                holds
            } else {
                riding.holds.entry(at).or_default().extend(holds);
                // Counted BEFORE the writer's place is read, as the writer
                // publishes its place before it reads the count
                // (`wrote`): one of the two sees the other, so a hold is
                // never left riding on a reply already written.
                self.replies.store(riding.holds.len(), Ordering::SeqCst);
                match self.written.load(Ordering::SeqCst).checked_sub(1) {
                    Some(last) => self.through(&mut riding, last),
                    None => Vec::new(),
                }
            }
        };
        drop(passed);
    }

    /// The holds riding on the reply at `at` and on any before it, taken
    /// out.
    fn through(&self, riding: &mut Riding, at: u64) -> Vec<ResultHold> {
        let later = match at.checked_add(1) {
            Some(next) => riding.holds.split_off(&next),
            None => BTreeMap::new(),
        };
        let due = std::mem::replace(&mut riding.holds, later);
        self.replies.store(riding.holds.len(), Ordering::SeqCst);
        due.into_values().flatten().collect()
    }

    /// The holds riding on the reply at `at`, which the writer has in hand
    /// — and on any before it, which it has written.
    fn riding_on(&self, at: u64) -> Vec<ResultHold> {
        if self.replies.load(Ordering::SeqCst) == 0 {
            return Vec::new();
        }
        let mut riding = self.lock();
        self.through(&mut riding, at)
    }

    /// The reply at `at` is written. A hold that came to ride on it while
    /// it was being written — its session ended meanwhile — goes now, and
    /// one that comes later finds it passed ([`Unwritten::ride`]).
    fn wrote(&self, at: u64) {
        // Its place first, then the count: see `ride`.
        self.written.store(at.saturating_add(1), Ordering::SeqCst);
        let late = self.riding_on(at);
        drop(late);
    }

    /// Write the reply at `at` in the connection's order through `write`,
    /// and give back the holds riding on it — before the client can have
    /// read the whole of it (module docs). `false` when `write` failed.
    pub(crate) fn write_reply(&self, at: u64, mut bytes: Vec<u8>, write: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        let holds = self.riding_on(at);
        let written = if holds.is_empty() {
            write(&bytes)
        } else if bytes.len() <= RELEASED_BEFORE_WRITTEN {
            drop(holds);
            write(&bytes)
        } else {
            let last = bytes.pop();
            write(&bytes) && {
                // Freed before its holds go: nothing of the result is held
                // uncharged while the last byte waits on the client.
                drop(bytes);
                drop(holds);
                last.is_none_or(|b| write(&[b]))
            }
        };
        if written {
            self.wrote(at);
        }
        written
    }

    /// The writer has ended: every hold still riding goes, and one that
    /// comes to ride later goes at once.
    fn gone(&self) {
        let left = {
            let mut riding = self.lock();
            riding.gone = true;
            self.replies.store(0, Ordering::SeqCst);
            std::mem::take(&mut riding.holds)
        };
        drop(left);
    }
}

/// Owned by a connection's writer: when the writer ends — however it does,
/// and a writer that never started drops this with its closure — the
/// connection's unwritten results are given back ([`Unwritten::gone`]).
pub(crate) struct WriterEnds(Arc<Unwritten>);

impl WriterEnds {
    /// The end of the writer of the connection `unwritten` is for.
    pub(crate) fn of(unwritten: Arc<Unwritten>) -> WriterEnds {
        WriterEnds(unwritten)
    }

    /// The connection's unwritten results.
    pub(crate) fn unwritten(&self) -> &Unwritten {
        &self.0
    }
}

impl Drop for WriterEnds {
    fn drop(&mut self) {
        self.0.gone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_authz::{AuthMethod, PolicySnapshot, Principal, PrincipalParts, SessionPolicy};
    use engram_bolt::ResultLedger;

    /// A hold of `bytes` against alice, in `ledger`.
    fn hold(ledger: &Arc<ResultLedger>, bytes: usize) -> ResultHold {
        let alice = Principal::new(PrincipalParts {
            subject: "alice".into(),
            issuer: "local".into(),
            method: Some(AuthMethod::Local),
            ..PrincipalParts::default()
        });
        let policy = SessionPolicy::compile(&alice, &PolicySnapshot::new(), 1).expect("compiles");
        ledger.hold(policy.standing(), bytes).expect("room")
    }

    fn held(ledger: &ResultLedger) -> usize {
        ledger.held_by("local", "alice")
    }

    #[test]
    fn a_small_replys_holds_go_before_it_is_written_and_a_large_ones_before_its_last_byte() {
        let ledger = ResultLedger::new(0);
        let unwritten = Unwritten::new();
        // Nothing riding: written whole, in one write.
        let mut writes = Vec::new();
        assert!(unwritten.write_reply(0, vec![7; 10], &mut |b| {
            writes.push(b.len());
            true
        }));
        assert_eq!(writes, [10]);

        // A small reply: its hold has gone by the time it is written.
        unwritten.ride(1, vec![hold(&ledger, 100)]);
        assert_eq!(held(&ledger), 100);
        let mut seen = Vec::new();
        assert!(unwritten.write_reply(1, vec![7; RELEASED_BEFORE_WRITTEN], &mut |b| {
            seen.push((b.len(), held(&ledger)));
            true
        }));
        assert_eq!(seen, [(RELEASED_BEFORE_WRITTEN, 0)]);

        // A large one: charged while all but its last byte is written, and
        // given back before that byte — which is all a client that stops
        // reading there holds uncharged.
        unwritten.ride(2, vec![hold(&ledger, 100), hold(&ledger, 50)]);
        let mut seen = Vec::new();
        assert!(unwritten.write_reply(2, vec![7; RELEASED_BEFORE_WRITTEN + 1], &mut |b| {
            seen.push((b.len(), held(&ledger)));
            true
        }));
        assert_eq!(seen, [(RELEASED_BEFORE_WRITTEN, 150), (1, 0)]);
        // A reply the holds do not ride on leaves them.
        unwritten.ride(4, vec![hold(&ledger, 100)]);
        assert!(unwritten.write_reply(3, vec![7; 10], &mut |_| true));
        assert_eq!(held(&ledger), 100);
        assert!(unwritten.write_reply(4, vec![7; 10], &mut |_| true));
        assert_eq!(held(&ledger), 0);
    }

    #[test]
    fn a_hold_that_comes_to_ride_on_a_reply_already_written_goes_at_once() {
        // A session that ends leaves its holds on the last reply it
        // produced, which its writer may have written long before.
        let ledger = ResultLedger::new(0);
        let unwritten = Unwritten::new();
        for at in 0..3 {
            assert!(unwritten.write_reply(at, vec![7; 10], &mut |_| true));
        }
        unwritten.ride(2, vec![hold(&ledger, 100)]);
        assert_eq!(held(&ledger), 0, "a hold rode on a reply its writer had already written");
        // One not yet written keeps it, until the writer comes to it.
        unwritten.ride(3, vec![hold(&ledger, 100)]);
        assert_eq!(held(&ledger), 100);
        assert!(unwritten.write_reply(3, vec![7; 10], &mut |_| true));
        assert_eq!(held(&ledger), 0);
        // And one that comes while its reply is being written — the session
        // ended with the writer blocked on a client that is not reading —
        // is kept for as long as the write takes, and goes when it is done.
        let mut during = Vec::new();
        assert!(unwritten.write_reply(4, vec![7; RELEASED_BEFORE_WRITTEN + 1], &mut |_| {
            if during.is_empty() {
                unwritten.ride(4, vec![hold(&ledger, 100)]);
            }
            during.push(held(&ledger));
            true
        }));
        assert_eq!(during, [100], "a hold that rode on a reply still being written was given back before it");
        assert_eq!(held(&ledger), 0, "written, the reply still holds what rode on it");
    }

    #[test]
    fn a_writer_that_ends_gives_back_every_hold_and_keeps_none_after() {
        let ledger = ResultLedger::new(0);
        let unwritten = Unwritten::new();
        let writer = WriterEnds::of(Arc::clone(&unwritten));
        unwritten.ride(0, vec![hold(&ledger, 100)]);
        unwritten.ride(3, vec![hold(&ledger, 100)]);
        // A write that fails ends the writer with the reply's hold in hand.
        assert!(!writer.unwritten().write_reply(0, vec![7; RELEASED_BEFORE_WRITTEN + 1], &mut |_| false));
        assert_eq!(held(&ledger), 100, "the failed reply's hold was kept");
        drop(writer);
        assert_eq!(held(&ledger), 0, "a writer that ended left its connection's results charged");
        // The worker's next reply for the connection rides on nothing.
        unwritten.ride(4, vec![hold(&ledger, 100)]);
        assert_eq!(held(&ledger), 0, "a hold rode on a reply no writer will write");
    }
}
