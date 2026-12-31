//! A RECORD WRITTEN BEFORE ITS ACT, WHOSE ACT WAS NOT MADE.
//!
//! What cannot be taken back is put on the audit trail before it is done: a
//! grant, a key destroyed, a backup begun. Where the trail does not confirm the
//! record — its sync failed, its beacon could not be published, it came too
//! late — the act is refused, and the record may stand on the chain all the
//! same. The trail then says so itself: behind it stands a `privileged` record,
//! `change not made`, that names it by its number, under the realm it is filed
//! in, so that nobody is told a number of another's.
//!
//! WHO WAITS SAYS WHAT CAME OF IT ([`before_the_act`]), and nothing else does. A
//! record of what was done already is true whether or not its caller heard of it,
//! and has no correction.
//!
//! The trail's thread keeps the number of each such record until its caller has
//! gone on or given up ([`Unmade`]), at most [`MOST`] of them with the
//! corrections it still owes. Past that it takes no record of the kind, so none
//! is left standing without its correction. One it could not append is owed
//! until it can. What a process that ends in between owes is lost with it.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use engram_audit::{AuditEvent, AuditLog, SchemaName};
use engram_key::Realm;

/// The record that a change on the record was not made (L-2035).
pub(crate) const CHANGE_NOT_MADE: &str = "change not made";

/// The most records the trail keeps the outcome of, waited for or owed.
pub(crate) const MOST: usize = 4_096;

const WAITS: u8 = 0;
const WENT_ON: u8 = 1;
const GAVE_UP: u8 = 2;

/// What came of the act a record was written before.
#[derive(Debug)]
pub(crate) struct Act(AtomicU8);

thread_local! {
    /// The act this thread is putting on the record, until its record takes it.
    static HERE: RefCell<Option<Arc<Act>>> = const { RefCell::new(None) };
}

/// Run `record`, which puts an act on the trail and waits until it is durable.
/// `Ok` lets the caller go on to the act. On anything else, a panic included,
/// the caller must not: where the record stands all the same, the trail says
/// that the change was not made.
pub(crate) fn before_the_act<T, E>(record: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    struct Waiting(Arc<Act>);
    impl Drop for Waiting {
        fn drop(&mut self) {
            HERE.with(|h| h.borrow_mut().take());
            let _ = self.0.0.compare_exchange(WAITS, GAVE_UP, Ordering::AcqRel, Ordering::Acquire);
        }
    }
    let waiting = Waiting(Arc::new(Act(AtomicU8::new(WAITS))));
    HERE.with(|h| *h.borrow_mut() = Some(Arc::clone(&waiting.0)));
    let said = record();
    if said.is_ok() {
        waiting.0.0.store(WENT_ON, Ordering::Release);
    }
    said
}

/// The act this thread is putting on the record, for the one record it waits on.
pub(crate) fn act_here() -> Option<Arc<Act>> {
    HERE.with(|h| h.borrow_mut().take())
}

/// The records of acts whose outcome the trail's thread does not know yet, and
/// the corrections it owes.
#[derive(Default)]
pub(crate) struct Unmade {
    waited: Vec<(u64, Realm, Arc<Act>)>,
    owed: VecDeque<(u64, Realm)>,
}

impl Unmade {
    /// Whether no more can be kept: a record of the kind is refused unwritten.
    pub(crate) fn full(&self) -> bool {
        self.waited.len() + self.owed.len() >= MOST
    }

    /// Record `seq`, filed under `realm`, is on the chain, and its caller waits.
    pub(crate) fn watch(&mut self, seq: u64, realm: Realm, act: Arc<Act>) {
        self.waited.push((seq, realm, act));
    }

    /// What record `seq` says was not done, and the trail knows it itself.
    pub(crate) fn not_made(&mut self, seq: u64, realm: Realm) {
        self.owed.push_back((seq, realm));
    }

    /// Whether a correction is due, now that some callers have gone on or given
    /// up.
    pub(crate) fn due(&mut self) -> bool {
        let owed = &mut self.owed;
        self.waited.retain(|(seq, realm, act)| match act.0.load(Ordering::Acquire) {
            WAITS => true,
            GAVE_UP => {
                owed.push_back((*seq, *realm));
                false
            }
            _ => false,
        });
        !self.owed.is_empty()
    }

    /// Append each correction due, in order; how many the chain took. One it did
    /// not take is owed still, with those after it.
    pub(crate) fn correct(&mut self, log: &mut AuditLog, now_ms: u64) -> u64 {
        let mut appended = 0;
        while let Some((seq, realm)) = self.owed.front().copied() {
            if let Err(e) = log.append(now_ms, realm, None, None, correction(seq)) {
                engram_observe::log_warn!(
                    "[engram-server] the audit trail could not yet record that the change of its record {seq} was not \
                     made; it is tried again: {e}"
                );
                break;
            }
            self.owed.pop_front();
            appended += 1;
        }
        appended
    }
}

/// The correction that stands behind record `seq`.
pub(crate) fn correction(seq: u64) -> AuditEvent {
    AuditEvent::privileged_on(
        CHANGE_NOT_MADE,
        SchemaName(format!("record {seq}: the trail did not confirm it, so what it says was refused")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WHAT THE TRAIL KEEPS IS BOUNDED, by the callers that wait and the
    /// corrections it owes together, and room comes back as callers go on.
    #[test]
    fn the_outcomes_it_keeps_are_bounded() {
        let mut unmade = Unmade::default();
        let acts: Vec<Arc<Act>> = (0..MOST).map(|_| Arc::new(Act(AtomicU8::new(WAITS)))).collect();
        for (seq, act) in acts.iter().enumerate() {
            assert!(!unmade.full(), "it was full at {seq} of {MOST}");
            unmade.watch(seq as u64, Realm(7), Arc::clone(act));
        }
        assert!(unmade.full(), "it keeps outcomes past its bound");
        assert!(!unmade.due(), "a correction is due while every caller waits");
        acts[0].0.store(GAVE_UP, Ordering::Release);
        assert!(unmade.due() && unmade.full(), "one that is owed holds no place");
        acts[1].0.store(WENT_ON, Ordering::Release);
        assert!(unmade.due() && !unmade.full(), "a caller that went on holds its place");
    }

    /// WHO WAITS SAYS WHAT CAME OF IT: refused, or cut short by a panic, the act
    /// is not made. And it is the one record's that its caller waits on.
    #[test]
    fn a_caller_that_does_not_go_on_gave_up() {
        let of = |record: fn() -> Result<(), ()>| {
            let mut act = None;
            let said = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                before_the_act(|| {
                    act = act_here();
                    assert!(act_here().is_none(), "a second record took the act");
                    record()
                })
            }));
            assert!(act_here().is_none(), "the act outlived its wait");
            (said.is_ok_and(|r| r.is_ok()), act.expect("an act").0.load(Ordering::Acquire))
        };
        assert_eq!(of(|| Ok(())), (true, WENT_ON));
        assert_eq!(of(|| Err(())), (false, GAVE_UP));
        assert_eq!(of(|| panic!("the test's own")), (false, GAVE_UP));
    }

    /// An administrative record of what already ran is none of a change to come.
    #[test]
    fn an_outcome_is_not_ahead_of_its_act() {
        let of = |op: &'static str| crate::admin::is_ahead(&AuditEvent::privileged_on(op, SchemaName("DROP REALM".into())));
        for op in ["approved, executed", "approved, failed", "approved, carried out already", CHANGE_NOT_MADE] {
            assert!(!of(op), "`{op}` is taken for a change to come");
        }
        assert!(of("approve DROP REALM") && of("backup started"));
        assert!(crate::admin::is_ahead(&AuditEvent::key("destroy", Realm(7), 0)));
    }

    #[test]
    fn a_hold_the_trail_did_not_confirm_is_told_to_stand() {
        let told = crate::admin::hold_not_confirmed(Realm(7));
        assert!(told.contains("the legal hold on realm 7 STANDS"), "a hold that stands is not told so: {told}");
        assert!(told.contains("Run the statement again"), "nor what to do: {told}");
    }
}
