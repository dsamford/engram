//! The running statement's cancel flag, where the evaluator can read it
//! (remediation plan H11).
//!
//! A statement is stopped by setting a flag it owns, an [`AtomicBool`] that
//! something other than the thread running it sets: the server's watchdog,
//! its connection's reader on a RESET or a disconnect. The engine installs
//! the flag on the thread that runs the statement, and on every thread that
//! runs part of it, with [`with_cancel`], and reads it at its checkpoints.
//!
//! It is held here, below the engine, because an expression can run as long
//! as a statement can: a list comprehension, a `reduce`, a list predicate
//! and `range()` each loop over a list, nested they multiply, and all of it
//! runs on one row with no clause between its steps. The evaluator is also
//! called with no graph hooks at all — every columnar scan calls it so — so
//! a checkpoint reached through the hooks would miss those loops; one read
//! from this thread-local reaches them all.
//!
//! # What a checkpoint costs
//!
//! A thread-local access, a borrow of its cell, a test that a flag is
//! installed, and one relaxed load of the flag. The evaluator's loops pay it
//! once every [`ITEMS_PER_CHECK`] items.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
#[cfg(not(feature = "no-cancel-checkpoints"))]
use std::sync::atomic::Ordering;

use crate::eval::EvalError;

thread_local! {
    /// The flag of the statement this thread is running, or running part of.
    static FLAG: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

/// Run `f` as a statement that `flag` can stop. `None` installs nothing: the
/// statement runs as one nothing can stop, as every statement did before
/// cancellation existed. The previous flag is restored however `f` ends.
pub fn with_cancel<R>(flag: Option<Arc<AtomicBool>>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Option<Arc<AtomicBool>>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(prev) = self.0.take() {
                FLAG.with(|c| *c.borrow_mut() = prev);
            }
        }
    }
    let _restore = match flag {
        Some(flag) => Restore(Some(FLAG.with(|c| c.replace(Some(flag))))),
        None => Restore(None),
    };
    f()
}

/// A flag installed on this thread until the guard is dropped ([`install`]),
/// the previous one restored then.
#[must_use]
pub struct Installed(Option<Option<Arc<AtomicBool>>>);

impl Drop for Installed {
    fn drop(&mut self) {
        if let Some(prev) = self.0.take() {
            FLAG.with(|c| *c.borrow_mut() = prev);
        }
    }
}

/// [`with_cancel`] as a guard: `flag` is this thread's until the guard is
/// dropped, for a caller that gives a statement no other flag stops one of
/// its own (the engine's statement meter, which a stop for memory sets).
pub fn install(flag: Option<Arc<AtomicBool>>) -> Installed {
    Installed(Some(FLAG.with(|c| c.replace(flag))))
}

/// The running statement's flag, for a caller that carries it to another
/// thread running part of the statement.
#[must_use]
pub fn current() -> Option<Arc<AtomicBool>> {
    FLAG.with(|c| c.borrow().clone())
}

/// Whether the running statement has been told to stop. The load is relaxed:
/// the flag only ever goes from clear to set, and a load that misses the
/// store by a checkpoint stops the statement at the next one.
#[cfg(not(feature = "no-cancel-checkpoints"))]
#[must_use]
pub fn cancel_requested() -> bool {
    FLAG.with(|c| c.borrow().as_ref().is_some_and(|f| f.load(Ordering::Relaxed)))
}

/// Never, in a build with the checkpoints compiled out
/// (`no-cancel-checkpoints`, a measurement build's only): every checkpoint
/// that asks is a constant, and folds away with the loop test around it, so
/// the build measures what the checkpoints cost against none. A flag is still
/// installed and carried; nothing reads it.
#[cfg(feature = "no-cancel-checkpoints")]
#[must_use]
#[inline(always)]
pub fn cancel_requested() -> bool {
    false
}

/// Whether this build compiled every checkpoint out (`no-cancel-checkpoints`,
/// a measurement build's only): then no statement can be stopped, not by its
/// timeout, not by a RESET, not by its client going away. The manifests hold
/// the switch to a measurement's command line, and a command line is not
/// theirs to hold, so a server reads this at its boot and refuses to serve
/// such a build unless it is told it serves a measurement
/// (`engram_graph::measurement_build`).
pub const CHECKPOINTS_COMPILED_OUT: bool = cfg!(feature = "no-cancel-checkpoints");

/// How many items an evaluator loop takes between two reads of the flag: a
/// power of two, so the test is a mask, and few enough that a loop whose
/// every item runs a loop of its own still stops within milliseconds.
pub const ITEMS_PER_CHECK: usize = 1024;

/// The evaluator's checkpoint, at item `i` of a loop:
/// [`EvalError::Cancelled`] once the flag is set, read on the loop's first
/// item and every [`ITEMS_PER_CHECK`] after, so a short loop run many times
/// over still reads it once a run.
#[inline]
pub(crate) fn checkpoint(i: usize) -> Result<(), EvalError> {
    if i & (ITEMS_PER_CHECK - 1) == 0 && cancel_requested() {
        return Err(EvalError::Cancelled);
    }
    Ok(())
}
