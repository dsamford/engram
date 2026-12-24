//! The guard every exported function is one call into.
//!
//! # What it is for
//!
//! Two things must never leave an exported function: a Rust panic, and a
//! Rust error. A panic that unwinds into a C frame is undefined behaviour in
//! the best case and an abort of someone else's process in the defined one.
//! An error is a Rust value, and C takes an integer.
//!
//! So an export's whole body is [`call`], and everything the export does is
//! the closure it passes. Whatever the closure does — returns, fails,
//! panics — comes out of here as a status, and nothing else comes out.
//! `cargo xtask unsafe-fence` holds every export to that shape, because the
//! one export that did its work outside the guard would be the one whose
//! panic crossed.
//!
//! # What a panic becomes
//!
//! [`ErrorCode::Panicked`], a FIXED message, and one broken object. Never
//! the panic's payload: a panic message is built from whatever was in hand
//! where it fired — a statement's text, a property's value — and an error
//! handed to a host is a thing that gets logged. The object the call was on
//! is marked broken, because what the unwound call left half-done is not a
//! state to run the next statement on, and every later call on it is refused
//! except the one that frees it. No other object is touched.
//!
//! The standard library's panic hook still prints the panic to the process's
//! standard error before the unwind reaches here. That is the host's
//! process and the host's hook: a library that replaced it would be
//! changing global state it was not given.

use std::panic::{AssertUnwindSafe, catch_unwind};

use engram::{Error, ErrorCode};
use engram_observe::{counted, sometimes};

use super::observe::counters;
use super::{errors, handles};

/// What a caller is told when a call panicked. Fixed: see the module
/// documentation.
pub(crate) const PANIC_MESSAGE: &str = "a call panicked inside the library and was caught at its boundary. The object it was on \
     is broken: free it. Nothing else was affected";

/// Where an export's error handle goes: the caller's `error_out`, which may
/// be null.
pub(crate) trait ErrorSink {
    /// Whether the caller asked for an error handle at all. When it did
    /// not, none is made: a handle nobody holds is a handle nobody frees.
    fn wanted(&self) -> bool;
    /// Hand the caller `error` — a handle it now owns, or 0 for a call that
    /// succeeded, so a program that never initialised its variable does not
    /// free whatever was in it.
    fn put(self, error: u64);
}

/// The sink of an export that takes no `error_out`: its status is the whole
/// story.
pub(crate) struct NoError;

impl ErrorSink for NoError {
    fn wanted(&self) -> bool {
        false
    }

    fn put(self, _error: u64) {}
}

#[cfg(test)]
thread_local! {
    /// Set by a test to make the guard's own work — what it does AFTER the
    /// body has returned or been caught — panic. See [`after_the_body`].
    static PANIC_AFTER_THE_BODY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Make the guard's own bookkeeping panic on this thread, or stop it doing
/// so: how a test meets a defect in the guard itself.
#[cfg(test)]
pub(crate) fn set_panic_after_the_body(on: bool) {
    PANIC_AFTER_THE_BODY.with(|p| p.set(on));
}

/// Run a piece of the guard's own work — the bookkeeping for a panic it
/// caught, the making of an error handle — so that a panic IN it is caught
/// too. `None` when it panicked.
///
/// The body is not the only thing between an export's `{` and its `}`. What
/// the guard does once the body is over is code as well, and code can
/// panic: a counter's trace, the handle table. A panic there would cross
/// into C exactly as one in the body would, from the one function written
/// to stop that. So the guard's tail is guarded by the same means, and what
/// a caller loses if it fails is the detail — the error's handle — never
/// the status, and never its process.
fn after_the_body<R>(work: impl FnOnce() -> R) -> Option<R> {
    let work = move || {
        #[cfg(test)]
        if PANIC_AFTER_THE_BODY.with(std::cell::Cell::get) {
            panic!("a test asked the guard's own work to panic");
        }
        work()
    };
    match catch_unwind(AssertUnwindSafe(work)) {
        Ok(done) => Some(done),
        Err(payload) => {
            // Leaked, not dropped: a payload's destructor is one more thing
            // that could panic, and there is no guard left after this one.
            std::mem::forget(payload);
            None
        }
    }
}

fn caught<R>(on: u64, body: impl FnOnce() -> Result<R, Error>) -> Result<R, Error> {
    // AssertUnwindSafe, and why it is sound to assert: the only state a
    // panicking body can leave behind is in the object `on` names, and that
    // object is marked broken below before anything can look at it again —
    // its latch, where it has one, is poisoned as well. Nothing observes
    // what the unwind interrupted.
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(answered) => answered,
        Err(payload) => {
            // The object is marked first and on its own: if anything below
            // fails, the one thing that must have happened has.
            let _ = after_the_body(|| handles::mark_broken(on));
            let _ = after_the_body(|| {
                counters::bump(&counters::PANICS_CAUGHT);
                counted!("capi.panics caught");
                sometimes!("capi.a panic was caught at the boundary");
            });
            // The payload is dropped here and its text goes nowhere. Its
            // own destructor may panic; that one is caught too, and then
            // the payload is leaked rather than dropped again.
            if let Err(second) = catch_unwind(AssertUnwindSafe(move || drop(payload))) {
                std::mem::forget(second);
            }
            Err(Error::new(ErrorCode::Panicked, PANIC_MESSAGE))
        }
    }
}

/// Run an export's body and answer with its status: 0, or the error's code.
///
/// `on` is the handle the call is on — the object a panic breaks — or 0 for
/// a call on none. `error_out` receives an error handle on failure and 0 on
/// success. If the handle cannot be made — the table is full, or making it
/// panicked — the caller is handed 0 and the status, which is still the
/// code.
pub(crate) fn call(on: u64, error_out: impl ErrorSink, body: impl FnOnce() -> Result<(), Error>) -> i32 {
    match caught(on, body) {
        Ok(()) => {
            error_out.put(0);
            0
        }
        Err(error) => {
            let status = i32::from(error.code().number());
            let handle = if error_out.wanted() {
                after_the_body(|| errors::issue(&error)).unwrap_or(0)
            } else {
                0
            };
            error_out.put(handle);
            // The error holds a message and nothing else: dropping it frees
            // a string.
            drop(error);
            status
        }
    }
}

/// [`call`], for an export that takes no `error_out`.
pub(crate) fn status(on: u64, body: impl FnOnce() -> Result<(), Error>) -> i32 {
    call(on, NoError, body)
}

/// Run a body that cannot fail and answer with its value — or with
/// `fallback`, if it panicked. For the one export that returns something
/// other than a status: the ABI's version.
pub(crate) fn value<T>(fallback: T, body: impl FnOnce() -> T) -> T {
    caught(0, || Ok(body())).unwrap_or(fallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Keep<'a>(&'a std::cell::Cell<u64>);

    impl ErrorSink for Keep<'_> {
        fn wanted(&self) -> bool {
            true
        }

        fn put(self, error: u64) {
            self.0.set(error);
        }
    }

    #[test]
    fn a_panic_is_a_status_and_a_fixed_message_and_never_its_payload() {
        let kept = std::cell::Cell::new(u64::MAX);
        let status = call(0, Keep(&kept), || panic!("the secret is {}", "hunter2"));
        assert_eq!(status, i32::from(ErrorCode::Panicked.number()));
        let handle = kept.get();
        assert_ne!(handle, 0, "the caller asked for an error and was given one");
        let mut message = String::new();
        errors::message(handle, |text| message = String::from_utf8_lossy(text).into_owned()).expect("an error");
        assert_eq!(message, PANIC_MESSAGE);
        assert!(!message.contains("hunter2"), "the payload reached the caller: {message}");
        errors::free(handle).expect("freed");
    }

    /// What guards "the guard's own work cannot panic across the boundary":
    /// with that work made to panic, a failing call still answers its
    /// status and hands back no error handle, and a panicking call still
    /// answers `Panicked` — neither unwinds out of the guard.
    #[test]
    fn a_panic_in_the_guards_own_work_costs_the_error_handle_and_never_the_status() {
        // A call that fails: making its error handle panics.
        let kept = std::cell::Cell::new(u64::MAX);
        set_panic_after_the_body(true);
        let failed = catch_unwind(AssertUnwindSafe(|| {
            call(0, Keep(&kept), || Err(Error::new(ErrorCode::InvalidArgument, "refused")))
        }));
        // A call that panics: the bookkeeping for the panic panics too.
        let panicked = catch_unwind(AssertUnwindSafe(|| call(0, Keep(&kept), || panic!("the body"))));
        let valued = catch_unwind(AssertUnwindSafe(|| value(7u32, || -> u32 { panic!("the body") })));
        set_panic_after_the_body(false);

        assert_eq!(
            failed.expect("the panic in the guard's tail crossed the guard"),
            i32::from(ErrorCode::InvalidArgument.number()),
            "the status is the call's own, whatever became of its error handle"
        );
        assert_eq!(kept.get(), 0, "no handle could be made, so the caller is handed 0");
        assert_eq!(
            panicked.expect("the panic in the panic's own bookkeeping crossed the guard"),
            i32::from(ErrorCode::Panicked.number())
        );
        assert_eq!(valued.expect("and from the export that returns a value"), 7);
    }

    /// CANARY for "a panic never crosses the boundary". The violation is
    /// applied — an export's work run with no guard around it — and the
    /// panic is shown to unwind out of the call. So a panic that comes back
    /// from [`call`] as a status was stopped by the guard and by nothing
    /// else; in an `extern "C"` function the same unwind is an abort.
    #[test]
    fn canary_a_body_run_with_no_guard_unwinds_out_of_the_call() {
        fn unguarded(body: impl FnOnce() -> Result<(), Error>) -> i32 {
            match body() {
                Ok(()) => 0,
                Err(error) => i32::from(error.code().number()),
            }
        }
        let violated = catch_unwind(|| unguarded(|| panic!("the body")));
        assert!(violated.is_err(), "the body's panic must leave a call that has no guard");
        assert_eq!(status(0, || panic!("the body")), i32::from(ErrorCode::Panicked.number()));
    }

    #[test]
    fn a_call_that_succeeds_clears_the_callers_error() {
        let kept = std::cell::Cell::new(u64::MAX);
        assert_eq!(call(0, Keep(&kept), || Ok(())), 0);
        assert_eq!(kept.get(), 0);
    }

    #[test]
    fn a_body_that_cannot_fail_answers_its_fallback_when_it_panics() {
        assert_eq!(value(7u32, || 3u32), 3);
        assert_eq!(value(7u32, || -> u32 { panic!("no") }), 7);
    }
}
