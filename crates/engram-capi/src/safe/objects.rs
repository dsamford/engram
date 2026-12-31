//! The objects a handle names, and the latch the single-threaded ones are
//! held under.
//!
//! # Two kinds of object
//!
//! A database, a server and an error are thread-safe: any number of threads
//! may call on one at once, and the library does no more than hand each its
//! object.
//!
//! A session, a result, a reader, a writer and an options object are one
//! conversation each: a second caller in the middle of the first's would
//! read a cursor the first is moving. In Rust the borrow checker says so. A
//! C program — and every runtime that moves a call between OS threads — can
//! do it by accident, so each of those objects sits under a [`Latch`].
//!
//! # Why the latch never waits
//!
//! It is taken with `try_lock` and nothing else. The second caller is
//! answered [`ErrorCode::Busy`], at once. A latch that WAITED would turn a
//! binding's mistake into a deadlock in someone else's process — a session
//! used from a callback that the same session's call is waiting on — and a
//! deadlock has no error code. Busy does.

use std::sync::{Mutex, TryLockError};

use engram::{Error, ErrorCode};
use engram_observe::{counted, sometimes};

use super::database::DatabaseObject;
use super::errors::ErrorObject;
use super::observe::counters;
use super::options::OptionsState;
use super::reader::ReaderState;
use super::results::ResultState;
use super::server::ServerObject;
use super::session::SessionState;
use super::writer::Writer;

fn busy() -> Error {
    counters::bump(&counters::BUSY_REFUSALS);
    counted!("capi.busy refusals");
    sometimes!("capi.a busy object was refused");
    Error::new(
        ErrorCode::Busy,
        "the object is in use by another call on another thread: nothing was done, and nothing waited",
    )
}

fn freed() -> Error {
    Error::new(ErrorCode::InvalidHandle, "the object was freed while this call was starting")
}

fn broken() -> Error {
    Error::new(
        ErrorCode::Panicked,
        "an earlier call on this object panicked inside the library: it is broken, and can only be freed",
    )
}

/// One object, one caller at a time. See the module documentation.
pub(crate) struct Latch<T>(Mutex<Option<T>>);

impl<T> Latch<T> {
    pub(crate) fn new(value: T) -> Latch<T> {
        Latch(Mutex::new(Some(value)))
    }

    /// Run `f` on the object, or refuse: busy when another call holds it,
    /// broken when a call on it panicked, freed when it was freed between
    /// this call's lookup and here.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut T) -> Result<R, Error>) -> Result<R, Error> {
        match self.0.try_lock() {
            Ok(mut held) => match held.as_mut() {
                Some(value) => f(value),
                None => Err(freed()),
            },
            Err(TryLockError::WouldBlock) => Err(busy()),
            // A call panicked while it held the latch. What it left is not
            // a state to go on from.
            Err(TryLockError::Poisoned(_)) => Err(broken()),
        }
    }

    /// Take the object out, for its free. Busy when a call is in the middle
    /// of it — a free does not wait either — and allowed on a broken one,
    /// which is the only thing a broken one is good for.
    pub(crate) fn take(&self) -> Result<T, Error> {
        let taken = match self.0.try_lock() {
            Ok(mut held) => held.take(),
            Err(TryLockError::WouldBlock) => return Err(busy()),
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner().take(),
        };
        taken.ok_or_else(freed)
    }
}

/// A session under its latch, and beside it what stops its statement: a stop
/// comes while another call holds the latch, so it takes none. It holds
/// neither the session nor its database.
pub(crate) struct SessionObject {
    pub(crate) state: Latch<SessionState>,
    pub(crate) stopper: engram::Stopper,
}

/// What a handle names.
pub(crate) enum Object {
    /// An error.
    Error(ErrorObject),
    /// Options, being built.
    Options(Latch<OptionsState>),
    /// A database.
    Database(DatabaseObject),
    /// A session.
    Session(SessionObject),
    /// A result.
    Result(Latch<ResultState>),
    /// A reader over the caller's bytes.
    Reader(Latch<ReaderState>),
    /// A writer.
    Writer(Latch<Writer>),
    /// A Bolt listener.
    Server(ServerObject),
}

/// The table handed back an object of a kind its own lookup had just checked
/// it was not. A defect of this library, answered as one rather than
/// panicked on.
fn mismatched() -> Error {
    Error::new(ErrorCode::Internal, "a handle's object is not the kind its handle says")
}

impl Object {
    pub(crate) fn error(&self) -> Result<&ErrorObject, Error> {
        match self {
            Object::Error(e) => Ok(e),
            _ => Err(mismatched()),
        }
    }

    pub(crate) fn options(&self) -> Result<&Latch<OptionsState>, Error> {
        match self {
            Object::Options(o) => Ok(o),
            _ => Err(mismatched()),
        }
    }

    pub(crate) fn database(&self) -> Result<&DatabaseObject, Error> {
        match self {
            Object::Database(d) => Ok(d),
            _ => Err(mismatched()),
        }
    }

    pub(crate) fn session(&self) -> Result<&Latch<SessionState>, Error> {
        match self {
            Object::Session(s) => Ok(&s.state),
            _ => Err(mismatched()),
        }
    }

    pub(crate) fn session_stopper(&self) -> Result<&engram::Stopper, Error> {
        match self {
            Object::Session(s) => Ok(&s.stopper),
            _ => Err(mismatched()),
        }
    }

    pub(crate) fn result(&self) -> Result<&Latch<ResultState>, Error> {
        match self {
            Object::Result(r) => Ok(r),
            _ => Err(mismatched()),
        }
    }

    pub(crate) fn reader(&self) -> Result<&Latch<ReaderState>, Error> {
        match self {
            Object::Reader(r) => Ok(r),
            _ => Err(mismatched()),
        }
    }

    pub(crate) fn writer(&self) -> Result<&Latch<Writer>, Error> {
        match self {
            Object::Writer(w) => Ok(w),
            _ => Err(mismatched()),
        }
    }

    pub(crate) fn server(&self) -> Result<&ServerObject, Error> {
        match self {
            Object::Server(s) => Ok(s),
            _ => Err(mismatched()),
        }
    }
}

/// Panic in the middle of a call on `handle` — holding its latch, when it
/// has one, as a real panic inside a statement would be. For the one test
/// that needs a panic to cross the guard; a shipped library has no such
/// thing.
#[cfg(test)]
pub(crate) fn panic_inside(handle: u64, says: &str) -> Result<(), Error> {
    use super::handles::{self, Kind};
    let entry = handles::get(
        handle,
        &[
            Kind::Options,
            Kind::Database,
            Kind::Session,
            Kind::Result,
            Kind::Reader,
            Kind::Writer,
            Kind::Server,
        ],
    )?;
    match entry.object() {
        Object::Options(latch) => latch.with(|_| -> Result<(), Error> { panic!("{says}") }),
        Object::Session(session) => session.state.with(|_| -> Result<(), Error> { panic!("{says}") }),
        Object::Result(latch) => latch.with(|_| -> Result<(), Error> { panic!("{says}") }),
        Object::Reader(latch) => latch.with(|_| -> Result<(), Error> { panic!("{says}") }),
        Object::Writer(latch) => latch.with(|_| -> Result<(), Error> { panic!("{says}") }),
        Object::Error(_) | Object::Database(_) | Object::Server(_) => panic!("{says}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;
    use std::time::Duration;

    /// CANARY for "two threads on one session get busy, never a wait and
    /// never a race". The violation is applied — the object's mutex taken
    /// with a lock that waits — and it is shown to wait for as long as the
    /// first caller is inside. The latch as it is answers busy at once. So
    /// a test that sees busy is seeing `try_lock`, and one that saw a wait
    /// would be seeing this.
    #[test]
    fn canary_a_latch_taken_with_a_lock_that_waits_keeps_the_second_caller_waiting() {
        let latch = &Latch::new(0u32);
        let (inside, is_inside) = channel();
        let (leave, may_leave) = channel::<()>();
        let (through, got_through) = channel();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                latch.with(|_| {
                    let _ = inside.send(());
                    let _ = may_leave.recv();
                    Ok(())
                })
            });
            is_inside.recv().expect("the first caller is inside");

            // As it is: the second caller is told busy, and is not kept.
            assert_eq!(latch.with(|_| Ok(())).expect_err("held").code(), ErrorCode::Busy);
            assert_eq!(latch.take().expect_err("held: a free does not wait either").code(), ErrorCode::Busy);

            // The violation: a lock that waits.
            scope.spawn(move || {
                let held = latch.0.lock();
                let _ = through.send(held.is_ok());
            });
            assert!(
                got_through.recv_timeout(Duration::from_millis(300)).is_err(),
                "a lock that waits must not come back while the first caller is inside"
            );
            leave.send(()).expect("the first caller is let go");
            assert_eq!(
                got_through.recv_timeout(Duration::from_secs(30)).ok(),
                Some(true),
                "and it gets through once the first caller has left"
            );
        });
    }

    /// Two threads on one object: while the first caller is inside, the
    /// second is answered busy at once, and a free is too. Neither is kept
    /// waiting: the first stays inside until both answers are in, or a
    /// deadline passes, and a caller kept waiting is reported as such rather
    /// than hanging the test.
    #[test]
    fn a_second_caller_is_answered_busy_at_once_and_never_kept_waiting() {
        let latch = &Latch::new(0u32);
        let (inside, is_inside) = channel();
        let (leave, may_leave) = channel::<()>();
        let (answered, got_answer) = channel();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                latch.with(|_| {
                    let _ = inside.send(());
                    let _ = may_leave.recv_timeout(Duration::from_secs(60));
                    Ok(())
                })
            });
            is_inside.recv().expect("the first caller is inside");
            scope.spawn(move || {
                let called = latch.with(|_| Ok(())).err().map(|e| e.code());
                let freed = latch.take().err().map(|e| e.code());
                let _ = answered.send((called, freed));
            });
            let answer = got_answer.recv_timeout(Duration::from_secs(5));
            leave.send(()).expect("the first caller is let go");
            assert_eq!(
                answer.ok(),
                Some((Some(ErrorCode::Busy), Some(ErrorCode::Busy))),
                "the second caller was kept waiting while the first was inside, or was not told busy"
            );
        });
    }
}
