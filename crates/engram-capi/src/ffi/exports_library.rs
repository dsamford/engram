//! The library itself: its version, the names of its statuses, where its
//! log lines go, and what it is holding.

use std::ffi::c_void;

use engram::{Error, ErrorCode};

use super::EngramError;
use super::callback::{EngramLogCallback, HostCallback};
use super::marshal::{BytesOut, ErrorOut, Out};
use crate::safe::{self, consts, errors, guard, handles, log, observe};

/// The version of the ABI this library was built with:
/// `(ENGRAM_ABI_MAJOR << 16) | ENGRAM_ABI_MINOR`.
///
/// Compare it with the header you compiled against before calling anything
/// else. The same major and a minor at least as high is a library your
/// program runs against; anything else is not.
///
/// This is the one function that does not return a status. It cannot fail.
///
/// # Safety
///
/// Always safe to call: it takes no pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_abi_version() -> u32 {
    guard::value(0, || consts::ABI_VERSION)
}

/// The library's version, as text: for this release, `0.3.1`.
///
/// `version` receives a pointer to it and `version_len` its length. The text
/// lives for as long as the library is loaded.
///
/// # Safety
///
/// `version` and `version_len` are required out-parameters (rule 2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_library_version(version: *mut *const u8, version_len: *mut usize) -> i32 {
    guard::status(0, || {
        // SAFETY: `version` and `version_len` are writable, as this
        // function's contract in engram.h requires (rule 2).
        let out = unsafe { BytesOut::new("version", version, version_len) }?;
        out.put(safe::version());
        Ok(())
    })
}

/// The name of a status: `ok` for `ENGRAM_OK`, and for an `ENGRAM_ERR_*`
/// code its stable name in lower case — `busy`, `invalid_handle`, `syntax`.
///
/// For a log line or a binding's exception names. A number that is no
/// status is refused with `ENGRAM_ERR_INVALID_ARGUMENT`. The text lives for
/// as long as the library is loaded.
///
/// # Safety
///
/// `name` and `name_len` are required out-parameters (rule 2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_status_name(status: i32, name: *mut *const u8, name_len: *mut usize) -> i32 {
    guard::status(0, || {
        // SAFETY: `name` and `name_len` are writable, as this function's
        // contract in engram.h requires (rule 2).
        let out = unsafe { BytesOut::new("name", name, name_len) }?;
        let Some(text) = errors::status_name(status) else {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("{status} is not a status this library returns"),
            ));
        };
        out.put(text);
        Ok(())
    })
}

/// The category of a status: for an `ENGRAM_ERR_*` code, the
/// `ENGRAM_CATEGORY_*` every error of that code has.
///
/// This is how a status alone is classified — whose mistake it was, and
/// whether trying again can help — when the call that returned it was given
/// no `error_out`. It is the same answer `engram_error_category` gives for
/// an error of that code. Do not work a category out from the number: the
/// categories are numbered 1 to 6, two ranges of codes share one, and a
/// range added later will belong to whichever category this function says.
///
/// `ENGRAM_OK` is no failure and has no category: it, and any number that
/// is no error code, is refused with `ENGRAM_ERR_INVALID_ARGUMENT`.
///
/// # Safety
///
/// `category` is a required out-parameter (rule 2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_status_category(status: i32, category: *mut i32) -> i32 {
    guard::status(0, || {
        // SAFETY: `category` is writable, as this function's contract in
        // engram.h requires (rule 2).
        let out = unsafe { Out::new("category", category) }?;
        let Some(of_status) = errors::status_category(status) else {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("{status} is not an error code, and only an error code has a category"),
            ));
        };
        out.put(of_status);
        Ok(())
    })
}

/// How many handles are live: issued and not yet freed, of every kind,
/// errors included.
///
/// A program that frees what it is given ends with 0. A test for a binding's
/// leaks reads this before and after.
///
/// # Safety
///
/// `count` is a required out-parameter (rule 2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_library_live_handles(count: *mut u64) -> i32 {
    guard::status(0, || {
        // SAFETY: `count` is writable, as this function's contract in
        // engram.h requires (rule 2).
        let out = unsafe { Out::new("count", count) }?;
        out.put(handles::live());
        Ok(())
    })
}

/// One of the library's own counters: `which` is an `ENGRAM_COUNTER_*`.
///
/// They count what a binding would otherwise never see: panics caught,
/// stale handles refused, calls refused as busy, log lines dropped. Each
/// only ever rises, and is the whole process's. A number that names no
/// counter is refused with `ENGRAM_ERR_INVALID_ARGUMENT`.
///
/// # Safety
///
/// `value` is a required out-parameter (rule 2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_library_counter(which: u32, value: *mut u64) -> i32 {
    guard::status(0, || {
        // SAFETY: `value` is writable, as this function's contract in
        // engram.h requires (rule 2).
        let out = unsafe { Out::new("value", value) }?;
        let Some(counted) = observe::counters::read(which) else {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("{which} names no counter: see the ENGRAM_COUNTER_* constants"),
            ));
        };
        out.put(counted);
        Ok(())
    })
}

/// Send the database's log lines to `callback` instead of the process's
/// standard error, or — with a null `callback` — put them back.
///
/// The callback is the PROCESS's: every database in it logs through the one
/// installed. Lines less important than `min_level` (an `ENGRAM_LOG_*`) are
/// dropped before they are made.
///
/// The callback is called from one thread the library owns, never from the
/// thread that wrote the line and never while the database holds a lock, so
/// it may take its time and may call anything — except this function, which
/// it is refused. Lines wait for it in a bounded queue; when the queue is
/// full a line is dropped rather than the database made to wait, and
/// `ENGRAM_COUNTER_LOG_LINES_DROPPED` counts it. `line` is valid only for
/// the duration of the call and has a NUL after its `len` bytes.
///
/// Every line is either handed to the callback or counted by that counter:
/// one still waiting in the queue when the callback is removed is counted,
/// not delivered.
///
/// Installing over a callback, or removing one, returns only when the old
/// callback is not running and will not be called again: after that, what
/// its `user` pointed at may be freed. If another thread is installing or
/// removing at the same moment the call is refused with `ENGRAM_ERR_BUSY`.
/// If the new callback cannot be started the call fails with
/// `ENGRAM_ERR_INTERNAL` and nothing is changed: a callback that was
/// installed is still installed, and still receives lines.
///
/// # Safety
///
/// `callback`, if not null, must be a function that may be called from
/// another thread with `user` as its first argument, until this function is
/// called again and has returned, and that returns normally from every
/// call: it must not unwind (see `engram_log_callback`). `user` is passed
/// back to it and is never read or written by the library; it may be null.
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_log_set_callback(
    callback: EngramLogCallback,
    user: *mut c_void,
    min_level: i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        0,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || match callback {
            None => log::remove(),
            Some(function) => {
                // SAFETY: the caller promised `function` may be called from
                // a thread of the library's with `user`, until this
                // function is called again and has returned — which is the
                // whole of `HostCallback::new`'s contract.
                let host = unsafe { HostCallback::new(function, user) };
                log::install(host, min_level)
            }
        },
    )
}
