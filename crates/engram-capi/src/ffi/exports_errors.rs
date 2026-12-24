//! Errors: what a call that failed hands back, when it was given somewhere
//! to put it.
//!
//! An error is immutable and belongs to whoever received it. It may be read
//! from any thread, by several at once, and is freed with
//! `engram_error_free`. Branch on its code; show its message to a person.
//! These functions take no `error_out` of their own: their status is the
//! whole of what can go wrong with them.

use super::EngramError;
use super::marshal::{BytesOut, Out, flag};
use crate::safe::{errors, guard};

/// The error's code: the `ENGRAM_ERR_*` number the failed call also returned
/// as its status.
///
/// # Safety
///
/// `code` is a required out-parameter (rule 2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_error_code(error: EngramError, code: *mut i32) -> i32 {
    guard::status(error, || {
        // SAFETY: `code` is writable, as this function's contract in
        // engram.h requires (rule 2).
        let out = unsafe { Out::new("code", code) }?;
        out.put(errors::code(error)?);
        Ok(())
    })
}

/// What kind of failure it is: an `ENGRAM_CATEGORY_*`. Who has to do
/// something about it, and whether doing the same thing again can work.
///
/// # Safety
///
/// `category` is a required out-parameter (rule 2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_error_category(error: EngramError, category: *mut i32) -> i32 {
    guard::status(error, || {
        // SAFETY: `category` is writable, as this function's contract in
        // engram.h requires (rule 2).
        let out = unsafe { Out::new("category", category) }?;
        out.put(errors::category(error)?);
        Ok(())
    })
}

/// The error's message, for a person. Not a contract: branch on the code.
///
/// `message` receives a pointer to the text and `message_len` its length.
/// The text lives until the error is freed.
///
/// # Safety
///
/// `message` and `message_len` are required out-parameters (rule 2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_error_message(
    error: EngramError,
    message: *mut *const u8,
    message_len: *mut usize,
) -> i32 {
    guard::status(error, || {
        // SAFETY: `message` and `message_len` are writable, as this
        // function's contract in engram.h requires (rule 2).
        let out = unsafe { BytesOut::new("message", message, message_len) }?;
        errors::message(error, |text| out.put(text))
    })
}

/// The status a Bolt driver would have been sent for the same failure —
/// `Neo.ClientError.Statement.SyntaxError` — when the engine decided it.
///
/// Empty for a failure of the library's own: a stale handle, an unknown
/// option, a closed database. The text lives until the error is freed.
///
/// # Safety
///
/// `status` and `status_len` are required out-parameters (rule 2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_error_status(
    error: EngramError,
    status: *mut *const u8,
    status_len: *mut usize,
) -> i32 {
    guard::status(error, || {
        // SAFETY: `status` and `status_len` are writable, as this
        // function's contract in engram.h requires (rule 2).
        let out = unsafe { BytesOut::new("status", status, status_len) }?;
        errors::status(error, |text| out.put(text))
    })
}

/// When a retry can succeed, for a failure that says: a rate limit names
/// the moment its budget refills.
///
/// `has_retry_after` receives 1 and `milliseconds` the wait when the error
/// says; otherwise `has_retry_after` receives 0 and `milliseconds` 0.
///
/// # Safety
///
/// `has_retry_after` and `milliseconds` are required out-parameters (rule
/// 2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_error_retry_after_ms(
    error: EngramError,
    has_retry_after: *mut i32,
    milliseconds: *mut u64,
) -> i32 {
    guard::status(error, || {
        // SAFETY: `has_retry_after` and `milliseconds` are writable, as
        // this function's contract in engram.h requires (rule 2).
        let (has, ms) = unsafe {
            (
                Out::new("has_retry_after", has_retry_after)?,
                Out::new("milliseconds", milliseconds)?,
            )
        };
        let wait = errors::retry_after_ms(error)?;
        has.put(flag(wait.is_some()));
        ms.put(wait.unwrap_or(0));
        Ok(())
    })
}

/// Whether running the same thing again can succeed: a conflict, a rate
/// limit, a provider that did not answer.
///
/// # Safety
///
/// `retryable` is a required out-parameter (rule 2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_error_retryable(error: EngramError, retryable: *mut i32) -> i32 {
    guard::status(error, || {
        // SAFETY: `retryable` is writable, as this function's contract in
        // engram.h requires (rule 2).
        let out = unsafe { Out::new("retryable", retryable) }?;
        out.put(flag(errors::retryable(error)?));
        Ok(())
    })
}

/// Free an error. Its message and status are dead from here.
///
/// # Safety
///
/// Always safe to call: it takes no pointer. A handle that is not a live
/// error is refused, not used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_error_free(error: EngramError) -> i32 {
    guard::status(error, || errors::free(error))
}
