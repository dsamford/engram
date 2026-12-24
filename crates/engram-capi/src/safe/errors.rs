//! Errors, as objects a caller holds and frees.
//!
//! # Why an error is a handle and not a "last error"
//!
//! The usual C shape — a status, and a thread-local holding the message —
//! assumes the call and the question "what went wrong?" run on one OS
//! thread. Go moves a goroutine between threads between any two calls, the
//! JVM and Node do the same to theirs, and a binding there would read some
//! other call's message, or none. So the message travels WITH the failure:
//! the call hands back a handle to an immutable error, the caller reads it
//! from whatever thread it likes, and frees it.
//!
//! Immutable is what makes that free of ceremony: an error has no latch,
//! and two threads may read one at once.

use engram::{Category, Error, ErrorCode};

use super::consts;
use super::handles::{self, Kind};
use super::objects::Object;

/// `text`, with the NUL a C program's `%s` wants after it. The NUL is not
/// part of the length handed out.
pub(crate) fn nul_terminated(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len() + 1);
    bytes.extend_from_slice(text.as_bytes());
    bytes.push(0);
    bytes
}

/// The text of a NUL-terminated buffer: everything before its last byte.
pub(crate) fn text_of(terminated: &[u8]) -> &[u8] {
    terminated.split_last().map_or(&[], |(_, text)| text)
}

/// A failure, as the caller holds it.
pub(crate) struct ErrorObject {
    code: i32,
    category: i32,
    message: Vec<u8>,
    status: Vec<u8>,
    retry_after_ms: Option<u64>,
    retryable: bool,
}

/// The `ENGRAM_CATEGORY_*` number of a category.
pub(crate) fn category_number(category: Category) -> i32 {
    match category {
        Category::Misuse => consts::ENGRAM_CATEGORY_MISUSE,
        Category::Client => consts::ENGRAM_CATEGORY_CLIENT,
        Category::Transient => consts::ENGRAM_CATEGORY_TRANSIENT,
        Category::Security => consts::ENGRAM_CATEGORY_SECURITY,
        Category::Database => consts::ENGRAM_CATEGORY_DATABASE,
        // `Category` is non-exhaustive. A kind this build does not know is
        // answered as the one that asks the most of the caller.
        _ => consts::ENGRAM_CATEGORY_FATAL,
    }
}

/// Make an error handle for `error`. 0 when the table could not take it: the
/// status the call returns is then all the caller has, which is still the
/// code.
pub(crate) fn issue(error: &Error) -> u64 {
    let object = ErrorObject {
        code: i32::from(error.code().number()),
        category: category_number(error.category()),
        message: nul_terminated(error.message()),
        status: nul_terminated(error.status().unwrap_or("")),
        retry_after_ms: error
            .retry_after()
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
        retryable: error.is_retryable(),
    };
    handles::insert(Kind::Error, Object::Error(object)).unwrap_or(0)
}

fn with<R>(error: u64, f: impl FnOnce(&ErrorObject) -> R) -> Result<R, Error> {
    let entry = handles::get(error, &[Kind::Error])?;
    Ok(f(entry.object().error()?))
}

/// The error's code.
pub(crate) fn code(error: u64) -> Result<i32, Error> {
    with(error, |e| e.code)
}

/// The error's category.
pub(crate) fn category(error: u64) -> Result<i32, Error> {
    with(error, |e| e.category)
}

/// The error's message, handed to `put`.
pub(crate) fn message(error: u64, put: impl FnOnce(&[u8])) -> Result<(), Error> {
    with(error, |e| put(text_of(&e.message)))
}

/// The Neo4j status the engine decided the failure as, handed to `put`;
/// empty for a failure of the library's own.
pub(crate) fn status(error: u64, put: impl FnOnce(&[u8])) -> Result<(), Error> {
    with(error, |e| put(text_of(&e.status)))
}

/// When a retry can succeed, for a failure that says.
pub(crate) fn retry_after_ms(error: u64) -> Result<Option<u64>, Error> {
    with(error, |e| e.retry_after_ms)
}

/// Whether running the same thing again can succeed.
pub(crate) fn retryable(error: u64) -> Result<bool, Error> {
    with(error, |e| e.retryable)
}

/// Free the error.
pub(crate) fn free(error: u64) -> Result<(), Error> {
    handles::remove(error, &[Kind::Error]).map(drop)
}

/// The category of a status that is an error code — the same category an
/// error of that code reports — and nothing for a number that is none: 0,
/// which is no failure, included.
pub(crate) fn status_category(status: i32) -> Option<i32> {
    let number = u16::try_from(status).ok()?;
    ErrorCode::from_number(number).map(|code| category_number(code.category()))
}

/// The name of a status: `ok` for 0, an error code's stable name for one of
/// those, and nothing for a number that is neither.
pub(crate) fn status_name(status: i32) -> Option<&'static [u8]> {
    static NAMES: std::sync::OnceLock<Vec<(i32, Vec<u8>)>> = std::sync::OnceLock::new();
    let names = NAMES.get_or_init(|| {
        let mut names = vec![(consts::ENGRAM_OK, nul_terminated("ok"))];
        names.extend(
            ErrorCode::ALL
                .iter()
                .map(|code| (i32::from(code.number()), nul_terminated(code.name()))),
        );
        names
    });
    names
        .iter()
        .find(|(number, _)| *number == status)
        .map(|(_, name)| text_of(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_handed_out_has_a_nul_after_it_that_its_length_does_not_count() {
        let kept = nul_terminated("a\0b");
        assert_eq!(kept, b"a\0b\0");
        assert_eq!(text_of(&kept), b"a\0b", "an interior NUL is data");
        assert_eq!(text_of(&nul_terminated("")), b"");
    }

    #[test]
    fn every_code_has_a_name_and_a_number_that_is_not_a_code_has_none() {
        assert_eq!(status_name(0), Some(&b"ok"[..]));
        for code in ErrorCode::ALL {
            assert_eq!(
                status_name(i32::from(code.number())),
                Some(code.name().as_bytes()),
                "{code:?}"
            );
        }
        assert_eq!(status_name(1), None);
        assert_eq!(status_name(-1), None);
    }

    /// What guards "the category of a status comes from a function, not
    /// from arithmetic": every code's status answers the category an error
    /// of that code reports — including the two thousands that share one —
    /// and a number that is no error code answers none.
    #[test]
    fn a_status_has_the_category_an_error_of_its_code_reports() {
        for code in ErrorCode::ALL {
            let status = i32::from(code.number());
            let of_error = category_number(Error::new(*code, "x").category());
            assert_eq!(status_category(status), Some(of_error), "{code:?}");
        }
        // 3xxx and 4xxx are one category, and 9xxx is the sixth: the
        // thousands digit is not the category's number.
        assert_eq!(
            status_category(i32::from(ErrorCode::Conflict.number())),
            status_category(i32::from(ErrorCode::RateLimited.number()))
        );
        assert_eq!(
            status_category(i32::from(ErrorCode::Poisoned.number())),
            Some(consts::ENGRAM_CATEGORY_FATAL)
        );
        assert_ne!(
            status_category(i32::from(ErrorCode::Unauthorized.number())),
            Some(i32::from(ErrorCode::Unauthorized.number()) / 1000),
            "a category is not its code's thousands digit"
        );
        for not_a_code in [0, 1, -1, 999, 1000, 70_000, i32::MAX, i32::MIN] {
            assert_eq!(status_category(not_a_code), None, "{not_a_code}");
        }
    }

    #[test]
    fn a_category_is_one_of_the_six_the_header_names() {
        assert_eq!(category_number(ErrorCode::Busy.category()), consts::ENGRAM_CATEGORY_MISUSE);
        assert_eq!(category_number(ErrorCode::Syntax.category()), consts::ENGRAM_CATEGORY_CLIENT);
        assert_eq!(category_number(ErrorCode::Conflict.category()), consts::ENGRAM_CATEGORY_TRANSIENT);
        assert_eq!(category_number(ErrorCode::RateLimited.category()), consts::ENGRAM_CATEGORY_TRANSIENT);
        assert_eq!(category_number(ErrorCode::Forbidden.category()), consts::ENGRAM_CATEGORY_SECURITY);
        assert_eq!(category_number(ErrorCode::Internal.category()), consts::ENGRAM_CATEGORY_DATABASE);
        assert_eq!(category_number(ErrorCode::Poisoned.category()), consts::ENGRAM_CATEGORY_FATAL);
    }
}
