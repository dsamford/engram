//! Options: how a database is opened, said as keys and values.
//!
//! ```text
//! storage                  memory (the default) | durable | paged
//! path                     the data directory, for durable and paged
//! cache_bytes              the block cache's size, for paged
//! security                 off (the default) | defaults | file | toml
//! security.file            the configuration file, for security = file
//! security.toml            the configuration text, for security = toml
//! default_graph.realm      the realm a session is bound to when it names
//! default_graph.namespace    none, and the namespace: 1 and 1 unless set
//! on_fatal                 poison (the default) | abort
//! handoff_spin             how many times a call looks for its reply before
//!                            its thread parks; 0 parks at once
//! ```
//!
//! Every other key is one of the database's settings, by its name —
//! `workers`, `row_budget`, `group_commit` and some eighty more. A key that
//! is neither is refused when it is SET, with the closest setting's name in
//! the message: nothing is opened on a misspelt option.

use super::marshal::{ErrorOut, Out, with_text};
use super::{EngramError, EngramOptions};
use crate::safe::{guard, options};

/// New options: a database in memory, authenticating nobody, every setting
/// at its default.
///
/// `options_out` receives the handle. Free it with `engram_options_free`;
/// opening a database does not consume it.
///
/// # Safety
///
/// `options_out` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_options_new(options_out: *mut EngramOptions, error_out: *mut EngramError) -> i32 {
    guard::call(
        0,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `options_out` is writable, as this function's
            // contract in engram.h requires (rule 2).
            let out = unsafe { Out::new("options_out", options_out) }?;
            out.put(options::new()?);
            Ok(())
        },
    )
}

/// Set one option. See the top of this section for the keys.
///
/// A key that does not exist is refused with `ENGRAM_ERR_UNKNOWN_OPTION`,
/// and a value the key cannot hold with `ENGRAM_ERR_BAD_OPTION_VALUE` — here,
/// not at the open. A key set twice keeps the last value. Keys that do not
/// fit together — a `path` with `storage` left at `memory` — are refused by
/// `engram_database_open`, before it opens anything.
///
/// # Safety
///
/// `key` and `value` are inputs of `key_len` and `value_len` bytes (rule 1).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_options_set(
    options: EngramOptions,
    key: *const u8,
    key_len: usize,
    value: *const u8,
    value_len: usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        options,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `key` is readable for `key_len` bytes and `value` for
            // `value_len`, for the whole call, as this function's contract
            // in engram.h requires (rule 1); neither borrow leaves its
            // closure.
            unsafe {
                with_text("key", key, key_len, |key| {
                    with_text("value", value, value_len, |value| options::set(options, key, value))
                })
            }
        },
    )
}

/// Free options.
///
/// # Safety
///
/// Always safe to call: it takes no pointer. A handle that is not live
/// options is refused, not used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_options_free(options: EngramOptions) -> i32 {
    guard::status(options, || options::free(options))
}
