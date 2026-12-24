//! Serving a database over Bolt, from the program that embeds it.
//!
//! `engram_database_serve` starts a Bolt listener over the same database
//! your own sessions use: one store, one set of graphs. A driver that
//! connects and a session opened in-process see each other's writes and are
//! held to the same limits. A database may have several listeners.
//!
//! An open port has to be asked for. A database that authenticates nobody
//! is not served unless the flags say `ENGRAM_SERVE_ALLOW_UNAUTHENTICATED`,
//! and not on an address other machines can reach unless they also say
//! `ENGRAM_SERVE_ALLOW_OFF_LOOPBACK`.
//!
//! What a listener weakens at its address — a database that authenticates
//! nobody, or serves plaintext, reached there, and from other machines when
//! it is off loopback — is a weakened default: each line is written to the
//! log, and recorded on the audit trail where the database keeps one, before
//! the listener accepts a connection, and `engram_server_weakened` reads
//! them.
//!
//! A server handle may be used from any number of threads at once. Freeing
//! it does not stop the listener: `engram_server_shutdown` does, and so
//! does closing the database.

use super::marshal::{BytesOut, ErrorOut, OptionalOut, Out, flag, with_text};
use super::{EngramDatabase, EngramError, EngramResult, EngramServer};
use crate::safe::{guard, server};

/// Serve the database over Bolt on `address` — `127.0.0.1:7687`, or port 0
/// to be given a free one. Returns once the listener is bound and
/// accepting.
///
/// `flags` are `ENGRAM_SERVE_*`, or 0 to accept nothing: a database that
/// authenticates nobody — one opened with `security` off, or with a
/// configuration whose authentication is off — is then refused with
/// `ENGRAM_ERR_NOT_OFFERED`. A database that is closed or closing is
/// refused with `ENGRAM_ERR_CLOSED`, and one that was poisoned with
/// `ENGRAM_ERR_POISONED`.
/// `server_out` receives the handle; free it with `engram_server_free`.
///
/// Serving off loopback with `ENGRAM_SERVE_ALLOW_OFF_LOOPBACK` a database
/// that authenticates nobody, or one whose configuration allows plaintext,
/// is a weakened default: it is written to the log, and recorded on the
/// audit trail where the database keeps one, before the listener accepts a
/// connection. `engram_server_weakened` reads each such line.
///
/// # Safety
///
/// `address` is an input of `address_len` bytes (rule 1). `server_out` is a
/// required out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_database_serve(
    database: EngramDatabase,
    address: *const u8,
    address_len: usize,
    flags: u32,
    server_out: *mut EngramServer,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        database,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `server_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let out = unsafe { Out::new("server_out", server_out) }?;
            // SAFETY: `address` is readable for `address_len` bytes for the
            // whole call, as this function's contract in engram.h requires
            // (rule 1); the borrow does not leave its closure.
            let serving = unsafe {
                with_text("address", address, address_len, |address| {
                    server::serve(database, address, flags)
                })
            }?;
            out.put(serving);
            Ok(())
        },
    )
}

/// The address the listener is bound to, as text: `127.0.0.1:52811`. What a
/// driver connects to, after `bolt://`.
///
/// `address` receives a pointer to it and `address_len` its length. The
/// text lives until the server handle is freed.
///
/// # Safety
///
/// `address` and `address_len` are required out-parameters (rule 2).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_server_address(
    server: EngramServer,
    address: *mut *const u8,
    address_len: *mut usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        server,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `address` and `address_len` are writable, as this
            // function's contract in engram.h requires (rule 2).
            let out = unsafe { BytesOut::new("address", address, address_len) }?;
            server::address(server, |text| out.put(text))
        },
    )
}

/// Whether the listener is still accepting connections.
///
/// # Safety
///
/// `accepting` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_server_accepting(
    server: EngramServer,
    accepting: *mut i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        server,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `accepting` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let out = unsafe { Out::new("accepting", accepting) }?;
            out.put(flag(server::accepting(server)?));
            Ok(())
        },
    )
}

/// What serving at this listener's address weakens, as a result: one
/// column, `text`, and a row for each line, each naming the address. The
/// open's report (the `open_report` report's `weakened` rows) names what the
/// database weakens as one served nowhere; these lines are what this
/// listener adds: a database that authenticates nobody, or serves plaintext,
/// reached at this address, and from other machines when it is off
/// loopback. A database opened with `security` off has none on loopback.
/// Each line was written to the log, and recorded on the audit trail where
/// the database keeps one, before the listener accepted a connection.
///
/// `result_out` receives the result; free it with `engram_result_free`. The
/// lines are the listener's for its life, and are read so after it stopped.
///
/// # Safety
///
/// `result_out` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_server_weakened(
    server: EngramServer,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        server,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let out = unsafe { Out::new("result_out", result_out) }?;
            out.put(server::weakened(server)?);
            Ok(())
        },
    )
}

/// Stop the listener. The database, its in-process sessions and its other
/// listeners go on, and the handle is still yours to free.
///
/// `stopped` says which of two things happened; it may be null.
///
/// It receives 1 when the listener stopped accepting within `within_ms`
/// milliseconds. Its port is then released and its connections are closed:
/// a client of it is disconnected.
///
/// It receives 0 when the listener had not stopped accepting by then. It
/// has been told to stop, but its connections are NOT closed and its port
/// may still be bound: call again, with more time, to close them.
///
/// # Safety
///
/// `stopped` is an optional out-parameter: it may be null (rule 2).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_server_shutdown(
    server: EngramServer,
    within_ms: u64,
    stopped: *mut i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        server,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `stopped` is null or writable, as this function's
            // contract in engram.h requires (rule 2).
            let out = unsafe { OptionalOut::new(stopped) };
            out.put(flag(server::shutdown(server, within_ms)?));
            Ok(())
        },
    )
}

/// Free a server handle. The listener is NOT stopped by this.
///
/// # Safety
///
/// Always safe to call: it takes no pointer. A handle that is not a live
/// server is refused, not used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_server_free(server: EngramServer) -> i32 {
    guard::status(server, || server::free(server))
}
