//! Sessions and transactions.
//!
//! A session is one conversation with the database: its statements run one
//! after another, in the graph it is bound to, as the principal it logged on
//! as. Each is authorized, limited and audited as that principal, and its
//! answer is returned only when everything it read is durable — exactly what
//! a statement is promised over Bolt, because it is decided by the same code.
//!
//! A session is used by one call at a time. A transaction is the session's
//! own state: begin one, and every statement and typed operation on the
//! session runs in it until it is committed or rolled back.

use super::marshal::{BytesOut, ErrorOut, OptionalBytesOut, Out, flag, truth, with_bytes, with_text};
use super::{EngramDatabase, EngramError, EngramResult, EngramSession};
use crate::safe::{guard, session};

/// Open a session on the database's default graph, logged on as nobody.
///
/// On a database opened with `security` = `off` that is the program's own,
/// trusted session. On one that authenticates it is refused with
/// `ENGRAM_ERR_UNAUTHORIZED`: use `engram_session_authenticate`.
///
/// `session_out` receives the handle. Close it with `engram_session_close`.
///
/// # Safety
///
/// `session_out` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_session_open(
    database: EngramDatabase,
    session_out: *mut EngramSession,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        database,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `session_out` is writable, as this function's
            // contract in engram.h requires (rule 2).
            let out = unsafe { Out::new("session_out", session_out) }?;
            out.put(session::open(database, None)?);
            Ok(())
        },
    )
}

/// Open a session on the graph `(realm, namespace)`: a realm is a tenant,
/// and a namespace one graph of that tenant.
///
/// With `security` = `off`, any graph a session names exists: it is created
/// empty the first time one is asked for. With security on, only the graphs
/// the configuration declares are served, and another is refused with
/// `ENGRAM_ERR_GRAPH_NOT_SERVED`.
///
/// # Safety
///
/// `session_out` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_session_open_on(
    database: EngramDatabase,
    realm: u32,
    namespace: u32,
    session_out: *mut EngramSession,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        database,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `session_out` is writable, as this function's
            // contract in engram.h requires (rule 2).
            let out = unsafe { Out::new("session_out", session_out) }?;
            out.put(session::open(database, Some((realm, namespace)))?);
            Ok(())
        },
    )
}

/// Open a session logged on with a credential.
///
/// `scheme` is `basic` — a local account, with its subject in `principal`
/// and its password in `credential` — or `bearer`, a token from a configured
/// identity provider in `credential`, with `principal` empty.
///
/// The session is bound to the graph its principal is bound to; or, with
/// `has_graph` 1, to `(realm, namespace)` when that is one it may open.
/// Everything the session does is authorized, limited and audited as that
/// principal, exactly as over Bolt.
///
/// A database that does not authenticate — one opened with `security` off,
/// or with a configuration whose authentication is off — checks no
/// credential, and refuses this call with `ENGRAM_ERR_NOT_OFFERED`: a
/// session handed back there would look like a login that had succeeded,
/// whatever the password. Open its sessions with `engram_session_open`.
///
/// # Safety
///
/// `scheme`, `principal` and `credential` are inputs of their lengths (rule
/// 1). `session_out` is a required out-parameter (rule 2). `error_out` may
/// be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_session_authenticate(
    database: EngramDatabase,
    scheme: *const u8,
    scheme_len: usize,
    principal: *const u8,
    principal_len: usize,
    credential: *const u8,
    credential_len: usize,
    has_graph: i32,
    realm: u32,
    namespace: u32,
    session_out: *mut EngramSession,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        database,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `session_out` is writable, as this function's
            // contract in engram.h requires (rule 2).
            let out = unsafe { Out::new("session_out", session_out) }?;
            let graph = truth("has_graph", has_graph)?.then_some((realm, namespace));
            // SAFETY: `scheme`, `principal` and `credential` are each
            // readable for their length for the whole call, as this
            // function's contract in engram.h requires (rule 1); no borrow
            // leaves its closure.
            let opened = unsafe {
                with_text("scheme", scheme, scheme_len, |scheme| {
                    with_text("principal", principal, principal_len, |principal| {
                        with_text("credential", credential, credential_len, |credential| {
                            session::authenticate(database, scheme, principal, credential, graph)
                        })
                    })
                })
            }?;
            out.put(opened);
            Ok(())
        },
    )
}

/// Open a session logged on with a credential, for a client the program
/// relays — a gateway's user, say — named by `client`, a label the program
/// chooses for it: its address, or its id in the program's own terms.
///
/// Everything else is `engram_session_authenticate`'s. What differs is what
/// the database counts: the client's failed logons are throttled under its
/// label, apart from every other client's and from the program's own; a
/// label that is an IPv6 address is counted by its /64, as a Bolt client's
/// address is, so every address of one host's /64 is one client, while the
/// audit trail's records name the label whole, as they name a Bolt client's
/// whole address; the session is never a loopback peer, whatever the label
/// says, so the bootstrap token is refused on it, and so is administration
/// without TLS; and it takes its place under the connection caps, per
/// identity and per tenant, as a Bolt client's session does.
///
/// A label is 1 to `ENGRAM_MAX_CLIENT_LABEL_BYTES` bytes; any other is
/// refused with `ENGRAM_ERR_INVALID_ARGUMENT`.
///
/// # Safety
///
/// `client`, `scheme`, `principal` and `credential` are inputs of their
/// lengths (rule 1). `session_out` is a required out-parameter (rule 2).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_session_authenticate_from(
    database: EngramDatabase,
    client: *const u8,
    client_len: usize,
    scheme: *const u8,
    scheme_len: usize,
    principal: *const u8,
    principal_len: usize,
    credential: *const u8,
    credential_len: usize,
    has_graph: i32,
    realm: u32,
    namespace: u32,
    session_out: *mut EngramSession,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        database,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `session_out` is writable, as this function's
            // contract in engram.h requires (rule 2).
            let out = unsafe { Out::new("session_out", session_out) }?;
            let graph = truth("has_graph", has_graph)?.then_some((realm, namespace));
            // SAFETY: `client`, `scheme`, `principal` and `credential` are
            // each readable for their length for the whole call, as this
            // function's contract in engram.h requires (rule 1); no borrow
            // leaves its closure.
            let opened = unsafe {
                with_text("client", client, client_len, |client| {
                    with_text("scheme", scheme, scheme_len, |scheme| {
                        with_text("principal", principal, principal_len, |principal| {
                            with_text("credential", credential, credential_len, |credential| {
                                session::authenticate_from(database, client, scheme, principal, credential, graph)
                            })
                        })
                    })
                })
            }?;
            out.put(opened);
            Ok(())
        },
    )
}

/// Close a session, and end its handle. A transaction still open on it is
/// rolled back.
///
/// Refused with `ENGRAM_ERR_BUSY`, and the session left open, if a call on
/// it is running on another thread.
///
/// # Safety
///
/// Always safe to call: it takes no pointer. A handle that is not a live
/// session is refused, not used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_session_close(session: EngramSession) -> i32 {
    guard::status(session, || session::close(session))
}

/// Run one statement.
///
/// `statement` is Cypher text. `params` is its parameters: one map from
/// names to values, in Engram Value Encoding 1 — build it with a writer —
/// or no bytes at all for none. A node, a relationship or a path in the
/// parameters is refused as a Bolt server refuses it
/// (`ENGRAM_ERR_TYPE`): pass an id.
///
/// The statement and its parameters are sent to the engine as one request.
/// One that encodes to more than the database's `max_message_bytes` setting
/// is refused with `ENGRAM_ERR_INVALID_ARGUMENT` before it is sent, and the
/// session goes on: send less at a time.
///
/// Outside a transaction the statement is one of its own: a statement that
/// writes is committed when it finishes, re-run if it lost a race, and its
/// result is returned once it is durable. `ENGRAM_RUN_READ_ONLY` in `flags`
/// holds it to reading. Inside a transaction it runs in the transaction and
/// sees its writes; `flags` must then be 0.
///
/// `result_out` receives the whole result — the engine has finished the
/// statement before this returns. Free it with `engram_result_free`.
///
/// A statement that fails inside a transaction rolls the transaction back.
/// The session then refuses every statement with
/// `ENGRAM_ERR_TRANSACTION_STATE` until `engram_session_rollback` (or a
/// commit, which is refused) ends it.
///
/// # Safety
///
/// `statement` and `params` are inputs of their lengths (rule 1).
/// `result_out` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_session_run(
    session: EngramSession,
    statement: *const u8,
    statement_len: usize,
    params: *const u8,
    params_len: usize,
    flags: u32,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let out = unsafe { Out::new("result_out", result_out) }?;
            // SAFETY: `statement` is readable for `statement_len` bytes and
            // `params` for `params_len`, for the whole call, as this
            // function's contract in engram.h requires (rule 1); neither
            // borrow leaves its closure.
            let result = unsafe {
                with_text("statement", statement, statement_len, |statement| {
                    with_bytes("params", params, params_len, |params| {
                        session::run(session, statement, params, flags)
                    })
                })
            }?;
            out.put(result);
            Ok(())
        },
    )
}

/// Begin a transaction on the session.
///
/// From here every statement and every typed operation on the session runs
/// in it, and what they write is published together by
/// `engram_session_commit` or not at all. `ENGRAM_TX_READ_ONLY` in `flags`
/// opens it for reading only. A non-empty `as_of_bookmark` opens it on the
/// graph as it was at that bookmark: a point-in-time transaction, which
/// writes nothing.
///
/// A transaction that was begun is owed a commit or a rollback. Closing the
/// session rolls it back.
///
/// # Safety
///
/// `as_of_bookmark` is an input of `as_of_bookmark_len` bytes (rule 1).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_session_begin(
    session: EngramSession,
    flags: u32,
    as_of_bookmark: *const u8,
    as_of_bookmark_len: usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `as_of_bookmark` is readable for `as_of_bookmark_len`
            // bytes for the whole call, as this function's contract in
            // engram.h requires (rule 1); the borrow does not leave its
            // closure.
            unsafe {
                with_text("as_of_bookmark", as_of_bookmark, as_of_bookmark_len, |as_of| {
                    session::begin(session, flags, as_of)
                })
            }
        },
    )
}

/// Begin a transaction that sees at least what each of `bookmarks` names:
/// one encoded list of strings, the bookmarks other sessions or an earlier
/// program were handed, or no bytes at all for none.
///
/// Else it is `engram_session_begin`, with the same `flags`: on the graph as it
/// is now, not as it was. A bookmark this database did not issue for the
/// session's graph is refused with `ENGRAM_ERR_INVALID_BOOKMARK`, and no
/// transaction is begun.
///
/// # Safety
///
/// `bookmarks` is an input of `bookmarks_len` bytes (rule 1). `error_out` may
/// be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_session_begin_after(
    session: EngramSession,
    flags: u32,
    bookmarks: *const u8,
    bookmarks_len: usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `bookmarks` is readable for `bookmarks_len` bytes for
            // the whole call, as this function's contract in engram.h
            // requires (rule 1); the borrow does not leave its closure.
            unsafe {
                with_bytes("bookmarks", bookmarks, bookmarks_len, |bookmarks| {
                    session::begin_after(session, flags, bookmarks)
                })
            }
        },
    )
}

/// Commit the session's transaction: publish everything it wrote, at one
/// point, and return once that is durable.
///
/// `bookmark` and `bookmark_len` receive the bookmark of that point — empty
/// if the commit named none. Both may be null. The text lives until the next
/// call on this session.
///
/// Whatever this returns, the transaction is over. A commit that lost a
/// race is refused with `ENGRAM_ERR_CONFLICT`, which is retryable, and
/// nothing is published: run the transaction again.
///
/// # Safety
///
/// `bookmark` and `bookmark_len` are optional out-parameters: each may be
/// null (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_session_commit(
    session: EngramSession,
    bookmark: *mut *const u8,
    bookmark_len: *mut usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `bookmark` and `bookmark_len` are each null or
            // writable, as this function's contract in engram.h requires
            // (rule 2).
            let out = unsafe { OptionalBytesOut::new(bookmark, bookmark_len) };
            session::commit(session, |text| out.put(text))
        },
    )
}

/// Roll the session's transaction back: discard everything it wrote.
///
/// Also what ends a transaction that a failed statement already rolled
/// back. Refused with `ENGRAM_ERR_TRANSACTION_STATE` when none was begun.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_session_rollback(session: EngramSession, error_out: *mut EngramError) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || session::rollback(session),
    )
}

/// Stop the statement, the graph algorithm or the typed operation that is
/// running on the session, from another thread.
///
/// The one call on a session that may be made while another is running on it:
/// it is never answered `ENGRAM_ERR_BUSY`, waits for nothing, and leaves a
/// bookmark's text where it is. The call it stops comes back with
/// `ENGRAM_ERR_STATEMENT_STOPPED` at the engine's next look: nothing it wrote
/// was kept, but for batches a `CALL { .. } IN TRANSACTIONS` had committed,
/// of which the message tells, and
/// a transaction it ran in is rolled back and still owed its
/// `engram_session_rollback`. The session goes on.
///
/// `stopped` receives 1 if a statement was told to stop: its own call says what
/// became of it, and one that was done by then answers as done. It receives 0
/// if none was running, or it had been told already. One that was sent and has
/// not begun is not running yet: to end a call whatever moment it is at, ask
/// again until this says 1 or the call has returned. What runs is stopped, so
/// a stop that comes late meets the next statement if that has begun. A session
/// that was freed is refused with `ENGRAM_ERR_INVALID_HANDLE`.
///
/// # Safety
///
/// `stopped` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_session_stop(
    session: EngramSession,
    stopped: *mut i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `stopped` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("stopped", stopped) }?;
            out.put(flag(session::stop(session)?));
            Ok(())
        },
    )
}

/// Give what is run on the session from now on a time: `milliseconds` for each
/// statement and each typed operation, and for each transaction from its
/// beginning on. 0 takes it away again.
///
/// Past it the statement is stopped with `ENGRAM_ERR_STATEMENT_TIMED_OUT`, and
/// nothing it wrote is kept, but for batches a `CALL { .. } IN TRANSACTIONS`
/// had committed. The engine looks ten times a second, so one may run about a
/// tenth of a second over. It shortens the database's own `statement_timeout`
/// and never lengthens it: with a longer one, a whole transaction has the
/// database's. For one call, set it before and take it away after.
///
/// Refused with `ENGRAM_ERR_TRANSACTION_STATE` while a transaction is open:
/// its time was set as it was begun.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_session_set_timeout(
    session: EngramSession,
    milliseconds: u64,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || session::set_timeout(session, milliseconds),
    )
}

/// Whether a transaction was begun on the session and has not been ended.
///
/// `in_transaction` receives 1 from a successful `engram_session_begin`
/// until a commit or a rollback returns — including after a statement in it
/// failed and rolled it back, when a commit or a rollback is still owed.
///
/// # Safety
///
/// `in_transaction` is a required out-parameter (rule 2). `error_out` may
/// be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_session_in_transaction(
    session: EngramSession,
    in_transaction: *mut i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `in_transaction` is writable, as this function's
            // contract in engram.h requires (rule 2).
            let out = unsafe { Out::new("in_transaction", in_transaction) }?;
            out.put(flag(session::in_transaction(session)?));
            Ok(())
        },
    )
}

/// The bookmark of the last statement or transaction that finished on the
/// session: the point its graph had reached.
///
/// `bookmark` and `bookmark_len` receive it — empty if nothing has finished
/// yet. The text lives until the next call on this session.
///
/// # Safety
///
/// `bookmark` and `bookmark_len` are required out-parameters (rule 2).
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_session_last_bookmark(
    session: EngramSession,
    bookmark: *mut *const u8,
    bookmark_len: *mut usize,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `bookmark` and `bookmark_len` are writable, as this
            // function's contract in engram.h requires (rule 2).
            let out = unsafe { BytesOut::new("bookmark", bookmark, bookmark_len) }?;
            session::last_bookmark(session, |text| out.put(text))
        },
    )
}
