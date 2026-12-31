//! A database: opened, asked how it is, looked after, and closed.
//!
//! A database handle may be used from any number of threads at once.

use super::marshal::{ErrorOut, Out, with_text};
use super::{EngramDatabase, EngramError, EngramOptions, EngramResult};
use crate::safe::{database, guard};

/// Open a database with these options.
///
/// Everything a server does at its start is done here, in the same order:
/// the data directory is locked before anything else, the store is opened —
/// refusing rather than starting empty over a directory it could not read —
/// and the engine is started. Returns once the database is ready to answer,
/// or with the reason it is not. A refused open leaves nothing behind: no
/// thread, no lock, no handle.
///
/// A security configuration (`security.file` or `security.toml`) that cannot
/// be read, does not parse, or holds settings its own rules refuse is the
/// caller's to correct, and is refused with `ENGRAM_ERR_INVALID_ARGUMENT`
/// before anything else is looked at, as `engram_export_with` and
/// `engram_import_with` refuse it. A directory another database holds is
/// `ENGRAM_ERR_LOCKED`, one that cannot be created `ENGRAM_ERR_IO`, and what
/// else the open finds against the directory, the configuration or the
/// platform `ENGRAM_ERR_OPEN_FAILED`.
///
/// `database_out` receives the handle. Close it with
/// `engram_database_close`. The options are read, not consumed: they are
/// still yours to free, and may open another database.
///
/// # Safety
///
/// `database_out` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_database_open(
    options: EngramOptions,
    database_out: *mut EngramDatabase,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        options,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `database_out` is writable, as this function's
            // contract in engram.h requires (rule 2).
            let out = unsafe { Out::new("database_out", database_out) }?;
            out.put(database::open(options)?);
            Ok(())
        },
    )
}

/// Close a database and end its handle — or, if the close cannot finish,
/// say so and leave the handle for the close that can.
///
/// No new session is taken; every listener is stopped; every statement the
/// engine had been given is answered; the write-ahead log is synced; every
/// thread is joined; and then, last, the data directory is unlocked.
/// `grace_ms` is how long to wait for the statements that are running: what
/// still runs when it is over is cancelled, and what has not begun is
/// refused, each failing with `ENGRAM_ERR_CLOSED`.
/// `ENGRAM_DEFAULT_CLOSE_GRACE_MS` is thirty seconds.
///
/// If something did not stop even then, the status is
/// `ENGRAM_ERR_CLOSE_INCOMPLETE` and the directory's lock is KEPT: nothing
/// may open that directory under a writer that has not finished. That
/// answer is not final, and the handle STAYS — as the handle of a database
/// that is closing. `engram_database_health` answers
/// `ENGRAM_HEALTH_CLOSING`, a session cannot be opened on it
/// (`ENGRAM_ERR_CLOSED`), and the call to make is this one again: it waits
/// `grace_ms` again, and once everything has ended it unlocks the directory
/// and ends the handle. A program that never makes that call leaves the
/// directory locked until the process exits.
///
/// Every other answer is final, and the handle names nothing afterwards:
/// success; and `ENGRAM_ERR_POISONED`, which is what the close of a
/// database that was poisoned returns, with the reason, whatever the
/// database is stored on.
///
/// While the close is running — up to `grace_ms` — the handle still names
/// the database, as one that is closing: `engram_database_health` on
/// another thread answers `ENGRAM_HEALTH_CLOSING` at once, and a second
/// close is refused with `ENGRAM_ERR_BUSY` rather than queued behind the
/// first.
///
/// Sessions still open are not closed by this. Each finds its database
/// closed at its next call (`ENGRAM_ERR_CLOSED` or
/// `ENGRAM_ERR_SESSION_CLOSED`) and is still owed its
/// `engram_session_close`. Results already returned stay readable until
/// they are freed.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_database_close(
    database: EngramDatabase,
    grace_ms: u64,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        database,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || database::close(database, grace_ms),
    )
}

/// How the database is, right now: an `ENGRAM_HEALTH_*`.
///
/// It never waits for a close. While `engram_database_close` is running on
/// another thread the answer is `ENGRAM_HEALTH_CLOSING`, and it stays that
/// after a close that could not finish (`ENGRAM_ERR_CLOSE_INCOMPLETE`),
/// until one that can. Once a close has finished, the handle names nothing
/// and this call is refused with `ENGRAM_ERR_INVALID_HANDLE`.
///
/// # Safety
///
/// `health` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_database_health(
    database: EngramDatabase,
    health: *mut i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        database,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `health` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("health", health) }?;
            out.put(database::health(database)?);
            Ok(())
        },
    )
}

/// One of the database's reports, as a result: read it like a statement's.
///
/// ```text
/// settings      name, value, asked      every setting as the database is
///                                       running with it, and what was asked
///                                       for at the open (null if nothing)
/// counters      name, value             the database's counters that carry
///                                       no label: one row a counter. A
///                                       counter kept as several labelled
///                                       series is not in this report
/// metrics       text                    every counter, the labelled ones too, in
///                                       one row, as one text: what the
///                                       database's Prometheus listener
///                                       would answer. They are the
///                                       process's
/// store         segments, tail_versions, durable_seq
/// memory        adjacency_tables, adjacency_bytes, memberships,
///               membership_bytes, range_indexes, range_index_bytes,
///               prop_columns, prop_column_bytes, builds_in_flight,
///               build_bytes_reserved: the last two are the index
///               builds in flight and what they have reserved, the
///               process's
/// threads       name                    the threads the database is running
/// graphs        realm, namespace        the graphs built so far
/// open_report   kind, text              what the open did and decided: kind
///                                       is `notice`, or `weakened` for a
///                                       default the configuration weakens
///                                       or the open found weakened — a
///                                       keystore beside the data, a realm
///                                       whose keys a customer's key holds
///                                       that the configuration no longer
///                                       declares, no row budget: one row
///                                       for each line the open logged as a
///                                       weakened default
/// ```
///
/// A name that is none of these is refused with
/// `ENGRAM_ERR_INVALID_ARGUMENT`, and the message lists them.
/// `result_out` receives the result; free it with `engram_result_free`.
///
/// # Safety
///
/// `name` is an input of `name_len` bytes (rule 1). `result_out` is a
/// required out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_database_report(
    database: EngramDatabase,
    name: *const u8,
    name_len: usize,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        database,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let out = unsafe { Out::new("result_out", result_out) }?;
            // SAFETY: `name` is readable for `name_len` bytes for the whole
            // call, as this function's contract in engram.h requires (rule
            // 1); the borrow does not leave its closure.
            let result = unsafe { with_text("name", name, name_len, |name| database::report(database, name)) }?;
            out.put(result);
            Ok(())
        },
    )
}

/// Back the paged database up to `directory`, which is absent or empty, while
/// it runs: what `BACKUP STORE TO` does, and `engram_restore_paged` restores.
/// Returns once the backup is whole. Statements go on meanwhile, on this
/// handle's other threads; what commits after the cut isn't in it.
///
/// Begun only where the directory's volume has room for the copy and the
/// setting `backup_reserve_mb` beside it: unless set, the larger of a twentieth
/// of that volume and 20 GiB. One backup runs at a time; another is refused with
/// `ENGRAM_ERR_BUSY`. A close ends one that runs, with `ENGRAM_ERR_CLOSED`, and
/// one that did not come to its end is taken by no restore.
///
/// On a database that authenticates its sessions it is refused with
/// `ENGRAM_ERR_NOT_OFFERED`: there a backup is a right, asked for in a session by
/// `BACKUP STORE TO`. A database whose `storage` is `durable` is backed up by
/// `engram_backup`.
///
/// The result's one row is `engram_backup`'s, of the log the backup holds beside
/// its segments. It is not read back, so `keys_unasked` is 0 and says nothing:
/// `engram_verify_backup_with` asks.
///
/// # Safety
///
/// `directory` is an input of `directory_len` bytes (rule 1). `result_out` is
/// a required out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_database_backup(
    database: EngramDatabase,
    directory: *const u8,
    directory_len: usize,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        database,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let out = unsafe { Out::new("result_out", result_out) }?;
            // SAFETY: `directory` is readable for `directory_len` bytes for
            // the whole call, as this function's contract in engram.h requires
            // (rule 1); the borrow does not leave its closure.
            let result = unsafe {
                with_text("directory", directory, directory_len, |directory| {
                    database::backup(database, directory)
                })
            }?;
            out.put(result);
            Ok(())
        },
    )
}

/// Seal the unsealed tail of the store into an immutable segment, so it is
/// read without the latch writers hold. The database does this on its own
/// as the tail fills; this asks for it now.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_database_seal(database: EngramDatabase, error_out: *mut EngramError) -> i32 {
    guard::call(
        database,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || database::seal(database),
    )
}

/// Make everything appended so far durable: one sync of the write-ahead
/// log. Statements do not need this — an answer is told only once what it
/// read is durable.
///
/// A sync the disk refuses poisons the database, and this returns
/// `ENGRAM_ERR_POISONED`: close the database and open it again.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_database_sync(database: EngramDatabase, error_out: *mut EngramError) -> i32 {
    guard::call(
        database,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || database::sync(database),
    )
}

/// Compact the sealed segments into one, dropping the versions and
/// tombstones nothing can read any more.
///
/// Offered for a durable or in-memory database. A paged one compacts on its
/// own, to disk, and this is refused there with `ENGRAM_ERR_NOT_OFFERED`.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_database_compact(database: EngramDatabase, error_out: *mut EngramError) -> i32 {
    guard::call(
        database,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || database::compact(database),
    )
}
