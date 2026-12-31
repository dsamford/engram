//! A database: opened from options, asked how it is, looked after, closed.
//!
//! # A database handle is thread-safe
//!
//! It has no latch. The library's `Database` is the same database from every
//! clone and every thread, so any number of threads may open sessions on one
//! handle, read its reports and ask for its upkeep at once.
//!
//! # Closing
//!
//! `engram_database_close` closes the database AND ends the handle. There
//! is no separate free, because there is nothing a closed database's handle
//! is for.
//!
//! A close takes as long as the statements that are running take, up to its
//! grace. For that long the handle still names the database, and what it
//! answers is that the database is closing: `engram_database_health` says
//! `ENGRAM_HEALTH_CLOSING` — at once, from a flag this crate keeps — and a
//! second close is refused as busy rather than queued behind the first. A
//! thread that watches a database's health therefore sees it close, rather
//! than see its handle vanish at the moment the close began.
//!
//! # A close that could not finish
//!
//! One answer does NOT end the handle: `ENGRAM_ERR_CLOSE_INCOMPLETE`. The
//! grace ran out with something still running, so the data directory's lock
//! is kept — and the library releases it only through a later close of the
//! same database, once what was running has ended. A handle that ended here
//! would take the only way to make that later close with it, and the lock
//! would be held for the life of the process.
//!
//! So the handle stays, as the handle of a database that is closing: health
//! says so, a session cannot be opened on it, and the one call worth making
//! is `engram_database_close` again, which waits its grace again. Every
//! other answer — success, a database that was poisoned, a panic — is
//! final, and ends the handle.
//!
//! Sessions still open are not closed by it — they are the caller's, and
//! only the caller knows who holds them. Each finds its database closed at
//! its next call, and each is still owed its `engram_session_close`. Results
//! already returned are in memory and stay readable until they are freed.
//!
//! # Reports are results
//!
//! What a database holds, what it is running with and what its counters say
//! are tables, and this ABI already has a way to hand a table back: a result
//! handle, read like any statement's. One function takes a report's name,
//! so a new report is a new name and not a new symbol.

use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use engram::{Error, ErrorCode, Health};
use engram_cypher::Value;

use super::consts;
use super::handles::{self, Kind};
use super::objects::Object;
use super::observe::counters;
use super::{options, results};

/// No close has been asked for.
const OPEN: u8 = 0;
/// A close is under way.
const CLOSING: u8 = 1;
/// A close ran out of grace with something still running: the database is
/// not closed, and another close may be made.
const UNFINISHED: u8 = 2;
/// The close has finished; the handle is about to end.
const CLOSED: u8 = 3;

/// A database, as its handle holds it: the library's database, and how far
/// a close of it has got.
pub(crate) struct DatabaseObject {
    db: engram::Database,
    /// [`OPEN`], [`CLOSING`], [`UNFINISHED`] or [`CLOSED`]. Read by a
    /// health call with no lock, so that asking how a database is never
    /// waits for its close.
    state: AtomicU8,
}

impl DatabaseObject {
    /// The library's database.
    pub(crate) fn db(&self) -> &engram::Database {
        &self.db
    }
}

/// Ends a database's handle when the close that holds it finishes — or
/// unwinds: a close that panicked must not leave a handle that says
/// "closing" for the life of the process. The one close that does not end
/// it says so ([`Ending::not_yet`]).
struct Ending<'a> {
    handle: u64,
    object: &'a DatabaseObject,
}

impl Ending<'_> {
    /// The close could not finish: the handle stays, for the close that
    /// can.
    fn not_yet(self) {
        self.object.state.store(UNFINISHED, Ordering::Release);
        std::mem::forget(self);
    }
}

impl Drop for Ending<'_> {
    fn drop(&mut self) {
        self.object.state.store(CLOSED, Ordering::Release);
        let _ = handles::remove(self.handle, &[Kind::Database]);
    }
}

#[cfg(test)]
thread_local! {
    /// Set by a test to make the next close on this thread answer as one
    /// that ran out of grace, after the library's close has been made.
    static INCOMPLETE_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The library's close of `object`'s database.
fn close_of(object: &DatabaseObject, grace_ms: u64) -> Result<(), Error> {
    let closed = object.db.close_within(Duration::from_millis(grace_ms)).map(drop);
    #[cfg(test)]
    if INCOMPLETE_ONCE.with(|once| once.replace(false)) {
        return Err(Error::new(ErrorCode::CloseIncomplete, "a test asked this close to answer as incomplete"));
    }
    closed
}

/// The reports `engram_database_report` knows, by name.
const REPORTS: &[&str] = &[
    "settings",
    "counters",
    "metrics",
    "store",
    "memory",
    "threads",
    "graphs",
    "open_report",
];

fn get(db: u64) -> Result<engram::Database, Error> {
    let entry = handles::get(db, &[Kind::Database])?;
    Ok(entry.object().database()?.db().clone())
}

/// Open a database with `options`. The options are read, not consumed: they
/// may open another, and are still the caller's to free.
pub(crate) fn open(options: u64) -> Result<u64, Error> {
    let built = options::build(options)?;
    let db = engram::Database::open(built)?;
    engram_observe::crash_point("capi.a database is open and its handle is not yet issued");
    // If the table cannot take it, the database is dropped here — which
    // closes it, and unlocks its directory.
    handles::insert(
        Kind::Database,
        Object::Database(DatabaseObject {
            db,
            state: AtomicU8::new(OPEN),
        }),
    )
}

/// Close the database, waiting up to `grace_ms` for the statements that are
/// running. While it runs the handle names a database that is closing. When
/// it returns the handle names nothing — unless the close could not finish
/// ([`ErrorCode::CloseIncomplete`]), which leaves the handle for the close
/// that can. See the module documentation.
pub(crate) fn close(db: u64, grace_ms: u64) -> Result<(), Error> {
    // A database a call panicked on can still be closed: it is the only
    // thing left to do with it.
    let entry = handles::get_even_if_broken(db, &[Kind::Database])?;
    let object = entry.object().database()?;
    // From inside the database's own embedding function the close would wait
    // for its caller: refused before the handle is taken to closing.
    if object.db.called_from_its_embedder() {
        counters::bump(&counters::BUSY_REFUSALS);
        return object.db.close_within(Duration::ZERO).map(drop);
    }
    // One close at a time: the call that takes the database to closing,
    // from open or from a close that could not finish. Another that arrives
    // while it runs is told so, at once — it does not wait behind the
    // first, and it does not close anything.
    let taken = [OPEN, UNFINISHED].into_iter().any(|from| {
        object
            .state
            .compare_exchange(from, CLOSING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    });
    if !taken {
        counters::bump(&counters::BUSY_REFUSALS);
        return Err(Error::new(
            ErrorCode::Busy,
            "the database is being closed by another call: nothing was done, and nothing waited. Ask its \
             health, or close it again when that call has returned",
        ));
    }
    let ending = Ending { handle: db, object };
    let closed = close_of(object, grace_ms);
    match &closed {
        // Not final: the library keeps the data directory's lock until a
        // later close of THIS database finds everything ended, and the
        // handle is how that close is made.
        Err(e) if e.code() == ErrorCode::CloseIncomplete => ending.not_yet(),
        _ => drop(ending),
    }
    closed
}

/// How the database is.
pub(crate) fn health(db: u64) -> Result<i32, Error> {
    let entry = handles::get(db, &[Kind::Database])?;
    Ok(health_of(entry.object().database()?))
}

/// How `object`'s database is. While a close of it is under way the answer
/// is this crate's own, and the library is not asked: its answer waits for
/// the close, and a health call that waited thirty seconds to say "closing"
/// would be worse than none.
fn health_of(object: &DatabaseObject) -> i32 {
    match object.state.load(Ordering::Acquire) {
        // A close that is running, and one that ran out of grace: either
        // way the database is on its way to closed and takes nothing new.
        CLOSING | UNFINISHED => return consts::ENGRAM_HEALTH_CLOSING,
        CLOSED => return consts::ENGRAM_HEALTH_CLOSED,
        _ => {}
    }
    match object.db.health() {
        Health::Ready => consts::ENGRAM_HEALTH_READY,
        Health::Closing => consts::ENGRAM_HEALTH_CLOSING,
        Health::Poisoned => consts::ENGRAM_HEALTH_POISONED,
        // `Health` is non-exhaustive. A state this build does not know is
        // answered as the one that asks the caller to stop.
        _ => consts::ENGRAM_HEALTH_CLOSED,
    }
}

fn text(s: impl Into<String>) -> Value {
    Value::Str(s.into())
}

fn count(n: usize) -> Value {
    Value::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

/// One of the database's reports, as a result. A name that is none of them
/// is refused, and the refusal lists them.
pub(crate) fn report(db: u64, name: &str) -> Result<u64, Error> {
    let db = get(db)?;
    let admin = db.admin();
    match name {
        "settings" => {
            let asked = admin.settings_asked();
            let rows = admin
                .settings()
                .iter()
                .map(|(setting, value)| {
                    // The last time it was asked for wins, as it did when
                    // the database was opened.
                    let asked = asked
                        .iter()
                        .rev()
                        .find(|(asked, _)| asked == setting)
                        .map_or(Value::Null, |(_, value)| text(value.as_str()));
                    vec![text(*setting), text(value.as_str()), asked]
                })
                .collect();
            results::of_rows(&["name", "value", "asked"], rows)
        }
        "counters" => {
            let rows = admin
                .counters()
                .into_iter()
                .map(|(counter, value)| vec![text(counter), Value::Float(value)])
                .collect();
            results::of_rows(&["name", "value"], rows)
        }
        "metrics" => results::of_rows(&["text"], vec![vec![text(admin.metrics())]]),
        "store" => {
            let store = admin.store();
            results::of_rows(
                &["segments", "tail_versions", "durable_seq"],
                vec![vec![
                    count(store.segments),
                    count(store.tail_versions),
                    Value::Int(i64::try_from(store.durable_seq).unwrap_or(i64::MAX)),
                ]],
            )
        }
        "memory" => {
            let memory = admin.memory();
            results::of_rows(
                &[
                    "adjacency_tables",
                    "adjacency_bytes",
                    "memberships",
                    "membership_bytes",
                    "range_indexes",
                    "range_index_bytes",
                    "prop_columns",
                    "prop_column_bytes",
                    "builds_in_flight",
                    "build_bytes_reserved",
                ],
                vec![vec![
                    count(memory.adjacency_tables),
                    count(memory.adjacency_bytes),
                    count(memory.memberships),
                    count(memory.membership_bytes),
                    count(memory.range_indexes),
                    count(memory.range_index_bytes),
                    count(memory.prop_columns),
                    count(memory.prop_column_bytes),
                    Value::Int(i64::try_from(memory.builds_in_flight).unwrap_or(i64::MAX)),
                    Value::Int(i64::try_from(memory.build_bytes_reserved).unwrap_or(i64::MAX)),
                ]],
            )
        }
        "threads" => {
            let rows = admin.threads().into_iter().map(|thread| vec![text(thread)]).collect();
            results::of_rows(&["name"], rows)
        }
        "graphs" => {
            let rows = admin
                .graphs()
                .into_iter()
                .map(|(realm, namespace)| vec![Value::Int(i64::from(realm)), Value::Int(i64::from(namespace))])
                .collect();
            results::of_rows(&["realm", "namespace"], rows)
        }
        "open_report" => {
            let report = db.open_report();
            let rows = report
                .notices
                .iter()
                .map(|line| vec![text("notice"), text(line.as_str())])
                .chain(report.weakened.iter().map(|line| vec![text("weakened"), text(line.as_str())]))
                .collect();
            results::of_rows(&["kind", "text"], rows)
        }
        other => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("`{other}` is not a report: {}", REPORTS.join(", ")),
        )),
    }
}

/// Back the paged database up to the directory `to` while it runs.
pub(crate) fn backup(db: u64, to: &str) -> Result<u64, Error> {
    super::tools::backup_result(get(db)?.backup(to)?)
}

/// Seal the unsealed tail into a segment.
pub(crate) fn seal(db: u64) -> Result<(), Error> {
    get(db)?.admin().seal().map(drop)
}

/// Make everything appended so far durable.
pub(crate) fn sync(db: u64) -> Result<(), Error> {
    get(db)?.admin().sync().map(drop)
}

/// Compact the sealed segments.
pub(crate) fn compact(db: u64) -> Result<(), Error> {
    get(db)?.admin().compact().map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_one() -> u64 {
        let options = options::new().expect("options");
        let db = open(options).expect("a database in memory");
        options::free(options).expect("freed");
        db
    }

    /// What guards "asking how a database is never waits for its close":
    /// while a close is under way the answer is this crate's own flag, and
    /// the library — whose answer is behind the close — is not asked. The
    /// states are set here by hand, which is exactly what a close does, so
    /// that the answer is checked without a close having to be slow.
    #[test]
    fn a_database_that_is_closing_says_so_and_one_that_has_closed_says_that() {
        let db = open_one();
        let entry = handles::get(db, &[Kind::Database]).expect("the database");
        let object = entry.object().database().expect("a database");
        assert_eq!(health_of(object), consts::ENGRAM_HEALTH_READY);

        object.state.store(CLOSING, Ordering::Release);
        assert_eq!(health(db).expect("the handle still names it"), consts::ENGRAM_HEALTH_CLOSING);
        // A second close, while one is under way, is told so and does
        // nothing: the handle is still there afterwards.
        let e = close(db, 0).expect_err("a close is already under way");
        assert_eq!(e.code(), ErrorCode::Busy, "{e}");
        assert_eq!(health(db).expect("still the handle"), consts::ENGRAM_HEALTH_CLOSING);

        // The close itself, taken from where the flag says it is.
        object.state.store(OPEN, Ordering::Release);
        close(db, 5_000).expect("closed");
        // The handle names nothing; a call that was already holding the
        // object sees that it has closed.
        assert_eq!(health(db).expect_err("the handle is ended").code(), ErrorCode::InvalidHandle);
        assert_eq!(health_of(object), consts::ENGRAM_HEALTH_CLOSED);
        assert_eq!(close(db, 0).expect_err("closed once").code(), ErrorCode::InvalidHandle);
    }

    /// What guards two things the header says of a database that failed:
    /// its close answers `Poisoned`, with the reason, whatever it is stored
    /// on — and that answer, unlike an incomplete close, is final; and
    /// neither it nor a database that is closing is served.
    #[test]
    fn a_poisoned_database_says_so_when_it_is_closed_and_neither_it_nor_a_closing_one_is_served() {
        use crate::safe::server::serve;
        let open_port = consts::ENGRAM_SERVE_ALLOW_UNAUTHENTICATED;

        // In memory: there is no disk under it, and it is poisoned all the
        // same when it is told its storage is gone.
        let db = open_one();
        get(db).expect("the database").admin().poison("the disk under this test went away");
        assert_eq!(health(db).expect("still a handle"), consts::ENGRAM_HEALTH_POISONED);
        let refused = serve(db, "127.0.0.1:0", open_port).expect_err("a poisoned database is not served");
        assert_eq!(refused.code(), ErrorCode::Poisoned, "{refused}");
        let e = close(db, 5_000).expect_err("the close of a database that was poisoned is not a clean close");
        assert_eq!(e.code(), ErrorCode::Poisoned);
        assert!(e.message().contains("the disk under this test went away"), "the reason: {}", e.message());
        // Final: the handle ended with it.
        assert_eq!(health(db).expect_err("ended").code(), ErrorCode::InvalidHandle);

        // A database whose close could not finish is closing, and is not
        // served either.
        let db = open_one();
        INCOMPLETE_ONCE.with(|once| once.set(true));
        assert_eq!(close(db, 5_000).expect_err("incomplete").code(), ErrorCode::CloseIncomplete);
        let refused = serve(db, "127.0.0.1:0", open_port).expect_err("a closing database is not served");
        assert_eq!(refused.code(), ErrorCode::Closed, "{refused}");
        close(db, 5_000).expect("finished");
    }

    /// What guards "a close that could not finish can be finished later":
    /// the handle survives `CloseIncomplete` — and only that — as the handle
    /// of a database that is closing, and a second close ends it.
    ///
    /// The incomplete answer is asked for by a hook, AFTER the library's own
    /// close has been made: so the database behind the handle really is
    /// closed to new work, which is the state a close that could not finish
    /// leaves it in. A hook, because nothing the engine runs goes on past
    /// the cancel a close sends once its grace is over: a statement still
    /// running then fails as closed, and the close finishes
    /// (`a_statement_running_when_the_close_grace_ends_fails_as_closed_and_the_directory_is_released`).
    #[test]
    fn a_close_that_could_not_finish_leaves_the_handle_for_the_close_that_can() {
        let db = open_one();

        INCOMPLETE_ONCE.with(|once| once.set(true));
        let e = close(db, 5_000).expect_err("the close answered as incomplete");
        assert_eq!(e.code(), ErrorCode::CloseIncomplete);

        // The handle is still a handle: of a database that is closing.
        assert_eq!(
            health(db).expect("an incomplete close ended the handle"),
            consts::ENGRAM_HEALTH_CLOSING
        );
        // Nothing new is taken on it.
        let session = crate::safe::session::open(db, None);
        assert_eq!(session.expect_err("a closing database takes no session").code(), ErrorCode::Closed);

        // Closing again is the call that finishes it, and ends the handle.
        close(db, 5_000).expect("the second close finishes");
        assert_eq!(health(db).expect_err("ended").code(), ErrorCode::InvalidHandle);
        assert_eq!(close(db, 0).expect_err("ended").code(), ErrorCode::InvalidHandle);

        // Any other failure is final. A panic is: the handle ends with it.
        let db = open_one();
        let entry = handles::get(db, &[Kind::Database]).expect("the database");
        let object = entry.object().database().expect("a database");
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ending = Ending { handle: db, object };
            panic!("a close that panicked");
        }));
        assert!(unwound.is_err());
        assert_eq!(health(db).expect_err("a close that panicked ended the handle").code(), ErrorCode::InvalidHandle);
    }
}
