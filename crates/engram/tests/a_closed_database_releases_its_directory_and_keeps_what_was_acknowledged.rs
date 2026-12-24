#![allow(clippy::disallowed_methods)]
//! A database that is closed has let go of its directory, and everything
//! it acknowledged is there when the directory is opened again — in the
//! same process.
//!
//! # What this guards
//!
//! The three things an embedding needs of a close, none of which the
//! server could do before it could be stopped:
//!
//! * **the directory is locked while it is open** — a second database on
//!   it, in this process or another, would interleave its log with the
//!   first's — and **unlocked by the close**, never by the process ending;
//! * **what a statement was told is durable is durable**: the close does
//!   not need to be asked for, and a reopen finds every acknowledged write;
//! * **a session that outlives its database finds it closed**, with an
//!   error that says so, and does not hang.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{RwLock, RwLockReadGuard};
use std::time::{Duration, Instant};

use engram::{Database, Error, ErrorCode, Health, Options, Security};

#[path = "support/scratch.rs"]
mod scratch;

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        scratch::clear(&dir);
        TmpDir(dir)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        // With the keys, the audit trail and its beacons an open with
        // security on generates beside the directory.
        scratch::clear(&self.0);
    }
}

/// Held by every test here while it runs, but by the one that waits for its
/// statement to start running: the count of statements in flight is the
/// process's, and while that test holds this alone it is that test's own.
static STATEMENTS: RwLock<()> = RwLock::new(());

/// A test's leave to run statements beside the others here.
fn beside_the_others() -> RwLockReadGuard<'static, ()> {
    STATEMENTS.read().unwrap_or_else(|e| e.into_inner())
}

/// The statements running in this process, as the database's metrics say.
fn statements_in_flight(db: &Database) -> f64 {
    db.admin().counters().get("engram_statements_in_flight").copied().unwrap_or(0.0)
}

fn count(db: &Database, label: &str) -> i64 {
    db.session()
        .expect("a session")
        .run(&format!("MATCH (n:{label}) RETURN count(n)"), ())
        .expect("a count")
        .single()
        .and_then(|v| v.as_int())
        .expect("one integer")
}

#[test]
fn what_was_acknowledged_is_there_after_a_close_and_a_reopen() -> Result<(), Error> {
    let _beside = beside_the_others();
    let dir = TmpDir::new("durable");
    let db = Database::open(Options::durable(&dir.0).workers(2))?;
    {
        let mut s = db.session()?;
        for i in 0..50 {
            s.run("CREATE (:Entry {n: $n})", [("n", i)])?;
        }
        let mut tx = s.begin()?;
        tx.run("CREATE (:Entry {n: 50})", ())?;
        tx.commit()?;
        // Never committed: must NOT be there afterwards.
        let mut tx = s.begin()?;
        tx.run("CREATE (:Entry {n: 51})", ())?;
        drop(tx);
    }
    db.close()?;
    assert_eq!(db.health(), Health::Closed);

    let again = Database::open(Options::durable(&dir.0).workers(2))?;
    assert_eq!(
        count(&again, "Entry"),
        51,
        "every acknowledged write, and nothing that was not"
    );
    again.session()?.run("CREATE (:Entry {n: 52})", ())?;
    again.close()?;

    let third = Database::open(Options::durable(&dir.0).workers(2))?;
    assert_eq!(count(&third, "Entry"), 52);
    third.close()?;
    Ok(())
}

#[test]
fn a_directory_that_is_open_refuses_a_second_database_until_the_first_is_closed()
-> Result<(), Error> {
    let _beside = beside_the_others();
    let dir = TmpDir::new("locked");
    let first = Database::open(Options::durable(&dir.0))?;
    let e = Database::open(Options::durable(&dir.0)).expect_err("the directory is in use");
    assert_eq!(e.code(), ErrorCode::Locked);
    assert!(
        e.message().contains("in use"),
        "the refusal says why: {}",
        e.message()
    );
    first.close()?;
    let second = Database::open(Options::durable(&dir.0))?;
    second.close()?;
    Ok(())
}

#[test]
fn dropping_the_last_handle_closes_the_database() -> Result<(), Error> {
    let _beside = beside_the_others();
    let dir = TmpDir::new("dropped");
    {
        let db = Database::open(Options::durable(&dir.0))?;
        db.session()?.run("CREATE (:Kept)", ())?;
        // No close: the drop is the close.
    }
    let again = Database::open(Options::durable(&dir.0))?;
    assert_eq!(count(&again, "Kept"), 1);
    again.close()?;
    Ok(())
}

#[test]
fn a_session_that_outlives_its_database_finds_it_closed() -> Result<(), Error> {
    let _beside = beside_the_others();
    let db = Database::open(Options::in_memory())?;
    let mut s = db.session()?;
    s.run("RETURN 1", ())?;
    db.close()?;
    let started = std::time::Instant::now();
    let e = s.run("RETURN 1", ()).expect_err("the database is closed");
    assert!(
        matches!(e.code(), ErrorCode::Closed | ErrorCode::SessionClosed),
        "{e}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "refused, not hung: {:?}",
        started.elapsed()
    );
    // And it says the same thing the next time.
    assert!(s.run("RETURN 1", ()).is_err());
    let e = db
        .session()
        .expect_err("no new session on a closed database");
    assert_eq!(e.code(), ErrorCode::Closed);
    // A second close answers as the first did.
    db.close()?;
    Ok(())
}

#[test]
fn a_close_leaves_no_thread_of_the_database_running() -> Result<(), Error> {
    let _beside = beside_the_others();
    let db = Database::open(Options::in_memory().workers(3))?;
    assert!(
        db.admin()
            .threads()
            .iter()
            .filter(|t| t.starts_with("engine-"))
            .count()
            == 3,
        "the workers asked for are running: {:?}",
        db.admin().threads()
    );
    db.session()?.run("CREATE (:X)", ())?;
    db.close()?;
    assert_eq!(db.admin().threads(), Vec::<String>::new());
    Ok(())
}

#[test]
fn a_paged_directory_is_not_opened_as_a_resident_one() -> Result<(), Error> {
    let _beside = beside_the_others();
    let dir = TmpDir::new("paged");
    let db = Database::open(Options::paged(&dir.0, 64 << 20).workers(2))?;
    {
        let mut s = db.session()?;
        for i in 0..20 {
            s.run("CREATE (:P {n: $n})", [("n", i)])?;
        }
        // Sealed and spilled, so the directory holds segment files: without
        // them a resident open would have nothing to ignore, and the
        // refusal below nothing to refuse.
        s.run("CALL engram.checkpoint()", ())?;
    }
    db.close()?;

    // The same directory, paged again: everything is there.
    let again = Database::open(Options::paged(&dir.0, 64 << 20).workers(2))?;
    assert_eq!(count(&again, "P"), 20);
    again.close()?;

    // A paged directory that holds segments, opened resident, would read
    // only its log and serve a partial database without a word. Refused.
    let segments = std::fs::read_dir(&dir.0)
        .map_err(|e| Error::new(ErrorCode::Io, e.to_string()))?
        .filter_map(|e| e.ok())
        .any(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("seg-") && n.ends_with(".seg")
        });
    assert!(segments, "the checkpoint wrote no segment file, so this test refuses nothing");
    let e = Database::open(Options::durable(&dir.0)).expect_err("a paged directory");
    assert_eq!(e.code(), ErrorCode::OpenFailed);
    assert!(e.message().contains("Options::paged"), "{}", e.message());
    // The refusal took no lock: the directory opens as what it is.
    let again = Database::open(Options::paged(&dir.0, 64 << 20))?;
    assert_eq!(count(&again, "P"), 20);
    again.close()?;
    Ok(())
}

#[test]
fn the_lock_names_its_holder_the_way_a_later_open_reads_it() -> Result<(), Error> {
    let _beside = beside_the_others();
    // A process that is killed leaves its lock file behind, and the next
    // open takes the lock over only if it can tell the holder is gone. It
    // tells by the process id the file records, read as `pid N` — anything
    // after the number and the id does not parse, the holder is taken to
    // be alive, and the directory stays locked until someone deletes the
    // file by hand.
    let dir = TmpDir::new("holder");
    let db = Database::open(Options::durable(&dir.0))?;
    let held = std::fs::read_to_string(dir.0.join("LOCK"))
        .map_err(|e| Error::new(ErrorCode::Io, format!("the lock file: {e}")))?;
    let first = held.lines().next().unwrap_or_default();
    let pid = first.strip_prefix("pid ").map(str::parse::<u32>);
    assert_eq!(
        pid,
        Some(Ok(std::process::id())),
        "the lock file's first line is `pid N` and nothing else: {first:?}"
    );
    db.close()?;
    Ok(())
}

#[test]
fn a_directory_encrypted_at_rest_is_not_opened_without_its_configuration() -> Result<(), Error> {
    let _beside = beside_the_others();
    // Opened with security off, a directory whose values are sealed would
    // answer nothing it holds and would take new writes in the clear, beside
    // the sealed ones — in a directory whose marker says it is encrypted.
    let dir = TmpDir::new("sealed");
    let secured = Database::open(Options::durable(&dir.0).security(Security::Defaults))?;
    secured.close()?;
    assert!(
        dir.0.join("encrypted-at-rest").exists(),
        "a fresh directory opened with the secure defaults is marked as encrypted at rest"
    );
    let e = Database::open(Options::durable(&dir.0)).expect_err("no configuration, so no keys");
    assert_eq!(e.code(), ErrorCode::OpenFailed);
    assert!(e.message().contains("encrypted at rest"), "{}", e.message());
    // The refusal took no lock and changed nothing: it opens as it was.
    Database::open(Options::durable(&dir.0).security(Security::Defaults))?.close()?;
    Ok(())
}

/// A statement still running when the close's grace ends is cancelled then,
/// and fails with `Closed`: the database closed under it. The close waits
/// its grace for it first, and then completes, the worker that ran it
/// joined. Before, nothing cancelled it: the statement ran on, and the
/// close gave up on its worker and reported `CloseIncomplete` — which, on a
/// directory, keeps the directory's lock.
#[test]
fn a_statement_still_running_when_the_grace_ends_fails_as_closed() -> Result<(), Error> {
    /// 2.7 × 10¹⁰ rows of a product of three lists, none of which passes
    /// its filter: longer than any test waits.
    const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                        WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";
    // The others here held off, so the count of statements in flight is
    // this test's alone while it waits for its statement to run.
    let alone = STATEMENTS.write().unwrap_or_else(|e| e.into_inner());
    let db = Database::open(Options::in_memory().workers(1))?;
    let runner = db.clone();
    let running = std::thread::spawn(move || {
        let mut s = runner.session().expect("a session");
        s.run(SLOW, ()).map(|_| ()).map_err(|e| e.code())
    });
    // Running before the close begins, however slowly a loaded host started
    // its thread: a pause in its place lost that race, and the close found
    // no session open yet (ledger L-1634).
    let deadline = Instant::now() + Duration::from_secs(60);
    while statements_in_flight(&db) < 1.0 {
        assert!(Instant::now() < deadline, "the statement did not start running within a minute");
        assert!(!running.is_finished(), "the statement's thread ended before its statement ran");
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(alone);
    let grace = Duration::from_millis(500);
    let started = Instant::now();
    db.close_within(grace)?;
    let took = started.elapsed();
    assert_eq!(
        running.join().expect("the statement's thread"),
        Err(ErrorCode::Closed),
        "a statement the close cancelled once its grace was over"
    );
    assert!(took >= grace, "the close did not wait its grace: {took:?}");
    assert_eq!(db.admin().threads(), Vec::<String>::new());
    Ok(())
}
