#![allow(clippy::disallowed_methods)]
//! A poisoned database answers nothing — not a read, not a new session —
//! says why to everyone who asks, still closes, and after a reopen holds
//! everything it had acknowledged.
//!
//! # What this guards
//!
//! A library must never end the process that embeds it, so where the
//! server binary aborts on a durability failure, a database opened through
//! the library is poisoned. That is only safe if poisoned means what it
//! says. The ways it could quietly not:
//!
//! * a READ still answered, vouching for writes a restart will not have;
//! * a session left waiting on a reply that will never come;
//! * a close that fails to release the directory, so the only recovery —
//!   opening it again — is refused;
//! * a close that reports success over a log that failed.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram::{Database, Error, ErrorCode, Health, Options};

#[path = "support/scratch.rs"]
mod scratch;

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-poison-{tag}-{}-{}",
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

/// How the directory is opened, the same at every open. Where the build
/// serves, the database is configured as production's is, with the test
/// authority's `[tls]` and authentication off, so the listener the poison
/// refuses is a TLS one.
fn options(dir: &Path) -> Options {
    let options = Options::durable(dir);
    if cfg!(feature = "server") {
        options.security(engram::Security::Toml(
            engram_test_tls::pki().unauthenticated_config(),
        ))
    } else {
        options
    }
}

#[test]
fn nothing_is_answered_after_the_poison_and_everything_acknowledged_is_there_after_a_reopen()
-> Result<(), Error> {
    let dir = TmpDir::new("reopen");
    let db = Database::open(options(&dir.0).workers(2))?;
    let mut session = db.session()?;
    for i in 0..12 {
        session.run("CREATE (:Kept {n: $n})", [("n", i)])?;
    }
    assert_eq!(db.health(), Health::Ready);
    assert!(db.admin().poisoned().is_none());

    db.admin().poison("the volume was detached");
    assert_eq!(db.health(), Health::Poisoned);
    assert_eq!(
        db.admin().poisoned().as_deref(),
        Some("the volume was detached")
    );
    // The first reason is the reason.
    db.admin().poison("a second opinion");
    assert_eq!(
        db.admin().poisoned().as_deref(),
        Some("the volume was detached")
    );

    // A session that was open: refused, with the reason, and promptly.
    let started = Instant::now();
    let e = session
        .run("MATCH (k:Kept) RETURN count(k)", ())
        .expect_err("a read on a poisoned database");
    assert_eq!(e.code(), ErrorCode::Poisoned, "{e}");
    assert!(e.message().contains("the volume was detached"), "{e}");
    assert!(
        !e.is_retryable(),
        "retrying a poisoned database answers nothing"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "refused, not hung"
    );
    let e = session
        .run("CREATE (:Lost)", ())
        .expect_err("a write on a poisoned database");
    assert_eq!(e.code(), ErrorCode::Poisoned, "{e}");

    // A new session, upkeep, a listener: all refused the same way.
    let e = db.session().expect_err("no new session");
    assert_eq!(e.code(), ErrorCode::Poisoned, "{e}");
    #[cfg(feature = "server")]
    {
        let e = db
            .serve("127.0.0.1:0", &engram::server::ServeOptions::new().allow_unauthenticated())
            .expect_err("no listener");
        assert_eq!(e.code(), ErrorCode::Poisoned, "{e}");
    }
    let e = db.admin().sync().expect_err("no upkeep");
    assert_eq!(e.code(), ErrorCode::Poisoned, "{e}");
    let e = db.admin().seal().expect_err("no upkeep");
    assert_eq!(e.code(), ErrorCode::Poisoned, "{e}");

    // The reports still answer: they are how a program finds out.
    assert!(!db.admin().metrics().is_empty());
    assert!(!db.admin().settings().is_empty());

    // The close does not claim a clean close — and still lets go of the
    // directory, because reopening it is the only way back.
    let e = db
        .close()
        .expect_err("a poisoned database does not close clean");
    assert_eq!(e.code(), ErrorCode::Poisoned, "{e}");
    assert_eq!(db.health(), Health::Closed);
    assert_eq!(
        db.admin().threads(),
        Vec::<String>::new(),
        "every thread joined"
    );
    // Reopened while the session and the database it came from are STILL
    // in scope — a handle to a closed database is allowed to outlive it, and
    // must be unable to reach the directory: they are dropped only once the
    // new database has written.
    let again = Database::open(options(&dir.0).workers(2))?;
    let mut s = again.session()?;
    s.run("CREATE (:AfterReopen)", ())?;
    drop(session);
    drop(db);
    let after = s.run("MATCH (a:AfterReopen) RETURN count(a)", ())?.single();
    assert_eq!(after.and_then(|v| v.as_int()), Some(1));
    let kept = s.run("MATCH (k:Kept) RETURN count(k)", ())?.single();
    assert_eq!(
        kept.and_then(|v| v.as_int()),
        Some(12),
        "everything acknowledged"
    );
    let lost = s.run("MATCH (l:Lost) RETURN count(l)", ())?.single();
    assert_eq!(
        lost.and_then(|v| v.as_int()),
        Some(0),
        "and nothing that was refused"
    );
    s.run("CREATE (:Kept {n: 12})", ())?;
    drop(s);
    again.close()?;

    // And a third open finds what the second acknowledged.
    let third = Database::open(options(&dir.0))?;
    let mut s = third.session()?;
    let after = s.run("MATCH (a:AfterReopen) RETURN count(a)", ())?.single();
    assert_eq!(after.and_then(|v| v.as_int()), Some(1), "written by the reopened database");
    let kept = s.run("MATCH (k:Kept) RETURN count(k)", ())?.single();
    assert_eq!(kept.and_then(|v| v.as_int()), Some(13));
    drop(s);
    third.close()?;
    Ok(())
}

#[test]
fn a_poisoned_database_does_not_poison_another_in_the_same_process() -> Result<(), Error> {
    let sick = Database::open(Options::in_memory())?;
    let well = Database::open(Options::in_memory())?;
    well.session()?.run("CREATE (:Fine)", ())?;

    sick.admin().poison("only this one");
    assert_eq!(sick.health(), Health::Poisoned);
    assert_eq!(
        well.health(),
        Health::Ready,
        "poison is one database's, not the process's"
    );
    let n = well
        .session()?
        .run("MATCH (f:Fine) RETURN count(f)", ())?
        .single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(1));

    // The close of a database that failed says it failed — with the reason
    // it was poisoned for — and the other one's is clean.
    let e = sick.close().expect_err("a poisoned database does not close clean");
    assert_eq!(e.code(), ErrorCode::Poisoned);
    assert!(e.message().contains("only this one"), "{}", e.message());
    well.close()?;
    Ok(())
}
