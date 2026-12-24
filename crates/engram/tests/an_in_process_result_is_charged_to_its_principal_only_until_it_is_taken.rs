#![allow(clippy::disallowed_methods)]
//! On a database that authenticates, an in-process session's results count
//! against its principal's allowance of unpulled results — and stop counting
//! the moment the caller has them.
//!
//! # What this guards
//!
//! A principal's results are held to `[limits] unpulled_results_mb`, so a
//! client cannot park memory by running statements and leaving their results
//! behind. Over Bolt a result goes on counting after it is pulled, until the
//! connection's writer has written its records: a client that pulls and never
//! reads its socket would otherwise park them with the writer instead.
//!
//! An in-process session has no writer. Its caller takes each result whole,
//! as the statement returns, and the memory is the caller's from then on. So
//! in-process the allowance must bound what a statement may build — a result
//! larger than the whole of it is refused by name, exactly as over Bolt — and
//! must hold nothing once the result is taken: a program that runs one large
//! statement after another, reading each, is never refused for the ones it
//! has already read.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use engram::{Credentials, Database, Error, ErrorCode, LogLevel, LogSink, Options, Security};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-results-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the test directory");
        TmpDir(dir)
    }

    /// A verifier file for `password`, as the configuration references one.
    fn verifier(&self, name: &str, password: &str) -> String {
        let phc =
            engram_authz::hash_password(password, &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
                .expect("the password hashes");
        let p = self.0.join(format!("{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write the verifier");
        format!("file:{}", p.display()).replace('\\', "/")
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        let beside = self.0.clone().into_os_string();
        for suffix in [".keys", ".audit"] {
            let mut p = beside.clone();
            p.push(suffix);
            let _ = std::fs::remove_dir_all(PathBuf::from(p));
        }
    }
}

/// Alice reads realm 1, and her results awaiting her may hold one MiB.
fn open(secrets: &TmpDir, data: &TmpDir) -> Database {
    let text = format!(
        "[auth]\n\
         [limits]\nunpulled_results_mb = 1\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n",
        secrets.verifier("alice", "correct horse"),
    );
    Database::open(
        Options::durable(data.0.join("db"))
            .workers(2)
            .security(Security::Toml(text)),
    )
    .expect("an authenticating database opens")
}

fn alice() -> Credentials<'static> {
    Credentials::Basic {
        principal: "alice",
        password: "correct horse",
    }
}

fn statement(rows: usize) -> String {
    format!("UNWIND range(1, {rows}) AS i RETURN i, 'a row with some text in it' AS s")
}

/// How many rows of [`statement`] hold about three quarters of a MiB, by the
/// estimate results are held at: one fits a MiB, and two do not.
fn three_quarters_of_a_mib() -> usize {
    let g = engram_graph::Graph::new(
        engram_store::Store::new(),
        engram_key::Realm(1),
        engram_key::Namespace(1),
    );
    let bytes = |n: usize| {
        let q = engram_cypher::parse_any(&statement(n)).expect("parse");
        engram_bolt::result_bytes(&engram_graph::run_stmt(&g, &q, BTreeMap::new()).expect("run"))
    };
    let n = (3 << 18) / (bytes(1000) / 1000);
    let held = bytes(n);
    assert!(
        held > 1 << 19 && held <= 1 << 20,
        "the statement holds {held} bytes: one must fit a MiB and two must not"
    );
    n
}

#[test]
fn an_in_process_result_is_charged_to_its_principal_only_until_it_is_taken() -> Result<(), Error> {
    let rows = three_quarters_of_a_mib();
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    let mut first = db.authenticate(alice(), None)?;
    let mut second = db.authenticate(alice(), None)?;

    // One result is most of her allowance. Taken as it is returned, it holds
    // none of it afterwards: the next fits, on this session and on another.
    for turn in 0..3 {
        let taken = first.run(&statement(rows), ()).map(|r| r.len()).map_err(|e| e.to_string());
        assert_eq!(
            taken,
            Ok(rows),
            "statement {turn} was refused for results the caller had already taken: in-process there is no \
             writer for a result to wait on"
        );
        let taken = second.run(&statement(rows), ()).map(|r| r.len()).map_err(|e| e.to_string());
        assert_eq!(taken, Ok(rows), "another session of alice's was refused for results already taken");
    }

    // The allowance is still hers in-process: a result larger than the whole
    // of it is refused by name, and not kept.
    let too_large = first
        .run(&statement(rows * 2), ())
        .map(|taken| taken.len())
        .expect_err("a result of a MiB and a half was kept under an allowance of one MiB");
    assert_eq!(too_large.code(), ErrorCode::ExecutionFailed);
    assert!(
        too_large.message().contains("unpulled results"),
        "the refusal names what it refused: {}",
        too_large.message()
    );
    // And the session goes on.
    assert_eq!(first.run("RETURN 1", ())?.len(), 1);
    drop((first, second));
    db.close()?;
    Ok(())
}

/// A database that authenticates nobody has no principal to charge, and its
/// sessions' results are held together, to `unpulled_results_mb`: in-process,
/// as over Bolt, a result larger than the whole allowance is refused by name,
/// and one taken holds nothing of it afterwards.
#[test]
fn an_unauthenticated_in_process_result_is_held_to_the_allowance_only_until_it_is_taken() -> Result<(), Error> {
    let rows = three_quarters_of_a_mib();
    let db = Database::open(Options::in_memory().workers(2).set("unpulled_results_mb", "1")?)
        .expect("a database that authenticates nobody opens");
    let (mut first, mut second) = (db.session()?, db.session()?);
    for turn in 0..3 {
        let taken = first.run(&statement(rows), ()).map(|r| r.len()).map_err(|e| e.to_string());
        assert_eq!(taken, Ok(rows), "statement {turn} was refused for results the caller had already taken");
        let taken = second.run(&statement(rows), ()).map(|r| r.len()).map_err(|e| e.to_string());
        assert_eq!(taken, Ok(rows), "another session was refused for results already taken");
    }
    let too_large = first
        .run(&statement(rows * 2), ())
        .map(|taken| taken.len())
        .expect_err("a result of a MiB and a half was kept under an allowance of one MiB");
    assert_eq!(too_large.code(), ErrorCode::ExecutionFailed);
    assert!(
        too_large.message().contains("unpulled results this server's unauthenticated sessions may hold"),
        "the refusal names what it refused: {}",
        too_large.message()
    );
    assert_eq!(first.run("RETURN 1", ())?.len(), 1);
    drop((first, second));
    db.close()?;
    Ok(())
}

/// Every line the process logs, kept.
struct Lines(Mutex<Vec<(LogLevel, String)>>);

impl LogSink for Lines {
    fn log(&self, level: LogLevel, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push((level, line.to_string()));
    }
}

/// A database that authenticates nobody, opened with no bound on the
/// results its sessions leave unpulled, says so as it opens: a weakened
/// default, as no bound in a configuration file is.
#[test]
fn no_allowance_on_a_database_that_authenticates_nobody_is_said_at_its_open() -> Result<(), Error> {
    // The sink is the process's: the lines of this binary's other tests
    // reach it too, and the one looked for names its setting.
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let db = Database::open(
        Options::in_memory()
            .workers(2)
            .set("unpulled_results_mb", "0")?
            .log_sink(Arc::clone(&lines) as Arc<dyn LogSink>),
    )
    .expect("a database that authenticates nobody opens");
    db.close()?;
    let said = lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(
        said.iter().any(|(level, line)| *level == LogLevel::Warn
            && line.starts_with("[engram-server] WEAKENED DEFAULT: unpulled_results_mb = 0")),
        "a database whose sessions may park results without bound opened without saying so: {said:?}"
    );
    Ok(())
}

/// The same missing bound is on the open's report, as every weakened default
/// the boot says is: the boot's one list is what it logs and what the report
/// carries, so a program that reads the report rather than the log is told
/// too (remediation plan M33). With the default allowance it is not there.
#[test]
fn no_allowance_on_a_database_that_authenticates_nobody_is_on_its_open_report() -> Result<(), Error> {
    let db = Database::open(Options::in_memory().workers(2).set("unpulled_results_mb", "0")?)?;
    let weakened = db.open_report().weakened.clone();
    db.close()?;
    assert!(
        weakened.iter().any(|w| w.starts_with("unpulled_results_mb = 0")),
        "a database whose sessions may park results without bound reports none of it: {weakened:#?}"
    );
    let db = Database::open(Options::in_memory().workers(2))?;
    let weakened = db.open_report().weakened.clone();
    db.close()?;
    assert!(
        !weakened.iter().any(|w| w.starts_with("unpulled_results_mb")),
        "the default allowance was reported as a weakened default: {weakened:#?}"
    );
    Ok(())
}
