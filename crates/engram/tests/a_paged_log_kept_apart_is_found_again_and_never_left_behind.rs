#![allow(clippy::disallowed_methods)]
//! A paged database whose write-ahead log is kept apart from its segments
//! (`wal_dir`) writes its log there, finds it there when it is opened again,
//! and is never opened in a way that would leave the log behind.
//!
//! # What this guards
//!
//! Every commit's reply waits on the log's sync. Kept on a device of its own,
//! the log's sync no longer waits behind the segments' and sidecars' writes;
//! but a log kept elsewhere is one an open can forget, and an open that
//! forgot it would start over the segments without every write the log
//! holds, and report nothing wrong. So:
//!
//! * the log is written in the log directory, not beside the data, and what
//!   was acknowledged is there after a close and an open with the same one;
//! * an open without it, or with another, is REFUSED, and the refusal leaves
//!   neither directory locked;
//! * a second data directory pointed at the same log directory is refused,
//!   while the first is open (the lock) and after it is closed (the marker);
//! * a database that is not paged is refused a log directory;
//! * with no `[keys]`, the open report's weakened default for the keystore
//!   generated beside the data names the log directory kept apart.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Database, Error, ErrorCode, Options};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-waldir-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        TmpDir(dir)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn paged(data: &Path, logs: Option<&Path>) -> Result<Database, Error> {
    let mut o = Options::paged(data, 8 << 20).workers(2);
    if let Some(l) = logs {
        o = o.set("wal_dir", l.to_str().expect("a text path"))?;
    }
    Database::open(o)
}

fn count(db: &Database) -> i64 {
    db.session()
        .expect("a session")
        .run("MATCH (n:Entry) RETURN count(n)", ())
        .expect("a count")
        .single()
        .and_then(|v| v.as_int())
        .expect("one integer")
}

fn refused(r: Result<Database, Error>) -> Error {
    match r {
        Ok(_) => panic!("the open was not refused"),
        Err(e) => e,
    }
}

#[test]
fn the_log_is_written_apart_and_what_was_acknowledged_is_there_again() -> Result<(), Error> {
    let root = TmpDir::new("apart");
    let (data, logs) = (root.0.join("data"), root.0.join("logs"));
    let db = paged(&data, Some(&logs))?;
    {
        let mut s = db.session()?;
        for i in 0..40 {
            s.run("CREATE (:Entry {n: $n})", [("n", i)])?;
        }
    }
    assert!(logs.join("engram.wal").exists(), "the log is in the log directory");
    assert!(!data.join("engram.wal").exists(), "and not beside the data");
    db.close()?;

    let again = paged(&data, Some(&logs))?;
    assert_eq!(count(&again), 40, "every acknowledged write, from the log kept apart");
    again.close()?;
    Ok(())
}

#[test]
fn an_open_that_would_leave_the_log_behind_is_refused_and_locks_nothing() -> Result<(), Error> {
    let root = TmpDir::new("forgot");
    let (data, logs) = (root.0.join("data"), root.0.join("logs"));
    let db = paged(&data, Some(&logs))?;
    db.session()?.run("CREATE (:Entry {n: 1})", ())?;
    db.close()?;

    let e = refused(paged(&data, None));
    assert_eq!(e.code(), ErrorCode::OpenFailed, "{e}");
    assert!(e.to_string().contains("open it with that log directory"), "{e}");
    let e = refused(paged(&data, Some(&root.0.join("elsewhere"))));
    assert_eq!(e.code(), ErrorCode::OpenFailed, "{e}");

    // Neither refusal kept a lock: the right open still opens.
    let again = paged(&data, Some(&logs))?;
    assert_eq!(count(&again), 1);
    again.close()?;
    Ok(())
}

#[test]
fn a_log_directory_belongs_to_one_data_directory() -> Result<(), Error> {
    let root = TmpDir::new("owner");
    let logs = root.0.join("logs");
    let (a, b) = (root.0.join("a"), root.0.join("b"));
    let first = paged(&a, Some(&logs))?;
    let e = refused(paged(&b, Some(&logs)));
    assert_eq!(e.code(), ErrorCode::Locked, "while the first is open, its lock: {e}");
    first.close()?;
    let e = refused(paged(&b, Some(&logs)));
    assert_eq!(e.code(), ErrorCode::OpenFailed, "after it closed, its marker: {e}");
    assert!(e.to_string().contains("holds the write-ahead log of"), "{e}");
    Ok(())
}

#[test]
fn a_database_that_is_not_paged_has_no_log_directory() -> Result<(), Error> {
    let root = TmpDir::new("resident");
    let o = Options::durable(root.0.join("data")).set("wal_dir", root.0.join("logs").to_str().expect("text"))?;
    let e = refused(Database::open(o));
    assert_eq!(e.code(), ErrorCode::OpenFailed, "{e}");
    assert!(e.to_string().contains("not paged"), "{e}");
    let o = Options::in_memory().set("wal_dir", root.0.join("logs").to_str().expect("text"))?;
    assert_eq!(refused(Database::open(o)).code(), ErrorCode::OpenFailed);
    Ok(())
}

/// The log holds sealed values as the segments do, so unlock material is
/// refused on its filesystem as on theirs, by name, before anything is made:
/// the open compared the unlock file with the data directory alone, and one on
/// the log's filesystem was taken without a word. Here everything shares one
/// filesystem, and the refusal names the log; the server's
/// `unlock_material_on_the_logs_filesystem_is_refused` puts the data on
/// another where the host has one.
#[test]
fn unlock_material_on_the_logs_filesystem_is_refused() -> Result<(), Error> {
    let root = TmpDir::new("unlock");
    let (data, logs, keys) = (root.0.join("data"), root.0.join("logs"), root.0.join("keys"));
    std::fs::create_dir_all(&keys).expect("keys dir");
    let path = |p: &Path| format!("'{}'", p.display()).replace('\\', "/");
    let text = format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n",
        path(&keys.join("keystore")),
        path(&keys.join("unlock")),
        path(&root.0.join("audit")),
        path(&root.0.join("beacons/beacons")),
    );
    let o = Options::paged(&data, 8 << 20)
        .workers(2)
        .set("wal_dir", logs.to_str().expect("a text path"))?
        .security(engram::Security::Toml(text));
    let e = refused(Database::open(o));
    assert_eq!(e.code(), ErrorCode::OpenFailed, "{e}");
    assert!(
        e.to_string().contains("write-ahead log") && e.to_string().contains(&logs.display().to_string()),
        "the refusal does not name the log directory: {e}"
    );
    assert!(!keys.join("unlock").exists(), "the refused open made an unlock file");
    Ok(())
}

/// The open report's line for the keystore generated beside the data, with
/// no `[keys]` configured.
fn generated_keys_line(db: &Database) -> String {
    let weakened = &db.open_report().weakened;
    weakened
        .iter()
        .find(|w| w.starts_with("keys: no [keys] configured"))
        .unwrap_or_else(|| panic!("the open did not report its generated keystore: {weakened:#?}"))
        .clone()
}

/// With no `[keys]`, the keystore is generated beside the data and allows
/// unlock material on the log's filesystem, so the refusal above is not made
/// and the open report's weakened default names the log directory kept apart
/// and says whether the unlock file shares its filesystem. The line is the
/// boot's, which only the server binary's tests checked
/// (`a_generated_keystores_weakened_default_names_the_log_kept_apart`): a
/// change to how the library hands `wal_dir` to the boot would have left a
/// library's report silent about the log, and no test would have said so.
/// Everything shares one filesystem here. A `wal_dir` that is the data
/// directory itself keeps the log beside the data, and the line is the one an
/// open without a log directory reports.
#[test]
fn a_generated_keystores_weakened_default_names_the_log_kept_apart() -> Result<(), Error> {
    let root = TmpDir::new("generated");
    let (data, logs) = (root.0.join("data"), root.0.join("logs"));
    let open = |data: &Path, logs: &Path| -> Result<Database, Error> {
        Database::open(
            Options::paged(data, 8 << 20)
                .workers(2)
                .set("wal_dir", logs.to_str().expect("a text path"))?
                .security(engram::Security::Toml("[auth]\nmode = \"off\"\n".to_string())),
        )
    };

    let db = open(&data, &logs)?;
    let line = generated_keys_line(&db);
    let named = format!("and that of its write-ahead log, kept apart in {}:", logs.display());
    assert!(
        line.contains(&named),
        "the weakened default does not name the log kept apart in {} on the data's filesystem:\n{line}",
        logs.display()
    );
    db.close()?;
    // Opened again over the keystore the first open generated: said again.
    let again = open(&data, &logs)?;
    assert_eq!(generated_keys_line(&again), line, "the reopened database reports the keys otherwise");
    again.close()?;

    let beside = root.0.join("beside");
    let db = open(&beside, &beside)?;
    let line = generated_keys_line(&db);
    assert!(
        !line.contains("kept apart") && !line.contains("write-ahead log"),
        "the weakened default names a log kept apart, though wal_dir is the data directory {}:\n{line}",
        beside.display()
    );
    assert!(
        line.contains(
            "whose unlock file shares the data's filesystem: a copy of the data directory is protected, a copy of the \
             whole disk is not"
        ),
        "the weakened default is not the one an open with its log beside the data reports:\n{line}"
    );
    db.close()?;
    Ok(())
}
