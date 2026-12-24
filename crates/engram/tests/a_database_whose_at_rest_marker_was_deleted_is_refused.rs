#![allow(clippy::disallowed_methods)]
//! A database opened in-process over an encrypted directory whose at-rest
//! marker was deleted is refused, as the server binary refuses it
//! (remediation plan L6): the key table beside the keys records the
//! directory as encrypted, so a writer without the keys cannot turn it back
//! into one that is served in plaintext, or opted in again to adopt what it
//! planted. Put back, the marker serves the directory sealed again.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Database, Error, Options, Security};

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
        // The keys, the audit trail and its beacons an open generates live
        // beside the directory, never inside it.
        scratch::clear(&self.0);
    }
}

fn security(at_rest: Option<bool>) -> Security {
    let setting = at_rest.map_or_else(String::new, |on| format!("\n[encryption]\nat_rest = {on}\n"));
    Security::Toml(format!("[auth]\nmode = \"off\"\n{setting}"))
}

#[test]
fn a_database_whose_at_rest_marker_was_deleted_is_refused() -> Result<(), Error> {
    let dir = TmpDir::new("deleted-marker");
    let opts = |at_rest: Option<bool>| Options::durable(&dir.0).security(security(at_rest));

    // A fresh directory is encrypted by default.
    let db = Database::open(opts(None))?;
    db.session()?.run("CREATE (:Kept {v: 'sealed at rest'})", ())?;
    db.close()?;
    let marker_path = dir.0.join(engram_server::at_rest::MARKER);
    let marker = std::fs::read(&marker_path).expect("the marker");

    std::fs::remove_file(&marker_path).expect("the marker deleted");
    // Every setting is tried before anything is asserted, so a failure shows
    // what each one did.
    let outcomes: Vec<(Option<bool>, Result<(), String>)> = [None, Some(true), Some(false)]
        .into_iter()
        .map(|at_rest| {
            let outcome = Database::open(opts(at_rest)).map(|db| {
                let _ = db.close();
            });
            (at_rest, outcome.map_err(|e| e.message().to_string()))
        })
        .collect();
    assert!(
        outcomes.iter().all(|(_, o)| o.is_err()),
        "a directory whose marker was deleted was opened: {outcomes:?}"
    );
    for (at_rest, outcome) in &outcomes {
        if let Err(e) = outcome {
            assert!(
                e.contains(engram_server::at_rest::MARKER) && e.contains("key table"),
                "at_rest {at_rest:?}: the refusal names the marker and the key table that records the directory: {e}"
            );
        }
    }

    std::fs::write(&marker_path, &marker).expect("the marker put back");
    let db = Database::open(opts(None))?;
    {
        let mut s = db.session()?;
        let rows = s.run("MATCH (n:Kept) RETURN n.v AS v", ())?;
        assert_eq!(rows.len(), 1, "the sealed value is served again");
    }
    db.close()?;
    Ok(())
}

/// A paged database moved to another path, with the keys generated beside
/// it, and its marker deleted, is refused in-process as the
/// server refuses it (remediation plan L6): the key table records the path
/// it was encrypted at, which the move changed, and its segment files, hashed
/// under its store's integrity key, say what it is wherever it is. With its
/// marker put back it is served sealed at its new path.
#[test]
fn a_moved_data_directory_whose_marker_was_deleted_is_refused() -> Result<(), Error> {
    let dir = TmpDir::new("moved-from");
    let moved = TmpDir::new("moved-to");
    let opts = |at: &PathBuf, at_rest: Option<bool>| Options::paged(at, 4 << 20).security(security(at_rest));

    let db = Database::open(opts(&dir.0, None))?;
    db.session()?.run("CREATE (:Kept {v: 'sealed at rest'})", ())?;
    db.close()?;
    let marker = std::fs::read(dir.0.join(engram_server::at_rest::MARKER)).expect("the marker");
    let beside = |p: &PathBuf, suffix: &str| {
        let mut s = p.clone().into_os_string();
        s.push(suffix);
        PathBuf::from(s)
    };
    // Moved while the closed database is still held: its close let go of
    // every file in the directory, so Windows lets the directory be renamed
    // (the follow-up L-1310).
    std::fs::rename(&dir.0, &moved.0).expect("the closed database's directory moved");
    std::fs::rename(beside(&dir.0, ".keys"), beside(&moved.0, ".keys")).expect("its keys moved with it");
    std::fs::remove_file(moved.0.join(engram_server::at_rest::MARKER)).expect("the marker deleted");

    let outcomes: Vec<(Option<bool>, Result<(), String>)> = [None, Some(true), Some(false)]
        .into_iter()
        .map(|at_rest| {
            let outcome = Database::open(opts(&moved.0, at_rest)).map(|db| {
                let _ = db.close();
            });
            (at_rest, outcome.map_err(|e| e.message().to_string()))
        })
        .collect();
    assert!(
        outcomes.iter().all(|(_, o)| o.is_err()),
        "a database moved and stripped of its marker was opened: {outcomes:?}"
    );
    for (at_rest, outcome) in &outcomes {
        if let Err(e) = outcome {
            assert!(
                e.contains(engram_server::at_rest::MARKER) && e.contains("encrypted at rest") && e.contains("segment file"),
                "at_rest {at_rest:?}: the refusal names the marker and the segment file that shows the directory sealed: {e}"
            );
        }
    }

    std::fs::write(moved.0.join(engram_server::at_rest::MARKER), &marker).expect("the marker put back");
    let db = Database::open(opts(&moved.0, None))?;
    {
        let mut s = db.session()?;
        let rows = s.run("MATCH (n:Kept) RETURN n.v AS v", ())?;
        assert_eq!(rows.len(), 1, "the sealed value is served at its new path");
    }
    db.close()?;
    Ok(())
}
