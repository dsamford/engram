#![allow(clippy::disallowed_methods)]
//! A database that is closed has let go of every file in its directory, not
//! only of its lock: the directory can be moved, or deleted, by the process
//! that closed it while the closed handle is still held (the follow-up
//! L-1310). On Windows a directory holding a file that is open anywhere in
//! the process cannot be renamed, and the closed database still held its
//! store — its segment files open — until its last handle was dropped, and
//! a paged store was not let go of even then: renaming the data directory
//! after `close` failed with "Access is denied" for as long as the process
//! ran.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Database, Error, Options, Security};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let tmp = TmpDir(dir);
        tmp.remove();
        tmp
    }

    /// The directory, and the keys and audit trail an open generates beside
    /// it, never inside it.
    fn remove(&self) {
        for suffix in ["", ".keys", ".audit"] {
            let _ = std::fs::remove_dir_all(self.beside(suffix));
        }
        let _ = std::fs::remove_file(self.beside(".audit.beacons"));
    }

    fn beside(&self, suffix: &str) -> PathBuf {
        let mut p = self.0.clone().into_os_string();
        p.push(suffix);
        PathBuf::from(p)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        self.remove();
    }
}

fn security() -> Security {
    Security::Toml("[auth]\nmode = \"off\"\n".to_string())
}

fn kept(db: &Database) -> Result<i64, Error> {
    Ok(db
        .session()?
        .run("MATCH (n:Kept) RETURN count(n)", ())?
        .single()
        .and_then(|v| v.as_int())
        .expect("one integer"))
}

/// Open `opts(from)`, write, close, and move the directory — and the keys
/// beside it — to `to` while the closed handle is still held; then open
/// `opts(to)` and find what was written.
fn moved_after_close(from: &TmpDir, to: &TmpDir, opts: impl Fn(&PathBuf) -> Options) -> Result<(), Error> {
    let db = Database::open(opts(&from.0))?;
    db.session()?.run("CREATE (:Kept {v: 'kept'})", ())?;
    db.close()?;
    let moved = std::fs::rename(&from.0, &to.0);
    assert!(
        moved.is_ok(),
        "the closed database's directory {} could not be moved: {moved:?}",
        from.0.display()
    );
    drop(db);
    std::fs::rename(from.beside(".keys"), to.beside(".keys")).expect("its keys moved with it");
    let again = Database::open(opts(&to.0))?;
    assert_eq!(kept(&again)?, 1, "what was written is served at its new path");
    again.close()?;
    Ok(())
}

#[test]
fn a_closed_paged_databases_directory_can_be_moved() -> Result<(), Error> {
    let (from, to) = (TmpDir::new("move-paged-from"), TmpDir::new("move-paged-to"));
    moved_after_close(&from, &to, |at| Options::paged(at, 4 << 20).security(security()))
}

/// A paged database dropped without a close is closed by its drop, and its
/// store went with it — except that its store's write pacer held the
/// database's control, and the control's poison hook held the store: a cycle
/// that kept every paged store of the process, its segment files open, for
/// as long as the process ran.
#[test]
fn a_dropped_paged_databases_directory_can_be_moved() -> Result<(), Error> {
    let (from, to) = (TmpDir::new("drop-paged-from"), TmpDir::new("drop-paged-to"));
    let opts = |at: &PathBuf| Options::paged(at, 4 << 20).security(security());
    let db = Database::open(opts(&from.0))?;
    db.session()?.run("CREATE (:Kept {v: 'kept'})", ())?;
    drop(db);
    let moved = std::fs::rename(&from.0, &to.0);
    assert!(
        moved.is_ok(),
        "the dropped database's directory {} could not be moved: {moved:?}",
        from.0.display()
    );
    std::fs::rename(from.beside(".keys"), to.beside(".keys")).expect("its keys moved with it");
    let again = Database::open(opts(&to.0))?;
    assert_eq!(kept(&again)?, 1, "what was written is served at its new path");
    again.close()?;
    Ok(())
}

#[test]
fn a_closed_durable_databases_directory_can_be_moved() -> Result<(), Error> {
    let (from, to) = (TmpDir::new("move-durable-from"), TmpDir::new("move-durable-to"));
    moved_after_close(&from, &to, |at| Options::durable(at).security(security()))
}
