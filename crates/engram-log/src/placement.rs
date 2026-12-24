//! Where a data directory's write-ahead log lives.
//!
//! Beside the data, as `DIR/engram.wal`, unless the database is opened with a
//! log directory of its own (`wal_dir`, `--wal-dir`). Every commit is
//! acknowledged only after the log's sync, and on a device the log shares with
//! the data, that sync waits behind the data's bulk writes: a log directory on
//! a device of its own takes it out of their way.
//!
//! A log kept apart is found again by two marker files, each written and
//! synced, with its directory, before the log is created:
//!
//! * in the data directory, [`WAL_DIR_MARKER`] names the log directory. An
//!   open, a backup or a check reads it ([`wal_path`]), and an open that is
//!   not told the log directory, or is told another one, is refused rather
//!   than starting over the segments without the writes the log holds;
//! * in the log directory, [`WAL_OWNER_MARKER`] names the data directory, so a
//!   second data directory pointed at the same log directory is refused
//!   rather than replaying another database's log.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// The write-ahead log's file name, in its directory.
pub const WAL_FILE: &str = "engram.wal";

/// In a data directory whose write-ahead log lives apart: the file that names
/// the log's directory.
pub const WAL_DIR_MARKER: &str = "engram.wal-dir";

/// In a log directory: the file that names the data directory its log
/// belongs to.
pub const WAL_OWNER_MARKER: &str = "engram.wal-owner";

fn refused(what: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what)
}

/// The directory a marker names, or `None` when there is no marker. A marker
/// that cannot be read, or names nothing, is an error: a log whose location
/// is unknown is not a log that is absent.
fn read_marker(path: &Path) -> io::Result<Option<PathBuf>> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let text = String::from_utf8(bytes).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, format!("{} is not text", path.display()))
            })?;
            let named = text.trim_end_matches(['\n', '\r']);
            if named.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} names no directory", path.display()),
                ));
            }
            Ok(Some(PathBuf::from(named)))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Write `names` to `path` durably: a sibling file synced, renamed over it,
/// and the directory synced.
fn write_marker(path: &Path, names: &Path) -> io::Result<()> {
    let text = names.to_str().ok_or_else(|| {
        refused(format!("{} is not a path that can be written down as text", names.display()))
    })?;
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    crate::sync_parent_dir(path)
}

/// Where `data_dir`'s write-ahead log is: `data_dir/engram.wal`, or the log in
/// the directory its [`WAL_DIR_MARKER`] names. For a reader of a closed
/// database, a backup or a check; an open places the log with [`place_wal`].
///
/// # Errors
/// A marker that cannot be read or names nothing.
pub fn wal_path(data_dir: &Path) -> io::Result<PathBuf> {
    Ok(match read_marker(&data_dir.join(WAL_DIR_MARKER))? {
        Some(dir) => dir.join(WAL_FILE),
        None => data_dir.join(WAL_FILE),
    })
}

/// Place `data_dir`'s write-ahead log for an open and return its path:
/// beside the data with no `wal_dir`, or in `wal_dir`, which is created if it
/// does not exist. The first open with a `wal_dir` writes both markers (see
/// the module) before it returns.
///
/// # Errors
/// Refused, so that no acknowledged write is left behind and no other
/// database's log is replayed:
/// * no `wal_dir`, and the data directory's marker names one;
/// * a `wal_dir` other than the one the marker names;
/// * a `wal_dir`, no marker, and a log beside the data: the database's log
///   is there, and it is moved with the database closed;
/// * a `wal_dir` whose owner marker names another data directory, or that
///   holds a log no data directory claims.
///
/// Any error reading or writing a marker, or resolving either directory.
pub fn place_wal(data_dir: &Path, wal_dir: Option<&Path>) -> io::Result<PathBuf> {
    let marked = read_marker(&data_dir.join(WAL_DIR_MARKER))?;
    let Some(want) = wal_dir else {
        if let Some(m) = marked {
            return Err(refused(format!(
                "the write-ahead log of {} is in {} ({WAL_DIR_MARKER} names it): open it with that log directory",
                data_dir.display(),
                m.display()
            )));
        }
        return Ok(data_dir.join(WAL_FILE));
    };
    std::fs::create_dir_all(want)?;
    let data = std::fs::canonicalize(data_dir)?;
    let logs = std::fs::canonicalize(want)?;
    if let Some(m) = &marked {
        let at = std::fs::canonicalize(m).map_err(|e| {
            refused(format!(
                "the write-ahead log of {} is in {} ({WAL_DIR_MARKER} names it), which cannot be read: {e}",
                data_dir.display(),
                m.display()
            ))
        })?;
        if at != logs {
            return Err(refused(format!(
                "the write-ahead log of {} is in {}, not in {}: open it with the log directory its {WAL_DIR_MARKER} names",
                data_dir.display(),
                m.display(),
                want.display()
            )));
        }
    }
    if logs == data {
        // The log directory IS the data directory: the log is beside the
        // data, as with no log directory, and needs no marker.
        return Ok(data_dir.join(WAL_FILE));
    }
    if marked.is_none() && data_dir.join(WAL_FILE).exists() {
        return Err(refused(format!(
            "{} holds its write-ahead log ({WAL_FILE}): with the database closed, move it to {} and open again, or open without a log directory",
            data_dir.display(),
            want.display()
        )));
    }
    match read_marker(&want.join(WAL_OWNER_MARKER))? {
        Some(owner) => {
            let owner_c = std::fs::canonicalize(&owner).unwrap_or(owner.clone());
            if owner_c != data {
                return Err(refused(format!(
                    "the log directory {} holds the write-ahead log of {} ({WAL_OWNER_MARKER} names it), not of {}",
                    want.display(),
                    owner.display(),
                    data_dir.display()
                )));
            }
        }
        None => {
            if want.join(WAL_FILE).exists() {
                return Err(refused(format!(
                    "the log directory {} holds a write-ahead log no data directory claims (it has no {WAL_OWNER_MARKER}): it is not opened as {}'s",
                    want.display(),
                    data_dir.display()
                )));
            }
            write_marker(&want.join(WAL_OWNER_MARKER), &data)?;
        }
    }
    if marked.is_none() {
        write_marker(&data_dir.join(WAL_DIR_MARKER), &logs)?;
    }
    Ok(want.join(WAL_FILE))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("engram_wal_place_{}_{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("data")).expect("mkdir");
        root
    }

    #[test]
    fn with_no_log_directory_the_log_is_beside_the_data() {
        let root = fresh("beside");
        let data = root.join("data");
        assert_eq!(place_wal(&data, None).expect("place"), data.join(WAL_FILE));
        assert_eq!(wal_path(&data).expect("path"), data.join(WAL_FILE));
        assert!(!data.join(WAL_DIR_MARKER).exists(), "no marker for a log beside the data");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_log_directory_is_marked_both_ways_and_found_again() {
        let root = fresh("apart");
        let (data, logs) = (root.join("data"), root.join("logs"));
        let wal = place_wal(&data, Some(&logs)).expect("place");
        assert_eq!(wal, logs.join(WAL_FILE));
        assert!(data.join(WAL_DIR_MARKER).exists() && logs.join(WAL_OWNER_MARKER).exists());
        std::fs::write(&wal, b"x").expect("the log");
        // Found again: by an open with the same directory, and by a reader.
        assert_eq!(place_wal(&data, Some(&logs)).expect("again"), logs.join(WAL_FILE));
        let found = wal_path(&data).expect("path");
        assert_eq!(
            std::fs::canonicalize(found).expect("c"),
            std::fs::canonicalize(&wal).expect("c")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_open_not_told_where_its_log_went_is_refused() {
        let root = fresh("forgot");
        let (data, logs) = (root.join("data"), root.join("logs"));
        place_wal(&data, Some(&logs)).expect("place");
        let e = place_wal(&data, None).expect_err("no log directory");
        assert!(e.to_string().contains("open it with that log directory"), "{e}");
        let e = place_wal(&data, Some(&root.join("other"))).expect_err("another log directory");
        assert!(e.to_string().contains("not in"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_log_left_beside_the_data_is_not_left_behind() {
        let root = fresh("left");
        let (data, logs) = (root.join("data"), root.join("logs"));
        std::fs::write(data.join(WAL_FILE), b"acknowledged writes").expect("log");
        let e = place_wal(&data, Some(&logs)).expect_err("a log beside the data");
        assert!(e.to_string().contains("move it to"), "{e}");
        assert!(!data.join(WAL_DIR_MARKER).exists(), "nothing written by a refusal");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_log_directory_belongs_to_one_data_directory() {
        let root = fresh("owner");
        let logs = root.join("logs");
        let (a, b) = (root.join("data"), root.join("data-b"));
        std::fs::create_dir_all(&b).expect("mkdir");
        place_wal(&a, Some(&logs)).expect("place a");
        let e = place_wal(&b, Some(&logs)).expect_err("b over a's log directory");
        assert!(e.to_string().contains("holds the write-ahead log of"), "{e}");
        // And a log no marker claims is not adopted either.
        let stray = root.join("stray");
        std::fs::create_dir_all(&stray).expect("mkdir");
        std::fs::write(stray.join(WAL_FILE), b"someone's").expect("log");
        let e = place_wal(&b, Some(&stray)).expect_err("an unclaimed log");
        assert!(e.to_string().contains("no data directory claims"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_marker_that_names_nothing_is_an_error_not_an_absent_log() {
        let root = fresh("blank");
        let data = root.join("data");
        std::fs::write(data.join(WAL_DIR_MARKER), b"\n").expect("marker");
        assert!(wal_path(&data).is_err());
        assert!(place_wal(&data, None).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
