//! A test's data directory, and everything an open puts beside it.
//!
//! An open of a data directory `DIR` with security on generates its keystore
//! at `DIR.keys/` and its audit chain at `DIR.audit/` — beside the directory,
//! never inside it, so that a copy of the directory carries neither — and
//! the chain's beacons in the FILE `DIR.audit.beacons`, beside the chain
//! (`engram_server::config::default_beacons`). The tests name their
//! directories by the process id, and removed the two directories and not
//! the file: a later run that Windows gave the same process id met an
//! earlier run's beacons beside a keystore of its own, which they do not
//! authenticate under, and its open was refused (ledger L-963). So a test
//! clears its directory of all of them before it uses it, and again when it
//! is done
//! (`a_test_directory_is_cleared_of_what_an_open_put_beside_it` holds the
//! list to what an open leaves).
//!
//! Test code only; each test file that opens a database at a directory of
//! its own includes this file by path.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// What an open puts beside a data directory, by what it adds to the
/// directory's name.
pub const BESIDE: [&str; 3] = [".keys", ".audit", ".audit.beacons"];

/// `dir` with `suffix` added to its name: `DIR.keys` of `DIR`.
pub fn beside(dir: &Path, suffix: &str) -> PathBuf {
    let mut p = dir.as_os_str().to_owned();
    p.push(suffix);
    PathBuf::from(p)
}

/// Remove `dir` and everything an open put beside it, a directory or a file.
pub fn clear(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
    for suffix in BESIDE {
        let p = beside(dir, suffix);
        if p.is_dir() {
            let _ = std::fs::remove_dir_all(&p);
        } else {
            let _ = std::fs::remove_file(&p);
        }
    }
}
