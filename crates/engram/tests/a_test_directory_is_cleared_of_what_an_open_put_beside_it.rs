#![allow(clippy::disallowed_methods)]
//! A test's data directory is cleared of everything an open put beside it,
//! before the test uses it and when it is done (ledger L-963).
//!
//! The facade's tests name their directories by the process id. An open with
//! security on puts its keystore, its audit chain and the chain's beacons
//! beside the directory, and the tests removed the first two and not the
//! beacon file. Hundreds of them gathered in the temporary directory, and a
//! later run that Windows gave a process id an earlier run had used opened a
//! fresh keystore beside that run's beacons, which do not authenticate under
//! the new audit key: the open was refused, the latest beacon "does not
//! authenticate under the audit key", and a rerun passed.

use std::path::{Path, PathBuf};

use engram::{Database, Error, Options, Security};

#[path = "support/scratch.rs"]
mod scratch;

/// A directory of this test's own to hold a data directory and what is put
/// beside it, so that whatever is left there is the open's.
fn parent(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let p = std::env::temp_dir().join(format!("engram-lib-beside-{tag}-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("create the parent directory");
    p
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .expect("list the parent directory")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// Everything an open with the secure defaults leaves beside its directory
/// is on the list the tests clear, and clearing the directory leaves
/// nothing of it behind.
#[test]
fn everything_an_open_puts_beside_its_directory_is_cleared_with_it() -> Result<(), Error> {
    let parent = parent("listed");
    let dir = parent.join("data");
    Database::open(Options::durable(&dir).security(Security::Defaults))?.close()?;
    let left = names_in(&parent);
    let known: Vec<String> = std::iter::once("data".to_string())
        .chain(scratch::BESIDE.iter().map(|s| format!("data{s}")))
        .collect();
    let unlisted: Vec<&String> = left.iter().filter(|n| !known.contains(n)).collect();
    assert!(
        unlisted.is_empty(),
        "an open put {unlisted:?} beside its directory, and the tests do not clear it (they clear {known:?})"
    );
    scratch::clear(&dir);
    let after = names_in(&parent);
    let _ = std::fs::remove_dir_all(&parent);
    assert!(after.is_empty(), "clearing the directory left {after:?} beside it");
    Ok(())
}

/// An earlier run under this process id opened a database where this one
/// does, and removed what the tests used to remove — its directory, its keys
/// and its audit chain — and not the beacon file. Cleared as a test's
/// directory is cleared before use, the directory opens: nothing of the
/// earlier run is met.
#[test]
fn a_beacon_file_an_earlier_run_left_does_not_refuse_the_next_open() -> Result<(), Error> {
    let parent = parent("earlier");
    let dir = parent.join("data");
    Database::open(Options::durable(&dir).security(Security::Defaults))?.close()?;
    for p in [dir.clone(), scratch::beside(&dir, ".keys"), scratch::beside(&dir, ".audit")] {
        std::fs::remove_dir_all(&p).expect("remove what an earlier run removed");
    }
    assert!(
        scratch::beside(&dir, ".audit.beacons").is_file(),
        "the premise: the earlier run's beacon file is left: {:?}",
        names_in(&parent)
    );

    scratch::clear(&dir);
    let opened = Database::open(Options::durable(&dir).security(Security::Defaults));
    let result = opened.map(|db| db.close());
    scratch::clear(&dir);
    let _ = std::fs::remove_dir_all(&parent);
    match result {
        Ok(closed) => closed.map(drop),
        Err(e) => panic!("a cleared directory was refused for what an earlier run left beside it: {e}"),
    }
}
