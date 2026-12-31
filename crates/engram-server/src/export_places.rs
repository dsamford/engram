//! Where each graph's exports go below the export directory, and what a
//! client is told of one that could not be made.
//!
//! An export of namespace 3 of realm 7 goes to `dir/7/3/NAME`, and one of a
//! database beside its home to `dir/7/DATABASEID/NAME`, as a file of `LOAD
//! CSV` is read from there. So a name one graph has used is free to
//! every other, and a refusal for a name that is taken tells a tenant of its
//! own file and of nobody else's.
//!
//! **A client is told the name it gave, and no path.** What of the server's
//! disk stands in the way goes to the server's log, under the same name.
//!
//! What an earlier release wrote lies in the directory itself, whichever
//! graph it is of. Nothing here reads it, looks at it or moves it, so no
//! statement tells of it: it is the operator's to collect.

use std::path::{Path, PathBuf};

use engram_key::Realm;

/// The folder `graph` of `realm` below `dir`, made where it is not there, each
/// part readable by its owner only, and `judge`d each time: a folder opened
/// to others since would hand them the export. `Err`: what a client that
/// exports to `name` is told.
pub(crate) fn folder_of(
    dir: &Path,
    (realm, graph): (Realm, &str),
    name: &str,
    judge: impl Fn(&Path) -> Result<(), String>,
) -> Result<PathBuf, String> {
    let mut at = dir.to_path_buf();
    for part in [realm.0.to_string(), graph.to_string()] {
        at.push(part);
        let there = at.exists();
        engram_keystore::create_dir_owner_only(&at)
            // A file made in it is found after a power cut only if it is.
            .and_then(|()| if there { Ok(()) } else { engram_log::sync_parent_dir(&at) })
            .map_err(|e| format!("making the folder {}: {e}", at.display()))
            .and_then(|()| judge(&at))
            .map_err(|why| not_made(name, &why))?;
    }
    Ok(at)
}

/// What a client is told of the export `name` that could not be made, and the
/// log `why`.
pub(crate) fn not_made(name: &str, why: &str) -> String {
    engram_observe::log_error!("[engram-server] the export `{name}` was not made: {why}");
    format!("the export `{name}` could not be made: the server's log says why")
}

/// The same of one whose file at `path` was not created.
pub(crate) fn not_created(path: &Path, e: &std::io::Error) -> String {
    let name = name_of(path);
    if e.kind() == std::io::ErrorKind::AlreadyExists {
        return format!("this graph has an export `{name}` already, and none is written over: give another name");
    }
    not_made(&name, &format!("creating {}: {e}", path.display()))
}

/// The same of one that broke off as it was written: a full disk, say. The
/// system's own words name no path.
pub(crate) fn not_written(path: &Path, e: &dyn std::fmt::Display) -> String {
    engram_observe::log_error!("[engram-server] writing the export {}: {e}", path.display());
    format!("writing the export `{}`: {e}", name_of(path))
}

/// The name an export's file has, which its call gave.
pub(crate) fn name_of(path: &Path) -> String {
    path.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned())
}
