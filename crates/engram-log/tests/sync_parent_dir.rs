//! `sync_parent_dir` makes a rename durable by syncing the directory that
//! holds the file. A bare file name — `engram.toml`, the way `--config` is
//! often given — has the empty path for its parent, which names the working
//! directory but opens nothing on Unix: synced as it stood, a server started
//! that way wrote its bootstrap token and then reported the write as failed.

use std::path::Path;

#[test]
fn a_bare_file_name_syncs_the_working_directory() {
    // Cargo runs a test from its package's root, which holds its manifest.
    engram_log::sync_parent_dir(Path::new("Cargo.toml"))
        .expect("a bare file name's directory is the working directory, and it is synced");
    engram_log::sync_parent_dir(Path::new("tests/sync_parent_dir.rs"))
        .expect("a relative path's directory is synced");
}
