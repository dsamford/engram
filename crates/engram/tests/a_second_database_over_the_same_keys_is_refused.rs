#![allow(clippy::disallowed_methods)]
//! A program that opens a second database over the keys another database
//! already holds is refused, as a second server is (remediation plan M19).
//!
//! The key table records how far each key's nonce streams have been handed
//! out. Two databases over one table — two data directories configured with
//! one keystore — would each keep their own copy of that record, hand out the
//! same streams, and seal two values under one key and one nonce. The data
//! directory's lock does not catch it: the directories differ, the keys do
//! not.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Database, Options, Security};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-keys-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the test directory");
        TmpDir(dir)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display()).replace('\\', "/")
}

#[test]
fn a_second_database_over_the_same_keys_is_refused() {
    let d = TmpDir::new("two");
    std::fs::create_dir_all(d.0.join("keys")).expect("keys dir");
    let text = format!(
        "[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\n\
         [audit]\ndir = {}\nbeacons = {}\n",
        lit(&d.0.join("keys/keystore")),
        lit(&d.0.join("keys/unlock")),
        lit(&d.0.join("audit-a")),
        lit(&d.0.join("audit-a/beacons")),
    );
    let first = Database::open(Options::durable(d.0.join("a")).security(Security::Toml(text.clone())))
        .expect("the first database opens");
    let second_text = text.replace("audit-a", "audit-b");
    let e = Database::open(Options::durable(d.0.join("b")).security(Security::Toml(second_text.clone())))
        .expect_err("a second database over the same key table was let in");
    assert!(
        e.to_string().contains("keystore.table"),
        "the refusal names the key table: {e}"
    );
    // A close gives the keys back as it gives the directory back: the handle
    // is still held, and nothing of the first database runs any more.
    first.close().expect("the first database closes");
    Database::open(Options::durable(d.0.join("b")).security(Security::Toml(second_text)))
        .expect("once the first is closed, the second opens")
        .close()
        .expect("the second closes");
    drop(first);
}
