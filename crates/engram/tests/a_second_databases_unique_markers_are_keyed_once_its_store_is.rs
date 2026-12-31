#![allow(clippy::disallowed_methods)]
//! A directory opted in to encryption at rest moves the unique-constraint
//! markers of every database it holds under keyed digests, with nobody
//! opening one: a marker row's key is a digest of a value, never sealed, and
//! unkeyed anyone holding the files recomputes it for a value guessed.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Database, Error, ErrorCode, Options, Security};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::config::SecurityConfig;
use engram_server::databases::Databases;
use engram_store::Store;

#[path = "support/scratch.rs"]
mod scratch;

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-second-{tag}-{}-{}",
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

fn security_text(at_rest: bool) -> String {
    format!("[auth]\nmode = \"off\"\n\n[encryption]\nat_rest = {at_rest}\n")
}

/// The unique-constraint marker rows of the database `harbor` of the default
/// namespace: index rows tagged `U`.
fn markers(store: &Store) -> BTreeSet<Vec<u8>> {
    let list = Databases::default();
    list.read(store, None).expect("the list");
    let harbor = list.find(Realm(1), Namespace(1), "harbor").expect("listed").number;
    let rows = KeyPrefix {
        realm: Realm(1),
        namespace: harbor,
        kind: Kind::INDEX_ENTRY,
        partition: Partition(0),
    };
    store.scan_bodies_prefix(&rows, b"U").into_iter().collect()
}

#[test]
fn the_markers_of_a_database_nobody_opens_are_keyed() -> Result<(), Error> {
    let dir = TmpDir::new("markers");
    let opts = |at_rest: bool| Options::durable(&dir.0).security(Security::Toml(security_text(at_rest)));
    let db = Database::open(opts(false))?;
    {
        let mut s = db.session()?;
        s.run("CREATE DATABASE harbor", ())?;
        s.run("USE harbor CREATE CONSTRAINT person_national_id FOR (p:Person) REQUIRE p.nid IS UNIQUE", ())?;
        s.run("USE harbor UNWIND range(1, 100) AS i CREATE (:Person {nid: 'SSN-' + toString(i)})", ())?;
    }
    db.close()?;
    let wal = dir.0.join("engram.wal");
    let unkeyed = markers(&Store::open_wal(&wal).expect("the plaintext log"));
    assert_eq!(unkeyed.len(), 100, "the control: one marker per person");

    // Off the start's path, so an open is given time for it, and a close that
    // came first is made up for by the next open.
    let sec = SecurityConfig::parse(&security_text(true)).expect("parses");
    let mut left = usize::MAX;
    for _ in 0..20 {
        let db = Database::open(opts(true))?;
        std::thread::sleep(std::time::Duration::from_millis(500));
        db.close()?;
        let decided = engram_server::at_rest::prepare(&sec, &dir.0).expect("the keys");
        let store = Store::open_wal_with(&wal, decided.at_rest).expect("the sealed log");
        let now = markers(&store);
        assert_eq!(now.len(), 100, "one marker per person");
        left = now.intersection(&unkeyed).count();
        if left == 0 {
            break;
        }
    }
    assert_eq!(left, 0, "a second database keeps {left} of its unique markers under their unkeyed digests");

    let db = Database::open(opts(true))?;
    {
        let mut s = db.session()?;
        let dup = s.run("USE harbor CREATE (:Person {nid: 'SSN-7'})", ()).expect_err("a duplicate");
        assert_eq!(dup.code(), ErrorCode::ConstraintViolation, "{}", dup.message());
    }
    db.close()?;
    Ok(())
}
