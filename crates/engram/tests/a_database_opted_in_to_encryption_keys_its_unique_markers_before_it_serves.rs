#![allow(clippy::disallowed_methods)]
//! A database whose directory is opted in to encryption at rest moves its
//! unique-constraint markers under keyed digests at its open, before any
//! session of its own reaches the graph (remediation plan M23).
//!
//! A marker row is keyed by a digest of the constrained value, and keys are
//! never sealed. Written in the clear, that digest is unkeyed — anyone holding
//! the files recomputes it for a guessed value — so the open that serves an
//! encrypted directory moves each graph's markers under a keyed digest, by
//! the same boot the server binary runs, before the graph serves a statement.
//! The database is closed again with no session run, the directory opened by
//! hand, with its keys, and its rows read: none is left under an unkeyed
//! digest. Opened once more, the constraint holds.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Database, Error, ErrorCode, Options, Security};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::config::SecurityConfig;
use engram_store::Store;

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

fn security_text(at_rest: bool) -> String {
    format!("[auth]\nmode = \"off\"\n\n[encryption]\nat_rest = {at_rest}\n")
}

const CONSTRAINT: &str = "person_national_id";

/// The default graph's unique-constraint marker rows: index rows tagged `U`,
/// each keyed by a digest of its constraint and its value.
fn markers(store: &Store) -> BTreeSet<Vec<u8>> {
    let rows = KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::INDEX_ENTRY,
        partition: Partition(0),
    };
    store.scan_bodies_prefix(&rows, b"U").into_iter().collect()
}

#[test]
fn a_database_opted_in_to_encryption_keys_its_unique_markers_before_it_serves() -> Result<(), Error> {
    let dir = TmpDir::new("keyed-markers");
    let opts = |at_rest: bool| Options::durable(&dir.0).security(Security::Toml(security_text(at_rest)));

    // Written in the clear.
    let db = Database::open(opts(false))?;
    {
        let mut s = db.session()?;
        s.run(&format!("CREATE CONSTRAINT {CONSTRAINT} FOR (p:Person) REQUIRE p.nid IS UNIQUE"), ())?;
        s.run("UNWIND range(1, 100) AS i CREATE (:Person {nid: 'SSN-' + toString(i)})", ())?;
    }
    db.close()?;
    let wal = dir.0.join("engram.wal");
    // The control: a directory written in the clear keys each marker by its
    // value's unkeyed digest.
    let unkeyed = markers(&Store::open_wal(&wal).expect("the plaintext log"));
    assert_eq!(unkeyed.len(), 100, "one marker per person");

    // Opted in, and closed again with no session run: what the open does
    // before it serves is all that has happened to the directory.
    Database::open(opts(true))?.close()?;

    // The directory as it now is, opened by hand with its keys.
    let sec = SecurityConfig::parse(&security_text(true)).expect("parses");
    let decided = engram_server::at_rest::prepare(&sec, &dir.0).expect("the keys");
    assert!(!decided.held_plaintext, "the opt-in was completed by the database's open");
    let store = Store::open_wal_with(&wal, decided.at_rest).expect("the sealed log");
    let now = markers(&store);
    assert_eq!(now.len(), 100, "one marker per person");
    let left = now.intersection(&unkeyed).count();
    assert_eq!(
        left, 0,
        "the database opened an encrypted directory, and closed it with no session run, keeping {left} \
         of its unique markers under their unkeyed digests: the move waited for a session"
    );
    drop(store);

    // And the constraint holds, after the move, for every value and a new one.
    let db = Database::open(opts(true))?;
    {
        let mut s = db.session()?;
        for nid in ["SSN-1", "SSN-7", "SSN-50", "SSN-100"] {
            let dup = s.run(&format!("CREATE (:Person {{nid: '{nid}'}})"), ()).expect_err("a duplicate");
            assert_eq!(dup.code(), ErrorCode::ConstraintViolation, "{nid}: {}", dup.message());
        }
        s.run("CREATE (:Person {nid: 'SSN-new'})", ())?;
        let dup = s.run("CREATE (:Person {nid: 'SSN-new'})", ()).expect_err("a duplicate");
        assert_eq!(dup.code(), ErrorCode::ConstraintViolation, "SSN-new: {}", dup.message());
    }
    db.close()?;
    Ok(())
}
