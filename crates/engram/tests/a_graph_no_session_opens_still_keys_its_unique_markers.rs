#![allow(clippy::disallowed_methods)]
//! A graph no session opens after its directory is encrypted still moves its
//! unique-constraint markers under keyed digests (remediation plan M23).
//!
//! The move ran where a graph is opened, and the open only opened the
//! default graph: a tenant's other graph that nobody reached after the
//! switch kept every marker under the unkeyed digest anyone holding the files
//! recomputes from a guessed value, for as long as nobody reached it. So the
//! start of an encrypted directory reaches every declared graph that may
//! still have markers to move, off its own path. Here the second graph of a
//! realm is written in the clear, the directory opened encrypted and left
//! alone — no session at all — until the move is logged, and its rows read
//! by hand with the keys.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram::{Database, Error, ErrorCode, LogSink, Options, Security};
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
        // An earlier run's leftovers that could not be removed — a run the
        // host gave this process id, its files held open by a scanner — are
        // named here, not met as an open's refusal.
        for p in std::iter::once(dir.clone()).chain(scratch::BESIDE.iter().map(|s| scratch::beside(&dir, s))) {
            assert!(!p.exists(), "an earlier run's {} could not be removed", p.display());
        }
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

/// Realm 1 serves its default namespace and a second one.
fn security_text(at_rest: bool) -> String {
    format!("[auth]\nmode = \"off\"\n\n[encryption]\nat_rest = {at_rest}\n\n[[namespace]]\nrealm = 1\nnamespace = 2\n")
}

/// The second graph's unique-constraint marker rows.
fn markers(store: &Store) -> BTreeSet<Vec<u8>> {
    let rows = KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(2),
        kind: Kind::INDEX_ENTRY,
        partition: Partition(0),
    };
    store.scan_bodies_prefix(&rows, b"U").into_iter().collect()
}

/// Every line the database logs.
#[derive(Default)]
struct Lines(Mutex<Vec<String>>);

impl LogSink for Lines {
    fn log(&self, _: engram::LogLevel, line: &str) {
        self.0.lock().expect("lines").push(line.to_string());
    }
}

/// How long the start may take to reach the second graph. In a debug build
/// it takes milliseconds; a start that never reaches it never logs the move.
const PATIENCE: Duration = Duration::from_secs(20);

/// Each step's failure names the step, in the panic's own line. The test
/// failed once in 0.08 s inside a full run, with only `FAILED` kept of its
/// output (ledger L-1552): its first open refused, as an open is refused
/// beside the beacons file an earlier run under the same process id left
/// (L-963) — "the latest beacon ... does not authenticate under the audit
/// key" — which its directory's clear then left in place and
/// [`TmpDir::new`] now removes, or names.
fn step<T>(what: &str, r: Result<T, Error>) -> T {
    r.unwrap_or_else(|e| panic!("{what}: {e:?}"))
}

#[test]
fn a_graph_no_session_opens_still_keys_its_unique_markers() {
    let dir = TmpDir::new("unopened-markers");
    let opts = |at_rest: bool| Options::durable(&dir.0).security(Security::Toml(security_text(at_rest)));

    // Written in the clear, in the realm's second graph.
    let db = step("the open in the clear", Database::open(opts(false)));
    {
        let mut s = step("a session on the second graph", db.session_on(1, 2));
        step(
            "the constraint",
            s.run("CREATE CONSTRAINT person_national_id FOR (p:Person) REQUIRE p.nid IS UNIQUE", ()),
        );
        step(
            "the people",
            s.run("UNWIND range(1, 100) AS i CREATE (:Person {nid: 'SSN-' + toString(i)})", ()),
        );
    }
    step("the close in the clear", db.close());
    let wal = dir.0.join("engram.wal");
    let unkeyed = markers(&Store::open_wal(&wal).expect("the plaintext log"));
    assert_eq!(unkeyed.len(), 100, "the control: one marker per person, under its unkeyed digest");

    // Opted in, and left alone: no session reaches the second graph, nor
    // any other.
    let lines = Arc::new(Lines::default());
    let db = step("the encrypted open", Database::open(opts(true).log_sink(Arc::clone(&lines) as Arc<dyn LogSink>)));
    let until = Instant::now() + PATIENCE;
    let moved = |lines: &Lines| {
        lines.0.lock().expect("lines").iter().any(|l| l.contains("graph 1/2: moved 100 unique-constraint marker(s)"))
    };
    while !moved(&lines) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    step("the encrypted close", db.close());

    let sec = SecurityConfig::parse(&security_text(true)).expect("parses");
    let decided = engram_server::at_rest::prepare(&sec, &dir.0).expect("the keys");
    let store = Store::open_wal_with(&wal, decided.at_rest).expect("the sealed log");
    let now = markers(&store);
    let left = now.intersection(&unkeyed).count();
    assert_eq!(
        left, 0,
        "an encrypted directory's graph that no session opened kept {left} of its unique markers under their \
         unkeyed digests"
    );
    assert_eq!(now.len(), 100, "one marker per person");
    drop(store);

    // And its constraint holds, under the keyed form.
    let db = step("the encrypted reopen", Database::open(opts(true)));
    {
        let mut s = step("a session on the second graph, reopened", db.session_on(1, 2));
        let dup = s.run("CREATE (:Person {nid: 'SSN-42'})", ()).expect_err("a duplicate");
        assert_eq!(dup.code(), ErrorCode::ConstraintViolation, "{}", dup.message());
    }
    step("the last close", db.close());
}
