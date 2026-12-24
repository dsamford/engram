//! A range-index catch-up takes its delta under the property log's lock and
//! reads it after releasing the lock (`Graph::range_index_delta`,
//! `derived::LogDelta`). Every writer of every property records under that
//! one lock, so a catch-up that read a long backlog under it held them all:
//! one index probed rarely let the log grow to 150,000 entries, and its next
//! catch-up read them with every writer waiting.
//!
//! The test pauses a catch-up over a backlog of several sealed chunks at the
//! point where it has taken its delta and not yet read it
//! (`Graph::set_range_catch_up_hook_for_test`), and commits a write to the
//! indexed property from another thread meanwhile. The write must finish
//! while the catch-up is paused. Canary: with the hook fired inside the
//! lock's critical section instead, the write waits for the whole pause and
//! the test fails; it does not hang, because the pause ends on a timeout.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use engram_cypher::Value;
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Run `src` as one transaction and commit it.
fn txn(g: &Graph, src: &str, params: &[(&str, Value)]) -> Vec<Vec<Value>> {
    let q = engram_cypher::parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let params: BTreeMap<String, Value> = params.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    let open = g.open_txn();
    let (open, answered) = g.with_txn(open, || run_query(g, &q, params));
    let rows = answered.unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows;
    g.commit_owned(open).expect("commit");
    rows
}

/// How long the paused catch-up waits for the write. A commit takes
/// milliseconds; a write held behind the pause takes all of it.
const PAUSE: Duration = Duration::from_secs(20);

#[test]
fn a_write_commits_while_a_range_index_catch_up_reads_its_backlog() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    txn(&g, "UNWIND range(0, 999) AS i CREATE (:Person {id: i})", &[]);
    assert_eq!(g.range_index_len_for_test("id", Some("Person")), Some(1_000), "the index is built");

    // A backlog the index has not read: a thousand entries, several sealed
    // chunks of the property's log.
    txn(&g, "MATCH (n:Person) SET n.id = n.id + 1000", &[]);

    // The pause: the hook starts a writer of the same property and waits
    // for it to commit.
    let (committed, wait) = mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let in_time: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
    let writer_graph = Arc::clone(&g);
    let seen = Arc::clone(&in_time);
    g.set_range_catch_up_hook_for_test(Some(Arc::new(move |_: &Graph| {
        let g = Arc::clone(&writer_graph);
        let committed = committed.clone();
        std::thread::spawn(move || {
            txn(&g, "CREATE (:Person {id: -1})", &[]);
            let _ = committed.send(());
        });
        let waited = wait.lock().expect("the receiver").recv_timeout(PAUSE).is_ok();
        *seen.lock().expect("the verdict") = Some(waited);
    })));

    // The read that catches the index up, and so runs the hook.
    assert_eq!(g.range_index_len_for_test("id", Some("Person")), Some(1_000));
    assert_eq!(
        *in_time.lock().expect("the verdict"),
        Some(true),
        "the write did not commit while the catch-up was reading its delta: \
         it waited on the property log's lock (None: the hook never ran)"
    );

    // The catch-up read the whole backlog, and copied only the part of it
    // that was not sealed into a chunk yet. (One test in this file, so the
    // process-wide counters are this test's.)
    let read = engram_graph::counters::RANGE_CATCH_UP_LOG_ENTRIES_MAX.load(std::sync::atomic::Ordering::Relaxed);
    let copied =
        engram_graph::counters::RANGE_CATCH_UP_LOG_ENTRIES_COPIED_MAX.load(std::sync::atomic::Ordering::Relaxed);
    assert!(read >= 1_000, "the catch-up read {read} entries, not the backlog");
    assert!(copied * 4 < read, "the catch-up copied {copied} of the {read} entries it read under the lock");

    // The write is in the next catch-up, and the index is what a build holds.
    let (rows, built) = g
        .range_index_rows_and_a_build_for_test("id", Some("Person"))
        .expect("the index exists");
    assert_eq!(rows.len(), 1_001);
    assert_eq!(rows, built, "the caught-up index differs from a build");
}
