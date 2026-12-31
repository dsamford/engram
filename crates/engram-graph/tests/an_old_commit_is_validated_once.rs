//! A TRANSACTION OLDER THAN THE COMMIT WINDOW TAKES THE COMMIT LATCH TO VALIDATE
//! ONCE (ledger L-2773), where its walk was made ahead and no more was committed
//! beside it than the window keeps. Each such hold looks at every key it read,
//! and every writer of every tenant waits for it.
//!
//! Told by the store's own counts, of which each validation moves one.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

use engram_cypher::parse_any;
use engram_graph::{Graph, run_stmt};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{COMMITS_THAT_WALKED, Store, StoredValue, VALIDATE_FALLBACK_KEYS, VALIDATE_FELL_BACK, VALIDATE_FROM_WINDOW};

fn run(g: &Graph, src: &str) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}"));
}

// One test in this file: it reads the process's counts.
#[test]
fn a_transaction_older_than_the_window_takes_the_latch_to_validate_once() {
    const WINDOW: usize = 100;
    let store = Store::new();
    store.set_commit_window_capacity(WINDOW);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX part_key FOR (n:Pane) ON (n.key)");
    run(&g, "UNWIND range(1, 500) AS k CREATE (:Pane {key: k, count: 0})");
    g.set_precision_locking(true);
    let (txn, ()) = g.with_txn(g.open_txn(), || {
        run(&g, "UNWIND range(1, 500) AS k MATCH (n:Pane {key: k}) CREATE (:Kept {key: n.key})");
        run(&g, "MERGE (:Pane {key: 1000})");
    });
    let other = |s: &Store, i: u32| {
        let far = KeyPrefix {
            realm: Realm(2),
            namespace: Namespace(1),
            kind: Kind::KV,
            partition: Partition(0),
        };
        s.put(&far, &i.to_be_bytes(), StoredValue::Plain(vec![1])).expect("put");
    };
    (0..3 * WINDOW as u32).for_each(|i| other(&store, i));
    // And a row in every eighth part of the walk: eight, less than the window
    // keeps.
    let parts = Arc::new(AtomicU32::new(0));
    let (s, n) = (store.clone(), Arc::clone(&parts));
    store.set_span_window_hook(Some(Arc::new(move || {
        let part = n.fetch_add(1, Relaxed);
        if part.is_multiple_of(8) {
            other(&s, 1_000 + part);
        }
    })));
    let counts = || {
        [&VALIDATE_FELL_BACK, &VALIDATE_FROM_WINDOW, &COMMITS_THAT_WALKED, &VALIDATE_FALLBACK_KEYS].map(|c| c.load(Relaxed))
    };
    let before = counts();
    let ended = g.commit_owned(txn);
    let after = counts();
    store.set_span_window_hook(None);
    assert!(ended.is_ok(), "{ended:?}");
    let [fell_back, from_window, walked, keys] = [0, 1, 2, 3].map(|i| after[i] - before[i]);
    assert_eq!(walked, 1, "the premise: the window did not reach it");
    assert!(parts.load(Relaxed) >= 64, "the premise: others committed as it walked");
    assert_eq!(fell_back + from_window, 1, "holds of the commit latch to validate one commit, {keys} keys looked at in all");
    assert!(keys >= 1_000, "the premise: it read 500 nodes and wrote as many, and {keys} keys were looked at");
}
