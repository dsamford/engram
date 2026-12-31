//! The predicate pass's bound counts the rows the guard reads, and each pass
//! skipped is exported (ledger L-2451).
//!
//! At a commit holding a predicate guard, the store tests each key committed
//! after the snapshot against the guard, under the commit latch up to
//! `PRECISION_MAX_DELTA` (4,096) of them, and before it where there are more
//! (ledger L-2770). Past the bound it skipped the pass, and it counted every key of the delta,
//! so a commit whose guard would read none of thousands of keys was skipped as
//! if it read them all, and the skip was a trace counter a server never shows.
//! The bound now counts the keys the guard examines (`ChangeGuard::examines`),
//! and the passes run, those made before the latch, those that walked the
//! store for want of a window (ledger L-2773) with the keys they looked at,
//! and the most rows one pass had to read are process-wide atomics the server
//! exports.
//!
//! One test, so no other in this binary moves the atomics between its reads.

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{
    COMMITS_THAT_WALKED, ChangeGuard, PRECISION_DELTA_MAX, PRECISION_PASSES, PRECISION_TESTED_BEFORE_THE_LATCH,
    RECORDS_WALKED_BY_COMMITS, Store, StoreError, StoredValue,
};

fn prefix() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

/// Reads a put whose body starts `row`; aborts on the one whose body is
/// `row-phantom`.
struct Rows;

fn body(key: &[u8]) -> &[u8] {
    key.get(engram_key::PREFIX_LEN..).unwrap_or_default()
}

impl ChangeGuard for Rows {
    fn conflicts(&self, _: &Store, key: &[u8], is_put: bool) -> bool {
        is_put && body(key) == b"row-phantom"
    }

    fn examines(&self, key: &[u8], is_put: bool) -> bool {
        is_put && body(key).starts_with(b"row")
    }
}

/// A transaction holding the guard, with a write of its own, so its commit
/// validates.
fn guarded(store: &Store, n: u64) -> engram_store::Transaction {
    let mut t = store.begin();
    t.set_change_guard(Arc::new(Rows));
    t.put(&prefix(), format!("mine-{n}").as_bytes(), StoredValue::Plain(vec![1])).expect("its own write");
    t
}

fn put(store: &Store, body: &str) {
    store.put(&prefix(), body.as_bytes(), StoredValue::Plain(vec![2])).expect("put");
}

/// The atomics, read together.
fn now() -> [u64; 5] {
    [
        PRECISION_PASSES.load(Relaxed),
        PRECISION_TESTED_BEFORE_THE_LATCH.load(Relaxed),
        COMMITS_THAT_WALKED.load(Relaxed),
        RECORDS_WALKED_BY_COMMITS.load(Relaxed),
        PRECISION_DELTA_MAX.load(Relaxed),
    ]
}

/// The first four atomics' movement from `before` (the gauge is read alone).
fn moved(before: [u64; 5]) -> [u64; 4] {
    let after = now();
    [after[0] - before[0], after[1] - before[1], after[2] - before[2], after[3] - before[3]]
}

#[test]
fn the_precision_pass_counts_the_rows_its_guard_reads() {
    // Five thousand keys the guard answers from the key alone, and a phantom
    // it reads: the pass reads one row, under the cap, and refuses. Counting
    // the delta's every key skipped it, and the phantom committed beside.
    let store = Store::new();
    let t = guarded(&store, 1);
    for i in 0..5_000 {
        put(&store, &format!("other-{i}"));
    }
    put(&store, "row-phantom");
    let before = now();
    let r = t.commit();
    assert!(matches!(r, Err(StoreError::Conflict)), "the phantom among keys the guard does not read committed: {r:?}");
    assert_eq!(moved(before), [0, 0, 0, 0], "a refused commit is neither a pass that found nothing nor a skip");
    assert!(PRECISION_DELTA_MAX.load(Relaxed) >= 1);

    // The same keys and none the guard aborts on: a pass, counted.
    let store = Store::new();
    let t = guarded(&store, 2);
    for i in 0..5_000 {
        put(&store, &format!("other-{i}"));
    }
    put(&store, "row-0");
    let before = now();
    let r = t.commit();
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(moved(before), [1, 0, 0, 0], "the pass that ran and found nothing");

    // Past the bound in rows the guard reads: tested before the latch, and
    // refused for the phantom among them, which sorts after the first 4,096.
    let store = Store::new();
    let t = guarded(&store, 3);
    put(&store, "row-phantom");
    for i in 0..4_100 {
        put(&store, &format!("row-a{i:05}"));
    }
    let before = now();
    let r = t.commit();
    assert!(matches!(r, Err(StoreError::Conflict)), "a pass past the bound was skipped: {r:?}");
    assert_eq!(moved(before), [0, 1, 0, 0], "the pass before the latch");
    assert!(PRECISION_DELTA_MAX.load(Relaxed) >= 4_101, "the gauge: {}", PRECISION_DELTA_MAX.load(Relaxed));

    // No window to read the delta from: the store is walked for it, and
    // counted apart, with the one key there is.
    let store = Store::new();
    store.set_commit_window_validation(false);
    let t = guarded(&store, 4);
    put(&store, "row-phantom");
    let before = now();
    let r = t.commit();
    assert!(matches!(r, Err(StoreError::Conflict)), "with no window the pass was skipped: {r:?}");
    assert_eq!(moved(before), [0, 0, 1, 1], "the walk for want of a window");

    // A guard that cannot tell has every key counted, as before.
    struct Blind;
    impl ChangeGuard for Blind {
        fn conflicts(&self, _: &Store, key: &[u8], is_put: bool) -> bool {
            is_put && body(key) == b"row-phantom"
        }
    }
    let store = Store::new();
    let mut t = store.begin();
    t.set_change_guard(Arc::new(Blind));
    t.put(&prefix(), b"mine-5", StoredValue::Plain(vec![1])).expect("its own write");
    for i in 0..5_000 {
        put(&store, &format!("other-{i}"));
    }
    put(&store, "row-phantom");
    let before = now();
    let r = t.commit();
    assert!(matches!(r, Err(StoreError::Conflict)), "a guard that cannot tell went untested past the bound: {r:?}");
    assert_eq!(moved(before), [0, 1, 0, 0], "tested before the latch, every key counted");
}
