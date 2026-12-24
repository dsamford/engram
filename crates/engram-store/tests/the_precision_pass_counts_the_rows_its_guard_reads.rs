//! The predicate pass's bound counts the rows the guard reads, and each pass
//! skipped is exported (ledger L-2451).
//!
//! At a commit holding a predicate guard, the store tests each key committed
//! after the snapshot against the guard, under the commit latch, and skips the
//! pass past `PRECISION_MAX_DELTA` (4,096). It counted every key of the delta,
//! so a commit whose guard would read none of thousands of keys was skipped as
//! if it read them all, and the skip was a trace counter a server never shows.
//! The bound now counts the keys the guard examines (`ChangeGuard::examines`),
//! and the passes run, the passes skipped, the predicates they left untested
//! and the most rows one pass had to read are process-wide atomics the server
//! exports.
//!
//! One test, so no other in this binary moves the atomics between its reads.

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{
    ChangeGuard, PRECISION_DELTA_MAX, PRECISION_PASSES, PRECISION_SKIPPED_NO_WINDOW, PRECISION_SKIPPED_OVER_THE_CAP,
    PRECISION_SKIPPED_PREDICATES, Store, StoreError, StoredValue,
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
/// `row-phantom`. Holds seven predicates.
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

    fn held(&self) -> u64 {
        7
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
        PRECISION_SKIPPED_OVER_THE_CAP.load(Relaxed),
        PRECISION_SKIPPED_NO_WINDOW.load(Relaxed),
        PRECISION_SKIPPED_PREDICATES.load(Relaxed),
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

    // Past the cap in rows the guard reads: skipped, not truncated, with the
    // phantom among them, and counted with the seven predicates it left
    // untested. The rows sort after the phantom, so a pass cut to its first
    // 4,096 would have met it.
    let store = Store::new();
    let t = guarded(&store, 3);
    put(&store, "row-phantom");
    for i in 0..4_100 {
        put(&store, &format!("row-x{i:05}"));
    }
    let before = now();
    let r = t.commit();
    assert!(r.is_ok(), "a pass past the cap was not skipped: {r:?}");
    assert_eq!(moved(before), [0, 1, 0, 7], "the skip and the predicates it left untested");
    assert!(PRECISION_DELTA_MAX.load(Relaxed) >= 4_101, "the gauge: {}", PRECISION_DELTA_MAX.load(Relaxed));

    // No window to read the delta from: skipped, and counted apart.
    let store = Store::new();
    store.set_commit_window_validation(false);
    let t = guarded(&store, 4);
    put(&store, "row-phantom");
    let before = now();
    let r = t.commit();
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(moved(before), [0, 0, 1, 7], "the skip for want of a window");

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
    assert!(r.is_ok(), "a guard that cannot tell was not skipped past the cap: {r:?}");
    assert_eq!(moved(before), [0, 1, 0, 0], "skipped, holding no predicate it can count");
}
