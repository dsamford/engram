//! WHAT A TRANSACTION OLDER THAN THE COMMIT WINDOW READ IS COMPARED WITH THE
//! NEWEST VERSION OF IT WITHIN THE LATCH'S ONE BUDGET (ledger L-2774).
//!
//! Every writer of the store waits while a commit is validated. A comparison
//! reads two versions, and where a disk has to give them, a few thousand would
//! hold everyone for seconds. So most are made before the latch, and those left
//! for it share the time the reads of deleted rows have: once it is spent no
//! further version is read, and the commit is refused, retryable.
//!
//! The clock is the test's: each of its readings is a step after the last.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{ChangeGuard, LatchClock, READS_REFUSED_PAST_THE_LATCH_BUDGET, ReadDemand, Store, StoreError, StoredValue, Transaction};

/// One test at a time: they read a counter of the process's.
static ONE: Mutex<()> = Mutex::new(());

const WINDOW: usize = 10;
const BUDGET: u64 = LatchClock::BUDGET_NS;
/// What a row holds whose labels, all the reader read of it, were changed.
const RELABELLED: u8 = 9;

fn prefix(namespace: u32) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(namespace),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn put(store: &Store, body: &str, value: u8) {
    store.put(&prefix(1), body.as_bytes(), StoredValue::Plain(vec![value])).expect("put");
}

fn past_the_window(store: &Store) {
    for i in 0..3 * WINDOW {
        store.put(&prefix(2), format!("far-{i}").as_bytes(), StoredValue::Plain(vec![2])).expect("put");
    }
}

/// Examines no row, and says what changed of one read: its labels where it
/// holds [`RELABELLED`], else nothing the reader read. Counts what it was asked
/// by the commit's holds: under the latch, or before it at an odd one.
#[derive(Default)]
struct Compares {
    hold: AtomicUsize,
    asked: Mutex<Vec<usize>>,
}

impl Compares {
    fn asked_in(&self, hold: usize) -> usize {
        self.asked.lock().expect("asked").iter().filter(|h| **h == hold).count()
    }

    fn asked(&self) -> usize {
        self.asked.lock().expect("asked").len()
    }
}

impl ChangeGuard for Compares {
    fn conflicts(&self, _: &Store, _: &[u8], _: bool) -> bool {
        false
    }

    fn examines(&self, _: &[u8], _: bool) -> bool {
        false
    }

    fn changed_since(&self, store: &Store, key: &[u8], _: u64) -> ReadDemand {
        self.asked.lock().expect("asked").push(self.hold.load(Relaxed));
        let now = store.get(&prefix(1), &key[engram_key::PREFIX_LEN..]);
        if now.is_some_and(|v| v[..] == [RELABELLED]) { ReadDemand::LABELS } else { ReadDemand::EXISTS }
    }

    fn in_hold(&self, n: usize) {
        self.hold.store(n, Relaxed);
    }
}

/// A store whose clock steps by `step` a reading, `rows` rows, and a
/// transaction that read the labels of each and writes a row of its own; every
/// row changed since, in what it did not read, and the window past it.
fn reader(rows: usize, step: Option<u64>) -> (Store, Transaction, Arc<Compares>) {
    let store = Store::new();
    store.set_commit_window_capacity(WINDOW);
    if let Some(step) = step {
        let read = AtomicU64::new(0);
        let clock = LatchClock::new(move || read.fetch_add(1, Relaxed) * step);
        store.set_latch_clock(clock).expect("the store's first clock");
    }
    (0..rows).for_each(|i| put(&store, &format!("read-{i:04}"), 1));
    let guard = Arc::new(Compares::default());
    let mut t = store.begin();
    t.set_change_guard(Arc::clone(&guard) as Arc<dyn ChangeGuard>);
    let at = t.snapshot_ts();
    for i in 0..rows {
        t.note_read_at(&prefix(1), format!("read-{i:04}").as_bytes(), at, ReadDemand::LABELS);
    }
    t.put(&prefix(1), b"mine", StoredValue::Plain(vec![1])).expect("its own write");
    (0..rows).for_each(|i| put(&store, &format!("read-{i:04}"), 2));
    past_the_window(&store);
    (store, t, guard)
}

/// PAST THE BUDGET NO FURTHER VERSION IS READ, by the clock and, with none, by
/// the count of point reads behind it, two a comparison. Under both the commit
/// stands. Each case under the latch alone: nothing was compared ahead.
#[test]
fn past_the_budget_no_further_version_is_read() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for (rows, step, compared, stands) in [
        (12, Some(BUDGET), 1, false),
        (12, Some(BUDGET / 4), 4, false),
        (12, Some(BUDGET / 100), 12, true),
        (12, None, 12, true),
        (776, None, 776, true),
        (900, None, 776, false),
    ] {
        let said = format!("{rows} rows, a step of {step:?}");
        let (store, t, guard) = reader(rows, step);
        let before = READS_REFUSED_PAST_THE_LATCH_BUDGET.load(Relaxed);
        let ended = t.commit().map(drop);
        assert_eq!(guard.asked_in(0), compared, "{said}: versions compared in the first hold of the latch");
        assert_eq!(ended, if stands { Ok(()) } else { Err(StoreError::Conflict) }, "{said}");
        assert_eq!(READS_REFUSED_PAST_THE_LATCH_BUDGET.load(Relaxed) - before, u64::from(!stands), "{said}");
        assert_eq!(store.get(&prefix(1), b"mine").is_some(), stands, "{said}: its write");
    }
}

/// ONE BUDGET FOR BOTH. Three comparisons take three quarters of it, and the
/// reads of 32 deleted rows, the clock read at the first and the seventeenth, a
/// quarter. Either stands by itself.
#[test]
fn the_comparisons_and_the_deletes_share_one_budget() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for (rows, deleted, stands) in [(3, 0, true), (0, 32, true), (3, 32, false)] {
        let (store, mut t, guard) = reader(rows, Some(BUDGET / 4));
        t.note_read_range(&prefix(1), b"pair:");
        for i in 0..deleted {
            let body = format!("pair:{i:02}");
            put(&store, &body, 1);
            store.delete(&prefix(1), body.as_bytes());
        }
        let ended = t.commit().map(drop);
        let want = if stands { Ok(()) } else { Err(StoreError::Conflict) };
        assert_eq!(ended, want, "a comparison and deletes together: {rows} and {deleted}");
        assert_eq!(guard.asked_in(0), rows);
    }
}

/// COMPARED BEFORE THE LATCH, however long it takes; under it only what moved
/// again. A row changed again in what was read refuses it there.
#[test]
fn what_was_compared_ahead_speaks_for_that_version_alone() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for (again, value, stands) in [(0, 2, true), (1, RELABELLED, false), (3, 2, true)] {
        let (store, mut t, guard) = reader(900, Some(BUDGET / 4));
        t.walk_ahead().expect("nothing it read was changed");
        assert_eq!(guard.asked(), 900, "every row moved, and each was compared once");
        (0..again).for_each(|i| put(&store, &format!("read-{i:04}"), value));
        let ended = t.commit().map(drop);
        let want = if stands { Ok(()) } else { Err(StoreError::Conflict) };
        assert_eq!(ended, want, "{again} rows changed again in what was read, or not: made {value}");
        assert_eq!(guard.asked(), 900 + again, "compared under the latch: what had moved since, and nothing else");
    }
}

/// What refuses under the latch refuses before it: a change of what was read,
/// and a delete.
#[test]
fn a_read_that_is_stale_refuses_before_the_latch() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for deleted in [false, true] {
        let (store, mut t, guard) = reader(20, None);
        if deleted {
            store.delete(&prefix(1), b"read-0007");
        } else {
            put(&store, "read-0007", RELABELLED);
        }
        past_the_window(&store);
        let (e, info) = t.walk_ahead().expect_err("a stale read stood");
        assert_eq!(e, StoreError::Conflict);
        let info = info.expect("what conflicted");
        assert!(info.conflicting[0].ends_with(b"read-0007"));
        assert!(info.moved_at > info.read_at, "{:?} and {:?}", info.read_at, info.moved_at);
        assert_eq!(guard.asked(), if deleted { 7 } else { 8 });
    }
}

/// WHAT IT COMPARED AHEAD IS COUNTED in what the transaction holds, a key and its
/// line for each read that had moved, once; a read nothing moved costs nothing.
#[test]
fn what_is_compared_ahead_is_counted_as_held() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let (store, mut t, _) = reader(200, None);
    let before = t.held_bytes();
    let key = engram_key::PREFIX_LEN as u64 + "read-0000".len() as u64;
    t.walk_ahead().expect("nothing it read was changed");
    let after = t.held_bytes();
    assert!(after >= before + 200 * key, "200 comparisons held in {} bytes", after - before);
    // Fifty of them moved again, and compared again, in the places they have.
    (0..50).for_each(|i| put(&store, &format!("read-{i:04}"), 3));
    past_the_window(&store);
    t.walk_ahead().expect("nothing it read was changed");
    assert_eq!(t.held_bytes(), after, "a read compared twice was counted twice");
}
