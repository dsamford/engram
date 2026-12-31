//! MORE NODES COMMITTED BESIDE A TRANSACTION THAN THE COMMIT LATCH MAY TEST
//! ARE TESTED BEFORE IT, AND NONE BETWEEN IS MISSED (ledger L-2770).
//!
//! A commit holding predicates tests the rows committed since its snapshot,
//! 4,096 at most under the latch. Past that it tested none. It now lets go of
//! the latch, tests them there, and takes it again with only what was
//! committed meanwhile left; after four such rounds it is refused, retryable.
//!
//! The guard here is the hook: it is asked of each row in a round with no
//! latch held, so what it commits lands exactly between that round's look and
//! the latch.

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{
    ChangeGuard, PRECISION_REFUSED_AFTER_ROUNDS, PRECISION_TESTED_BEFORE_THE_LATCH, Store, StoreError, StoredValue,
};

/// One test at a time: they read the process's counters.
static ONE: Mutex<()> = Mutex::new(());

const ROWS: usize = 5_000;
/// The value the guard's predicate matches.
const MATCHES: u8 = 9;

fn prefix() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn put(store: &Store, body: &str, value: u8) {
    store.put(&prefix(), body.as_bytes(), StoredValue::Plain(vec![value])).expect("put");
}

type Hook = Box<dyn Fn(&Store, usize) + Send + Sync>;

/// Reads each row it is asked of and refuses for one that holds [`MATCHES`];
/// after its `n`-th look, counted from 1, `then` runs.
struct Asked {
    looks: AtomicUsize,
    holds: Mutex<Vec<usize>>,
    then: Hook,
}

impl ChangeGuard for Asked {
    fn conflicts(&self, store: &Store, key: &[u8], is_put: bool) -> bool {
        let body = key.get(engram_key::PREFIX_LEN..).unwrap_or_default();
        let matches = is_put && store.get(&prefix(), body).is_some_and(|v| v[..] == [MATCHES]);
        (self.then)(store, self.looks.fetch_add(1, Relaxed) + 1);
        matches
    }

    fn in_hold(&self, n: usize) {
        self.holds.lock().expect("the holds").push(n);
    }
}

struct Ran {
    committed: bool,
    looks: usize,
    holds: Vec<usize>,
}

/// A transaction with a write of its own and the guard; `beside` committed
/// after its snapshot; and its commit.
fn ran(store: &Store, beside: impl Fn(&Store), then: Hook) -> Ran {
    let guard = Arc::new(Asked {
        looks: AtomicUsize::new(0),
        holds: Mutex::default(),
        then,
    });
    let mut t = store.begin();
    t.set_change_guard(Arc::clone(&guard) as Arc<dyn ChangeGuard>);
    t.put(&prefix(), b"mine", StoredValue::Plain(vec![1])).expect("its own write");
    beside(store);
    let committed = match t.commit() {
        Ok(_) => true,
        Err(StoreError::Conflict) => false,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    };
    assert_eq!(store.get(&prefix(), b"mine").is_some(), committed, "its write stands exactly where it committed");
    let holds = guard.holds.lock().expect("the holds").clone();
    Ran {
        committed,
        looks: guard.looks.load(Relaxed),
        holds,
    }
}

fn rows(store: &Store) {
    for i in 0..ROWS {
        put(store, &format!("row-{i:05}"), 2);
    }
}

fn nothing() -> Hook {
    Box::new(|_, _| {})
}

/// What it matches refuses it, wherever among five thousand rows, and where
/// none does it commits, each row looked at once.
#[test]
fn a_delta_over_the_bound_is_tested() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for at in ["a", "row-02500x", "z"] {
        let made = ran(&Store::new(), |s| { rows(s); put(s, at, MATCHES) }, nothing());
        assert!(!made.committed, "a row it matches, at `{at}` among {ROWS}, went untested");
    }
    let before = PRECISION_TESTED_BEFORE_THE_LATCH.load(Relaxed);
    let made = ran(&Store::new(), rows, nothing());
    assert!(made.committed && made.looks == ROWS, "{} looks at {ROWS} rows", made.looks);
    assert_eq!(made.holds, [1, 2], "a round, and the hold after it");
    assert_eq!(PRECISION_TESTED_BEFORE_THE_LATCH.load(Relaxed), before + 1);
}

/// Under the bound the latch alone tests, once, and no round is made.
#[test]
fn a_delta_under_the_bound_makes_no_round() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let before = PRECISION_TESTED_BEFORE_THE_LATCH.load(Relaxed);
    let made = ran(&Store::new(), |s| (0..59).for_each(|i| put(s, &format!("row-{i}"), 2)), nothing());
    assert!(made.committed && made.looks == 59 && made.holds.is_empty(), "{} looks, holds {:?}", made.looks, made.holds);
    assert_eq!(PRECISION_TESTED_BEFORE_THE_LATCH.load(Relaxed), before);
}

/// A COMMIT BETWEEN THE ROUND'S LAST LOOK AND THE LATCH IS SEEN: a new row, or
/// one the round had already passed, changed since. One that does not match
/// refuses nothing, and is looked at once.
#[test]
fn what_is_committed_between_a_round_and_the_latch_is_tested() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for (body, value, committed) in [("new", MATCHES, false), ("row-00000", MATCHES, false), ("new", 2, true)] {
        let made = ran(
            &Store::new(),
            rows,
            Box::new(move |s, n| {
                if n == ROWS {
                    put(s, body, value);
                }
            }),
        );
        assert_eq!(made.committed, committed, "`{body}` made {value} after the round's last look went unseen");
        assert_eq!(made.looks, ROWS + 1, "`{body}`: the rows of the round were looked at again, or its own was not");
    }
}

/// A window that lost the snapshot during the round still holds what came
/// after the round, which is all that is left to test.
#[test]
fn a_window_that_ends_during_a_round_still_answers_for_what_came_after_it() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for (value, committed) in [(MATCHES, false), (2, true)] {
        let store = Store::new();
        store.set_commit_window_capacity(ROWS + 500);
        let made = ran(
            &store,
            rows,
            Box::new(move |s, n| {
                if n == ROWS {
                    (0..1_000).for_each(|i| put(s, &format!("late-{i}"), 2));
                    put(s, "last", value);
                }
            }),
        );
        assert_eq!(made.committed, committed, "a row made {value} after the round, past the window's end");
    }
}

/// As many as the bound during every round: after the fourth it is refused,
/// with the error a client retries, and not let through untested.
#[test]
fn a_commit_that_never_catches_up_is_refused() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let before = PRECISION_REFUSED_AFTER_ROUNDS.load(Relaxed);
    let next = AtomicUsize::new(ROWS);
    let made = ran(
        &Store::new(),
        rows,
        Box::new(move |s, n| {
            if n == next.load(Relaxed) {
                (0..4_097).for_each(|i| put(s, &format!("late-{n}-{i}"), 2));
                next.fetch_add(4_097, Relaxed);
            }
        }),
    );
    assert!(!made.committed, "it committed with {} rows it had not looked at", 4_097);
    assert_eq!(made.looks, ROWS + 3 * 4_097, "four rounds");
    assert_eq!(PRECISION_REFUSED_AFTER_ROUNDS.load(Relaxed), before + 1);
}
