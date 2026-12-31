#![allow(clippy::disallowed_methods)]
//! WHAT A COMMIT THAT WALKS THE STORE LEAVES TO OTHERS (ledger L-2773): the
//! commit latch, which every tenant's commits take, while it reads; its pin of
//! the store's history once it is refused or stopped; and nothing untested of
//! what they commit meanwhile.
//!
//! The walk asks its guard before each of the tail's 64 parts whether it goes
//! on, and that is where another commits.

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{ChangeGuard, Store, StoreError, StoredValue, VALIDATE_FALLBACK_KEYS_MAX};

/// One test at a time: they read a counter of the process's.
static ONE: Mutex<()> = Mutex::new(());

const MATCHES: u8 = 9;
/// What a walk of one tenant's rows asks: once for each of the tail's parts.
const PARTS: usize = 64;

fn prefix(realm: u32) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn put(store: &Store, realm: u32, body: &str, value: u8) {
    store.put(&prefix(realm), body.as_bytes(), StoredValue::Plain(vec![value])).expect("put");
}

fn store(window: usize) -> Store {
    let store = Store::new();
    store.set_commit_window_capacity(window);
    store
}

fn past_the_window(store: &Store, window: usize) {
    (0..3 * window).for_each(|i| put(store, 2, &format!("far-{i}"), 2));
}

type Hook = Box<dyn Fn(&Store, usize) -> Result<(), StoreError> + Send + Sync>;

/// Examines the first tenant's rows and refuses for one that holds [`MATCHES`].
struct Asked {
    under: Vec<u8>,
    store: Store,
    asked: AtomicUsize,
    on: Hook,
}

impl ChangeGuard for Asked {
    fn conflicts(&self, store: &Store, key: &[u8], is_put: bool) -> bool {
        is_put && store.get(&prefix(1), &key[engram_key::PREFIX_LEN..]).is_some_and(|v| v[..] == [MATCHES])
    }

    fn examines(&self, key: &[u8], is_put: bool) -> bool {
        is_put && key.starts_with(&self.under)
    }

    fn examines_under(&self) -> &[u8] {
        &self.under
    }

    fn walks_on(&self) -> Result<(), StoreError> {
        (self.on)(&self.store, self.asked.fetch_add(1, Relaxed) + 1)
    }
}

/// A transaction that writes a row, `beside` after its snapshot, and its commit,
/// walked `ahead` or in it: how it ended, and how often the walks asked.
fn ran(store: &Store, ahead: bool, beside: impl Fn(&Store), on: Hook) -> (Result<(), StoreError>, usize) {
    let mut under = Vec::new();
    prefix(1).encode_into(&mut under);
    let guard = Arc::new(Asked { under, store: store.clone(), asked: AtomicUsize::new(0), on });
    let mut t = store.begin();
    t.set_change_guard(Arc::clone(&guard) as Arc<dyn ChangeGuard>);
    t.put(&prefix(1), b"mine", StoredValue::Plain(vec![1])).expect("its own write");
    beside(store);
    let walked = if ahead { t.walk_ahead().map_err(|(e, _)| e) } else { Ok(()) };
    let ended = walked.and_then(|()| t.commit().map(drop));
    (ended, guard.asked.load(Relaxed))
}

/// COMMITTED DURING THE WALK, WITH A WINDOW TOO SMALL FOR WHAT CAME WITH IT:
/// the window's round cannot see the row, and the second walk does. Put before
/// the last of the tail's parts, all but one row in 64 lies in one already read.
#[test]
fn what_the_first_walk_had_passed_the_second_finds() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    const WINDOW: usize = 10;
    let mut by_the_second = 0;
    for ahead in [true, false] {
        for at in 0..20 {
            for (value, stands) in [(MATCHES, false), (2, true)] {
                let (ended, asked) = ran(
                    &store(WINDOW),
                    ahead,
                    |s| past_the_window(s, WINDOW),
                    Box::new(move |s, n| {
                        if n == PARTS {
                            put(s, 1, &format!("late-{at}"), value);
                            past_the_window(s, WINDOW);
                        }
                        Ok(())
                    }),
                );
                assert_eq!(ended, if stands { Ok(()) } else { Err(StoreError::Conflict) }, "row {at}, made {value}, walked ahead: {ahead}");
                assert!(!stands || asked == 2 * PARTS, "the premise: two walks, and it asked {asked} times");
                by_the_second += usize::from(!stands && asked > PARTS);
            }
        }
    }
    assert!(by_the_second >= 30, "the premise: {by_the_second} rows of 40 were left to the second walk");
}

/// ANOTHER TENANT COMMITS WHILE IT WALKS, one commit in each of the walk's
/// parts, each of them ended before the walk goes on: from a thread of its own,
/// since the walk's is the one that would hold the latch.
#[test]
fn another_tenant_commits_in_every_part_of_the_walk() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    // Room for what the other commits, so there is one walk.
    const WINDOW: usize = 100;
    for ahead in [true, false] {
        let committed = Arc::new(AtomicUsize::new(0));
        let held_up = Arc::new(AtomicUsize::new(0));
        let (done, held) = (Arc::clone(&committed), Arc::clone(&held_up));
        let (ended, asked) = ran(
            &store(WINDOW),
            ahead,
            |s| past_the_window(s, WINDOW),
            Box::new(move |s, n| {
                if held.load(Relaxed) > 0 {
                    return Ok(());
                }
                let (tell, told) = mpsc::channel();
                let s = s.clone();
                std::thread::spawn(move || {
                    let mut t = s.begin();
                    t.put(&prefix(3), format!("near-{n}").as_bytes(), StoredValue::Plain(vec![1])).expect("put");
                    let _ = tell.send(t.commit().is_ok());
                });
                // Not a measurement: how long a test that has failed waits.
                match told.recv_timeout(Duration::from_secs(20)) {
                    Ok(true) => done.fetch_add(1, Relaxed),
                    _ => held.fetch_add(1, Relaxed),
                };
                Ok(())
            }),
        );
        assert_eq!(held_up.load(Relaxed), 0, "another tenant's commit waited for the walk");
        assert_eq!((ended, asked), (Ok(()), PARTS), "walked ahead: {ahead}");
        assert_eq!(committed.load(Relaxed), PARTS, "walked ahead: {ahead}");
    }
}

/// REFUSED OR STOPPED, IT PINS NOTHING: the oldest history the store keeps is
/// the clock's again, as it is after one that commits.
#[test]
fn one_that_ends_in_its_walk_pins_no_history() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    const WINDOW: usize = 10;
    for ahead in [true, false] {
        for want in [Ok(()), Err(StoreError::Conflict), Err(StoreError::Stopped)] {
            let store = store(WINDOW);
            let (value, stops) = (if want == Err(StoreError::Conflict) { MATCHES } else { 2 }, want == Err(StoreError::Stopped));
            let (ended, _) = ran(
                &store,
                ahead,
                |s| {
                    assert!(s.gc_watermark() <= s.now_ts());
                    put(s, 1, "beside", value);
                    past_the_window(s, WINDOW);
                    assert!(s.gc_watermark() < s.now_ts(), "the premise: an open transaction pins its snapshot");
                },
                Box::new(move |_, n| if stops && n == 20 { Err(StoreError::Stopped) } else { Ok(()) }),
            );
            assert_eq!(ended, want);
            assert_eq!(store.gc_watermark(), store.now_ts(), "its snapshot is pinned still: {want:?}, walked ahead: {ahead}");
        }
    }
}

/// THE LOOKS AT EACH KEY UNDER THE LATCH, which nothing bounds but what the
/// transaction read, are told by the most one hold made.
#[test]
fn the_most_keys_one_hold_looked_up_is_told() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let store = store(10);
    let mut t = store.begin();
    (0..5_000).for_each(|i| t.note_read(&prefix(1), format!("read-{i}").as_bytes()));
    t.put(&prefix(1), b"mine", StoredValue::Plain(vec![1])).expect("put");
    past_the_window(&store, 10);
    t.commit().expect("nothing it read was changed");
    assert_eq!(VALIDATE_FALLBACK_KEYS_MAX.load(Relaxed), 5_001);
}
