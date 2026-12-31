//! A TRANSACTION OLDER THAN THE COMMIT WINDOW IS TESTED AGAINST THE STORE
//! ITSELF (ledger L-2773), wherever what was changed since has gone.
//!
//! The window keeps the store's last committed keys. A commit whose snapshot
//! it no longer reached validated what it had read and left its predicates
//! untested. It now walks what its guard examines, the tail and then the
//! segments, with no latch held, and takes the latch with only what was
//! committed meanwhile left to test.
//!
//! A window of ten keys stands in for the store's. The guard, and the hook a
//! walk runs between two of its parts, are where another writer commits.

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{
    COMMITS_THAT_WALKED, ChangeGuard, PRECISION_REFUSED_AFTER_ROUNDS, RECORDS_WALKED_BY_COMMITS, ReadDemand, Store,
    StoreError, StoredValue,
};

/// One test at a time: they read the process's counters.
static ONE: Mutex<()> = Mutex::new(());

const WINDOW: usize = 10;
/// More than a walk looks at before it asks whether it goes on, in each of
/// two parts of the tail at least.
const ROWS: usize = 3_000;
const MATCHES: u8 = 9;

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

/// Another namespace's rows, past the window: nothing the guard examines.
fn past_the_window(store: &Store) {
    for i in 0..3 * WINDOW {
        store.put(&prefix(2), format!("far-{i}").as_bytes(), StoredValue::Plain(vec![2])).expect("put");
    }
}

fn store() -> Store {
    let store = Store::new();
    store.set_commit_window_capacity(WINDOW);
    store
}

type Hook = Box<dyn Fn(&Store, usize) -> Result<(), StoreError> + Send + Sync>;

/// Examines namespace 1's rows and refuses for one that holds [`MATCHES`];
/// `asked` runs as a walk asks for the nth time, from 1, whether it goes on.
struct Asked {
    under: Vec<u8>,
    store: Store,
    looks: AtomicUsize,
    goes_on: AtomicUsize,
    holds: Mutex<Vec<usize>>,
    asked: Hook,
}

impl ChangeGuard for Asked {
    fn conflicts(&self, store: &Store, key: &[u8], is_put: bool) -> bool {
        self.looks.fetch_add(1, Relaxed);
        is_put && store.get(&prefix(1), &key[engram_key::PREFIX_LEN..]).is_some_and(|v| v[..] == [MATCHES])
    }

    fn examines(&self, key: &[u8], is_put: bool) -> bool {
        is_put && key.starts_with(&self.under)
    }

    fn examines_under(&self) -> &[u8] {
        &self.under
    }

    fn walks_on(&self) -> Result<(), StoreError> {
        (self.asked)(&self.store, self.goes_on.fetch_add(1, Relaxed) + 1)
    }

    fn in_hold(&self, n: usize) {
        self.holds.lock().expect("the holds").push(n);
    }
}

struct Ran {
    ended: Result<(), StoreError>,
    looks: usize,
    holds: Vec<usize>,
}

/// A transaction with a write of its own and the guard; `beside` after its
/// snapshot; and its commit, `ahead` with the walk a layer above asks for.
fn ran(store: &Store, ahead: bool, beside: impl Fn(&Store), asked: Hook) -> Ran {
    let mut under = Vec::new();
    prefix(1).encode_into(&mut under);
    let guard = Arc::new(Asked {
        under,
        store: store.clone(),
        looks: AtomicUsize::new(0),
        goes_on: AtomicUsize::new(0),
        holds: Mutex::default(),
        asked,
    });
    let mut t = store.begin();
    t.set_change_guard(Arc::clone(&guard) as Arc<dyn ChangeGuard>);
    t.put(&prefix(1), b"mine", StoredValue::Plain(vec![1])).expect("its own write");
    beside(store);
    let walked = if ahead { t.walk_ahead().map_err(|(e, _)| e) } else { Ok(()) };
    let ended = walked.and_then(|()| t.commit().map(drop));
    assert_eq!(store.get(&prefix(1), b"mine").is_some(), ended.is_ok(), "its write stands exactly where it committed");
    let holds = guard.holds.lock().expect("the holds").clone();
    Ran {
        ended,
        looks: guard.looks.load(Relaxed),
        holds,
    }
}

fn on() -> Hook {
    Box::new(|_, _| Ok(()))
}

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(name: &str) -> TmpDir {
        let dir = std::env::temp_dir().join(format!("engram-l2773-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a directory");
        TmpDir(dir)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// WHEREVER THE ROW HAS GONE: in the tail, sealed, compacted, and in a file.
/// Another row in its place refuses nothing.
#[test]
fn what_it_matches_refuses_it_wherever_the_row_has_gone() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for ahead in [true, false] {
        for place in ["the tail", "a segment", "a compacted segment", "a file", "a compacted file"] {
            for (value, stands) in [(MATCHES, false), (2, true)] {
                let dir = TmpDir::new("where");
                let store = store();
                put(&store, "before", 2);
                let made = ran(
                    &store,
                    ahead,
                    |s| {
                        put(s, "beside", value);
                        past_the_window(s);
                        if place != "the tail" {
                            s.seal();
                        }
                        if place == "a compacted segment" {
                            s.compact_all();
                        }
                        if place.ends_with("file") {
                            let cache = s.into_paged(&dir.0, 1 << 20).expect("a file");
                            if place == "a compacted file" {
                                s.compact_paged_to_dir(&dir.0, &cache).expect("compacted");
                            }
                        }
                    },
                    on(),
                );
                let want = if stands { Ok(()) } else { Err(StoreError::Conflict) };
                assert_eq!(made.ended, want, "a row made {value} meanwhile, now in {place} (walked ahead: {ahead})");
                assert!(made.looks > 0, "{place}: nothing was asked of the guard");
            }
        }
    }
}

/// A SEAL BETWEEN TWO PARTS OF THE TAIL'S WALK hides nothing: the rows the
/// walk had yet to reach are in the segment, and the set it reads is loaded
/// after the last part.
#[test]
fn a_seal_in_the_middle_of_the_walk_hides_nothing() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let sealed = Arc::new(AtomicUsize::new(0));
    // On whatever shard, before the seal or after it.
    for at in 0..40 {
        let store = store();
        let n = Arc::clone(&sealed);
        let made = ran(
            &store,
            true,
            |s| {
                past_the_window(s);
                put(s, &format!("beside-{at}"), MATCHES);
            },
            // Asked as each part begins: the first shard's is done.
            Box::new(move |s, asked| {
                if asked == 2 {
                    n.fetch_add(1, Relaxed);
                    s.seal();
                }
                Ok(())
            }),
        );
        assert_eq!(made.ended, Err(StoreError::Conflict), "row {at}: sealed as the walk ran, it was seen in neither place");
    }
    assert!(sealed.load(Relaxed) > 20, "the premise: a seal ran in the middle of {} walks of 40", sealed.load(Relaxed));
}

/// A COMPACTION AS THE WALK READS THE SEGMENTS changes none it reads: it holds
/// the set it loaded.
#[test]
fn a_compaction_in_the_middle_of_the_walk_hides_nothing() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for paged in [false, true] {
        for at in [0, 1, 2] {
            let dir = TmpDir::new("compaction");
            let store = store();
            let cache = Arc::new(Mutex::new(None));
            let (held, dir_of) = (Arc::clone(&cache), dir.0.clone());
            let compacted = Arc::new(AtomicUsize::new(0));
            let n = Arc::clone(&compacted);
            let made = ran(
                &store,
                true,
                |s| {
                    past_the_window(s);
                    let files = paged.then(|| s.into_paged(&dir.0, 1 << 20).expect("a file"));
                    for i in 0..3 {
                        put(s, &format!("row-{i}"), if i == at { MATCHES } else { 2 });
                        s.seal();
                        if let Some(files) = &files {
                            s.spill_sealed_into(&dir.0, files).expect("spilled");
                        }
                    }
                    *cache.lock().expect("cache") = files;
                },
                // The tail's 64 parts, then one asked before each segment.
                Box::new(move |s, asked| {
                    if asked == 66 {
                        n.fetch_add(1, Relaxed);
                        if let Some(files) = &*held.lock().expect("cache") {
                            s.compact_paged_to_dir(&dir_of, files).expect("compacted");
                        } else {
                            s.compact_all();
                        }
                    }
                    Ok(())
                }),
            );
            assert_eq!(made.ended, Err(StoreError::Conflict), "row {at}, in files: {paged}");
            // The newest segment is read first, and refuses before the second.
            assert_eq!(compacted.load(Relaxed), usize::from(at != 2), "the premise: when the store was compacted");
        }
    }
}

/// WHAT IS COMMITTED AS IT WALKS, OR AFTER ITS LAST LOOK, IS TESTED BY WHAT
/// FOLLOWS: nothing past the clock read under the latch counts as tested.
#[test]
fn what_is_committed_as_it_walks_is_tested() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for ahead in [true, false] {
        // Asked for the last time before the last of the tail's 64 parts.
        for asked_at in [1, 32, 64] {
            for (value, stands) in [(MATCHES, false), (2, true)] {
                let made = ran(
                    &store(),
                    ahead,
                    past_the_window,
                    Box::new(move |s, n| {
                        if n == asked_at {
                            // On every shard, passed and to come.
                            (0..WINDOW - 1).for_each(|i| put(s, &format!("late-{i}"), value));
                        }
                        Ok(())
                    }),
                );
                let want = if stands { Ok(()) } else { Err(StoreError::Conflict) };
                assert_eq!(made.ended, want, "rows made {value} at the walk's part {asked_at} went unseen");
            }
        }
    }
}

/// MORE THAN THE WINDOW KEEPS DURING EVERY ROUND: refused, retryable, and
/// never let through; run again with nobody beside it, it commits.
#[test]
fn a_writer_faster_than_the_walk_refuses_it() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for ahead in [true, false] {
        let store = store();
        let before = PRECISION_REFUSED_AFTER_ROUNDS.load(Relaxed);
        let made = ran(
            &store,
            ahead,
            past_the_window,
            Box::new(|s, n| {
                if n % 64 == 1 {
                    past_the_window(s);
                }
                Ok(())
            }),
        );
        assert_eq!(made.ended, Err(StoreError::Conflict), "it committed with what the last walk missed untested");
        assert_eq!(PRECISION_REFUSED_AFTER_ROUNDS.load(Relaxed), before + 1);
        assert_eq!(made.holds.iter().max(), Some(&8), "four rounds, and the hold after each: {:?}", made.holds);
        assert_eq!(ran(&store, ahead, |_| {}, on()).ended, Ok(()));
    }
}

/// TOLD TO STOP, IT STOPS, in the tail and in a segment, and publishes
/// nothing.
#[test]
fn a_walk_told_to_stop_ends_the_commit() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for sealed in [false, true] {
        // Before the segment's first row it is asked once, and at its 1,024th.
        let stops_at = if sealed { 66 } else { 20 };
        for ahead in [true, false] {
            let before = RECORDS_WALKED_BY_COMMITS.load(Relaxed);
            let made = ran(
                &store(),
                ahead,
                |s| {
                    (0..ROWS).for_each(|i| put(s, &format!("row-{i}"), 2));
                    if sealed {
                        s.seal();
                    }
                },
                Box::new(move |_, n| if n == stops_at { Err(StoreError::Stopped) } else { Ok(()) }),
            );
            assert_eq!(made.ended, Err(StoreError::Stopped), "in a segment: {sealed}");
            let read = RECORDS_WALKED_BY_COMMITS.load(Relaxed) - before;
            assert!(read < ROWS as u64, "it read on after it was stopped: {read} rows");
        }
    }
}

/// A TRANSACTION THE WINDOW REACHES walks nothing, and asks for nothing new.
#[test]
fn a_transaction_within_the_window_walks_nothing() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let before = (COMMITS_THAT_WALKED.load(Relaxed), RECORDS_WALKED_BY_COMMITS.load(Relaxed));
    let made = ran(&store(), true, |s| (0..WINDOW - 1).for_each(|i| put(s, &format!("row-{i}"), 2)), on());
    assert_eq!((made.ended, made.looks, made.holds), (Ok(()), WINDOW - 1, Vec::new()));
    assert_eq!((COMMITS_THAT_WALKED.load(Relaxed), RECORDS_WALKED_BY_COMMITS.load(Relaxed)), before);
    // One past it is counted once, however many rounds it takes.
    assert_eq!(ran(&store(), true, past_the_window, on()).ended, Ok(()));
    assert_eq!(COMMITS_THAT_WALKED.load(Relaxed), before.0 + 1);
}

/// A ROW THAT MATCHED ALREADY IS JUDGED BY WHAT THE GUARD SAYS CHANGED OF IT:
/// the store asks it for the change since the snapshot, not since the round.
#[test]
fn a_row_that_matches_is_asked_what_changed_of_it_since_the_snapshot() {
    struct Judges(Vec<u8>, Mutex<Vec<u64>>);
    impl ChangeGuard for Judges {
        fn conflicts(&self, _: &Store, _: &[u8], _: bool) -> bool {
            true
        }
        fn conflicts_changed(&self, _: &Store, _: &[u8], _: bool, changed: ReadDemand) -> bool {
            changed.meets(ReadDemand::LABELS)
        }
        fn examines(&self, key: &[u8], _: bool) -> bool {
            key.starts_with(&self.0)
        }
        fn examines_under(&self) -> &[u8] {
            &self.0
        }
        fn changed_since(&self, _: &Store, key: &[u8], at: u64) -> ReadDemand {
            self.1.lock().expect("asked").push(at);
            if key.ends_with(b"labelled") { ReadDemand::LABELS } else { ReadDemand::EXISTS }
        }
    }
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    for (body, stands) in [("counted", true), ("labelled", false)] {
        let store = store();
        let mut under = Vec::new();
        prefix(1).encode_into(&mut under);
        let guard = Arc::new(Judges(under, Mutex::default()));
        let mut t = store.begin();
        let at = t.snapshot_ts();
        t.set_change_guard(Arc::clone(&guard) as Arc<dyn ChangeGuard>);
        t.put(&prefix(1), b"mine", StoredValue::Plain(vec![1])).expect("its own write");
        put(&store, body, 2);
        past_the_window(&store);
        assert_eq!(t.commit().is_ok(), stands, "{body}");
        assert_eq!(*guard.1.lock().expect("asked"), [at], "{body}: asked of another stamp than the snapshot's");
    }
}
