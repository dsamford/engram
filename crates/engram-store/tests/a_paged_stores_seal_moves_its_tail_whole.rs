#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A paged store's seal moves the write tail's shards into a segment as they
//! stand (ledger L-2690): it holds the log latch and every shard's latch, so
//! every writer and every reader of the tail, and what it does there must not
//! grow with the tail. The rows are put in key order by the spill, later and
//! under no latch.
//!
//! These tests stand between the seal and the spill: a writer, a reader, a
//! transaction begun before the seal, and a crash. And they run a writer,
//! readers and a sealing thread at once.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{LatchClock, Store, StoreError, StoredValue};

const MOVED: &str = "store.seal moved the tail's shards as they stood";
const MERGED: &str = "store.seal merged the tail's shards under its latches";

fn pfx() -> KeyPrefix {
    KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::KV, partition: Partition(1) }
}

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-sealwhole-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }

    fn open(&self) -> (Store, std::sync::Arc<engram_store::paged::BlockCache>) {
        Store::open_paged_dir_with_wal(&self.0, 8 << 20, &self.0.join("engram.wal")).expect("open")
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn put(s: &Store, i: u32, v: &str) {
    s.put(&pfx(), &i.to_be_bytes(), StoredValue::Plain(format!("{i}-{v}").into_bytes())).expect("put");
}

/// A paged store over a log, 600 rows in its files and an empty tail.
fn paged_corpus(dir: &TmpDir) -> (Store, std::sync::Arc<engram_store::paged::BlockCache>) {
    {
        let s = Store::new();
        for i in 0..600 {
            put(&s, i, "first");
        }
        s.into_paged(&dir.0, 8 << 20).expect("into_paged");
    }
    dir.open()
}

/// Rows of the files written again, some deleted, and new ones, in the tail.
fn fill_the_tail(s: &Store) {
    for i in 500..700 {
        put(s, i, "second");
    }
    for i in (500..700u32).step_by(7) {
        s.delete(&pfx(), &i.to_be_bytes());
    }
}

/// Every row a scan answers is what a point read of it answers.
fn scanned(s: &Store) -> Vec<(Vec<u8>, Vec<u8>)> {
    let rows = s.scan(&pfx());
    for (body, value) in &rows {
        assert_eq!(s.get(&pfx(), body).as_ref(), Some(value), "a scan and a point read differ");
    }
    assert!(rows.windows(2).all(|w| w[0].0 < w[1].0), "a scan out of order");
    rows
}

#[test]
fn a_tail_sealed_and_not_yet_spilled_answers_a_writer_a_reader_and_a_crash() {
    let dir = TmpDir::new("between");
    let now = {
        let (s, _cache) = paged_corpus(&dir);
        fill_the_tail(&s);
        let earlier = s.now_ts();
        let at_earlier = s.scan_at(&pfx(), earlier);
        // Its read is written after its snapshot, by a commit the seal takes.
        let mut stale = s.begin();
        assert!(stale.get(&pfx(), &650u32.to_be_bytes()).is_some());
        stale.put(&pfx(), &9_000u32.to_be_bytes(), StoredValue::Plain(vec![1])).expect("buffered");
        put(&s, 650, "third");
        let at_seal = s.now_ts();
        let sealed_rows = scanned(&s);

        let (seq, trace) = engram_observe::with_trace(|| s.seal());
        assert!(seq.is_some());
        let counted = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
        assert_eq!((counted(MOVED), counted(MERGED)), (1, 0), "a paged store's seal merged the tail under its latches");
        assert_eq!((s.tail_versions(), s.resident_segment_count()), (0, 1), "sealed, and not spilled");

        // A reader now, and at two points before the seal.
        assert_eq!(scanned(&s), sealed_rows);
        assert_eq!(s.scan_at(&pfx(), at_seal), sealed_rows);
        assert_eq!(s.scan_at(&pfx(), earlier), at_earlier);
        // The commit window told to stand aside, validation asks the segment.
        s.set_commit_window_validation(false);
        assert_eq!(stale.commit(), Err(StoreError::Conflict), "a commit the sealed tail holds was passed over");
        let mut fresh = s.begin();
        assert!(fresh.get(&pfx(), &650u32.to_be_bytes()).is_some());
        fresh.put(&pfx(), &9_001u32.to_be_bytes(), StoredValue::Plain(vec![2])).expect("buffered");
        fresh.commit().expect("nothing it read was written since");
        s.set_commit_window_validation(true);
        // A writer over the sealed rows.
        for i in 640..720 {
            put(&s, i, "fourth");
        }
        s.delete(&pfx(), &610u32.to_be_bytes());
        assert_eq!(s.scan_at(&pfx(), at_seal), sealed_rows, "a write after the seal changed the past");
        let now = scanned(&s);
        assert!(now != sealed_rows && now.iter().all(|(b, _)| b[..] != 610u32.to_be_bytes()));
        now
        // Dropped here, the segment in memory alone: the crash.
    };
    let (s, _cache) = dir.open();
    assert_eq!(scanned(&s), now, "a crash between the seal and its spill lost or changed a row");
}

#[test]
fn a_crash_after_the_spill_finds_every_row_once_with_its_log_checkpointed_or_not() {
    for checkpoint in [false, true] {
        let dir = TmpDir::new("spilled");
        let now = {
            let (s, cache) = paged_corpus(&dir);
            fill_the_tail(&s);
            s.seal().expect("seals");
            for i in 640..720 {
                put(&s, i, "after");
            }
            let now = scanned(&s);
            let (converted, below) = s.spill_sealed_into_reporting(&dir.0, &cache).expect("spill");
            assert_eq!((converted, s.resident_segment_count()), (1, 0));
            assert_eq!(scanned(&s), now, "the spill changed an answer");
            if checkpoint {
                s.checkpoint_wal(below.expect("the seal's boundary")).expect("checkpoint");
            }
            now
        };
        let (s, _cache) = dir.open();
        assert_eq!(s.tail_versions(), 80, "checkpointed {checkpoint}: the log's records past the seal, and no other");
        assert_eq!(scanned(&s), now, "checkpointed {checkpoint}: a row lost or changed");
    }
}

/// Pairs of rows a transaction writes together, read at one point while a
/// thread seals and spills without a pause: a reader never sees half of a
/// commit, a row missing, or a row go back.
#[test]
fn readers_see_whole_commits_while_the_tail_is_sealed_and_spilled_under_them() {
    const PAIRS: u32 = 64;
    const ROUNDS: u64 = 2_000;
    let dir = TmpDir::new("threads");
    let (s, cache) = paged_corpus(&dir);
    s.set_group_commit(true);
    let write = |i: u32, round: u64| {
        let mut t = s.begin();
        for side in [10_000, 20_000] {
            t.put(&pfx(), &(side + i).to_be_bytes(), StoredValue::Plain(round.to_be_bytes().to_vec())).expect("buffered");
        }
        t.commit().expect("one writer: no conflict");
    };
    for i in 0..PAIRS {
        write(i, 0);
    }
    let done = AtomicBool::new(false);
    let seals = AtomicU64::new(0);
    // Set however the writer ends, so its panic ends the others too.
    struct Done<'a>(&'a AtomicBool);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let _done = Done(&done);
            for round in 1..=ROUNDS {
                write((round % u64::from(PAIRS)) as u32, round);
            }
        });
        scope.spawn(|| {
            loop {
                let last = done.load(Ordering::Acquire);
                // A segment of some rounds each: a file a round would leave
                // the readers thousands to merge.
                if (last || s.tail_versions() >= 256) && s.seal().is_some() {
                    seals.fetch_add(1, Ordering::Relaxed);
                }
                s.spill_sealed_into(&dir.0, &cache).expect("spill");
                if last {
                    break;
                }
            }
        });
        for _ in 0..2 {
            scope.spawn(|| {
                let mut seen = vec![0u64; PAIRS as usize];
                loop {
                    let last = done.load(Ordering::Acquire);
                    let ts = s.now_ts();
                    assert_eq!(s.count_at(&pfx(), &[], ts), 600 + 2 * u64::from(PAIRS), "a row missing at {ts}");
                    for i in 0..PAIRS {
                        let at = |side: u32| {
                            let row = s.get_at(&pfx(), &(side + i).to_be_bytes(), ts).expect("a row that is always there");
                            u64::from_be_bytes(row.try_into().expect("eight bytes"))
                        };
                        let (a, b) = (at(10_000), at(20_000));
                        assert_eq!(a, b, "half a commit of pair {i} at {ts}");
                        assert!(a >= seen[i as usize], "pair {i} went back from {} to {a}", seen[i as usize]);
                        seen[i as usize] = a;
                    }
                    if last {
                        break;
                    }
                }
            });
        }
    });
    assert!(seals.load(Ordering::Relaxed) > 0, "the premise: the tail was sealed");
    assert_eq!(s.tail_versions(), 0, "the last seal took what was left");
}

/// A seal's steps are timed by the clock its store is given, each apart: a
/// clock that moves a millisecond a reading finds at least one in each.
#[test]
fn a_seal_says_how_long_each_of_its_steps_took() {
    let dir = TmpDir::new("timed");
    let (s, _cache) = paged_corpus(&dir);
    let read = AtomicU64::new(0);
    let clock = LatchClock::new(move || read.fetch_add(1, Ordering::Relaxed) * 1_000_000);
    assert!(s.set_seal_clock(clock).is_ok());
    assert!(s.set_seal_clock(LatchClock::new(|| 0)).is_err(), "a second clock is refused");
    fill_the_tail(&s);
    let steps = || {
        [
            &engram_store::SEAL_LOG_LATCH_WAIT_MICROS,
            &engram_store::SEAL_DRAIN_WAIT_MICROS,
            &engram_store::SEAL_MOVE_MICROS,
            &engram_store::SEALED_VERSIONS,
        ]
        .map(|c| c.load(Ordering::Relaxed))
    };
    let tail = s.tail_versions() as u64;
    assert!(tail > 200, "the premise: {tail} versions in the tail");
    let before = steps();
    s.seal().expect("seals");
    // At least: the process's other seals count here too.
    let after = steps();
    for (i, least) in [1_000, 1_000, 1_000, tail].into_iter().enumerate() {
        assert!(after[i] - before[i] >= least, "step {i} counted {} of {least}", after[i] - before[i]);
    }
    assert!(engram_store::SEAL_WRITERS_HELD_MAX_MICROS.load(Ordering::Relaxed) >= 2_000);
}
