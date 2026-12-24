#![allow(clippy::disallowed_methods)]
//! A walk of a key span holds a window of a paged segment's blocks at a
//! time, never the whole span (ledger L-2086).
//!
//! The span merge streamed only one shape: no versions in the write tail and
//! exactly one sealed segment, paged. Any other — a tail holding versions, as
//! it does from a server's first write on, or two sealed segments — copied
//! every row of the span out of every paged segment into one buffer before
//! the first row was visited, and each value copied kept its decoded block
//! alive. On a loaded server every partition-wide build, count and walk of the node
//! partition held every node record that way, 11 to 14 GB, minutes after the
//! listener opened. Now the span is walked in windows cut at paged block
//! edges: what a walk holds at its peak is a window's rows, whatever its
//! span, and a visitor that stops ends the walk in the window it stands in.

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{SPAN_WINDOWS, Store, StoredValue, take_span_window_rows_peak};
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::{Relaxed, SeqCst};
use std::sync::{Arc, Mutex};

/// The tests of this file read the process's window counter: one at a time.
static PROCESS: Mutex<()> = Mutex::new(());

/// A temp directory that cleans up after itself.
struct TmpDir(std::path::PathBuf);
impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-span-window-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pfx() -> KeyPrefix {
    KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::KV, partition: Partition(1) }
}

fn key(i: usize) -> Vec<u8> {
    format!("k{i:08}").into_bytes()
}

/// Rows in the span: about 70 to a 16 KiB block, so some 290 blocks.
const N: usize = 20_000;

/// A store whose `N` rows are in one paged segment.
fn paged(dir: &TmpDir) -> (Store, std::sync::Arc<engram_store::paged::BlockCache>) {
    let store = Store::new();
    for i in 0..N {
        store.put(&pfx(), &key(i), StoredValue::Plain(vec![(i % 251) as u8; 200])).expect("seed");
    }
    let cache = store.into_paged(dir.path(), 1 << 20).expect("into_paged");
    (store, cache)
}

/// Walk the span by key, as a count does; the rows offered and what one
/// window of the walk held at its peak.
fn walk(store: &Store, stop_after: Option<usize>) -> (usize, u64) {
    let _ = take_span_window_rows_peak();
    let mut seen = 0usize;
    store.for_each_key_span(&pfx(), b"k", store.now_ts(), &mut |_| {
        seen += 1;
        stop_after.is_none_or(|n| seen < n)
    });
    (seen, take_span_window_rows_peak())
}

/// A WALK BESIDE THE TAIL'S VERSIONS HOLDS A WINDOW. One paged segment and
/// versions in the tail — a server once it takes writes: the walk visits
/// every live row, and what it held at its peak is the rows of the window it
/// stood in, a few blocks of the segment, not the segment's every row.
#[test]
fn a_walk_beside_the_tails_versions_holds_a_window_not_the_span() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("tail");
    let (store, _cache) = paged(&dir);
    // Versions in the tail: one overwritten, one new.
    store.put(&pfx(), &key(7), StoredValue::Plain(vec![1; 3])).expect("overwrite");
    store.put(&pfx(), b"k99999999", StoredValue::Plain(vec![2; 3])).expect("insert");
    assert!(store.tail_versions() > 0, "the premise: the tail holds versions");
    store.set_span_window_blocks(4);
    let windows = SPAN_WINDOWS.load(Relaxed);
    let (seen, peak) = walk(&store, None);
    assert_eq!(seen, N + 1, "every live row once");
    assert!(
        peak <= (N / 20) as u64,
        "a walk of {N} rows beside the tail's versions held {peak} of them at once: it copied the span, not a \
         window of four blocks"
    );
    assert!(peak > 0, "the walk read the paged segment through its windows");
    assert!(SPAN_WINDOWS.load(Relaxed) - windows > 20, "the span was walked in windows");
    // At the width a server walks with, too: 64 blocks a window.
    store.set_span_window_blocks(engram_store::SPAN_WINDOW_BLOCKS);
    let (seen, peak) = walk(&store, None);
    assert_eq!(seen, N + 1);
    assert!(peak <= (N / 3) as u64, "a walk at the default width held {peak} of {N} rows at once");
}

/// A WALK OVER TWO SEALED SEGMENTS HOLDS A WINDOW, each segment contributing
/// its window's blocks, with no tail at all.
#[test]
fn a_walk_over_two_sealed_segments_holds_a_window_not_the_span() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("two");
    let (store, cache) = paged(&dir);
    // A second segment over the same span: every third row overwritten.
    for i in (0..N).step_by(3) {
        store.put(&pfx(), &key(i), StoredValue::Plain(vec![9; 200])).expect("overwrite");
    }
    store.seal().expect("seal");
    store.spill_sealed_into(dir.path(), &cache).expect("spill");
    assert_eq!(store.segment_count(), 2, "the premise: two sealed segments");
    assert_eq!(store.resident_segment_count(), 0, "the premise: both paged");
    assert_eq!(store.tail_versions(), 0, "the premise: no tail");
    store.set_span_window_blocks(4);
    let (seen, peak) = walk(&store, None);
    assert_eq!(seen, N, "every key once, the newer segment's version");
    assert!(
        peak <= (N / 10) as u64,
        "a walk over two segments of {N} rows held {peak} rows at once: it copied the span"
    );
}

/// A STOPPED WALK HOLDS THE WINDOW IT STOPPED IN. A visitor that stops at
/// its first row is offered no more, and the walk read one window, not the
/// span, before it was offered that row.
#[test]
fn a_walk_its_visitor_stops_at_once_holds_one_window() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("stop");
    let (store, _cache) = paged(&dir);
    store.put(&pfx(), &key(3), StoredValue::Plain(vec![1; 3])).expect("a version in the tail");
    store.set_span_window_blocks(4);
    let windows = SPAN_WINDOWS.load(Relaxed);
    let (seen, peak) = walk(&store, Some(1));
    assert_eq!(seen, 1, "a visitor that stops is offered no row past its stop");
    assert!(peak <= (N / 20) as u64, "a walk stopped at its first row held {peak} rows: the span, copied first");
    assert_eq!(SPAN_WINDOWS.load(Relaxed) - windows, 1, "a walk stopped in its first window read no second");
}

/// A WRITER COMPLETES WHILE A SPAN WALK STANDS BETWEEN TWO WINDOWS (ledger
/// L-2095). A walk with more of the tail in its span than one copy takes
/// declined the copy and borrowed the tail's rows under every shard's read
/// latch, held until the walk returned: a writer to any shard waited out a
/// partition-wide walk, its windows and the paged reads between them. Each
/// window takes its own part of the tail now, copied out, or with the
/// copy-out off borrowed under the latches for that window alone, so a
/// writer completes while the walk stands between two windows; and the walk
/// answers every row, as before.
#[test]
fn a_writer_completes_while_a_span_walk_stands_between_windows() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("writer");
    let (store, _cache) = paged(&dir);
    // Every other row changed in the tail: more than a window's copy takes.
    for i in (0..N).step_by(2) {
        store.put(&pfx(), &key(i), StoredValue::Plain(vec![3; 50])).expect("change");
    }
    store.set_span_window_blocks(4);
    store.set_tail_copyout_cap(1_024);
    for copyout in [true, false] {
        store.set_tail_span_copyout(copyout);
        let fired = Arc::new(AtomicBool::new(false));
        let completed = Arc::new(AtomicBool::new(false));
        let (writer, hook_fired, hook_completed) = (store.clone(), Arc::clone(&fired), Arc::clone(&completed));
        store.set_span_window_hook(Some(Arc::new(move || {
            if hook_fired.swap(true, SeqCst) {
                return;
            }
            // A writer to the tail, beside the walk standing at its first
            // window edge: the walk waits here until it is done, or ten
            // seconds.
            let done = Arc::new(AtomicBool::new(false));
            let (w, d) = (writer.clone(), Arc::clone(&done));
            let t = std::thread::spawn(move || {
                w.put(&pfx(), b"k00000001", StoredValue::Plain(vec![4; 50])).expect("the writer's put");
                d.store(true, SeqCst);
            });
            let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !done.load(SeqCst) && std::time::Instant::now() < until {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            hook_completed.store(done.load(SeqCst), SeqCst);
            drop(t);
        })));
        let at = store.now_ts();
        let mut seen = 0usize;
        store.for_each_key_span(&pfx(), b"k", at, &mut |_| {
            seen += 1;
            true
        });
        store.set_span_window_hook(None);
        assert!(fired.load(SeqCst), "the premise: the walk crossed a window edge, copy-out {copyout}");
        assert!(
            completed.load(SeqCst),
            "a writer to the tail waited out the walk standing between two windows, copy-out {copyout}: the walk \
             held every shard's latch across its windows"
        );
        assert_eq!(seen, N, "every live row once, copy-out {copyout}");
    }
    store.set_tail_span_copyout(true);
    store.set_tail_copyout_cap(65_536);
}

/// A record of one small property: what a compaction keeps in a column
/// block, sixty-four rows of one signature or more.
fn small(v: i64) -> Vec<u8> {
    let mut val = vec![engram_key::value::Tag::INT64.byte()];
    val.extend_from_slice(&v.to_le_bytes());
    let mut r = engram_store::record::Record::new();
    r.set(engram_store::record::PropertyId(1), val);
    r.encode()
}

/// A SPAN WALK BESIDE TEN THOUSAND TENANTS' COMPACTED BLOCKS READS ITS OWN
/// BLOCKS ALONE (ledger L-2104; owner item 48). A store that pages compacts
/// its young segments into one in memory, beside its paged base, whose
/// column blocks are one a tenant's partition and signature across the whole
/// store. A walk of one tenant's span boxed a cursor over every block of
/// that segment in each of its windows, empty or not, and peeked at each for
/// every key: O(the store's blocks) a key, for every label's membership, every
/// adjacency walk and every count. It takes a cursor over a block only in a
/// window where the block has rows, and answers every row, as before.
#[test]
fn a_span_walk_beside_ten_thousand_tenants_compacted_blocks_reads_its_own_blocks_alone() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("tenants");
    let (store, _cache) = paged(&dir);
    // Two young segments: this tenant's run of the base's keys changed, and
    // sixty-four rows — a block's least — of each of ten thousand others.
    for i in 2_000..2_300 {
        store.put(&pfx(), &key(i), StoredValue::Plain(small(i as i64))).expect("change");
    }
    for half in [2..5_002u32, 5_002..10_002u32] {
        for realm in half {
            let other = KeyPrefix { realm: Realm(realm), ..pfx() };
            for i in 0..64 {
                store.put(&other, &key(i), StoredValue::Plain(small(i as i64))).expect("another tenant's row");
            }
        }
        store.seal().expect("seal");
    }
    store.compact();
    let (blocks, _) = store.columnar_stats();
    assert!(blocks >= 10_000, "the premise: the compacted segment holds every tenant's blocks, {blocks}");
    assert_eq!(store.resident_segment_count(), 1, "the premise: one compacted segment beside the paged base");
    store.set_span_window_blocks(4);
    let want: Vec<Vec<u8>> = store.scan_at(&pfx(), u64::MAX).into_iter().map(|(k, _)| k).collect();
    let (got, trace) = engram_observe::with_trace(|| {
        let mut got = Vec::new();
        store.for_each_key_span(&pfx(), b"", u64::MAX, &mut |k| {
            got.push(k.to_vec());
            true
        });
        got
    });
    assert_eq!(got, want, "the span beside every tenant's blocks");
    let cursors = trace.counters().get("store.span block cursors").copied().unwrap_or(0);
    let walks = trace.counters().get("store.visitor scans").copied().unwrap_or(0);
    assert_eq!(walks, 1, "the premise: one walk");
    assert!(
        cursors <= 64,
        "a walk of one tenant's span beside {blocks} blocks of ten thousand tenants took {cursors} block cursor(s): \
         it read every tenant's blocks in each of its windows"
    );
    // A SHORT WALK ASKS ITS OWN BLOCKS ALONE (ledger L-2104's review): one
    // key's span — a node's adjacency row, a membership probe — asked every
    // block of the segment for its rows in the span, ten thousand pairs of
    // binary searches for one row.
    let (one, trace) = engram_observe::with_trace(|| {
        let mut got = Vec::new();
        store.for_each_key_span(&pfx(), &key(2_100), u64::MAX, &mut |k| {
            got.push(k.to_vec());
            true
        });
        got
    });
    assert_eq!(one, vec![key(2_100)], "the one key's span");
    let examined = trace.counters().get("store.span blocks examined").copied().unwrap_or(0);
    assert!(
        examined <= 8,
        "a walk of one key beside {blocks} blocks of ten thousand tenants examined {examined} block(s) for rows in \
         its span: it asked every block of the segment"
    );
}
