#![allow(clippy::disallowed_methods)]
//! A point read of a paged store touches the blocks of the segments that
//! hold its key, not one block of every segment whose key range covers it.
//!
//! A loaded server (2026-11-09) serves from one compacted base and the young
//! segments sealed since: 30 just after the hourly full compaction, 129 just
//! before the next. Each young segment holds writes from across the id space,
//! so its first and last keys span almost every key, and `covering_block`
//! prunes a segment only by that range. A read of a key the base alone holds
//! fetched one block of every young segment first, newest to oldest, and
//! found nothing in each. The bench volume ran at 94% utilisation on 2,234
//! reads a second, and the server's block reads ran at about 25,000 a second
//! with no statement of ours running. Here, a base-only key over forty young
//! segments took 41 block reads, and so did an absent key.
//!
//! Each segment now carries a key filter over the keys it holds (ledger
//! L-2181, `key_filter`), and a point read asks it before reading a block.
//!
//! And before searching the segment's block index (ledger L-2344): the read
//! asked the filter only after a binary search of each segment's sparse index
//! for the covering block, so every segment the key fell inside cost the
//! search, ruled out or not. On a loaded server at 89 sealed segments a record's get
//! cost about 30 us more than at 25.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_observe::{Trace, with_trace};
use engram_store::{Store, StoredValue};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-pointread-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn px() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn value(i: u64, generation: u64) -> Vec<u8> {
    format!("record {i} at generation {generation}, about a hundred bytes of properties to fill a block row").into_bytes()
}

fn touches(t: &Trace) -> u64 {
    ["paged.block cache hit", "paged.block cache miss"]
        .iter()
        .map(|c| t.counters().get(*c).copied().unwrap_or(0))
        .sum()
}

fn preads(t: &Trace) -> u64 {
    t.counters().get("paged.pread").copied().unwrap_or(0)
}

const BASE: u64 = 20_000;
const YOUNG: u64 = 40;
/// Reads per test: every one a key whose range every segment covers.
const READS: u64 = 500;

/// A base of the even ids, then forty young segments each rewriting 250 ids
/// spread over the whole range: segment `s` rewrites the ids `4s` past a
/// multiple of 80. No young segment rewrites an id two past a multiple of
/// four, so the base alone holds those; no segment holds an odd id.
fn store_with_young_segments(d: &Dir) -> Store {
    let (store, cache) =
        Store::open_paged_dir_with_wal(&d.0, 64 << 20, &d.0.join("engram.wal")).expect("open");
    for i in (0..BASE).step_by(2) {
        store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(value(i, 0))).expect("put");
    }
    store.seal();
    store.spill_sealed_into(&d.0, &cache).expect("spill the base");
    for s in 1..=YOUNG {
        for j in 0..250u64 {
            let i = (j * 80 + s * 4) % BASE;
            store.put(&px(), &i.to_be_bytes(), StoredValue::Plain(value(i, s))).expect("put");
        }
        store.seal();
        store.spill_sealed_into(&d.0, &cache).expect("spill a young segment");
    }
    assert_eq!(store.segment_count() as u64, YOUNG + 1);
    store
}

#[test]
fn a_read_of_a_key_only_the_base_holds_touches_the_base_alone() {
    let d = Dir::new("base");
    let store = store_with_young_segments(&d);
    let ids: Vec<u64> = (0..READS).map(|r| r * 4 * (BASE / 4 / READS) + 2).collect();
    // Cold, then warm: the warm reads' touches are the cache's work, the
    // cold reads' preads the disk's.
    let (got, cold) = with_trace(|| ids.iter().map(|i| store.get(&px(), &i.to_be_bytes())).collect::<Vec<_>>());
    assert!(ids.iter().zip(&got).all(|(i, g)| *g == Some(value(*i, 0))), "every base-only key answers its base value");
    let (_, warm) = with_trace(|| ids.iter().filter(|i| store.get(&px(), &i.to_be_bytes()).is_some()).count());
    eprintln!(
        "[point-read] {READS} base-only keys over {YOUNG} young segments: cold {} touches, {} preads; warm {} touches",
        touches(&cold),
        preads(&cold),
        touches(&warm)
    );
    // The base's own block, and the filters' false positives (about one in
    // a hundred of forty): about 1.4 a read. Without the filters, 41.
    assert!(
        touches(&cold) <= 2 * READS && touches(&warm) <= 2 * READS,
        "{READS} reads of keys only the base holds touched {} blocks cold ({} preads) and {} warm, over {} segments",
        touches(&cold),
        preads(&cold),
        touches(&warm),
        YOUNG + 1
    );
}

fn searches(t: &Trace) -> u64 {
    t.counters().get("paged.a segment's block index searched").copied().unwrap_or(0)
}

#[test]
fn a_read_searches_the_block_index_only_of_the_segments_its_filter_admits() {
    let d = Dir::new("search");
    let store = store_with_young_segments(&d);
    let base_only: Vec<u64> = (0..READS).map(|r| r * 4 * (BASE / 4 / READS) + 2).collect();
    let absent: Vec<u64> = (0..READS).map(|r| r * 2 * (BASE / 2 / READS) + 1).collect();
    let (got, t) = with_trace(|| base_only.iter().map(|i| store.get(&px(), &i.to_be_bytes())).collect::<Vec<_>>());
    assert!(base_only.iter().zip(&got).all(|(i, g)| *g == Some(value(*i, 0))), "every base-only key answers its base value");
    let (found, a) = with_trace(|| absent.iter().filter(|i| store.get(&px(), &i.to_be_bytes()).is_some()).count());
    assert_eq!(found, 0);
    eprintln!(
        "[point-read] {READS} base-only keys over {YOUNG} young segments: {} index searches; {READS} absent keys: {}",
        searches(&t),
        searches(&a)
    );
    // The base's own search and the filters' false positives (about one in
    // a hundred of forty): about 1.4 a base-only read and 0.4 an absent one.
    // Searched before the filter is asked, every segment the key falls
    // inside: 41 a read.
    assert!(
        searches(&t) <= 2 * READS,
        "{READS} reads of keys only the base holds searched {} block indexes over {} segments",
        searches(&t),
        YOUNG + 1
    );
    assert!(
        searches(&a) <= READS,
        "{READS} reads of absent keys searched {} block indexes over {} segments",
        searches(&a),
        YOUNG + 1
    );
}

#[test]
fn a_read_of_an_absent_key_touches_almost_no_block() {
    let d = Dir::new("absent");
    let store = store_with_young_segments(&d);
    // Odd ids are in no segment, and every segment's range covers them.
    let ids: Vec<u64> = (0..READS).map(|r| r * 2 * (BASE / 2 / READS) + 1).collect();
    let (found, t) = with_trace(|| ids.iter().filter(|i| store.get(&px(), &i.to_be_bytes()).is_some()).count());
    assert_eq!(found, 0);
    eprintln!(
        "[point-read] {READS} absent keys over {} segments: {} touches, {} preads",
        YOUNG + 1,
        touches(&t),
        preads(&t)
    );
    // The filters' false positives alone: about 0.4 a read. Without the
    // filters, 41.
    assert!(
        touches(&t) <= READS,
        "{READS} reads of absent keys touched {} blocks ({} preads) over {} segments",
        touches(&t),
        preads(&t),
        YOUNG + 1
    );
}

#[test]
fn a_read_of_a_key_a_young_segment_rewrote_stops_there() {
    // The newest segment that holds the key answers it, and no older one is
    // read. Id 160 is rewritten by segments 20 and 40; 40 answers.
    let d = Dir::new("young");
    let store = store_with_young_segments(&d);
    let (got, t) = with_trace(|| store.get(&px(), &160u64.to_be_bytes()));
    assert_eq!(got, Some(value(160, YOUNG)));
    assert!(touches(&t) <= 1, "a read the newest segment answers touched {} blocks", touches(&t));
}

/// The filters survive a restart: a store reopened from its directory reads
/// each segment's filter from its file, and reads as it did.
#[test]
fn a_reopened_store_reads_its_segments_filters() {
    let d = Dir::new("reopen");
    drop(store_with_young_segments(&d));
    let (store, _cache) =
        Store::open_paged_dir_with_wal(&d.0, 64 << 20, &d.0.join("engram.wal")).expect("reopen");
    let ids: Vec<u64> = (0..READS).map(|r| r * 4 * (BASE / 4 / READS) + 2).collect();
    let (got, t) = with_trace(|| ids.iter().map(|i| store.get(&px(), &i.to_be_bytes())).collect::<Vec<_>>());
    assert!(ids.iter().zip(&got).all(|(i, g)| *g == Some(value(*i, 0))));
    assert!(touches(&t) <= 2 * READS, "a reopened store touched {} blocks for {READS} base-only reads", touches(&t));
}
