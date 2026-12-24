//! A span read streams from the store's one paged segment, paying none of
//! the merge's setup, only while the write tail is empty and the store holds
//! one segment (ledger L-2653), and `SPAN_READS_STREAMED` counts it: a write
//! takes the reads off that road; a seal and a spill leave two segments and
//! keep them off; a compaction into one segment puts them back. Every read
//! counts once among the span reads, streamed or not.
//!
//! One test in a binary of its own: the counters are the process's, and no
//! other test's reads move them meanwhile.

use engram_key::{Kind, KeyPrefix, Namespace, Partition, Realm};
use engram_store::{SPAN_READS_EXCLUDING_WRITERS, SPAN_READS_LATCH_FREE, SPAN_READS_STREAMED, Store, StoredValue};
use std::sync::atomic::Ordering::Relaxed;

/// A temp directory that cleans up after itself.
struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let p = std::env::temp_dir().join(format!("engram-span-streamed-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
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

/// Every span read that read anything, streamed or merged.
fn span_reads() -> u64 {
    SPAN_READS_LATCH_FREE.load(Relaxed) + SPAN_READS_EXCLUDING_WRITERS.load(Relaxed)
}

/// One span read of every row: the rows it visited, and how many reads it
/// counted as streamed and as span reads.
fn read(store: &Store) -> (usize, u64, u64) {
    let (streamed, reads) = (SPAN_READS_STREAMED.load(Relaxed), span_reads());
    let mut rows = 0usize;
    store.for_each_key_span(&pfx(), b"k", u64::MAX, &mut |_| {
        rows += 1;
        true
    });
    (rows, SPAN_READS_STREAMED.load(Relaxed) - streamed, span_reads() - reads)
}

#[test]
fn a_write_takes_span_reads_off_the_streamed_road_and_a_compaction_into_one_segment_puts_them_back() {
    const N: usize = 512;
    let dir = TmpDir::new("road");
    let store = Store::new();
    for i in 0..N {
        store.put(&pfx(), &key(i), StoredValue::Plain(vec![7u8; 32])).expect("seed");
    }
    let cache = store.into_paged(dir.path(), 8 << 20).expect("into_paged");
    assert_eq!((store.segment_count(), store.tail_versions()), (1, 0), "the premise: one paged segment, the tail empty");
    assert_eq!(read(&store), (N, 1, 1), "a read of one paged segment with the tail empty did not stream");

    store.put(&pfx(), &key(N), StoredValue::Plain(vec![7u8; 32])).expect("write");
    assert_eq!(store.tail_versions(), 1, "the premise: the write is in the tail");
    assert_eq!(read(&store), (N + 1, 0, 1), "a read with a version in the tail streamed");

    let _ = store.seal();
    let _ = store.spill_sealed_into_reporting(dir.path(), &cache).expect("spill");
    assert_eq!((store.segment_count(), store.tail_versions()), (2, 0), "the premise: a seal and a spill leave two segments");
    assert_eq!(read(&store), (N + 1, 0, 1), "a read of two segments streamed");

    let _ = store.compact_paged_to_dir(dir.path(), &cache).expect("compact");
    assert_eq!((store.segment_count(), store.tail_versions()), (1, 0), "the premise: the compaction left one segment");
    assert_eq!(read(&store), (N + 1, 1, 1), "a read of the one segment a compaction left did not stream");
}
