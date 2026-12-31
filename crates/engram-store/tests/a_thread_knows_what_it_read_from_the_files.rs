//! What a thread read from segment files, and how long it waited for them, is
//! counted on the thread (ledger L-2782): the block cache's hits are not, nor
//! another thread's reads until it hands them over.
//!
//! One test: the clock is the process's.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{DiskReads, PAGED_PREADS, Store, StoredValue, add_disk_reads, set_disk_clock, take_disk_reads};

/// The time, in microseconds: seven more at every look.
static NOW: AtomicU64 = AtomicU64::new(0);

fn key(i: usize) -> Vec<u8> {
    format!("k{i:08}").into_bytes()
}

#[test]
fn a_blocks_read_is_counted_and_timed_on_the_thread_that_made_it() {
    let dir = std::env::temp_dir().join(format!("engram-disk-reads-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let nodes = KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::KV, partition: Partition(1) };
    let store = Store::new();
    for i in 0..400 {
        store.put(&nodes, &key(i), StoredValue::Plain(vec![7u8; 1_000])).expect("put");
    }
    let _cache = store.into_paged(&dir, 8 << 20).expect("into_paged");

    // With no clock the blocks are counted and no time is told.
    let _ = take_disk_reads();
    assert!(store.get(&nodes, &key(1)).is_some());
    assert_eq!(take_disk_reads(), DiskReads { blocks: 1, micros: 0 }, "a block read from its file is not counted");

    set_disk_clock(Box::new(|| NOW.fetch_add(7, Relaxed)));
    let before = PAGED_PREADS.load(Relaxed);
    assert!(store.get(&nodes, &key(200)).is_some());
    assert!(store.get(&nodes, &key(399)).is_some());
    assert_eq!(PAGED_PREADS.load(Relaxed) - before, 2, "the premise: two blocks were read");
    assert_eq!(take_disk_reads(), DiskReads { blocks: 2, micros: 14 }, "the reads' time is not told");
    assert_eq!(take_disk_reads(), DiskReads::default(), "taken, and told again");

    // From the cache.
    assert!(store.get(&nodes, &key(200)).is_some());
    assert_eq!(take_disk_reads(), DiskReads::default(), "a block the cache held was told as read from the disk");

    // Another thread's reads are its own until they are handed over.
    let theirs = std::thread::scope(|s| {
        s.spawn(|| {
            assert!(store.get(&nodes, &key(100)).is_some());
            take_disk_reads()
        })
        .join()
        .expect("the reader")
    });
    assert_eq!(theirs, DiskReads { blocks: 1, micros: 7 });
    assert_eq!(take_disk_reads(), DiskReads::default(), "another thread's read was told here unasked");
    add_disk_reads(theirs);
    add_disk_reads(theirs);
    assert_eq!(take_disk_reads(), DiskReads { blocks: 2, micros: 14 });
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
