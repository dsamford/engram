//! A paged store's write-ahead log is checkpointed behind each spill, to the
//! boundary the spill names — and only a spill that writes a segment names
//! one. A checkpoint that failed (a full disk, a file in the way) left the
//! file holding every record below that boundary, a shredded tenant's after
//! its purge among them, until some later spill wrote a segment; a quiet
//! store wrote none. The boundary a failed checkpoint owes is kept
//! ([`Store::owed_checkpoint`]) for the server's next spill to try again,
//! and a checkpoint that reaches it clears it (the follow-up L-815).

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{Store, StoredValue};

#[test]
fn a_failed_checkpoint_is_owed_until_one_reaches_its_boundary() {
    let dir = std::env::temp_dir().join(format!("engram-owed-checkpoint-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let wal = dir.join("engram.wal");
    let (store, cache) = Store::open_paged_dir_with_wal(&dir, 1 << 20, &wal).expect("open");
    let px = KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) };
    for i in 0..10u8 {
        store.put(&px, &[i], StoredValue::Plain(vec![i])).expect("put");
    }
    store.seal();
    let (spilled, below) = store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
    let below = below.expect("the spill names a boundary");
    assert!(spilled > 0);
    assert_eq!(store.owed_checkpoint(), None, "nothing owed before a checkpoint failed");
    // A directory where the checkpoint writes the log's successor.
    let blocker = wal.with_extension("wal.rotating");
    std::fs::create_dir_all(&blocker).expect("a directory in the successor's place");
    store.checkpoint_wal(below).expect_err("a checkpoint the file system refuses");
    assert_eq!(store.owed_checkpoint(), Some(below), "the failed checkpoint's boundary is owed");
    // The next spill writes nothing, and names no boundary.
    assert_eq!(store.spill_sealed_into_reporting(&dir, &cache).expect("spill").0, 0);
    std::fs::remove_dir(&blocker).expect("the blocker gone");
    store.checkpoint_wal(below).expect("the owed checkpoint");
    assert_eq!(store.owed_checkpoint(), None, "a checkpoint that reached the boundary owes nothing");
    assert!(
        engram_log::Wal::read_anchor(&wal).is_some_and(|a| a.first_seq > 0),
        "the file starts past the spilled records"
    );
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
