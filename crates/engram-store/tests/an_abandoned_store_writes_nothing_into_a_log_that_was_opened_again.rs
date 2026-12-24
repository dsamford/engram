//! A store that has abandoned its log writes nothing into the file after
//! that — not even when it is dropped, long after another store opened the
//! same log and took writes of its own.
//!
//! # What this guards
//!
//! A database that closes releases its directory so it can be opened again,
//! and a handle to the closed database can outlive the close: a session
//! still in scope, a clone of the database nobody dropped. The store lives
//! as long as any of them does, and the store holds the log's buffered
//! writer.
//!
//! A buffered writer writes what it holds when it is dropped. Under group
//! commit a record is appended to the buffer and reaches the file at the
//! next sync; if the log failed first — the disk refused, or the database
//! was poisoned — that record is still in the buffer and was never
//! acknowledged to anyone. Dropped after the directory was reopened, the old
//! writer puts it into the file at ITS offset: on top of the first record
//! the new store wrote and acknowledged there. Both logs continue the same
//! chain from the same record, so the stale one is chain-valid, and the next
//! open replays it in place of the acknowledged one. An acknowledged write
//! is gone and one nobody was promised has appeared, with no error anywhere.
//!
//! [`Store::abandon_log`] is what a closing owner calls before the directory
//! is released: the buffer is discarded, the file is closed. The second arm
//! here is the control — the same sequence WITHOUT the call loses the
//! acknowledged write — so that this file cannot pass by never having
//! buffered anything.

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{Store, StoredValue};

fn prefix() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

struct TmpWal(std::path::PathBuf);

impl TmpWal {
    fn new(tag: &str) -> TmpWal {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "engram-wal-abandoned-{}-{}-{}.log",
            tag,
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&p);
        TmpWal(p)
    }
}

impl Drop for TmpWal {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// What the log holds once a store that failed with a record in its buffer
/// has been dropped AFTER a second store wrote to the same log.
struct After {
    /// The write made and synced before the failure.
    kept: Option<Vec<u8>>,
    /// The write the second store made and synced.
    acknowledged: Option<Vec<u8>>,
    /// The write the first store buffered and never synced.
    stale: Option<Vec<u8>>,
}

fn reopened(tag: &str, abandon: bool) -> After {
    let tmp = TmpWal::new(tag);
    let p = &tmp.0;

    let first = Store::open_wal(p).expect("open");
    first.set_group_commit(true);
    first.put(&prefix(), b"kept", StoredValue::Plain(vec![1])).expect("kept");
    first.sync_pending().expect("the first write is synced");

    // Appended, and still in the buffer: under group commit a record
    // reaches the file at the next sync, and there is not going to be one.
    first.put(&prefix(), b"stale", StoredValue::Plain(vec![9])).expect("buffered");
    assert!(first.has_unsynced(), "the second write is owed a sync, so it is still buffered");
    assert!(first.declare_durability_lost("the test's disk failure"));
    assert!(
        first.sync_pending().is_err(),
        "a failed log refuses the sync, so the record stays in the buffer"
    );

    if abandon {
        assert!(first.abandon_log("the owner closed"), "a store with a log abandons it");
        assert!(first.sync_pending().is_err(), "an abandoned log syncs nothing");
        assert!(first.durability_lost().is_some(), "and says why it takes no write");
    }

    // The directory is released and opened again, while `first` lives on.
    {
        let second = Store::open_wal(p).expect("the log opens again");
        assert_eq!(second.get(&prefix(), b"kept"), Some(vec![1]));
        assert_eq!(second.get(&prefix(), b"stale"), None, "the buffered record never reached the file");
        second
            .put(&prefix(), b"acknowledged", StoredValue::Plain(vec![2]))
            .expect("the second store writes");
        // The handle that outlived its close goes while the second store is
        // still open — the order a session left in scope produces.
        drop(first);
        assert_eq!(second.get(&prefix(), b"acknowledged"), Some(vec![2]));
    }

    let third = Store::open_wal(p).expect("the log opens a third time");
    After {
        kept: third.get(&prefix(), b"kept"),
        acknowledged: third.get(&prefix(), b"acknowledged"),
        stale: third.get(&prefix(), b"stale"),
    }
}

#[test]
fn a_store_dropped_after_its_log_was_reopened_leaves_the_new_writes_alone() {
    let after = reopened("abandoned", true);
    assert_eq!(after.kept, Some(vec![1]), "what was synced before the failure");
    assert_eq!(
        after.acknowledged,
        Some(vec![2]),
        "the write the second store acknowledged was overwritten by the first store's drop"
    );
    assert_eq!(
        after.stale, None,
        "a record nobody was told was durable reached the file after its store was abandoned"
    );
}

#[test]
fn the_control_without_the_call_loses_the_acknowledged_write() {
    // Not a property to keep: the proof that the test above has teeth. If
    // this one starts failing, a dropped store no longer writes its buffer
    // by some other means, and the test above should be re-proved against
    // whatever that is.
    let after = reopened("control", false);
    assert_eq!(after.kept, Some(vec![1]), "what was synced before the failure");
    assert!(
        after.acknowledged.is_none() || after.stale.is_some(),
        "without abandon_log the dropped store wrote nothing: this sequence no longer buffers a record, \
         so the test beside this one proves nothing (acknowledged {:?}, stale {:?})",
        after.acknowledged,
        after.stale
    );
}
