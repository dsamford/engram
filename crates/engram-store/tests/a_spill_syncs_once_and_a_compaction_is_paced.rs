//! How a spill and a paged compaction reach the device (the val7 A/B,
//! 2026-10-05).
//!
//! A spilled segment is synced once, at its end, and never in pieces: each
//! piece's sync is a device flush the write-ahead log's sync queues behind,
//! and with spills synced every 32 MiB the log's slow syncs at 32 writing
//! clients were 72 to 90 a level against 8 to 15. A compacted segment keeps
//! its pieces and is now paced: unpaced and unsynced, a compaction flooded the
//! volume and the kernel's writeback throttle held every log sync behind it.
//!
//! What this file pins:
//!   1. A spill syncs each segment once and no piece, whatever the store's
//!      piece size.
//!   2. With no pacer installed a compaction asks none; with one, it hands
//!      the pacer every byte of the segment it writes, and no more.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{COMPACTION_PACED_BYTES, Store, StoredValue};

fn pfx() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::KV,
        partition: Partition(1),
    }
}

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-spill-pace-{}-{}-{}",
            tag,
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `n` keys of `width`-byte values, sealed every `per` keys.
fn fill(s: &Store, from: u32, n: u32, width: usize, per: u32) {
    for i in from..from + n {
        s.put(&pfx(), &i.to_be_bytes(), StoredValue::Plain(vec![(i % 251) as u8; width]))
            .expect("put");
        if (i + 1) % per == 0 {
            s.seal();
        }
    }
    s.seal();
}

fn count(t: &engram_observe::Trace, name: &str) -> u64 {
    t.counters().get(name).copied().unwrap_or(0)
}

#[test]
fn a_spill_syncs_each_segment_once_and_no_piece() {
    let dir = TmpDir::new("spill");
    let s = Store::new();
    fill(&s, 0, 100, 64, 50);
    let cache = s.into_paged(&dir.0, 8 << 20).expect("into_paged");
    // Pieces of 4 KiB: a segment written as a piece-synced bulk write would
    // sync dozens of times.
    s.set_background_sync_bytes(4 << 10);
    fill(&s, 1_000, 3_000, 200, 1_000);
    let (spilled, t) = engram_observe::with_trace(|| s.spill_sealed_into(&dir.0, &cache).expect("spill"));
    assert!(spilled >= 3, "the fixture spills several segments, each over the piece size: {spilled}");
    assert_eq!(count(&t, "store.bulk write synced a piece"), 0, "a spill synced a piece: {:?}", t.counters());
    assert_eq!(
        count(&t, "store.spill synced a segment once, at its end") as usize,
        spilled,
        "one sync a segment"
    );
    // And it reads back.
    assert_eq!(s.scan(&pfx()).len(), 3_100);
}

#[test]
fn a_compaction_hands_its_whole_output_to_the_pacer_and_none_without_one() {
    // ONE test for both directions: COMPACTION_PACED_BYTES is process-wide,
    // and nothing else in this file compacts.
    let unpaced = TmpDir::new("unpaced");
    let s = Store::new();
    fill(&s, 0, 2_000, 100, 400);
    let cache = s.into_paged(&unpaced.0, 8 << 20).expect("into_paged");
    s.set_write_pacer(None);
    let before = COMPACTION_PACED_BYTES.load(Ordering::Relaxed);
    s.compact_paged_to_dir(&unpaced.0, &cache).expect("compaction");
    assert_eq!(
        COMPACTION_PACED_BYTES.load(Ordering::Relaxed),
        before,
        "with no pacer installed, a compaction asks none"
    );

    let paced = TmpDir::new("paced");
    let s = Store::new();
    fill(&s, 0, 2_000, 100, 400);
    let cache = s.into_paged(&paced.0, 8 << 20).expect("into_paged");
    s.set_background_sync_bytes(8 << 10);
    let asked = Arc::new(AtomicU64::new(0));
    let calls = Arc::new(AtomicU64::new(0));
    {
        let (asked, calls) = (Arc::clone(&asked), Arc::clone(&calls));
        s.set_write_pacer(Some(Arc::new(move |n: u64| {
            asked.fetch_add(n, Ordering::Relaxed);
            calls.fetch_add(1, Ordering::Relaxed);
        })));
    }
    let before = COMPACTION_PACED_BYTES.load(Ordering::Relaxed);
    s.compact_paged_to_dir(&paced.0, &cache).expect("compaction");
    let full: u64 = std::fs::read_dir(&paced.0)
        .expect("dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with("-full.seg"))
        .map(|e| e.metadata().expect("meta").len())
        .sum();
    assert!(full > 0, "the compaction wrote its merged segment");
    assert_eq!(asked.load(Ordering::Relaxed), full, "the pacer is told every byte of the merged segment, once");
    assert_eq!(COMPACTION_PACED_BYTES.load(Ordering::Relaxed) - before, full);
    assert!(calls.load(Ordering::Relaxed) > 1, "paced chunk by chunk, not in one call at the end");
    assert_eq!(s.scan(&pfx()).len(), 2_000);
}
