//! Bulk background writes: how a file that is not the write-ahead log
//! reaches the device without holding up the log's own sync.
//!
//! Every commit is acknowledged only after the write-ahead log's sync, and a
//! sync waits for the log's own records to reach the device behind whatever
//! else is queued there. A bulk file left to the page cache queues everything
//! written since its last sync, and the log's sync then waits for all of it:
//! a whole segment, or a sidecar's tens of megabytes. So a bulk write here is
//! handed to the file in PIECES, each synced before the next is written. The
//! log's sync then finds at most one piece ahead of it. The piece size is a
//! trade: each piece's sync is a device flush that the log's own sync queues
//! behind, so a smaller piece shortens the longest wait behind a bulk write
//! and slows every commit while one runs, and a larger piece does the
//! reverse. Each piece is also handed to the pacer ([`crate::Store::set_write_pacer`]), which may hold the
//! writer to a byte rate.
//!
//! The writers that go through here: a compacted segment, the derived sidecar
//! a compaction persists, the range-index sidecar and the retrieval sidecar,
//! each in pieces ([`crate::Store::bulk_write`] gives a store's setting); and a
//! spilled segment, which is paced the same way but synced once, at its end
//! ([`crate::Store::spill_bulk_write`]): it is small, and every piece's sync
//! is a flush the log's sync waits behind.

use std::io::Write;

use crate::WritePacer;

/// A bulk background write's pieces are synced every this many bytes, unless
/// the store is told otherwise ([`crate::Store::set_background_sync_bytes`]).
pub const DEFAULT_BACKGROUND_SYNC_BYTES: u64 = 32 << 20;

/// How a bulk background write reaches the device. See the module.
#[derive(Clone, Default)]
pub struct BulkWrite {
    /// Sync after every this many bytes. `0` leaves every sync to the end of
    /// the file, which its writer makes.
    pub sync_bytes: u64,
    /// Told each piece's size as it is written; may block to hold the writer
    /// to a rate. `None` leaves the write unpaced.
    pub pacer: Option<WritePacer>,
}

impl std::fmt::Debug for BulkWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BulkWrite")
            .field("sync_bytes", &self.sync_bytes)
            .field("paced", &self.pacer.is_some())
            .finish()
    }
}

impl BulkWrite {
    /// Synced every `sync_bytes`, unpaced.
    pub fn synced_every(sync_bytes: u64) -> BulkWrite {
        BulkWrite {
            sync_bytes,
            pacer: None,
        }
    }

    /// The largest piece a writer should hand the file at once: the sync
    /// cadence, or `cap` when it is smaller or when there is no cadence. A
    /// piece bigger than the cadence would queue more than one cadence's
    /// bytes before its sync.
    pub fn piece_bytes(&self, cap: usize) -> usize {
        match usize::try_from(self.sync_bytes) {
            Ok(0) => cap.max(1),
            Ok(n) => n.min(cap).max(1),
            Err(_) => cap.max(1),
        }
    }

    /// Hand `n` bytes just written to the pacer, if there is one.
    pub fn pace(&self, n: u64) {
        if let Some(p) = &self.pacer {
            p(n);
        }
    }

    /// Write all of `bytes` to `file` at its position, in pieces of at most
    /// the cadence, each paced, and each but the last synced. The last is the
    /// writer's to sync with the file: a writer syncs its file at its end,
    /// and a second sync of the same bytes would cost a device flush for
    /// nothing.
    pub fn write_all(&self, file: &mut std::fs::File, bytes: &[u8]) -> std::io::Result<()> {
        let piece = self.piece_bytes(bytes.len());
        let mut written = 0usize;
        for p in bytes.chunks(piece) {
            file.write_all(p)?;
            written += p.len();
            self.pace(p.len() as u64);
            if self.sync_bytes > 0 && written < bytes.len() {
                file.sync_data()?;
                engram_observe::counted!("store.bulk write synced a piece");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("engram_bulk_{}_{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        dir.join("f")
    }

    #[test]
    fn every_byte_is_written_once_in_order_and_every_piece_is_paced() {
        let path = temp("order");
        let bytes: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let paced = Arc::new(AtomicU64::new(0));
        let calls = Arc::new(AtomicU64::new(0));
        let (p, c) = (Arc::clone(&paced), Arc::clone(&calls));
        let bulk = BulkWrite {
            sync_bytes: 1_000,
            pacer: Some(Arc::new(move |n: u64| {
                p.fetch_add(n, Ordering::Relaxed);
                c.fetch_add(1, Ordering::Relaxed);
            })),
        };
        let mut f = std::fs::File::create(&path).expect("create");
        bulk.write_all(&mut f, &bytes).expect("write");
        drop(f);
        assert_eq!(std::fs::read(&path).expect("read"), bytes, "the file is the bytes, in order");
        assert_eq!(paced.load(Ordering::Relaxed), 10_000, "every byte was paced once");
        assert_eq!(calls.load(Ordering::Relaxed), 10, "in pieces of the cadence");
    }

    #[test]
    fn a_piece_is_never_bigger_than_the_cadence_and_no_cadence_is_one_piece() {
        assert_eq!(BulkWrite::synced_every(2 << 20).piece_bytes(8 << 20), 2 << 20);
        assert_eq!(BulkWrite::synced_every(16 << 20).piece_bytes(8 << 20), 8 << 20, "capped by the writer");
        assert_eq!(BulkWrite::synced_every(0).piece_bytes(8 << 20), 8 << 20, "no cadence: the writer's own piece");
        assert_eq!(BulkWrite::synced_every(0).piece_bytes(0), 1, "never a zero-byte piece");
    }

    #[test]
    fn without_a_cadence_the_whole_file_is_one_write() {
        let path = temp("whole");
        let bytes = vec![7u8; 5_000];
        let calls = Arc::new(AtomicU64::new(0));
        let c = Arc::clone(&calls);
        let bulk = BulkWrite {
            sync_bytes: 0,
            pacer: Some(Arc::new(move |_| {
                c.fetch_add(1, Ordering::Relaxed);
            })),
        };
        let mut f = std::fs::File::create(&path).expect("create");
        bulk.write_all(&mut f, &bytes).expect("write");
        drop(f);
        assert_eq!(std::fs::read(&path).expect("read"), bytes);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }
}
