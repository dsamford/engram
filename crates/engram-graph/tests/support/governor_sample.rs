//! The memory governor's sample, taken as the server's governor takes it
//! (engram-server's `memory-governor` thread): the bytes of the indexes
//! published since the last sample read, the process's resident memory and
//! the block cache's room published, and the bytes read taken back (ledger
//! L-2017). A test that stands in for the governor takes its samples here,
//! so an index an earlier test in the same binary published is not counted
//! against this one's builds, and its tests do not depend on their order.
//!
//! The figures are the process's: a test sets them under a lock of its own
//! and puts them back ([`Taken`]).
//!
//! Test code only; each test file that stands in for the governor includes
//! this file by path.

#![allow(dead_code)]

use std::sync::atomic::Ordering::{AcqRel, Acquire, Release};

use engram_graph::interp::{MEMORY_CACHE_ROOM_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};

/// Publish a sample of `rss_mb` resident with `cache_room_mb` of room the
/// block cache will take, as the governor publishes one: what was published
/// since the last sample is taken back, since this sample shows it.
pub fn sample(rss_mb: u64, cache_room_mb: u64) {
    let published = MEMORY_PUBLISHED_SINCE_SAMPLE.load(Acquire);
    MEMORY_RSS_MB.store(rss_mb, Release);
    MEMORY_CACHE_ROOM_MB.store(cache_room_mb, Release);
    let _ = MEMORY_PUBLISHED_SINCE_SAMPLE.fetch_update(AcqRel, Acquire, |b| Some(b.saturating_sub(published)));
}

/// The figures a sample sets, as they stood before a test's first, put back
/// when dropped.
pub struct Taken {
    rss_mb: u64,
    cache_room_mb: u64,
    published: u64,
}

impl Taken {
    /// The figures as they stand now.
    pub fn now() -> Taken {
        Taken {
            rss_mb: MEMORY_RSS_MB.load(Acquire),
            cache_room_mb: MEMORY_CACHE_ROOM_MB.load(Acquire),
            published: MEMORY_PUBLISHED_SINCE_SAMPLE.load(Acquire),
        }
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        MEMORY_RSS_MB.store(self.rss_mb, Release);
        MEMORY_CACHE_ROOM_MB.store(self.cache_room_mb, Release);
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(self.published, Release);
    }
}
