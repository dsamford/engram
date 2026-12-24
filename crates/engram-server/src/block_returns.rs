//! The block cache's sampled returns, served (ledger L-2503): the server
//! gives its paged store's cache its clock and its lever, exports the
//! cache's record as metrics, and writes the record's hourly line.
//!
//! The record itself is the store's
//! ([`engram_store::block_returns`]): which evicted blocks are read again,
//! after what eviction and how long away; which kinds of key the sampled
//! misses and evictions begin with; which statement shapes, by digest, miss
//! them and evict them; and how many distinct blocks an hour misses.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex, Weak};

use engram_store::block_returns::{
    EVICTED_BY, KIND_SERIES, READS, RETURN_CAUSES, ReturnsSnapshot, WITHIN, kind_label,
};
use engram_store::paged::{BlockCache, QueueBlocks};

/// The caches whose records are exported, held weakly, so a database
/// stopped drops out.
static CACHES: Mutex<Vec<Weak<BlockCache>>> = Mutex::new(Vec::new());

/// Serve `cache`'s record: measured with the server's clock unless `on` is
/// false (`--no-block-returns`), and exported from now on.
pub(crate) fn serve_cache(cache: &Arc<BlockCache>, on: bool) {
    cache.returns().set_enabled(on);
    cache.returns().set_clock(crate::unix_ms);
    let mut caches = CACHES.lock().unwrap_or_else(|e| e.into_inner());
    caches.retain(|c| c.strong_count() > 0);
    if !caches.iter().any(|c| c.upgrade().is_some_and(|c| Arc::ptr_eq(&c, cache))) {
        caches.push(Arc::downgrade(cache));
    }
}

/// The caches served now.
fn served() -> Vec<Arc<BlockCache>> {
    let mut caches = CACHES.lock().unwrap_or_else(|e| e.into_inner());
    caches.retain(|c| c.strong_count() > 0);
    caches.iter().filter_map(Weak::upgrade).collect()
}

/// The hour's line of `cache`'s record, and a fresh hour begun; `None` with
/// the measurement off. Digests, counts and fixed words only: a digest's
/// statement is read from `/statement-shapes`, under the reader identity.
pub(crate) fn hour_line(cache: &BlockCache) -> Option<String> {
    cache.returns().enabled().then(|| cache.returns().hour_turned().line())
}

/// Escape a label value for Prometheus text.
fn label(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

/// One metric of series labelled by more than one name: each sample's labels
/// as `(name, value)` pairs.
fn write_labelled(out: &mut String, name: &str, help: &str, kind: &str, samples: &[(Vec<(&str, &str)>, u64)]) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
    for (labels, v) in samples {
        let set: Vec<String> = labels.iter().map(|(k, val)| format!("{k}=\"{}\"", label(val))).collect();
        if set.is_empty() {
            let _ = writeln!(out, "{name} {v}");
        } else {
            let _ = writeln!(out, "{name}{{{}}} {v}", set.join(","));
        }
    }
}

/// The served caches' records, summed, as Prometheus text: nothing where no
/// paged store's cache is served.
pub(crate) fn render(out: &mut String) {
    let caches = served();
    if caches.is_empty() {
        return;
    }
    let mut s = ReturnsSnapshot::default();
    let mut q = QueueBlocks::default();
    for c in &caches {
        s.add(&c.returns_snapshot());
        let b = c.queue_blocks();
        q.probation += b.probation;
        q.main += b.main;
        q.ghost += b.ghost;
    }
    s.misses_sampled.resize(KIND_SERIES, 0);
    s.evictions_sampled.resize(KIND_SERIES, [0; 4]);
    // Every return series always shown: 2 reads x 3 causes x 5 buckets.
    let mut returns = Vec::new();
    for (r, read) in READS.iter().enumerate() {
        for (c, cause) in EVICTED_BY.iter().take(RETURN_CAUSES).enumerate() {
            for (w, within) in WITHIN.iter().enumerate() {
                returns.push((vec![("read", *read), ("evicted_by", *cause), ("within", *within)], s.returns[r][c][w]));
            }
        }
    }
    write_labelled(
        out,
        "engram_store_paged_block_returns_total",
        "Sampled blocks (1 in 64) read again after the block cache let them go, by the read that missed them (a point read, or a span scan), what let them go (a cut of the cache's target by the memory reclaim, probation dropping them unread, or the main queue's second chance spent) and how long they were away (under 1 minute, 10 minutes, 1 hour, 6 hours, or longer).",
        "counter",
        &returns,
    );
    write_labelled(
        out,
        "engram_store_paged_block_returns_forgotten_total",
        "Sampled evicted blocks the record let go of before they were read again, past its bound of the store's blocks over 64: what the returns cannot see.",
        "counter",
        &[(vec![], s.forgotten)],
    );
    write_labelled(
        out,
        "engram_store_paged_block_returns_recorded",
        "Sampled evicted blocks the record holds now, not yet read again.",
        "gauge",
        &[(vec![], s.away)],
    );
    // By kind: only the kinds seen, from a closed set.
    let misses: Vec<(Vec<(&str, &str)>, u64)> = s
        .misses_sampled
        .iter()
        .enumerate()
        .filter(|(_, n)| **n > 0)
        .map(|(k, n)| (vec![("kind", kind_label(k))], *n))
        .collect();
    write_labelled(
        out,
        "engram_store_paged_block_misses_sampled_total",
        "Sampled block-cache misses (1 in 64), point reads and span scans, by the kind of the block's first key; a kind seen once is always shown after.",
        "counter",
        &misses,
    );
    let mut evictions = Vec::new();
    for (k, row) in s.evictions_sampled.iter().enumerate() {
        if row.iter().all(|n| *n == 0) {
            continue;
        }
        for (c, cause) in EVICTED_BY.iter().enumerate() {
            evictions.push((vec![("kind", kind_label(k)), ("evicted_by", *cause)], row[c]));
        }
    }
    write_labelled(
        out,
        "engram_store_paged_block_evictions_sampled_total",
        "Sampled blocks (1 in 64) the block cache let go of, by the kind of the block's first key and what let them go: a cut, probation, the main queue, or their segment closing (a compaction replacing it).",
        "counter",
        &evictions,
    );
    write_labelled(
        out,
        "engram_store_paged_block_hits_total",
        "Block-cache hits of point reads: with engram_store_paged_block_misses_total, the cache's hit ratio.",
        "counter",
        &[(vec![], s.hits)],
    );
    write_labelled(
        out,
        "engram_store_paged_blocks",
        "Blocks the block cache holds now, by queue.",
        "gauge",
        &[(vec![("queue", "probation")], q.probation), (vec![("queue", "main")], q.main)],
    );
    write_labelled(
        out,
        "engram_store_paged_ghost_keys",
        "Keys of blocks probation let go of unread that the block cache remembers now: one read again while remembered goes to the main queue.",
        "gauge",
        &[(vec![], q.ghost)],
    );
    write_labelled(
        out,
        "engram_store_paged_blocks_missed_distinct_last_hour",
        "Distinct blocks the block cache missed in the last whole hour, estimated (a HyperLogLog, about 1.6% error): beside the misses, whether an hour misses the same blocks again and again or each once.",
        "gauge",
        &[(vec![], s.distinct_last_hour)],
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The served caches are the process's: one of these tests at a time.
    static ONE: Mutex<()> = Mutex::new(());

    #[test]
    fn a_served_caches_series_are_exported_and_a_dropped_ones_are_not() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let cache = BlockCache::new(1 << 20);
        serve_cache(&cache, true);
        let mut out = String::new();
        render(&mut out);
        for name in [
            "engram_store_paged_block_returns_total{read=\"point\",evicted_by=\"cut\",within=\"1m\"} ",
            "engram_store_paged_block_returns_total{read=\"scan\",evicted_by=\"main\",within=\"later\"} ",
            "engram_store_paged_block_returns_forgotten_total ",
            "engram_store_paged_block_returns_recorded ",
            "engram_store_paged_block_hits_total ",
            "engram_store_paged_blocks{queue=\"probation\"} ",
            "engram_store_paged_blocks{queue=\"main\"} ",
            "engram_store_paged_ghost_keys ",
            "engram_store_paged_blocks_missed_distinct_last_hour ",
        ] {
            assert!(out.contains(name), "{name} not in:\n{out}");
        }
        assert_eq!(out.matches("engram_store_paged_block_returns_total{").count(), 30);
        assert!(!out.contains("evicted_by=\"segment\",within"), "a segment's blocks never return");
        drop(cache);
        let mut out = String::new();
        render(&mut out);
        assert!(!out.contains("engram_store_paged_block_returns_total"), "{out}");
    }

    #[test]
    fn the_hour_line_is_none_with_the_measurement_off() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let cache = BlockCache::new(1 << 20);
        serve_cache(&cache, false);
        assert!(hour_line(&cache).is_none());
        cache.returns().set_enabled(true);
        let line = hour_line(&cache).expect("on");
        assert!(line.starts_with("block misses by shape (1 in 64 sampled):"), "{line}");
    }
}
