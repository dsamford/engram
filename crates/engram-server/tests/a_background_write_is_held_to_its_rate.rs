#![allow(clippy::disallowed_methods)]
//! A bulk background write (a spilled or compacted segment, a compaction's
//! derived sidecar) is held to a byte rate
//! (`ServerConfig::background_write_mb_per_sec`). Unpaced, a sidecar's
//! gigabytes saturated the volume the WAL shares at every compaction's end and
//! writes stalled (measured on the bench, 2026-09-30); an unpaced compaction
//! did the same (val7, 2026-10-05). And the pace gives way to a stop, so a
//! close is never held behind it.

use std::time::{Duration, Instant};

use engram_server::{WriteRate, pace_delay};

const MB: u64 = 1_000_000;

#[test]
fn the_delay_is_whatever_the_bytes_run_ahead_of_the_rate() {
    assert_eq!(pace_delay(64 * MB, Duration::ZERO, 64 * MB), Duration::from_secs(1));
    assert_eq!(pace_delay(64 * MB, Duration::from_secs(1), 64 * MB), Duration::ZERO);
    assert_eq!(pace_delay(32 * MB, Duration::from_millis(250), 64 * MB), Duration::from_millis(250));
    // Behind the rate: no wait, and no credit taken from the past.
    assert_eq!(pace_delay(MB, Duration::from_secs(5), 64 * MB), Duration::ZERO);
}

#[test]
fn a_paced_writer_takes_at_least_its_bytes_over_the_rate() {
    // 40 MB at 100 MB/s: at least ~0.4 s, however fast the "writes" are.
    let rate = WriteRate::new(100 * MB);
    let t = Instant::now();
    for _ in 0..5 {
        rate.pace(8 * MB);
    }
    let took = t.elapsed();
    assert!(took >= Duration::from_millis(390), "40 MB at 100 MB/s took {took:?}");
    // An idle gap of more than a second starts a new window: no burst credit.
    std::thread::sleep(Duration::from_millis(1100));
    let t = Instant::now();
    rate.pace(10 * MB);
    assert!(t.elapsed() >= Duration::from_millis(95), "a fresh window paces its first chunk");
}

#[test]
fn a_paced_writer_stops_waiting_once_told_to_stop() {
    // 100 MB at 10 MB/s is a 10 s wait. Told to stop 100 ms in, the writer
    // returns within a slice of it.
    let rate = WriteRate::new(10 * MB);
    let t = Instant::now();
    rate.pace_until(100 * MB, &|| t.elapsed() >= Duration::from_millis(100));
    let took = t.elapsed();
    assert!(took >= Duration::from_millis(100), "it waited until told: {took:?}");
    assert!(took < Duration::from_millis(400), "told to stop, it stopped waiting: {took:?}");
    // Already stopping: no wait at all, and the bytes are still accounted.
    let t = Instant::now();
    rate.pace_until(100 * MB, &|| true);
    assert!(t.elapsed() < Duration::from_millis(50), "a stopping writer does not wait");
}
