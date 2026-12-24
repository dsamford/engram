#![allow(clippy::disallowed_methods)]
//! The memory governor takes back the bytes published since its last sample
//! only once the sample that shows them is published (ledger L-1975's
//! review).
//!
//! A range or composite build is judged against the governor's last sample
//! plus the indexes published since it, which the sample does not show yet
//! (`MEMORY_PUBLISHED_SINCE_SAMPLE`). The governor stored 0 there before it
//! read the process's memory, and stored the new sample only after the
//! read: a build judged in between saw the old sample and nothing published
//! since it, so everything published since the old sample was counted by
//! neither figure — the undercount L-1975 closes. Now the governor reads
//! what was published before it reads the process, publishes the sample,
//! and only then takes back exactly what it read: what is published during
//! the read stays counted until the next sample.
//!
//! No server is started: the governor's reader is this test's seam. It plays
//! the builds, one read at a time, and looks at the figure a build judged
//! during each read would count.

use std::sync::Mutex;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::AtomicU8;
use std::time::{Duration, Instant};

use engram_graph::interp::MEMORY_PUBLISHED_SINCE_SAMPLE;
use engram_server::ServerConfig;

const MIB: u64 = 1024 * 1024;

/// Where the reader's script stands: 0 not begun, 1 armed, then one step a
/// read, 5 done.
static STEP: AtomicU8 = AtomicU8::new(0);
/// What the published figure held at the reads after the first publish.
static SEEN: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// The governor's reader, and the builds publishing while it reads.
fn read() -> Option<usize> {
    let seen = || SEEN.lock().unwrap_or_else(|e| e.into_inner()).push(MEMORY_PUBLISHED_SINCE_SAMPLE.load(SeqCst));
    match STEP.load(SeqCst) {
        // A build publishes 7 MiB while this read runs: after the governor
        // read what was published, before this sample is published.
        1 => {
            let _ = MEMORY_PUBLISHED_SINCE_SAMPLE.fetch_add(7 * MIB, SeqCst);
        }
        // The next read: a build judged now counts the 7 MiB, which no
        // sample shows yet; another publishes 3 MiB meanwhile.
        2 => {
            seen();
            let _ = MEMORY_PUBLISHED_SINCE_SAMPLE.fetch_add(3 * MIB, SeqCst);
        }
        // The 3 MiB, until the sample after it shows them; then nothing.
        3 | 4 => seen(),
        _ => return Some(64 << 20),
    }
    STEP.fetch_add(1, SeqCst);
    Some(64 << 20)
}

/// WHILE THE GOVERNOR READS THE PROCESS, WHAT WAS PUBLISHED SINCE ITS LAST
/// SAMPLE IS STILL COUNTED, and what is published during the read stays
/// counted until the sample after. A build judged during the read saw 0
/// published beside the old sample: the bytes in neither figure.
#[test]
fn a_build_judged_while_the_governor_reads_still_counts_what_was_published_since_the_last_sample() {
    let mut cfg = ServerConfig::default();
    engram_server::govern_memory_reading(&mut cfg, Some(1 << 30), read);
    assert!(!cfg.memory_ceiling_unenforced && !cfg.memory_ceiling_off, "the ceiling is governed");
    STEP.store(1, SeqCst);
    let began = Instant::now();
    while STEP.load(SeqCst) < 5 {
        assert!(began.elapsed() < Duration::from_secs(10), "the governor took no four samples in 10 s");
        std::thread::sleep(Duration::from_millis(20));
    }
    let seen = SEEN.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(
        seen[0] >= 7 * MIB,
        "while the governor read the process, a build would have counted {} bytes published beside the old sample, \
         not the {} published since it: {seen:?}",
        seen[0],
        7 * MIB
    );
    assert!(
        seen[1] >= 3 * MIB,
        "what was published while the governor read the process was taken back before a sample showed it: {seen:?}"
    );
    assert_eq!(seen[2], 0, "the sample after the publish showed it, and it was still counted beside it: {seen:?}");
}
