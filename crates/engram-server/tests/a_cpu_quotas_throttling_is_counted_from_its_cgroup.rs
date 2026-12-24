//! What a CPU quota holds the process back by is counted from the `cpu.stat`
//! of the nearest cgroup that sets it: `engram_cgroup_cpu_periods_total`,
//! `engram_cgroup_cpu_throttled_periods_total` and
//! `engram_cgroup_cpu_throttled_micros_total`.
//!
//! One thread more than the CPUs the quota allows, each kept busy, uses the
//! quota up within a period, and the cgroup waits for the next: its periods,
//! its throttled periods and the time it waited all rise. Where no cgroup
//! sets the process a CPU quota, or off Linux, the figures read 0 beside
//! `engram_cgroup_cpu_stat_readable` 0, and that is what is asserted there.
//!
//! Which cgroup is read, under cgroup v2 and v1, is held by the unit tests of
//! `cpu_time`.
//!
//! It keeps every CPU the quota allows busy, so it is left out of the
//! parallel run and run alone by `cargo xtask serial-tests`, after it. It
//! prints the branch it took: `THROTTLE-BRANCH quota` or
//! `THROTTLE-BRANCH no-quota`.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use engram_server::metrics::render;

const READABLE: &str = "engram_cgroup_cpu_stat_readable";
const PERIODS: &str = "engram_cgroup_cpu_periods_total";
const THROTTLED: &str = "engram_cgroup_cpu_throttled_periods_total";
const WAITED: &str = "engram_cgroup_cpu_throttled_micros_total";

/// The sample of the unlabelled metric `name` in the metrics `text`.
fn sample(text: &str, name: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.trim().parse().ok())
        .unwrap_or_else(|| panic!("no metric {name}"))
}

#[test]
#[ignore = "loads every CPU: run serially by `cargo xtask serial-tests`"]
fn threads_past_the_quota_are_throttled_and_the_throttling_is_counted() {
    let before = render(None);
    if sample(&before, READABLE) == 0 {
        for name in [PERIODS, THROTTLED, WAITED] {
            assert_eq!(sample(&before, name), 0, "{name}");
        }
        println!("THROTTLE-BRANCH no-quota: no cgroup sets this process a CPU quota here; the figures read 0");
        return;
    }
    println!("THROTTLE-BRANCH quota: a cgroup sets this process a CPU quota; its throttling is spun up and read");
    let figures = |text: &str| (sample(text, PERIODS), sample(text, THROTTLED), sample(text, WAITED));
    let (periods, throttled, waited) = figures(before.as_str());
    // The standard library's count is the quota rounded down to whole CPUs:
    // one thread more than it, each kept busy, is past the quota.
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get).min(64) + 1;
    let stop = Arc::new(AtomicBool::new(false));
    let spinners: Vec<_> = (0..threads)
        .map(|_| {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut x = 1u64;
                while !stop.load(Ordering::Relaxed) {
                    x = std::hint::black_box(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1));
                }
                x
            })
        })
        .collect();
    // Spun only until the throttling shows, never more than 30 s.
    let deadline = Instant::now() + Duration::from_secs(30);
    let after = loop {
        std::thread::sleep(Duration::from_millis(50));
        let now = figures(render(None).as_str());
        if (now.1 > throttled && now.2 > waited) || Instant::now() >= deadline {
            break now;
        }
    };
    stop.store(true, Ordering::Relaxed);
    for spinner in spinners {
        spinner.join().expect("a spinner");
    }
    println!(
        "THROTTLE-FIGURES {threads} busy threads: periods, throttled periods, throttled us from {:?} to {after:?}",
        (periods, throttled, waited)
    );
    assert!(after.0 > periods, "{threads} busy threads for up to 30 s passed no period of the quota: {after:?}");
    assert!(
        after.1 > throttled && after.2 > waited,
        "{threads} busy threads, past the quota, were throttled in no period: from {:?} to {after:?}",
        (periods, throttled, waited)
    );
}
