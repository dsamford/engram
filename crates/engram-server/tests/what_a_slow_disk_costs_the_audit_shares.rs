#![allow(clippy::disallowed_methods)]
//! What a slow disk costs the audit trail's shares (remediation plan M28;
//! V12). The channel is shared out among the realms holding records: a share
//! may hold at most the room divided by one more than the shares holding
//! records, and one holding records leaves as much free again, so a share
//! arriving finds room — while no more shares arrive in one pass of the trail
//! than that free room. With the trail slow to drain and more arriving, the
//! last to arrive in a pass would be refused. This measures whether tenant
//! counts reach that under a slow disk: 10, 100, 1,000 and 10,000 tenants,
//! each a realm, each keeping 1 or 64 records waiting (a session, or 64 of
//! them, whose replies wait on one), on a trail whose fsync takes 100 ms
//! every time (stalled) or one time in fifty (a p99 of 100 ms), the default
//! queue of 4,096. Each in two arms of one binary (L-1179): the trail told
//! the tenants it serves, as the server's boot tells it, so it keeps a place
//! for each besides the queue (`places`); and told nothing, so every record
//! is shared out in the queue (`none`).
//!
//! For each: the records offered, taken and refused, the trail's own count
//! of share refusals (`SHARE_REFUSED`); the shares' arrivals — a tenant's
//! first offer after every record it had waiting was answered — with how
//! many were refused, during how many passes, and where in its pass a
//! refused arrival came among that pass's arrivals (the earliest, and the
//! median, as a fraction: 1.00 is the last to arrive); the retries refused
//! arrivals made, counted apart; and how many tenants had an arrival
//! refused. A pass is the time between two releases of the trail's records
//! (see `support/slow_disk.rs`), and as long as the time from one batch's
//! fsync to the next's, which the slow disk times: their p50 and p99, so a
//! run whose disk was not slow says so; the records the trail made durable
//! a pass, its drain; and what a pass cost each of them.
//!
//! Then how long a record taken waited to be durable, from its offer to its
//! answer — of the arrivals, p50 and p99, and of every record — and how many
//! records taken were answered later than the two seconds a server holds the
//! reply that follows one: under `fail_closed` each of those is a refused
//! statement, as surely as a record refused at its offer.
//!
//! Every tenant's first record is made, and made durable, before the timed
//! window, so its passes do not mint the tenants' pseudonyms and key the
//! subject table's realms; and the window runs for at least 12 passes, so the
//! pass quantiles rest on ten intervals or more.
//!
//! Last, the cause of a pass's cost: the 1,000 and 10,000 tenant rows with 64
//! records waiting again, places told, with the trail's count beacon every
//! 100 records (the default) and every 1,000,000.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[path = "support/slow_disk.rs"]
mod slow_disk;
#[path = "support/trail.rs"]
mod trail;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use engram_authz::RealmsServed;
use engram_server::audit::{AuditHandle, counters};
use slow_disk::{Arrivals, HOLD_WAIT, drive, offer, p99_100ms, slow, stalled, wait_ms};

/// A run's least length; it goes on until [`PASSES`] passes.
const RUN_FOR: Duration = Duration::from_millis(2_500);

/// The passes a run makes at least, so its pass quantiles rest on ten
/// intervals or more.
const PASSES: u64 = 12;

/// A run's most length, however few passes it made.
const RUN_AT_MOST: Duration = Duration::from_secs(60);

fn quantile(v: &[f64], q: f64) -> f64 {
    let mut v = v.to_vec();
    v.sort_by(|a, b| a.total_cmp(b));
    v[((q * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1]
}

/// One record of each realm in `realms` made durable: the first records,
/// which mint the tenants' pseudonyms, kept out of the timed window. Each is
/// offered again until it is taken.
fn warm(a: &AuditHandle, realms: &[u32]) {
    for chunk in realms.chunks(1_000) {
        let tickets: Vec<_> = chunk
            .iter()
            .map(|r| loop {
                match offer(a, *r) {
                    Ok(Some(t)) => break t,
                    Ok(None) => unreachable!("a record of its own is never counted"),
                    Err(_) => std::thread::sleep(Duration::from_millis(1)),
                }
            })
            .collect();
        for t in tickets {
            assert!(matches!(t.recv_timeout(Duration::from_secs(60)), Ok(Ok(_))), "a warming record was never durable");
        }
    }
}

/// One row of the table: `tenants` realms, each keeping `window` records
/// waiting, on a trail slowed by `delay`, told its tenants when `told`, with
/// `audit` added to its configuration.
fn row(disk: &str, delay: fn(u64) -> Duration, tenants: u32, window: usize, told: bool, audit: &str) -> String {
    let arm = if told { "places" } else { "none" };
    let d = trail::Dir::new("slow");
    let (a, _ring) = trail::trail_configured(&d, None, audit);
    if told {
        a.reserve_for(RealmsServed::new(tenants as usize));
    }
    let realms: Vec<u32> = (0..tenants).map(|i| 100 + i).collect();
    warm(&a, &realms);
    let passes = slow(&a, delay);
    let arrivals = Arrivals::default();
    let stop = AtomicBool::new(false);
    let refused_before = counters::SHARE_REFUSED.load(Ordering::Relaxed);
    let started = Instant::now();
    let met = std::thread::scope(|s| {
        let driving = s.spawn(|| drive(&a, &realms, window, 8, &passes, &arrivals, &stop));
        while (started.elapsed() < RUN_FOR || passes.now() < PASSES) && started.elapsed() < RUN_AT_MOST {
            std::thread::sleep(Duration::from_millis(20));
        }
        stop.store(true, Ordering::Release);
        driving.join().expect("the tenants")
    });
    let ran = started.elapsed();
    let share_refused = counters::SHARE_REFUSED.load(Ordering::Relaxed) - refused_before;
    let sum = |f: fn(&slow_disk::Met) -> u64| met.iter().map(f).sum::<u64>();
    let (offered, taken, refused) = (sum(|m| m.offered), sum(|m| m.taken), sum(|m| m.refused));
    let (retries, refused_retries) = (sum(|m| m.retries), sum(|m| m.refused_retries));
    let (late, late_arrivals) = (sum(|m| m.late().0), sum(|m| m.late().1));
    let waits: Vec<u64> = met.iter().flat_map(|m| m.waits_us.iter().copied()).collect();
    let arrival_waits: Vec<u64> = met.iter().flat_map(|m| m.arrival_waits_us.iter().copied()).collect();
    let ms = |w: &[u64], q| wait_ms(w, q).map_or("-".to_string(), |ms| format!("{ms:.0}"));
    let (all, per_pass) = arrivals.taken();
    let refused_arrivals: Vec<_> = all.iter().filter(|x| x.refused).collect();
    let passes_refusing: std::collections::BTreeSet<u64> = refused_arrivals.iter().map(|x| x.pass).collect();
    // Where a refused arrival came among its pass's arrivals, as a fraction:
    // 1.00 the last of them.
    let place = |x: &slow_disk::Arrival| x.rank as f64 / per_pass[&x.pass] as f64;
    let earliest = refused_arrivals
        .iter()
        .min_by(|x, y| place(x).total_cmp(&place(y)))
        .map_or("-".to_string(), |x| format!("{} of {}", x.rank, per_pass[&x.pass]));
    let places: Vec<f64> = refused_arrivals.iter().map(|x| place(x)).collect();
    let median = if places.is_empty() { "-".to_string() } else { format!("{:.2}", quantile(&places, 0.5)) };
    let refused_tenants = met.iter().filter(|m| m.refused_arriving > 0).count();
    let intervals = passes.intervals_ms();
    assert!(intervals.len() > 1, "{disk}, {tenants} tenants: the trail made {} passes", intervals.len() + 1);
    let (p50, p99) = (quantile(&intervals, 0.5), quantile(&intervals, 0.99));
    let slowest = if disk == "stalled" { p50 } else { p99 };
    assert!(slowest >= 90.0, "{disk}, {tenants} tenants: passes of {p50:.0}/{p99:.0} ms — the disk was not slow");
    let pass = format!("{p50:.0}/{p99:.0} ms");
    let refused_tenants = format!("{refused_tenants} of {tenants}");
    let refusing = format!("{} of {}", passes_refusing.len(), passes.now() + 1);
    let drained = taken / (passes.now() + 1);
    let per_record = if drained == 0 { 0.0 } else { p50 * 1e3 / drained as f64 };
    let arrival_wait = format!("{}/{} ms", ms(&arrival_waits, 0.5), ms(&arrival_waits, 0.99));
    let wait = format!("{}/{}/{} ms", ms(&waits, 0.5), ms(&waits, 0.99), ms(&waits, 1.0));
    let late = format!("{late_arrivals} / {late}");
    let line = format!(
        "  {disk:<9} {arm:<6} {tenants:>7} {window:>6}  {offered:>9} {taken:>9} {refused:>9} {share_refused:>9}  {:>8} {:>8} {refusing:>9} {earliest:>11} {median:>6}  {retries:>9} {refused_retries:>9}  {refused_tenants:>13}  {pass:>12}  {drained:>8} {per_record:>6.0}  {arrival_wait:>13} {wait:>18} {late:>13}  {:>5.1} s",
        all.len(),
        refused_arrivals.len(),
        ran.as_secs_f64(),
    );
    a.close();
    line
}

fn header() {
    println!(
        "  {:<9} {:<6} {:>7} {:>6}  {:>9} {:>9} {:>9} {:>9}  {:>8} {:>8} {:>9} {:>11} {:>6}  {:>9} {:>9}  {:>13}  {:>12}  {:>8} {:>6}  {:>13} {:>18} {:>13}  {:>7}",
        "disk",
        "arm",
        "tenants",
        "window",
        "offered",
        "taken",
        "refused",
        "share ref",
        "arrived",
        "arr. ref",
        "passes",
        "earliest",
        "median",
        "retries",
        "retr. ref",
        "tenants",
        "pass p50/99",
        "per pass",
        "us/rec",
        "arr. wait",
        "wait p50/99/max",
        "late arr/all",
        "ran"
    );
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_a_slow_disk_costs_the_audit_shares() {
    println!(
        "V12 — the audit shares under a slow disk, queue 4,096, at least {} ms and {PASSES} passes a run; a record \
         is late past {} ms:",
        RUN_FOR.as_millis(),
        HOLD_WAIT.as_millis()
    );
    header();
    let disks = [("stalled", stalled as fn(u64) -> Duration), ("p99 100ms", p99_100ms as fn(u64) -> Duration)];
    for (disk, delay) in disks {
        for tenants in [10u32, 100, 1_000, 10_000] {
            for (window, told) in [(1usize, true), (1, false), (64, true), (64, false)] {
                println!("{}", row(disk, delay, tenants, window, told, ""));
            }
        }
    }
    println!("The cause of a pass's cost: the trail's count beacon, every 100 records (the default) and every 1,000,000:");
    header();
    for (disk, delay) in disks {
        for tenants in [1_000u32, 10_000] {
            for (every, audit) in [("100", ""), ("1000000", "beacon_every = 1000000\n")] {
                println!("  beacon_every = {every}:");
                println!("{}", row(disk, delay, tenants, 64, true, audit));
            }
        }
    }
}
