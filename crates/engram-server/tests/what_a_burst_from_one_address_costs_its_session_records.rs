#![allow(clippy::disallowed_methods)]
//! What a burst of connections from one address costs its session records
//! on a slow audit disk (ledger L-923, L-939; remediation plan M28, M31).
//!
//! A connection's opening and closing are lazy records: dropped, and
//! counted (`LAZY_DROPPED`), when there is no room, so a worker never waits
//! on them. Since the unauthenticated share is divided among 64 groups of
//! addresses and each group among its peers, one peer's lazy records are
//! held to a small part of its group's (about 5 to 8 in flight at the
//! default queue). A driver's pool warming up, a program opening many
//! connections, or clients behind one NAT can then lose more of them while a
//! pass of the trail waits on its fsync. The drops are reported on the chain,
//! but the record of those sessions is incomplete.
//!
//! This measures how many: `N` connections (32 and 100), each offering its
//! opening record and then, after every opening, its closing one, as the
//! server offers them, all from one address against the same burst from `N`
//! addresses, each a peer of its own. The openings come at once, or 1 ms
//! apart, as a pool's handshakes land one after another; the closings come
//! at once. On a trail of the default queue (4,096)
//! whose fsync takes no added time, 5 ms with one in fifty taking 100 ms (a
//! p99 of 100 ms), or 100 ms every time (stalled). Each point five times, a
//! fresh trail each, its arms interleaved: a pass of the trail begins with a
//! denial a session waits for, the burst arrives during its fsync, and the
//! point ends when a second waited-for record behind the burst is durable.
//! Reported: the records offered, the lazy records dropped (median and
//! range), and the passes' intervals (p50 and p99), which say how slow the
//! disk was.
//!
//! The burst's records are charged as the server charges them, to the
//! unauthenticated share of the address each connection came from
//! (`AuditShare::unauthenticated`); the arms differ in that alone, and the
//! many-address arm's peers are asserted to be as many as its connections.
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

use std::sync::atomic::Ordering;
use std::time::Duration;

use engram_audit::AuditEvent;
use engram_bolt::AuditShare;
use engram_key::Realm;
use engram_server::audit::counters;
use slow_disk::{offer, p99_100ms, slow, stalled};

const ROUNDS: usize = 5;
const BURSTS: [usize; 2] = [32, 100];

/// The fsync each profile adds before a batch's sync, by the batch's number.
fn profile(name: &str) -> fn(u64) -> Duration {
    match name {
        "p99 100 ms" => p99_100ms,
        "stalled" => stalled,
        _ => |_| Duration::ZERO,
    }
}

/// The address connection `i` of a burst came from.
fn address(one: bool, i: usize) -> String {
    if one {
        "198.51.100.7".to_string()
    } else {
        // One address a group and peer apart from the next: a /24 each.
        format!("10.{}.{}.7", i / 250, i % 250)
    }
}

/// One point: on a fresh trail slowed as `disk` says, a waited-for record's
/// pass, a burst of `n` connections' openings, `gap` apart, and closings
/// during it from one address or `n`, and a waited-for record behind them. The lazy records
/// dropped, and the passes' intervals, ms.
fn point(disk: &str, n: usize, one: bool, gap: Duration) -> (u64, Vec<f64>) {
    let d = trail::Dir::new("burst");
    let a = trail::trail(&d, None);
    let passes = slow(&a, profile(disk));
    let dropped = counters::LAZY_DROPPED.load(Ordering::Relaxed);
    let first = offer(&a, 1).expect("the trail takes a record").expect("a ticket");
    for i in 0..n {
        let share = AuditShare::unauthenticated(&address(one, i));
        a.lazy_charged(share, Realm(0), Some(i as u64), AuditEvent::session_opened(true));
        if !gap.is_zero() {
            std::thread::sleep(gap);
        }
    }
    for i in 0..n {
        let share = AuditShare::unauthenticated(&address(one, i));
        a.lazy_charged(share, Realm(0), Some(i as u64), AuditEvent::SessionClosed);
    }
    let last = offer(&a, 2).expect("the trail takes a record").expect("a ticket");
    for t in [first, last] {
        t.recv_timeout(Duration::from_secs(30)).expect("answered").expect("durable");
    }
    let lost = counters::LAZY_DROPPED.load(Ordering::Relaxed) - dropped;
    let intervals = passes.intervals_ms();
    a.close();
    (lost, intervals)
}

fn quantile(v: &[f64], q: f64) -> f64 {
    let mut v = v.to_vec();
    v.sort_by(f64::total_cmp);
    v[((q * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1]
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_a_burst_from_one_address_costs_its_session_records() {
    for n in BURSTS {
        let peers: std::collections::BTreeSet<AuditShare> =
            (0..n).map(|i| AuditShare::unauthenticated(&address(false, i))).collect();
        assert_eq!(peers.len(), n, "the many-address arm's connections are not each a peer of its own");
    }
    println!(
        "L-923/L-939: N connections, each its opening and closing record (2N lazy records), from one address against N; \
         the default queue; {ROUNDS} points each, interleaved; lazy records dropped, median (range):"
    );
    for (pace, gap) in [("at once", Duration::ZERO), ("1 ms apart", Duration::from_millis(1))] {
        for disk in ["no delay", "p99 100 ms", "stalled"] {
            for n in BURSTS {
                burst(pace, gap, disk, n);
            }
        }
    }
}

/// One line of the report: `n` connections' records, `gap` apart, on a
/// `disk` trail, from one address against `n`.
fn burst(pace: &str, gap: Duration, disk: &str, n: usize) {
    let mut lost: [Vec<u64>; 2] = Default::default();
    let mut intervals: Vec<f64> = Vec::new();
    for round in 0..ROUNDS {
        let order: [bool; 2] = if round % 2 == 0 { [true, false] } else { [false, true] };
        for one in order {
            let (l, iv) = point(disk, n, one, gap);
            lost[usize::from(!one)].push(l);
            intervals.extend(iv);
        }
    }
    let show = |v: &[u64]| {
        let mut v = v.to_vec();
        v.sort_unstable();
        format!("{} ({}-{})", v[v.len() / 2], v[0], v[v.len() - 1])
    };
    let passes = if intervals.is_empty() {
        "no two passes to time".to_string()
    } else {
        format!("pass p50 {:.1} ms, p99 {:.1} ms", quantile(&intervals, 0.5), quantile(&intervals, 0.99))
    };
    println!(
        "  {pace:<10} {disk:<10} N = {n:>3}: one address {:<14} {n:>3} addresses {:<12} of {} offered; {passes}",
        show(&lost[0]),
        show(&lost[1]),
        2 * n
    );
}
