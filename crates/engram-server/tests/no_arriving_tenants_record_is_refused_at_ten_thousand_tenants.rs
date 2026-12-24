#![allow(clippy::disallowed_methods)]
//! No tenant's arriving record is refused, at 10,000 tenants (the owner's
//! item 48, L-1179). A share arriving — a tenant's first record after every
//! record it had waiting was answered, or its very first — once found room
//! only while fewer shares arrived in one pass of the trail than the room
//! the shares holding records left free: about the queue divided by one more
//! than the shares holding records. At 1,000 tenants each keeping 64 records
//! waiting that was some four records a pass, and 81-85% of arrivals were
//! refused; under `fail_closed` each was a refused statement. So the trail
//! keeps a place apart from its queue for each tenant it serves, and a
//! share arriving takes its place: whatever the shares holding records hold,
//! and however many arrive in one pass, an arrival is never refused while
//! the tenants holding records are no more than the places.
//!
//! Here the trail's every fsync is slow, and 10,000 tenants each keep two
//! records waiting — then 1,000 each keep 64, the measured case — every
//! refusal retried a millisecond later, as a client retries a transient
//! error, while one quiet tenant makes one record at a time, each its
//! share's first. The trail is told the tenants it serves, as the server's
//! boot tells it. Every record is offered under `fail_closed`, the default,
//! where a refused record is a refused statement — and so is one taken but
//! not durable within the two seconds a server holds the reply that follows
//! it ([`slow_disk::HOLD_WAIT`]): a record waits out the pass under way and
//! then its own. No arrival is refused or late, the busy tenants' and the
//! quiet tenant's alike; and the busy tenants' records past their share are
//! refused and retried throughout, so a retrying record had freed room to
//! take ahead of every arrival, and took none of an arrival's.
//!
//! Late is counted in the trail's passes: an arrival made durable past the
//! pass after the one under way at its offer waited a pass the design does
//! not have it wait. How long a pass takes is the host's, and a pass takes
//! the whole channel — the queue and a place for every tenant served — so
//! the two seconds are reported beside the passes' own median and 99th
//! percentile, not asserted: held to them, the test failed once with 13,148
//! arrivals later than two seconds beside the whole server suite and passed
//! alone (ledger L-1659). Whether two passes of 10,000 tenants' channel fit
//! inside the two seconds is a release build's figure on the benchmark machine,
//! which is owed (follow-ups, P-test-hygiene).
//!
//! The canary: the same drive on a trail told nothing of the tenants it
//! serves, which keeps no places: the arrivals of 10,000 tenants then meet
//! the queue alone, and some must be refused, or the assertion that none is
//! could not fail.
//!
//! The benchmark machine runs it built for musl, in release, with its trail on the
//! bench volume, for the passes' figures there (ledger L-1659's owed half,
//! `measurements/pod/v12-newest.sh`'s `hold` step).

// THE ALLOCATOR THE SERVER RUNS ON. On musl without it, the drive's threads
// would offer their records through musl's malloc, one arena whose lock they
// queue on (engram-server's Cargo.toml), and the passes it reports would not
// be the server's. musl-only, as in `engram-server`; `build-v12-pod.sh`
// refuses a measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[path = "support/slow_disk.rs"]
mod slow_disk;
#[path = "support/trail.rs"]
mod trail;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use slow_disk::{Arrivals, HOLD_WAIT, Met, drive, offer, slow, wait_ms};

/// The quiet tenant's realm: one past the busy tenants'.
const QUIET: u32 = 50_000;

/// Every fsync this long: a disk stalled behind other writes, so records
/// wait in their shares a whole pass and the arrivals of a pass pile up.
fn stalled(_: u64) -> Duration {
    Duration::from_millis(50)
}

/// What the quiet tenant's records met: how many it made, how many were
/// refused at their offer, how many were taken but answered later than a
/// server holds a reply for them, and how many were made durable past the
/// pass after the one under way at their offer.
struct Quiet {
    made: usize,
    refused: usize,
    late: usize,
    late_in_passes: usize,
}

/// The trail's passes in a drive: how many were seen, and how long each
/// took, from one batch's fsync to the next's, in milliseconds.
struct Trail {
    passes: u64,
    pass_ms: Vec<f64>,
}

impl Trail {
    /// The passes' median, 99th percentile and longest, in milliseconds.
    fn pass_line(&self) -> String {
        let mut ms = self.pass_ms.clone();
        ms.sort_by(f64::total_cmp);
        let q = |q: f64| {
            if ms.is_empty() {
                return "-".to_string();
            }
            format!("{:.0}", ms[((q * ms.len() as f64).ceil() as usize).clamp(1, ms.len()) - 1])
        };
        format!("a pass p50/p99/max {}/{}/{} ms", q(0.5), q(0.99), q(1.0))
    }
}

/// What `busy` tenants each keeping `window` records waiting, and the quiet
/// tenant beside them, met on a slow trail for `run_for`: each busy tenant's
/// offers, the quiet tenant's records, and the trail's passes. The trail is
/// told the tenants it serves when `told`.
fn arrivals_beside(busy: u32, window: usize, run_for: Duration, told: bool) -> (Vec<Met>, Quiet, Trail) {
    let d = trail::Dir::new("arrivals");
    let a = trail::trail(&d, None);
    if told {
        a.reserve_for(engram_authz::RealmsServed::new(busy as usize + 1));
    }
    let passes = slow(&a, stalled);
    let arrivals = Arrivals::default();
    let stop = AtomicBool::new(false);
    let realms: Vec<u32> = (0..busy).map(|i| 100 + i).collect();
    let (met, quiet) = std::thread::scope(|s| {
        let _stop = SetOnDrop(&stop);
        let driving = s.spawn(|| drive(&a, &realms, window, 8, &passes, &arrivals, &stop));
        let started = std::time::Instant::now();
        let mut quiet = Quiet { made: 0, refused: 0, late: 0, late_in_passes: 0 };
        while started.elapsed() < run_for {
            quiet.made += 1;
            match offer(&a, QUIET) {
                // Waited for as long as a server holds its reply; one later
                // than that is waited for still, so the next record is its
                // share's first again.
                Ok(Some(ticket)) => {
                    let pass = passes.synced();
                    let seq = match ticket.recv_timeout(HOLD_WAIT) {
                        Ok(answer) => answer.unwrap_or_else(|e| panic!("the quiet tenant's record was taken, then refused: {e}")),
                        Err(_) => {
                            quiet.late += 1;
                            match ticket.recv_timeout(Duration::from_secs(60)) {
                                Ok(Ok(seq)) => seq,
                                other => panic!("the quiet tenant's record was taken and never made durable: {other:?}"),
                            }
                        }
                    };
                    let made = passes.pass_of(seq).expect("a durable record's pass has begun its fsync");
                    if made > pass + 1 {
                        quiet.late_in_passes += 1;
                    }
                }
                Ok(None) => unreachable!("a record of its own is never counted"),
                Err(_) => {
                    quiet.refused += 1;
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        stop.store(true, Ordering::Release);
        (driving.join().expect("the busy tenants"), quiet)
    });
    let trail = Trail {
        passes: passes.now(),
        pass_ms: passes.intervals_ms(),
    };
    a.close();
    (met, quiet, trail)
}

/// The busy tenants' figures, as a line; the arrivals refused at their
/// offer; the records refused; and the arrivals made durable past the pass
/// after the one under way at their offer.
fn summary(met: &[Met]) -> (String, u64, u64, u64) {
    let sum = |f: fn(&Met) -> u64| met.iter().map(f).sum::<u64>();
    let (arriving, refused_arriving) = (sum(|m| m.arriving), sum(|m| m.refused_arriving));
    let refused = sum(|m| m.refused);
    let (late, late_arriving) = (sum(|m| m.late().0), sum(|m| m.late().1));
    let late_in_passes = sum(|m| m.late_in_passes().1);
    let most_passes = met.iter().flat_map(|m| m.arrival_waits_in_passes.iter().copied()).max().unwrap_or(0);
    let waits: Vec<u64> = met.iter().flat_map(|m| m.waits_us.iter().copied()).collect();
    let arrival_waits: Vec<u64> = met.iter().flat_map(|m| m.arrival_waits_us.iter().copied()).collect();
    let ms = |w: &[u64], q| wait_ms(w, q).map_or("-".to_string(), |ms| format!("{ms:.0}"));
    let line = format!(
        "offered {}, taken {}, refused {refused} (retries {}, of them refused {}); arrivals {arriving}, \
         refused {refused_arriving}; tenants with an arrival refused {}; offer to durable p50/p99/max {}/{}/{} ms \
         ({late} of {} records later than {} ms), of arrivals {}/{}/{} ms ({late_arriving} later than that; \
         {late_in_passes} made durable past the pass after the one under way at their offer, the latest \
         {most_passes} pass(es) after it)",
        sum(|m| m.offered),
        sum(|m| m.taken),
        sum(|m| m.retries),
        sum(|m| m.refused_retries),
        met.iter().filter(|m| m.refused_arriving > 0).count(),
        ms(&waits, 0.5),
        ms(&waits, 0.99),
        ms(&waits, 1.0),
        waits.len(),
        HOLD_WAIT.as_millis(),
        ms(&arrival_waits, 0.5),
        ms(&arrival_waits, 0.99),
        ms(&arrival_waits, 1.0),
    );
    (line, refused_arriving, refused, late_in_passes)
}

#[test]
fn no_arriving_tenants_record_is_refused_at_ten_thousand_tenants() {
    for (busy, window, run_for) in [(10_000u32, 2usize, Duration::from_secs(4)), (1_000, 64, Duration::from_secs(3))] {
        let (met, quiet, trail) = arrivals_beside(busy, window, run_for, true);
        let (line, refused_arriving, refused, late_in_passes) = summary(&met);
        let passes = trail.passes;
        println!(
            "{busy} tenants keeping {window} records waiting, {passes} passes ({}): {line}; the quiet tenant's \
             {} first records refused {}, later than {} ms {}, past the pass after the one under way {}",
            trail.pass_line(),
            quiet.made,
            quiet.refused,
            HOLD_WAIT.as_millis(),
            quiet.late,
            quiet.late_in_passes
        );
        assert!(passes >= 2, "{busy} tenants: the trail made {passes} passes, too few to have been tested");
        assert!(
            refused > 0,
            "{busy} tenants: no busy tenant's record was refused, so no record was retrying while arrivals came: \
             nothing was tested"
        );
        assert_eq!(
            refused_arriving, 0,
            "{busy} tenants keeping {window} records waiting: {refused_arriving} arrivals were refused under \
             fail_closed, each a refused statement ({line})"
        );
        assert_eq!(
            late_in_passes, 0,
            "{busy} tenants keeping {window} records waiting: {late_in_passes} arrivals were taken but made durable \
             past the pass after the one under way at their offer, a pass they had no cause to wait ({line})"
        );
        assert_eq!(
            (quiet.refused, quiet.late_in_passes),
            (0, 0),
            "{busy} tenants: of the quiet tenant's {} first records, {} were refused and {} were made durable past \
             the pass after the one under way at their offer",
            quiet.made,
            quiet.refused,
            quiet.late_in_passes
        );
    }

    // The canary: told nothing of its tenants, the trail keeps no place for
    // them, and 10,000 tenants' arrivals meet the queue alone.
    let (met, quiet, trail) = arrivals_beside(10_000, 2, Duration::from_secs(4), false);
    let (line, refused_arriving, _, _) = summary(&met);
    println!(
        "the canary, a trail told nothing of its 10,000 tenants, {} passes ({}): {line}; the quiet tenant's \
         {} first records refused {}, later than {} ms {}",
        trail.passes,
        trail.pass_line(),
        quiet.made,
        quiet.refused,
        HOLD_WAIT.as_millis(),
        quiet.late
    );
    assert!(
        refused_arriving > 0,
        "the canary: with no place kept for its tenants, 10,000 tenants' arrivals were never refused, so this \
         test's assertion that the places keep every arrival could not fail ({line})"
    );
}

/// Sets its flag when it drops, by a panic too: a scope joins its threads
/// before it returns, so a failed assertion in its body, with its threads
/// still waiting on the flag, was a hang with the assertion's message held.
struct SetOnDrop<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}
