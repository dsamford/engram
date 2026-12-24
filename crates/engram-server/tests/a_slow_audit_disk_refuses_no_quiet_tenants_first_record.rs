#![allow(clippy::disallowed_methods)]
//! A slow audit disk refuses no quiet tenant's first record (remediation plan
//! M28; V12). The channel is shared out among the realms holding records: a
//! busy realm's share may hold at most the room divided by one more than the
//! shares holding records, and leaves as much free again, so a share arriving
//! with nothing held finds room — unless more shares arrive in one pass of
//! the trail than that free room, when the last to arrive is refused. A
//! quiet tenant's records are each such an arrival.
//!
//! Here the trail's every fsync takes 100 ms, and 2, 10 and 100 busy realms
//! each keep as many records waiting as their shares take — every refusal
//! retried a millisecond later — while a quiet realm makes one record at a
//! time, each its share's first, and waits for it. Each busy realm is held at
//! its share's bound, and the quiet realm is never refused.
//!
//! The bound is arithmetic, not timing: with the default queue of 4,096 a
//! quiet share can be left without room only once some 127 busy shares hold
//! records, each having filled its due before the next arrived. At 2, 10 and
//! 100 it cannot be, whatever order the busy realms take their records in.
//! `what_a_slow_disk_costs_the_audit_shares` measures past it.
//!
//! The canary: the same drive with 10 busy realms on a trail told
//! `aggregate(false)`, which charges no record to a share, so the busy realms
//! fill the channel between them — and the quiet realm's records must be
//! refused, or the assertion that none is could not fail.

#[path = "support/slow_disk.rs"]
mod slow_disk;
#[path = "support/trail.rs"]
mod trail;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use slow_disk::{Arrivals, Met, drive, offer, slow, stalled};

/// The quiet realm.
const QUIET: u32 = 9;
/// The quiet realm's records, one at a time.
const QUIET_RECORDS: usize = 15;
/// As many as a busy realm's share takes: the queue.
const GREEDY: usize = 4_096;

/// What `busy` realms and the quiet one met on a trail whose every fsync
/// takes 100 ms, its records charged to their shares (`aggregating`) or to
/// none: each busy realm's, how many of the quiet realm's records were
/// refused, and the trail's passes at their median, in milliseconds.
fn quiet_beside(busy: u32, aggregating: bool) -> (Vec<Met>, usize, usize, f64) {
    let d = trail::Dir::new("quiet");
    let a = trail::trail(&d, None);
    a.aggregate(aggregating);
    let passes = slow(&a, stalled);
    let arrivals = Arrivals::default();
    let stop = AtomicBool::new(false);
    let realms: Vec<u32> = (0..busy).map(|i| 100 + i).collect();
    let (met, quiet_refused) = std::thread::scope(|s| {
        let _stop = SetOnDrop(&stop);
        let driving = s.spawn(|| drive(&a, &realms, GREEDY, 8, &passes, &arrivals, &stop));
        // Every busy realm at its bound before the quiet realm starts.
        std::thread::sleep(Duration::from_millis(300));
        let mut refused = 0;
        for _ in 0..QUIET_RECORDS {
            match offer(&a, QUIET) {
                Ok(Some(ticket)) => {
                    assert!(
                        matches!(ticket.recv_timeout(Duration::from_secs(30)), Ok(Ok(_))),
                        "the quiet realm's record was taken and never made durable"
                    );
                }
                Ok(None) => unreachable!("a record of its own is never counted"),
                Err(_) => refused += 1,
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        stop.store(true, Ordering::Release);
        (driving.join().expect("the busy realms"), refused)
    });
    let ms = passes.intervals_ms();
    let mut sorted = ms.clone();
    sorted.sort_by(|x, y| x.total_cmp(y));
    let p50 = sorted.get(sorted.len() / 2).copied().unwrap_or(0.0);
    a.close();
    (met, quiet_refused, ms.len() + 1, p50)
}

#[test]
fn a_slow_audit_disk_refuses_no_quiet_tenants_first_record() {
    for busy in [2u32, 10, 100] {
        let (met, quiet_refused, passes, p50) = quiet_beside(busy, true);
        assert!(p50 >= 90.0, "with {busy} busy realms the trail's passes took {p50:.0} ms: the disk was not slow");
        let busy_refused: Vec<u64> = met.iter().map(|m| m.refused).collect();
        let at_bound = busy_refused.iter().filter(|r| **r > 0).count();
        println!(
            "{busy} busy realms: {passes} passes ({p50:.0} ms at p50); busy records taken {}, refused {} \
             ({at_bound} of {busy} realms held at their bound, {} to {} refusals each); the quiet realm's \
             {QUIET_RECORDS} first records refused {quiet_refused}",
            met.iter().map(|m| m.taken).sum::<u64>(),
            busy_refused.iter().sum::<u64>(),
            busy_refused.iter().min().copied().unwrap_or(0),
            busy_refused.iter().max().copied().unwrap_or(0),
        );
        assert!(at_bound > 0, "with {busy} busy realms none was held at its share's bound: nothing was tested");
        assert_eq!(
            quiet_refused, 0,
            "with {busy} busy realms on a trail whose fsync takes 100 ms, a quiet realm's first record was \
             refused {quiet_refused} times of {QUIET_RECORDS}"
        );
    }

    // The canary: no share-out, and the busy realms fill the channel.
    let (met, quiet_refused, passes, p50) = quiet_beside(10, false);
    println!(
        "the canary, 10 busy realms charged to no share: {passes} passes ({p50:.0} ms at p50); busy records \
         taken {}, refused {}; the quiet realm's {QUIET_RECORDS} first records refused {quiet_refused}",
        met.iter().map(|m| m.taken).sum::<u64>(),
        met.iter().map(|m| m.refused).sum::<u64>(),
    );
    assert!(p50 >= 90.0, "the canary's trail took {p50:.0} ms a pass: the disk was not slow");
    assert!(
        quiet_refused > 0,
        "the canary: with no record charged to a share, 10 busy realms left the quiet realm room for all \
         {QUIET_RECORDS} of its records, so this test's assertion that a share-out refuses none of them could \
         not fail"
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
