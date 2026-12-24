#![allow(clippy::disallowed_methods)]
//! What the audit path costs a denial, at the trail itself (remediation plan
//! M28; §4, RP7: the denial path no worse than before M28), without the wire
//! around it. Two trails in one process: one counting repeated refusals and
//! charging every record to its share, as every trail does, and one told
//! `aggregate(false)`, the lever that takes every record on its own and
//! uncharged, as before M28. Arms interleaved, their order alternating by
//! round, medians of seven with ranges, each sample the p50 and p99 of
//! `PER_SAMPLE` records:
//!
//! - **a repetition, the call alone**: one actor's denial again, timed for
//!   the call that offers it — what the engine worker that makes it pays
//!   before it goes on. On: a SHA-256 of the actor, a shard lock, the tally
//!   counted. Off: a record put on the channel;
//! - **a repetition, to its record**: the same, and the wait for its record
//!   to be durable — what the denial's reply waits. On, there is none;
//! - **a first, to its record**: a denial its share's counting has not seen,
//!   and the wait for its record — a record in both arms, which on also costs
//!   the tally it starts and the record its share. Each sample's firsts are
//!   charged to a realm's share of their own, by principals the trail
//!   already holds a pseudonym for, so what is timed is the first and not a
//!   subject's minting;
//! - **an audited column's record**, the call alone and to its record: a
//!   record either way, charged to its realm's share only when on.
//!
//! Arm identity is asserted both ways on every repetition sample: on, every
//! repetition but one at most was counted (`REPEATS_COUNTED`) and at most two
//! records made; off, none was counted and every one was a record
//! (`RECORDS`). On every other sample nothing was counted, in either arm, and
//! a record was made of each. `SHARE_REFUSED` and `DURABLE_REFUSED` move in
//! no sample.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.

#[path = "support/audit_wire.rs"]
mod audit_wire;
#[path = "support/trail.rs"]
mod trail;

use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use audit_wire::{Counted, Shape, compare};
use engram_bolt::{AuditShare, Charge, Repeats};
use engram_key::Realm;
use engram_server::audit::AuditHandle;

const ROUNDS: usize = 7;
const PER_SAMPLE: usize = 200;
const WAIT: Duration = Duration::from_secs(30);

type Ticket = Receiver<Result<u64, String>>;

/// One record offered, by its number in a sample.
type Offer<'a> = Box<dyn FnMut(usize) -> Option<Ticket> + 'a>;

/// A denial by `who` of realm 7, charged to the share of realm `share`.
fn deny(a: &AuditHandle, share: u32, who: &str) -> Option<Ticket> {
    a.ticketed_charged(
        Charge {
            share: AuditShare::Realm(Realm(share)),
            repeats: Repeats::ByActor,
        },
        Realm(share),
        Some((Realm(7), "local", who)),
        Some(1),
        trail::denied(7),
    )
    .expect("a denial was refused")
}

/// `alice`'s read of realm 7's audited column.
fn read(a: &AuditHandle) -> Option<Ticket> {
    a.ticketed_charged(
        Charge::once(AuditShare::Realm(Realm(7))),
        Realm(7),
        Some((Realm(7), "local", "alice")),
        Some(2),
        trail::column_read(7),
    )
    .expect("an audited read was refused")
}

fn durable(t: Option<Ticket>) {
    if let Some(t) = t {
        assert!(matches!(t.recv_timeout(WAIT), Ok(Ok(_))), "a record was not made durable");
    }
}

/// `n` calls of `offer`, each timed for the call alone (`to_record` false),
/// its ticket waited on after the sample, or for the call and its wait.
fn sample(n: usize, to_record: bool, mut offer: impl FnMut(usize) -> Option<Ticket>) -> Vec<f64> {
    let mut held = Vec::new();
    let us = (0..n)
        .map(|i| {
            let started = Instant::now();
            let t = offer(i);
            if to_record {
                durable(t);
                return started.elapsed().as_secs_f64() * 1e6;
            }
            let took = started.elapsed().as_secs_f64() * 1e6;
            held.extend(t);
            took
        })
        .collect();
    for t in held {
        durable(Some(t));
    }
    us
}

const SHAPES: [&str; 5] = [
    "a repetition, the call alone",
    "a repetition, to its record (budget: no worse than off)",
    "an interval's first, to its record (budget: no worse than off)",
    "an audited column's record, the call alone",
    "an audited column's record, to its record",
];

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_audit_path_costs_a_denial() {
    let (d_on, d_off) = (trail::Dir::new("on"), trail::Dir::new("off"));
    let arms = [("on", trail::trail(&d_on, None)), ("off", trail::trail(&d_off, None))];
    arms[1].1.aggregate(false);
    let firsts: Vec<String> = (0..PER_SAMPLE).map(|i| format!("s{i}")).collect();
    // Warm each trail: eve's interval's first is taken here, so the samples'
    // denials repeat it; every first's principal is pseudonymised here, in a
    // share no sample uses.
    for (_, a) in &arms {
        sample(50, true, |_| deny(a, 7, "eve"));
        sample(PER_SAMPLE, true, |i| deny(a, 999, &firsts[i]));
        sample(50, true, |_| read(a));
    }
    let mut shapes: [[Shape; 5]; 2] = Default::default();
    for round in 0..ROUNDS {
        let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for i in order {
            let (name, a) = &arms[i];
            let n = PER_SAMPLE as u64;
            for (k, to_record) in [(0, false), (1, true)] {
                let before = Counted::now();
                let us = sample(PER_SAMPLE, to_record, |_| deny(a, 7, "eve"));
                let moved = before.moved();
                if i == 0 {
                    assert!(
                        moved.repeats + 1 >= n && moved.records <= 2,
                        "round {round}, arm {name}, {}: {moved:?} — the repetitions were not counted",
                        SHAPES[k]
                    );
                } else {
                    assert!(
                        moved.repeats == 0 && moved.records >= n,
                        "round {round}, arm {name}, {}: {moved:?} — the lever did not reach the trail",
                        SHAPES[k]
                    );
                }
                assert_eq!((moved.share_refused, moved.durable_refused), (0, 0), "round {round}, arm {name}");
                shapes[i][k].add(&us);
            }
            // Each round's firsts in a share of their own, so none of them
            // was seen in an earlier round's.
            let share = 1_000 + round as u32;
            let mut offers: [(usize, bool, Offer<'_>); 3] = [
                (2, true, Box::new(|j| deny(a, share, &firsts[j]))),
                (3, false, Box::new(|_| read(a))),
                (4, true, Box::new(|_| read(a))),
            ];
            for (k, to_record, offer) in offers.iter_mut() {
                let before = Counted::now();
                let us = sample(PER_SAMPLE, *to_record, offer);
                let moved = before.moved();
                assert!(
                    moved.repeats == 0 && moved.records >= n,
                    "round {round}, arm {name}, {}: {moved:?} — not a record of its own",
                    SHAPES[*k]
                );
                assert_eq!((moved.share_refused, moved.durable_refused), (0, 0), "round {round}, arm {name}");
                shapes[i][*k].add(&us);
            }
        }
    }
    println!("RP7 — the audit path at the trail, aggregation on against off, {PER_SAMPLE} records a sample, median of {ROUNDS} [range]:");
    for (k, what) in SHAPES.iter().enumerate() {
        compare(what, &shapes[0][k], &shapes[1][k]);
    }
    for (_, a) in arms {
        a.close();
    }
}
