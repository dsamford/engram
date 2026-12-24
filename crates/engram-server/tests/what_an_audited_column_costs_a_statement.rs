#![allow(clippy::disallowed_methods)]
//! What `AUDIT READS` costs a statement that returns its column (remediation
//! plan M30; V12, the budget: no more than 5% per audited column). One
//! server, one session, one graph: two columns encrypted under one key and
//! granted alike, `salary` read under `AUDIT READS` and `bonus` not, and the
//! same statement over each. Arms interleaved, their order alternating by
//! round, and medians of seven with ranges, each sample the p50 and p99 of
//! `PER_SAMPLE` statements:
//!
//! - **audited**: `RETURN n.salary` — the value goes out only with its
//!   record, so the reply waits until the record is durable;
//! - **unaudited**: `RETURN n.bonus` — the same decryption, and no record.
//!
//! Arm identity is asserted both ways on every sample by the trail's own
//! count of the records it made durable (`RECORDS`): at least one a
//! statement audited, none unaudited. `SHARE_REFUSED` and `DURABLE_REFUSED`
//! move in no sample, so no timing includes a refusal.
//!
//! The second arm restates the budget as the owner set it on 2026-10-17:
//! throughput at N concurrent audited sessions, and the audit trail's disk
//! syncs per audited statement, the chain's and the beacons file's
//! (`what_audited_reads_cost_at_n_sessions`).
//!
//! Both are measurements, not gates. Run each in release on its own, its name
//! the filter, since the trail's counters are process-wide and two samples
//! running at once would count each other's records (`support/audit_wire.rs`):
//!
//! - `cargo test --release -p engram-server --test
//!   what_an_audited_column_costs_a_statement -- --ignored --nocapture
//!   what_an_audited_column_costs_a_statement`
//! - `cargo test --release -p engram-server --test
//!   what_an_audited_column_costs_a_statement -- --ignored --nocapture
//!   what_audited_reads_cost_at_n_sessions`
//!
//! The one test that runs in the suite holds the second arm's count of syncs
//! to what the trail did
//! (`the_throughput_arm_counts_a_beacons_fsync_among_the_trails_syncs`).

#[path = "support/audit_wire.rs"]
mod audit_wire;

use std::sync::atomic::Ordering;

use audit_wire::{
    AUDITED, Counted, Dirs, Reply, Shape, UNAUDITED, close, config, config_audit, figure, median, run_n, seed, serve,
    session,
};
use engram_server::audit::counters;

const ROUNDS: usize = 7;
const PER_SAMPLE: usize = 200;
const WARMUP: usize = 50;

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_an_audited_column_costs_a_statement() {
    let dirs = Dirs::new("column");
    let addr = serve(config(&dirs, &[]), true);
    seed(addr);
    let mut alice = session(addr, "alice");
    let one = Reply::Rows(1);
    let arms = [("audited", AUDITED), ("unaudited", UNAUDITED)];
    for (_, q) in arms {
        run_n(&mut alice, q, WARMUP, &one);
    }
    let mut shapes: [Shape; 2] = Default::default();
    for round in 0..ROUNDS {
        let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for i in order {
            let (name, q) = arms[i];
            let before = Counted::now();
            let us = run_n(&mut alice, q, PER_SAMPLE, &one);
            let moved = before.moved();
            if i == 0 {
                assert!(
                    moved.records >= PER_SAMPLE as u64,
                    "round {round}, arm {name}: {moved:?} — an audited read made no record"
                );
            } else {
                assert_eq!(moved.records, 0, "round {round}, arm {name}: {moved:?} — an unaudited read made a record");
            }
            assert_eq!(
                (moved.repeats, moved.share_refused, moved.durable_refused),
                (0, 0, 0),
                "round {round}, arm {name}"
            );
            shapes[i].add(&us);
        }
    }
    println!("V12 — a statement returning an AUDIT READS column, against the same column unaudited, {PER_SAMPLE} a sample, median of {ROUNDS} [range]:");
    for (q, a, b) in [("p50", &shapes[0].p50, &shapes[1].p50), ("p99", &shapes[0].p99, &shapes[1].p99)] {
        let ratios: Vec<f64> = a.iter().zip(b).map(|(x, y)| (x / y - 1.0) * 100.0).collect();
        let (r, lo, hi) = median(&ratios);
        println!(
            "  {q}  audited {}   unaudited {}   audited over unaudited, per round {r:+.1}% [{lo:+.1}% .. {hi:+.1}%]  (budget +5%)",
            figure(median(a)),
            figure(median(b))
        );
    }
}

/// The concurrent audited sessions of the throughput arm.
const SESSIONS: [usize; 4] = [1, 4, 16, 32];
/// Statements each session runs in one sample of the throughput arm.
const PER_SESSION: usize = 40;
/// Rounds of the throughput arm, its arms interleaved and their order
/// alternating.
const THROUGHPUT_ROUNDS: usize = 5;

/// What `AUDIT READS` costs as its budget is restated (the owner's decision
/// of 2026-10-17, item 8; V12): an audited read's value goes out only once
/// its record is on disk, so the budget is one audit-trail disk sync per
/// audited statement, shared by every record in the same pass of the trail,
/// and it is measured as throughput at N concurrent audited sessions rather
/// than as one statement's latency.
///
/// One server, `alice` logged on N times over TLS, each session on a thread
/// of its own running `PER_SESSION` statements back to back: **audited**
/// (`RETURN n.salary`, a record each) against **unaudited** (`RETURN
/// n.bonus`, the same decryption and no record), at each N of `SESSIONS`,
/// arms interleaved with their order alternating by round. A sample is the
/// statements all N sessions answered over the wall time from the first send
/// to the last reply: statements a second.
///
/// Arm identity, both ways, on every sample: the audited arm made at least
/// one record a statement durable and synced the trail at least once and no
/// more than once a record (`RECORDS`, `BATCHES`); the unaudited arm made no
/// record. No sample includes a refusal (`SHARE_REFUSED`, `DURABLE_REFUSED`).
/// Beside the throughput the arm reports the trail's disk syncs per audited
/// statement — the budget's unit — as the chain's (`BATCHES`) and the beacons
/// file's (`BEACONS`) together and each apart, and the records each sync of
/// the chain carried. The batch that reaches `beacon_every` records publishes
/// a beacon before its replies go out, so those replies wait on both syncs
/// (`the_throughput_arm_counts_a_beacons_fsync_among_the_trails_syncs`). As
/// in `boltfloor --audited-reads`, the chain's sync before a beacon the clock
/// or a rotation publishes is not counted: no reply waits on it.
///
/// The trail is written under the directory `std::env::temp_dir()` names,
/// which the run prints: on a host whose volumes differ, `TMPDIR` (or `TEMP`
/// on Windows) chooses the volume the syncs are measured on.
///
/// A measurement, not a gate: run in release with `--ignored --nocapture`,
/// `cargo test --release -p engram-server --test
/// what_an_audited_column_costs_a_statement -- --ignored --nocapture
/// what_audited_reads_cost_at_n_sessions`.
#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_audited_reads_cost_at_n_sessions() {
    let dirs = Dirs::new("throughput");
    let addr = serve(config(&dirs, &[]), true);
    seed(addr);
    println!("V12 — AUDIT READS as throughput at N concurrent audited sessions; the trail is at {}", dirs.p("audit").display());
    let one = Reply::Rows(1);
    let arms = [("audited", AUDITED), ("unaudited", UNAUDITED)];
    for n in SESSIONS {
        let mut sessions: Vec<_> = (0..n).map(|_| session(addr, "alice")).collect();
        for s in &mut sessions {
            for (_, q) in arms {
                run_n(s, q, 5, &one);
            }
        }
        let mut rates: [Vec<f64>; 2] = [Vec::new(), Vec::new()];
        let (mut syncs, mut chain, mut beacons, mut carried) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for round in 0..THROUGHPUT_ROUNDS {
            let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
            for i in order {
                let (name, q) = arms[i];
                let (secs, moved) = sample(&mut sessions, q, &one);
                let statements = (n * PER_SESSION) as u64;
                if i == 0 {
                    assert!(
                        moved.records >= statements && moved.batches >= 1 && moved.batches <= moved.records,
                        "N={n}, round {round}, arm {name}: {moved:?} — {statements} audited reads"
                    );
                    let trail = trail_figures(&moved, statements);
                    syncs.push(trail.syncs);
                    chain.push(trail.chain);
                    beacons.push(trail.beacons);
                    carried.push(trail.carried);
                } else {
                    assert_eq!(moved.records, 0, "N={n}, round {round}, arm {name}: {moved:?} — an unaudited read made a record");
                }
                assert_eq!(
                    (moved.repeats, moved.share_refused, moved.durable_refused),
                    (0, 0, 0),
                    "N={n}, round {round}, arm {name}"
                );
                rates[i].push(statements as f64 / secs);
            }
        }
        let per_round: Vec<f64> = rates[0].iter().zip(&rates[1]).map(|(a, u)| a / u * 100.0).collect();
        let rate = |(m, lo, hi): (f64, f64, f64)| format!("{m:>9.0}/s [{lo:.0} .. {hi:.0}]");
        let (r, rlo, rhi) = median(&per_round);
        let per = |(m, lo, hi): (f64, f64, f64)| format!("{m:.3} [{lo:.3} .. {hi:.3}]");
        let (c, clo, chi) = median(&carried);
        println!(
            "  N={n:>3}  audited {}   unaudited {}   audited as a share of unaudited, per round {r:.1}% [{rlo:.1}% .. {rhi:.1}%]   \
             trail syncs per audited statement {} (the chain's {}, the beacons file's {})   \
             records per sync of the chain {c:.1} [{clo:.1} .. {chi:.1}]",
            rate(median(&rates[0])),
            rate(median(&rates[1])),
            per(median(&syncs)),
            per(median(&chain)),
            per(median(&beacons)),
        );
        for s in sessions {
            close(s);
        }
    }
}

/// One sample of the throughput arm: `q` run `PER_SESSION` times on each of
/// `sessions` at once, each on a thread of its own, every reply `expect`.
/// The wall time from the first send to the last reply, in seconds, and how
/// far the trail's counters moved meanwhile.
fn sample(sessions: &mut [engram_test_tls::Stream], q: &str, expect: &Reply) -> (f64, Counted) {
    let before = Counted::now();
    let started = std::time::Instant::now();
    std::thread::scope(|scope| {
        for s in sessions.iter_mut() {
            let expect = expect.clone();
            scope.spawn(move || run_n(s, q, PER_SESSION, &expect));
        }
    });
    (started.elapsed().as_secs_f64(), before.moved())
}

/// What an audited sample reports of the trail.
struct TrailFigures {
    /// The trail's disk syncs per audited statement, the chain's and the
    /// beacons file's together: the budget's unit.
    syncs: f64,
    /// The chain's part of `syncs`: its batches' syncs per audited statement.
    chain: f64,
    /// The beacons file's part of `syncs`: its beacons per audited statement.
    beacons: f64,
    /// The records each sync of the chain made durable.
    carried: f64,
}

/// The trail's figures for an audited sample of `statements` whose counters
/// moved by `moved`.
fn trail_figures(moved: &Counted, statements: u64) -> TrailFigures {
    let per_statement = |n: u64| n as f64 / statements as f64;
    TrailFigures {
        syncs: per_statement(moved.syncs()),
        chain: per_statement(moved.batches),
        beacons: per_statement(moved.beacons),
        carried: moved.records as f64 / moved.batches as f64,
    }
}

/// The throughput arm counts every disk sync an audited statement's reply
/// waits on (L-1651). The batch that reaches `beacon_every` records publishes
/// a beacon, one fsync of the beacons file, after its sync of the chain and
/// before its replies go out, so the budget's unit, the trail's syncs per
/// audited statement, is the chain's and the beacons file's together, as
/// `boltfloor --audited-reads` reads them from the server's metrics.
///
/// One session, a beacon at every sync (`beacon_every = 1`): each audited
/// read is a batch of its own and publishes a beacon of its own, so it pays
/// at least two syncs, and the arm must report at least two a statement.
/// The beacons are read straight from the trail's counter around the sample,
/// so the test holds the arm's figure to what the trail did.
#[test]
fn the_throughput_arm_counts_a_beacons_fsync_among_the_trails_syncs() {
    let dirs = Dirs::new("beacons");
    let addr = serve(config_audit(&dirs, "beacon_every = 1"), true);
    seed(addr);
    let one = Reply::Rows(1);
    let mut sessions = [session(addr, "alice")];
    run_n(&mut sessions[0], AUDITED, 5, &one);
    let published = counters::BEACONS.load(Ordering::Relaxed);
    let (_, moved) = sample(&mut sessions, AUDITED, &one);
    let beacons = counters::BEACONS.load(Ordering::Relaxed) - published;
    let statements = PER_SESSION as u64;
    assert!(
        moved.records >= statements && moved.batches >= statements && beacons >= statements,
        "{moved:?}, {beacons} beacons published: at one session with a beacon at every sync, each of the \
         {statements} audited reads is a batch and a beacon of its own"
    );
    let trail = trail_figures(&moved, statements);
    assert!(
        trail.syncs >= 2.0,
        "the arm reported {:.3} trail syncs per audited statement where each of the {statements} paid one of \
         the chain's and one of the beacons file's ({moved:?}, {beacons} beacons published)",
        trail.syncs
    );
    assert!(
        trail.chain >= 1.0 && trail.beacons >= 1.0,
        "the arm split its {:.3} syncs a statement as the chain's {:.3} and the beacons file's {:.3}, where each \
         audited read paid one of each",
        trail.syncs,
        trail.chain,
        trail.beacons
    );
    let [alice] = sessions;
    close(alice);
}
