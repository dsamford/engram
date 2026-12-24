//! `AUDIT READS` as the owner restated its budget (2026-10-17, item 8;
//! remediation plan V12, ledger L-1178 and L-1469), read from a server this
//! process did not boot: `boltfloor --audited-reads`.
//!
//! # What it measures
//!
//! An audited read's value goes out only once its record is on disk, so the
//! budget is one audit-trail disk sync per audited statement, shared by every
//! record in the same pass of the trail, measured as throughput at N
//! concurrent audited sessions. Both halves are read here from one server, in
//! the posture it runs in. N sessions, each connected and logged on before
//! the clock starts and each on a thread of its own, run a statement that
//! reads a column under `AUDIT READS`, back to back. A sample is the
//! statements all N answered over the wall time from the first send to the
//! last reply, beside how far the trail's own counters moved while it ran,
//! read from the server's metrics endpoint before and after it:
//! `engram_audit_records_total` (records made durable),
//! `engram_audit_batches_total` (batches appended and synced, one fsync of the
//! chain each, however many records it carries) and
//! `engram_audit_beacons_total` (beacons published, one fsync of the beacons
//! file each). The trail's syncs are the chain's and the beacons' together,
//! and the syncs per audited statement are the budget's unit.
//!
//! # What the count shows, and what it cannot
//!
//! A pass of the trail syncs its chain once for every record it holds, and
//! each audited statement makes a record (one for each audited column it
//! returns), so the chain's syncs are at most one a statement by
//! construction: they pass one only when records other than the statements'
//! own land in passes of their own. What else an audited reply waits on is a
//! beacon: the pass that reaches `beacon_every` records (100 by default)
//! publishes one, an fsync of the beacons file, before its replies go out. So
//! at one session a round of forty statements that reaches a beacon pays 41
//! syncs. The budget is judged on the chain's syncs, at most one a statement
//! ([`AtN::within_one_sync_a_statement`]), and the beacons' are reported
//! apart: the owner accepted about 1.01 syncs a statement with the beacons
//! counted (2026-10-20, ledger L-1668), so a reading with no more than a
//! beacon in [`BEACON_EVERY_ACCEPTED`] records meets the budget by that
//! acceptance ([`AtN::beacons_within_the_acceptance`]). Summed, one beacon
//! in a round of forty read as the budget breached, which it is not. That
//! line checks the trail's grouping and its beacons; it is not an
//! independent measure of the budget. The budget's sharing shows in the
//! records each sync of the chain carried, and its cost in the statements a
//! second at each N.
//!
//! Not counted: a beacon published outside a pass, by the clock (once a
//! beacon interval, a minute by default, while the trail advances) or by a
//! rotation, syncs the chain once more before it, after the replies it
//! follows went out; the first beacon of a new beacons file syncs its
//! directory; and the subject table, written on the pass that changes it, is
//! the trail's too.
//!
//! # One posture, and no arm
//!
//! The benchmark machine measures the newest build once, in the production posture,
//! with no A/B (the owner's direction of 2026-10-18). The trail's syncs are
//! counted by the server itself, and the throughput at N is the posture's
//! own figure, so this reading needs no second server and compares nothing
//! with anything. The A/B of the same reads against the same column
//! unaudited, in one process, is engram-server's
//! `what_audited_reads_cost_at_n_sessions`.
//!
//! # A sample is quoted only if every read it timed was audited
//!
//! With no arm to tell it apart from, a sample is held to what an audited
//! read does on the server, and refused, and the run with it (a refused run
//! hands back no sample, those taken before the refusal included), when:
//!
//! - a statement returned no row: it read no value, so it made no record;
//! - fewer records were made durable than statements were answered: the
//!   statement reads no column under `AUDIT READS`, or the trail did not
//!   record its reads;
//! - the trail synced no batch, or more batches than records;
//! - a record was refused while it ran, at its deadline or for its share
//!   (`engram_audit_durable_refused_total`,
//!   `engram_audit_share_refused_total`): a sample that timed refusals would
//!   read as a fast trail.
//!
//! The counters are the whole server's. A run measures a server nothing else
//! is using, since another client's records would be counted as the run's.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Barrier;
use std::time::{Duration, Instant};

use engram_bolt::client::Client;

use crate::floor::{self, Target};

/// Records made durable.
const RECORDS: &str = "engram_audit_records_total";
/// Batches appended and synced, one fsync of the chain each.
const BATCHES: &str = "engram_audit_batches_total";
/// Beacons published, one fsync of the beacons file each.
const BEACONS: &str = "engram_audit_beacons_total";

/// The records a beacon follows under the owner's acceptance (2026-10-20,
/// ledger L-1668: "1.01 seems fine"): one beacon in a hundred records,
/// `beacon_every`'s default, about 0.01 syncs a statement beside the chain's.
/// A round may hold one beacon more than its records make due, where it
/// straddles one; past that the beacons are not what was accepted, and the
/// reading says so.
pub const BEACON_EVERY_ACCEPTED: u64 = 100;
/// Durable events not recorded before their deadline.
const DURABLE_REFUSED: &str = "engram_audit_durable_refused_total";
/// Records refused because their own share of the channel was full.
const SHARE_REFUSED: &str = "engram_audit_share_refused_total";

/// How long one read of the metrics endpoint may take: its listener answers
/// one request at a time, each within five seconds of its accept.
const SCRAPE_WITHIN: Duration = Duration::from_secs(10);

/// The audit trail's counters, as a server's metrics endpoint exports them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Trail {
    /// `engram_audit_records_total`: records made durable.
    pub records: u64,
    /// `engram_audit_batches_total`: batches appended and synced, one fsync
    /// of the chain each.
    pub batches: u64,
    /// `engram_audit_beacons_total`: beacons published, one fsync of the
    /// beacons file each.
    pub beacons: u64,
    /// `engram_audit_durable_refused_total`: durable events not recorded
    /// before their deadline.
    pub durable_refused: u64,
    /// `engram_audit_share_refused_total`: records refused because their own
    /// share of the channel was full.
    pub share_refused: u64,
}

impl Trail {
    /// How far each counter moved since `before`.
    pub fn since(&self, before: &Trail) -> Trail {
        Trail {
            records: self.records.saturating_sub(before.records),
            batches: self.batches.saturating_sub(before.batches),
            beacons: self.beacons.saturating_sub(before.beacons),
            durable_refused: self.durable_refused.saturating_sub(before.durable_refused),
            share_refused: self.share_refused.saturating_sub(before.share_refused),
        }
    }
}

/// The trail's counters in a metrics endpoint's text, each refused by name
/// when it is missing or is not a count: a server that exports none of them
/// is not one whose trail can be counted.
pub fn parse_trail(text: &str) -> Result<Trail, String> {
    let read = |name: &str| -> Result<u64, String> {
        let value = text
            .lines()
            .find_map(|l| l.split_once(' ').filter(|(n, _)| *n == name).map(|(_, v)| v.trim()))
            .ok_or_else(|| format!("the metrics hold no {name}: not an engram server's, or one that does not count its audit trail"))?;
        value.parse().map_err(|_| format!("the metrics' {name} is `{value}`, not a count"))
    };
    Ok(Trail {
        records: read(RECORDS)?,
        batches: read(BATCHES)?,
        beacons: read(BEACONS)?,
        durable_refused: read(DURABLE_REFUSED)?,
        share_refused: read(SHARE_REFUSED)?,
    })
}

/// The trail's counters, read from the metrics endpoint at `addr` (a
/// server's `metrics_addr`, which production serves on loopback, in plain
/// HTTP by that listener's own rule).
pub fn scrape(addr: &str) -> Result<Trail, String> {
    let fail = |e: &dyn std::fmt::Display| format!("the metrics endpoint at {addr}: {e}");
    let to = addr
        .to_socket_addrs()
        .map_err(|e| fail(&e))?
        .next()
        .ok_or_else(|| fail(&"the address resolves to nothing"))?;
    let mut s = TcpStream::connect_timeout(&to, SCRAPE_WITHIN).map_err(|e| fail(&e))?;
    s.set_read_timeout(Some(SCRAPE_WITHIN)).map_err(|e| fail(&e))?;
    s.set_write_timeout(Some(SCRAPE_WITHIN)).map_err(|e| fail(&e))?;
    s.write_all(format!("GET /metrics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes())
        .map_err(|e| fail(&e))?;
    let mut answer = String::new();
    s.read_to_string(&mut answer).map_err(|e| fail(&e))?;
    let (head, body) = answer.split_once("\r\n\r\n").ok_or_else(|| fail(&"an answer with no HTTP head"))?;
    let status = head.lines().next().unwrap_or("");
    if status.split_whitespace().nth(1) != Some("200") {
        return Err(fail(&format!("answered `{status}`")));
    }
    parse_trail(body).map_err(|e| fail(&e))
}

/// One sample: N sessions' statements, the wall time they took, and how far
/// the trail moved while they ran.
#[derive(Debug, Clone, Copy)]
pub struct Sample {
    /// The concurrent sessions, N.
    pub sessions: usize,
    /// The round it was taken in, from 0.
    pub round: usize,
    /// Statements answered, every session's.
    pub statements: u64,
    /// From the first send to the last reply, in seconds.
    pub secs: f64,
    /// How far the trail's counters moved.
    pub trail: Trail,
}

impl Sample {
    /// Audited statements a second, every session's.
    pub fn per_s(&self) -> f64 {
        if self.secs > 0.0 { self.statements as f64 / self.secs } else { 0.0 }
    }

    /// The trail's syncs: each pass's of the chain and each beacon's of the
    /// beacons file.
    pub fn syncs(&self) -> u64 {
        self.trail.batches + self.trail.beacons
    }

    /// The trail's syncs per audited statement, the chain's and the
    /// beacons' together.
    pub fn syncs_per_statement(&self) -> f64 {
        if self.statements > 0 { self.syncs() as f64 / self.statements as f64 } else { 0.0 }
    }

    /// The chain's syncs per audited statement: the budget's unit, at most
    /// one.
    pub fn chain_syncs_per_statement(&self) -> f64 {
        if self.statements > 0 { self.trail.batches as f64 / self.statements as f64 } else { 0.0 }
    }

    /// The beacons file's syncs per audited statement, reported apart from
    /// the chain's.
    pub fn beacon_syncs_per_statement(&self) -> f64 {
        if self.statements > 0 { self.trail.beacons as f64 / self.statements as f64 } else { 0.0 }
    }

    /// Whether its beacons are within the owner's acceptance: no more than
    /// one for each [`BEACON_EVERY_ACCEPTED`] records it made durable, and
    /// one more for a round that straddles one.
    pub fn beacons_accepted(&self) -> bool {
        self.trail.beacons <= self.trail.records.div_ceil(BEACON_EVERY_ACCEPTED) + 1
    }

    /// The records each sync of the chain made durable: how many statements'
    /// records a pass shared.
    pub fn records_per_chain_sync(&self) -> f64 {
        if self.trail.batches > 0 { self.trail.records as f64 / self.trail.batches as f64 } else { 0.0 }
    }
}

/// Why `s` is not a sample of audited reads, if it is not one.
pub fn refuted(s: &Sample) -> Option<String> {
    let t = &s.trail;
    if t.durable_refused > 0 || t.share_refused > 0 {
        return Some(format!(
            "the trail refused {} record(s) at their deadline and {} for their share while the sample ran: it timed refusals",
            t.durable_refused, t.share_refused
        ));
    }
    if t.records < s.statements {
        return Some(format!(
            "{} audited read(s) answered and {} record(s) made durable: a read made no record. Its statement reads no \
             column under AUDIT READS, or the trail did not record its reads",
            s.statements, t.records
        ));
    }
    if t.batches == 0 || t.batches > t.records {
        return Some(format!(
            "{} record(s) made durable in {} synced batch(es): not what a trail that synced its records shows",
            t.records, t.batches
        ));
    }
    None
}

/// How a run is shaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The concurrent sessions, N, each value a run of its own.
    pub sessions: Vec<usize>,
    /// Statements each session runs in a sample.
    pub per_session: usize,
    /// Samples at each N.
    pub rounds: usize,
    /// Statements each session runs first at each N, untimed.
    pub warmup: usize,
    /// `{}` in the statement takes values below this, every statement of a
    /// run a different one until they wrap.
    pub space: u64,
}

impl Default for Options {
    /// L-1178's local run: N of 1, 4, 16 and 32, forty statements a session,
    /// five rounds; the SNB person id space the Bolt floor anchors on.
    fn default() -> Options {
        Options {
            sessions: vec![1, 4, 16, 32],
            per_session: 40,
            rounds: 5,
            warmup: 5,
            space: 9_892,
        }
    }
}

/// One N's samples.
#[derive(Debug, Clone)]
pub struct AtN {
    /// The concurrent sessions, N.
    pub sessions: usize,
    /// Its samples, in round order.
    pub samples: Vec<Sample>,
}

impl AtN {
    fn over(&self, f: impl Fn(&Sample) -> f64) -> (f64, f64, f64) {
        floor::median_range(&self.samples.iter().map(f).collect::<Vec<_>>())
    }

    /// Audited statements a second: the median of the rounds, with its range.
    pub fn per_s(&self) -> (f64, f64, f64) {
        self.over(Sample::per_s)
    }

    /// The trail's syncs per audited statement, the chain's and the
    /// beacons' together: the median, with its range.
    pub fn syncs_per_statement(&self) -> (f64, f64, f64) {
        self.over(Sample::syncs_per_statement)
    }

    /// The records each sync of the chain made durable: the median, with
    /// its range.
    pub fn records_per_chain_sync(&self) -> (f64, f64, f64) {
        self.over(Sample::records_per_chain_sync)
    }

    /// The chain's syncs per audited statement: the median, with its range.
    pub fn chain_syncs_per_statement(&self) -> (f64, f64, f64) {
        self.over(Sample::chain_syncs_per_statement)
    }

    /// The beacons' syncs per audited statement: the median, with its range.
    pub fn beacon_syncs_per_statement(&self) -> (f64, f64, f64) {
        self.over(Sample::beacon_syncs_per_statement)
    }

    /// No round paid more than one sync of the chain per audited statement:
    /// the budget. The chain's syncs are at most one by construction (the
    /// module's "What the count shows"), so this checks the trail's
    /// grouping, not the budget independently. The beacons' syncs are
    /// judged apart ([`AtN::beacons_within_the_acceptance`]).
    pub fn within_one_sync_a_statement(&self) -> bool {
        self.samples.iter().all(|s| s.chain_syncs_per_statement() <= 1.0)
    }

    /// No round's beacons were more than the owner's acceptance covers
    /// ([`Sample::beacons_accepted`]).
    pub fn beacons_within_the_acceptance(&self) -> bool {
        self.samples.iter().all(Sample::beacons_accepted)
    }
}

/// Session `cid`'s statement `i` of a sample.
fn statement(query: &str, opts: &Options, n: usize, round: usize, cid: usize, i: usize) -> String {
    let seq = ((round * n + cid) * opts.per_session + i) as u64;
    floor::render(query, seq, opts.space, cid, round)
}

/// One sample: every session runs its statements at once, from a common
/// start, and the trail is read before and after.
fn sample(clients: &mut [Client], metrics: &str, query: &str, opts: &Options, round: usize) -> Result<Sample, String> {
    let n = clients.len();
    let before = scrape(metrics)?;
    let go = Barrier::new(n + 1);
    let (secs, ran) = std::thread::scope(|scope| {
        let handles: Vec<_> = clients
            .iter_mut()
            .enumerate()
            .map(|(cid, c)| {
                let go = &go;
                scope.spawn(move || -> Result<(), String> {
                    go.wait();
                    for i in 0..opts.per_session {
                        let q = statement(query, opts, n, round, cid, i);
                        match c.run(&q) {
                            Ok(0) => {
                                return Err(format!(
                                    "session {cid}'s `{q}` returned no row: it read no value, so it made no record"
                                ));
                            }
                            Ok(_) => {}
                            Err(e) => return Err(format!("session {cid}'s `{q}`: {e}")),
                        }
                    }
                    Ok(())
                })
            })
            .collect();
        go.wait();
        let t0 = Instant::now();
        let ran: Vec<Result<(), String>> = handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err("a session's thread panicked".to_string())))
            .collect();
        (t0.elapsed().as_secs_f64(), ran)
    });
    if let Some(e) = ran.into_iter().find_map(Result::err) {
        return Err(e);
    }
    let after = scrape(metrics)?;
    Ok(Sample {
        sessions: n,
        round,
        statements: (n * opts.per_session) as u64,
        secs,
        trail: after.since(&before),
    })
}

/// Run `query`, a statement that reads a column under `AUDIT READS`, from N
/// sessions to `target` at each N of `opts`, `opts.rounds` samples each,
/// with the trail counted at the metrics endpoint `metrics`. Every sample is
/// handed back at once, and only once the whole run stood.
///
/// An `Err` says why, and no sample of the run is handed back, those taken
/// before it included: a metrics endpoint that cannot be read, or a session
/// that cannot connect and log on, before anything is timed; a statement
/// that fails, or a sample that is not one of audited reads ([`refuted`]),
/// after.
pub fn run(target: &Target, metrics: &str, query: &str, opts: &Options) -> Result<Vec<AtN>, String> {
    if opts.sessions.is_empty() || opts.sessions.contains(&0) || opts.per_session == 0 || opts.rounds == 0 {
        return Err(format!(
            "a run takes at least one session at each N, one statement a session and one round, not sessions {:?}, \
             {} a session and {} round(s) — nothing was timed",
            opts.sessions, opts.per_session, opts.rounds
        ));
    }
    // The endpoint first: a run that cannot count the trail's syncs times
    // nothing.
    scrape(metrics).map_err(|e| format!("{e} — nothing was timed"))?;
    let mut out = Vec::with_capacity(opts.sessions.len());
    for &n in &opts.sessions {
        // One at a time, each logged on before the next: a server holds each
        // source to a few connections that have not authenticated yet, and
        // every session here comes from one.
        let mut clients = Vec::with_capacity(n);
        for cid in 0..n {
            let c = target.connect(cid).map_err(|e| {
                format!("session {cid} of {n} could not connect and log on to {}: {e} — nothing was timed", target.addr)
            })?;
            clients.push(c);
        }
        for (cid, c) in clients.iter_mut().enumerate() {
            for i in 0..opts.warmup {
                let q = floor::render(query, (cid * opts.warmup + i) as u64, opts.space, cid, 0);
                c.run(&q).map_err(|e| format!("session {cid}'s warm-up `{q}`: {e} — nothing was quoted"))?;
            }
        }
        let mut samples = Vec::with_capacity(opts.rounds);
        for round in 0..opts.rounds {
            let s = sample(&mut clients, metrics, query, opts, round)
                .map_err(|e| format!("N={n}, round {round}: {e} — nothing was quoted"))?;
            if let Some(why) = refuted(&s) {
                return Err(format!("N={n}, round {round}: {why} — nothing was quoted"));
            }
            samples.push(s);
        }
        out.push(AtN { sessions: n, samples });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPORTED: &str = "# HELP engram_audit_records_total Audit records made durable.\n\
                            # TYPE engram_audit_records_total counter\n\
                            engram_audit_records_total 120\n\
                            engram_audit_lazy_dropped_total 0\n\
                            engram_audit_durable_refused_total 0\n\
                            engram_audit_share_refused_total 2\n\
                            engram_audit_batches_total 40\n\
                            engram_audit_beacons_total 1\n";

    #[test]
    fn the_trails_counters_are_read_from_a_metrics_endpoints_text_by_their_names() {
        let t = parse_trail(EXPORTED).expect("the trail's counters");
        assert_eq!(t, Trail { records: 120, batches: 40, beacons: 1, durable_refused: 0, share_refused: 2 });
        let without = EXPORTED.replace("engram_audit_batches_total 40\n", "");
        let why = parse_trail(&without).expect_err("no batches exported");
        assert!(why.contains("engram_audit_batches_total"), "{why}");
        let unbeaconed = EXPORTED.replace("engram_audit_beacons_total 1\n", "");
        let why = parse_trail(&unbeaconed).expect_err("no beacons exported: a server whose beacons' syncs go uncounted");
        assert!(why.contains("engram_audit_beacons_total"), "{why}");
        let garbled = EXPORTED.replace("engram_audit_records_total 120", "engram_audit_records_total many");
        let why = parse_trail(&garbled).expect_err("a count that is not one");
        assert!(why.contains("engram_audit_records_total") && why.contains("many"), "{why}");
    }

    #[test]
    fn a_sample_is_refused_unless_every_read_it_timed_made_a_durable_record_and_nothing_was_refused() {
        let audited = Sample {
            sessions: 4,
            round: 0,
            statements: 40,
            secs: 0.1,
            trail: Trail { records: 41, batches: 20, beacons: 0, durable_refused: 0, share_refused: 0 },
        };
        assert_eq!(refuted(&audited), None);
        assert_eq!(audited.syncs_per_statement(), 0.5);
        let beaconed = Sample { trail: Trail { beacons: 2, ..audited.trail }, ..audited };
        assert_eq!(refuted(&beaconed), None);
        assert_eq!(beaconed.syncs_per_statement(), 22.0 / 40.0, "the beacons' syncs beside the chain's");
        assert_eq!(beaconed.records_per_chain_sync(), 41.0 / 20.0);
        let unaudited = Sample { trail: Trail { records: 3, batches: 3, ..audited.trail }, ..audited };
        assert!(refuted(&unaudited).is_some_and(|w| w.contains("made no record") && w.contains("AUDIT READS")));
        let refusing = Sample { trail: Trail { share_refused: 1, ..audited.trail }, ..audited };
        assert!(refuted(&refusing).is_some_and(|w| w.contains("refusals")));
        let unsynced = Sample { trail: Trail { batches: 0, ..audited.trail }, ..audited };
        assert!(refuted(&unsynced).is_some());
    }

    /// The budget is the chain's syncs, one a statement, and the beacons'
    /// are reported apart (batch 3p, E3): a round of forty statements at one
    /// session that syncs the chain forty times and reaches one beacon pays
    /// 41 syncs, 1.025 a statement, which the owner accepted (about 1.01
    /// with the beacons counted, 2026-10-20). Summed, it read as the budget
    /// breached. A beacon after every sync is past the acceptance, and says
    /// so.
    #[test]
    fn the_chains_syncs_are_judged_at_one_a_statement_and_the_beacons_apart() {
        let sample = |batches, beacons| Sample {
            sessions: 1,
            round: 0,
            statements: 40,
            secs: 0.4,
            trail: Trail { records: 40, batches, beacons, durable_refused: 0, share_refused: 0 },
        };
        let beaconed = AtN { sessions: 1, samples: vec![sample(40, 0), sample(40, 1)] };
        assert!(
            beaconed.within_one_sync_a_statement(),
            "a round that synced its chain once a statement and reached a beacon was judged past the budget"
        );
        assert!(beaconed.beacons_within_the_acceptance(), "one beacon in forty statements is what was accepted");
        assert_eq!(beaconed.samples[1].chain_syncs_per_statement(), 1.0);
        assert_eq!(beaconed.samples[1].beacon_syncs_per_statement(), 1.0 / 40.0);
        assert_eq!(beaconed.samples[1].syncs_per_statement(), 41.0 / 40.0, "both still reported together");
        let every_sync = AtN { sessions: 1, samples: vec![sample(40, 40)] };
        assert!(every_sync.within_one_sync_a_statement(), "the chain's syncs are within one a statement");
        assert!(!every_sync.beacons_within_the_acceptance(), "a beacon at every sync is past the acceptance");
        let regrouped = AtN { sessions: 1, samples: vec![sample(41, 0)] };
        assert!(!regrouped.within_one_sync_a_statement(), "a chain synced more than once a statement is past the budget");
    }
}
