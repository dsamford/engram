#![allow(clippy::disallowed_methods)]
//! What a stalled audit-trail sync costs the replies beside it, under group
//! commit with authentication on (ledger L-1028; remediation plan L14).
//!
//! A reply that follows an audit record — a read of a column under `AUDIT
//! READS`, a login, a denial — waits for that record to be durable, on the
//! audit-release thread, for two seconds at most; under `fail_closed` one
//! later than that is withheld and its connection closed. L14 made the
//! release thread wait on every held batch's records at once, so a batch
//! whose record is slow holds back no other: before it, the thread waited on
//! each batch's records in turn, and every batch behind a record that had not
//! reached the disk waited that record's whole wait, replies whose own
//! records were durable and replies that followed none among them. The unit
//! measurement in process showed the release thread's cost a batch flat;
//! this is the harness on a served trail the review asked for: the trail's
//! sync stalled once, for up to seconds, beside writes under group commit,
//! on a secured server over TLS whose sessions authenticate.
//!
//! # A sample
//!
//! - [`AUDITED_SESSIONS`] sessions of `alice` each read the audited column
//!   ([`AUDITED`]), one statement after another: each turn's reply follows
//!   one record;
//! - [`WRITERS`] sessions of `wes` each autocommit a small `CREATE`, one
//!   after another: no record, so no reply of theirs waits on the trail, only
//!   on its group commit;
//! - after a lead, the trail's next sync is held back by the stall, once
//!   ([`engram_server::audit::AuditHandle::delay_syncs`], reached through
//!   [`engram_server::host::Host::audit_trail`]).
//!
//! It reports the writes whose round trip overlapped the stall — how many,
//! their p50, p99 and slowest — beside the writes before it; the audited
//! reads that overlapped it, and the slowest; and the audit-release thread's
//! CPU time across the sample, read from `/proc/self/task` on Linux and
//! unread elsewhere.
//!
//! # A sample is quoted only if it stalled
//!
//! It is refused by name if the trail's sync was never held back while it
//! ran, or if no audited reply overlapped the stall: neither says what a
//! stall costs. That the writes follow no record is checked once per server,
//! before the samples: writes alone move the trail's count of records by
//! nothing.
//!
//! # What it does not show
//!
//! The evidence asked for the figure before L14 and after. This build holds
//! L14 alone, and the owner's direction of 2026-10-18 adds no arm for a
//! figure, so each figure is this one posture's.
//!
//! Nor the pending tickets' high-water mark under the stall. Every session
//! here sends its next statement only once its last is answered, so a
//! session has one turn, one batch, in flight: the batches the release
//! thread holds can never pass the sessions, nor the tickets among them the
//! audited sessions, whatever the stall. A count of them is the harness's,
//! not the server's. The mark would take a gauge on the release thread of
//! the batches and tickets it holds, and an audited load sent at a rate
//! whatever the replies, so that what waits grows with the stall (the record
//! has it owed, measurements/security-v12.md). A stall past the two-second
//! hold withholds the reply and closes its connection, which
//! `a_logon_logoff_storm_over_a_socket_leaves_nothing_behind_and_the_server_keeps_serving`
//! meets on purpose (ledger L-1608); the stalls here stay inside the hold.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.
//! `ENGRAM_MEASURE_SAMPLES` sets the samples at each stall (5), and
//! `ENGRAM_MEASURE_STALLS_MS` the stalls (250, 1000, 1800).

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[path = "support/audit_wire.rs"]
mod audit_wire;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use audit_wire::{AUDITED, Counted, Dirs, Reply, config, quantile, seed, serve_durable, session, timed};
use engram_server::host::Host;
use engram_test_tls::Stream;

/// Sessions reading the audited column, each turn's reply behind a record.
const AUDITED_SESSIONS: usize = 4;
/// Sessions writing, their replies behind no record.
const WRITERS: usize = 8;
/// How long the sessions run before the stall is asked for, and after it.
const LEAD: Duration = Duration::from_millis(300);
const TAIL: Duration = Duration::from_millis(300);
/// The stalls a measurement holds the trail's sync back by, in ms.
const STALLS_MS: [u64; 3] = [250, 1_000, 1_800];
const SAMPLES: usize = 5;

/// One test at a time: the trail's counters are the process's, and so is
/// the audit-release thread each server starts.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// One statement's round trip: when it began and when its reply ended, µs
/// from the sample's start.
type Trip = (u64, u64);

/// What one sample measured.
#[derive(Debug, Default)]
struct Sample {
    stall_ms: u64,
    /// When the trail's sync was held back, µs from the sample's start;
    /// `None` when it never was.
    held_from: Option<u64>,
    writes: Vec<Trip>,
    audited: Vec<Trip>,
    /// The audit-release thread's CPU time across the sample, ms (Linux).
    release_cpu_ms: Option<f64>,
}

impl Sample {
    /// The stall's span, µs from the sample's start.
    fn stall(&self) -> Option<(u64, u64)> {
        self.held_from.map(|h| (h, h + self.stall_ms * 1_000))
    }

    /// The round trips of `trips` that overlapped the stall, µs each.
    fn beside(&self, trips: &[Trip]) -> Vec<f64> {
        let Some((from, to)) = self.stall() else { return Vec::new() };
        trips.iter().filter(|(a, z)| *a <= to && *z >= from).map(|(a, z)| (z - a) as f64).collect()
    }

    /// The writes that ended before the stall began, µs each.
    fn writes_before(&self) -> Vec<f64> {
        let Some((from, _)) = self.stall() else { return Vec::new() };
        self.writes.iter().filter(|(_, z)| *z < from).map(|(a, z)| (z - a) as f64).collect()
    }
}

/// Why `s` cannot be quoted, or `None`: the trail's sync was never held
/// back while it ran, or no audited reply overlapped the stall. Neither says
/// what a stall costs.
fn refused(s: &Sample) -> Option<String> {
    if s.held_from.is_none() {
        return Some(format!(
            "the trail's sync was never held back while the sample ran (a stall of {} ms was asked for): nothing \
             stalled",
            s.stall_ms
        ));
    }
    if s.beside(&s.audited).is_empty() {
        return Some("no audited reply overlapped the stall: no reply waited on the stalled record".into());
    }
    None
}

/// The CPU time of this process's audit-release threads, in clock ticks
/// (100 a second): their `utime` and `stime` from `/proc/self/task`. `None`
/// where there is no such file, off Linux.
fn release_thread_ticks() -> Option<u64> {
    let tasks = std::fs::read_dir("/proc/self/task").ok()?;
    let mut ticks = None;
    for t in tasks.flatten() {
        let comm = std::fs::read_to_string(t.path().join("comm")).unwrap_or_default();
        if comm.trim() != "audit-release" {
            continue;
        }
        let stat = std::fs::read_to_string(t.path().join("stat")).ok()?;
        // Past the command, which is parenthesised and may hold spaces:
        // state is the first field, utime the 12th and stime the 13th.
        let rest = stat.rsplit_once(") ")?.1;
        let f: Vec<&str> = rest.split_whitespace().collect();
        let (u, s) = (f.get(11)?.parse::<u64>().ok()?, f.get(12)?.parse::<u64>().ok()?);
        ticks = Some(ticks.unwrap_or(0) + u + s);
    }
    ticks
}

/// A server keeping an audit trail, its sessions authenticating, over TLS,
/// on a write-ahead log under group commit, with the graph seeded; and its
/// directories, removed on drop.
fn server(tag: &str) -> (Dirs, Host, engram_server::host::ServerHandle, std::net::SocketAddr) {
    let d = Dirs::new(tag);
    std::fs::create_dir_all(d.p("wal")).expect("the log's directory");
    let (host, handle, addr) = serve_durable(config(&d, &[]), &d.p("wal/engram.wal"));
    seed(addr);
    (d, host, handle, addr)
}

/// One sample: the sessions run for the lead, the trail's next sync is held
/// back by `stall` when `stalled`, and they run on until the tail after it.
fn sample(host: &Host, writers: &mut [Stream], readers: &mut [Stream], stall: Duration, stalled: bool, next: &AtomicU64) -> Sample {
    let trail = host.audit_trail().expect("the server keeps an audit trail");
    let t0 = Instant::now();
    let armed = Arc::new(AtomicBool::new(false));
    let held_at = Arc::new(AtomicU64::new(u64::MAX));
    {
        let (armed, held_at) = (Arc::clone(&armed), Arc::clone(&held_at));
        trail.delay_syncs(move |_| {
            if armed.swap(false, Ordering::AcqRel) {
                held_at.store(t0.elapsed().as_micros() as u64, Ordering::Release);
                stall
            } else {
                Duration::ZERO
            }
        });
    }
    let stop = AtomicBool::new(false);
    let cpu0 = release_thread_ticks();
    let us = || t0.elapsed().as_micros() as u64;
    let (writes, audited) = std::thread::scope(|s| {
        let w: Vec<_> = writers
            .iter_mut()
            .map(|sock| {
                let stop = &stop;
                s.spawn(move || {
                    let mut trips = Vec::new();
                    while !stop.load(Ordering::Relaxed) {
                        let q = format!("CREATE (:W {{i: {}}})", next.fetch_add(1, Ordering::Relaxed));
                        let began = us();
                        let (_, reply) = timed(sock, &q);
                        assert_eq!(reply, Reply::Rows(0), "a write beside the stall");
                        trips.push((began, us()));
                    }
                    trips
                })
            })
            .collect();
        let r: Vec<_> = readers
            .iter_mut()
            .map(|sock| {
                let stop = &stop;
                s.spawn(move || {
                    let mut trips = Vec::new();
                    while !stop.load(Ordering::Relaxed) {
                        let began = us();
                        let (_, reply) = timed(sock, AUDITED);
                        assert_eq!(reply, Reply::Rows(1), "an audited read beside the stall");
                        trips.push((began, us()));
                    }
                    trips
                })
            })
            .collect();
        std::thread::sleep(LEAD);
        armed.store(stalled, Ordering::Release);
        std::thread::sleep(stall + TAIL);
        stop.store(true, Ordering::Relaxed);
        let writes: Vec<Trip> = w.into_iter().flat_map(|h| h.join().expect("a writer")).collect();
        let audited: Vec<Trip> = r.into_iter().flat_map(|h| h.join().expect("a reader")).collect();
        (writes, audited)
    });
    armed.store(false, Ordering::Release);
    trail.delay_syncs(|_| Duration::ZERO);
    let held = held_at.load(Ordering::Acquire);
    Sample {
        stall_ms: stall.as_millis() as u64,
        held_from: (held != u64::MAX).then_some(held),
        writes,
        audited,
        release_cpu_ms: cpu0.zip(release_thread_ticks()).map(|(a, b)| (b - a) as f64 * 10.0),
    }
}

/// The sessions of a sample: `wes`'s writers and `alice`'s readers.
fn sessions(addr: std::net::SocketAddr) -> (Vec<Stream>, Vec<Stream>) {
    (
        (0..WRITERS).map(|_| session(addr, "wes")).collect(),
        (0..AUDITED_SESSIONS).map(|_| session(addr, "alice")).collect(),
    )
}

/// A stalled sync of the trail holds the audited replies that wait on it,
/// and no write beside them: each write follows no record, so its reply
/// waits for its group commit alone, and goes on through a stall of a
/// second while the audited reads wait it out (L14). The writes follow no
/// record: writes alone move the trail's count of records by nothing. And a
/// sample in which the trail's sync was never held back, or no audited reply
/// waited on it, is refused by name, so a figure is only ever a stall's.
#[test]
fn a_stalled_trail_sync_holds_the_audited_replies_and_no_write_beside_them() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let (_d, host, _handle, addr) = server("stall");
    let (mut writers, mut readers) = sessions(addr);
    let next = AtomicU64::new(0);

    // The writes follow no record.
    let before = Counted::now();
    for _ in 0..20 {
        let q = format!("CREATE (:W {{i: {}}})", next.fetch_add(1, Ordering::Relaxed));
        assert_eq!(timed(&mut writers[0], &q).1, Reply::Rows(0));
    }
    assert_eq!(before.moved().records, 0, "a write made an audit record: its reply would wait on the trail");

    const STALL: Duration = Duration::from_millis(1_000);
    let s = sample(&host, &mut writers, &mut readers, STALL, true, &next);
    assert_eq!(refused(&s), None, "{s:?}");
    let audited = s.beside(&s.audited);
    let slowest_audited = audited.iter().copied().fold(0.0, f64::max);
    assert!(
        slowest_audited >= STALL.as_micros() as f64 * 0.9,
        "the audited replies did not wait out the stall: the slowest beside it took {slowest_audited} us"
    );
    let writes = s.beside(&s.writes);
    assert!(!writes.is_empty(), "no write was answered beside the stall: {s:?}");
    let slowest_write = writes.iter().copied().fold(0.0, f64::max);
    assert!(
        slowest_write < STALL.as_micros() as f64,
        "a write that follows no record waited {slowest_write} us beside a stall of {STALL:?}: a held batch held \
         back a reply that waits on no record"
    );

    // Nothing stalled: refused by name.
    let calm = sample(&host, &mut writers, &mut readers, Duration::from_millis(200), false, &next);
    let why = refused(&calm).expect("a sample whose trail never stalled");
    assert!(why.contains("never held back"), "{why}");
}

fn samples() -> usize {
    std::env::var("ENGRAM_MEASURE_SAMPLES").ok().and_then(|s| s.parse().ok()).filter(|n| *n > 0).unwrap_or(SAMPLES)
}

fn stalls_ms() -> Vec<u64> {
    std::env::var("ENGRAM_MEASURE_STALLS_MS")
        .ok()
        .map(|s| s.split(',').filter_map(|n| n.trim().parse().ok()).collect::<Vec<u64>>())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| STALLS_MS.to_vec())
}

/// The median of `v` with its range, as `m [lo .. hi]`, or `-`.
fn spread(v: &[f64], places: usize) -> String {
    if v.is_empty() {
        return "-".into();
    }
    let (m, lo, hi) = audit_wire::median(v);
    format!("{m:.places$} [{lo:.places$} .. {hi:.places$}]")
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_a_stalled_audit_sync_costs_the_replies_beside_it() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let (_d, host, _handle, addr) = server("stall-measure");
    let (mut writers, mut readers) = sessions(addr);
    let next = AtomicU64::new(0);
    let before = Counted::now();
    for _ in 0..20 {
        let q = format!("CREATE (:W {{i: {}}})", next.fetch_add(1, Ordering::Relaxed));
        assert_eq!(timed(&mut writers[0], &q).1, Reply::Rows(0));
    }
    assert_eq!(before.moved().records, 0, "a write made an audit record: the writes are not ticketless");
    let rounds = samples();
    println!(
        "# what a stalled audit sync costs the replies beside it: {WRITERS} writers, {AUDITED_SESSIONS} audited \
         readers, group commit on, authentication on, TLS; {rounds} sample(s) a stall; build={}",
        if cfg!(debug_assertions) { "debug" } else { "release" }
    );
    println!(
        "| stall ms | samples | writes beside it | their p50 us | p99 us | slowest us | writes before it p99 us | \
         audited beside it | slowest audited us | release thread CPU ms |"
    );
    println!("|---:|---:|---|---|---|---|---|---|---|---|");
    for stall in stalls_ms() {
        let mut got = Vec::new();
        for r in 0..rounds {
            let s = sample(&host, &mut writers, &mut readers, Duration::from_millis(stall), true, &next);
            match refused(&s) {
                Some(why) => println!("NOT QUOTED: stall {stall} ms, sample {r}: {why}"),
                None => got.push(s),
            }
        }
        let per = |f: &dyn Fn(&Sample) -> Option<f64>| got.iter().filter_map(f).collect::<Vec<f64>>();
        let q = |v: Vec<f64>, p: f64| (!v.is_empty()).then(|| quantile(&v, p));
        println!(
            "| {stall} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            got.len(),
            spread(&per(&|s| Some(s.beside(&s.writes).len() as f64)), 0),
            spread(&per(&|s| q(s.beside(&s.writes), 0.50)), 0),
            spread(&per(&|s| q(s.beside(&s.writes), 0.99)), 0),
            spread(&per(&|s| q(s.beside(&s.writes), 1.0)), 0),
            spread(&per(&|s| q(s.writes_before(), 0.99)), 0),
            spread(&per(&|s| Some(s.beside(&s.audited).len() as f64)), 0),
            spread(&per(&|s| q(s.beside(&s.audited), 1.0)), 0),
            spread(&per(&|s| s.release_cpu_ms), 1),
        );
    }
}
