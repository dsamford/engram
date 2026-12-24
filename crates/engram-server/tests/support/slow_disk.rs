//! Tenants filling an audit trail whose disk is slow (remediation plan V12,
//! the audit shares' two-level fair share): the trail's fsync held back by
//! [`engram_server::audit::AuditHandle::delay_syncs`], and tenants — each a
//! realm's share — offering records as their sessions would.
//!
//! Each record a tenant offers is one of its own, as an interval's first
//! denial is: a denial repeated within its interval is counted and takes no
//! room, so only records of their own can fill a share. A tenant keeps at
//! most `window` records waiting to be durable — one for each of its
//! sessions whose reply waits on one — and offers another as soon as one is
//! answered; a refused tenant tries again a millisecond later, as a client
//! retries a transient error.
//!
//! A tenant's first offer after every record it had waiting was answered —
//! and its very first — is its share **arriving**: its share holds nothing,
//! so it may take a record only while the channel is short of full. An offer
//! a refused arrival makes again, still holding nothing, is a **retry** of
//! it, counted apart: it is the same share arriving, not another.
//!
//! A share's records are released when the trail answers them, after its
//! fsync, so a **pass** of the trail is the time between one release and the
//! next: every arrival in it meets the same records held, less what the
//! arrivals before it took. A pass ends the first time a tenant sees one of
//! its records answered after a batch's fsync began. Each arrival is numbered
//! among its pass's arrivals, so a refusal of the last shares to arrive
//! shows as a refused arrival with a high number.
//!
//! Every record taken is timed from its offer to its answer: how long the
//! reply that follows it would be held. A server holds a reply for its
//! records for [`HOLD_WAIT`] at most, and under `fail_closed` withholds one
//! whose record is later than that: a record taken and answered late is a
//! refused statement as surely as one refused at its offer.
//!
//! And every record taken is counted in the trail's passes: the pass under
//! way when it was offered, and the one that made it durable, read from the
//! sequence number it was answered with ([`Passes::pass_of`]). A record the
//! trail keeps to its design is durable by the end of the pass after the one
//! under way, however long the host makes a pass take; one later than that
//! is late in passes ([`Met::late_in_passes`]), which no host's speed
//! explains.

#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_bolt::{AuditShare, Charge, Repeats};
use engram_key::Realm;
use engram_server::audit::AuditHandle;

use super::trail;

type Ticket = Receiver<Result<u64, String>>;

/// How long a server holds a reply for the records it follows (the server's
/// `AUDIT_HOLD_WAIT`), and an administrative statement for its own
/// (`ADMIN_RECORD_WAIT`): a record answered later is a refused statement
/// under `fail_closed`.
pub const HOLD_WAIT: Duration = Duration::from_secs(2);

/// The trail's passes: its slow disk's fsyncs, each timed as it began, with
/// the chain's length then, and the releases the tenants saw.
#[derive(Default)]
pub struct Passes {
    /// Batches whose fsync has begun.
    synced: AtomicU64,
    at: Mutex<Vec<Instant>>,
    /// The chain's length as each batch's fsync began: the batch made
    /// durable every record below it not made durable before.
    through: Mutex<Vec<u64>>,
    /// The batches whose fsync had begun when a release was last seen.
    seen: AtomicU64,
    /// Releases seen: the pass under way.
    released: AtomicU64,
}

impl Passes {
    /// The pass under way: how many times the trail has been seen to release
    /// the records a batch's fsync made durable.
    pub fn now(&self) -> u64 {
        self.released.load(Ordering::Acquire)
    }

    /// A tenant saw one of its records answered. The first sighting since a
    /// batch's fsync began is that batch's release, and ends the pass; the
    /// rest are of a release already counted.
    fn answered(&self) {
        let synced = self.synced.load(Ordering::Acquire);
        if self.seen.fetch_max(synced, Ordering::AcqRel) < synced {
            self.released.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// The time between one batch's fsync and the next's, in milliseconds:
    /// a pass of the trail, slow disk and all.
    pub fn intervals_ms(&self) -> Vec<f64> {
        let at = self.at.lock().unwrap_or_else(|e| e.into_inner());
        at.windows(2).map(|w| (w[1] - w[0]).as_secs_f64() * 1e3).collect()
    }

    /// Batches whose fsync has begun: read just after a record is taken,
    /// the pass under way as it was offered is this one or an earlier one.
    pub fn synced(&self) -> u64 {
        self.synced.load(Ordering::Acquire)
    }

    /// The batch that made the record answered with `seq` durable: the first
    /// whose fsync began with the chain past it. `None` before one has.
    pub fn pass_of(&self, seq: u64) -> Option<u64> {
        let through = self.through.lock().unwrap_or_else(|e| e.into_inner());
        let i = through.partition_point(|t| *t <= seq);
        (i < through.len()).then_some(i as u64)
    }
}

/// Slow `a`'s disk: before each batch's fsync, wait what `delay` answers for
/// the batch's number.
pub fn slow(a: &AuditHandle, delay: impl Fn(u64) -> Duration + Send + Sync + 'static) -> Arc<Passes> {
    let passes = Arc::new(Passes::default());
    let seen = Arc::clone(&passes);
    a.delay_syncs(move |through| {
        // Kept before the count moves: a batch counted as begun has its
        // length there already, to place its records by.
        seen.through.lock().unwrap_or_else(|e| e.into_inner()).push(through);
        seen.at.lock().unwrap_or_else(|e| e.into_inner()).push(Instant::now());
        let n = seen.synced.fetch_add(1, Ordering::AcqRel);
        delay(n)
    });
    passes
}

/// Every fsync 100 ms: a disk stalled behind other writes.
pub fn stalled(_: u64) -> Duration {
    Duration::from_millis(100)
}

/// An fsync whose p99 is 100 ms: one in fifty takes that long, the rest 5 ms.
pub fn p99_100ms(n: u64) -> Duration {
    Duration::from_millis(if n.is_multiple_of(50) { 100 } else { 5 })
}

/// What one tenant's offers met.
#[derive(Debug, Default, Clone)]
pub struct Met {
    pub offered: u64,
    pub taken: u64,
    pub refused: u64,
    /// Its share's arrivals: offers made with nothing waiting, after every
    /// record it had waiting was answered.
    pub arriving: u64,
    /// Of those, the refused.
    pub refused_arriving: u64,
    /// Offers a refused arrival made again, still holding nothing.
    pub retries: u64,
    /// Of those, the refused.
    pub refused_retries: u64,
    /// Every record taken: from its offer to its answer, in microseconds.
    pub waits_us: Vec<u64>,
    /// The same, of the arrivals taken.
    pub arrival_waits_us: Vec<u64>,
    /// Every record taken and made durable: the passes after the one under
    /// way at its offer that it waited, 0 or 1 by the trail's design.
    pub waits_in_passes: Vec<u64>,
    /// The same, of the arrivals taken.
    pub arrival_waits_in_passes: Vec<u64>,
}

impl Met {
    /// Its records taken and answered later than [`HOLD_WAIT`]: of every
    /// record, and of the arrivals.
    pub fn late(&self) -> (u64, u64) {
        let late = |w: &[u64]| w.iter().filter(|us| **us > HOLD_WAIT.as_micros() as u64).count() as u64;
        (late(&self.waits_us), late(&self.arrival_waits_us))
    }

    /// Its records made durable past the pass after the one under way at
    /// their offer: of every record, and of the arrivals.
    pub fn late_in_passes(&self) -> (u64, u64) {
        let late = |w: &[u64]| w.iter().filter(|p| **p > 1).count() as u64;
        (late(&self.waits_in_passes), late(&self.arrival_waits_in_passes))
    }
}

/// The `q` quantile of `waits`, in milliseconds: `None` of none.
pub fn wait_ms(waits: &[u64], q: f64) -> Option<f64> {
    if waits.is_empty() {
        return None;
    }
    let mut v = waits.to_vec();
    v.sort_unstable();
    Some(v[((q * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1] as f64 / 1e3)
}

/// One arrival: the pass it arrived during, its number among that pass's
/// arrivals, and whether it was refused.
#[derive(Debug, Clone, Copy)]
pub struct Arrival {
    pub pass: u64,
    pub rank: u64,
    pub refused: bool,
}

/// Every arrival, numbered within its pass.
#[derive(Default)]
pub struct Arrivals {
    by_pass: Mutex<(BTreeMap<u64, u64>, Vec<Arrival>)>,
}

impl Arrivals {
    fn number(&self, pass: u64) -> u64 {
        let mut g = self.by_pass.lock().unwrap_or_else(|e| e.into_inner());
        let n = g.0.entry(pass).or_default();
        *n += 1;
        *n
    }

    fn note(&self, a: Arrival) {
        self.by_pass.lock().unwrap_or_else(|e| e.into_inner()).1.push(a);
    }

    /// Every arrival, and how many arrived during each pass.
    pub fn taken(&self) -> (Vec<Arrival>, BTreeMap<u64, u64>) {
        let g = self.by_pass.lock().unwrap_or_else(|e| e.into_inner());
        (g.1.clone(), g.0.clone())
    }
}

/// One record of realm `realm`'s, of its own: a denial its interval's
/// counting has not seen.
pub fn offer(a: &AuditHandle, realm: u32) -> Result<Option<Ticket>, engram_server::audit::AuditUnavailable> {
    a.ticketed_charged(
        Charge {
            share: AuditShare::Realm(Realm(realm)),
            repeats: Repeats::Never,
        },
        Realm(realm),
        Some((Realm(realm), "local", "t")),
        Some(u64::from(realm)),
        trail::denied(realm),
    )
}

/// A record taken and waiting: its ticket, when it was offered, the pass
/// under way then ([`Passes::synced`], read once it was taken), and whether
/// it was its share's arrival.
struct Waiting {
    ticket: Ticket,
    offered: Instant,
    pass: u64,
    arriving: bool,
}

impl Waiting {
    /// Its wait so far, in microseconds, timed as it is answered; and, once
    /// it is durable at `seq`, in the trail's passes.
    fn answered(&self, met: &mut Met, passes: &Passes, seq: Option<u64>) {
        let us = self.offered.elapsed().as_micros() as u64;
        met.waits_us.push(us);
        if self.arriving {
            met.arrival_waits_us.push(us);
        }
        if let Some(made) = seq.and_then(|s| passes.pass_of(s)) {
            let waited = made.saturating_sub(self.pass);
            met.waits_in_passes.push(waited);
            if self.arriving {
                met.arrival_waits_in_passes.push(waited);
            }
        }
    }
}

struct Tenant {
    realm: u32,
    waiting: VecDeque<Waiting>,
    /// Its next offer is its share arriving: every record it had waiting was
    /// answered since its last arrival, or it has made none.
    fresh: bool,
    retry_at: Option<Instant>,
    met: Met,
}

/// `realms`, each keeping up to `window` records waiting, until `stop` is
/// set, on `threads` threads: what each tenant's offers met, in `realms`'
/// order. Every record still waiting at the stop is waited for, so the trail
/// is drained when this returns.
pub fn drive(
    a: &AuditHandle,
    realms: &[u32],
    window: usize,
    threads: usize,
    passes: &Passes,
    arrivals: &Arrivals,
    stop: &AtomicBool,
) -> Vec<Met> {
    let threads = threads.clamp(1, realms.len().max(1));
    let mut by_thread: Vec<Vec<(usize, u32)>> = vec![Vec::new(); threads];
    for (i, r) in realms.iter().enumerate() {
        by_thread[i % threads].push((i, *r));
    }
    let mut met = vec![Met::default(); realms.len()];
    let done: Vec<Vec<(usize, Met)>> = std::thread::scope(|s| {
        let running: Vec<_> = by_thread
            .into_iter()
            .map(|mine| s.spawn(move || tenants(a, mine, window, passes, arrivals, stop)))
            .collect();
        running.into_iter().map(|h| h.join().expect("a tenant thread")).collect()
    });
    for (i, m) in done.into_iter().flatten() {
        met[i] = m;
    }
    met
}

fn tenants(
    a: &AuditHandle,
    mine: Vec<(usize, u32)>,
    window: usize,
    passes: &Passes,
    arrivals: &Arrivals,
    stop: &AtomicBool,
) -> Vec<(usize, Met)> {
    let mut ts: Vec<(usize, Tenant)> = mine
        .into_iter()
        .map(|(i, realm)| {
            (
                i,
                Tenant {
                    realm,
                    waiting: VecDeque::new(),
                    fresh: true,
                    retry_at: None,
                    met: Met::default(),
                },
            )
        })
        .collect();
    while !stop.load(Ordering::Acquire) {
        let now = Instant::now();
        let mut moved = false;
        for (_, t) in ts.iter_mut() {
            let held = !t.waiting.is_empty();
            while let Some(front) = t.waiting.front() {
                match front.ticket.try_recv() {
                    Ok(answer) => {
                        passes.answered();
                        front.answered(&mut t.met, passes, answer.ok());
                        t.waiting.pop_front();
                        moved = true;
                    }
                    Err(TryRecvError::Disconnected) => {
                        t.waiting.pop_front();
                        moved = true;
                    }
                    Err(TryRecvError::Empty) => break,
                }
            }
            if held && t.waiting.is_empty() {
                t.fresh = true;
            }
            if t.retry_at.is_some_and(|at| now < at) {
                continue;
            }
            t.retry_at = None;
            while t.waiting.len() < window {
                let arriving = std::mem::take(&mut t.fresh);
                let retry = !arriving && t.waiting.is_empty();
                let pass = passes.now();
                let rank = if arriving { arrivals.number(pass) } else { 0 };
                t.met.offered += 1;
                t.met.arriving += u64::from(arriving);
                t.met.retries += u64::from(retry);
                moved = true;
                let offered = Instant::now();
                match offer(a, t.realm) {
                    Ok(Some(ticket)) => {
                        t.met.taken += 1;
                        // The batches begun as it was taken, which its wait in
                        // passes is counted from; the arrival keeps the pass
                        // it was numbered in.
                        let synced_at_offer = passes.synced();
                        t.waiting.push_back(Waiting {
                            ticket,
                            offered,
                            pass: synced_at_offer,
                            arriving,
                        });
                        if arriving {
                            arrivals.note(Arrival { pass, rank, refused: false });
                        }
                    }
                    Ok(None) => unreachable!("a record of its own is never counted"),
                    Err(_) => {
                        t.met.refused += 1;
                        t.met.refused_retries += u64::from(retry);
                        if arriving {
                            t.met.refused_arriving += 1;
                            arrivals.note(Arrival { pass, rank, refused: true });
                        }
                        t.retry_at = Some(now + Duration::from_millis(1));
                        break;
                    }
                }
            }
        }
        if !moved {
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    for (_, t) in ts.iter_mut() {
        for w in t.waiting.drain(..) {
            if let Ok(answer) = w.ticket.recv_timeout(Duration::from_secs(60)) {
                w.answered(&mut t.met, passes, answer.ok());
            }
        }
    }
    ts.into_iter().map(|(i, t)| (i, t.met)).collect()
}
