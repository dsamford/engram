//! What a sealed read costs at width: the gate of the key ring's lock-free
//! hit path (security plan P4, remediation plan V5).
//!
//! # The question
//!
//! Every read of a value sealed at rest asks the key ring for its key. A
//! lock on that hit path is a lock on every sealed read, and a morsel pool
//! fans a read across its workers: at a width of six or twelve that lock is
//! where the readers queue. So the measure is not one read, but many readers
//! at once, against the same reads with no key ring in them.
//!
//! # How it answers
//!
//! Two shapes, each with two arms that differ in one thing:
//!
//! | shape | `sealed` arm | `plain` arm |
//! |---|---|---|
//! | [`Shape::StoreGet`] | point gets of a store sealed at rest | the same gets of a store that seals nothing |
//! | [`Shape::RingOpen`] | envelopes opened through the key ring | the same envelopes opened under a key the reader holds |
//!
//! The store shape is the sealed read as a statement makes it: rows in paged
//! segments, behind a block cache large enough to hold them all, so a read
//! costs memory and never disk, the sealed store's blocks holding each value
//! sealed until a read opens it. The ring shape is the key hit path alone:
//! its two arms do the same AEAD open, and the sealed one asks the ring for
//! the key first, so their difference is what the hit costs — and what a
//! lock there would cost.
//!
//! At each width, that many threads read for a fixed time, each read timed
//! into a histogram. The arms run in INTERLEAVED rounds, the order
//! alternating, so a drift in the machine lands on both; each figure is the
//! median of the rounds with their range.
//!
//! # A latency is resolved to the clock's tick
//!
//! A read is timed by two readings of the clock, so its latency is a whole
//! number of the clock's ticks: 100 ns on Windows, whose performance counter
//! runs at 10 MHz, and a few tens of nanoseconds on Linux. The run measures
//! the tick first ([`clock_tick`]) and the report prints it, and a latency
//! difference between the arms under two ticks is reported as unresolved.
//! Reads a second count reads, not ticks, and are resolved on either clock;
//! a sub-microsecond latency is quoted only from a clock that resolves it.
//!
//! # One arm alone
//!
//! [`Config::only`] runs one arm by itself, in rounds, with no other arm's
//! material built or read: one posture, which is what the benchmark machine measures
//! (the owner, 2026-10-18: the newest build only, with no A/B). The report is
//! then that arm's figures at each width, with each width's reads a second a
//! reader beside them, and nothing it would compare them with: whether the
//! sealed store's readers meet on a shared structure as they grow in number
//! is read from how a reader's rate falls with the width (ledger L-1647).
//!
//! # A number is quoted only if its arm fired
//!
//! A sealed arm whose reads never reached the key ring, or a plain arm whose
//! did, would quote a figure for the wrong thing. The ring's counters are
//! recorded per thread, and only under a trace, which a timed read must not
//! pay for; so after each timed run every reading thread reads a probe under
//! a trace of its own. A sealed run counts `keyring.cache hits` on every
//! thread, a plain one counts none, and neither reads a block from disk; a
//! round that fails any of these is refused, and the run with it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_crypto::{
    Dek, KeyId, KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, OpenOutcome, Secret, SystemKeyRng,
};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{AtRest, Store, StoredValue};

/// The counter that tells the arms apart.
pub const HITS: &str = "keyring.cache hits";

/// What the arms read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// Point gets of a paged store, sealed at rest or not.
    StoreGet,
    /// Envelopes opened through the key ring, or under a key held outside it.
    RingOpen,
}

impl Shape {
    /// The shape's name in a report.
    pub fn name(self) -> &'static str {
        match self {
            Shape::StoreGet => "store point get",
            Shape::RingOpen => "envelope open",
        }
    }
}

/// What to run.
#[derive(Debug, Clone)]
pub struct Config {
    /// What the arms read.
    pub shape: Shape,
    /// Rows in each store, or envelopes in the ring shape.
    pub rows: u32,
    /// Bytes in each value.
    pub value_bytes: usize,
    /// The reader counts to measure at.
    pub widths: Vec<usize>,
    /// Interleaved rounds; each figure is their median.
    pub rounds: usize,
    /// How long each arm reads at each width in a round.
    pub millis: u64,
    /// Reads each thread makes under a trace after a timed run, to check
    /// what the arm fired.
    pub probe_reads: u32,
    /// The one arm to run, alone, in one posture: none built or read beside
    /// it. `None` runs both, their rounds interleaved.
    pub only: Option<Arm>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            shape: Shape::StoreGet,
            rows: 100_000,
            value_bytes: 96,
            widths: vec![1, 6, 12],
            rounds: 7,
            millis: 1_000,
            probe_reads: 256,
            only: None,
        }
    }
}

/// The two arms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Arm {
    /// The arm whose every read asks the key ring.
    Sealed,
    /// The same reads with no key ring in them.
    Plain,
}

impl Arm {
    /// The arm's name in a report.
    pub fn name(self) -> &'static str {
        match self {
            Arm::Sealed => "sealed",
            Arm::Plain => "plain",
        }
    }
}

/// One arm's timed run at one width, in one round.
#[derive(Debug, Clone, Copy)]
pub struct Run {
    /// Reads made in the timed window, by every thread.
    pub reads: u64,
    /// Reads a second, all threads together.
    pub per_sec: f64,
    /// The median read, in nanoseconds.
    pub p50_ns: f64,
    /// The 99th-percentile read, in nanoseconds.
    pub p99_ns: f64,
    /// `keyring.cache hits` the probes counted, every thread together.
    pub hits: u64,
    /// The fewest hits one thread's probe counted.
    pub fewest_hits: u64,
    /// Blocks read from disk meanwhile ([`engram_store::PAGED_PREADS`]): none,
    /// or the run measured the disk and not the read.
    pub preads: u64,
}

/// Every run, by width and arm, in round order.
#[derive(Debug)]
pub struct Report {
    /// What the arms read.
    pub shape: Shape,
    /// The widths measured, in order.
    pub widths: Vec<usize>,
    /// The reads each thread's probe made.
    pub probe_reads: u32,
    /// The clock's tick, in nanoseconds ([`clock_tick`]): every latency is a
    /// whole number of them.
    pub tick_ns: f64,
    /// `(width, arm)` → its runs, one a round.
    pub runs: BTreeMap<(usize, Arm), Vec<Run>>,
}

/// A median with its range.
#[derive(Debug, Clone, Copy)]
pub struct Spread {
    /// The median.
    pub median: f64,
    /// The least.
    pub min: f64,
    /// The greatest.
    pub max: f64,
}

/// The median and range of `values`; NaN for none.
pub fn spread(values: impl IntoIterator<Item = f64>) -> Spread {
    let mut v: Vec<f64> = values.into_iter().collect();
    v.sort_by(f64::total_cmp);
    match (v.first(), v.last()) {
        (Some(&min), Some(&max)) => Spread {
            median: v[v.len() / 2],
            min,
            max,
        },
        _ => Spread {
            median: f64::NAN,
            min: f64::NAN,
            max: f64::NAN,
        },
    }
}

impl Report {
    /// The runs of `arm` at `width`.
    pub fn of(&self, width: usize, arm: Arm) -> &[Run] {
        self.runs.get(&(width, arm)).map_or(&[], Vec::as_slice)
    }

    /// The sealed arm's median reads a second over the plain arm's, at
    /// `width`: what the key ring costs a read's throughput, near 1 when its
    /// hit path costs little and far below it when the readers queue there.
    /// NaN when either arm has no run at `width`.
    pub fn rate_ratio(&self, width: usize) -> f64 {
        let rate = |arm: Arm| spread(self.of(width, arm).iter().map(|r| r.per_sec)).median;
        rate(Arm::Sealed) / rate(Arm::Plain)
    }

    /// The report as a table: per width and arm, the p50 and p99 of a read
    /// and the reads a second, each the median of the rounds with its range;
    /// then, per width, the sealed arm's cost over the plain one's medians,
    /// a latency difference under two clock ticks marked unresolved.
    pub fn render(&self) -> String {
        let rounds = self.runs.values().map(Vec::len).max().unwrap_or(0);
        let ran: Vec<Arm> =
            [Arm::Plain, Arm::Sealed].into_iter().filter(|a| self.runs.keys().any(|(_, arm)| arm == a)).collect();
        if let [alone] = ran[..] {
            return self.render_alone(alone, rounds);
        }
        let mut s = format!(
            "{}: sealed against plain, one binary, {rounds} interleaved rounds, medians [range]\n\
             clock tick {:.0} ns: a latency is a whole number of ticks, and a difference under two is unresolved\n\
             {:<6} {:<7} {:>24} {:>24} {:>32}\n",
            self.shape.name(),
            self.tick_ns,
            "width",
            "arm",
            "p50 ns",
            "p99 ns",
            "reads/s"
        );
        for &w in &self.widths {
            for arm in [Arm::Plain, Arm::Sealed] {
                let runs = self.of(w, arm);
                let p50 = spread(runs.iter().map(|r| r.p50_ns));
                let p99 = spread(runs.iter().map(|r| r.p99_ns));
                let rate = spread(runs.iter().map(|r| r.per_sec));
                s.push_str(&format!(
                    "{:<6} {:<7} {:>8.0} [{:>6.0}-{:>6.0}] {:>8.0} [{:>6.0}-{:>6.0}] {:>10.0} [{:>9.0}-{:>9.0}]\n",
                    w, arm.name(), p50.median, p50.min, p50.max, p99.median, p99.min, p99.max, rate.median,
                    rate.min, rate.max
                ));
            }
            let median = |arm: Arm, f: fn(&Run) -> f64| spread(self.of(w, arm).iter().map(f)).median;
            // A difference of a tick or so is the clock's, not the read's.
            let latency = |f: fn(&Run) -> f64| {
                let d = median(Arm::Sealed, f) - median(Arm::Plain, f);
                if d.abs() < 2.0 * self.tick_ns {
                    format!("{d:+.0} ns (unresolved, under two ticks)")
                } else {
                    format!("{d:+.0} ns")
                }
            };
            let sealed = self.of(w, Arm::Sealed);
            let probes = sealed.len() as f64 * w as f64 * f64::from(self.probe_reads.max(1));
            s.push_str(&format!(
                "{:<6} sealed over plain: p50 {}, p99 {}, reads/s x{:.3}; key hits per probe read {:.2}\n",
                w,
                latency(|r| r.p50_ns),
                latency(|r| r.p99_ns),
                self.rate_ratio(w),
                sealed.iter().map(|r| r.hits as f64).sum::<f64>() / probes.max(1.0),
            ));
        }
        s
    }

    /// The report of `arm` run alone: per width, its p50, p99 and reads a
    /// second, each the median of the rounds with its range, and the reads a
    /// second a reader, the median's share of one reader. Nothing compares
    /// it with another arm, since none ran.
    fn render_alone(&self, arm: Arm, rounds: usize) -> String {
        let mut s = format!(
            "{}: the {} arm alone, one posture, {rounds} rounds, medians [range]\n\
             clock tick {:.0} ns: a latency is a whole number of ticks\n\
             {:<6} {:<7} {:>24} {:>24} {:>32} {:>17}\n",
            self.shape.name(),
            arm.name(),
            self.tick_ns,
            "width",
            "arm",
            "p50 ns",
            "p99 ns",
            "reads/s",
            "reads/s a reader"
        );
        for &w in &self.widths {
            let runs = self.of(w, arm);
            let p50 = spread(runs.iter().map(|r| r.p50_ns));
            let p99 = spread(runs.iter().map(|r| r.p99_ns));
            let rate = spread(runs.iter().map(|r| r.per_sec));
            s.push_str(&format!(
                "{:<6} {:<7} {:>8.0} [{:>6.0}-{:>6.0}] {:>8.0} [{:>6.0}-{:>6.0}] {:>10.0} [{:>9.0}-{:>9.0}] {:>17.0}\n",
                w,
                arm.name(),
                p50.median,
                p50.min,
                p50.max,
                p99.median,
                p99.min,
                p99.max,
                rate.median,
                rate.min,
                rate.max,
                rate.median / w.max(1) as f64
            ));
        }
        s
    }
}

/// The prefix every row is under.
fn prefix() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

/// Value `i`: `bytes` long, distinct per row.
fn value(i: u32, bytes: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(bytes);
    let mut x = u64::from(i).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    while v.len() < bytes {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.truncate(bytes);
    v
}

/// A key ring under the built-in custodian and a table in memory.
fn ring() -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

/// A store holding `cfg.rows` rows in paged segments under `dir`, sealed at
/// rest or not, read through so its block cache holds every block.
fn store(cfg: &Config, sealed: bool, dir: &std::path::Path) -> Result<Store, String> {
    let store = if sealed {
        Store::with_at_rest(AtRest::new(ring(), Arc::new(|| 1)))
    } else {
        Store::new()
    };
    for i in 0..cfg.rows {
        store
            .put(&prefix(), &i.to_be_bytes(), StoredValue::Plain(value(i, cfg.value_bytes)))
            .map_err(|e| format!("put row {i}: {e:?}"))?;
    }
    // A budget, not an allocation: room for every decoded block several
    // times over, so no timed read faults one in ([`Run::preads`]).
    let budget = (cfg.rows as usize * (cfg.value_bytes + 512)).max(256 << 20);
    store
        .into_paged(dir, budget)
        .map_err(|e| format!("convert to paged storage in {}: {e}", dir.display()))?;
    // Read through twice: the cache admits a block to its main queue once it
    // is read again, and every row reads back as written.
    for _ in 0..2 {
        for i in 0..cfg.rows {
            if store.get(&prefix(), &i.to_be_bytes()).as_deref() != Some(&value(i, cfg.value_bytes)[..]) {
                return Err(format!("row {i} did not read back as written"));
            }
        }
    }
    Ok(store)
}

/// The ring shape's material: a ring, envelopes sealed under its realm's
/// key, and that key held outside it.
struct Envelopes {
    ring: Arc<KeyRing>,
    envelopes: Vec<Vec<u8>>,
    held: Arc<Dek>,
}

fn envelopes(cfg: &Config) -> Result<Envelopes, String> {
    let ring = ring();
    let id: KeyId = ring.provision(Realm(1), 0).map_err(|e| format!("provision: {e}"))?;
    let mut sealer = ring.sealer(Realm(1)).map_err(|e| format!("a sealer: {e}"))?;
    let envelopes = (0..cfg.rows.max(1))
        .map(|i| sealer.seal(&Secret::new(value(i, cfg.value_bytes))).into_vec())
        .collect();
    let held = ring.key(id).map_err(|e| format!("the key: {e}"))?;
    Ok(Envelopes { ring, envelopes, held })
}

/// What one read of `arm` does with row or envelope `i`.
enum Reader<'a> {
    Get(&'a Store),
    Ring(&'a Envelopes),
    Held(&'a Envelopes),
}

impl Reader<'_> {
    fn read(&self, i: u32) {
        match self {
            Reader::Get(store) => {
                std::hint::black_box(store.get(&prefix(), &i.to_be_bytes()));
            }
            Reader::Ring(e) => match e.ring.open(Realm(1), &e.envelopes[i as usize], &[]) {
                Ok(OpenOutcome::Opened(p)) => {
                    std::hint::black_box(p.len());
                }
                other => panic!("an envelope did not open through the ring: {other:?}"),
            },
            Reader::Held(e) => match engram_crypto::open(&e.held, &e.envelopes[i as usize]) {
                Ok(p) => {
                    std::hint::black_box(p.len());
                }
                Err(_) => panic!("an envelope did not open under its key"),
            },
        }
    }
}

/// Latencies in buckets of 8 ns up to ~1 ms, and past it one bucket: finer
/// than the clock that times a read, whose tick ([`clock_tick`]) is what
/// resolves a latency.
struct Histogram {
    buckets: Vec<u64>,
    count: u64,
}

const BUCKET_NS: u64 = 8;
const BUCKETS: usize = 131_072;

impl Histogram {
    fn new() -> Histogram {
        Histogram {
            buckets: vec![0; BUCKETS + 1],
            count: 0,
        }
    }

    fn add(&mut self, ns: u64) {
        let b = ((ns / BUCKET_NS) as usize).min(BUCKETS);
        self.buckets[b] += 1;
        self.count += 1;
    }

    fn merge(&mut self, other: &Histogram) {
        for (a, b) in self.buckets.iter_mut().zip(&other.buckets) {
            *a += b;
        }
        self.count += other.count;
    }

    /// The `q` quantile, in nanoseconds: its bucket's middle.
    fn quantile(&self, q: f64) -> f64 {
        let want = ((self.count as f64 * q).ceil() as u64).max(1);
        let mut seen = 0u64;
        for (b, n) in self.buckets.iter().enumerate() {
            seen += n;
            if seen >= want {
                return (b as u64 * BUCKET_NS) as f64 + BUCKET_NS as f64 / 2.0;
            }
        }
        f64::NAN
    }
}

/// One thread's pick of what to read next, a xorshift so threads read apart.
fn next(x: &mut u64) -> u64 {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    *x
}

/// The clock's tick: the least nonzero step between two readings of
/// [`Instant`] over a short spin — what one timed read resolves to. The
/// performance counter Windows times with runs at 10 MHz, so there it is
/// 100 ns; on Linux it is the cost of a reading, a few tens of nanoseconds.
pub fn clock_tick() -> Duration {
    let mut least = Duration::MAX;
    let mut steps = 0u32;
    let mut last = Instant::now();
    // Bounded by readings, not by the clock being measured. A clock that
    // never moves resolves nothing, and every difference is unresolved.
    for _ in 0..10_000_000u32 {
        let now = Instant::now();
        let step = now.duration_since(last);
        if step > Duration::ZERO {
            least = least.min(step);
            steps += 1;
            if steps == 1_000 {
                break;
            }
        }
        last = now;
    }
    least
}

/// `width` threads read through `reader` for `millis`, each read timed;
/// then each reads `probe` more under a trace, which counts what its reads
/// fired.
fn timed(reader: &Reader<'_>, cfg: &Config, width: usize, seed: u64) -> Run {
    let rows = u64::from(cfg.rows.max(1));
    let window = Duration::from_millis(cfg.millis);
    let start = std::sync::Barrier::new(width);
    let preads = engram_store::PAGED_PREADS.load(std::sync::atomic::Ordering::Relaxed);
    let per_thread: Vec<(Histogram, u64)> = std::thread::scope(|s| {
        let readers: Vec<_> = (0..width)
            .map(|t| {
                let start = &start;
                s.spawn(move || {
                    let mut x = (seed ^ (t as u64 + 1).wrapping_mul(0xA24B_AED4_963E_E407)) | 1;
                    let mut h = Histogram::new();
                    start.wait();
                    let until = Instant::now() + window;
                    loop {
                        // Each read is timed; the window is checked every 64.
                        for _ in 0..64 {
                            let i = (next(&mut x) % rows) as u32;
                            let t0 = Instant::now();
                            reader.read(i);
                            h.add(t0.elapsed().as_nanos() as u64);
                        }
                        if Instant::now() >= until {
                            break;
                        }
                    }
                    // The probe: what this thread's reads fire, counted.
                    let ((), trace) = engram_observe::with_trace(|| {
                        for _ in 0..cfg.probe_reads {
                            reader.read((next(&mut x) % rows) as u32);
                        }
                    });
                    (h, trace.counters().get(HITS).copied().unwrap_or(0))
                })
            })
            .collect();
        readers.into_iter().map(|r| r.join().expect("a reader")).collect()
    });
    let mut all = Histogram::new();
    for (h, _) in &per_thread {
        all.merge(h);
    }
    Run {
        reads: all.count,
        per_sec: all.count as f64 / window.as_secs_f64(),
        p50_ns: all.quantile(0.50),
        p99_ns: all.quantile(0.99),
        hits: per_thread.iter().map(|(_, n)| n).sum(),
        fewest_hits: per_thread.iter().map(|(_, n)| *n).min().unwrap_or(0),
        preads: engram_store::PAGED_PREADS.load(std::sync::atomic::Ordering::Relaxed) - preads,
    }
}

/// Whether `run` is what `arm` claims: a sealed run's every probe asked the
/// key ring, a plain run's none did — and neither read a block from disk.
pub fn fired_as(arm: Arm, run: &Run) -> Result<(), String> {
    if run.preads > 0 {
        return Err(format!(
            "a {} run read {} blocks from disk: the block cache does not hold the rows, and it measured the disk",
            arm.name(),
            run.preads
        ));
    }
    match arm {
        Arm::Sealed if run.fewest_hits == 0 => Err(format!(
            "a sealed run's probe counted no {HITS} on some thread ({} in all): its reads did not reach the key ring",
            run.hits
        )),
        Arm::Plain if run.hits > 0 => Err(format!(
            "a plain run's probe counted {} {HITS}: its reads asked the key ring",
            run.hits
        )),
        _ => Ok(()),
    }
}

/// Build both arms' material — stores under `scratch` — and run every round,
/// refusing the run at the first round whose arm did not fire as it claims.
/// With [`Config::only`], one arm's material alone is built, and only it is
/// timed.
pub fn run(cfg: &Config, scratch: &std::path::Path) -> Result<Report, String> {
    let wants = |arm: Arm| cfg.only.is_none_or(|only| only == arm);
    let mut report = Report {
        shape: cfg.shape,
        widths: cfg.widths.clone(),
        probe_reads: cfg.probe_reads,
        tick_ns: clock_tick().as_nanos() as f64,
        runs: BTreeMap::new(),
    };
    let mut rounds = |sealed: Option<&Reader<'_>>, plain: Option<&Reader<'_>>| -> Result<(), String> {
        for round in 0..cfg.rounds {
            let order = if round % 2 == 0 {
                [Arm::Sealed, Arm::Plain]
            } else {
                [Arm::Plain, Arm::Sealed]
            };
            for &width in &cfg.widths {
                for arm in order {
                    let Some(reader) = (if arm == Arm::Sealed { sealed } else { plain }) else {
                        continue;
                    };
                    let run = timed(reader, cfg, width, ((round as u64) << 32) | width as u64);
                    fired_as(arm, &run).map_err(|e| format!("round {round}, width {width}: {e}"))?;
                    report.runs.entry((width, arm)).or_default().push(run);
                }
            }
        }
        Ok(())
    };
    match cfg.shape {
        Shape::StoreGet => {
            let sealed_dir = scratch.join("sealed");
            let plain_dir = scratch.join("plain");
            for (d, arm) in [(&sealed_dir, Arm::Sealed), (&plain_dir, Arm::Plain)] {
                let _ = std::fs::remove_dir_all(d);
                if wants(arm) {
                    std::fs::create_dir_all(d).map_err(|e| format!("create {}: {e}", d.display()))?;
                }
            }
            let ran = (|| {
                let sealed = if wants(Arm::Sealed) { Some(store(cfg, true, &sealed_dir)?) } else { None };
                let plain = if wants(Arm::Plain) { Some(store(cfg, false, &plain_dir)?) } else { None };
                let (sealed, plain) = (sealed.as_ref().map(Reader::Get), plain.as_ref().map(Reader::Get));
                rounds(sealed.as_ref(), plain.as_ref())
            })();
            let _ = std::fs::remove_dir_all(&sealed_dir);
            let _ = std::fs::remove_dir_all(&plain_dir);
            ran?;
        }
        Shape::RingOpen => {
            let e = envelopes(cfg)?;
            let (ring, held) = (Reader::Ring(&e), Reader::Held(&e));
            rounds(wants(Arm::Sealed).then_some(&ring), wants(Arm::Plain).then_some(&held))?;
        }
    }
    Ok(report)
}
