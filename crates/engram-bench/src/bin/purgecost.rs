#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! `purgecost` — what a history purge of a data directory's log costs the
//! writers beside it (ledger L-814; remediation plan L10).
//!
//! # The question
//!
//! A shred, a dropped namespace or a dropped column asks a data directory
//! (`--data-dir`) for a history purge: a compaction of every segment, then
//! the log rewritten without the records of what the compaction let go
//! (`Store::purge_log_history`). The rewrite runs in two phases so that
//! writers wait only for the second. The first reads back every record the
//! file held when the purge began, sorts and writes the ones kept to a
//! successor beside the log, and syncs it, with no latch held. The second
//! holds the group-commit mutex and the log latch while it takes the records
//! appended meanwhile from memory, closes the successor off with its final
//! beacon and the space it zero-fills ahead, syncs it, renames it over the
//! log and syncs the directory. Every writer's commit waits for that second
//! phase, and nothing had timed either phase or what the writers waited.
//! The budget proposed for it: the second phase within a small multiple of
//! one group-commit sync, plus the copy of the records appended during the
//! first.
//!
//! # What it runs
//!
//! One posture, a deployment's data directory: a store sealed at rest under
//! a key ring, its write-ahead log a data directory's whole history, group
//! commit on. `--rows` persons are written first, in commits of 10,000. Then
//! each of `--rounds` rounds:
//!
//! 1. a slice of the persons, `--superseded` of them, is updated in one
//!    commit, so the compaction has versions to retire and the purge records
//!    to drop;
//! 2. `--writers` threads start, each committing one small `CREATE` after
//!    another into a graph of their own, each commit made durable by the
//!    group commit before the next (`Store::sync_pending`, as a server's
//!    flusher does), and each commit's start and end recorded;
//! 3. after `--baseline-secs`, the store is sealed and compacted
//!    (`Store::compact_all`), and the log purged, the store's phase hook
//!    stamping each phase as the purge tells it: `log rewrite begun`, `log
//!    rewrite's bulk synced`, `log rewrite installed`;
//! 4. the writers run on for a quarter of a second, and stop.
//!
//! # What it reports
//!
//! Each round as one JSON line, `{"purge_round": ...}`: the compaction's
//! milliseconds; the first phase's (from `begun` to `bulk synced`) and the
//! second's (from `bulk synced` to `installed`: its wait for the group-commit
//! mutex and its hold of it); the purge's whole call; the records kept and
//! dropped, and those it took from memory (appended during the first
//! phase); and the writers' commits — those wholly before the compaction
//! (the baseline: what one group-commit sync costs a commit here), those
//! that overlapped the first phase, and those that overlapped the second —
//! each as a count, p50, p99 and slowest, in microseconds. Then the medians
//! of the rounds quoted, with their ranges, `{"purge": ...}`.
//!
//! # A round is quoted only if it measured that
//!
//! Its purge dropped records, its three phases were told in order, it took
//! records from memory (writers appended while the first phase read the
//! log), and a writer's commit overlapped the second phase. A round without
//! one of them is NOT QUOTED, on stderr, with what it lacked. Nothing is
//! printed until every round has run, and a run with a round not quoted
//! prints no figure and exits 2.
//!
//! ```text
//! purgecost [--rows 3000000] [--superseded 0.1] [--writers 8] [--rounds 5]
//!           [--baseline-secs 2] [--dir DIR]
//! ```
//!
//! The defaults are SF1's scale: three million persons is about SF1's
//! nodes. `--dir` is where the data directory is made (a directory of its
//! own inside it, removed at the end); the system's temporary directory by
//! default.

// THE ALLOCATOR THE SERVER RUNS ON. The engine runs in this process, so on
// musl, without the server's allocator, the compaction, the purge and every
// writer would be timed on musl's malloc, a single arena whose one lock
// every allocating thread queues on (engram-server's Cargo.toml).
// musl-only, as in `engram-server`.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_bench::floor::median_range;
use engram_bench::report::Tail;
use engram_crypto::{KeyRing, KeyRingConfig, KeyRng, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::Value;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

/// The counter a purge's trace counts the records it took from memory by.
const FROM_MEMORY: &str = "store.log records a rewrite took from memory";

/// The phases a purge tells its hook, in order.
const PHASES: [&str; 3] = ["log rewrite begun", "log rewrite's bulk synced", "log rewrite installed"];

/// How a run is made.
struct Options {
    rows: u64,
    superseded: f64,
    writers: usize,
    rounds: usize,
    baseline: Duration,
    dir: PathBuf,
}

/// The value after `name`, wherever it is.
fn flag(argv: &[String], name: &str) -> Option<String> {
    argv.iter().position(|a| a == name).and_then(|i| argv.get(i + 1)).cloned()
}

/// The number after `name`, or `default` without one; one that is not a
/// number is refused by name.
fn number<T: std::str::FromStr>(argv: &[String], name: &str, default: T) -> Result<T, String> {
    match flag(argv, name) {
        None => Ok(default),
        Some(v) => v.trim().parse().map_err(|_| format!("{name} takes a number, not `{v}`")),
    }
}

fn options(argv: &[String]) -> Result<Options, String> {
    let superseded: f64 = number(argv, "--superseded", 0.1)?;
    if !(superseded > 0.0 && superseded <= 1.0) {
        return Err(format!(
            "--superseded takes the share of the persons a round updates, above 0 and at most 1, not {superseded}"
        ));
    }
    let rounds = number(argv, "--rounds", 5usize)?;
    if rounds == 0 {
        return Err("--rounds takes one round at least".into());
    }
    Ok(Options {
        rows: number(argv, "--rows", 3_000_000u64)?,
        superseded,
        writers: number(argv, "--writers", 8usize)?,
        rounds,
        baseline: Duration::from_secs_f64(number(argv, "--baseline-secs", 2.0f64)?.max(0.0)),
        dir: flag(argv, "--dir").map_or_else(std::env::temp_dir, PathBuf::from),
    })
}

/// A data directory made for one run, removed on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A key ring over a root made for this run, its keys in memory: the store
/// seals at rest as a deployment's does.
fn at_rest() -> Result<Arc<AtRest>, String> {
    let rng = Arc::new(SystemKeyRng::new());
    let mut root = [0u8; 32];
    rng.fill(&mut root).map_err(|_| "the key generator is unavailable".to_string())?;
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, root)], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    Ok(AtRest::new(ring, Arc::new(engram_server::unix_ms)))
}

fn run(g: &Graph, q: &str, params: BTreeMap<String, Value>) -> Result<(), String> {
    let stmt = engram_cypher::parse_any(q).map_err(|e| format!("{q}: {e}"))?;
    run_stmt(g, &stmt, params).map(|_| ()).map_err(|e| format!("{q}: {e}"))
}

/// One writer commit: when it began and ended, µs from the run's start.
type Commit = (u64, u64);

/// What one round measured.
#[derive(Debug, Default)]
struct Round {
    compact_ms: f64,
    phase1_ms: f64,
    phase2_ms: f64,
    purge_ms: f64,
    kept: u64,
    dropped: u64,
    from_memory: u64,
    /// The phases told, in the order they were, µs from the run's start.
    phases: Vec<(&'static str, u64)>,
    baseline: Vec<u64>,
    phase1: Vec<u64>,
    phase2: Vec<u64>,
}

impl Round {
    fn at(&self, phase: &str) -> Option<u64> {
        self.phases.iter().find(|(p, _)| *p == phase).map(|(_, t)| *t)
    }
}

/// Why `r` cannot be quoted, or `None`.
fn refused(r: &Round) -> Option<String> {
    let told: Vec<&str> = r.phases.iter().map(|(p, _)| *p).collect();
    if told != PHASES {
        return Some(format!("the purge told the phases {told:?}, where {PHASES:?} were due in order"));
    }
    if r.dropped == 0 {
        return Some("the purge dropped no record: there was nothing to rewrite, and nothing was timed".into());
    }
    if r.phase2.is_empty() {
        return Some(
            "no writer's commit overlapped the second phase, which holds the group-commit mutex and the log latch: \
             what it costs a writer was not measured"
                .into(),
        );
    }
    if r.from_memory == 0 {
        return Some(
            "no record was appended while the first phase read the log, so the second copied none: the round does \
             not measure the delta it copies"
                .into(),
        );
    }
    None
}

fn tail_json(v: &[u64]) -> String {
    let mut s = v.to_vec();
    s.sort_unstable();
    let t = Tail::of(&s);
    format!("{{\"n\":{},\"p50_us\":{},\"p99_us\":{},\"max_us\":{}}}", s.len(), t.p50, t.p99, t.max)
}

fn round(store: &Store, people: &Graph, writers: &Arc<Graph>, opts: &Options, no: usize, t0: Instant) -> Result<Round, String> {
    let us = move || t0.elapsed().as_micros() as u64;
    // 1. A slice superseded: versions for the compaction to retire.
    let every = (1.0 / opts.superseded).round().max(1.0) as u64;
    let slot = no as u64 % every;
    run(people, &format!("MATCH (n:P) WHERE n.i % {every} = {slot} SET n.v = n.v + 1"), BTreeMap::new())?;
    store.sync_pending().map_err(|e| format!("the update's sync: {e}"))?;

    // 2. The writers.
    let stop = Arc::new(AtomicBool::new(false));
    let failed: Arc<Mutex<Option<String>>> = Arc::default();
    let seq = Arc::new(AtomicU64::new(0));
    let hs: Vec<_> = (0..opts.writers)
        .map(|w| {
            let (stop, failed, seq, g, s) = (
                Arc::clone(&stop),
                Arc::clone(&failed),
                Arc::clone(&seq),
                Arc::clone(writers),
                store.clone(),
            );
            std::thread::spawn(move || -> Vec<Commit> {
                let stmt = match engram_cypher::parse_any("CREATE (:W {w: $w, n: $n})") {
                    Ok(s) => s,
                    Err(e) => {
                        *failed.lock().unwrap_or_else(|e| e.into_inner()) = Some(format!("the writers' statement: {e}"));
                        return Vec::new();
                    }
                };
                let mut out = Vec::new();
                while !stop.load(Ordering::Relaxed) {
                    let params = BTreeMap::from([
                        ("w".to_string(), Value::Int(w as i64)),
                        ("n".to_string(), Value::Int(seq.fetch_add(1, Ordering::Relaxed) as i64)),
                    ]);
                    let began = us();
                    let done = run_stmt(&g, &stmt, params)
                        .map_err(|e| e.to_string())
                        .and_then(|_| s.sync_pending().map_err(|e| e.to_string()));
                    if let Err(e) = done {
                        *failed.lock().unwrap_or_else(|e| e.into_inner()) = Some(format!("writer {w}: {e}"));
                        break;
                    }
                    out.push((began, us()));
                }
                out
            })
        })
        .collect();
    std::thread::sleep(opts.baseline);

    // 3. The compaction and the purge, its phases stamped.
    let mut r = Round::default();
    let compact_from = us();
    let c = Instant::now();
    store.seal();
    store.compact_all();
    r.compact_ms = c.elapsed().as_secs_f64() * 1e3;
    let told: Arc<Mutex<Vec<(&'static str, u64)>>> = Arc::default();
    {
        let told = Arc::clone(&told);
        store.set_phase_hook(Some(Arc::new(move |phase: &'static str| {
            if PHASES.contains(&phase) {
                told.lock().unwrap_or_else(|e| e.into_inner()).push((phase, us()));
            }
        })));
    }
    let p = Instant::now();
    let (purged, trace) = engram_observe::with_trace(|| store.purge_log_history());
    r.purge_ms = p.elapsed().as_secs_f64() * 1e3;
    store.set_phase_hook(None);

    // 4. A little more writing after it, then stop.
    std::thread::sleep(Duration::from_millis(250));
    stop.store(true, Ordering::Relaxed);
    let mut commits = Vec::new();
    for h in hs {
        commits.extend(h.join().map_err(|_| "a writer panicked".to_string())?);
    }
    if let Some(e) = failed.lock().unwrap_or_else(|e| e.into_inner()).take() {
        return Err(e);
    }
    let purged = purged.map_err(|e| format!("the purge: {e}"))?;
    if let Some(pg) = purged {
        (r.kept, r.dropped) = (pg.kept, pg.dropped);
    }
    r.from_memory = trace.counters().get(FROM_MEMORY).copied().unwrap_or(0);
    r.phases = std::mem::take(&mut *told.lock().unwrap_or_else(|e| e.into_inner()));
    if let (Some(b), Some(s), Some(i)) = (r.at(PHASES[0]), r.at(PHASES[1]), r.at(PHASES[2])) {
        r.phase1_ms = (s.saturating_sub(b)) as f64 / 1e3;
        r.phase2_ms = (i.saturating_sub(s)) as f64 / 1e3;
        let overlaps = |(from, to): (u64, u64), (a, z): Commit| a <= to && z >= from;
        for c in commits {
            let took = c.1 - c.0;
            if c.1 < compact_from {
                r.baseline.push(took);
            }
            if overlaps((b, s), c) {
                r.phase1.push(took);
            }
            if overlaps((s, i), c) {
                r.phase2.push(took);
            }
        }
    }
    Ok(r)
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let opts = match options(&argv) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("[purgecost] {e}");
            std::process::exit(2);
        }
    };
    let dir = Scratch(opts.dir.join(format!("engram-purgecost-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    if let Err(e) = std::fs::create_dir_all(&dir.0) {
        eprintln!("[purgecost] {}: {e}", dir.0.display());
        std::process::exit(2);
    }
    let code = match measure(&opts, &dir) {
        Ok(0) => 0,
        Ok(n) => {
            eprintln!("[purgecost] {n} round(s) not quoted: no figure is printed, and the run proves nothing");
            2
        }
        Err(e) => {
            eprintln!("[purgecost] {e}");
            2
        }
    };
    drop(dir);
    std::process::exit(code);
}

/// The run: how many rounds were not quoted.
fn measure(opts: &Options, dir: &Scratch) -> Result<usize, String> {
    let ar = at_rest()?;
    let wal = dir.0.join("engram.wal");
    let store = Store::open_wal_with(&wal, Some(ar)).map_err(|e| format!("the data directory {}: {e}", wal.display()))?;
    store.set_group_commit(true);
    let people = Graph::new(store.clone(), Realm(1), Namespace(1));
    let writers = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(2)));
    let t0 = Instant::now();
    let mut at = 0u64;
    while at < opts.rows {
        let to = (at + 10_000).min(opts.rows);
        run(&people, &format!("UNWIND range({at}, {}) AS i CREATE (:P {{i: i, v: 0}})", to - 1), BTreeMap::new())?;
        store.sync_pending().map_err(|e| format!("the load's sync: {e}"))?;
        at = to;
    }
    let loaded_s = t0.elapsed().as_secs_f64();
    println!(
        "# purgecost: {} persons ({loaded_s:.1} s to load), {:.3} of them superseded a round, {} writer(s), {} \
         round(s), {:.1} s of writing before each purge; a data directory sealed at rest, group commit on; build={} \
         engram={}",
        opts.rows,
        opts.superseded,
        opts.writers,
        opts.rounds,
        opts.baseline.as_secs_f64(),
        if cfg!(debug_assertions) { "debug" } else { "release" },
        engram::VERSION,
    );
    let mut quoted = Vec::new();
    let mut refused_rounds = 0usize;
    for no in 0..opts.rounds {
        let r = round(&store, &people, &writers, opts, no, t0)?;
        match refused(&r) {
            Some(why) => {
                refused_rounds += 1;
                eprintln!("[purgecost] NOT QUOTED: round {no}: {why}");
            }
            None => quoted.push(r),
        }
    }
    if refused_rounds > 0 {
        return Ok(refused_rounds);
    }
    for (no, r) in quoted.iter().enumerate() {
        println!(
            "{{\"purge_round\":{no},\"compact_ms\":{:.3},\"phase1_ms\":{:.3},\"phase2_ms\":{:.3},\"purge_ms\":{:.3},\
             \"kept\":{},\"dropped\":{},\"from_memory\":{},\"phase2_writes\":{},\"baseline\":{},\"during_phase1\":{},\
             \"during_phase2\":{}}}",
            r.compact_ms,
            r.phase1_ms,
            r.phase2_ms,
            r.purge_ms,
            r.kept,
            r.dropped,
            r.from_memory,
            r.phase2.len(),
            tail_json(&r.baseline),
            tail_json(&r.phase1),
            tail_json(&r.phase2),
        );
    }
    let triple = |pick: &dyn Fn(&Round) -> f64, places: usize| {
        let (m, lo, hi) = median_range(&quoted.iter().map(pick).collect::<Vec<_>>());
        format!("[{m:.places$},{lo:.places$},{hi:.places$}]")
    };
    let p99 = |v: &[u64]| {
        let mut s = v.to_vec();
        s.sort_unstable();
        Tail::of(&s).p99 as f64
    };
    println!(
        "{{\"purge\":{{\"rounds\":{},\"phase1_ms\":{},\"phase2_ms\":{},\"from_memory\":{},\"baseline_p50_us\":{},\
         \"baseline_p99_us\":{},\"phase2_p99_us\":{},\"phase2_max_us\":{}}}}}",
        quoted.len(),
        triple(&|r| r.phase1_ms, 3),
        triple(&|r| r.phase2_ms, 3),
        triple(&|r| r.from_memory as f64, 0),
        triple(
            &|r| {
                let mut s = r.baseline.clone();
                s.sort_unstable();
                Tail::of(&s).p50 as f64
            },
            0
        ),
        triple(&|r| p99(&r.baseline), 0),
        triple(&|r| p99(&r.phase2), 0),
        triple(&|r| r.phase2.iter().copied().max().unwrap_or(0) as f64, 0),
    );
    Ok(0)
}
