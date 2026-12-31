#![allow(clippy::disallowed_methods)]
//! `advancecost` — what one follower advance costs as the rows its stream cleared before grow (ledger L-2453).
//!
//! # Why
//!
//! A follower's `CALL engram.follower.advance(stream, through)` deletes the seq rows applied since its stream's mark
//! and raises the mark. A deleted row stays in the sealed segments as a deleted key until a full compaction drops it
//! (a young merge keeps it), so an advance that walks its stream's whole seq prefix meets every row the stream ever
//! cleared, to find the few applied since its last advance. This builds a paged store holding D cleared rows over a
//! chosen number of young segments, and times the advance as the server runs the statement, with the replays'
//! commits beside it.
//!
//! # What it builds, through the engine's own calls
//!
//! - a base: a full compaction's output of `--filler` nodes;
//! - D seqs applied by replays, `--batch` to a transaction, in rounds: each round's rows paged out, then advanced
//!   past and the advance's deletes paged out after them, so a cleared row is a deleted key over a sealed row, as on
//!   a server whose seals come between a follower's replays and its advance. Each round also sets `--churn` filler
//!   properties before each seal, so a round seals the same segments when D is 0;
//! - the first `--merged` rounds merged young into one segment, which keeps their deleted keys; the `--unmerged`
//!   rounds after it left as they were sealed;
//! - 13 live seqs above the mark: 10 paged out, 3 in the write tail.
//!
//! No compaction runs but those: the store is the engine's, with no server's maintenance thread, so a server's
//! trigger for a fold at tombstone density (`tombstone_ratio`), which would drop every deleted key, is not run.
//! The segments and tombstones each arm prints are the store's own count after the build.
//!
//! # What it times
//!
//! Each rep applies 13 seqs by replays, each its own transaction (the replay's commit timed), then runs
//! `CALL engram.follower.advance($stream, $through)` as the Bolt server runs an autocommit statement (engram-bolt's
//! `server.rs`): a transaction marked autocommit (`Graph::with_autocommit_txn`) acting for the follower
//! (`follower::with_follower`), the statement through the executor (`run_stmt`), `Graph::commit_owned_reporting`,
//! and a re-run on a conflict up to the graph's autocommit retry limit. The server's escalation lane queues
//! write-write conflicts alone, and an advance's are over its read range, so it is not modelled. Timed from the
//! first attempt's open to the last's commit: what the statement table's clock charges the statement.
//!
//! One rep more, not timed, under `engram_observe::with_counters`: the blocks of the paged segments the advance read
//! (`paged.block cache` hits and misses, of point reads and of scans), the measured "met per advance".
//!
//! With `--writer`, the timed reps run beside a node writer, a replayer of this stream's seqs far above the mark and
//! a replayer of another stream, each replayer at `--replay-rate` a second; a seal and a young merge run during
//! them. The writer runs at most `--writes-per-rep` commits ahead of the advances timed, so every arm takes the same
//! writes however long its advances run. Attempts and the advances that ran out of re-runs are printed.
//!
//! # Usage
//!
//! ```text
//! advancecost [--dead 0,100000,1000000,2000000] [--merged 4] [--unmerged 0,31] [--reps 31] [--cache-mb 64]
//!             [--filler 200000] [--churn 1000] [--batch 1000] [--writer] [--replay-rate 200]
//!             [--writes-per-rep 1000] [--dir DIR] [--label TEXT]
//! ```
//!
//! Young segments: the merge's one (with `--merged` above 0), two a round after it, and the live seqs' one; so
//! `--unmerged 0` is 2 and `--unmerged 31` is 64, above the base. `--cache-mb` is the block cache: a server whose
//! cache its working set keeps full admits no block a scan reads (`BlockCache::insert_scan` admits into free room
//! only), so the default is smaller than the cleared rows' blocks at a million, to model that.

// THE ALLOCATOR THE SERVER RUNS ON, as `engram-server` builds it on musl.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_cypher::{Value, parse_any};
use engram_graph::follower::{FollowerStream, with_follower};
use engram_graph::{Graph, GraphError, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::paged::BlockCache;

const ISSUER: &str = "bench";
const SUBJECT: &str = "advancecost";
const STREAM: &str = "t";
const OTHER_STREAM: &str = "u";
/// Live seqs above the mark at the first timed advance, and applied before each.
const LIVE: u64 = 13;
/// The seq the writer variant's replayer of this stream starts at: far above every advance.
const FAR: u64 = 1 << 40;
const ADVANCE: &str = "CALL engram.follower.advance($stream, $through) YIELD below, unapplied RETURN below, unapplied";
/// Every read of a block of a paged segment: each lookup counts exactly one of these.
const BLOCKS_READ: [&str; 4] =
    ["paged.block cache hit", "paged.block cache miss", "paged.block cache scan hit", "paged.block cache scan miss"];

struct Options {
    dead: Vec<u64>,
    merged: usize,
    unmerged: Vec<usize>,
    reps: usize,
    cache_mb: usize,
    filler: usize,
    churn: usize,
    batch: usize,
    writer: bool,
    replay_rate: u64,
    writes_per_rep: u64,
    dir: PathBuf,
    label: String,
}

fn flag(argv: &[String], name: &str) -> Option<String> {
    argv.iter().position(|a| a == name).and_then(|i| argv.get(i + 1)).cloned()
}

fn number(argv: &[String], name: &str, default: usize, least: usize) -> Result<usize, String> {
    match flag(argv, name) {
        None => Ok(default),
        Some(v) => match v.trim().parse::<usize>() {
            Ok(n) if n >= least => Ok(n),
            _ => Err(format!("{name} takes a number of {least} or more, not `{v}`")),
        },
    }
}

fn list<T: std::str::FromStr>(argv: &[String], name: &str, default: Vec<T>) -> Result<Vec<T>, String> {
    match flag(argv, name) {
        None => Ok(default),
        Some(v) => v
            .split(',')
            .map(|n| n.trim().parse::<T>().map_err(|_| format!("{name} takes numbers separated by commas, not `{v}`")))
            .collect(),
    }
}

fn options(argv: &[String]) -> Result<Options, String> {
    let o = Options {
        dead: list(argv, "--dead", vec![0, 100_000, 1_000_000, 2_000_000])?,
        merged: number(argv, "--merged", 4, 1)?,
        unmerged: list(argv, "--unmerged", vec![0, 31])?,
        reps: number(argv, "--reps", 31, 3)?,
        cache_mb: number(argv, "--cache-mb", 64, 1)?,
        filler: number(argv, "--filler", 200_000, 2)?,
        churn: number(argv, "--churn", 1_000, 1)?,
        batch: number(argv, "--batch", 1_000, 1)?,
        writer: argv.iter().any(|a| a == "--writer"),
        replay_rate: number(argv, "--replay-rate", 200, 1)? as u64,
        writes_per_rep: number(argv, "--writes-per-rep", 1_000, 1)? as u64,
        dir: flag(argv, "--dir").map_or_else(
            || std::env::temp_dir().join(format!("advancecost-{}", std::process::id())),
            PathBuf::from,
        ),
        label: flag(argv, "--label").unwrap_or_else(|| "this build".into()),
    };
    if o.churn * 2 > o.filler {
        return Err(format!("--churn {} needs --filler of at least twice it", o.churn));
    }
    Ok(o)
}

fn graph_err(what: &str) -> impl Fn(GraphError) -> String + '_ {
    move |e| format!("{what}: {e:?}")
}

/// `seqs` applied by replays, `batch` to a transaction: the build's, where only the rows matter.
fn apply(g: &Graph, s: &FollowerStream, seqs: std::ops::Range<u64>, batch: usize) -> Result<(), String> {
    let all: Vec<u64> = seqs.collect();
    for chunk in all.chunks(batch) {
        let txn = g.open_txn();
        let (txn, done) = g.with_txn(txn, || chunk.iter().try_for_each(|&q| g.follower_note_applied(s, q)));
        done.map_err(graph_err("a replay's record"))?;
        g.commit_owned(txn).map_err(graph_err("a replay's commit"))?;
    }
    Ok(())
}

/// One replay of `seq`, as the server runs one: checked at its begin, its write, its seq recorded, committed.
/// The commit's time in microseconds; `None` when a conflict refused it.
fn replay(g: &Graph, s: &FollowerStream, seq: u64, node: u64) -> Result<Option<f64>, String> {
    let txn = g.open_txn();
    let (txn, done) = g.with_txn(txn, || -> Result<(), GraphError> {
        if g.follower_seq_applied(s, seq)? {
            return Err(GraphError::Corrupt(format!("seq {seq} read applied before its replay")));
        }
        g.set_props(true, node, &[("v", Value::Int(seq as i64))])?;
        g.follower_note_applied(s, seq)
    });
    if let Err(e) = done {
        g.rollback_owned(txn);
        return Err(format!("replay of {seq}: {e:?}"));
    }
    let t = Instant::now();
    match g.commit_owned(txn) {
        Ok(()) => Ok(Some(t.elapsed().as_secs_f64() * 1e6)),
        Err(GraphError::TxnConflict) => Ok(None),
        Err(e) => Err(format!("replay of {seq}'s commit: {e:?}")),
    }
}

/// `n` filler properties set, from `from`, in one transaction.
fn churn(g: &Graph, filler: &[u64], from: usize, n: usize, round: usize) -> Result<(), String> {
    let txn = g.open_txn();
    let (txn, done) = g.with_txn(txn, || {
        filler[from..from + n].iter().try_for_each(|&id| g.set_props(true, id, &[("c", Value::Int(round as i64))]))
    });
    done.map_err(graph_err("churn"))?;
    g.commit_owned(txn).map_err(graph_err("churn's commit"))
}

fn page_out(store: &Store, dir: &Path, cache: &Arc<BlockCache>) -> Result<(), String> {
    store.seal();
    store.spill_sealed_into(dir, cache).map(|_| ()).map_err(|e| format!("spill: {e}"))
}

/// The advance as the Bolt server runs an autocommit statement: its time in milliseconds, its attempts, and
/// whether it ran out of re-runs.
fn advance(g: &Graph, stmt: &engram_cypher::Stmt, through: u64) -> Result<(f64, u32, bool), String> {
    let params = BTreeMap::from([
        ("stream".to_string(), Value::Str(STREAM.into())),
        ("through".to_string(), Value::Int(through as i64)),
    ]);
    let retries = g.autocommit_retry_limit();
    let t = Instant::now();
    let mut attempt = 0u32;
    loop {
        let txn = g.open_txn();
        let (txn, r) = g.with_autocommit_txn(txn, || {
            with_follower(Some((ISSUER.into(), SUBJECT.into())), || run_stmt(g, stmt, params.clone()))
        });
        let conflict = match r {
            Ok(_) => match g.commit_owned_reporting(txn) {
                Ok(()) => return Ok((t.elapsed().as_secs_f64() * 1e3, attempt + 1, false)),
                Err((GraphError::TxnConflict, _)) => true,
                Err((e, _)) => return Err(format!("the advance's commit: {e:?}")),
            },
            Err(RunError::Graph(GraphError::TxnConflict)) => {
                g.rollback_owned(txn);
                true
            }
            Err(e) => {
                g.rollback_owned(txn);
                return Err(format!("the advance: {e}"));
            }
        };
        if conflict && attempt >= retries {
            return Ok((t.elapsed().as_secs_f64() * 1e3, attempt + 1, true));
        }
        attempt += 1;
    }
}

struct Built {
    g: Arc<Graph>,
    store: Store,
    cache: Arc<BlockCache>,
    s: FollowerStream,
    other: FollowerStream,
    filler: Vec<u64>,
    /// The next seq to apply.
    next: u64,
    secs: f64,
}

fn build(o: &Options, dead: u64, unmerged: usize, dir: &Path) -> Result<Built, String> {
    let t = Instant::now();
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    engram_graph::Graph::give_the_store_its_keys();
    let (store, cache) = Store::open_paged_dir(dir, o.cache_mb << 20).map_err(|e| format!("open paged: {e}"))?;
    let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    let s = g.follower_stream(ISSUER, SUBJECT, STREAM).map_err(graph_err("the stream"))?;
    let other = g.follower_stream(ISSUER, SUBJECT, OTHER_STREAM).map_err(graph_err("the other stream"))?;
    // The base: two segments of filler, folded (a compaction of one segment is skipped as done, and writes none).
    let mut filler = Vec::with_capacity(o.filler);
    for half in 0..2usize {
        let ids: Vec<usize> = (half * o.filler / 2..(half + 1) * o.filler / 2).collect();
        for chunk in ids.chunks(10_000) {
            let txn = g.open_txn();
            let (txn, made) = g.with_txn(txn, || {
                chunk
                    .iter()
                    .map(|&i| g.create_node(&["Filler".into()], &BTreeMap::from([("k".to_string(), Value::Int(i as i64))])))
                    .collect::<Result<Vec<u64>, GraphError>>()
            });
            filler.extend(made.map_err(graph_err("filler"))?);
            g.commit_owned(txn).map_err(graph_err("filler's commit"))?;
        }
        page_out(&store, dir, &cache)?;
    }
    store.compact_paged_to_dir(dir, &cache).map_err(|e| format!("the base: {e}"))?;
    let rounds = o.merged + unmerged;
    let per = dead / rounds as u64;
    let mut next = 1u64;
    for round in 0..rounds {
        let n = if round + 1 == rounds { dead - per * (rounds as u64 - 1) } else { per };
        apply(&g, &s, next..next + n, o.batch)?;
        next += n;
        churn(&g, &filler, 0, o.churn, round)?;
        page_out(&store, dir, &cache)?;
        if n > 0 {
            g.follower_advance(&s, next - 1).map_err(graph_err("a build's advance"))?;
        }
        churn(&g, &filler, o.churn, o.churn, round)?;
        page_out(&store, dir, &cache)?;
        if round + 1 == o.merged {
            store
                .compact_paged_young(dir, &cache)
                .map_err(|e| format!("the young merge: {e}"))?
                .ok_or("the young merge found nothing to merge")?;
        }
    }
    apply(&g, &s, next..next + 10, o.batch)?;
    page_out(&store, dir, &cache)?;
    apply(&g, &s, next + 10..next + LIVE, o.batch)?;
    next += LIVE;
    Ok(Built { g, store, cache, s, other, filler, next, secs: t.elapsed().as_secs_f64() })
}

/// The `p`th percentile of `v`, nearest rank.
fn pct(v: &[f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    s[(((p / 100.0) * (s.len() - 1) as f64).round() as usize).min(s.len() - 1)]
}

struct Arm {
    advance_ms: Vec<f64>,
    attempts: Vec<u32>,
    exhausted: usize,
    replay_us: Vec<f64>,
    replays_refused: usize,
    blocks: u64,
    traced: (u64, u64),
}

fn measure(o: &Options, b: &Built, dir: &Path) -> Result<Arm, String> {
    let stmt = parse_any(ADVANCE).map_err(|e| format!("parse: {e}"))?;
    let g = &*b.g;
    let mut arm = Arm {
        advance_ms: Vec::new(),
        attempts: Vec::new(),
        exhausted: 0,
        replay_us: Vec::new(),
        replays_refused: 0,
        blocks: 0,
        traced: (0, 0),
    };
    // The traced advance first, over the built state's 13 live seqs: what it read, and what it did.
    let ((), counters) = engram_observe::with_counters(|| {
        if let Ok(a) = g.follower_advance(&b.s, b.next - 1) {
            arm.traced = (a.cleared, a.unapplied);
        }
    });
    arm.blocks = BLOCKS_READ.iter().map(|k| counters.get(*k).copied().unwrap_or(0)).sum();
    let mut next = b.next;
    let half = b.filler.len() / 2;
    let (stop, rep) = (AtomicBool::new(false), AtomicU64::new(0));
    let failed: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    let fail = |e: String| {
        let mut f = failed.lock().expect("lock");
        f.get_or_insert(e);
    };
    std::thread::scope(|sc| -> Result<(), String> {
        if o.writer {
            let gap = Duration::from_secs_f64(1.0 / o.replay_rate as f64);
            sc.spawn(|| {
                let mut i = 0usize;
                while !stop.load(Ordering::Acquire) {
                    // Paced to the reps: unpaced, its writes grew with the advances' time, and a slow arm's filled
                    // the memory before it ended.
                    if i as u64 >= (rep.load(Ordering::Acquire) + 1) * o.writes_per_rep {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    let id = b.filler[half + (i % half)];
                    i += 1;
                    let txn = g.open_txn();
                    let (txn, done) = g.with_txn(txn, || g.set_props(true, id, &[("w", Value::Int(i as i64))]));
                    if done.is_err() {
                        g.rollback_owned(txn);
                    } else {
                        let _ = g.commit_owned(txn);
                    }
                }
            });
            for (stream, from, node) in [(&b.s, FAR, b.filler[half - 1]), (&b.other, 1, b.filler[half - 2])] {
                let (stop, fail) = (&stop, &fail);
                sc.spawn(move || {
                    let mut seq = from;
                    while !stop.load(Ordering::Acquire) {
                        if let Err(e) = replay(g, stream, seq, node) {
                            fail(e);
                            return;
                        }
                        seq += 1;
                        std::thread::sleep(gap);
                    }
                });
            }
            // A seal a third of the way through the timed reps, and a young merge two thirds through.
            let (stop, rep, fail) = (&stop, &rep, &fail);
            sc.spawn(move || {
                let mut done = 0;
                while !stop.load(Ordering::Acquire) && done < 2 {
                    let r = rep.load(Ordering::Acquire) as usize;
                    if done == 0 && r >= o.reps / 3 {
                        if let Err(e) = page_out(&b.store, dir, &b.cache) {
                            fail(e);
                        }
                        done = 1;
                    } else if done == 1 && r >= 2 * o.reps / 3 {
                        if let Err(e) = b.store.compact_paged_young(dir, &b.cache) {
                            fail(format!("the young merge: {e}"));
                        }
                        done = 2;
                    } else {
                        std::thread::yield_now();
                    }
                }
            });
        }
        let mut run = || -> Result<(), String> {
            for r in 0..o.reps {
                for k in 0..LIVE {
                    match replay(g, &b.s, next + k, b.filler[(r * LIVE as usize + k as usize) % half])? {
                        Some(us) => arm.replay_us.push(us),
                        None => {
                            arm.replays_refused += 1;
                            return Err(format!("replay of {} refused by a conflict", next + k));
                        }
                    }
                }
                next += LIVE;
                let (ms, attempts, ran_out) = advance(g, &stmt, next - 1)?;
                arm.advance_ms.push(ms);
                arm.attempts.push(attempts);
                if ran_out {
                    arm.exhausted += 1;
                }
                rep.store(r as u64 + 1, Ordering::Release);
            }
            Ok(())
        };
        let ran = run();
        stop.store(true, Ordering::Release);
        ran
    })?;
    if let Some(e) = failed.into_inner().expect("lock") {
        return Err(e);
    }
    Ok(arm)
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let o = match options(&argv) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("[advancecost] {e}");
            std::process::exit(2);
        }
    };
    println!(
        "# advancecost, {}: build={} target={}-{} allocator={} MIMALLOC_ALLOW_THP={} ({} CPUs); block cache {} MiB; \
         no compaction but the build's (no server, so no fold at tombstone density); seals: a round's rows, then its \
         advance's deletes, {} filler properties set before each; base {} filler nodes; build replays {} seqs to a \
         transaction; {} round(s) merged young; {} timed reps{}",
        o.label,
        if cfg!(debug_assertions) { "debug" } else { "release" },
        std::env::consts::ARCH,
        if cfg!(target_env = "musl") { "musl" } else { std::env::consts::OS },
        if cfg!(target_env = "musl") { "mimalloc" } else { "the system's" },
        std::env::var("MIMALLOC_ALLOW_THP").unwrap_or_else(|_| "unset".into()),
        std::thread::available_parallelism().map_or(0, |n| n.get()),
        o.cache_mb,
        o.churn,
        o.filler,
        o.batch,
        o.merged,
        o.reps,
        if o.writer {
            format!("; WRITER: a node writer at most {} commits ahead of each rep, and replayers of this stream (far above the mark) and of another at {} a second each, a seal and a young merge during the reps", o.writes_per_rep, o.replay_rate)
        } else {
            String::new()
        },
    );
    println!(
        "| tree | D asked | rounds unmerged | segments (store) | tombstones / sealed versions (store) | build s | traced \
         advance: cleared, unapplied, blocks read | advance ms p50 [p95, max] | attempts mean [max] | ran out | \
         replay commit us p50 [p95] |"
    );
    println!("|---|---:|---:|---:|---|---:|---|---|---|---:|---|");
    let mut failures = 0;
    for &dead in &o.dead {
        for &unmerged in &o.unmerged {
            let dir = o.dir.join(format!("d{dead}-u{unmerged}"));
            let result = build(&o, dead, unmerged, &dir).and_then(|b| {
                let segments = b.store.segment_count();
                let (ratio, versions) = b.store.tombstone_ratio();
                measure(&o, &b, &dir).map(|a| (b.secs, segments, ratio, versions, a))
            });
            let _ = std::fs::remove_dir_all(&dir);
            match result {
                Ok((secs, segments, ratio, versions, a)) => {
                    let attempts: Vec<f64> = a.attempts.iter().map(|&n| f64::from(n)).collect();
                    println!(
                        "| {} | {dead} | {unmerged} | {segments} | {:.0} / {versions} | {secs:.1} | {}, {}, {} | {:.2} [{:.2}, \
                         {:.2}] | {:.2} [{}] | {} | {:.1} [{:.1}] |",
                        o.label,
                        ratio * versions as f64,
                        a.traced.0,
                        a.traced.1,
                        a.blocks,
                        pct(&a.advance_ms, 50.0),
                        pct(&a.advance_ms, 95.0),
                        pct(&a.advance_ms, 100.0),
                        attempts.iter().sum::<f64>() / attempts.len().max(1) as f64,
                        a.attempts.iter().max().copied().unwrap_or(0),
                        a.exhausted,
                        pct(&a.replay_us, 50.0),
                        pct(&a.replay_us, 95.0),
                    );
                }
                Err(e) => {
                    eprintln!("[advancecost] D {dead}, {unmerged} unmerged: {e}");
                    failures += 1;
                }
            }
        }
    }
    // Each arm removed its own directory: `--dir` goes only if that left it empty, never with anything else in it.
    let _ = std::fs::remove_dir(&o.dir);
    if failures > 0 {
        eprintln!("[advancecost] {failures} arm(s) failed: no figure of theirs is printed");
        std::process::exit(2);
    }
}
