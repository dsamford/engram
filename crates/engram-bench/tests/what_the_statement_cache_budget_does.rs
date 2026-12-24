#![allow(clippy::disallowed_methods)]
//! What the statement cache's budget does to hits and to the cost of a
//! statement's parse step (L-1186; the review of P-owner-audit-scale), at
//! 10, 1,000 and 10,000 tenants served, in one binary, four ways:
//!
//! - `scopes`: no budget, each scope held only by its own bounds (1,024
//!   statements and 8 MiB of text): the cache before L-1186, which a client
//!   using namespace after namespace grew to tens of GiB.
//! - `split`: the budget split among the workers, each worker's part divided
//!   among the tenants served: the first design of L-1186.
//! - `shared`: the workers' caches sharing the budget, each tenant's share of
//!   the whole wherever its sessions run: what the server builds.
//! - `one`: one cache all the workers look up in, behind one lock, with the
//!   budget: the alternative of a cache per process.
//!
//! Each worker is a thread with its own cache (or, for `one`, the one), and
//! each tenant two sessions, on two workers. A tenant runs a working set of
//! statements over and over with parameters, the first of them most often (a
//! Zipf-like weight, 1/(rank+1)): sixteen short statements an application
//! sends, or the LDBC SNB Interactive reads the repository carries (18).
//! Every tenant's sessions run
//! their statements in rounds, every worker at once; the figures are of the
//! last two rounds, the cache warm: the hit rate; the mean time of a
//! statement's parse step, a lookup and a parse when it missed, on a worker,
//! its threads running together; what the caches hold, by the budget's count
//! and as the process's resident set grew; and the statements parsed and
//! not cached.
//!
//! The budget is the one the server derives for the memory ceiling: a
//! sixty-fourth of it, at least 32 MiB and at most 4 GiB. Three hosts: an
//! 8 GiB ceiling with 8 workers and with 32, and a 160 GiB one with 40 — the
//! benchmark machine. The step's time is the host's: on a host with other work its
//! threads are preempted, and the 8-worker point leaves this one room.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.
//!
//! The benchmark machine runs the shipped design alone, one posture, since it runs
//! no A/B (the owner, 2026-10-18):
//! [`what_the_shipped_statement_cache_costs_a_parse_step_at_ten_thousand_tenants`],
//! the `shared` arm at 10,000 tenants on 8 and 32 workers (ledger L-1616,
//! in `measurements/pod/v12-newest.sh`'s `cache` step).

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: the workers'
// parses would queue on its lock, and the step's time would be that lock's
// (engram-server's Cargo.toml). musl-only, as in `engram-server`;
// `build-v12-pod.sh` refuses a measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::sync::Arc;
use std::time::Instant;

use engram_cypher::StatementCache;

/// The short statements an application sends over and over: sixteen, from
/// a lookup by key to a two-hop read with ordering.
fn short() -> Vec<String> {
    let mut out = Vec::new();
    for (i, label) in ["User", "Account", "Event", "Tag"].iter().enumerate() {
        out.push(format!("MATCH (n:{label} {{id: $id}}) RETURN n"));
        out.push(format!("MATCH (n:{label} {{email: $email}}) RETURN n.id, n.name"));
        out.push(format!("MERGE (t:{label} {{name: $name}}) ON CREATE SET t.created = $now RETURN t"));
        out.push(format!(
            "MATCH (a:{label} {{id: $from}})-[:R{i}]->(c:Card) RETURN c.number ORDER BY c.number LIMIT 10"
        ));
    }
    out
}

/// The SNB statements the repository carries, by their `"text"` lines.
fn snb() -> Vec<String> {
    let json = include_str!("../../../snb-statements.json");
    json.lines()
        .filter_map(|l| l.trim().strip_prefix("\"text\": \""))
        .map(|rest| rest.trim_end_matches(',').trim_end_matches('"').to_string())
        .collect()
}

/// A deterministic draw: xorshift.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A rank among `n`, the first most often: weight 1/(rank+1).
    fn rank(&mut self, cumulative: &[f64]) -> usize {
        let total = cumulative[cumulative.len() - 1];
        let x = (self.next() % 1_000_000) as f64 / 1_000_000.0 * total;
        cumulative.partition_point(|c| *c <= x).min(cumulative.len() - 1)
    }
}

/// The arms, by name.
const ARMS: [&str; 4] = ["scopes", "split", "shared", "one"];

/// The caches of `arm` for `workers` workers: one each, or for `one`, the
/// one, handed to every worker.
fn caches(arm: &str, workers: usize, budget: usize, served: usize) -> Vec<Arc<StatementCache>> {
    let fresh = || StatementCache::new(1_024, 8 << 20).dividing_by(move || served);
    match arm {
        "scopes" => fresh().sharing(workers).into_iter().map(Arc::new).collect(),
        "split" => (0..workers).map(|_| Arc::new(fresh().within(budget / workers))).collect(),
        "shared" => fresh().within(budget).sharing(workers).into_iter().map(Arc::new).collect(),
        "one" => {
            let one = Arc::new(fresh().within(budget));
            (0..workers).map(|_| Arc::clone(&one)).collect()
        }
        other => unreachable!("no arm {other}"),
    }
}

/// What one run found.
struct Found {
    hit_rate: f64,
    step_ns: f64,
    charged: usize,
    rss_mib: f64,
    uncached: u64,
}

/// `tenants` tenants on `workers` workers, each running `statements` in
/// `rounds` rounds, through `arm`'s caches.
fn run(arm: &str, workers: usize, budget: usize, tenants: usize, statements: &[String], rounds: usize) -> Found {
    let before = engram_bench::tenancy::rss_kib().map_or(0, |(k, _)| k);
    let caches = caches(arm, workers, budget, tenants);
    let cumulative: Vec<f64> = (0..statements.len())
        .scan(0.0, |sum, i| {
            *sum += 1.0 / (i as f64 + 1.0);
            Some(*sum)
        })
        .collect();
    // Each tenant's two sessions, on two workers.
    let mut sessions: Vec<Vec<u32>> = vec![Vec::new(); workers];
    for t in 0..tenants {
        let realm = u32::try_from(t + 1).expect("fits");
        sessions[(t * 7) % workers].push(realm);
        sessions[(t * 7 + 1) % workers].push(realm);
    }
    let measured_from = rounds.saturating_sub(2);
    let per_worker: Vec<(u64, u64, f64)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|w| {
                let cache = Arc::clone(&caches[w]);
                let mine = &sessions[w];
                let cumulative = &cumulative;
                s.spawn(move || {
                    let mut draw = Draw(0x9E37_79B9_7F4A_7C15 ^ (w as u64 + 1));
                    let (mut calls, mut hits, mut ns) = (0u64, 0u64, 0f64);
                    for round in 0..rounds {
                        let started = Instant::now();
                        let (mut round_calls, mut round_hits) = (0u64, 0u64);
                        for realm in mine {
                            for _ in 0..statements.len() {
                                let text = &statements[draw.rank(cumulative)];
                                let (_, hit) = cache.parse_reporting((*realm, 1), text).expect("parses");
                                round_calls += 1;
                                round_hits += u64::from(hit);
                            }
                        }
                        if round >= measured_from {
                            calls += round_calls;
                            hits += round_hits;
                            ns += started.elapsed().as_nanos() as f64;
                        }
                    }
                    (calls, hits, ns)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().expect("a worker")).collect()
    });
    let after = engram_bench::tenancy::rss_kib().map_or(0, |(k, _)| k);
    let (calls, hits, ns) = per_worker
        .iter()
        .fold((0u64, 0u64, 0f64), |(c, h, n), (wc, wh, wn)| (c + wc, h + wh, n + wn));
    let (charged, uncached) = if arm == "one" {
        let s = caches[0].stats();
        (s.charged, s.uncached)
    } else {
        caches.iter().fold((0, 0), |(c, u), cache| {
            let s = cache.stats();
            (c + s.charged, u + s.uncached)
        })
    };
    Found {
        hit_rate: hits as f64 / calls.max(1) as f64,
        step_ns: ns / calls.max(1) as f64,
        charged,
        rss_mib: after.saturating_sub(before) as f64 / 1024.0,
        uncached,
    }
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_statement_cache_budget_does() {
    let mixes = [("short", short()), ("snb", snb())];
    assert!(mixes[1].1.len() >= 10, "the SNB statements were not read");
    println!("What the statement cache's budget does: hit rate and parse step, the last two of 6 rounds");
    heading();
    for (ceiling_gib, workers) in [(8u64, 8usize), (8, 32), (160, 40)] {
        for tenants in [10usize, 1_000, 10_000] {
            for (mix, statements) in &mixes {
                for arm in ARMS {
                    row(ceiling_gib, workers, tenants, mix, statements, arm);
                }
            }
        }
    }
}

/// The table's heading.
fn heading() {
    println!(
        "  {:<22} {:>7} {:<6} {:<7}  {:>8} {:>10}  {:>12} {:>9} {:>10} {:>12}",
        "host", "tenants", "mix", "arm", "hit rate", "step ns", "charged MiB", "rss MiB", "uncached", "share B"
    );
}

/// One row: `arm` at `tenants` tenants on `workers` workers, under the budget
/// a `ceiling_gib` GiB ceiling derives, the last two of six rounds.
fn row(ceiling_gib: u64, workers: usize, tenants: usize, mix: &str, statements: &[String], arm: &str) {
    let budget = usize::try_from(engram_server::derive_statement_cache_bytes(ceiling_gib << 30)).expect("fits");
    let found = run(arm, workers, budget, tenants, statements, 6);
    let share = match arm {
        "scopes" => "-".to_string(),
        "split" => format!("{}", budget / workers / (tenants + 1)),
        _ => format!("{}", budget / (tenants + 1)),
    };
    println!(
        "  {:<22} {tenants:>7} {mix:<6} {arm:<7}  {:>7.1}% {:>10.0}  {:>12.1} {:>9.1} {:>10} {share:>12}",
        format!("{ceiling_gib} GiB, {workers} workers"),
        found.hit_rate * 100.0,
        found.step_ns,
        found.charged as f64 / (1 << 20) as f64,
        found.rss_mib,
        found.uncached,
    );
}

/// The shipped design alone, as the benchmark machine measures it (ledger L-1616,
/// L-1474): the `shared` arm, each tenant's share of the budget wherever its
/// sessions run and a small share held in one cache, at 10,000 tenants on 8
/// and 32 workers under an 8 GiB ceiling's budget, each tenant's two sessions
/// on two workers, both mixes. One posture, not an A/B: the figure is the
/// parse step's cost and the hit rate of the cache the server builds.
#[test]
#[ignore = "a measurement: run in release with --ignored --exact <this test> --nocapture"]
fn what_the_shipped_statement_cache_costs_a_parse_step_at_ten_thousand_tenants() {
    let mixes = [("short", short()), ("snb", snb())];
    assert!(mixes[1].1.len() >= 10, "the SNB statements were not read");
    println!("The shipped statement cache (the shared arm) at 10,000 tenants: hit rate and parse step, the last two of 6 rounds");
    heading();
    for workers in [8usize, 32] {
        for (mix, statements) in &mixes {
            row(8, workers, 10_000, mix, statements, "shared");
        }
    }
}
