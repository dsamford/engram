#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! What do many tenants cost one server, and how far does one tenant's load
//! reach another's latency? (security milestone §8.3; remediation plan V12)
//!
//! ```text
//! tenancy --sweep [--realms 1,10,100,1000] [--caps default,tight] [--rounds 3] [--people 50]
//!                 [--namespaces 4]
//! tenancy --neighbour [--clients 4] [--rate 2000] [--secs 5] [--rounds 5] [--people 20000]
//!                     [--quiet-people 1000] [--shapes return-1,point-read] [--neighbours 1]
//!                     [--workers N]
//! tenancy --storm [--limit N] [--rates A,B,..] [--rate R] [--storm-clients 16] [--clients 4]
//!                 [--secs 5] [--rounds 5] [--quiet-people 1000]
//! tenancy --connections [--counts 128,256,512] [--rounds 3] [--secs 2] [--probe-rate 200]
//!                       [--rate-per-session 4]
//! tenancy --keys [--realms 1,10,100] [--namespaces 1,4,16] [--rounds 7] [--clients 8] [--rate 400]
//!                [--secs 2]
//! tenancy --busy [--tenants 3] [--workers 8] [--busy-connections N] [--secs 5] [--rounds 7]
//!                [--people 20000]
//! ```
//!
//! - `--sweep` boots one server per point, each in a process of its own, for
//!   N realms with their keys, their namespaces and their rate-limit
//!   buckets, and reports the process's resident set beside what the server
//!   holds per structure, refusing a point whose caches passed their caps or
//!   whose graph cap never bound where it had to.
//! - `--neighbour` times realm 2's short-query floor while realm 1 counts
//!   every two-hop path of its corpus on `--neighbours` connections, with the
//!   realm shares of the parallel and the engine workers on and off, and
//!   alone. `--workers` boots both servers on that many engine workers: a
//!   realm's share of them is all but one, so a neighbour of more
//!   connections than that is held at it where the share is on.
//! - `--storm` times realm 2's point reads while realm 1 commits small writes
//!   at several rates on a write-ahead log, with the per-realm statements
//!   limit on and raised past reach. Without `--limit` the limit is set from
//!   what this host's disk lets the storm commit: a quarter of an unpaced
//!   round's commits on a limits-off server, which is not quoted. Without
//!   `--rates` the storm offers half the limit, the limit, twice it and as
//!   fast as it goes; without `--rate` the quiet tenant offers a quarter of
//!   the limit, which it is held to in its own realm too.
//! - `--connections` holds each count of sessions on a server over TLS and on
//!   one over plaintext, each point's one server booted in a process of its
//!   own (`--connection-point`) and its sessions held by another (this
//!   binary with `--hold`), and reports the server's threads and resident
//!   set with them held, one session's `RETURN 1` tail while the rest idle,
//!   and every session's at `--rate-per-session` each; one connection more
//!   must be served below the default `max_connections` and refused at it.
//! - `--keys` boots a paged server of R realms of K namespaces each, every
//!   value sealed under its namespace's key and read from segment files, so
//!   that a read fetches its namespace's key from the key ring; each point
//!   in a process of its own (`--keys-point`), with the ring holding every
//!   live key and at the fewest keys the server takes. It reports the ring's
//!   residency and each realm's share of it, what a lookup of every key
//!   through the ring misses and evicts, the memory, the tenants' short-read
//!   tail, and what those reads open, miss and evict.
//! - `--busy` times a lone busy tenant beside idle ones under the uniform
//!   share of the engine workers and under the reserve-based share
//!   (`realm_worker_reserve`, ledger L-1367): realm 1 of `--tenants` counts
//!   every two-hop path of its corpus on `--busy-connections` connections
//!   (as many as the workers by default) while the others are idle and send
//!   one `RETURN 1` each halfway through a round. `--busy` is the mode's flag
//!   alone, and takes no value. Before anything is timed, the workers the
//!   busy tenant may hold at once are found on each server by what its
//!   dispatch runs, and must be its share's: max(1, ⌊(W − 1)/(B − 1)⌋) under
//!   the uniform share, W − (B − 1) under the reserve.
//!
//! Every arm is told apart by what its mechanism did, and a round that does
//! not show it is left out of the figures and the run exits non-zero
//! (`engram_bench::tenancy` says what tells each apart).

// THE ALLOCATOR THE SERVER RUNS ON. Every point's server is booted in this
// binary's process, so on musl, without the server's allocator, its arms
// would be timed on musl's malloc, whose one lock the tenants' workers
// contend on (engram-server's Cargo.toml), and its resident sets would be
// another allocator's. musl-only, as in `engram-server` and `libfloor`.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use engram_bench::tenancy::{
    self, BusyOptions, Caps, ConnectionOptions, HoldOptions, KeyArm, KeysOptions, NeighbourOptions, StormOptions,
    SweepOptions,
};

/// The value after `name`, wherever it is.
fn flag(argv: &[String], name: &str) -> Option<String> {
    argv.iter().position(|a| a == name).and_then(|i| argv.get(i + 1)).cloned()
}

/// `name`'s value parsed, or `default` when it is not given; a value that
/// does not parse stops the run.
fn num<T: std::str::FromStr>(argv: &[String], name: &str, default: T) -> T {
    match flag(argv, name) {
        None => default,
        Some(v) => v.parse().unwrap_or_else(|_| {
            eprintln!("[tenancy] {name} takes a number, not `{v}`");
            std::process::exit(2);
        }),
    }
}

/// A comma-separated list of numbers.
fn list<T: std::str::FromStr>(argv: &[String], name: &str, default: Vec<T>) -> Vec<T> {
    match flag(argv, name) {
        None => default,
        Some(v) => v
            .split(',')
            .map(|s| {
                s.trim().parse().unwrap_or_else(|_| {
                    eprintln!("[tenancy] {name} takes numbers separated by commas, not `{v}`");
                    std::process::exit(2);
                })
            })
            .collect(),
    }
}

/// The exit code of a run that left `refused` rounds or points out.
fn finish(what: &str, r: Result<usize, String>) -> i32 {
    match r {
        Ok(0) => 0,
        Ok(n) => {
            eprintln!("[tenancy] {what}: {n} round(s) or point(s) were not quoted: this run proves nothing about them");
            2
        }
        Err(e) => {
            eprintln!("[tenancy] {what}: {e}");
            2
        }
    }
}

/// This binary's own path, which the measurements that run their points in
/// processes of their own start again.
fn this_exe() -> std::path::PathBuf {
    match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[tenancy] this binary's own path: {e}");
            std::process::exit(2);
        }
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let has = |name: &str| argv.iter().any(|a| a == name);
    if let Some(addr) = flag(&argv, "--hold") {
        // Sessions held for `--connections`, in a process of their own, so
        // the clients' memory is not in the server's resident set.
        engram_observe::log::set_min_level(engram_observe::log::Level::Warn);
        let opts = HoldOptions {
            addr,
            ca: flag(&argv, "--ca").map(std::path::PathBuf::from),
            sessions: num(&argv, "--sessions", 1),
            realm: num(&argv, "--realm", 1),
        };
        if let Err(e) = tenancy::hold(&opts) {
            eprintln!("[tenancy] --hold: {e}");
            std::process::exit(2);
        }
        std::process::exit(0);
    }
    if let Some(n) = flag(&argv, "--connection-point") {
        // One connection scale point, its server booted in this process:
        // what `--connections` runs each point as, so the resident set read
        // is this one server's.
        engram_observe::log::set_min_level(engram_observe::log::Level::Warn);
        let at = argv.iter().position(|a| a == "--connection-point").unwrap_or(0);
        let tls = match argv.get(at + 2).map(String::as_str) {
            Some("tls") => true,
            Some("plaintext") => false,
            _ => {
                eprintln!("[tenancy] --connection-point <sessions> <tls|plaintext>");
                std::process::exit(2);
            }
        };
        let sessions: usize = n.parse().unwrap_or(0);
        let opts = ConnectionOptions {
            counts: vec![sessions],
            rounds: 1,
            secs: num(&argv, "--secs", 2.0),
            probe_rate: num(&argv, "--probe-rate", 200.0),
            rate_per_session: num(&argv, "--rate-per-session", 4.0),
        };
        match tenancy::connection_point_alone(&this_exe(), tls, sessions, &opts, num(&argv, "--round", 0)) {
            Ok(p) => {
                println!("{}", p.to_lines());
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("[tenancy] the connection point of {sessions} sessions: {e}");
                std::process::exit(2);
            }
        }
    }
    if let Some(r) = flag(&argv, "--keys-point") {
        // One keys point, in this process: what `--keys` runs each point as.
        engram_observe::log::set_min_level(engram_observe::log::Level::Warn);
        let at = argv.iter().position(|a| a == "--keys-point").unwrap_or(0);
        let realms: u32 = r.parse().unwrap_or(0);
        let namespaces: u32 = argv.get(at + 2).and_then(|k| k.parse().ok()).unwrap_or(0);
        let Some(arm) = argv.get(at + 3).and_then(|a| KeyArm::parse(a)) else {
            eprintln!("[tenancy] --keys-point <realms> <namespaces> <roomy|pressed>");
            std::process::exit(2);
        };
        match tenancy::keys_point(
            realms,
            namespaces,
            arm,
            num(&argv, "--clients", 8),
            num(&argv, "--rate", 400.0),
            num(&argv, "--secs", 2.0),
            num(&argv, "--round", 0),
        ) {
            Ok(p) => {
                println!("{}", p.to_line());
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("[tenancy] the keys point of {realms} x {namespaces}, {}: {e}", arm.name());
                std::process::exit(2);
            }
        }
    }
    if let Some(n) = flag(&argv, "--point") {
        // One sweep point, in this process: what `--sweep` runs each point
        // as. The server's own lines below a warning would bury the point's.
        engram_observe::log::set_min_level(engram_observe::log::Level::Warn);
        let realms: u32 = n.parse().unwrap_or(0);
        let caps = flag(&argv, "--caps").and_then(|c| Caps::parse(&c)).unwrap_or(Caps::Default);
        let people = num(&argv, "--people", 50u64);
        let namespaces = num(&argv, "--namespaces", 4u32);
        match tenancy::point(realms, caps, people, namespaces) {
            Ok(p) => {
                println!("{}", p.to_line());
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("[tenancy] the point of {realms} realms: {e}");
                std::process::exit(2);
            }
        }
    }
    let code = if has("--sweep") {
        let caps = match flag(&argv, "--caps") {
            None => vec![Caps::Default, Caps::Tight],
            Some(v) => v
                .split(',')
                .map(|c| {
                    Caps::parse(c.trim()).unwrap_or_else(|| {
                        eprintln!("[tenancy] --caps takes default and tight, not `{c}`");
                        std::process::exit(2);
                    })
                })
                .collect(),
        };
        let opts = SweepOptions {
            realms: list(&argv, "--realms", vec![1, 10, 100, 1000]),
            caps,
            rounds: num(&argv, "--rounds", 3),
            people: num(&argv, "--people", 50),
            namespaces: num(&argv, "--namespaces", 4),
        };
        finish("--sweep", tenancy::run_sweep(&this_exe(), &opts))
    } else if has("--neighbour") {
        let opts = NeighbourOptions {
            clients: num(&argv, "--clients", 4),
            rate: num(&argv, "--rate", 2_000.0),
            secs: num(&argv, "--secs", 5.0),
            rounds: num(&argv, "--rounds", 5),
            people: num(&argv, "--people", 20_000),
            quiet_people: num(&argv, "--quiet-people", 1_000),
            neighbours: num(&argv, "--neighbours", 1),
            workers: flag(&argv, "--workers").map(|_| num(&argv, "--workers", 0usize)),
            shapes: flag(&argv, "--shapes")
                .map(|s| s.split(',').map(|n| n.trim().to_string()).collect())
                .unwrap_or_else(|| vec!["return-1".to_string(), "point-read".to_string()]),
        };
        finish("--neighbour", tenancy::run_neighbour(&opts))
    } else if has("--storm") {
        let mut opts = StormOptions {
            clients: num(&argv, "--clients", 4),
            rate: num(&argv, "--rate", 0.0),
            secs: num(&argv, "--secs", 5.0),
            rounds: num(&argv, "--rounds", 5),
            rates: list(&argv, "--rates", Vec::new()),
            limit: num(&argv, "--limit", 0),
            storm_clients: num(&argv, "--storm-clients", 16),
            quiet_people: num(&argv, "--quiet-people", 1_000),
        };
        let calibration = if flag(&argv, "--limit").is_none() {
            match tenancy::calibrate_storm(&opts) {
                Ok(c) => {
                    opts.limit = c.limit();
                    Some(c)
                }
                Err(e) => {
                    eprintln!("[tenancy] --storm: the limit could not be calibrated, and nothing was timed: {e}");
                    std::process::exit(2);
                }
            }
        } else {
            None
        };
        if flag(&argv, "--rates").is_none() {
            opts.rates = tenancy::rates_around(opts.limit);
        }
        if flag(&argv, "--rate").is_none() {
            opts.rate = tenancy::quiet_rate_under(opts.limit);
        }
        finish("--storm", tenancy::run_storm(&opts, calibration.as_ref()))
    } else if has("--connections") {
        let opts = ConnectionOptions {
            counts: list(&argv, "--counts", vec![128, 256, 512]),
            rounds: num(&argv, "--rounds", 3),
            secs: num(&argv, "--secs", 2.0),
            probe_rate: num(&argv, "--probe-rate", 200.0),
            rate_per_session: num(&argv, "--rate-per-session", 4.0),
        };
        finish("--connections", tenancy::run_connections(&this_exe(), &opts))
    } else if has("--keys") {
        let opts = KeysOptions {
            realms: list(&argv, "--realms", vec![1, 10, 100]),
            namespaces: list(&argv, "--namespaces", vec![1, 4, 16]),
            rounds: num(&argv, "--rounds", 7),
            clients: num(&argv, "--clients", 8),
            rate: num(&argv, "--rate", 400.0),
            secs: num(&argv, "--secs", 2.0),
        };
        finish("--keys", tenancy::run_keys(&this_exe(), &opts))
    } else if has("--busy") {
        let opts = BusyOptions {
            tenants: num(&argv, "--tenants", 3),
            workers: num(&argv, "--workers", 8),
            // A flag of its own: `--busy` is the mode, and its value would
            // be whatever option followed it.
            busy: num(&argv, "--busy-connections", 0),
            secs: num(&argv, "--secs", 5.0),
            rounds: num(&argv, "--rounds", 7),
            people: num(&argv, "--people", 20_000),
        };
        finish("--busy", tenancy::run_busy(&opts))
    } else {
        eprintln!(
            "[tenancy] give --sweep, --neighbour, --storm, --connections, --keys or --busy (see the binary's \
             documentation)"
        );
        2
    };
    std::process::exit(code);
}
