#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! What does a statement cost in-process, against the same statement over
//! Bolt — on one database, in one binary, in one run?
//!
//! # The question
//!
//! The library's session is the server's session: a statement run
//! in-process goes through the same state machine, on the same worker
//! threads, as one a driver sends. What it does not pay is the wire — the
//! socket, the PackStream encode of every record and the decode of it
//! again. `boltfloor` measured how much of a statement over Bolt is the
//! protocol; this measures what is left when the protocol is taken away,
//! and what the hand-off to an engine thread costs in its place.
//!
//! # How it answers
//!
//! One database is opened in this process, seeded, and SERVED over Bolt on
//! loopback. The same five statement shapes `boltfloor` times are then run
//! through two arms against it:
//!
//! | arm | path |
//! |---|---|
//! | `bolt` | `engram_bolt::client::Client` over a loopback socket |
//! | `embedded` | `engram::Session`, in-process |
//!
//! Same store, same graphs, same workers, same statement cache, same
//! allocator, same build. The arms run in INTERLEAVED rounds — bolt,
//! embedded, bolt, embedded — so a drift in the machine lands on both, and
//! each figure is a median with its range. Two arms are called different
//! only when their ranges do not overlap.
//!
//! # A number is quoted only if its arm fired
//!
//! Both arms would produce a plausible number if the embedded arm were
//! quietly going over the wire, or the Bolt arm were not. So each round
//! reads `engram_bolt::counters::RESULTS_TAKEN_IN_PROCESS` around itself:
//! an embedded round must have taken exactly as many results in-process as
//! it counted statements, and a Bolt round must have taken NONE. A round
//! that fails either is not quoted, and the run exits non-zero.
//!
//! Two more counters say which of the result ledger's and the store's paths
//! an arm ran (ledger L-1258, L-1461). Under an allowance for the sessions
//! that authenticate nobody (`unpulled_results_mb`, 1,024 MiB by default)
//! their results are held against each thread's block of it, and the run
//! must have reserved blocks
//! (`engram_bolt::counters::UNAUTHENTICATED_BLOCKS_RESERVED`, counted from
//! the first result, the seeding's included: a thread's block stays warm
//! across rounds); with `--set unpulled_results_mb=0` there is no allowance,
//! and it must have reserved none. And no round's statements may clone the
//! store's handle through a graph to resolve their keys
//! (`engram_graph::counters::STORE_HANDLES_CLONED_THROUGH_THE_GRAPH`): a
//! statement resolves them through the store's encryption at rest, lent, and
//! a commit's predicate guard re-reads a row committed beside it through the
//! store its commit lends it (ledger L-1648). So no round's statements may
//! take a clone, a write's commits included. A round that took one is not
//! quoted; a run whose blocks do not match its allowance quotes nothing.
//!
//! ```text
//! libfloor [--secs N] [--rounds R] [--clients C] [--people N] [--durable DIR] [--spin LOOKS]
//!          [--growth-report gated|exact|off] [--set NAME=VALUE]... [--shapes NAME,NAME]
//! ```
//!
//! # A setting switched off, against its default
//!
//! `--set NAME=VALUE` opens the database with a setting of its own — any of
//! `Options::settings`, refused by name if it is not one — and may be given
//! more than once; `--shapes` runs only the shapes it names. A bisect of
//! what the per-statement features cost runs this binary once per arm, the
//! arms' runs interleaved: the defaults, `--set statement_timeout=none`,
//! `--set unpulled_results_mb=0`, and both. The header line prints the
//! value of every setting given, as the database was opened with it, so a
//! run says which arm it was.

// THE ALLOCATOR THE SERVER RUNS ON. On musl the system allocator is a
// single arena that collapses under concurrent allocation, and the server
// binary installs mimalloc there for that reason. This binary opens the
// database in its own process, so without the same allocator both of its
// arms would measure musl's malloc and neither would measure what the server
// does. musl-only, as in `engram-server` and `portserve`.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram::server::ServeOptions;
use engram::{Database, Options};
use engram_bolt::client::Client;
use engram_bolt::counters::{AUTOCOMMIT_RERUNS, RESULTS_TAKEN_IN_PROCESS, UNAUTHENTICATED_BLOCKS_RESERVED};
use engram_graph::counters::STORE_HANDLES_CLONED_THROUGH_THE_GRAPH as STORE_HANDLES_CLONED;

/// One statement shape to time. The five `boltfloor` times.
struct Shape {
    name: &'static str,
    template: &'static str,
    writes: bool,
}

const SHAPES: &[Shape] = &[
    Shape {
        name: "return-1",
        template: "RETURN 1",
        writes: false,
    },
    Shape {
        name: "return-param",
        template: "RETURN {} AS a, 'stress' AS b, 1.5 AS c",
        writes: false,
    },
    Shape {
        name: "point-read",
        template: "MATCH (p:Person {id: {}}) RETURN p.firstName, p.lastName",
        writes: false,
    },
    Shape {
        name: "one-hop",
        template: "MATCH (p:Person {id: {}})-[:KNOWS]-(f:Person) RETURN f.id LIMIT 25",
        writes: false,
    },
    Shape {
        name: "node-create",
        template: "MATCH (p:Person {id: {}}) \
                   CREATE (m:Message:Comment {id: {}, creationDate: 1400000000000, \
                   content: 'stress', length: 6})-[:HAS_CREATOR]->(p)",
        writes: true,
    },
];

/// Plain substitution, not `format!`: the templates are Cypher, whose maps
/// are written with the braces a format string would eat.
fn render(t: &str, seq: u64, space: u64, cid: usize, round: usize) -> String {
    let anchor = seq % space.max(1);
    // Disjoint per client and per round, so no two writers mint one id.
    let fresh = ((round as u64) << 52) | ((cid as u64) << 40) | seq;
    if t.matches("{}").count() >= 2 {
        t.replacen("{}", &anchor.to_string(), 1)
            .replacen("{}", &fresh.to_string(), 1)
    } else {
        t.replace("{}", &anchor.to_string())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Arm {
    Bolt,
    Embedded,
}

impl Arm {
    fn name(self) -> &'static str {
        match self {
            Arm::Bolt => "bolt",
            Arm::Embedded => "embedded",
        }
    }
}

/// One round of one shape on one arm: statements per second, and whether
/// the round may be quoted.
struct Round {
    ops_per_s: f64,
    secs: f64,
    ops: u64,
    errors: u64,
    taken_in_process: u64,
    /// Clones of the store's handle taken through a graph during the round.
    store_clones: u64,
    /// Autocommit statements run again after a conflict during the round:
    /// each commits again, under a predicate guard of its own.
    reruns: u64,
}

#[allow(clippy::too_many_arguments)]
fn round(
    arm: Arm,
    shape: &'static Shape,
    db: &Database,
    addr: std::net::SocketAddr,
    clients: usize,
    secs: f64,
    space: u64,
    round_no: usize,
) -> Round {
    let stop = Arc::new(AtomicBool::new(false));
    let go = Arc::new(AtomicBool::new(false));
    let ops = Arc::new(AtomicU64::new(0));
    let errs = Arc::new(AtomicU64::new(0));
    let ready = Arc::new(AtomicU64::new(0));
    let mut hs = Vec::new();
    for cid in 0..clients {
        let (stop, go, ops, errs, ready) = (
            Arc::clone(&stop),
            Arc::clone(&go),
            Arc::clone(&ops),
            Arc::clone(&errs),
            Arc::clone(&ready),
        );
        let db = db.clone();
        hs.push(std::thread::spawn(move || {
            // The connection or session is made BEFORE the clock starts: a
            // per-statement connect would make every shape a measurement of
            // the handshake.
            let mut bolt = None;
            let mut session = None;
            match arm {
                Arm::Bolt => match Client::connect(addr) {
                    Ok(c) => bolt = Some(c),
                    Err(e) => {
                        eprintln!("[libfloor] connect {addr}: {e}");
                        errs.fetch_add(1, Ordering::Relaxed);
                    }
                },
                Arm::Embedded => match db.session() {
                    Ok(s) => session = Some(s),
                    Err(e) => {
                        eprintln!("[libfloor] session: {e}");
                        errs.fetch_add(1, Ordering::Relaxed);
                    }
                },
            }
            ready.fetch_add(1, Ordering::Release);
            while !go.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            let mut n = 0u64;
            let mut seq = (cid as u64) << 24;
            'run: while !stop.load(Ordering::Relaxed) {
                for _ in 0..8 {
                    seq += 1;
                    let q = render(shape.template, seq, space, cid, round_no);
                    // Both arms consume every row: the Bolt client decodes
                    // each record off the wire, the session is handed each
                    // row. Neither retains them.
                    let ok = match arm {
                        Arm::Bolt => match bolt.as_mut() {
                            Some(c) => c.run(&q).is_ok(),
                            None => false,
                        },
                        Arm::Embedded => match session.as_mut() {
                            Some(s) => match s.run(&q, ()) {
                                Ok(rows) => {
                                    let mut seen = 0usize;
                                    for row in rows {
                                        if row.is_ok() {
                                            seen += 1;
                                        }
                                    }
                                    std::hint::black_box(seen);
                                    true
                                }
                                Err(_) => false,
                            },
                            None => false,
                        },
                    };
                    if ok {
                        n += 1;
                    } else {
                        errs.fetch_add(1, Ordering::Relaxed);
                        break 'run;
                    }
                }
            }
            ops.fetch_add(n, Ordering::Relaxed);
        }));
    }
    while ready.load(Ordering::Acquire) < clients as u64 {
        std::thread::yield_now();
    }
    let taken_before = RESULTS_TAKEN_IN_PROCESS.load(Ordering::Relaxed);
    let clones_before = STORE_HANDLES_CLONED.load(Ordering::Relaxed);
    let reruns_before = AUTOCOMMIT_RERUNS.load(Ordering::Relaxed);
    let t0 = Instant::now();
    go.store(true, Ordering::Release);
    std::thread::sleep(Duration::from_secs_f64(secs));
    stop.store(true, Ordering::Relaxed);
    for h in hs {
        let _ = h.join();
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let n = ops.load(Ordering::Relaxed);
    Round {
        ops_per_s: n as f64 / elapsed,
        secs: elapsed,
        ops: n,
        errors: errs.load(Ordering::Relaxed),
        taken_in_process: RESULTS_TAKEN_IN_PROCESS.load(Ordering::Relaxed) - taken_before,
        store_clones: STORE_HANDLES_CLONED.load(Ordering::Relaxed) - clones_before,
        reruns: AUTOCOMMIT_RERUNS.load(Ordering::Relaxed) - reruns_before,
    }
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    if v.is_empty() {
        return 0.0;
    }
    let m = v.len() / 2;
    if v.len() % 2 == 1 {
        v[m]
    } else {
        (v[m - 1] + v[m]) / 2.0
    }
}

fn arg<T: std::str::FromStr>(argv: &[String], name: &str) -> Option<T> {
    argv.iter()
        .position(|a| a == name)
        .and_then(|i| argv.get(i + 1))
        .and_then(|v| v.parse().ok())
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let secs: f64 = arg(&argv, "--secs").unwrap_or(5.0);
    let rounds: usize = arg(&argv, "--rounds").unwrap_or(7);
    let clients: usize = arg(&argv, "--clients").unwrap_or(1);
    let people: u64 = arg(&argv, "--people").unwrap_or(10_000);
    let durable: Option<String> = arg(&argv, "--durable");
    // The hand-off spin: the A/B arm. 0 parks at once.
    let spin: u32 = arg(&argv, "--spin").unwrap_or(engram_server::control::DEFAULT_HANDOFF_SPIN);

    let workers = clients.max(2);
    let options = match &durable {
        Some(dir) => Options::durable(dir),
        None => Options::in_memory(),
    }
    .workers(workers)
    .handoff_spin(spin);
    // The growth report: gated (the default everywhere), exact (two reads of
    // the process's memory around every statement, as it was), or off. Three
    // arms, each proven by the reads it took, below.
    let growth: String = arg(&argv, "--growth-report").unwrap_or_else(|| "gated".to_string());
    let (report, exact) = match growth.as_str() {
        "gated" => ("true", "false"),
        "exact" | "on" => ("true", "true"),
        "off" => ("false", "false"),
        other => {
            eprintln!("[libfloor] --growth-report takes gated, exact or off, not `{other}`");
            std::process::exit(1);
        }
    };
    let mut options = options
        .set("statement_growth_report", report)
        .and_then(|o| o.set("statement_growth_exact", exact))
        .expect("the growth report is a setting");
    // `--set NAME=VALUE`, as many as are given: the bisect's arms.
    let mut set: Vec<&'static str> = Vec::new();
    for pair in argv.windows(2).filter(|w| w[0] == "--set").map(|w| w[1].as_str()) {
        let Some((name, value)) = pair.split_once('=') else {
            eprintln!("[libfloor] --set takes NAME=VALUE, not `{pair}`");
            std::process::exit(1);
        };
        options = match options.set(name, value) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("[libfloor] --set {pair}: {e}");
                std::process::exit(1);
            }
        };
        if let Some((known, _)) = options.effective().into_iter().find(|(n, _)| *n == name) {
            set.push(known);
        }
    }
    // What the run's settings are, as the database is opened with them.
    let settings: String = options
        .effective()
        .into_iter()
        .filter(|(n, _)| set.contains(n))
        .map(|(n, v)| format!(" {n}={v}"))
        .collect();
    // Whether the sessions that authenticate nobody hold their results
    // against an allowance, as the database is opened: the result ledger's
    // arm, which its blocks prove below.
    let allowance = options
        .effective()
        .into_iter()
        .find(|(n, _)| *n == "unpulled_results_mb")
        .is_some_and(|(_, v)| v != "0");
    let shapes: Option<Vec<String>> =
        arg::<String>(&argv, "--shapes").map(|s| s.split(',').map(str::to_string).collect());
    let db = match Database::open(options) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("[libfloor] open: {e}");
            std::process::exit(1);
        }
    };

    // The corpus: `people` Person nodes on an indexed id, each knowing five
    // others — what the point read and the one-hop need.
    {
        let mut s = db.session().expect("a session");
        let have = s
            .run("MATCH (p:Person) RETURN count(p)", ())
            .ok()
            .and_then(|r| r.single())
            .and_then(|v| v.view().as_int())
            .unwrap_or(0);
        if have == 0 {
            s.run("CREATE INDEX person_id FOR (p:Person) ON (p.id)", ())
                .expect("the index");
            let mut at = 0u64;
            while at < people {
                let to = (at + 5_000).min(people);
                s.run(
                    &format!(
                        "UNWIND range({at}, {}) AS i \
                         CREATE (:Person {{id: i, firstName: 'f' + toString(i), lastName: 'l' + toString(i)}})",
                        to - 1
                    ),
                    (),
                )
                .expect("the people");
                at = to;
            }
            let mut at = 0u64;
            while at < people {
                let to = (at + 2_000).min(people);
                s.run(
                    &format!(
                        "UNWIND range({at}, {}) AS i UNWIND range(1, 5) AS d \
                         MATCH (a:Person {{id: i}}), (b:Person {{id: (i + d) % {people}}}) \
                         CREATE (a)-[:KNOWS]->(b)",
                        to - 1
                    ),
                    (),
                )
                .expect("the relationships");
                at = to;
            }
        }
    }

    let server = db
        .serve("127.0.0.1:0", &ServeOptions::new().allow_unauthenticated())
        .expect("the database serves");
    let addr = server.local_addr();

    println!(
        "# libfloor storage={} people={people} clients={clients} workers={workers} secs={secs} rounds={rounds} \
         spin={spin} build={} engram={}{settings}",
        if durable.is_some() { "durable" } else { "memory" },
        if cfg!(debug_assertions) { "debug" } else { "release" },
        engram::VERSION,
    );

    let mut refused = 0usize;
    // Every statement the measured rounds ran, on either arm: what the
    // growth report's reads are held against.
    let mut statements = 0u64;
    let mut measured_secs = 0f64;
    let mut measured_rounds = 0u64;
    // The store handle's clones in the measured rounds: the read shapes',
    // and the write shapes' beside their commits.
    let (mut read_clones, mut write_clones, mut write_commits) = (0u64, 0u64, 0u64);
    // Counted from here, so the seeding's reads and waits are not the
    // measured rounds'.
    let probes_before = engram_bolt::counters::GROWTH_PROBES.load(Ordering::Relaxed);
    let spin_before = engram_server::counters::INPROCESS_REPLIES_BY_SPIN.load(Ordering::Relaxed);
    let park_before = engram_server::counters::INPROCESS_REPLIES_BY_PARK.load(Ordering::Relaxed);
    println!("| shape | arm | median ops/s | range | µs per statement | in-process / bolt |");
    println!("|---|---|---:|---|---:|---|");
    for shape in SHAPES.iter().filter(|s| shapes.as_ref().is_none_or(|names| names.iter().any(|n| n == s.name))) {
        let mut by_arm: [Vec<f64>; 2] = [Vec::new(), Vec::new()];
        for r in 0..rounds {
            // Interleaved: a drift in the machine lands on both arms.
            for (i, arm) in [Arm::Bolt, Arm::Embedded].into_iter().enumerate() {
                let got = round(arm, shape, &db, addr, clients, secs, people, r * 2 + i);
                statements += got.ops;
                measured_secs += got.secs;
                measured_rounds += 1;
                // The arm is proven, in both directions, or not quoted. No
                // statement takes a clone of the store's handle, a commit's
                // predicate guard included.
                if shape.writes {
                    write_clones += got.store_clones;
                    write_commits += got.ops + got.reruns;
                } else {
                    read_clones += got.store_clones;
                }
                let fired = match arm {
                    Arm::Embedded => got.taken_in_process == got.ops && got.ops > 0,
                    Arm::Bolt => got.taken_in_process == 0 && got.ops > 0,
                } && got.store_clones == 0;
                if !fired || got.errors > 0 {
                    refused += 1;
                    eprintln!(
                        "[libfloor] NOT QUOTED: {} {} round {r}: {} statement(s), {} error(s), {} result(s) \
                         taken in-process, {} clone(s) of the store's handle — the arm did not run the path it is \
                         named for",
                        shape.name,
                        arm.name(),
                        got.ops,
                        got.errors,
                        got.taken_in_process,
                        got.store_clones
                    );
                    continue;
                }
                by_arm[i].push(got.ops_per_s);
            }
        }
        let stats: Vec<(f64, f64, f64)> = by_arm
            .iter_mut()
            .map(|v| {
                let lo = v.iter().copied().fold(f64::INFINITY, f64::min);
                let hi = v.iter().copied().fold(0.0, f64::max);
                (median(v), lo, hi)
            })
            .collect();
        let (bolt, embedded) = (stats[0], stats[1]);
        // Separated only when the ranges do not overlap.
        let verdict = if embedded.1 > bolt.2 {
            format!("{:.2}x faster, separated", embedded.0 / bolt.0.max(1.0))
        } else if embedded.2 < bolt.1 {
            format!("{:.2}x, SLOWER, separated", embedded.0 / bolt.0.max(1.0))
        } else {
            format!("{:.2}x, ranges overlap", embedded.0 / bolt.0.max(1.0))
        };
        for (arm, s) in [(Arm::Bolt, bolt), (Arm::Embedded, embedded)] {
            println!(
                "| {}{} | {} | {:.0} | {:.0}–{:.0} | {:.1} | {} |",
                shape.name,
                if shape.writes { " (write)" } else { "" },
                arm.name(),
                s.0,
                s.1,
                s.2,
                if s.0 > 0.0 { 1e6 * clients as f64 / s.0 } else { 0.0 },
                if arm == Arm::Embedded { verdict.as_str() } else { "" },
            );
        }
    }

    // How the hand-off went, so the spin arm is proven and not assumed: with
    // the spin on, replies are found by spinning; with it off, none is.
    let by_spin = engram_server::counters::INPROCESS_REPLIES_BY_SPIN.load(Ordering::Relaxed) - spin_before;
    let by_park = engram_server::counters::INPROCESS_REPLIES_BY_PARK.load(Ordering::Relaxed) - park_before;
    // Where the workers' turns came from, over the whole run: found in the
    // queue by a spinning worker, handed to the worker that served the
    // session last while it spun or while it was parked, or taken at once by
    // the worker that had just ended the session's turn.
    let from_queue = engram_server::counters::WORKER_WAKES_BY_SPIN.load(Ordering::Relaxed);
    let handed = engram_server::counters::TURNS_HANDED_TO_THEIR_WORKER.load(Ordering::Relaxed);
    let woken = engram_server::counters::TURNS_HANDED_TO_THEIR_PARKED_WORKER.load(Ordering::Relaxed);
    let kept = engram_server::counters::TURNS_CONTINUED_IN_PLACE.load(Ordering::Relaxed);
    println!(
        "# hand-off: in-process replies waited for by spinning {by_spin}, by parking {by_park}; worker \
         turns found by spin in the queue {from_queue}, handed to their last worker spinning {handed} or \
         parked {woken}, continued in place {kept}"
    );
    // The result ledger's arm, proven by its blocks: under an allowance the
    // unauthenticated results were held against threads' blocks of it, and
    // without one none was reserved. Counted from the first result, since a
    // thread's block stays warm across rounds; the store's handle by round,
    // above.
    let blocks = UNAUTHENTICATED_BLOCKS_RESERVED.load(Ordering::Relaxed);
    println!(
        "# arm identity: the unauthenticated sessions' allowance {}; {blocks} block(s) of it reserved; clones of \
         the store's handle taken through a graph in the measured rounds: {read_clones} by the read shapes, \
         {write_clones} by the write shapes over {write_commits} commit(s)",
        if allowance { "on" } else { "off (unpulled_results_mb=0)" }
    );
    if allowance != (blocks > 0) {
        eprintln!(
            "[libfloor] the unauthenticated sessions' allowance is {} and {blocks} block(s) of it were reserved: that \
             is not what this arm does",
            if allowance { "on" } else { "off" }
        );
        refused += 1;
    }
    // The count the lever's one-core rule reads (`Control::set_handoff_spin`),
    // not the standard library's, which on Windows ignores the process's
    // affinity mask and its job's CPU cap: under `start /affinity 1` the
    // server turns the spin off, and this check must expect that.
    let one_core = engram_server::available_cpus() < 2;
    let spin_fits = if spin == 0 || one_core {
        by_spin == 0
    } else {
        by_spin > 0
    };
    if !spin_fits {
        eprintln!(
            "[libfloor] the hand-off spin is {spin} look(s) and {by_spin} repl(ies) were found by spinning \
             ({by_park} by parking): that is not what this arm does"
        );
        refused += 1;
    }
    // The growth report's arm, proven by the reads it took. Off reads
    // nothing. Exact reads twice per statement. Gated reads after a
    // statement that ran a millisecond or more and for a baseline every
    // hundred milliseconds, which for these shapes is far below one read a
    // statement. What it reads is the figure the server's memory governor
    // reads, which Linux, Windows and macOS each have; a platform where the
    // server reads none has nothing to read, and every arm reads nothing.
    let probes = engram_bolt::counters::GROWTH_PROBES.load(Ordering::Relaxed) - probes_before;
    let figure = engram_server::process_memory_bytes().map_or("none", |(_, figure)| figure);
    println!(
        "# growth report {growth}: {probes} read(s) of the process's memory ({figure}) over {statements} \
         statement(s) in {measured_secs:.1} s of measured rounds"
    );
    if engram_server::memory_ceiling_enforceable() {
        // Gated: at most one read after a statement (only one that ran a
        // millisecond or more takes it) and one baseline every hundred
        // milliseconds, with a little for each round's start. Exact is two
        // reads a statement, so the two cannot be mistaken for each other.
        let baselines = (measured_secs * 10.0) as u64 + 2 * measured_rounds + 16;
        let fits = match growth.as_str() {
            "off" => probes == 0,
            "gated" => probes > 0 && probes <= statements + baselines,
            _ => probes >= 2 * statements,
        };
        if !fits {
            eprintln!(
                "[libfloor] the growth report is `{growth}` and {probes} read(s) of the process's memory were \
                 taken over {statements} statement(s): that is not what this arm does"
            );
            refused += 1;
        }
    } else if probes > 0 {
        eprintln!(
            "[libfloor] the server reads none of this process's memory and the growth report took {probes} \
             read(s) of it: that is not what any arm does"
        );
        refused += 1;
    }

    let _ = server.shutdown(Duration::from_secs(10));
    if let Err(e) = db.close() {
        eprintln!("[libfloor] close: {e}");
        std::process::exit(1);
    }
    if refused > 0 {
        eprintln!("[libfloor] {refused} round(s) were not quoted: this run proves nothing about them");
        std::process::exit(2);
    }
}
