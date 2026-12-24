#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! What is the Bolt path's CEILING, and how much of a real statement is it?
//!
//! # The question
//!
//! On SF1 `balanced` every contention counter this programme has attacked now
//! reads zero — `txn_conflicts=0`, `max_attempts=1`, `fsyncs=0`, `span_excl=0`,
//! `adj_built=0`, and after §8 `adj_repaired=34` — and engram is still at 0.76x
//! of Neo4j. So what is left is CPU per operation, not waiting, and the first
//! thing to establish about per-operation cost is how much of it the engine
//! never sees.
//!
//! CIDR 2025 (*OLTP Through the Looking Glass 16 Years Later*) is the reason
//! this is the first measurement and not the fifth: once engine contention is
//! removed, communication is typically the next dominant term, and a programme
//! that keeps optimising inside the commit path after that point is optimising
//! a term that no longer leads.
//!
//! # How it answers, in one comparison
//!
//! Run statements of increasing engine cost over the SAME Bolt path, same
//! client count, same connections:
//!
//! | statement | what it measures |
//! |---|---|
//! | `RETURN 1` | the PROTOCOL FLOOR: parse, plan, encode, decode, syscalls — no store touch |
//! | a point read | the floor plus one index probe and one record decode |
//! | the profile's write | the floor plus the whole write path |
//!
//! A write that runs near the floor is protocol-bound and no amount of work
//! inside the commit path will move it. A write far below the floor is
//! engine-bound and the floor says how much headroom a protocol fix could ever
//! return. Either way the answer is a number rather than an argument, and it is
//! the same number Neo4j's own client would be paying.
//!
//! ```text
//! boltfloor <addr> <clients> <secs> [--dataset snb] [--user NAME --password-file PATH]
//!           [--auth basic:<user>:<password-file>]... [--tls <ca.pem> [--tls-name <name>]
//!           [--tls-client-cert <cert.pem> --tls-client-key <key.pem>]] [--shapes a,b] [--fetch <n>]
//! boltfloor --ab <pair|all> [--clients 1,8] [--secs 2] [--rounds 7] [--people 1000] [--shapes a,b]
//!           [--tenants one|both]
//! boltfloor <addr> --audited-reads <statement> --metrics <host:port> [--sessions 1,4,16,32]
//!           [--per-session 40] [--rounds 5] [--space 9892] [--auth ...] [--tls <ca.pem>]
//! boltfloor --mint-tls <dir>
//! ```
//!
//! Pointed at a server, it times its five SNB shapes (below) in turn, or
//! those `--shapes` names, in that order, from the five and the `--ab`
//! pairs' shapes (`engram_bench::floor::SHAPES`): among them the two
//! streaming reads, one reply under 64 KiB and one well past it, whose cost
//! TLS's budget (P7) is set on. A name it knows neither way stops the run
//! with nothing timed. Each statement pulls every record at once, or with
//! `--fetch <n>` reads them `n` at a time, as a driver with that fetch size
//! does: a PULL of `n`, and another while the server says the stream has
//! more. Each shape's line then gives the fetch and the PULLs a statement
//! took (`pulls_per_op`), more than one where the server paged the stream.
//! A `--fetch` that is not a count of at least one record stops the run with
//! nothing timed. So does any flag given last with no value, in every mode,
//! the reach flags (`--tls`, `--tls-name`, `--auth` and the rest) among
//! them, and a value of an `--ab` or `--audited-reads` option that is not
//! one: read as not given, each ran what the run did not ask for.
//!
//! `--mint-tls` makes an authority for one run and writes it, with the
//! server certificate it issued for `localhost`, `127.0.0.1` and `::1` and a
//! client certificate it issued, to `<dir>` (`ca.pem`, `server.pem`,
//! `server.key`, `client.pem`, `client.key`), for a server a run configures
//! itself and reaches over loopback with `--tls <dir>/ca.pem`
//! (`measurements/pod/v12-sf1.sh`); a server whose `[tls]` takes that CA as
//! its `client_ca` asks for the client certificate, which the clients present
//! with `--tls-client-cert <dir>/client.pem --tls-client-key <dir>/client.key`
//! (mutual TLS, `measurements/pod/v12-newest.sh`'s `mtls` step). It refuses
//! a directory that already holds one of them.
//!
//! # Authenticated or not
//!
//! Without `--user` or `--auth` every client logs on with scheme `none`,
//! which only a server that authenticates nobody accepts, and its sessions
//! carry no principal. With `--user NAME --password-file PATH` every client
//! logs on with a password (scheme `basic`), as `NAME` — a real issuer and
//! subject — so each statement pays what an authenticated session's does:
//! its standing registered with the statement watchdog, its result held
//! against its principal, its rate limits weighed. The password is read from
//! the file's first line, never from the command line, where every process
//! on the host could read it. The server's limits must let the principal run
//! as many statements as `clients` connections send; the header line says
//! which arm ran.
//!
//! # A secured server
//!
//! `--auth` logs every client on with a password (scheme `basic`) instead of
//! scheme `none`; given twice, for two tenants' accounts, the clients take
//! them in turn (`--user` is one more such account). `--tls` reaches the
//! server over TLS, trusting the authority in that file for the name
//! `--tls-name` (`localhost` by default), and presenting the client
//! certificate `--tls-client-cert` and its key `--tls-client-key` to a server
//! that asks for one; the header line says when it does. Every connection is made and
//! logged on before the clock starts, one at a time: a secured server holds
//! one address to a few connections that have not logged on yet (`[auth]
//! unauthenticated_per_source`, 8 by default), and every client here comes
//! from one. A client that cannot connect or
//! log on stops the run with nothing timed: a floor timed on refusals would
//! read as a fast server. An engram server with security off answers any
//! LOGON with SUCCESS and checks nothing, so with `--auth` or `--user` each
//! client also runs one statement first, and a bookmark handed back in the
//! clear — which only such a server hands out — stops the run too: its
//! sessions did not authenticate. A client's reads are buffered, as a
//! driver's are (the client buffers them itself), so a shape that streams
//! records prices the server rather than the client's system calls.
//!
//! # Same-binary A/Bs of the security mechanisms
//!
//! `--ab` boots two servers in this process that differ in one mechanism —
//! authentication, bookmark sealing, TLS, a realm bound to a remote key
//! manager, an encrypted column, the result allowance, values sealed at rest
//! — and times the same
//! shapes on both, arms interleaved, each round proved by counters to have
//! run its arm (`engram_bench::floor` names the pairs and what proves each).
//!
//! # `AUDIT READS` at N sessions
//!
//! `--audited-reads <statement>` measures `AUDIT READS` as its budget was
//! restated (the owner, 2026-10-17, item 8): one audit-trail disk sync per
//! audited statement, shared by every record in the trail's pass, measured as
//! throughput at N concurrent audited sessions. The statement reads a column
//! under `AUDIT READS` (`{}` takes an id below `--space`); at each N of
//! `--sessions`, N sessions logged on before the clock starts run it
//! `--per-session` times each, `--rounds` samples, and the trail's records,
//! synced batches and published beacons are read from the server's metrics
//! endpoint (`--metrics`, its `metrics_addr`) around every sample. Once the
//! run stood it prints each sample and, for each N, the medians with their
//! ranges of the throughput, the trail's syncs per audited statement (each
//! batch's sync of the chain and each beacon's of the beacons file) and the
//! records each sync of the chain carried, and whether every round stayed
//! within one sync a statement; the chain's part is at most one by
//! construction, so that line checks the trail's grouping and its beacons,
//! not the budget independently. It measures the one server it is pointed
//! at, in the posture that server runs, against nothing: a sample whose
//! reads did not each make a durable record, or that timed a refused record,
//! is refused, and the run exits 2, its stdout the header line alone and its
//! stderr the refusal, with no sample's figures printed
//! (`engram_bench::auditreads`).

// THE ALLOCATOR THE SERVER RUNS ON. `--ab` boots its two servers in this
// process, so on musl, without the server's allocator, both arms would be
// timed on musl's malloc, whose one lock many clients' replies contend on
// (engram-server's Cargo.toml), and neither would measure what the server
// does. musl-only, as in `engram-server` and `libfloor`.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use engram_bench::{auditreads, floor};
use engram_bolt::client::Client;

/// One statement shape to time, and what its number means.
#[derive(Clone, Copy)]
struct Shape {
    name: &'static str,
    /// `{}` is replaced by a per-op sequence number, so no two writes collide
    /// and no read is answered from a single hot row.
    template: &'static str,
    /// Whether it mutates. Reported so a reader cannot mistake the write's
    /// number for a read's.
    writes: bool,
}

const SNB: &[Shape] = &[
    Shape {
        name: "return-1",
        template: "RETURN 1",
        writes: false,
    },
    Shape {
        name: "return-param",
        // Still no store touch, but a row with real content to encode: the
        // difference from `return-1` is the encoder alone.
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
        // The write half of `balanced` / `write-only`, exactly as the stress
        // harness renders it for SNB.
        template: "MATCH (p:Person {id: {}}) \
                   CREATE (m:Message:Comment {id: {}, creationDate: 1400000000000, \
                   content: 'stress', length: 6})-[:HAS_CREATOR]->(p)",
        writes: true,
    },
];

/// The shapes `<addr> <clients> <secs>` times: its five SNB shapes, or those
/// `--shapes` names, in its order, each from those five or from the `--ab`
/// pairs' shapes (`engram_bench::floor::SHAPES`), whose two streaming reads
/// price P7's budget. A name neither holds is refused by name.
fn pointed_shapes(names: Option<&str>) -> Result<Vec<Shape>, String> {
    let Some(names) = names else {
        return Ok(SNB.to_vec());
    };
    let mut out = Vec::new();
    for name in names.split(',').map(str::trim) {
        if let Some(s) = SNB.iter().find(|s| s.name == name) {
            out.push(*s);
        } else if let Some(s) = floor::shape(name) {
            out.push(Shape { name: s.name, template: s.template, writes: s.writes });
        } else {
            let mut known: Vec<&str> = SNB.iter().map(|s| s.name).collect();
            known.extend(floor::SHAPES.iter().map(|s| s.name).filter(|n| !SNB.iter().any(|s| s.name == *n)));
            return Err(format!("--shapes names `{name}`, which is none of {}", known.join(", ")));
        }
    }
    if out.is_empty() {
        return Err("--shapes names no shape".to_string());
    }
    Ok(out)
}

/// Plain textual substitution, NOT `format!` — the templates are Cypher, and a
/// Cypher map is written with the same braces a format string would eat. The
/// first cut escaped them as `{{`, which `str::replace` leaves in place: every
/// shape containing a map failed to parse and reported 8 errors and 0 ops,
/// which reads as the server refusing rather than as the harness sending
/// nonsense. `return-1` and `return-param` have no braces, which is exactly why
/// they were the two that "worked".
fn render(t: &str, seq: u64, space: u64, cid: usize) -> String {
    let anchor = seq % space.max(1);
    // Disjoint per client so two writers never mint the same id.
    let fresh = ((cid as u64) << 40) | seq;
    if t.matches("{}").count() >= 2 {
        t.replacen("{}", &anchor.to_string(), 1)
            .replacen("{}", &fresh.to_string(), 1)
    } else {
        t.replace("{}", &anchor.to_string())
    }
}

/// The value after `name`, wherever it is, or `None` when it is not given;
/// `name` given as the last argument, with no value after it, is refused by
/// name, `takes` saying what its value is. Read as not given, it would time
/// what the run did not ask for, in every mode: every record in one PULL for
/// `--fetch`, the five SNB shapes for `--shapes`, and a default for any of
/// `--ab`'s and `--audited-reads`' options (ledger L-1848).
fn valued(argv: &[String], name: &str, takes: &str) -> Result<Option<String>, String> {
    floor::flag_value(argv, name, takes)
}

/// The counts after `name`, comma-separated, or `default` without them; a
/// list holding one that is not a count is refused by name.
fn counts(argv: &[String], name: &str, default: Vec<usize>) -> Result<Vec<usize>, String> {
    match valued(argv, name, "a list of counts, comma-separated")? {
        None => Ok(default),
        Some(list) => list
            .split(',')
            .map(|n| n.trim().parse().map_err(|_| format!("{name} takes a list of counts, not `{list}`")))
            .collect(),
    }
}

/// With `--auth` or `--user`, that client `cid`'s session authenticated. An engram
/// server with security off answers any LOGON with SUCCESS and checks
/// nothing, so a LOGON that succeeded proves nothing there. The bookmark
/// tells: such a server hands it out in the clear (`eg:<point>`), and one
/// with security seals it, or withholds it. So the client runs one statement
/// before the clock starts, and a clear bookmark refuses the run.
fn authenticated(target: &floor::Target, c: &mut Client, cid: usize) -> Result<(), String> {
    if target.logins.is_empty() {
        return Ok(());
    }
    c.run("RETURN 1")
        .map_err(|e| format!("client {cid}'s first statement on {}: {e}", target.addr))?;
    match c.last_bookmark() {
        Some(b) if b.starts_with("eg:") => Err(format!(
            "client {cid} logged on with a password and was handed a clear bookmark: the server at {} has no \
             security, so it took the credentials without checking them and the session did not authenticate",
            target.addr
        )),
        _ => Ok(()),
    }
}

/// `--ab <pair>`: one pair, or `all` of them in turn. The exit code is 0
/// only when every round of every pair was quoted.
fn ab(argv: &[String], name: &str) -> i32 {
    let pairs: Vec<&floor::Pair> = if name == "all" {
        floor::PAIRS.iter().collect()
    } else {
        match floor::pair(name) {
            Some(p) => vec![p],
            None => {
                let names: Vec<&str> = floor::PAIRS.iter().map(|p| p.name).collect();
                eprintln!("[boltfloor] --ab takes all or one of {}, not `{name}`", names.join(", "));
                return 2;
            }
        }
    };
    let opts = match ab_options(argv) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("[boltfloor] {e}");
            return 2;
        }
    };
    let mut code = 0;
    for pair in pairs {
        match floor::run_ab(pair, &opts) {
            Ok(0) => {}
            Ok(n) => {
                eprintln!("[boltfloor] {}: {n} round(s) were not quoted: this run proves nothing about them", pair.name);
                code = 2;
            }
            Err(e) => {
                eprintln!("[boltfloor] {}: {e}", pair.name);
                code = 2;
            }
        }
    }
    code
}

/// `--ab`'s run, from `--clients`, `--secs`, `--rounds`, `--people`,
/// `--shapes` and `--tenants`, each with its default when it is not given.
/// One given last with no value, or with a value that is not one, is
/// refused by name rather than taken as its default: the run would time
/// what it was not asked to.
fn ab_options(argv: &[String]) -> Result<floor::AbOptions, String> {
    Ok(floor::AbOptions {
        clients: counts(argv, "--clients", vec![1, 8])?,
        secs: number(argv, "--secs", 2.0)?,
        rounds: number(argv, "--rounds", 7)?,
        people: number(argv, "--people", 1_000)?,
        shapes: valued(argv, "--shapes", "the shapes to time, comma-separated")?
            .map(|s| s.split(',').map(|n| n.trim().to_string()).collect()),
        tenants: match valued(argv, "--tenants", "one or both")?.as_deref() {
            None => None,
            Some("one") => Some(floor::Tenants::First),
            Some("both") => Some(floor::Tenants::Both),
            Some(other) => return Err(format!("--tenants takes one or both, not `{other}`")),
        },
    })
}

/// The number after `name`, or `default` without one; a value that is not
/// one, or none given after `name`, is refused by name rather than taken as
/// the default.
fn number<T: std::str::FromStr>(argv: &[String], name: &str, default: T) -> Result<T, String> {
    match valued(argv, name, "a number")? {
        None => Ok(default),
        Some(v) => v.trim().parse().map_err(|_| format!("{name} takes a number, not `{v}`")),
    }
}

/// `--audited-reads`' run, from `--sessions`, `--per-session`, `--rounds`
/// and `--space`, each defaulting to L-1178's local run.
fn audited_reads_options(argv: &[String]) -> Result<auditreads::Options, String> {
    let defaults = auditreads::Options::default();
    let sessions = counts(argv, "--sessions", defaults.sessions.clone())?;
    Ok(auditreads::Options {
        sessions,
        per_session: number(argv, "--per-session", defaults.per_session)?,
        rounds: number(argv, "--rounds", defaults.rounds)?,
        warmup: defaults.warmup,
        space: number(argv, "--space", defaults.space)?,
    })
}

/// `<addr> --audited-reads <statement> --metrics <host:port>`: `AUDIT READS`
/// at N sessions on the server at `<addr>`. The exit code is 0 only when
/// every sample was quoted; a round past one trail sync per audited
/// statement is reported, in its N's line and on stderr, as the budget's
/// breach. A refused run exits 2 having printed its header line and its
/// refusal, and no sample's figures.
fn audited_reads(argv: &[String]) -> i32 {
    const USAGE: &str = "boltfloor <addr> --audited-reads <statement> --metrics <host:port> [--sessions 1,4,16,32] \
                         [--per-session 40] [--rounds 5] [--space 9892] [--auth basic:<user>:<file>] [--tls <ca.pem>]";
    let addr = match argv.first() {
        Some(a) if !a.starts_with("--") => a.clone(),
        _ => {
            eprintln!("[boltfloor] --audited-reads takes the server's address first: {USAGE}");
            return 2;
        }
    };
    let Ok(Some(query)) = valued(argv, "--audited-reads", "the statement to run") else {
        eprintln!("[boltfloor] --audited-reads takes the statement to run, one that reads a column under AUDIT READS: {USAGE}");
        return 2;
    };
    let metrics = match valued(argv, "--metrics", "<host:port>, the server's metrics endpoint (metrics_addr)") {
        Ok(Some(m)) => m,
        Ok(None) => {
            eprintln!(
                "[boltfloor] --audited-reads needs --metrics <host:port>, the server's metrics endpoint (metrics_addr): \
                 the trail's syncs are counted there, and without them nothing is measured: {USAGE}"
            );
            return 2;
        }
        Err(e) => {
            eprintln!("[boltfloor] {e}: {USAGE}");
            return 2;
        }
    };
    let target = match floor::target_from_args(&addr, argv) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[boltfloor] {e}");
            return 2;
        }
    };
    let opts = match audited_reads_options(argv) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("[boltfloor] {e}");
            return 2;
        }
    };
    let users: Vec<&str> = target
        .logins
        .iter()
        .map(|l| match l {
            floor::Login::Basic { principal, .. } => principal.as_str(),
            floor::Login::None => "none",
        })
        .collect();
    println!(
        "# boltfloor audited-reads addr={addr} metrics={metrics} sessions={:?} per_session={} rounds={} auth={} tls={} \
         statement={query:?}",
        opts.sessions,
        opts.per_session,
        opts.rounds,
        if users.is_empty() { "none".to_string() } else { format!("basic user={}", users.join(",")) },
        if target.tls.is_some() { "on" } else { "off" },
    );
    // Nothing of a sample is printed until the whole run stood: a run
    // refused at a later N or round prints only its refusal (and the header
    // above), never the figures of the samples taken before it.
    let at = match auditreads::run(&target, &metrics, &query, &opts) {
        Ok(at) => at,
        Err(e) => {
            eprintln!("[boltfloor] audited reads: {e}");
            return 2;
        }
    };
    let triple = |(m, lo, hi): (f64, f64, f64), p: usize| format!("[{m:.p$},{lo:.p$},{hi:.p$}]");
    for n in &at {
        for s in &n.samples {
            eprintln!(
                "[boltfloor] N={} round {}: {:.0} audited reads/s, {:.4} trail syncs a statement ({} of the chain, {} \
                 of the beacons), {:.2} records a sync of the chain",
                s.sessions,
                s.round,
                s.per_s(),
                s.syncs_per_statement(),
                s.trail.batches,
                s.trail.beacons,
                s.records_per_chain_sync()
            );
            println!(
                "{{\"audited_reads_sample\":{{\"sessions\":{},\"round\":{},\"statements\":{},\"secs\":{:.6},\"per_s\":{:.1},\
                 \"records\":{},\"chain_syncs\":{},\"beacon_syncs\":{},\"syncs\":{},\"syncs_per_statement\":{:.4},\
                 \"records_per_chain_sync\":{:.2}}}}}",
                s.sessions,
                s.round,
                s.statements,
                s.secs,
                s.per_s(),
                s.trail.records,
                s.trail.batches,
                s.trail.beacons,
                s.syncs(),
                s.syncs_per_statement(),
                s.records_per_chain_sync()
            );
        }
    }
    for n in &at {
        let within = n.within_one_sync_a_statement();
        let beacons_accepted = n.beacons_within_the_acceptance();
        println!(
            "{{\"audited_reads\":{{\"sessions\":{},\"rounds\":{},\"statements_per_sample\":{},\"per_s\":{},\
             \"syncs_per_statement\":{},\"chain_syncs_per_statement\":{},\"beacon_syncs_per_statement\":{},\
             \"records_per_chain_sync\":{},\"within_one_sync_a_statement\":{within},\
             \"beacons_within_the_acceptance\":{beacons_accepted}}}}}",
            n.sessions,
            n.samples.len(),
            n.sessions * opts.per_session,
            triple(n.per_s(), 1),
            triple(n.syncs_per_statement(), 4),
            triple(n.chain_syncs_per_statement(), 4),
            triple(n.beacon_syncs_per_statement(), 4),
            triple(n.records_per_chain_sync(), 2),
        );
        if !within {
            eprintln!(
                "[boltfloor] N={}: a round synced the trail's chain more than once per audited statement: AUDIT \
                 READS' budget is breached",
                n.sessions
            );
        }
        // The beacons apart, against what the owner accepted: about 1.01
        // syncs a statement with them counted (2026-10-20, ledger L-1668).
        let (beacons, _, most) = n.beacon_syncs_per_statement();
        if beacons_accepted {
            eprintln!(
                "[boltfloor] N={}: the beacons' syncs, {beacons:.4} a statement beside the chain's (at most \
                 {most:.4}), are within the owner's acceptance of 2026-10-20 (about 1.01 syncs a statement with the \
                 beacons counted, ledger L-1668)",
                n.sessions
            );
        } else {
            eprintln!(
                "[boltfloor] N={}: the beacons' syncs, {beacons:.4} a statement beside the chain's (at most \
                 {most:.4}), are past the owner's acceptance of 2026-10-20 (a beacon in {} records, ledger \
                 L-1668): AUDIT READS' budget is breached by its beacons",
                n.sessions,
                auditreads::BEACON_EVERY_ACCEPTED
            );
        }
    }
    0
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if let Some(i) = argv.iter().position(|a| a == "--mint-tls") {
        let Some(dir) = argv.get(i + 1) else {
            eprintln!("[boltfloor] --mint-tls takes the directory to write the run's authority to");
            std::process::exit(2);
        };
        match floor::mint_tls(std::path::Path::new(dir)) {
            Ok(minted) => {
                println!(
                    "[boltfloor] a run's authority: CA {}, server certificate {} and its key {} (localhost, \
                     127.0.0.1, ::1), client certificate {} and its key {}",
                    minted.server.ca.display(),
                    minted.server.certificate.display(),
                    minted.server.private_key.display(),
                    minted.client_certificate.display(),
                    minted.client_key.display()
                );
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("[boltfloor] --mint-tls: {e}");
                std::process::exit(2);
            }
        }
    }
    if let Some(i) = argv.iter().position(|a| a == "--ab") {
        let name = argv.get(i + 1).cloned().unwrap_or_default();
        std::process::exit(ab(&argv, &name));
    }
    if argv.iter().any(|a| a == "--audited-reads") {
        std::process::exit(audited_reads(&argv));
    }
    let addr = argv
        .first()
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:7707".to_string());
    let target = match floor::target_from_args(&addr, &argv) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[boltfloor] {e}");
            std::process::exit(2);
        }
    };
    let clients: usize = argv.get(1).and_then(|s| s.parse().ok()).unwrap_or(8);
    let secs: u64 = argv.get(2).and_then(|s| s.parse().ok()).unwrap_or(20);
    let shapes = match valued(&argv, "--shapes", "the shapes to time, comma-separated")
        .and_then(|names| pointed_shapes(names.as_deref()))
    {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[boltfloor] {e}; nothing was timed");
            std::process::exit(2);
        }
    };
    let fetch = match valued(&argv, "--fetch", "a count of records of at least 1, a PULL's n")
        .and_then(|n| fetch_size(n.as_deref()))
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[boltfloor] {e}; nothing was timed");
            std::process::exit(2);
        }
    };
    // The SNB person id space the stress harness anchors on.
    let space: u64 = 9_892;
    println!(
        "# boltfloor addr={addr} clients={clients} secs={secs} auth={} tls={}{}{}",
        if target.logins.is_empty() {
            "none".to_string()
        } else {
            let users: Vec<&str> = target
                .logins
                .iter()
                .map(|l| match l {
                    floor::Login::Basic { principal, .. } => principal.as_str(),
                    floor::Login::None => "none",
                })
                .collect();
            format!("basic user={}", users.join(","))
        },
        if target.tls.is_some() { "on" } else { "off" },
        if floor::presents_a_client_certificate(&target) { " client_certificate=presented" } else { "" },
        fetch.map(|f| format!(" fetch={f}")).unwrap_or_default(),
    );
    for shape in shapes {
        let stop = Arc::new(AtomicBool::new(false));
        let ops = Arc::new(AtomicU64::new(0));
        let pulls = Arc::new(AtomicU64::new(0));
        let errs = Arc::new(AtomicU64::new(0));
        let (ready, go, refused) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        // One connection at a time, as `floor::round` makes them: a secured
        // server holds each source to a few connections that have not
        // authenticated yet (`[auth] unauthenticated_per_source`, 8 by
        // default), and every client here comes from one address, so made at
        // once the ninth was refused while the first eight were still
        // handshaking (ledger L-1636). Each is made, logged on and checked
        // before the next begins.
        let connecting = Arc::new(std::sync::Mutex::new(()));
        let mut hs = Vec::new();
        for cid in 0..clients {
            let (stop, ops, errs, pulls) = (Arc::clone(&stop), Arc::clone(&ops), Arc::clone(&errs), Arc::clone(&pulls));
            let (ready, go, refused) = (Arc::clone(&ready), Arc::clone(&go), Arc::clone(&refused));
            let connecting = Arc::clone(&connecting);
            let target = target.clone();
            hs.push(std::thread::spawn(move || {
                let c = {
                    let _one = connecting.lock().unwrap_or_else(|e| e.into_inner());
                    target
                        .connect(cid)
                        .map_err(|e| format!("connect {}: {e}", target.addr))
                        .and_then(|mut c| authenticated(&target, &mut c, cid).map(|()| c))
                };
                // The refusal is recorded BEFORE this client counts as
                // ready: the Release below orders it before the main
                // thread's Acquire, so a run never starts with it missing.
                if let Err(e) = &c {
                    eprintln!("[boltfloor] {e}");
                    refused.store(true, Ordering::Relaxed);
                    errs.fetch_add(1, Ordering::Relaxed);
                }
                ready.fetch_add(1, Ordering::Release);
                let Ok(mut c) = c else { return };
                // One connection per client, established BEFORE the clock
                // starts, because a per-op connect would make every shape a
                // measurement of the handshake.
                while !go.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
                let mut n = 0u64;
                let mut pulled = 0u64;
                let mut seq = (cid as u64) << 24;
                while !stop.load(Ordering::Relaxed) {
                    for _ in 0..8 {
                        seq += 1;
                        let q = render(shape.template, seq, space, cid);
                        // Every record at once, or `--fetch` at a time.
                        let ran = match fetch {
                            None => c.run(&q).map(|_| 1),
                            Some(f) => c.run_fetching(&q, f).map(|got| got.pulls),
                        };
                        match ran {
                            Ok(p) => {
                                n += 1;
                                pulled += p;
                            }
                            Err(_) => {
                                // Record what this client DID complete before
                                // giving up. Returning here without it made a
                                // partial failure indistinguishable from a
                                // total one — every erroring shape reported
                                // exactly 0 ops, which reads as "the server
                                // answered nothing" rather than "the harness
                                // stopped counting".
                                errs.fetch_add(1, Ordering::Relaxed);
                                ops.fetch_add(n, Ordering::Relaxed);
                                pulls.fetch_add(pulled, Ordering::Relaxed);
                                return;
                            }
                        }
                    }
                }
                ops.fetch_add(n, Ordering::Relaxed);
                pulls.fetch_add(pulled, Ordering::Relaxed);
            }));
        }
        // Every connection is made and logged on before the clock starts. One
        // that could not be stops the run with nothing timed.
        while ready.load(Ordering::Acquire) < clients as u64 {
            std::thread::yield_now();
        }
        if refused.load(Ordering::Relaxed) {
            stop.store(true, Ordering::Relaxed);
            go.store(true, Ordering::Release);
            for h in hs {
                let _ = h.join();
            }
            eprintln!(
                "[boltfloor] {}: a client could not connect and log on as it was told to; nothing was timed",
                shape.name
            );
            std::process::exit(2);
        }
        let t0 = Instant::now();
        go.store(true, Ordering::Release);
        std::thread::sleep(std::time::Duration::from_secs(secs));
        stop.store(true, Ordering::Relaxed);
        for h in hs {
            let _ = h.join();
        }
        let done = ops.load(Ordering::Relaxed);
        let rate = done as f64 / t0.elapsed().as_secs_f64();
        // With a fetch size, the PULLs a statement took: more than one is a
        // stream the server paged.
        let paged = fetch
            .map(|f| {
                let per = if done == 0 { 0.0 } else { pulls.load(Ordering::Relaxed) as f64 / done as f64 };
                format!("\"fetch\":{f},\"pulls_per_op\":{per:.2},")
            })
            .unwrap_or_default();
        println!(
            "{{\"shape\":\"{}\",\"writes\":{},\"clients\":{clients},\"ops_per_s\":{rate:.0},{paged}\"errors\":{}}}",
            shape.name,
            shape.writes,
            errs.load(Ordering::Relaxed)
        );
    }
}

/// `--fetch <n>`: each statement's records read `n` at a time, a PULL of `n`
/// and another while the server says the stream has more, as a driver with
/// that fetch size reads them; `None`, every record in one PULL. Anything but
/// a count of at least one record is refused by name.
fn fetch_size(given: Option<&str>) -> Result<Option<std::num::NonZeroU64>, String> {
    let Some(v) = given else {
        return Ok(None);
    };
    v.trim()
        .parse::<u64>()
        .ok()
        .and_then(std::num::NonZeroU64::new)
        .map(Some)
        .ok_or_else(|| format!("--fetch takes a count of records of at least 1, a PULL's n, not `{v}`"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_string()).collect()
    }

    /// An option of `--audited-reads` or `--ab` given as the run's last
    /// argument, with no value after it, is refused by name: read as not
    /// given, it took its default without a word, and the run measured what
    /// it was not asked to (ledger L-1848). Each is read here as the mode
    /// reads it, so nothing is booted or timed.
    #[test]
    fn an_option_given_last_with_no_value_is_refused_by_name_in_every_mode() {
        let audited = argv(&["127.0.0.1:7687", "--audited-reads", "MATCH (p) RETURN p", "--metrics", "127.0.0.1:9100"]);
        assert!(audited_reads_options(&audited).is_ok(), "the audited-reads run as given");
        for last in ["--sessions", "--per-session", "--rounds", "--space"] {
            let mut a = audited.clone();
            a.push(last.to_string());
            match audited_reads_options(&a) {
                Ok(o) => panic!("--audited-reads with {last} given last was run with its default: {:?}", o.sessions),
                Err(e) => assert!(e.contains(last) && e.contains("given none"), "{last}: {e}"),
            }
        }
        let ab = argv(&["--ab", "tls"]);
        assert!(ab_options(&ab).is_ok(), "the --ab run as given");
        for last in ["--clients", "--secs", "--rounds", "--people", "--shapes", "--tenants"] {
            let mut a = ab.clone();
            a.push(last.to_string());
            match ab_options(&a) {
                Ok(o) => panic!("--ab with {last} given last was run with its default: clients {:?}", o.clients),
                Err(e) => assert!(e.contains(last) && e.contains("given none"), "{last}: {e}"),
            }
        }
    }

    /// And a value given to one of `--ab`'s options that is not one is
    /// refused by name too, rather than taken as the default, as
    /// `--audited-reads`' options are.
    #[test]
    fn an_ab_option_given_a_value_that_is_not_one_is_refused_by_name() {
        for (name, value) in [("--clients", "1,x,8"), ("--secs", "two"), ("--rounds", "7.5"), ("--people", "many")] {
            let a = argv(&["--ab", "tls", name, value]);
            match ab_options(&a) {
                Ok(o) => panic!("--ab {name} {value} was run with clients {:?}, secs {}, rounds {}, people {}", o.clients, o.secs, o.rounds, o.people),
                Err(e) => assert!(e.contains(name) && e.contains(value), "{name} {value}: {e}"),
            }
        }
        let o = ab_options(&argv(&["--ab", "tls", "--clients", "2,4", "--secs", "0.5", "--rounds", "3", "--people", "50"]))
            .expect("--ab's options as given");
        assert_eq!((o.clients, o.secs, o.rounds, o.people), (vec![2, 4], 0.5, 3, 50));
    }
}
