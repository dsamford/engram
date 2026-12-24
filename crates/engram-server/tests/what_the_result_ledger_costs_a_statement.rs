#![allow(clippy::disallowed_methods)]
//! What the result ledger costs a statement (remediation plan V12: the
//! per-reply and per-stream costs M40i+L9 added). Every result an
//! authenticated session opens is held in the server's [`ResultLedger`], in
//! its principal's shard — a lock every RUN of that shard's principals takes
//! when its stream opens and again when it ends — and the statement
//! watchdog sweeps the ledger every tick, walking every open result, one
//! shard at a time.
//!
//! Three measurements, each one binary with its arms side by side, rounds
//! interleaved and their order alternating, medians of seven with ranges:
//!
//! 1. **Over Bolt, bounded against unbounded.** Four servers, in two pairs,
//!    each pair identical but for its sessions' allowance of unpulled
//!    results: `1` MiB (bounded) and `0` (no bound). `RETURN 1` and its
//!    PULL, one round trip each, at 1, 8 and 16 connections.
//!    - *A principal's.* `[limits] unpulled_results_mb` of a server whose
//!      connections log on as one principal. A principal's ledger cannot be
//!      turned off over Bolt: with no bound every result is still held, in
//!      its principal's shard, for the sweep, and the bound's one
//!      comparison is all that differs. So this pair bounds the cost of
//!      that comparison, and what the ledger costs a principal's statement
//!      is measurement 3's in-process figure.
//!    - *A session's that authenticates nobody.* `[limits]
//!      unpulled_results_mb` of a server with authentication off. Under a
//!      bound each result is sized and held against one atomic, and what its
//!      PULLs send rides with their replies; with none it is neither sized
//!      nor held. This pair is the ledger's whole cost on that path.
//!
//!    A bound's size changes one comparison, not the path, so a small one
//!    stands for the default and lets each arm's identity be proven: after
//!    the rounds a result of about 1.6 MB is refused by name in each
//!    bounded arm and kept in each unbounded one.
//! 2. **Over Bolt, the sweep.** Two servers, identical: on one, a connection
//!    of the principal holds `PARKED` results open and unpulled, in one
//!    transaction, so the watchdog's sweep walks them every tick; on the
//!    other nothing is parked. `RETURN 1` at 8 connections, its p50 and p99
//!    per sample. Every parked result is the principal's, and so in one
//!    shard: the sweep walks all of them under the one lock that principal's
//!    RUNs take, the sharding's worst case. Arm identity: every parked
//!    result is pulled at the end, one record each, so each was held
//!    throughout; the bare server's sessions park nothing.
//! 3. **In process, the ledger alone.** `ResultLedger::hold` and the drop
//!    that ends it, at 1, 8 and 16 threads: a principal's result (its
//!    shard's lock) against an unauthenticated session's (one atomic under
//!    a bound, nothing with none), a principal's with a sweep walking
//!    `PARKED` open results every 100 ms beside it, and a principal's whose
//!    threads' principals are chosen so each holds a shard of its own: the
//!    principal arm's names are the benchmark's, and how many shards they
//!    meet on is the hash's, so beside it this arm says what the threads'
//!    meeting on a shard costs (ledger L-1065). The sweep itself, timed,
//!    at 1,000, 10,000 and 100,000 open results, each with its rows, so that
//!    the sweep asks of every one whether its session has ended: of 64
//!    principals, spread over the shards, and of one, all in one shard and
//!    swept under its one lock. And what sizing a result costs
//!    (`result_bytes`), at 1, 1,000 and 100,000 rows of an integer, of an
//!    integer and a string, and of a list every row shares. Arm identity:
//!    the ledger's open count is read back, nothing a standing session
//!    holds is released, each result is sized at more than its rows' slots,
//!    the own-shard arm's principals are each on a shard no other thread's
//!    is, the shards the principal arm's meet on printed beside, and the
//!    parked results leave every shard a principal arm holds on room in its
//!    map's last leaf for the holds made on it at once, read back from the
//!    ledger: where the hash left them full, every hold there allocated and
//!    freed a node (ledger L-1649).
//!
//! Every server of measurements 1 and 2 serves TLS, as production does, and
//! every connection reaches it through the shared harness.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use engram_authz::{PolicySnapshot, Principal, PrincipalParts, SessionPolicy};
use engram_bolt::{Decoder, Pack, ResultLedger};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const ROUNDS: usize = 7;
/// Results held open on the parking connection of measurement 2, and on the
/// ledger beside the threads of measurement 3.
const PARKED: usize = 10_000;

// ─── The servers ─────────────────────────────────────────────────────────────

/// A directory for the accounts' verifiers, removed on drop.
struct Secrets(PathBuf);

impl Drop for Secrets {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A server whose one local reader of realm 1, `alice`, may leave
/// `unpulled_mb` MiB of results unpulled — `0` for no bound — and run as many
/// statements as the measurement asks: its rate limits are off, the same in
/// every arm.
fn serve(secrets: &Secrets, name: &str, unpulled_mb: u64) -> SocketAddr {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let verifier = secrets.0.join(format!("alice-{name}.phc"));
    std::fs::write(&verifier, format!("{phc}\n")).expect("write");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nunauthenticated_per_source = 64\nbootstrap_minutes = 0\n\n\
         [limits]\nstatements_per_second = 0\nstatement_burst = 0\nrows_per_second = 0\nrows_burst = 0\n\
         concurrent_statements = 0\nunpulled_results_mb = {unpulled_mb}\n\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"file:{}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n\
         {}",
        verifier.display().to_string().replace('\\', "/"),
        pki().tls_section(),
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(120)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

/// A server with authentication off and the harness's TLS, whose sessions
/// authenticate nobody and may leave `unpulled_mb` MiB of results unpulled
/// together — `0` for no bound. Under a security configuration the file's
/// `[limits] unpulled_results_mb` sets that bound.
fn serve_unauthenticated(unpulled_mb: u64) -> SocketAddr {
    let sec = SecurityConfig::parse(&format!(
        "{}\n[limits]\nunpulled_results_mb = {unpulled_mb}\n",
        pki().unauthenticated_config()
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(120)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

// ─── The wire ────────────────────────────────────────────────────────────────

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];
const HELLO: u8 = 0x01;
const BEGIN: u8 = 0x11;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const FAILURE: u8 = 0x7F;

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// The next message: its tag, and a FAILURE's code.
fn read_message(sock: &mut Stream) -> (u8, String) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("a reply");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            let code = match fields.into_iter().next().map(Pack::into_value) {
                Some(Ok(Value::Map(m))) => match m.get("code") {
                    Some(Value::Str(c)) => c.clone(),
                    _ => String::new(),
                },
                _ => String::new(),
            };
            return (tag, code);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("a chunk");
        payload.extend_from_slice(&chunk);
    }
}

fn read_tag(sock: &mut Stream) -> u8 {
    read_message(sock).0
}

/// A connection logged on as `alice`.
fn session(addr: SocketAddr) -> Stream {
    logged_on(addr, &[("scheme", s("basic")), ("principal", s("alice")), ("credentials", s("pw"))])
}

/// A connection of a server that authenticates nobody, logged on as nobody.
fn anonymous(addr: SocketAddr) -> Stream {
    logged_on(addr, &[("scheme", s("none"))])
}

/// A connection, logged on with `logon`'s fields.
fn logged_on(addr: SocketAddr, logon: &[(&str, Value)]) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_nodelay(true).expect("nodelay");
    sock.set_read_timeout(Some(Duration::from_secs(60))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(HELLO, vec![map(&[])])).expect("hello");
    assert_eq!(read_tag(&mut sock), SUCCESS, "HELLO");
    sock.write_all(&msg(LOGON, vec![map(logon)])).expect("logon");
    assert_eq!(read_tag(&mut sock), SUCCESS, "LOGON");
    sock
}

/// `RETURN 1` and its PULL, sent together.
fn return_one() -> Vec<u8> {
    let mut b = msg(RUN, vec![Pack::Value(s("RETURN 1")), map(&[]), map(&[])]);
    b.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    b
}

/// One `RETURN 1` round trip: how long from sending it to its last reply.
fn one(sock: &mut Stream, b: &[u8]) -> Duration {
    let t = Instant::now();
    sock.write_all(b).expect("run");
    assert_eq!(read_tag(sock), SUCCESS, "RUN");
    assert_eq!(read_tag(sock), RECORD, "RECORD");
    assert_eq!(read_tag(sock), SUCCESS, "PULL");
    t.elapsed()
}

/// One sample across `socks`, `n` statements on each at once: the mean
/// microseconds per statement over the connections, and the p50 and p99 of
/// every statement's round trip.
fn round(socks: &mut [Stream], n: usize) -> (f64, f64, f64) {
    let b = return_one();
    let t = Instant::now();
    let mut all: Vec<f64> = std::thread::scope(|sc| {
        let hs: Vec<_> = socks
            .iter_mut()
            .map(|sock| {
                let b = &b;
                sc.spawn(move || (0..n).map(|_| one(sock, b).as_secs_f64() * 1e6).collect::<Vec<f64>>())
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().expect("a client")).collect()
    });
    let per = t.elapsed().as_secs_f64() * 1e6 / (n * socks.len()) as f64;
    all.sort_by(|a, b| a.total_cmp(b));
    (per, all[all.len() / 2], all[all.len() * 99 / 100])
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

fn secrets(name: &str) -> Secrets {
    let d = Secrets(std::env::temp_dir().join(format!("engram-ledger-cost-{name}-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&d.0);
    std::fs::create_dir_all(&d.0).expect("dir");
    d
}

/// Whether a result of about 1.6 MB is kept for `arm`'s session: `Ok`, or
/// the code it was refused with.
fn a_large_result_is_kept(arm: &Arm) -> Result<(), String> {
    let mut sock = arm.connect();
    let mut b = msg(RUN, vec![Pack::Value(s("UNWIND range(1, 20000) AS i RETURN i")), map(&[]), map(&[])]);
    b.extend(msg(0x2F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    match read_message(&mut sock) {
        (SUCCESS, _) => {
            assert_eq!(read_tag(&mut sock), SUCCESS, "DISCARD");
            Ok(())
        }
        (FAILURE, code) => Err(code),
        (tag, _) => panic!("RUN answered {tag:#x}"),
    }
}

// ─── 1. Bounded against unbounded ────────────────────────────────────────────

/// One arm of measurement 1: a server, whether its connections log on as
/// `alice` or authenticate nobody, and whether their results are bounded.
struct Arm {
    name: &'static str,
    addr: SocketAddr,
    principal: bool,
    bounded: bool,
}

impl Arm {
    fn connect(&self) -> Stream {
        if self.principal { session(self.addr) } else { anonymous(self.addr) }
    }
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_result_ledger_costs_a_statement() {
    let d = secrets("bound");
    // Two pairs, bounded first in each: see the module docs.
    let arms = [
        Arm { name: "principal, bounded (1 MiB)", addr: serve(&d, "bounded", 1), principal: true, bounded: true },
        Arm { name: "principal, unbounded (0)", addr: serve(&d, "unbounded", 0), principal: true, bounded: false },
        Arm { name: "nobody, bounded (1 MiB)", addr: serve_unauthenticated(1), principal: false, bounded: true },
        Arm { name: "nobody, unbounded (0)", addr: serve_unauthenticated(0), principal: false, bounded: false },
    ];
    println!("The result ledger over Bolt: RETURN 1 + PULL, µs per statement, median of {ROUNDS} [range]:");
    for conns in [1usize, 8, 16] {
        let mut socks: Vec<Vec<Stream>> = arms.iter().map(|a| (0..conns).map(|_| a.connect()).collect()).collect();
        let n = (8_000 / conns).max(500);
        for s in &mut socks {
            let _ = round(s, n / 4);
        }
        let mut per: Vec<Vec<f64>> = vec![Vec::new(); arms.len()];
        for r in 0..ROUNDS {
            let mut order: Vec<usize> = (0..arms.len()).collect();
            if r % 2 == 1 {
                order.reverse();
            }
            for i in order {
                per[i].push(round(&mut socks[i], n).0);
            }
        }
        for (i, arm) in arms.iter().enumerate() {
            let (m, lo, hi) = median(per[i].clone());
            println!("  {conns:>2} connection(s), {:<28} {m:>7.2} µs [{lo:.2} .. {hi:.2}]", arm.name);
        }
        for (pair, (bounded, unbounded)) in [("principal", (0, 1)), ("nobody", (2, 3))] {
            let deltas: Vec<f64> = per[unbounded].iter().zip(&per[bounded]).map(|(u, b)| u - b).collect();
            let (dm, dlo, dhi) = median(deltas);
            println!(
                "  {conns:>2} connection(s), {pair}: unbounded - bounded, per round {dm:+.2} µs [{dlo:+.2} .. {dhi:+.2}]"
            );
        }
    }
    // Arm identity, both ways in each pair: the bound refuses a result past
    // it, and no bound keeps it.
    for arm in &arms {
        let kept = a_large_result_is_kept(arm);
        if arm.bounded {
            assert_eq!(
                kept,
                Err("Neo.ClientError.Statement.ExecutionFailed".to_string()),
                "{}: the arm kept a result past its bound: it was not bounded",
                arm.name
            );
        } else {
            assert_eq!(kept, Ok(()), "{}: the arm refused a result: it was bounded", arm.name);
        }
    }
}

// ─── 2. The sweep, over Bolt ─────────────────────────────────────────────────

/// Open `PARKED` results on one connection of `alice`, in one transaction,
/// pulling none: what the watchdog's sweep walks every tick.
fn park(addr: SocketAddr) -> Stream {
    let mut sock = session(addr);
    sock.write_all(&msg(BEGIN, vec![map(&[])])).expect("begin");
    assert_eq!(read_tag(&mut sock), SUCCESS, "BEGIN");
    let run = msg(RUN, vec![Pack::Value(s("RETURN 1")), map(&[]), map(&[])]);
    for chunk in 0..PARKED / 500 {
        let mut b = Vec::new();
        for _ in 0..500 {
            b.extend_from_slice(&run);
        }
        sock.write_all(&b).expect("runs");
        for i in 0..500 {
            assert_eq!(read_tag(&mut sock), SUCCESS, "parked RUN {}", chunk * 500 + i);
        }
    }
    sock
}

/// Pull every parked result, one record each, by its stream: each was held
/// throughout.
fn unpark(mut sock: Stream) {
    let mut b = Vec::new();
    for qid in 0..PARKED as i64 {
        b.extend(msg(PULL, vec![map(&[("n", Value::Int(-1)), ("qid", Value::Int(qid))])]));
    }
    sock.write_all(&b).expect("pulls");
    for qid in 0..PARKED {
        assert_eq!(read_tag(&mut sock), RECORD, "parked result {qid} had no record to pull");
        assert_eq!(read_tag(&mut sock), SUCCESS, "parked result {qid}");
    }
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_ledgers_sweep_costs_a_statement() {
    let d = secrets("sweep");
    let bare = serve(&d, "bare", 0);
    let parked_at = serve(&d, "parked", 0);
    let parked = park(parked_at);
    let conns = 8;
    let mut socks = [
        (0..conns).map(|_| session(bare)).collect::<Vec<_>>(),
        (0..conns).map(|_| session(parked_at)).collect::<Vec<_>>(),
    ];
    let n = 2_000;
    for s in &mut socks {
        let _ = round(s, n / 4);
    }
    let names = ["none parked", "10,000 parked"];
    let mut by: Vec<Vec<(f64, f64, f64)>> = vec![Vec::new(), Vec::new()];
    for r in 0..ROUNDS {
        let order: [usize; 2] = if r % 2 == 0 { [0, 1] } else { [1, 0] };
        for i in order {
            by[i].push(round(&mut socks[i], n));
        }
    }
    println!("The ledger's sweep over Bolt: RETURN 1 + PULL at {conns} connections, median of {ROUNDS} [range]:");
    for (i, name) in names.iter().enumerate() {
        let (m, mlo, mhi) = median(by[i].iter().map(|x| x.0).collect());
        let (p50, p50lo, p50hi) = median(by[i].iter().map(|x| x.1).collect());
        let (p99, p99lo, p99hi) = median(by[i].iter().map(|x| x.2).collect());
        println!(
            "  {name:<14} mean {m:>7.2} µs [{mlo:.2} .. {mhi:.2}]  p50 {p50:>7.1} µs [{p50lo:.1} .. {p50hi:.1}]  \
             p99 {p99:>7.1} µs [{p99lo:.1} .. {p99hi:.1}]"
        );
    }
    unpark(parked);
}

// ─── 3. The ledger alone, in process ─────────────────────────────────────────

/// The issuer of measurement 3's principals: a provider-length one.
const ISSUER: &str = "https://login.example.com/realms/tenant-acme";

/// A session's policy, for `subject` of [`ISSUER`].
fn policy(subject: &str) -> SessionPolicy {
    let p = Principal::new(PrincipalParts {
        subject: subject.into(),
        issuer: ISSUER.into(),
        realms: [Realm(1)].into_iter().collect(),
        authenticated_at_ms: 1_000,
        ..PrincipalParts::default()
    });
    SessionPolicy::compile(&p, &PolicySnapshot::new(), 1_000).expect("compiles")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Hold {
    /// An unauthenticated session's, under no bound: nothing shared.
    UnauthenticatedUnbounded,
    /// An unauthenticated session's, under a bound: one atomic.
    Unauthenticated,
    /// A principal's: the ledger's lock.
    Principal,
    /// A principal's, with a sweep walking the parked results beside it.
    PrincipalSwept,
    /// A principal's, each thread's principal on a shard of its own.
    PrincipalOwnShard,
}

/// The subject of thread `t`'s principal in the principal arms: the
/// benchmark's names, whose shards are the hash's.
fn subject(t: usize) -> String {
    format!("3f0c5e2a-7d41-4c8e-9b1a-{t:012}")
}

/// `threads` subjects of the benchmark's form, each on a shard of the
/// ledger no other is on: the first of the form to reach each shard.
fn own_shard_subjects(threads: usize) -> Vec<String> {
    assert!(threads <= ResultLedger::SHARDS, "{threads} threads cannot each have one of {} shards", ResultLedger::SHARDS);
    let mut taken = std::collections::BTreeSet::new();
    let picked: Vec<String> = (0..)
        .map(subject)
        .filter(|s| taken.insert(ResultLedger::shard_of(ISSUER, s)))
        .take(threads)
        .collect();
    assert_eq!(taken.len(), threads, "the own-shard principals met on a shard");
    picked
}

/// How many of the ledger's shards the principal arm's first `threads`
/// principals are on.
fn shards_met(threads: usize) -> usize {
    (0..threads)
        .map(|t| ResultLedger::shard_of(ISSUER, &subject(t)))
        .collect::<std::collections::BTreeSet<_>>()
        .len()
}

/// The thread counts measurement 3 runs each arm at.
const THREADS: [usize; 3] = [1, 8, 16];

/// The shards measurement 3's principal arms hold on, each with the most
/// threads of one arm that hold on it at once: the benchmark's names at each
/// thread count, and the own-shard arm's.
fn measured_shards() -> BTreeMap<usize, usize> {
    let mut most = BTreeMap::new();
    for threads in THREADS {
        for subjects in [(0..threads).map(subject).collect::<Vec<_>>(), own_shard_subjects(threads)] {
            let mut on = BTreeMap::new();
            for s in &subjects {
                *on.entry(ResultLedger::shard_of(ISSUER, s)).or_insert(0usize) += 1;
            }
            for (shard, holders) in on {
                let m = most.entry(shard).or_insert(0);
                *m = holders.max(*m);
            }
        }
    }
    most
}

/// How many holds a shard takes at once, past `parked` open results, before
/// one splits the last leaf of its map. A shard keeps its open results in a
/// `BTreeMap` keyed by its own sequence, so a hold appends at the map's right
/// edge and its end removes it. std's map keeps up to eleven entries a node:
/// an append to a full leaf splits it, six to the left, one up and five with
/// the new entry to the right, and a removal that leaves that leaf below five
/// merges it back. From empty a leaf fills at eleven and splits at twelve,
/// and every seven appends after fill it again. So on a shard whose parked
/// results leave that leaf full, every hold allocates a node and its end
/// frees it, which is the parked layout's cost and not the hold's, and which
/// shards are left so is the hash's, alike in no two builds of the ledger
/// (ledger L-1649). Read off std's layout and checked against it with a
/// counting allocator, outside the tree, at 1 to 2,999 entries and 1 to 4
/// holds at once.
fn holds_before_a_split(parked: usize) -> usize {
    if parked <= 11 { 11 - parked } else { 6 - (parked - 12) % 7 }
}

/// The subject of the parked results' `i`th principal.
fn parked_subject(i: usize) -> String {
    format!("parked-{i}")
}

/// What each parked result is held for, in bytes.
const PARKED_BYTES: usize = 64;

/// How many results the first `principals` parked principals hold open on
/// each shard, read back from `ledger`.
fn parked_by_shard(ledger: &ResultLedger, principals: usize) -> BTreeMap<usize, usize> {
    let mut on = BTreeMap::new();
    for i in 0..principals {
        let s = parked_subject(i);
        *on.entry(ResultLedger::shard_of(ISSUER, &s)).or_insert(0) += ledger.held_by(ISSUER, &s) / PARKED_BYTES;
    }
    on
}

/// The shards of `clear` (each with the holds made on it at once) whose
/// parked results leave no room in its last leaf for those holds: shard,
/// results parked there, holds at once.
fn shards_without_room(on_shard: &BTreeMap<usize, usize>, clear: &BTreeMap<usize, usize>) -> Vec<(usize, usize, usize)> {
    clear
        .iter()
        .filter_map(|(&shard, &holders)| {
            let parked = on_shard.get(&shard).copied().unwrap_or(0);
            (holds_before_a_split(parked) < holders).then_some((shard, parked, holders))
        })
        .collect()
}

const HOLDS: usize = 100_000;

/// One sample: `threads` sessions each holding and ending `HOLDS` results
/// at once on `ledger`, or for a bounded unauthenticated arm on `bounded`.
/// The mean nanoseconds a thread took per result.
fn holds(ledger: &Arc<ResultLedger>, bounded: &Arc<ResultLedger>, threads: usize, how: Hold) -> f64 {
    let go = Barrier::new(threads);
    let total = AtomicU64::new(0);
    let done = AtomicBool::new(false);
    let sweeps = AtomicU64::new(0);
    let parked_before = ledger.open();
    let own = if how == Hold::PrincipalOwnShard { own_shard_subjects(threads) } else { Vec::new() };
    std::thread::scope(|sc| {
        let _stop = SetOnDrop(&done);
        if how == Hold::PrincipalSwept {
            let (done, sweeps) = (&done, &sweeps);
            sc.spawn(move || {
                let snap = PolicySnapshot::new();
                while !done.load(Ordering::Acquire) {
                    ledger.sweep(&snap, 2_000);
                    sweeps.fetch_add(1, Ordering::Relaxed);
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
        }
        let workers: Vec<_> = (0..threads)
            .map(|t| {
                let (go, total, own) = (&go, &total, &own);
                sc.spawn(move || {
                    let p = policy(&own.get(t).cloned().unwrap_or_else(|| subject(t)));
                    let standing = p.standing();
                    go.wait();
                    let t0 = Instant::now();
                    for _ in 0..HOLDS {
                        let hold = match how {
                            Hold::UnauthenticatedUnbounded => ledger.hold_unauthenticated(64),
                            Hold::Unauthenticated => bounded.hold_unauthenticated(64),
                            Hold::Principal | Hold::PrincipalSwept | Hold::PrincipalOwnShard => {
                                ledger.hold(standing, 64)
                            }
                        }
                        .expect("room");
                        std::hint::black_box(&hold);
                        drop(hold);
                    }
                    total.fetch_add(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX), Ordering::Relaxed);
                })
            })
            .collect();
        for w in workers {
            w.join().expect("a session");
        }
        done.store(true, Ordering::Release);
    });
    // Arm identity: nothing a sample held is left, the parked results are
    // still there, and a swept sample was swept.
    assert_eq!(ledger.open(), parked_before, "{how:?}: a hold outlived its sample, or a parked result went");
    assert_eq!(bounded.held_unauthenticated(), 0, "{how:?}: an unauthenticated hold outlived its sample");
    if how == Hold::PrincipalSwept {
        assert!(sweeps.load(Ordering::Relaxed) > 0, "the swept sample was never swept");
    }
    total.load(Ordering::Relaxed) as f64 / (threads * HOLDS) as f64
}

/// `n` results held open on `ledger` by `principals` principals of their
/// own, each with its rows, which the sweep asks of every one whether its
/// session has ended: a result of each principal in turn. But `clear` names
/// shards, each with the holds that will be made on it at once, and a shard
/// it names whose share would leave its map's last leaf without room for
/// them ([`holds_before_a_split`]) takes results from a principal on a shard
/// it does not name until it has room, so that a hold measured beside the
/// parked results measures the hold and not where the hash left them
/// (ledger L-1649).
fn park_in(
    ledger: &Arc<ResultLedger>,
    n: usize,
    principals: usize,
    clear: &BTreeMap<usize, usize>,
) -> Vec<(engram_bolt::ResultHold, Arc<engram_bolt::OpenResult>)> {
    let policies: Vec<SessionPolicy> = (0..principals).map(|i| policy(&parked_subject(i))).collect();
    let shard: Vec<usize> = (0..principals).map(|i| ResultLedger::shard_of(ISSUER, &parked_subject(i))).collect();
    let mut share: Vec<usize> = (0..principals).map(|i| n / principals + usize::from(i < n % principals)).collect();
    for (&s, &holders) in clear {
        // Past a split a leaf has room for six; a shard no parked principal
        // is on holds none of their results, and has room for eleven.
        assert!(holders <= 6, "{holders} holds at once on shard {s}: no parked layout leaves a leaf room for them");
        let Some(to) = (0..principals).find(|&i| shard[i] == s) else {
            continue;
        };
        let on = |share: &[usize]| (0..principals).filter(|&i| shard[i] == s).map(|i| share[i]).sum::<usize>();
        while holds_before_a_split(on(&share)) < holders {
            let from = (0..principals)
                .find(|&i| !clear.contains_key(&shard[i]) && share[i] > 0)
                .expect("a parked principal with results on a shard no arm holds on");
            share[from] -= 1;
            share[to] += 1;
        }
    }
    let mut parked = Vec::with_capacity(n);
    for turn in 0..share.iter().copied().max().unwrap_or(0) {
        for (p, _) in policies.iter().zip(&share).filter(|(_, left)| **left > turn) {
            let hold = ledger.hold(p.standing(), PARKED_BYTES).expect("room");
            let rows = engram_bolt::OpenResult::new(engram_graph::QueryResult {
                columns: vec!["x".into()],
                rows: vec![vec![Value::Int(1)]],
            });
            hold.keep(&rows);
            parked.push((hold, rows));
        }
    }
    parked
}

/// Measurement 3's parked results leave every shard its principal arms hold
/// on room in its map's last leaf for the holds made on it at once
/// ([`holds_before_a_split`]), so that no arm's hold allocates and frees a
/// node because of where the hash put the parked results (ledger L-1649):
/// spread over their principals in turn, they left four of the eight
/// threads' shards full in this ledger, 312 results on each.
#[test]
fn the_parked_results_leave_every_measured_shard_room_for_its_holds() {
    let ledger = ResultLedger::new(0);
    let clear = measured_shards();
    let parked = park_in(&ledger, PARKED, 64, &clear);
    assert_eq!(ledger.open(), PARKED, "the ledger holds what was parked");
    let on_shard = parked_by_shard(&ledger, 64);
    assert_eq!(on_shard.values().sum::<usize>(), PARKED, "every parked result is read back on its shard");
    let short = shards_without_room(&on_shard, &clear);
    assert!(
        short.is_empty(),
        "shards a principal arm holds on whose parked results leave its last leaf no room for the holds made on it \
         at once (shard, parked, holds): {short:?}"
    );
    drop(parked);
    assert_eq!(ledger.open(), 0);
}

/// The row numbered `i` of a result sizing measures.
type RowOf = Box<dyn Fn(i64) -> Vec<Value>>;

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_ledger_costs_a_result_in_process() {
    println!("The ledger in process: hold and end, ns per result per thread, median of {ROUNDS} [range]:");
    let ledger = ResultLedger::new(0);
    let bounded = ResultLedger::new(1 << 30);
    let clear = measured_shards();
    let parked = park_in(&ledger, PARKED, 64, &clear);
    assert_eq!(ledger.open(), PARKED);
    // Arm identity: no principal arm's hold splits its shard's last leaf for
    // where the parked results lie, read back from the ledger.
    let on_shard = parked_by_shard(&ledger, 64);
    let short = shards_without_room(&on_shard, &clear);
    assert!(short.is_empty(), "the parked results leave shards no room for their holds (shard, parked, holds): {short:?}");
    let arms = [
        Hold::UnauthenticatedUnbounded,
        Hold::Unauthenticated,
        Hold::Principal,
        Hold::PrincipalSwept,
        Hold::PrincipalOwnShard,
    ];
    for threads in THREADS {
        let held_on: std::collections::BTreeSet<usize> = (0..threads)
            .map(subject)
            .chain(own_shard_subjects(threads))
            .map(|s| ResultLedger::shard_of(ISSUER, &s))
            .collect();
        let there: Vec<usize> = held_on.iter().map(|s| on_shard.get(s).copied().unwrap_or(0)).collect();
        println!(
            "  {threads:>2} thread(s): the principal arms' principals on {} of {} shards; the own-shard arm's on {threads}; \
             {}–{} results parked on each of their shards, every one's last leaf with room for its holds",
            shards_met(threads),
            ResultLedger::SHARDS,
            there.iter().min().copied().unwrap_or(0),
            there.iter().max().copied().unwrap_or(0)
        );
        for how in arms {
            let _ = holds(&ledger, &bounded, threads, how);
        }
        let mut by: Vec<Vec<f64>> = vec![Vec::new(); arms.len()];
        for r in 0..ROUNDS {
            let mut order: Vec<usize> = (0..arms.len()).collect();
            if r % 2 == 1 {
                order.reverse();
            }
            for i in order {
                by[i].push(holds(&ledger, &bounded, threads, arms[i]));
            }
        }
        for (i, how) in arms.iter().enumerate() {
            let (m, lo, hi) = median(by[i].clone());
            println!("  {threads:>2} thread(s), {:<24} {m:>8.1} ns [{lo:.1} .. {hi:.1}]", format!("{how:?}"));
        }
    }
    drop(parked);
    assert_eq!(ledger.open(), 0);

    println!(
        "The sweep itself, every open result's session asked whether it has ended, µs, median of {ROUNDS} [range] \
         (a shard's lock is held for the open results of that shard's principals: of 64, spread over the shards, \
         for its share; of one, for all of them):"
    );
    let snap = PolicySnapshot::new();
    for n in [1_000usize, 10_000, 100_000] {
        let spreads = [64usize, 1];
        let ledgers: Vec<_> = spreads
            .iter()
            .map(|&principals| {
                let ledger = ResultLedger::new(0);
                let parked = park_in(&ledger, n, principals, &BTreeMap::new());
                assert_eq!(ledger.open(), n, "the ledger holds what was parked");
                (ledger, parked)
            })
            .collect();
        let mut us: Vec<Vec<f64>> = vec![Vec::new(); spreads.len()];
        for r in 0..ROUNDS {
            let order: [usize; 2] = if r % 2 == 0 { [0, 1] } else { [1, 0] };
            for i in order {
                let t = Instant::now();
                let released = ledgers[i].0.sweep(&snap, 2_000);
                us[i].push(t.elapsed().as_secs_f64() * 1e6);
                assert_eq!(released, 0, "a standing session's results were released");
            }
        }
        for (i, principals) in spreads.iter().enumerate() {
            let (m, lo, hi) = median(us[i].clone());
            println!("  {n:>7} open results of {principals:>2} principal(s): {m:>9.1} µs [{lo:.1} .. {hi:.1}]");
        }
        drop(ledgers);
    }

    println!("Sizing a result (result_bytes), ns per result [range] and per row, median of {ROUNDS}:");
    let shared = Value::List(vec![Value::Int(1); 16].into());
    let shapes: [(&str, RowOf); 3] = [
        ("an integer", Box::new(|i| vec![Value::Int(i)])),
        (
            "an integer and a string",
            Box::new(|i| vec![Value::Int(i), Value::Str(format!("a row with some text in it {i}"))]),
        ),
        ("a list every row shares", Box::new(move |_| vec![shared.clone()])),
    ];
    for n in [1usize, 1_000, 100_000] {
        let results: Vec<engram_graph::QueryResult> = shapes
            .iter()
            .map(|(_, row)| engram_graph::QueryResult {
                columns: vec!["x".into()],
                rows: (0..n as i64).map(row).collect(),
            })
            .collect();
        // Arm identity: each result is sized at more than its rows' slots,
        // and the shared list is counted once, not once a row.
        for r in &results {
            assert!(engram_bolt::result_bytes(r) > n * std::mem::size_of::<Vec<Value>>(), "a result sized at nothing");
        }
        let list = 16 * std::mem::size_of::<Value>();
        assert!(
            n == 1 || engram_bolt::result_bytes(&results[2]) < n * list,
            "the list every row shares was counted once a row"
        );
        let iters = (1_000_000 / n).max(10);
        let mut ns: Vec<Vec<f64>> = vec![Vec::new(); shapes.len()];
        for r in 0..ROUNDS {
            let mut order: Vec<usize> = (0..shapes.len()).collect();
            if r % 2 == 1 {
                order.reverse();
            }
            for i in order {
                let t = Instant::now();
                for _ in 0..iters {
                    std::hint::black_box(engram_bolt::result_bytes(std::hint::black_box(&results[i])));
                }
                ns[i].push(t.elapsed().as_secs_f64() * 1e9 / iters as f64);
            }
        }
        for (i, (name, _)) in shapes.iter().enumerate() {
            let (m, lo, hi) = median(ns[i].clone());
            println!(
                "  {n:>7} row(s) of {name:<24} {m:>12.1} ns [{lo:.1} .. {hi:.1}], {:.2} ns a row",
                m / n as f64
            );
        }
    }
}

/// Sets its flag when it drops, by a panic too: a scope joins its threads
/// before it returns, so a failed assertion in its body, with its threads
/// still waiting on the flag, was a hang with the assertion's message held.
struct SetOnDrop<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}
