#![allow(clippy::disallowed_methods)]
//! What more than one engine worker costs a short query (remediation plan
//! §4, RP9: single-client latency no more than 2% worse; throughput under
//! eight or more clients reported). One binary, two servers in the process,
//! arms interleaved — their order alternating by round — and medians of
//! seven with ranges, each sample the p50 of `QUERIES_PER_SAMPLE` round trips
//! of `RETURN 1` on one logged-on connection:
//!
//! - **one**: `workers: 1` — every session behind every statement;
//! - **many**: `workers` at its default, one per CPU available (at least
//!   two) — whichever worker is idle takes the session's turn, the last to go
//!   idle first.
//!
//! Both arms run the same dispatch code: what is measured is what serving
//! one client from a pool of workers costs over serving it from one.
//!
//! Arm identity is checked both ways, once per arm before the samples, by
//! what a second worker is for: with a neighbour's statement that does not
//! end holding a worker, the client's `RETURN 1` is answered on another in
//! the `many` arm, and not until the neighbour goes in the `one` arm. And on
//! every sample of the `one` arm the server's counter of turns taken while
//! another worker stood idle (`counters::TURNS_TAKEN_WITH_A_WORKER_IDLE`)
//! does not move, as there is no other worker. That counter no longer tells
//! the `many` arm by itself: a lone client's turns go to the worker that
//! served it last, parked or spinning, past the queue it counts.
//!
//! Then the throughput of `RETURN 1` with 8 and with 16 clients at once, each
//! on its own connection, per arm, reported and not budgeted.
//!
//! Both servers serve TLS, as production does, and every connection reaches
//! them through the shared harness.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.
//! On a pod, the same comparison is `--workers 1` against the default.

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::counters::TURNS_TAKEN_WITH_A_WORKER_IDLE;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const ROUNDS: usize = 7;
const QUERIES_PER_SAMPLE: usize = 2_000;
const WARMUP: usize = 500;
const THROUGHPUT_FOR: Duration = Duration::from_secs(2);

/// A directory for the local account's verifier, removed on drop.
struct Secrets(PathBuf);

impl Drop for Secrets {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A server of `workers` engine workers with one local reader of realm 1,
/// `alice`, whose statement rate is not limited: a sample is thousands of
/// statements a second from one identity, and what is measured is the way
/// to a worker, not the limiter. It serves the harness's TLS.
fn serve(workers: usize, secrets: &Secrets) -> SocketAddr {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let verifier = secrets.0.join(format!("alice-{workers}.phc"));
    std::fs::write(&verifier, format!("{phc}\n")).expect("write");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nunauthenticated_per_source = 64\nbootstrap_minutes = 0\n\n\
         [limits]\nstatements_per_second = 0\n\n\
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
        workers,
        security: Some(Arc::new(sec)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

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

/// The next message's tag.
fn read_tag(sock: &mut Stream) -> u8 {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("a reply");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return tag;
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("a chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// A connection logged on as `alice`.
fn session(addr: SocketAddr) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_nodelay(true).expect("nodelay");
    sock.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_tag(&mut sock), 0x70, "HELLO");
    let logon = msg(
        0x6A,
        vec![map(&[
            ("scheme", Value::Str("basic".into())),
            ("principal", Value::Str("alice".into())),
            ("credentials", Value::Str("pw".into())),
        ])],
    );
    sock.write_all(&logon).expect("logon");
    assert_eq!(read_tag(&mut sock), 0x70, "LOGON");
    sock
}

/// `query`, RUN and PULL in one write, as a driver sends an autocommit
/// statement.
fn run_pull(query: &str) -> Vec<u8> {
    let mut bytes = msg(0x10, vec![Pack::Value(Value::Str(query.into())), map(&[]), map(&[])]);
    bytes.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

/// `RETURN 1`, as [`run_pull`] sends it.
fn return_1() -> Vec<u8> {
    run_pull("RETURN 1 AS n")
}

/// A statement that streams for longer than any sample: 2.7 × 10¹⁰ rows of
/// a product of three lists, none of which satisfies its filter, so it holds
/// its worker until its client goes away.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

/// Arm identity, by behaviour: whether `sock`'s `RETURN 1` is answered while
/// a neighbour's statement that does not end holds a worker — on another
/// worker, which only an arm of more than one has. The neighbour then goes,
/// its statement with it, and the round trip is read to its end either way.
fn answered_beside_a_neighbour(addr: SocketAddr, sock: &mut Stream) -> bool {
    let mut neighbour = session(addr);
    neighbour.write_all(&run_pull(SLOW)).expect("the neighbour's statement");
    std::thread::sleep(Duration::from_millis(300));
    sock.write_all(&return_1()).expect("run");
    // What came is kept for the reads below.
    let answered = sock.answered_within(Duration::from_millis(500)).is_ok_and(|a| a);
    drop(neighbour);
    assert_eq!(read_tag(sock), 0x70, "RUN");
    assert_eq!(read_tag(sock), 0x71, "RECORD");
    assert_eq!(read_tag(sock), 0x70, "PULL");
    answered
}

/// One round trip: the RUN's SUCCESS, the RECORD, the PULL's SUCCESS.
fn round_trip(sock: &mut Stream, query: &[u8]) {
    sock.write_all(query).expect("run");
    assert_eq!(read_tag(sock), 0x70, "RUN");
    assert_eq!(read_tag(sock), 0x71, "RECORD");
    assert_eq!(read_tag(sock), 0x70, "PULL");
}

/// The p50 of a sample of `n` round trips, in microseconds, and how far the
/// spare-worker counter moved while it ran.
fn sample(sock: &mut Stream, query: &[u8], n: usize) -> (f64, u64) {
    let before = TURNS_TAKEN_WITH_A_WORKER_IDLE.load(Ordering::Relaxed);
    let mut us: Vec<f64> = (0..n)
        .map(|_| {
            let t = Instant::now();
            round_trip(sock, query);
            t.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    let moved = TURNS_TAKEN_WITH_A_WORKER_IDLE.load(Ordering::Relaxed) - before;
    us.sort_by(|a, b| a.total_cmp(b));
    (us[us.len() / 2], moved)
}

/// Round trips a second, `clients` connections at once for `THROUGHPUT_FOR`.
fn throughput(addr: SocketAddr, clients: usize) -> f64 {
    let mut socks: Vec<Stream> = (0..clients).map(|_| session(addr)).collect();
    let query = return_1();
    let started = Instant::now();
    let done: usize = std::thread::scope(|s| {
        let handles: Vec<_> = socks
            .iter_mut()
            .map(|sock| {
                let query = &query;
                s.spawn(move || {
                    let mut n = 0usize;
                    while started.elapsed() < THROUGHPUT_FOR {
                        round_trip(sock, query);
                        n += 1;
                    }
                    n
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().expect("a client")).sum()
    });
    done as f64 / started.elapsed().as_secs_f64()
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_more_than_one_worker_costs_a_short_query() {
    let secrets = Secrets(std::env::temp_dir().join(format!("engram-rp9-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&secrets.0);
    std::fs::create_dir_all(&secrets.0).expect("dir");
    let many = ServerConfig::default().workers.max(2);
    let arms = [("one", 1usize, serve(1, &secrets)), ("many", many, serve(many, &secrets))];
    let query = return_1();
    let mut socks: Vec<Stream> = arms.iter().map(|(_, _, addr)| session(*addr)).collect();
    for sock in &mut socks {
        let _ = sample(sock, &query, WARMUP);
    }
    // Arm identity, both ways: a second worker answers beside a neighbour's
    // statement, and one worker does not.
    for (arm, (name, workers, addr)) in arms.iter().enumerate() {
        assert_eq!(
            answered_beside_a_neighbour(*addr, &mut socks[arm]),
            *workers > 1,
            "arm {name} ({workers} worker(s)): a RETURN 1 beside a neighbour's statement"
        );
    }
    let mut p50s = [Vec::new(), Vec::new()];
    for round in 0..ROUNDS {
        let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for arm in order {
            let (name, _, _) = arms[arm];
            let (p50, moved) = sample(&mut socks[arm], &query, QUERIES_PER_SAMPLE);
            // No turn of a `one` sample found another worker idle: there
            // is none.
            if arm == 0 {
                assert_eq!(moved, 0, "round {round}, arm {name}: {moved} turns found a worker idle");
            }
            p50s[arm].push(p50);
        }
    }
    let (one, one_lo, one_hi) = median(p50s[0].clone());
    let (pool, pool_lo, pool_hi) = median(p50s[1].clone());
    let ratios: Vec<f64> = p50s[1].iter().zip(&p50s[0]).map(|(m, o)| (m / o - 1.0) * 100.0).collect();
    let (ratio, ratio_lo, ratio_hi) = median(ratios);
    println!("RP9 — RETURN 1 p50 over {QUERIES_PER_SAMPLE} round trips a sample, one client, median of {ROUNDS} [range]:");
    println!("  one  (workers 1):  {one:>8.1} us [{one_lo:.1} .. {one_hi:.1}]");
    println!("  many (workers {many}):  {pool:>8.1} us [{pool_lo:.1} .. {pool_hi:.1}]");
    println!("  many / one - 1, per round: {ratio:>+6.2}% [{ratio_lo:+.2} .. {ratio_hi:+.2}]  (budget +2%)");
    for clients in [8usize, 16] {
        let mut per_arm = [Vec::new(), Vec::new()];
        for round in 0..3 {
            let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
            for arm in order {
                per_arm[arm].push(throughput(arms[arm].2, clients));
            }
        }
        let (o, o_lo, o_hi) = median(per_arm[0].clone());
        let (m, m_lo, m_hi) = median(per_arm[1].clone());
        println!(
            "  {clients:>2} clients, RETURN 1 a second, median of 3: one {o:>9.0} [{o_lo:.0} .. {o_hi:.0}], \
             many {m:>9.0} [{m_lo:.0} .. {m_hi:.0}]"
        );
    }
}
