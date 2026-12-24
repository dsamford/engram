// Real sockets, threads and a real clock: which worker a statement runs on, and whether a close cancels it there, is
// the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A close cancels what a standby worker still runs when its grace ends (ledger L-2355).
//!
//! `Host::shutdown(grace)` waits its grace for the workers, then cancels what they still run and joins them. A
//! standby worker (ledger L-2189 step 2) takes turns from the engine workers' queue while a long turn holds every
//! engine worker, and the close waited for the engine workers and the lane's alone: once those had ended it found
//! nothing running and cancelled nothing, and a statement on a standby worker ran on past the close, its client
//! unanswered and the close's report naming the worker as still running. Gate 454 met it as a minute's silence in
//! `a_write_running_on_the_lane_when_the_close_begins_is_answered_within_the_grace`, whose slow read was given to the
//! standby worker while the engine worker's turn still held the write that sized it.
//!
//! One engine worker and one standby worker, no lane: a read holds the engine worker for about 1.5 s, a slow read
//! made ready meanwhile is taken by the standby worker, the first read ends, and the close begins with only the
//! standby worker running. Its own test binary, since the standby counters it reads are the process's.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

/// The size of a statement that runs as long as a test needs it to.
#[path = "support/sized.rs"]
mod sized;

/// A statement that runs for longer than any test waits: 2.7 × 10¹⁰ rows of
/// a product of three lists, none of which satisfies its filter.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

/// How long a cancelled statement may take to answer its failure: the
/// engine's next checkpoint and a debug build's unwinding, with room for a
/// loaded machine.
const ANSWERS_WITHIN: Duration = Duration::from_secs(3);

/// The code a statement the close cancelled is answered with.
const CLOSED: &str = "Neo.TransientError.Transaction.Terminated";

/// A database on one engine worker and one standby worker, no lane, served on
/// loopback over the harness's TLS with authentication off, its readers
/// looking for a stop every 25 ms: a statement made ready while the engine
/// worker's turn has run 3 ms calls the standby worker.
fn served() -> (Host, SocketAddr) {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            workers: 1,
            lane_workers: 0,
            standby_workers: Some(1),
            standby_after_us: 3_000,
            security: Some(Arc::new(sec)),
            read_timeout: None,
            ..ServerConfig::default()
        },
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the host boots");
    let served = host.serve(TcpListener::bind("127.0.0.1:0").expect("bind")).expect("serve");
    assert!(served.tls(), "the listener serves TLS");
    (host, served.local_addr())
}

/// The counter or gauge `prefix` names, from the metrics as they read now.
fn metric(prefix: &str) -> u64 {
    engram_server::metrics::render(None)
        .lines()
        .find(|l| l.starts_with(prefix))
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("no metric {prefix}"))
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const HELLO: u8 = 0x01;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const IGNORED: u8 = 0x7E;
const FAILURE: u8 = 0x7F;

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
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// The next message, or `None` when nothing came before the socket's read
/// timeout, or the connection closed.
fn read_one(sock: &mut Stream) -> Option<(u8, Vec<Value>)> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).ok()?;
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return Some((tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect()));
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

fn expect(sock: &mut Stream, tag: u8, what: &str) -> Vec<Value> {
    match read_one(sock) {
        Some((t, f)) if t == tag => f,
        Some((t, f)) => panic!("{what}: expected 0x{tag:02X}, got 0x{t:02X} {f:?}"),
        None => panic!("{what}: no answer"),
    }
}

fn code_of(fields: &[Value]) -> String {
    match fields.first() {
        Some(Value::Map(m)) => match m.get("code") {
            Some(Value::Str(c)) => c.clone(),
            other => panic!("no failure code: {other:?}"),
        },
        other => panic!("not a failure: {other:?}"),
    }
}

/// A connection at Ready, its reads bounded by `within`.
fn open(addr: SocketAddr, within: Duration) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(within)).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(HELLO, vec![map(&[("user_agent", s("close-standby-test/1"))])])).expect("hello");
    expect(&mut sock, SUCCESS, "HELLO");
    sock.write_all(&msg(LOGON, vec![map(&[("scheme", s("none"))])])).expect("logon");
    expect(&mut sock, SUCCESS, "LOGON");
    sock
}

/// RUN `query` and PULL everything.
fn send_run(sock: &mut Stream, query: &str) {
    let mut bytes = msg(RUN, vec![Pack::Value(s(query)), map(&[]), map(&[])]);
    bytes.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&bytes).expect("run");
}

/// The one integer a statement sent by [`send_run`] answered, or its failure
/// code — its PULL ignored.
fn answer(sock: &mut Stream, what: &str) -> Result<i64, String> {
    match read_one(sock) {
        Some((SUCCESS, _)) => {}
        Some((FAILURE, f)) => {
            expect(sock, IGNORED, "the failed statement's PULL");
            return Err(code_of(&f));
        }
        other => panic!("{what}: {other:?}"),
    }
    let row = expect(sock, RECORD, what);
    expect(sock, SUCCESS, what);
    match row.first() {
        Some(Value::List(l)) => match l.first() {
            Some(Value::Int(n)) => Ok(*n),
            other => panic!("{what}: a row of {other:?}"),
        },
        other => panic!("{what}: a record of {other:?}"),
    }
}

/// A product of two lists of `n` none of which passes its filter: `n²` rows.
fn bounded(n: u32) -> String {
    format!("UNWIND range(1, {n}) AS a UNWIND range(1, {n}) AS b WITH a, b WHERE a + b < 0 RETURN count(*) AS n")
}

/// A STATEMENT A STANDBY WORKER STILL RUNS WHEN THE GRACE ENDS IS CANCELLED
/// THEN, answered as terminated by the close, and the close completes with
/// the standby worker joined.
#[test]
fn a_statement_on_a_standby_worker_when_the_grace_ends_is_cancelled_then_and_the_close_completes() {
    let (host, addr) = served();
    let mut holding = open(addr, Duration::from_secs(60));
    // Bounded well past the grace and the answer's allowance: an unanswered
    // statement fails the test here rather than holding it a minute.
    let mut standing = open(addr, Duration::from_secs(20));
    let (n, _) = sized::quadratic_size(Duration::from_millis(1500), 500, 64_000, |n| {
        let started = Instant::now();
        send_run(&mut holding, &bounded(n));
        assert_eq!(answer(&mut holding, "the holding read alone"), Ok(0));
        started.elapsed()
    });
    let calls = metric("engram_server_standby_calls_total");
    let turns = metric("engram_server_turns_served_by_a_standby_total");
    send_run(&mut holding, &bounded(n));
    std::thread::sleep(Duration::from_millis(300));
    // Made ready while the engine worker's turn has run 300 ms: the standby
    // worker is called for it, and takes it.
    send_run(&mut standing, SLOW);
    assert_eq!(answer(&mut holding, "the holding read"), Ok(0), "the premise: the holding read ends");
    assert!(metric("engram_server_standby_calls_total") > calls, "the premise: no standby worker was called");
    assert!(metric("engram_server_turns_served_by_a_standby_total") > turns, "the premise: no turn was served by one");
    assert_eq!(
        metric("engram_server_standby_workers_on_duty"),
        1,
        "the premise: the standby worker runs the slow read, the engine worker free"
    );

    let grace = Duration::from_secs(1);
    let began = Instant::now();
    let closing = {
        let host = host.clone();
        std::thread::spawn(move || host.shutdown(grace))
    };
    let stopped = answer(&mut standing, "the slow read on the standby worker (the close never cancelled it)");
    let took = began.elapsed();
    assert_eq!(stopped, Err(CLOSED.to_string()), "the statement the standby worker still ran at the grace's end");
    assert!(took >= grace, "it was cancelled {took:?} into a close whose grace is {grace:?}: the close did not wait for it");
    assert!(took < grace + ANSWERS_WITHIN, "it ran on {took:?} into a close whose grace is {grace:?}");
    let report = closing.join().expect("the close returns");
    assert!(report.complete(), "the standby worker was not joined: {report:?}");
}
