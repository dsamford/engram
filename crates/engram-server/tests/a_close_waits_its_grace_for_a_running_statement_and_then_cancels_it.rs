// Real sockets, threads and a real clock: whether a statement a close finds
// running is answered or cancelled, and when, is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A close and the statements it finds running over a socket (library
//! finding #2, remediation plan H11).
//!
//! `Host::shutdown(grace)` promises that every statement the engine was
//! given before the close is answered, and `grace` is how long it waits for
//! them. Two things broke that once a connection's reader could stop its
//! statements:
//!
//! - A socket's reader notices a stop within `stop_poll` and ends, and
//!   ending, it told the statements registry its client had gone. The
//!   statement running for the connection was cancelled at once, as a
//!   disconnect, and every statement the client had sent that had not begun
//!   began cancelled: a close answered `Terminated` to work it had been given,
//!   and rolled back writes whose clients were owed an answer.
//! - Nothing cancelled what was still running when the grace ended, so the
//!   grace bounded nothing.
//!
//! Now a reader that ends because of the close cancels nothing. The close
//! waits its grace for what it was given; then it cancels what still runs
//! and what has not begun, answered as terminated by the close — a
//! transient failure, not the client's — so the grace is a bound and the
//! close completes.
//!
//! Each case runs on ONE engine worker, so a statement queued behind the
//! running one is one the close was given and had not begun. The last three
//! run with the lane on, as every server has it, and a write on it: the
//! close waits its grace for the lane's workers too, answers what was sent
//! behind the lane's write, and cancels what they still run when it ends.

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

/// A write that reaches the engine's first checkpoint at once: a statement
/// that began cancelled fails at it.
const QUEUED: &str = "UNWIND range(1, 10) AS i CREATE (:Given {i: i}) RETURN count(*) AS n";

/// How long a cancelled statement may take to answer its failure: the
/// engine's next checkpoint and a debug build's unwinding, with room for a
/// loaded machine.
const ANSWERS_WITHIN: Duration = Duration::from_secs(3);

/// The code a statement the close cancelled is answered with.
const CLOSED: &str = "Neo.TransientError.Transaction.Terminated";

/// A database on one engine worker, served on loopback over TLS, whose
/// readers look for a stop every 25 ms: authentication off and the harness's
/// TLS, as a deployment's is configured. No lane: the write queued behind
/// the running statement waits for the one worker, which is what a close's
/// grace is tested against here; on the lane it would be answered at once.
fn served() -> (Host, SocketAddr) {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            workers: 1,
            lane_workers: 0,
            // A statement queued behind the slow one waits for the one
            // worker: no standby worker answers it (ledger L-2189 step 2).
            standby_workers: Some(0),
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

/// A connection at Ready.
fn open(addr: SocketAddr) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(60))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(HELLO, vec![map(&[("user_agent", s("close-test/1"))])])).expect("hello");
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

/// Close `host` with `grace` on a thread of its own, from now.
fn close(host: &Host, grace: Duration) -> std::thread::JoinHandle<engram_server::host::ShutdownReport> {
    let host = host.clone();
    std::thread::spawn(move || host.shutdown(grace))
}

/// A statement running when the close begins, and another queued behind it
/// on the one worker, are both answered — not cancelled as disconnects —
/// when they end within the grace, and the close completes.
#[test]
fn what_the_close_was_given_is_answered_when_it_ends_within_the_grace() {
    let (host, addr) = served();
    let mut running = open(addr);
    let mut queued = open(addr);
    // A statement that runs long enough for the close to find it running,
    // the queued one sent and taken in before it: its size is found on this
    // machine, in this build ([`sized::quadratic_size`]).
    let (n, ran) = sized::quadratic_size(Duration::from_millis(1500), 500, 64_000, |n| {
        let started = Instant::now();
        send_run(&mut running, &bounded(n));
        assert_eq!(answer(&mut running, "the statement alone"), Ok(0));
        started.elapsed()
    });

    send_run(&mut running, &bounded(n));
    std::thread::sleep(Duration::from_millis(300));
    // Given to the engine before the close, behind the running statement:
    // the close waits long enough for the server's reader to take the bytes
    // in and queue them on a loaded machine. A reader that sees the stop
    // reads nothing more, so a close a few milliseconds after the send could
    // find them unread, never given (one run in 32 at four copies at once).
    send_run(&mut queued, QUEUED);
    std::thread::sleep(Duration::from_millis(300));
    let closing = close(&host, Duration::from_secs(30) + ran * 10);

    assert_eq!(
        answer(&mut running, "the running statement"),
        Ok(0),
        "the statement the close found running was not answered: its reader's end at the stop cancelled it"
    );
    assert_eq!(
        answer(&mut queued, "the queued statement"),
        Ok(10),
        "the statement queued behind it was not run: its reader's end at the stop made it begin cancelled"
    );
    let report = closing.join().expect("the close returns");
    assert!(report.complete(), "{report:?}");
}

/// A statement still running when the grace ends is cancelled then, and one
/// queued behind it begins cancelled: both are answered as terminated by
/// the close, after the grace and not before it, and the close
/// completes rather than leaving the worker running.
#[test]
fn what_still_runs_when_the_grace_ends_is_cancelled_then_and_the_close_completes() {
    let (host, addr) = served();
    let mut running = open(addr);
    let mut queued = open(addr);
    send_run(&mut running, SLOW);
    std::thread::sleep(Duration::from_millis(300));
    send_run(&mut queued, QUEUED);
    std::thread::sleep(Duration::from_millis(50));

    let grace = Duration::from_secs(1);
    let began = Instant::now();
    let closing = close(&host, grace);
    let stopped = answer(&mut running, "the running statement");
    let took = began.elapsed();
    assert_eq!(stopped, Err(CLOSED.to_string()), "the statement still running at the grace's end");
    assert!(
        took >= grace,
        "it was cancelled {took:?} into a close whose grace is {grace:?}: the close did not wait for it"
    );
    assert!(took < grace + ANSWERS_WITHIN, "it ran on {took:?} into a close whose grace is {grace:?}");
    assert_eq!(
        answer(&mut queued, "the queued statement"),
        Err(CLOSED.to_string()),
        "a statement that had not begun when the grace ended"
    );
    let report = closing.join().expect("the close returns");
    assert!(report.complete(), "the cancelled statement's worker was joined: {report:?}");
}

/// A database as [`served`]'s, on one engine worker, with the lane as it is
/// by default (`ServerConfig::lane_workers`): a write made ready while the
/// engine worker is held runs on the lane. No standby worker, as [`served`]
/// has none: a statement made ready while a turn has run long would otherwise
/// go to one, and these cases are the lane's
/// (`a_close_cancels_what_a_standby_worker_still_runs_when_its_grace_ends`
/// holds the standby workers', ledger L-2355).
fn served_with_the_lane() -> (Host, SocketAddr) {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            workers: 1,
            standby_workers: Some(0),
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

/// A write of a product of two lists of `n` none of which passes its
/// filter: `n²` rows, then a CREATE that none reaches. Its CREATE makes it a
/// write, which the lane may answer.
fn bounded_write(n: u32) -> String {
    format!(
        "UNWIND range(1, {n}) AS a UNWIND range(1, {n}) AS b WITH a, b WHERE a + b < 0 CREATE (:Never) \
         RETURN count(*) AS n"
    )
}

/// A write that runs for longer than any test waits, as [`SLOW`] reads.
const SLOW_WRITE: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                          WITH a, b, c WHERE a + b + c < 0 CREATE (:Never) RETURN count(*) AS n";

/// A WRITE RUNNING ON THE LANE WHEN THE CLOSE BEGINS IS ANSWERED WITHIN THE
/// GRACE (batch 3p, B's review). With the lane on, as every server has it,
/// a write made ready while the one engine worker is held runs on the lane;
/// the close waits its grace for the lane's workers as for the engine's.
/// Here the engine worker is held by a read that never ends, and a write of
/// some hundreds of milliseconds runs on the lane as the close begins: the
/// write is answered, not cancelled, well within the grace, and the read is
/// cancelled at the grace's end.
#[test]
fn a_write_running_on_the_lane_when_the_close_begins_is_answered_within_the_grace() {
    let (host, addr) = served_with_the_lane();
    let mut reading = open(addr);
    let mut writing = open(addr);
    let (n, ran) = sized::quadratic_size(Duration::from_millis(400), 500, 64_000, |n| {
        let started = Instant::now();
        send_run(&mut writing, &bounded_write(n));
        assert_eq!(answer(&mut writing, "the write alone"), Ok(0));
        started.elapsed()
    });
    send_run(&mut reading, SLOW);
    std::thread::sleep(Duration::from_millis(300));
    // Made ready with the engine worker held: on the lane.
    send_run(&mut writing, &bounded_write(n));
    std::thread::sleep((ran / 4).max(Duration::from_millis(50)));
    let grace = Duration::from_secs(3) + ran * 4;
    let began = Instant::now();
    let closing = close(&host, grace);
    assert_eq!(
        answer(&mut writing, "the write on the lane"),
        Ok(0),
        "the write the close found running on the lane was not answered"
    );
    assert!(began.elapsed() < grace, "the write on the lane was answered {:?} into the close", began.elapsed());
    assert_eq!(answer(&mut reading, "the read on the engine worker"), Err(CLOSED.to_string()));
    let report = closing.join().expect("the close returns");
    assert!(report.complete(), "{report:?}");
}

/// A WRITE STILL RUNNING ON THE LANE WHEN THE GRACE ENDS IS CANCELLED THEN
/// (batch 3p, B's review), and the close completes. The engine worker is
/// free by then; only the lane runs. A close that waited for the engine
/// workers alone found nothing running when the grace ended, cancelled
/// nothing, and left the lane's write running past its own end.
#[test]
fn a_write_still_running_on_the_lane_when_the_grace_ends_is_cancelled_then_and_the_close_completes() {
    let (host, addr) = served_with_the_lane();
    let mut reading = open(addr);
    let mut writing = open(addr);
    // A read that holds the engine worker for about 1.5 s: the write made
    // ready meanwhile goes to the lane, and the read has ended, the engine
    // worker free, before the close begins.
    let (n, _) = sized::quadratic_size(Duration::from_millis(1500), 500, 64_000, |n| {
        let started = Instant::now();
        send_run(&mut reading, &bounded(n));
        assert_eq!(answer(&mut reading, "the read alone"), Ok(0));
        started.elapsed()
    });
    send_run(&mut reading, &bounded(n));
    std::thread::sleep(Duration::from_millis(100));
    send_run(&mut writing, SLOW_WRITE);
    assert_eq!(answer(&mut reading, "the read on the engine worker"), Ok(0), "the premise: the read ends");

    let grace = Duration::from_secs(1);
    let began = Instant::now();
    let closing = close(&host, grace);
    let stopped = answer(&mut writing, "the write on the lane");
    let took = began.elapsed();
    assert_eq!(stopped, Err(CLOSED.to_string()), "the write still running on the lane at the grace's end");
    assert!(took >= grace, "it was cancelled {took:?} into a close whose grace is {grace:?}");
    assert!(took < grace + ANSWERS_WITHIN, "it ran on {took:?} into a close whose grace is {grace:?}");
    let report = closing.join().expect("the close returns");
    assert!(report.complete(), "the lane's worker was not joined: {report:?}");
}

/// A READ SENT BEHIND A WRITE ON THE LANE IS ANSWERED WHEN A CLOSE BEGINS
/// WHILE THE WRITE RUNS (batch 3p, B's re-review). On a stop an engine
/// worker ends once nothing it may take waits, and the last to end closes
/// the workers' queue, even while a lane turn still runs: when that turn
/// ended with a read queued behind it, the read was put in a queue that was
/// closed, and the connection closed with it unanswered, though a close
/// answers every statement it was given. Here the engine worker is held by
/// a read of about 600 ms, so a write of about 2 s made ready meanwhile
/// runs on the lane; a read is sent behind it on the same connection; the
/// engine worker's read ends, and the close begins with only the lane's
/// write running. Both the write and the read behind it are answered.
#[test]
fn a_read_sent_behind_a_write_on_the_lane_is_answered_when_a_close_begins_while_the_write_runs() {
    let (host, addr) = served_with_the_lane();
    let mut reading = open(addr);
    let mut writing = open(addr);
    let (r, _) = sized::quadratic_size(Duration::from_millis(600), 500, 64_000, |n| {
        let started = Instant::now();
        send_run(&mut reading, &bounded(n));
        assert_eq!(answer(&mut reading, "the read alone"), Ok(0));
        started.elapsed()
    });
    let (w, ran) = sized::quadratic_size(Duration::from_millis(2000), 500, 64_000, |n| {
        let started = Instant::now();
        send_run(&mut writing, &bounded_write(n));
        assert_eq!(answer(&mut writing, "the write alone"), Ok(0));
        started.elapsed()
    });
    send_run(&mut reading, &bounded(r));
    std::thread::sleep(Duration::from_millis(100));
    // Made ready with the engine worker held: on the lane.
    send_run(&mut writing, &bounded_write(w));
    std::thread::sleep(Duration::from_millis(100));
    // Queued behind the write on its connection while the write runs.
    send_run(&mut writing, "MATCH (n:Never) RETURN count(n) AS n");
    assert_eq!(answer(&mut reading, "the read on the engine worker"), Ok(0), "the premise: the read ends");

    let grace = Duration::from_secs(30) + ran * 4;
    let closing = close(&host, grace);
    assert_eq!(
        answer(&mut writing, "the write on the lane"),
        Ok(0),
        "the write the close found running on the lane was not answered"
    );
    assert_eq!(
        answer(&mut writing, "the read sent behind the write"),
        Ok(0),
        "the read sent behind the write on the lane was not answered"
    );
    let report = closing.join().expect("the close returns");
    assert!(report.complete(), "{report:?}");
}
