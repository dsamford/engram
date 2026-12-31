// Real sockets, threads and a real clock: whether a writer and a new
// connection wait behind running reads is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! Writes and new connections do not starve behind reads (batch 3p, B).
//!
//! A statement holds the engine worker that runs it until it ends, and a
//! connection's every message — its handshake and HELLO included — waited in
//! the one queue the workers take turns from. Under a loaded server
//! all five workers were held by shadow reads running 19 to 64 s: a new
//! connection's HELLO waited past the platform's five-second acquisition
//! timeout, and the dual-write follower's one serial session got a turn per
//! round behind about thirty read sessions, until its backlog overflowed and
//! 78,121 writes were dropped.
//!
//! Now messages that run no read — a connection's handshake, HELLO and
//! LOGON, a transaction's bounds, and a write with its PULL — are answered on
//! the server's lane when no worker is free. Here two reads that never end
//! hold both of a server's workers, and a write, a run of writes, and a new
//! connection's handshake and HELLO are each answered within a bound; a read
//! sent beside them still waits for a worker, as before. So are a burst of
//! new connections past the lane's two workers and a second writer behind
//! the first, which a lane worker takes from the workers' queue as it frees;
//! a write of a tenant whose reads hold its share of the workers while
//! another worker idles for the other tenant; and a new connection beside a
//! large transaction's `COMMIT`, which is a write and never takes the lane
//! worker kept for session setup.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

/// The size of a statement that runs as long as a test needs it to.
#[path = "support/sized.rs"]
mod sized;

/// A read that streams for longer than any test waits: 2.7 × 10¹⁰ rows of a
/// product of three lists, none of which satisfies its filter, so it holds
/// its worker and answers nothing until its client goes away.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

/// How long a write, or a new connection's HELLO, may take while the reads
/// hold every worker. A debug build on a loaded machine answers in
/// milliseconds; one that waits for a worker is never answered.
const BOUND: Duration = Duration::from_secs(3);

/// How long any reply may take before the test calls it a stall.
const PATIENCE: Duration = Duration::from_secs(10);

/// A server configured as production is (TLS, no development profile), with
/// `workers` engine workers and the lane as it is by default.
fn serve(workers: usize) -> SocketAddr {
    serve_with(&pki().unauthenticated_config(), workers)
}

/// [`serve`], serving two tenants' realms: realm 1, the default
/// coordinate's, where every session here acts, and realm 2, declared in the
/// file. So each realm runs on its share of the engine workers.
fn serve_two_realms(workers: usize) -> SocketAddr {
    serve_with(
        &format!("{}\n[[namespace]]\nrealm = 2\nnamespace = 1\n", pki().unauthenticated_config()),
        workers,
    )
}

/// A server configured by `text`, with `workers` engine workers and the
/// lane as it is by default.
fn serve_with(text: &str, workers: usize) -> SocketAddr {
    let sec = SecurityConfig::parse(text).expect("the test configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        workers,
        // Reads holding every engine worker is the premise: no standby worker
        // takes the next read (ledger L-2189 step 2), so what the lane
        // answers is all that is answered.
        standby_workers: Some(0),
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(60)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const HELLO: u8 = 0x01;
const RUN: u8 = 0x10;
const BEGIN: u8 = 0x11;
const COMMIT: u8 = 0x12;
const ROLLBACK: u8 = 0x13;
const PULL: u8 = 0x3F;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;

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

/// The next message, or `None` when nothing came within the socket's read
/// timeout.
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
        None => panic!("{what}: no answer within the socket's timeout — it waited for a worker the reads hold"),
    }
}

/// A connection the server has answered the handshake of, waiting `patience`
/// for each answer.
fn handshaken(addr: SocketAddr, patience: Duration) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(patience)).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v)
        .expect("the version: no answer to the handshake — it waited for a worker the reads hold");
    sock
}

/// A connection past HELLO and LOGON.
fn open(addr: SocketAddr, patience: Duration) -> Stream {
    let mut sock = handshaken(addr, patience);
    sock.write_all(&msg(HELLO, vec![map(&[("user_agent", s("lane-test/1"))])])).expect("hello");
    expect(&mut sock, SUCCESS, "HELLO");
    sock.write_all(&msg(LOGON, vec![map(&[("scheme", s("none"))])])).expect("logon");
    expect(&mut sock, SUCCESS, "LOGON");
    sock
}

/// RUN `query` with `params`, and PULL everything.
fn run(query: &str, params: &[(&str, Value)]) -> Vec<u8> {
    let mut bytes = msg(RUN, vec![Pack::Value(s(query)), map(params), map(&[])]);
    bytes.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

/// The rows of a statement that answers.
fn rows(sock: &mut Stream, what: &str) -> Vec<Vec<Value>> {
    expect(sock, SUCCESS, what);
    let mut rows = Vec::new();
    loop {
        match read_one(sock) {
            Some((RECORD, f)) => rows.push(match f.into_iter().next() {
                Some(Value::List(l)) => l.to_vec(),
                other => panic!("a record of {other:?}"),
            }),
            Some((SUCCESS, _)) => return rows,
            other => panic!("{what}: {other:?}"),
        }
    }
}

/// Whether nothing has come back on `sock`, and its connection is still
/// open: its statement is still running, or still waiting for a worker.
fn unanswered(sock: &mut Stream) -> bool {
    matches!(sock.answered_within(Duration::from_millis(50)), Ok(false))
}

/// TWO READS THAT NEVER END HOLD BOTH WORKERS; A WRITE, TWENTY WRITES IN A
/// ROW AND A NEW CONNECTION'S HANDSHAKE AND HELLO ARE EACH ANSWERED WITHIN
/// THE BOUND, AND A READ BESIDE THEM WAITS. The writer and the reader
/// connections are opened before the reads begin; the new connection after.
#[test]
fn a_write_and_a_new_connections_hello_are_answered_while_reads_hold_every_worker() {
    let addr = serve(2);
    let mut writer = open(addr, PATIENCE);
    let mut reader = open(addr, PATIENCE);
    let mut slow: Vec<Stream> = (0..2).map(|_| open(addr, PATIENCE)).collect();
    for sock in slow.iter_mut() {
        sock.write_all(&run(SLOW, &[])).expect("the slow read");
    }
    std::thread::sleep(Duration::from_millis(500));
    for (i, sock) in slow.iter_mut().enumerate() {
        assert!(unanswered(sock), "the premise: slow read {i} holds its worker");
    }

    // A read sent now waits for a worker, as it always did: the control,
    // so the answers below are not a worker the slow reads left free.
    reader.write_all(&run("MATCH (n) RETURN count(n) AS n", &[])).expect("a read");
    std::thread::sleep(Duration::from_millis(300));
    assert!(unanswered(&mut reader), "the control: a read was answered while the slow reads held every worker");

    // A write, and a run of them, each within the bound.
    writer.set_read_timeout(Some(BOUND)).expect("timeout");
    for i in 0..20i64 {
        let began = Instant::now();
        writer.write_all(&run("CREATE (:W {i: $i})", &[("i", Value::Int(i))])).expect("a write");
        rows(&mut writer, "a write while reads hold every worker");
        assert!(began.elapsed() < BOUND, "write {i} took {:?} while reads held every worker", began.elapsed());
    }

    // A new connection: its handshake and HELLO, within the bound.
    let began = Instant::now();
    let mut fresh = handshaken(addr, BOUND);
    fresh.write_all(&msg(HELLO, vec![map(&[("user_agent", s("lane-test/1"))])])).expect("hello");
    expect(&mut fresh, SUCCESS, "a new connection's HELLO while reads hold every worker");
    fresh.write_all(&msg(LOGON, vec![map(&[("scheme", s("none"))])])).expect("logon");
    expect(&mut fresh, SUCCESS, "its LOGON");
    assert!(began.elapsed() < BOUND, "a new connection's handshake, HELLO and LOGON took {:?}", began.elapsed());

    // Every slow read is still running: nothing was stopped to make room.
    for (i, sock) in slow.iter_mut().enumerate() {
        assert!(unanswered(sock), "slow read {i} was answered: it did not hold its worker throughout");
    }
    assert!(unanswered(&mut reader), "the read beside the writes was answered on the lane");
    drop(slow);
    // Freed, the workers answer the read that waited, and see the writes.
    reader.set_read_timeout(Some(PATIENCE)).expect("timeout");
    assert_eq!(rows(&mut reader, "the read that waited"), vec![vec![Value::Int(20)]]);
}

/// WHAT A NEW CONNECTION SENDS NEXT IS ANSWERED TOO: its first write, once its
/// `LOGON` is, while reads hold every worker. A read it sends behind its
/// `LOGON` in one go still waits for a worker.
#[test]
fn a_new_connections_first_write_is_answered_while_reads_hold_every_worker() {
    let addr = serve(2);
    let mut slow = holding_every_worker(addr, 2);
    let mut fresh = open(addr, BOUND);
    fresh.write_all(&run("CREATE (:First) RETURN 1 AS one", &[])).expect("a write");
    assert_eq!(rows(&mut fresh, "a new connection's first write"), vec![vec![Value::Int(1)]]);

    let mut reads = handshaken(addr, BOUND);
    reads.write_all(&msg(HELLO, vec![map(&[("user_agent", s("lane-test/1"))])])).expect("hello");
    expect(&mut reads, SUCCESS, "HELLO");
    let mut together = msg(LOGON, vec![map(&[("scheme", s("none"))])]);
    together.extend(run("MATCH (n:First) RETURN count(n) AS n", &[]));
    reads.write_all(&together).expect("a LOGON and a read");
    std::thread::sleep(Duration::from_millis(500));
    assert!(unanswered(&mut reads), "a read sent behind a LOGON was answered on the lane");
    for (i, sock) in slow.iter_mut().enumerate() {
        assert!(unanswered(sock), "slow read {i} was answered: it did not hold its worker throughout");
    }
    drop(slow);
    reads.set_read_timeout(Some(PATIENCE)).expect("timeout");
    expect(&mut reads, SUCCESS, "the LOGON a read is behind");
    assert_eq!(rows(&mut reads, "the read behind the LOGON"), vec![vec![Value::Int(1)]]);
}

/// THE SAME WHERE TWO REALMS SHARE THE WORKERS: a new connection's first write
/// is answered at its realm's share, a worker standing idle for the other
/// realm, and with the reads of both holding all three; in either realm.
#[test]
fn a_new_connections_first_write_is_answered_while_two_realms_reads_hold_every_worker() {
    let connect = |addr, realm: i64, patience| {
        let mut sock = handshaken(addr, patience);
        let hello = [("user_agent", s("lane-test/1")), ("realm", Value::Int(realm)), ("namespace", Value::Int(1))];
        sock.write_all(&msg(HELLO, vec![map(&hello)])).expect("hello");
        expect(&mut sock, SUCCESS, "HELLO");
        sock.write_all(&msg(LOGON, vec![map(&[("scheme", s("none"))])])).expect("logon");
        expect(&mut sock, SUCCESS, "LOGON");
        sock
    };
    let first_write = |addr, realm| {
        let mut fresh = connect(addr, realm, BOUND);
        fresh.write_all(&run("CREATE (:First) RETURN 1 AS one", &[])).expect("a write");
        assert_eq!(rows(&mut fresh, "a new connection's first write"), vec![vec![Value::Int(1)]], "realm {realm}");
    };
    let addr = serve_two_realms(3);
    let mut reader = connect(addr, 1, PATIENCE);
    let mut slow = holding_every_worker(addr, 2);
    reader.write_all(&run("RETURN 1 AS one", &[])).expect("a read");
    std::thread::sleep(Duration::from_millis(300));
    assert!(unanswered(&mut reader), "the premise: the realm's reads hold its share, two of the three workers");
    first_write(addr, 1);

    let mut other = connect(addr, 2, PATIENCE);
    other.write_all(&run(SLOW, &[])).expect("the other realm's slow read");
    std::thread::sleep(Duration::from_millis(500));
    first_write(addr, 1);
    first_write(addr, 2);
    slow.push(other);
    for (i, sock) in slow.iter_mut().enumerate() {
        assert!(unanswered(sock), "slow read {i} was answered: it did not hold its worker throughout");
    }
    assert!(unanswered(&mut reader), "the read of the realm at its share was answered on the lane");
}

/// A write that streams for longer than any test waits, as [`SLOW`] reads:
/// its CREATE makes it a write, which the lane may answer, and holds the
/// lane's worker it runs on until its client goes away.
const SLOW_WRITE: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                          WITH a, b, c WHERE a + b + c < 0 CREATE (:Never) RETURN count(*) AS n";

/// `n` connections, each running [`SLOW`]: every engine worker held, once
/// each has begun.
fn holding_every_worker(addr: SocketAddr, n: usize) -> Vec<Stream> {
    let mut slow: Vec<Stream> = (0..n).map(|_| open(addr, PATIENCE)).collect();
    for sock in slow.iter_mut() {
        sock.write_all(&run(SLOW, &[])).expect("the slow read");
    }
    std::thread::sleep(Duration::from_millis(500));
    for (i, sock) in slow.iter_mut().enumerate() {
        assert!(unanswered(sock), "the premise: slow read {i} holds its worker");
    }
    slow
}

/// A LONG WRITE ON THE LANE LEAVES A NEW CONNECTION'S HANDSHAKE, HELLO AND
/// LOGON ANSWERED (batch 3p, B's review). The lane took every turn that ran
/// no read whenever no engine worker was idle, busy or not, and one worker
/// served them by arrival: a write that ran long held it, and every new
/// connection's HELLO queued behind it, past a driver's acquisition
/// timeout, though the lane was made for exactly that HELLO. Writes now take
/// every lane worker but one, kept for session setup: with reads holding
/// both engine workers and a write that never ends on the lane, a new
/// connection is answered within the bound.
#[test]
fn a_long_write_on_the_lane_leaves_a_new_connections_hello_and_logon_answered() {
    let addr = serve(2);
    let mut writer = open(addr, PATIENCE);
    let mut slow = holding_every_worker(addr, 2);
    writer.write_all(&run(SLOW_WRITE, &[])).expect("the long write");
    std::thread::sleep(Duration::from_millis(300));
    assert!(unanswered(&mut writer), "the premise: the long write runs");

    let began = Instant::now();
    let mut fresh = handshaken(addr, BOUND);
    fresh.write_all(&msg(HELLO, vec![map(&[("user_agent", s("lane-test/1"))])])).expect("hello");
    expect(&mut fresh, SUCCESS, "a new connection's HELLO beside a long write on the lane");
    fresh.write_all(&msg(LOGON, vec![map(&[("scheme", s("none"))])])).expect("logon");
    expect(&mut fresh, SUCCESS, "its LOGON");
    assert!(began.elapsed() < BOUND, "a new connection's handshake, HELLO and LOGON took {:?}", began.elapsed());

    for (i, sock) in slow.iter_mut().enumerate() {
        assert!(unanswered(sock), "slow read {i} was answered: it did not hold its worker throughout");
    }
    assert!(unanswered(&mut writer), "the long write was answered: it did not hold its lane worker throughout");
}

/// A BEGIN NAMING `engram.asOf` WAITS FOR AN ENGINE WORKER, AND A NEW
/// CONNECTION IS ANSWERED BESIDE IT (ledger L-2137). A BEGIN was setup by its
/// tag alone, and one naming `engram.asOf` builds its point-in-time view as
/// it begins, O(graph): with reads holding both engine workers and a write
/// holding the lane's write worker, it took the lane's worker kept for
/// session setup. Now it waits for an engine worker: a new connection's
/// handshake, HELLO and LOGON are answered within the bound, the BEGIN is
/// not, and once the reads end it is answered.
#[test]
fn a_begin_naming_engram_as_of_waits_for_an_engine_worker_while_a_new_connection_is_answered() {
    const BEGIN: u8 = 0x11;
    let addr = serve(2);
    let mut writer = open(addr, PATIENCE);
    let mut as_of = open(addr, PATIENCE);
    let slow = holding_every_worker(addr, 2);
    writer.write_all(&run(SLOW_WRITE, &[])).expect("the long write");
    std::thread::sleep(Duration::from_millis(300));
    assert!(unanswered(&mut writer), "the premise: the long write holds the lane's write worker");

    as_of.write_all(&msg(BEGIN, vec![map(&[("engram.asOf", s("a-point"))])])).expect("the BEGIN");
    std::thread::sleep(Duration::from_millis(300));
    let began = Instant::now();
    let mut fresh = handshaken(addr, BOUND);
    fresh.write_all(&msg(HELLO, vec![map(&[("user_agent", s("lane-test/1"))])])).expect("hello");
    expect(&mut fresh, SUCCESS, "a new connection's HELLO beside a BEGIN naming engram.asOf");
    fresh.write_all(&msg(LOGON, vec![map(&[("scheme", s("none"))])])).expect("logon");
    expect(&mut fresh, SUCCESS, "its LOGON");
    assert!(began.elapsed() < BOUND, "a new connection's handshake, HELLO and LOGON took {:?}", began.elapsed());
    assert!(
        unanswered(&mut as_of),
        "a BEGIN naming engram.asOf was answered on the lane while reads held every engine worker"
    );
    drop(slow);
    as_of.set_read_timeout(Some(PATIENCE)).expect("timeout");
    assert!(read_one(&mut as_of).is_some(), "the BEGIN was not answered once an engine worker freed");
}

/// A SCHEMA COMMAND, AND A READ THAT NAMES ITS PROPERTIES WITH WRITE WORDS,
/// WAIT FOR AN ENGINE WORKER (batch 3p, B's review). The lane's classifier
/// took any statement holding CREATE, MERGE, SET, DELETE, DETACH, REMOVE,
/// DROP or FOREACH for a write: a `CREATE CONSTRAINT`, whose backfill runs
/// over a whole label, and a read whose property keys are `set` and
/// `delete`, were both answered on the lane while reads held every worker.
/// Now a statement is a write by its clauses, and a schema command never
/// is: both wait for a worker, and are answered once one frees.
#[test]
fn a_schema_command_and_a_read_naming_write_words_wait_for_an_engine_worker() {
    let addr = serve(2);
    let mut schema = open(addr, PATIENCE);
    let mut worded = open(addr, PATIENCE);
    let slow = holding_every_worker(addr, 2);
    schema.write_all(&run("CREATE CONSTRAINT w_i FOR (n:W) REQUIRE n.i IS UNIQUE", &[])).expect("the constraint");
    worded.write_all(&run("MATCH (n) WHERE n.delete = false RETURN n.set AS set", &[])).expect("the read");
    std::thread::sleep(Duration::from_millis(500));
    assert!(unanswered(&mut schema), "a CREATE CONSTRAINT was answered on the lane while reads held every worker");
    assert!(unanswered(&mut worded), "a read naming `set` and `delete` was answered on the lane");
    drop(slow);
    assert!(rows(&mut schema, "the constraint, once a worker freed").is_empty());
    assert!(rows(&mut worded, "the read, once a worker freed").is_empty());
}

/// A READ SENT BEHIND A WRITE ON ONE CONNECTION WAITS FOR AN ENGINE WORKER
/// (batch 3p, B's review): the lane's turn takes the write and what is as
/// light, and leaves the read, sent in a read of its own while the write's
/// turn ran or waited, to the workers' queue. The write is answered within
/// the bound; the read once a worker frees, and it sees the write.
#[test]
fn a_read_sent_behind_a_write_on_one_connection_waits_for_an_engine_worker() {
    let addr = serve(2);
    let mut both = open(addr, BOUND);
    let slow = holding_every_worker(addr, 2);
    let began = Instant::now();
    both.write_all(&run("UNWIND range(1, 5000) AS i CREATE (:M {i: i})", &[])).expect("the write");
    std::thread::sleep(Duration::from_millis(30));
    both.write_all(&run("MATCH (n:M) RETURN count(n) AS n", &[])).expect("the read");
    rows(&mut both, "the write");
    assert!(began.elapsed() < BOUND, "the write took {:?} while reads held every worker", began.elapsed());
    std::thread::sleep(Duration::from_millis(300));
    assert!(unanswered(&mut both), "the read sent behind the write was answered on the lane");
    drop(slow);
    both.set_read_timeout(Some(PATIENCE)).expect("timeout");
    assert_eq!(rows(&mut both, "the read, once a worker freed"), vec![vec![Value::Int(5_000)]]);
}

/// A connection's handshake, `HELLO` and `LOGON`, from its first byte: how
/// long they took, each answer waited for no longer than `bound`.
fn connects_within(addr: SocketAddr, bound: Duration) -> Duration {
    let began = Instant::now();
    let mut fresh = handshaken(addr, bound);
    fresh.write_all(&msg(HELLO, vec![map(&[("user_agent", s("lane-test/1"))])])).expect("hello");
    expect(&mut fresh, SUCCESS, "a new connection's HELLO while reads hold every worker");
    fresh.write_all(&msg(LOGON, vec![map(&[("scheme", s("none"))])])).expect("logon");
    expect(&mut fresh, SUCCESS, "its LOGON");
    began.elapsed()
}

/// A BURST OF NEW CONNECTIONS IS ANSWERED WHILE READS HOLD EVERY WORKER
/// (batch 3p, B's re-review). The lane admits as many turns as it has
/// workers, two by default, and a turn it had no worker for waited in the
/// workers' queue, where only an engine worker ever took it: while reads
/// held every engine worker, every connection past the second of a burst —
/// a driver's pool opening its connections at once, each with its
/// handshake, `HELLO` and `LOGON` sent apart — waited behind those reads,
/// past the driver's acquisition timeout. Now a lane worker that frees
/// takes the oldest such turn from the workers' queue: six connections
/// opened at once are each answered within the bound.
#[test]
fn a_burst_of_new_connections_is_answered_while_reads_hold_every_worker() {
    const BURST: usize = 6;
    let addr = serve(2);
    let mut slow = holding_every_worker(addr, 2);
    let together = Arc::new(std::sync::Barrier::new(BURST));
    let connecting: Vec<_> = (0..BURST)
        .map(|_| {
            let together = Arc::clone(&together);
            std::thread::spawn(move || {
                together.wait();
                connects_within(addr, BOUND)
            })
        })
        .collect();
    for (i, c) in connecting.into_iter().enumerate() {
        let took = c.join().unwrap_or_else(|_| panic!("connection {i} of the burst was not answered"));
        assert!(took < BOUND, "connection {i} of the burst took {took:?} while reads held every worker");
    }
    for (i, sock) in slow.iter_mut().enumerate() {
        assert!(unanswered(sock), "slow read {i} was answered: it did not hold its worker throughout");
    }
}

/// A write of a product of two lists of `n` none of which passes its
/// filter: `n²` rows, then a CREATE that none reaches. A write, which the
/// lane may answer, that runs as long as its size makes it.
fn bounded_write(n: u32) -> String {
    format!(
        "UNWIND range(1, {n}) AS a UNWIND range(1, {n}) AS b WITH a, b WHERE a + b < 0 CREATE (:Never) \
         RETURN count(*) AS n"
    )
}

/// A SECOND WRITER IS ANSWERED ON THE LANE ONCE THE FIRST WRITER'S WRITE
/// ENDS (batch 3p, B's re-review). With two lane workers the lane runs one
/// write at a time, keeping its other worker for session setup; a second
/// writer's write, made ready while the first's ran, waited in the workers'
/// queue behind the reads holding every engine worker, however soon the
/// lane's write ended. Now the lane takes it when its write worker frees:
/// it is answered within the bound of the first write's end.
#[test]
fn a_second_writer_is_answered_on_the_lane_once_the_first_writers_write_ends() {
    let addr = serve(2);
    let mut first = open(addr, PATIENCE);
    let mut second = open(addr, PATIENCE);
    // A write of about a second, sized alone while the workers are free.
    let (n, ran) = sized::quadratic_size(Duration::from_millis(1000), 200, 64_000, |n| {
        let began = Instant::now();
        first.write_all(&run(&bounded_write(n), &[])).expect("the write alone");
        assert_eq!(rows(&mut first, "the write alone"), vec![vec![Value::Int(0)]]);
        began.elapsed()
    });
    let mut slow = holding_every_worker(addr, 2);
    first.write_all(&run(&bounded_write(n), &[])).expect("the first writer's write");
    std::thread::sleep(Duration::from_millis(100));
    assert!(unanswered(&mut first), "the premise: the first writer's write runs on the lane");
    let bound = ran * 2 + BOUND;
    second.set_read_timeout(Some(bound)).expect("timeout");
    let began = Instant::now();
    second.write_all(&run("CREATE (:Second) RETURN 1 AS one", &[])).expect("the second writer's write");
    assert_eq!(rows(&mut second, "the second writer's write"), vec![vec![Value::Int(1)]]);
    assert!(
        began.elapsed() < bound,
        "the second writer's write took {:?}, the first's ran for {ran:?}",
        began.elapsed()
    );
    assert_eq!(rows(&mut first, "the first writer's write"), vec![vec![Value::Int(0)]]);
    for (i, sock) in slow.iter_mut().enumerate() {
        assert!(unanswered(sock), "slow read {i} was answered: it did not hold its worker throughout");
    }
}

/// A WRITE AND A TRANSACTION'S BOUNDS OF A REALM WHOSE READS HOLD ITS SHARE
/// ARE ANSWERED WHILE A WORKER IDLES FOR THE OTHER REALM (batch 3p, B's
/// re-review). With two tenants' realms served each runs on its share of
/// the engine workers — two of three here — and the third stands idle for
/// the other realm. The lane took a turn only while no engine worker stood
/// idle, so a write of the realm whose long reads held its share went to
/// the workers' queue, where it was held at the share behind those reads:
/// one long read of a tenant at 10,000 tenants stalled every write of that
/// tenant. Now a turn that runs no read goes to the lane whenever no engine
/// worker would take it: the write, a `BEGIN` and a `ROLLBACK` are each
/// answered within the bound, and a read of the realm still waits.
#[test]
fn a_write_of_a_realm_whose_reads_hold_its_share_is_answered_while_a_worker_idles_for_the_other() {
    let addr = serve_two_realms(3);
    let mut writer = open(addr, PATIENCE);
    let mut reader = open(addr, PATIENCE);
    let mut slow = holding_every_worker(addr, 2);
    reader.write_all(&run("RETURN 1 AS one", &[])).expect("a read");
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        unanswered(&mut reader),
        "the premise: the realm's reads hold its share, two of the three workers, and the third idles"
    );
    writer.set_read_timeout(Some(BOUND)).expect("timeout");
    let began = Instant::now();
    writer.write_all(&run("CREATE (:W {i: 1})", &[])).expect("a write");
    rows(&mut writer, "a write of the realm at its share");
    writer.write_all(&msg(BEGIN, vec![map(&[])])).expect("begin");
    expect(&mut writer, SUCCESS, "a BEGIN of the realm at its share");
    writer.write_all(&msg(ROLLBACK, vec![])).expect("rollback");
    expect(&mut writer, SUCCESS, "its ROLLBACK");
    assert!(began.elapsed() < BOUND, "the write and the transaction's bounds took {:?}", began.elapsed());
    assert!(unanswered(&mut reader), "the read of the realm at its share was answered on the lane");
    for (i, sock) in slow.iter_mut().enumerate() {
        assert!(unanswered(sock), "slow read {i} was answered: it did not hold its worker throughout");
    }
}

/// A transaction begun on `tx` whose one statement creates `n` nodes,
/// answered: what is left is its COMMIT.
fn transaction_of_creates(tx: &mut Stream, n: u32) {
    tx.write_all(&msg(BEGIN, vec![map(&[])])).expect("begin");
    expect(tx, SUCCESS, "BEGIN");
    let creates = format!("UNWIND range(1, {n}) AS i CREATE (:Tx {{i: i}})");
    tx.write_all(&run(&creates, &[])).expect("the transaction's writes");
    rows(tx, "the transaction's writes");
}

/// A LARGE TRANSACTION'S COMMIT BESIDE A LONG WRITE LEAVES A NEW
/// CONNECTION'S HELLO ANSWERED (batch 3p, B's re-review). A COMMIT was
/// classed with the transaction's bounds as setup, and so took any lane
/// worker, the one kept for session setup among them; but a COMMIT
/// publishes its transaction's writes, O(writes). With a long write holding
/// the lane's other worker, a large transaction's COMMIT held the kept one,
/// and a new connection's `HELLO` waited behind it. Now the COMMIT of a
/// transaction of writes is a write, and waits for the lane's write worker:
/// the new connection's handshake, `HELLO` and `LOGON` are answered within
/// the bound.
///
/// The transaction is sized so its COMMIT alone, with the workers free,
/// takes twice the bound on this machine and in this build (batch 3p, B's
/// second re-review): of a fixed 20,000 creates it could end within the
/// bound on a fast host, and the test passed with the COMMIT on the worker
/// kept for setup.
#[test]
fn a_large_transactions_commit_beside_a_long_write_leaves_a_new_connections_hello_answered() {
    let addr = serve(2);
    // Long enough for a transaction of the largest size tried.
    let mut tx = open(addr, Duration::from_secs(300));
    let (n, committed) = sized::linear_size(BOUND * 2, 20_000, 4_000_000, |n| {
        transaction_of_creates(&mut tx, n);
        let began = Instant::now();
        tx.write_all(&msg(COMMIT, vec![])).expect("commit");
        expect(&mut tx, SUCCESS, "the COMMIT alone");
        began.elapsed()
    });
    transaction_of_creates(&mut tx, n);
    // Opened once the sizing is done: the sizing takes as long as the host
    // makes it, and this server closes a connection that has sent nothing
    // for 60 s. Opened before it, the writer was closed under a loaded host
    // (the sizing ran past a minute beside another build) and the premise
    // below failed for want of a connection, not of a lane.
    let mut writer = open(addr, PATIENCE);
    let mut slow = holding_every_worker(addr, 2);
    writer.write_all(&run(SLOW_WRITE, &[])).expect("the long write");
    std::thread::sleep(Duration::from_millis(300));
    assert!(unanswered(&mut writer), "the premise: the long write runs on the lane");
    tx.write_all(&msg(COMMIT, vec![])).expect("commit");
    std::thread::sleep(Duration::from_millis(20));
    let took = connects_within(addr, BOUND);
    assert!(
        took < BOUND,
        "a new connection's handshake, HELLO and LOGON took {took:?} beside the COMMIT of {n} creates, which alone took {committed:?}"
    );
    for (i, sock) in slow.iter_mut().enumerate() {
        assert!(unanswered(sock), "slow read {i} was answered: it did not hold its worker throughout");
    }
    assert!(unanswered(&mut writer), "the long write was answered: it did not hold its lane worker throughout");
}

/// A READ TRANSACTION'S COMMIT IS ANSWERED WHILE READS HOLD EVERY WORKER
/// (batch 3p, B's second re-review). A driver's read transaction function
/// sends `BEGIN`, its reads and a `COMMIT`. The `COMMIT` was classed as heavy
/// as its transaction's heaviest statement, and a read is heavy: under a load
/// of long reads each read transaction waited for an engine worker twice,
/// once for its read and again for a `COMMIT` that publishes nothing, its
/// transaction and snapshot open meanwhile, and a `COMMIT` that waited past
/// its `tx_timeout` failed the read. Now the `COMMIT` of a transaction of
/// reads is setup: with reads holding both engine workers it is answered
/// within the bound.
#[test]
fn a_read_transactions_commit_is_answered_while_reads_hold_every_worker() {
    let addr = serve(2);
    let mut tx = open(addr, PATIENCE);
    tx.write_all(&msg(BEGIN, vec![map(&[])])).expect("begin");
    expect(&mut tx, SUCCESS, "BEGIN");
    tx.write_all(&run("MATCH (n) RETURN count(n) AS n", &[])).expect("the transaction's read");
    assert_eq!(rows(&mut tx, "the transaction's read"), vec![vec![Value::Int(0)]]);
    let mut slow = holding_every_worker(addr, 2);
    tx.set_read_timeout(Some(BOUND)).expect("timeout");
    let began = Instant::now();
    tx.write_all(&msg(COMMIT, vec![])).expect("commit");
    expect(&mut tx, SUCCESS, "the COMMIT of a transaction of reads while reads hold every worker");
    assert!(began.elapsed() < BOUND, "the COMMIT of a transaction of reads took {:?}", began.elapsed());
    for (i, sock) in slow.iter_mut().enumerate() {
        assert!(unanswered(sock), "slow read {i} was answered: it did not hold its worker throughout");
    }
}
