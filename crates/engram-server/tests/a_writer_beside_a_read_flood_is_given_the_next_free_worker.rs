// Real sockets, threads and a real clock: how long a writer waits behind
// running reads is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A session that writes is given the next free engine worker before
//! read-only sessions (ledger L-2165).
//!
//! The lane answers a write, its PULL and its transaction's bounds when no
//! engine worker would, but not what a writing session reads on its way to
//! its writes: a transaction that looks before it writes waited for an
//! engine worker at its read, in the one queue, behind every read session
//! waiting. Under a loaded server on build 1034 the five
//! workers were held throughout by about 1,490 turns a second of reads, and
//! the serial dual-write follower applied about 2.4 writes a second, about
//! 420 ms each end to end, against 4.6 a second enqueued for it, its
//! backlog full and every drop count-bound.
//!
//! Now a session whose client sent a write within the last five seconds
//! (`engram_server::WRITER_FIRST_WINDOW_MS`) is taken before older read-only
//! sessions by the next engine worker that frees, at most three turns in a
//! row (`engram_server::WRITERS_BEFORE_THE_OLDEST`) before the oldest is
//! taken, so reads are never starved; each such turn is counted
//! (`engram_server::counters::TURNS_GIVEN_TO_A_WRITER_FIRST`). Here twelve
//! read sessions hold both of a server's workers with reads of a few dozen
//! milliseconds, and a serial writer whose transaction reads, then writes,
//! then commits, takes no more than its time alone and two reads' time per
//! transaction: waiting its turn behind the reads, it took about five. The
//! server is configured as production is, over TLS.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::counters::TURNS_GIVEN_TO_A_WRITER_FIRST;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

/// The server's engine workers.
const WORKERS: usize = 2;

/// The read sessions of the flood: six for each worker.
const FLOOD: usize = 12;

/// How long a read of the flood takes, about: what its size is calibrated to.
const READ_TARGET: Duration = Duration::from_millis(30);

/// The writer's transactions counted alone and beside the flood.
const TXNS: usize = 20;

/// The two tests one at a time: each times its reads against a bound, and
/// beside the other's flood and writers on the same machine it measures the
/// other test as much as its server.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// How long any reply may take before the test calls it a stall.
const PATIENCE: Duration = Duration::from_secs(60);

/// A server configured as production is (TLS, no development profile), with
/// `WORKERS` engine workers and the lane as it is by default.
fn serve() -> SocketAddr {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        workers: WORKERS,
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(120)),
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

fn expect(sock: &mut Stream, tag: u8, what: &str) {
    match read_one(sock) {
        Some((t, _)) if t == tag => {}
        Some((t, f)) => panic!("{what}: expected 0x{tag:02X}, got 0x{t:02X} {f:?}"),
        None => panic!("{what}: no answer within the socket's timeout"),
    }
}

/// A connection past HELLO and LOGON.
fn open(addr: SocketAddr) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(PATIENCE)).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("the version");
    sock.write_all(&msg(HELLO, vec![map(&[("user_agent", s("writer-first-test/1"))])])).expect("hello");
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

/// The rest of a statement's answer once its RUN's SUCCESS is read: its
/// records and its closing SUCCESS.
fn drain(sock: &mut Stream, what: &str) {
    expect(sock, SUCCESS, what);
    loop {
        match read_one(sock) {
            Some((RECORD, _)) => {}
            Some((SUCCESS, _)) => return,
            other => panic!("{what}: {other:?}"),
        }
    }
}

/// A read that holds its worker for about as long as its size says: rows of
/// a list, none of which passes its filter.
fn read_of(rows: u64) -> String {
    format!("UNWIND range(1, {rows}) AS a WITH a WHERE a < 0 RETURN count(*) AS n")
}

/// How long one read of `rows` rows takes on `sock`, alone.
fn time_read(sock: &mut Stream, rows: u64) -> Duration {
    let began = Instant::now();
    sock.write_all(&run(&read_of(rows), &[])).expect("send");
    drain(sock, "a calibrating read");
    began.elapsed()
}

/// The rows of a read calibrated to about READ_TARGET on this machine, and
/// the longest of three such reads.
fn calibrated(addr: SocketAddr) -> (u64, Duration) {
    let mut probe = open(addr);
    let mut rows: u64 = 20_000;
    let mut took = time_read(&mut probe, rows);
    for _ in 0..4 {
        let scale = READ_TARGET.as_secs_f64() / took.as_secs_f64().max(1e-4);
        rows = ((rows as f64 * scale) as u64).clamp(1_000, 20_000_000);
        took = time_read(&mut probe, rows);
    }
    let read = (0..3).map(|_| time_read(&mut probe, rows)).max().expect("three reads");
    (rows, read)
}

/// One transaction of the writer, as a driver's write transaction sends it:
/// BEGIN with a read that looks for its node, then its write, then COMMIT.
/// The read waits for an engine worker; the write and the COMMIT the lane may
/// answer.
fn transaction(sock: &mut Stream, k: i64) {
    let mut bytes = msg(BEGIN, vec![map(&[])]);
    bytes.extend(run("MATCH (w:W {k: $k}) RETURN count(w) AS n", &[("k", Value::Int(k))]));
    sock.write_all(&bytes).expect("send the read");
    expect(sock, SUCCESS, "BEGIN");
    drain(sock, "the writer's read");
    sock.write_all(&run("CREATE (:W {k: $k})", &[("k", Value::Int(k))])).expect("send the write");
    drain(sock, "the writer's write");
    sock.write_all(&msg(COMMIT, vec![])).expect("send the commit");
    expect(sock, SUCCESS, "COMMIT");
}

/// The mean time of `TXNS` of the writer's transactions, from `first`.
fn mean_transaction(sock: &mut Stream, first: i64) -> Duration {
    let began = Instant::now();
    for k in first..first + TXNS as i64 {
        transaction(sock, k);
    }
    began.elapsed() / TXNS as u32
}

/// A WRITER BESIDE A READ FLOOD IS GIVEN THE NEXT FREE WORKER. Twelve read
/// sessions keep both engine workers busy with reads of about 30 ms, and a
/// serial writer runs transactions that read, write and commit. Beside the
/// flood, each takes no more than its time alone and two of the reads'
/// time: behind the reads in the queue, its read waited for about five, as
/// the eleven sessions ahead of it took the two workers in turn. The turns it
/// was given first are counted, and the reads went on being answered.
#[test]
fn a_serial_writer_beside_a_read_flood_holding_every_worker_keeps_near_its_rate_alone() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let addr = serve();
    let (rows, read) = calibrated(addr);

    let mut writer = open(addr);
    // Warm: the label and the first transactions' caches.
    mean_transaction(&mut writer, 0);
    let alone = mean_transaction(&mut writer, 1_000);

    let stop = Arc::new(AtomicBool::new(false));
    let answered = Arc::new(AtomicU64::new(0));
    let flood: Vec<_> = (0..FLOOD)
        .map(|_| {
            let (stop, answered) = (Arc::clone(&stop), Arc::clone(&answered));
            let query = read_of(rows);
            std::thread::spawn(move || {
                let mut sock = open(addr);
                while !stop.load(Ordering::Relaxed) {
                    sock.write_all(&run(&query, &[])).expect("send a read");
                    drain(&mut sock, "a read of the flood");
                    answered.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    // Every read session has sent its first read, and both workers are held.
    let began = Instant::now();
    while answered.load(Ordering::Relaxed) < FLOOD as u64 {
        assert!(began.elapsed() < PATIENCE, "the flood's first reads were not answered");
        std::thread::sleep(Duration::from_millis(10));
    }
    let given = TURNS_GIVEN_TO_A_WRITER_FIRST.load(Ordering::Relaxed);
    let reads_before = answered.load(Ordering::Relaxed);
    let beside = mean_transaction(&mut writer, 2_000);
    let reads = answered.load(Ordering::Relaxed) - reads_before;
    let given = TURNS_GIVEN_TO_A_WRITER_FIRST.load(Ordering::Relaxed) - given;
    stop.store(true, Ordering::Relaxed);
    for t in flood {
        t.join().expect("a read session");
    }

    let bound = alone + read * 2;
    assert!(
        beside <= bound,
        "beside {FLOOD} read sessions holding both workers with reads of {read:?}, the writer's transactions took \
         {beside:?} each, against {alone:?} alone: more than its time alone and two reads' time ({bound:?}). It \
         waited its turn behind the reads"
    );
    assert!(given > 0, "no turn was counted as given to the writer first");
    assert!(reads > 0, "the flood's reads were not answered while the writer ran: reads were starved");
}

/// The writing sessions that keep both workers and the queue busy in the
/// bound's test: four for each worker.
const WRITERS: usize = 8;

/// How long the read-only session reads beside them.
const WINDOW: Duration = Duration::from_secs(4);

/// One of a busy writer's transactions: BEGIN with a read of `rows` rows that
/// holds its worker as a read of the flood does, then its write, then COMMIT.
fn busy_transaction(sock: &mut Stream, rows: u64, k: i64) {
    let mut bytes = msg(BEGIN, vec![map(&[])]);
    bytes.extend(run(&read_of(rows), &[]));
    sock.write_all(&bytes).expect("send the read");
    expect(sock, SUCCESS, "BEGIN");
    drain(sock, "a busy writer's read");
    sock.write_all(&run("CREATE (:W {k: $k})", &[("k", Value::Int(k))])).expect("send the write");
    drain(sock, "a busy writer's write");
    sock.write_all(&msg(COMMIT, vec![])).expect("send the commit");
    expect(sock, SUCCESS, "COMMIT");
}

/// THE TURNS GIVEN TO WRITERS FIRST ARE BOUNDED, SO A READ IS NOT STARVED
/// (the review of ledger L-2165). Eight writing sessions keep both engine
/// workers busy and the queue full of writers, each transaction reading for
/// about 30 ms before it writes, and one read-only session reads the same
/// beside them. At most `WRITERS_BEFORE_THE_OLDEST` turns in a row go to a
/// writer ahead of an older session, so the read is taken within a few
/// turns: its longest wait over the run is a small part of it. With every
/// free worker given to a waiting writer, the read waited until the writers
/// stopped.
#[test]
fn a_read_beside_writers_holding_every_worker_and_the_queue_is_not_starved() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let addr = serve();
    let (rows, read) = calibrated(addr);
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    let writers: Vec<_> = (0..WRITERS)
        .map(|w| {
            let (stop, done) = (Arc::clone(&stop), Arc::clone(&done));
            std::thread::spawn(move || {
                let mut sock = open(addr);
                let mut k = (w as i64 + 1) * 1_000_000;
                while !stop.load(Ordering::Relaxed) {
                    busy_transaction(&mut sock, rows, k);
                    k += 1;
                    done.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    // Every writer has written once, so each is a writer to the dispatch.
    let began = Instant::now();
    while done.load(Ordering::Relaxed) < WRITERS as u64 {
        assert!(began.elapsed() < PATIENCE, "the writers' first transactions were not answered");
        std::thread::sleep(Duration::from_millis(10));
    }
    let stopper = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            std::thread::sleep(WINDOW);
            stop.store(true, Ordering::Relaxed);
        })
    };
    let mut reader = open(addr);
    let (began, mut longest, mut reads) = (Instant::now(), Duration::ZERO, 0u32);
    while began.elapsed() < WINDOW {
        longest = longest.max(time_read(&mut reader, rows));
        reads += 1;
    }
    stopper.join().expect("the stopper");
    for t in writers {
        t.join().expect("a writer");
    }

    // Each turn ends a read of about `read` on one of two workers; the read
    // is taken once the turns ahead of it end: the writers queued before it,
    // and those the dispatch takes first, at most WRITERS_BEFORE_THE_OLDEST
    // in a row. Six times that, for a loaded machine: on a build box shared
    // with a running server the longest read came to 2.9 times it (529 ms
    // beside reads of 29 ms), and three times left it no margin. A starved
    // read waits for the writers to stop, the rest of the window, which the
    // bound stays well below.
    let turns = WRITERS + engram_server::WRITERS_BEFORE_THE_OLDEST + 1;
    let bound = read * turns as u32 * 6 / WORKERS as u32;
    assert!(
        bound <= WINDOW / 2,
        "reads calibrated to {read:?} put the bound at {bound:?}, too near the {WINDOW:?} window to tell a starved \
         read from a slow one"
    );
    assert!(
        longest <= bound && reads >= 3,
        "beside {WRITERS} writers holding both workers with reads of {read:?}, a read-only session's longest read \
         took {longest:?}, past {bound:?}, and it read {reads} time(s) in {WINDOW:?}: the turns given to writers \
         first starved it"
    );
}
