// Real sockets, threads and a real clock: whether a reply is sent, withheld
// or lost at a stop, a poisoning or a session's end is the behaviour under
// test.
#![allow(clippy::disallowed_methods)]
//! What the engine workers were given is answered, or its connection is
//! closed, whatever ends the session or the database — and the session's
//! end is on the audit trail however it comes (the library session's v0.3
//! review, findings #2, #3 and #4).
//!
//! - A socket's reader that sees a stop goes, and tells the workers its
//!   connection has gone. That `Closed` could be taken in one turn with the
//!   bytes the reader had sent just before it, and the session was dropped
//!   before the turn's replies were released: a write committed, and its
//!   client, still connected, was never told.
//! - A database poisoned while a read ran answered the read: poison was
//!   checked when a message was admitted, not when its reply was released.
//! - A session's closing record was filed only when its client went: one
//!   that said GOODBYE, was refused at the wire, or was still open when the
//!   database closed left an opening on the trail and no close — and so did
//!   one the server closed before it logged on: a refused LOGON, and a
//!   connection that let its login deadline pass.
//!
//! The sockets are TLS sessions, as a deployment's are: every database
//! served here has the harness's `[tls]`.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, Refused};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

/// The size of a statement that runs as long as a test needs it to.
#[path = "support/sized.rs"]
mod sized;

/// A database on one engine worker, under `security`, whose readers look
/// for a stop every 25 ms.
fn host(security: Option<SecurityConfig>) -> Host {
    Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            workers: 1,
            read_timeout: None,
            security: security.map(Arc::new),
            ..ServerConfig::default()
        },
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the host boots")
}

/// [`host`] under `security`, which carries the harness's `[tls]`, served on
/// loopback.
fn served(security: SecurityConfig) -> (Host, SocketAddr) {
    let host = host(Some(security));
    let served = host.serve(TcpListener::bind("127.0.0.1:0").expect("bind")).expect("serve");
    assert!(served.tls(), "the database is served over TLS");
    let addr = served.local_addr();
    (host, addr)
}

/// No authentication, and the harness's `[tls]`.
fn unauthenticated() -> SecurityConfig {
    SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses")
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const HELLO: u8 = 0x01;
const GOODBYE: u8 = 0x02;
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

fn hello() -> Vec<u8> {
    msg(HELLO, vec![map(&[("user_agent", s("answered-test/1"))])])
}

fn logon() -> Vec<u8> {
    msg(LOGON, vec![map(&[("scheme", s("none"))])])
}

/// RUN `query` and PULL everything, as one send.
fn run(query: &str) -> Vec<u8> {
    let mut bytes = msg(RUN, vec![Pack::Value(s(query)), map(&[]), map(&[])]);
    bytes.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

/// The next message, or `None` when the connection closed first.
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
        None => panic!("{what}: the connection closed unanswered"),
    }
}

/// A socket connection at Ready.
fn open(addr: SocketAddr) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(60))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&hello()).expect("hello");
    expect(&mut sock, SUCCESS, "HELLO");
    sock.write_all(&logon()).expect("logon");
    expect(&mut sock, SUCCESS, "LOGON");
    sock
}

/// The one integer a statement sent by [`run`] answered, its failure code,
/// or `None` when the connection closed before it was answered.
fn answer(sock: &mut Stream) -> Option<Result<i64, String>> {
    match read_one(sock)? {
        (SUCCESS, _) => {}
        (FAILURE, f) => {
            expect(sock, IGNORED, "the failed statement's PULL");
            let code = match f.first() {
                Some(Value::Map(m)) => format!("{:?}", m.get("code")),
                other => format!("{other:?}"),
            };
            return Some(Err(code));
        }
        other => panic!("a statement answered {other:?}"),
    }
    let (tag, row) = read_one(sock)?;
    assert_eq!(tag, RECORD, "{row:?}");
    read_one(sock)?;
    match row.first() {
        Some(Value::List(l)) => match l.first() {
            Some(Value::Int(n)) => Some(Ok(*n)),
            other => panic!("a row of {other:?}"),
        },
        other => panic!("a record of {other:?}"),
    }
}

/// A product of two lists of `n` none of which passes its filter: `n²` rows,
/// counted.
fn bounded(n: u32) -> String {
    format!("UNWIND range(1, {n}) AS a UNWIND range(1, {n}) AS b WITH a, b WHERE a + b < 0 RETURN count(*) AS n")
}

/// The size of [`bounded`] that runs for at least `at_least` on this
/// machine, in this build, found by running it on `sock`
/// ([`sized::quadratic_size`]).
fn long_enough(sock: &mut Stream, at_least: Duration) -> u32 {
    sized::quadratic_size(at_least, 500, 64_000, |n| {
        let started = Instant::now();
        sock.write_all(&run(&bounded(n))).expect("run");
        assert_eq!(answer(sock), Some(Ok(0)), "the statement alone");
        started.elapsed()
    })
    .0
}

/// A statement whose cost grows as the square of its size is sized to run
/// past its mark by a little, whatever the rate this machine and build run
/// it at. Doubling its size until one run took long enough landed anywhere
/// from the mark to four times it, by which side of a doubling the rate
/// fell: the same binaries ran this file's 1.5 s statement for 3.55 s or
/// 13 s (ledger L-1673). Here the statement's cost is modelled, from a rate
/// that sends doubling to the far side of a step, across rates a thousand
/// times apart.
#[test]
fn a_statement_is_sized_to_its_mark_whatever_rate_it_runs_at() {
    let mark = Duration::from_millis(1500);
    // Nanoseconds per row: the first puts 4,000 rows at 1.49 s, a hair under
    // the mark, so doubling's next size, 8,000, runs four times as long.
    let mut rates = vec![1.49e9 / 4_000f64.powi(2)];
    rates.extend((0..12).map(|k| 2.0 * 2f64.powi(k)));
    for rate in rates {
        let cost = |n: u32| Duration::from_secs_f64(rate * f64::from(n).powi(2) / 1e9);
        let (n, took) = sized::quadratic_size(mark, 500, 64_000, cost);
        assert!(
            took >= mark && took <= mark * 3 / 2,
            "at {rate:.1} ns a row, the statement was sized to {n}, which runs {took:?} against its {mark:?} mark"
        );
    }
}

// ─── #2: a stop, and what a reader sent before it saw it ────────────────────

/// One engine worker runs a long statement; another connection's write is
/// queued behind it; then the database is asked to stop, and every reader
/// sees it and goes before the workers are told. The write's turn holds its
/// bytes and its reader's `Closed` together.
#[test]
fn a_write_queued_before_the_stop_is_answered_though_its_reader_saw_the_stop_first() {
    let (host, addr) = served(unauthenticated());
    let mut running = open(addr);
    let mut queued = open(addr);
    let n = long_enough(&mut running, Duration::from_millis(1500));

    running.write_all(&run(&bounded(n))).expect("run");
    std::thread::sleep(Duration::from_millis(150));
    queued
        .write_all(&run("UNWIND range(1, 10) AS i CREATE (:Given {i: i}) RETURN count(*) AS n"))
        .expect("run");
    std::thread::sleep(Duration::from_millis(50));
    // The stop alone, not yet the close: the readers see it within their
    // poll and go, while the workers still serve.
    host.control().stop();
    std::thread::sleep(Duration::from_millis(250));

    assert_eq!(answer(&mut running), Some(Ok(0)), "the statement running at the stop");
    assert_eq!(
        answer(&mut queued),
        Some(Ok(10)),
        "the write queued before the stop was dropped unanswered: its reader's close was taken in the same turn"
    );
    let report = host.shutdown(Duration::from_secs(30));
    assert!(report.complete(), "{report:?}");
}

// ─── #3: a poisoning, and a read in flight ──────────────────────────────────

/// The in-process path's helpers: the same messages, over a connection's
/// channel.
fn ready_in_process(host: &Host) -> engram_server::host::Connection {
    let c = host.connect().expect("an in-process connection");
    for bytes in [DRIVER_HANDSHAKE.to_vec(), hello(), logon()] {
        c.send(bytes).expect("sent");
        assert!(!c.recv_timeout(Duration::from_secs(10)).expect("answered").is_empty());
    }
    c
}

#[test]
fn a_read_running_when_the_database_is_poisoned_is_not_answered() {
    let host = host(None);
    let c = ready_in_process(&host);
    // A read long enough for the poisoning to find it running.
    let (n, _) = sized::quadratic_size(Duration::from_millis(1500), 500, 64_000, |n| {
        let started = Instant::now();
        c.send(run(&bounded(n))).expect("sent");
        c.recv_timeout(Duration::from_secs(60)).expect("answered");
        started.elapsed()
    });
    c.send(run(&bounded(n))).expect("sent");
    std::thread::sleep(Duration::from_millis(300));
    host.control().poison("injected: the volume is gone");
    match c.recv_timeout(Duration::from_secs(60)) {
        Err(Refused::Poisoned(why)) => assert!(why.contains("the volume is gone"), "{why}"),
        other => panic!("a read admitted before the database was poisoned was answered after it: {other:?}"),
    }
    assert!(host.shutdown(Duration::from_secs(10)).still_running.is_empty());
}

// ─── #4: every session's end is on the trail ────────────────────────────────

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dirs(PathBuf);

impl Dirs {
    fn new() -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-answered-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "export"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// No authentication, an audit trail exported as JSON Lines, and the
/// harness's `[tls]`.
fn audited(d: &Dirs) -> SecurityConfig {
    SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n\
         [[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n{}",
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
        pki().tls_section(),
    ))
    .expect("the test configuration parses")
}

/// The connections the export has a record of `event` for.
fn connections_with(d: &Dirs, event: &str) -> BTreeSet<u64> {
    let text = std::fs::read_to_string(d.p("export/audit.jsonl")).unwrap_or_default();
    text.lines()
        .filter(|l| l.contains(&format!("\"event\":\"{event}\"")))
        .filter_map(|l| {
            let at = l.find("\"connection\":")? + "\"connection\":".len();
            l[at..].split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
        })
        .collect()
}

/// Read until the server closes the connection.
fn wait_closed(sock: &mut Stream) {
    let mut b = [0u8; 256];
    loop {
        match sock.read(&mut b) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

#[test]
fn every_session_has_its_closing_record_however_it_ends() {
    let d = Dirs::new();
    let (host, addr) = served(audited(&d));
    // Its client says GOODBYE.
    let mut goodbye = open(addr);
    goodbye.write_all(&msg(GOODBYE, vec![])).expect("goodbye");
    wait_closed(&mut goodbye);
    // The wire refuses it: not Bolt at all, inside its TLS session.
    let mut refused = engram_test_tls::stream(addr).expect("connect");
    refused.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    refused.write_all(b"GET / HTTP/1.1\r\n\r\n").expect("bytes");
    wait_closed(&mut refused);
    // Its client goes: the one end that was always recorded.
    drop(open(addr));
    // Open when the database closes, over a socket and in-process.
    let _open = open(addr);
    let _in_process = ready_in_process(&host);
    let ended = ready_in_process(&host);
    drop(ended);
    std::thread::sleep(Duration::from_millis(200));
    let report = host.shutdown(Duration::from_secs(10));
    assert!(report.complete(), "{report:?}");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let opened = connections_with(&d, "session_opened");
        let closed = connections_with(&d, "session_closed");
        if opened.len() >= 6 && opened == closed {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "sessions opened {opened:?}, closed {closed:?}: a session's end is missing from the trail"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Authentication required, a second to log on, an audit trail exported as
/// JSON Lines, and the harness's `[tls]`. `alice` reads realm 1; her
/// password is `pw`.
fn authenticating(d: &Dirs) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("conf/alice.phc"), format!("{phc}\n")).expect("write");
    let verifier = format!("file:{}", d.p("conf/alice.phc").display()).replace('\\', "/");
    SecurityConfig::parse(&format!(
        "[auth]\nlogin_deadline_secs = 1\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n\
         [[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"{verifier}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n{}",
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
        pki().tls_section(),
    ))
    .expect("the test configuration parses")
}

/// A socket connection past HELLO, not yet logged on.
fn greeted(addr: SocketAddr) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&hello()).expect("hello");
    expect(&mut sock, SUCCESS, "HELLO");
    sock
}

/// LOGON as alice with `password`: the tag it was answered with.
fn logon_as_alice(sock: &mut Stream, password: &str) -> u8 {
    sock.write_all(&msg(
        LOGON,
        vec![map(&[("scheme", s("basic")), ("principal", s("alice")), ("credentials", s(password))])],
    ))
    .expect("logon");
    read_one(sock).expect("LOGON answered").0
}

/// Every session the trail records opening it records closing, however it
/// ended — those the server closed before they logged on among them. Each
/// session's end is a drop of the session, so a refused LOGON and a
/// connection reaped at its login deadline are closed on the record as a
/// GOODBYE is, and as a client's going is.
#[test]
fn every_session_opened_is_recorded_closed_however_it_ends() {
    let d = Dirs::new();
    let (host, addr) = served(authenticating(&d));
    // A LOGON refused: the server answers FAILURE and closes the connection.
    let mut refused = greeted(addr);
    assert_eq!(logon_as_alice(&mut refused, "wrong"), FAILURE, "a wrong password is refused");
    wait_closed(&mut refused);
    // Past HELLO and never a LOGON: reaped at the login deadline.
    let started = Instant::now();
    let mut idle = greeted(addr);
    wait_closed(&mut idle);
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "a connection that never logged on was not closed at its deadline"
    );
    // Its TLS handshake made and not a Bolt byte sent: reaped at the deadline
    // too.
    let mut silent = engram_test_tls::stream(addr).expect("connect");
    silent.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    wait_closed(&mut silent);
    // Logged on, and its client goes.
    let mut gone = greeted(addr);
    assert_eq!(logon_as_alice(&mut gone, "pw"), SUCCESS, "alice logs on");
    drop(gone);
    // Logged on, and open when the database closes.
    let mut open = greeted(addr);
    assert_eq!(logon_as_alice(&mut open, "pw"), SUCCESS, "alice logs on");
    std::thread::sleep(Duration::from_millis(200));
    let report = host.shutdown(Duration::from_secs(10));
    assert!(report.complete(), "{report:?}");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let opened = connections_with(&d, "session_opened");
        let closed = connections_with(&d, "session_closed");
        if opened.len() >= 5 && opened == closed {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "sessions opened {opened:?}, closed {closed:?}: a session the server closed before it logged on, or \
             any other, has no end on the trail"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(open);
}
