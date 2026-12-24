// Real sockets, threads and a real clock: when a statement is served, and
// when it is cancelled, is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! Two things an embedding relies on of the in-process path (the library
//! session's requirements 4 and 5 for it):
//!
//! - The worker share never parks a lone realm's sessions. One realm's
//!   sessions are held to their share of the workers — `workers − 1` with
//!   two realms served, less with more — only while more than one tenant's
//!   realm is served: with one, a single in-process caller on a database of
//!   one worker is answered at once, and `workers = n` runs n of that realm's
//!   statements at once.
//! - A statement past the statement timeout fails with
//!   `Neo.ClientError.Transaction.TransactionTimedOut`, in-process as over
//!   Bolt, and leaves the same behind: the session is FAILED until a RESET —
//!   what it is sent meanwhile is IGNORED, a COMMIT included — an explicit
//!   transaction it ran in is rolled back by that RESET, and the session is
//!   usable after it.
//!
//! Over Bolt, the socket is a TLS session, as a deployment's is.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Connection, Host, HostOptions};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

/// A statement that runs for longer than any test waits: 2.7 × 10¹⁰ rows of
/// a product of three lists, none of which satisfies its filter.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

const TIMED_OUT: &str = "Neo.ClientError.Transaction.TransactionTimedOut";

/// One test at a time: one measures how long two statements take together,
/// and another's statement running beside it would be what it measured.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const HELLO: u8 = 0x01;
const RESET: u8 = 0x0F;
const RUN: u8 = 0x10;
const BEGIN: u8 = 0x11;
const COMMIT: u8 = 0x12;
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

fn run(query: &str) -> Vec<u8> {
    let mut bytes = msg(RUN, vec![Pack::Value(s(query)), map(&[]), map(&[])]);
    bytes.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

/// One message: its tag, its failure code if it has one, and a record's
/// first value if it is one.
type Message = (u8, Option<String>, Option<Value>);

fn decoded(payload: &[u8]) -> Message {
    let Ok(Pack::Struct { tag, fields }) = Decoder::new(payload).decode() else {
        panic!("an undecodable message");
    };
    let first = fields.into_iter().next().and_then(|f| f.into_value().ok());
    match first {
        Some(Value::Map(m)) => {
            let code = match m.get("code") {
                Some(Value::Str(c)) => Some(c.clone()),
                _ => None,
            };
            (tag, code, None)
        }
        Some(Value::List(row)) => (tag, None, row.first().cloned()),
        _ => (tag, None, None),
    }
}

/// A session's way to the database: a socket, or an in-process connection.
trait Wire {
    fn send(&mut self, bytes: Vec<u8>);
    /// The handshake's reply: the version chosen.
    fn version(&mut self);
    /// The next message, waiting for it.
    fn next(&mut self) -> Message;
}

struct Socket(Stream);

impl Wire for Socket {
    fn send(&mut self, bytes: Vec<u8>) {
        self.0.write_all(&bytes).expect("send");
    }

    fn version(&mut self) {
        let mut v = [0u8; 4];
        self.0.read_exact(&mut v).expect("version");
    }

    fn next(&mut self) -> Message {
        let mut payload = Vec::new();
        loop {
            let mut h = [0u8; 2];
            self.0.read_exact(&mut h).expect("chunk header");
            let size = usize::from(u16::from_be_bytes(h));
            if size == 0 {
                if payload.is_empty() {
                    continue;
                }
                return decoded(&payload);
            }
            let mut chunk = vec![0u8; size];
            self.0.read_exact(&mut chunk).expect("chunk");
            payload.extend_from_slice(&chunk);
        }
    }
}

struct InProcess(Connection, VecDeque<Message>);

impl Wire for InProcess {
    fn send(&mut self, bytes: Vec<u8>) {
        self.0.send(bytes).expect("send");
    }

    fn version(&mut self) {
        assert_eq!(self.0.recv().expect("version").len(), 4, "the version");
    }

    fn next(&mut self) -> Message {
        while self.1.is_empty() {
            let bytes = self.0.recv_timeout(Duration::from_secs(60)).expect("a reply");
            let (mut payload, mut at) = (Vec::new(), 0);
            while at + 2 <= bytes.len() {
                let size = usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
                at += 2;
                if size == 0 {
                    if !payload.is_empty() {
                        self.1.push_back(decoded(&payload));
                        payload.clear();
                    }
                    continue;
                }
                payload.extend_from_slice(&bytes[at..at + size]);
                at += size;
            }
        }
        self.1.pop_front().expect("a message")
    }
}

/// `w` through the handshake, HELLO and `logon`.
fn ready(w: &mut dyn Wire, logon: Vec<u8>) {
    w.send(DRIVER_HANDSHAKE.to_vec());
    w.version();
    w.send(msg(HELLO, vec![map(&[("user_agent", s("in-process-path-test/1"))])]));
    assert_eq!(w.next().0, SUCCESS, "HELLO");
    w.send(logon);
    let m = w.next();
    assert_eq!(m.0, SUCCESS, "LOGON: {m:?}");
}

fn socket(addr: SocketAddr, logon: Vec<u8>) -> Socket {
    let sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(60))).expect("timeout");
    let mut w = Socket(sock);
    ready(&mut w, logon);
    w
}

fn in_process(host: &Host, logon: Vec<u8>) -> InProcess {
    let mut w = InProcess(host.connect().expect("an in-process connection"), VecDeque::new());
    ready(&mut w, logon);
    w
}

fn none() -> Vec<u8> {
    msg(LOGON, vec![map(&[("scheme", s("none"))])])
}

/// What `w`'s next messages are, by tag.
fn tags(w: &mut dyn Wire, n: usize) -> Vec<u8> {
    (0..n).map(|_| w.next().0).collect()
}

/// The one value a RUN and PULL answered.
fn one(w: &mut dyn Wire, query: &str) -> Value {
    w.send(run(query));
    assert_eq!(w.next().0, SUCCESS, "{query}: RUN");
    let (tag, _, v) = w.next();
    assert_eq!(tag, RECORD, "{query}: its row");
    assert_eq!(w.next().0, SUCCESS, "{query}: PULL");
    v.expect("a value")
}

// ─── Requirement 5: what a timed-out statement leaves ───────────────────────

/// One transport's whole account of a timeout, autocommit and in an
/// explicit transaction.
fn times_out(w: &mut dyn Wire, how: &str) {
    // Autocommit: the statement fails, and its PULL is ignored.
    w.send(run(SLOW));
    let (tag, code, _) = w.next();
    assert_eq!((tag, code.as_deref()), (FAILURE, Some(TIMED_OUT)), "{how}: the timed-out statement");
    assert_eq!(w.next().0, IGNORED, "{how}: its PULL");
    // The session is FAILED until a RESET: what it is sent meanwhile is
    // ignored, never run.
    w.send(run("RETURN 1 AS n"));
    assert_eq!(tags(w, 2), vec![IGNORED, IGNORED], "{how}: a statement before the RESET");
    w.send(msg(RESET, vec![]));
    assert_eq!(w.next().0, SUCCESS, "{how}: RESET");
    assert_eq!(one(w, "RETURN 1 AS n"), Value::Int(1), "{how}: usable after the RESET");

    // In an explicit transaction: the transaction fails with it, its COMMIT
    // is ignored, and the RESET rolls back what it wrote.
    w.send(msg(BEGIN, vec![map(&[])]));
    assert_eq!(w.next().0, SUCCESS, "{how}: BEGIN");
    w.send(run("CREATE (:Before)"));
    assert_eq!(tags(w, 2), vec![SUCCESS, SUCCESS], "{how}: a write inside the transaction");
    w.send(run(SLOW));
    let (tag, code, _) = w.next();
    assert_eq!((tag, code.as_deref()), (FAILURE, Some(TIMED_OUT)), "{how}: the timed-out statement in the transaction");
    assert_eq!(w.next().0, IGNORED, "{how}: its PULL");
    w.send(msg(COMMIT, vec![map(&[])]));
    assert_eq!(w.next().0, IGNORED, "{how}: the COMMIT of a transaction a timeout failed");
    w.send(msg(RESET, vec![]));
    assert_eq!(w.next().0, SUCCESS, "{how}: RESET");
    assert_eq!(
        one(w, "MATCH (b:Before) RETURN count(b) AS n"),
        Value::Int(0),
        "{how}: the failed transaction's write survived"
    );
    assert_eq!(one(w, "RETURN 2 AS n"), Value::Int(2), "{how}: usable after the transaction");
}

#[test]
fn a_timed_out_statement_fails_its_transaction_and_leaves_its_session_usable_in_process_and_over_bolt() {
    let _serial = serial();
    // No authentication, the harness's TLS for the socket, and a statement
    // timeout of a second: under a security configuration the file's
    // `[limits]` decides it, in whole seconds, and `statement_timeout` is
    // not read.
    let sec = SecurityConfig::parse(&format!(
        "{}\n[limits]\nstatement_timeout_seconds = 1\n",
        pki().unauthenticated_config()
    ))
    .expect("the test configuration parses");
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            workers: 2,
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
    assert!(served.tls(), "the database is served over TLS");
    let addr = served.local_addr();
    times_out(&mut in_process(&host, none()), "in-process");
    times_out(&mut socket(addr, none()), "over Bolt");
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

// ─── Requirement 4: the worker share and a lone realm ───────────────────────

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Secrets(PathBuf);

impl Drop for Secrets {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An authenticating database of `workers` serving one realm, with alice
/// reading it.
fn one_realm(workers: usize) -> (Host, Secrets) {
    let d = Secrets(std::env::temp_dir().join(format!(
        "engram-srv-lone-realm-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )));
    let _ = std::fs::remove_dir_all(&d.0);
    std::fs::create_dir_all(&d.0).expect("dir");
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let file = d.0.join("alice.phc");
    std::fs::write(&file, format!("{phc}\n")).expect("write");
    let text = format!(
        "[[auth.local]]\nsubject = \"alice\"\nverifier = \"file:{}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n",
        file.display().to_string().replace('\\', "/")
    );
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            workers,
            security: Some(Arc::new(SecurityConfig::parse(&text).expect("the test configuration parses"))),
            read_timeout: None,
            ..ServerConfig::default()
        },
        HostOptions::default(),
    )
    .expect("the host boots");
    (host, d)
}

fn alice() -> Vec<u8> {
    msg(
        LOGON,
        vec![map(&[("scheme", s("basic")), ("principal", s("alice")), ("credentials", s("pw"))])],
    )
}

/// A product of two lists of `n` none of which passes its filter: `n²` rows,
/// counted.
fn bounded(n: u32) -> String {
    format!("UNWIND range(1, {n}) AS a UNWIND range(1, {n}) AS b WITH a, b WHERE a + b < 0 RETURN count(*) AS n")
}

#[test]
fn a_lone_in_process_caller_on_one_worker_is_answered_at_once() {
    let _serial = serial();
    let (host, _d) = one_realm(1);
    let held = engram_server::counters::TURNS_HELD_AT_A_REALMS_SHARE.load(Ordering::Relaxed);
    let mut c = in_process(&host, alice());
    for i in 0..50 {
        assert_eq!(one(&mut c, &format!("RETURN {i} AS n")), Value::Int(i));
    }
    assert_eq!(
        engram_server::counters::TURNS_HELD_AT_A_REALMS_SHARE.load(Ordering::Relaxed),
        held,
        "a lone realm's session was held at its share of one worker"
    );
    drop(c);
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// Two workers and one realm: two of its sessions' statements run at once,
/// so the two together take about as long as one.
#[test]
fn two_workers_run_two_statements_of_one_realm_at_once() {
    let _serial = serial();
    let (host, _d) = one_realm(2);
    let (mut a, mut b) = (in_process(&host, alice()), in_process(&host, alice()));
    // A statement that runs long enough to see the overlap: its size is
    // found on this machine, in this build.
    let mut n = 500;
    let alone = loop {
        let started = Instant::now();
        assert_eq!(one(&mut a, &bounded(n)), Value::Int(0));
        let took = started.elapsed();
        if took >= Duration::from_millis(800) || n >= 64_000 {
            break took;
        }
        n *= 2;
    };
    let started = Instant::now();
    a.send(run(&bounded(n)));
    b.send(run(&bounded(n)));
    for w in [&mut a as &mut dyn Wire, &mut b] {
        assert_eq!(tags(w, 3), vec![SUCCESS, RECORD, SUCCESS]);
    }
    let together = started.elapsed();
    assert!(
        together < alone * 7 / 4,
        "two statements of one realm took {together:?} on two workers, one alone {alone:?}: they did not run at once"
    );
    drop((a, b));
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}
