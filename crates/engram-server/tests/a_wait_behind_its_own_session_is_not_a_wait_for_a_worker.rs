//! A statement's wait behind its own session's earlier statements is not
//! counted as a wait for an engine worker (ledger L-2331).
//!
//! a loaded server read a `queue` phase of seconds as reads starved of a
//! worker, and named one with four of five workers free. The worker took a
//! message's whole wait, from its bytes reaching the reader to a worker
//! feeding them, as the queue: but a message that comes while its session's
//! turn runs waits for that turn, on no worker's account. Held here over a
//! real connection: a read sent while its session's slow write runs is
//! counted behind its session, and the queue it is counted takes none of it.

#![allow(clippy::disallowed_methods)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const HELLO: u8 = 0x01;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// A write slow enough on any machine that a read sent after it is still
/// waiting when it ends.
const SLOW_WRITE: &str = "UNWIND range(1, 60000) AS i CREATE (:Slow {i: i})";

/// A server, stopped when it is dropped: authentication off and the
/// harness's TLS, as a deployment's, with two engine workers.
struct Served {
    host: Host,
    handle: ServerHandle,
    port: u16,
}

impl Served {
    fn start() -> Served {
        let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
        let cfg = ServerConfig {
            security: Some(Arc::new(sec)),
            workers: 2,
            ..ServerConfig::default()
        };
        let host = Host::start(
            move || (Store::new(), Realm(1), Namespace(1)),
            cfg,
            HostOptions {
                stop_poll: Duration::from_millis(25),
                ..HostOptions::default()
            },
        )
        .expect("the server boots");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = host.serve(listener).expect("serve");
        Served { host, handle, port }
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.handle.shutdown(Duration::from_secs(10));
        let _ = self.host.shutdown(Duration::from_secs(10));
    }
}

/// The counter `prefix` names, from the metrics as they read now.
fn metric(prefix: &str) -> u64 {
    engram_server::metrics::render(None)
        .lines()
        .find(|l| l.starts_with(prefix))
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("no metric {prefix}"))
}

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
        other => panic!("{what}: expected 0x{tag:02X}, got {other:?}"),
    }
}

/// RUN `query` and PULL everything.
fn run(query: &str) -> Vec<u8> {
    let mut bytes = msg(RUN, vec![Pack::Value(s(query)), map(&[]), map(&[])]);
    bytes.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

/// A statement's answer read to its end: its RUN's SUCCESS, its records and
/// its PULL's SUCCESS.
fn answered(sock: &mut Stream, what: &str) {
    expect(sock, SUCCESS, what);
    loop {
        match read_one(sock) {
            Some((RECORD, _)) => {}
            Some((SUCCESS, _)) => return,
            other => panic!("{what}: {other:?}"),
        }
    }
}

/// A connection logged on with no credential, as the harness's server takes.
fn open(port: u16) -> Stream {
    let mut sock = engram_test_tls::stream(format!("127.0.0.1:{port}")).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(60))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("the version");
    sock.write_all(&msg(HELLO, vec![map(&[("user_agent", s("behind-test/1"))])])).expect("hello");
    expect(&mut sock, SUCCESS, "HELLO");
    sock.write_all(&msg(LOGON, vec![map(&[("scheme", s("none"))])])).expect("logon");
    expect(&mut sock, SUCCESS, "LOGON");
    sock
}

#[test]
fn a_read_sent_while_its_session_writes_waits_behind_it_and_not_for_a_worker() {
    let server = Served::start();
    let mut sock = open(server.port);
    sock.write_all(&run("RETURN 1 AS one")).expect("a first read");
    answered(&mut sock, "a first read");
    let queue = || metric("engram_statement_phase_micros_total{kind=\"read\",phase=\"queue\"}");
    let behind = || metric("engram_statement_phase_micros_total{kind=\"read\",phase=\"behind\"}");
    let (queue_before, behind_before) = (queue(), behind());

    // The write, and then, in a write of its own while the write runs, the
    // read: the reader queues the read's bytes apart, and they wait for the
    // session's turn. The other engine worker stands free throughout.
    let started = Instant::now();
    sock.write_all(&run(SLOW_WRITE)).expect("the write is sent");
    std::thread::sleep(Duration::from_millis(50));
    sock.write_all(&run("RETURN 2 AS two")).expect("the read is sent");
    answered(&mut sock, "the write");
    let wrote_for = started.elapsed();
    answered(&mut sock, "the read");
    assert!(wrote_for >= Duration::from_millis(250), "the write took {wrote_for:?}: too quick to hold the read");

    let waited_behind = behind() - behind_before;
    let waited_for_a_worker = queue() - queue_before;
    // The read came 50 ms into the write and waited the rest of it behind
    // the write; none of that is a wait for a worker.
    let rest = wrote_for.as_micros().saturating_sub(50_000);
    assert!(
        u128::from(waited_behind) * 2 >= rest,
        "the read waited {waited_behind} us behind its session over the {rest} us the write ran after it came"
    );
    assert!(
        waited_for_a_worker < 100_000,
        "the read was counted {waited_for_a_worker} us waiting for a worker, with one free throughout"
    );
}
