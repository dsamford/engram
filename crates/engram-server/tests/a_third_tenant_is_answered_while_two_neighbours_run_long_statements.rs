// Real sockets, threads and a real clock: whether two tenants' statements
// hold up a third's is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A realm's share of the engine workers counts every tenant's realm served
//! (remediation plan G4-fair-share), over a real socket.
//!
//! With B tenants' realms served, each runs on at most
//! max(1, ⌊(workers − 1)/(B − 1)⌋) workers at once, so any B − 1 of them
//! leave the last a worker. A share of `workers − 1` whatever the realms served kept
//! one realm from holding every worker, but not two: on four workers, two
//! neighbours running statements that do not end took three and one, and a
//! third tenant logging on after them was never answered. A share counted
//! from the realms busy alone would leave the same gap, since a statement
//! already running is never taken back: the first two realms to be busy
//! would have had every worker before the third came.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

/// A statement that streams for longer than any test waits: 2.7 × 10¹⁰ rows
/// of a product of three lists, none of which satisfies its filter, so it
/// holds its worker and answers nothing until its client goes away.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

/// How long the third realm's `RETURN 1` may take at the 99th percentile
/// while its neighbours' statements run: G4's bound. A debug build on a
/// loaded machine answers in milliseconds; a worker held by a neighbour never
/// answers.
const P99_BOUND: Duration = Duration::from_millis(500);

/// How long any one reply may take before the test calls it a stall.
const PATIENCE: Duration = Duration::from_secs(10);

/// The engine workers, and the slow statements each neighbour starts.
const WORKERS: usize = 4;

struct Dirs(PathBuf);

impl Dirs {
    fn new() -> Dirs {
        let root = std::env::temp_dir().join(format!("engram-srv-third-tenant-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "secrets"] {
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

/// Three tenants: realm 1 (the default coordinate), read by `alice`; realm
/// 2, read by `bob`; and realm 3, read by `carol`. An audit trail is kept, so
/// a LOGON's answer waits for its record, as a default install's does, and
/// the harness's TLS is served.
fn config(d: &Dirs) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("secrets/pw.phc"), format!("{phc}\n")).expect("write");
    let verifier = format!("'file:{}'", d.p("secrets/pw.phc").display());
    let mut text = format!(
        "[auth]\nadmin_step_up = false\nunauthenticated_per_source = 64\n\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n\n\
         [[namespace]]\nrealm = 2\nnamespace = 1\n\n\
         [[namespace]]\nrealm = 3\nnamespace = 1\n\n\
         {}\n",
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        pki().tls_section(),
    );
    for (who, realm) in [("alice", 1), ("bob", 2), ("carol", 3)] {
        text.push_str(&format!(
            "[[auth.role]]\nname = \"reader{realm}\"\n\
             [[auth.grant]]\nrole = \"reader{realm}\"\naction = \"read\"\nresource = \"realm:{realm}\"\n\
             [[auth.local]]\nsubject = \"{who}\"\nverifier = {verifier}\nrealms = [{realm}]\nroles = [\"reader{realm}\"]\n"
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

fn serve(d: &Dirs) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        workers: WORKERS,
        security: Some(Arc::new(config(d))),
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
/// timeout — a worker that never answered.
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
        None => panic!("{what}: no answer within {PATIENCE:?} — every worker is held by a neighbour's statement"),
    }
}

/// A connection logged on as `who`, over TLS. The server's reader completes
/// the handshake, never a worker, so a neighbour holding every worker would
/// first show as the Bolt handshake's answer not coming.
fn open(addr: SocketAddr, who: &str) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(PATIENCE)).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v)
        .expect("the version: no answer to the handshake — every worker is held by a neighbour's statement");
    sock.write_all(&msg(HELLO, vec![map(&[("user_agent", s("third-tenant-test/1"))])])).expect("hello");
    expect(&mut sock, SUCCESS, "HELLO");
    sock.write_all(&msg(
        LOGON,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    expect(&mut sock, SUCCESS, "LOGON");
    sock
}

/// RUN `query`, and PULL everything.
fn run(query: &str) -> Vec<u8> {
    let mut bytes = msg(RUN, vec![Pack::Value(s(query)), map(&[]), map(&[])]);
    bytes.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

/// The rows of a statement that answers.
fn answered(sock: &mut Stream, query: &str) -> Vec<Vec<Value>> {
    sock.write_all(&run(query)).expect("run");
    expect(sock, SUCCESS, query);
    let mut rows = Vec::new();
    loop {
        match read_one(sock) {
            Some((RECORD, f)) => rows.push(match f.into_iter().next() {
                Some(Value::List(l)) => l.to_vec(),
                other => panic!("a record of {other:?}"),
            }),
            Some((SUCCESS, _)) => return rows,
            other => panic!("{query}: {other:?}"),
        }
    }
}

/// Whether nothing has come back on `sock` and its connection is still
/// open: its statement is still running, or still waiting for a worker.
fn unanswered(sock: &mut Stream) -> bool {
    matches!(sock.answered_within(Duration::from_millis(50)), Ok(false))
}

/// Workers 4; realms 1 and 2 each start four statements that do not end,
/// realm 1's first; then realm 3 logs on, and its `RETURN 1`'s 99th
/// percentile stays under [`P99_BOUND`]. None of the neighbours' statements
/// was answered meanwhile: nothing stopped them to make room.
#[test]
fn a_third_tenant_is_answered_while_two_neighbours_run_long_statements() {
    let d = Dirs::new();
    let addr = serve(&d);
    let mut one: Vec<Stream> = (0..WORKERS).map(|_| open(addr, "alice")).collect();
    let mut two: Vec<Stream> = (0..WORKERS).map(|_| open(addr, "bob")).collect();
    for sock in one.iter_mut().chain(two.iter_mut()) {
        sock.write_all(&run(SLOW)).expect("the slow statement");
        // In turn, so realm 1's are under way before realm 2's come.
        std::thread::sleep(Duration::from_millis(20));
    }
    // Long enough for every worker that can take one to be inside it.
    std::thread::sleep(Duration::from_millis(300));

    let t = Instant::now();
    let mut third = open(addr, "carol");
    assert!(
        t.elapsed() < Duration::from_secs(2),
        "realm 3's LOGON took {:?} beside its neighbours' statements",
        t.elapsed()
    );
    let mut took: Vec<Duration> = (0..100)
        .map(|_| {
            let t = Instant::now();
            assert_eq!(answered(&mut third, "RETURN 1"), vec![vec![Value::Int(1)]]);
            t.elapsed()
        })
        .collect();
    took.sort();
    let p99 = took[took.len() * 99 / 100 - 1];
    assert!(
        p99 < P99_BOUND,
        "realm 3's RETURN 1 took {p99:?} at p99 (max {:?}) beside realms 1 and 2's statements on {WORKERS} workers",
        took[took.len() - 1]
    );
    for (realm, socks) in [(1, &mut one), (2, &mut two)] {
        for (i, sock) in socks.iter_mut().enumerate() {
            assert!(unanswered(sock), "realm {realm}'s slow statement {i} was answered: it did not hold its place");
        }
    }
}
