#![allow(clippy::disallowed_methods)]
//! Before authentication a connection is cheap to refuse and expensive to
//! hold (security milestone §4.2, §5.2): unauthenticated connections have a
//! cap of their own inside `max_connections`, and a source a share of it, so
//! a flood that never authenticates cannot take the slots authenticated
//! clients need. Authenticating frees the slot at once; so does closing.
//! The connections are TLS sessions, as a deployment's are: a slot is taken
//! at accept, before the TLS handshake, and one refused there is refused by
//! name — negotiated, and its HELLO answered with
//! `Neo.TransientError.General.ConnectionLimitExceeded` — and closed.
//!
//! One test in this file: it reads a process-wide counter.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, counters, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Refused, Stream, pki};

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
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
}

/// The next reply's tag and first field as a map; `None` once the
/// connection has ended.
fn try_reply(sock: &mut Stream) -> Option<(u8, BTreeMap<String, Value>)> {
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
            let m = match fields.into_iter().next().map(|f| f.into_value()) {
                Some(Ok(Value::Map(m))) => m,
                _ => BTreeMap::new(),
            };
            return Some((tag, m));
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

fn read_tag(sock: &mut Stream) -> u8 {
    try_reply(sock).expect("a reply").0
}

/// What became of a connection.
#[derive(Debug)]
enum Admission {
    /// Handshaken, TLS's and then Bolt's, and its HELLO answered.
    In(Box<Stream>),
    /// Refused by name, its HELLO answered with this code.
    Refused(String),
    /// Ended without a word.
    Closed,
}

/// Connect, handshake and HELLO.
fn admission(addr: SocketAddr) -> Admission {
    let mut s = match engram_test_tls::handshake(addr, pki().client_config()) {
        Ok(s) => s,
        Err(refusal) => match refusal.kind {
            Refused::Unreachable(e) => panic!("connect: {e}"),
            _ => return Admission::Closed,
        },
    };
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let mut v = [0u8; 4];
    if s.write_all(&DRIVER_HANDSHAKE).is_err() || s.read_exact(&mut v).is_err() {
        return Admission::Closed;
    }
    if s.write_all(&msg(0x01, vec![map(&[])])).is_err() {
        return Admission::Closed;
    }
    match try_reply(&mut s) {
        Some((0x70, _)) => Admission::In(Box::new(s)),
        Some((0x7F, m)) => match m.get("code") {
            Some(Value::Str(code)) => Admission::Refused(code.clone()),
            _ => Admission::Closed,
        },
        _ => Admission::Closed,
    }
}

/// The connection if the server admitted it.
fn admitted(addr: SocketAddr) -> Option<Stream> {
    match admission(addr) {
        Admission::In(s) => Some(*s),
        _ => None,
    }
}

/// That a connection is refused, and by name: the gate's refusal.
fn refused_by_name(addr: SocketAddr, why: &str) {
    match admission(addr) {
        Admission::Refused(code) => {
            assert_eq!(code, "Neo.TransientError.General.ConnectionLimitExceeded", "{why}")
        }
        other => panic!("{why}: {other:?}"),
    }
}

/// Poll `admitted` until it succeeds, for a slot freed by a close the server
/// learns of asynchronously.
fn admitted_within(addr: SocketAddr, within: Duration) -> Option<Stream> {
    let deadline = Instant::now() + within;
    loop {
        if let Some(s) = admitted(addr) {
            return Some(s);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// LOGON on a connection [`admission`] has said HELLO on.
fn authenticate(s: &mut Stream) {
    s.write_all(&msg(
        0x6A,
        vec![map(&[
            ("scheme", Value::Str("basic".into())),
            ("principal", Value::Str("alice".into())),
            ("credentials", Value::Str("pw".into())),
        ])],
    ))
    .expect("logon");
    assert_eq!(read_tag(s), 0x70, "alice logs on");
}

fn run_ok(s: &mut Stream) {
    let mut b = msg(0x10, vec![Pack::Value(Value::Str("RETURN 1".into())), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    s.write_all(&b).expect("run");
    assert_eq!(read_tag(s), 0x70);
    loop {
        let t = read_tag(s);
        if t != 0x71 {
            assert_eq!(t, 0x70);
            return;
        }
    }
}

#[test]
fn an_unauthenticated_flood_leaves_slots_for_authenticated_clients() {
    let dir = std::env::temp_dir().join(format!("engram-srv-flood-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(dir.join("alice.phc"), phc).expect("write");
    let verifier = format!("file:{}", dir.join("alice.phc").display()).replace('\\', "/");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nunauthenticated_connections = 3\nunauthenticated_per_source = 3\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"{verifier}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n{}",
        pki().tls_section(),
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(30)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    let before = counters::PREAUTH_REFUSED.load(Ordering::Relaxed);

    // The flood: three connections that never authenticate take every
    // unauthenticated slot, and a fourth is refused at accept.
    let deadline = Instant::now() + Duration::from_secs(10);
    let first = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => {
                drop(s);
                break admitted_within(addr, Duration::from_secs(5)).expect("the first is admitted");
            }
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    let mut flood = vec![first];
    for _ in 0..2 {
        flood.push(admitted_within(addr, Duration::from_secs(5)).expect("admitted under the cap"));
    }
    refused_by_name(addr, "a fourth unauthenticated connection was not refused by name");
    assert!(counters::PREAUTH_REFUSED.load(Ordering::Relaxed) > before);

    // Authenticating frees the slot at once — the LOGON's SUCCESS is not sent
    // before it is freed — and an authenticated session is outside the cap.
    let mut alice = flood.pop().expect("one");
    authenticate(&mut alice);
    let mut next = admitted(addr).expect("the slot alice freed is available immediately");
    run_ok(&mut alice);
    refused_by_name(addr, "the cap is still three");

    // A flood connection that closes frees its slot too.
    drop(flood.pop());
    let mut last = admitted_within(addr, Duration::from_secs(5)).expect("a closed connection's slot is freed");
    // Everyone who authenticates gets in, whatever the flood holds.
    authenticate(&mut next);
    authenticate(&mut last);
    run_ok(&mut next);
    run_ok(&mut last);
    run_ok(&mut alice);
    let _ = std::fs::remove_dir_all(&dir);
}
