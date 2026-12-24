#![allow(clippy::disallowed_methods)]
//! The connections the accept loop refuses — past `--max-connections`, or
//! past the gate on connections that have not logged on — are answered by
//! name, one at a time, by one thread. One that waits for its turn holds a
//! socket, so what waits is bounded as connections that have not logged on
//! are: at most `unauthenticated_per_source` refusals from one source and
//! `unauthenticated_connections` in all, none for longer than the two seconds
//! a refusal is given to say something. One past those is closed at once,
//! unanswered. Before, as many refusals as `max_connections` waited, each
//! given its two seconds in turn: one source that connected and said nothing
//! held hundreds of sockets for minutes.
//!
//! One test in this file: it reads process-wide counters.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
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

/// The refusals one source may have waiting, and the connections it may
/// hold that have not logged on.
const SHARE: usize = 2;

/// How many connections the flood opens past the gate.
const FLOOD: usize = 12;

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

/// What became of a connection that negotiated and said HELLO.
#[derive(Debug)]
enum Admission {
    /// Admitted: its HELLO answered with SUCCESS.
    In,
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
        Some((0x70, _)) => Admission::In,
        Some((0x7F, m)) => match m.get("code") {
            Some(Value::Str(code)) => Admission::Refused(code.clone()),
            _ => Admission::Closed,
        },
        _ => Admission::Closed,
    }
}

/// A connection to `addr` that says nothing: not a TLS client, nor anything
/// else — a peer that holds a socket open and waits.
fn silent(addr: SocketAddr) -> TcpStream {
    TcpStream::connect(addr).expect("connect")
}

/// How long after `since` the server closed `sock`, reading what it sent
/// meanwhile; `None` if it held it for a minute.
fn closed_after(mut sock: TcpStream, since: Instant) -> Option<Duration> {
    sock.set_read_timeout(Some(Duration::from_secs(60))).expect("timeout");
    let mut buf = [0u8; 4096];
    loop {
        match sock.read(&mut buf) {
            Ok(0) => return Some(since.elapsed()),
            Ok(_) => {}
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return None,
            Err(_) => return Some(since.elapsed()),
        }
    }
}

/// Wait until `f` holds, for at most `within`.
fn until(within: Duration, what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + within;
    while !f() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_silent_source_past_its_share_of_the_waiting_refusals_is_closed_at_once() {
    let dir = std::env::temp_dir().join(format!("engram-srv-refusals-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(dir.join("alice.phc"), phc).expect("write");
    let verifier = format!("file:{}", dir.join("alice.phc").display()).replace('\\', "/");
    // The connections that hold the gate are given two minutes to log on, so
    // the gate stays full for the whole test.
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nunauthenticated_connections = 4\nunauthenticated_per_source = {SHARE}\nlogin_deadline_secs = 120\n\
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
        read_timeout: Some(Duration::from_secs(120)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while engram_test_tls::stream(addr).is_err() {
        assert!(Instant::now() < deadline, "the server never served");
        std::thread::sleep(Duration::from_millis(20));
    }
    until(Duration::from_secs(10), "the probe's slot was never freed", || {
        counters::PREAUTH_SLOTS_HELD.load(Ordering::Relaxed) == 0
    });

    // Two connections that say nothing hold the source's share of the gate.
    let held: Vec<TcpStream> = (0..SHARE).map(|_| silent(addr)).collect();
    until(Duration::from_secs(10), "the silent connections were not admitted", || {
        counters::PREAUTH_SLOTS_HELD.load(Ordering::Relaxed) == SHARE as u64
    });

    // Twelve more that say nothing are refused at the gate. The one being
    // answered is given two seconds, and two more may wait their turn for at
    // most two seconds: the rest are closed at once.
    let refused_before = counters::PREAUTH_REFUSED.load(Ordering::Relaxed);
    let without_room_before = counters::REFUSALS_CLOSED_WITHOUT_ROOM.load(Ordering::Relaxed);
    let started = Instant::now();
    let flood: Vec<TcpStream> = (0..FLOOD).map(|_| silent(addr)).collect();
    let closed: Vec<Option<Duration>> = std::thread::scope(|scope| {
        let waits: Vec<_> = flood.into_iter().map(|s| scope.spawn(move || closed_after(s, started))).collect();
        waits.into_iter().map(|w| w.join().expect("the reader")).collect()
    });
    let longest = closed.iter().map(|c| c.unwrap_or(Duration::MAX)).max().unwrap_or_default();
    assert!(
        longest < Duration::from_secs(6),
        "a connection refused at the gate that said nothing was held for {longest:?}, past the two seconds it may \
         wait and the two it is given: {closed:?}"
    );
    let at_once = closed.iter().filter(|c| c.is_some_and(|d| d < Duration::from_secs(1))).count();
    assert!(
        at_once >= FLOOD - SHARE - 1,
        "{at_once} of {FLOOD} refused connections past the source's share of the waiting refusals were closed at \
         once: {closed:?}"
    );
    assert!(
        counters::PREAUTH_REFUSED.load(Ordering::Relaxed) >= refused_before + FLOOD as u64,
        "the flood was not refused at the gate"
    );
    // An operator sees them: closed for want of room, and the rest closed
    // unanswered once they had said nothing in time, or waited past theirs.
    let without_room = counters::REFUSALS_CLOSED_WITHOUT_ROOM.load(Ordering::Relaxed) - without_room_before;
    assert!(
        without_room >= (FLOOD - SHARE - 1) as u64,
        "{without_room} refusals counted as closed for want of room"
    );
    assert!(
        counters::REFUSALS_UNANSWERED.load(Ordering::Relaxed) + counters::REFUSALS_CLOSED_AFTER_WAITING.load(Ordering::Relaxed)
            >= 1,
        "the refusals that waited were not counted"
    );

    // Once they are gone, a client from the source is refused by name again:
    // the gate is still full.
    let named_before = counters::CONNECTIONS_REFUSED_BY_NAME.load(Ordering::Relaxed);
    match admission(addr) {
        Admission::Refused(code) => assert_eq!(code, "Neo.TransientError.General.ConnectionLimitExceeded"),
        other => panic!("a refusal at the gate was not answered by name once the flood had gone: {other:?}"),
    }
    until(Duration::from_secs(5), "the refusal by name was not counted", || {
        counters::CONNECTIONS_REFUSED_BY_NAME.load(Ordering::Relaxed) > named_before
    });
    // And once the silent connections close, the source is served.
    drop(held);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Admission::In = admission(addr) {
            break;
        }
        assert!(Instant::now() < deadline, "the source was not served once its connections closed");
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
