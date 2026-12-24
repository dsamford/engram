// Real sockets, threads and a real clock: whether a connection's reader
// thread ends, and gives its place back, is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A connection's reader holds back what it reads while the engine is behind
//! it: it parks once the bytes it has queued for its session reach
//! `max_inflight_bytes`, and the worker that takes each message gives its
//! length back. A session the wire refused is dropped at once, and what its
//! reader had queued behind the refusal reached a worker with no session to
//! feed it to — and was skipped without its length given back. A reader
//! parked on that credit never woke: its thread, and its connection's place
//! under `max_connections`, were held until the process ended. The credit is
//! now given back for every message a worker takes, whether its session is
//! there or not (remediation plan G4-fair-share, F123). The connections are
//! TLS sessions, as a deployment's are.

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

/// A statement that streams for longer than any test waits: it holds the one
/// worker until its client goes away.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

/// What a connection's reader may have queued for its session before it
/// parks: one read's worth, so the bytes read behind the refusal fill it.
const MAX_INFLIGHT: usize = 16 * 1024;

/// Two connections: the one holding the worker, and the one refused.
const MAX_CONNECTIONS: usize = 2;

/// How long the connections' places may take to come back.
const PATIENCE: Duration = Duration::from_secs(10);

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

const HELLO: u8 = 0x01;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;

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

/// The next message's tag, or `None` when nothing whole came first.
fn read_tag(sock: &mut Stream) -> Option<u8> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).ok()?;
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return Some(tag);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

/// A server with one engine worker, its connections' readers parking at
/// [`MAX_INFLIGHT`], and room for [`MAX_CONNECTIONS`] connections, with
/// authentication off and the harness's TLS.
fn serve() -> SocketAddr {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        max_connections: MAX_CONNECTIONS,
        max_inflight_bytes: MAX_INFLIGHT,
        read_timeout: Some(Duration::from_secs(60)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

fn connect(addr: SocketAddr) -> Stream {
    let deadline = Instant::now() + PATIENCE;
    loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => {
                s.set_read_timeout(Some(PATIENCE)).expect("timeout");
                return s;
            }
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => panic!("connect: {e}"),
        }
    }
}

/// Whether a new connection is served: accepted, and its handshake answered.
/// One refused at the cap is closed as it is accepted, before its TLS
/// handshake.
fn served(addr: SocketAddr) -> Option<Stream> {
    let mut sock = engram_test_tls::handshake(addr, pki().client_config()).ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    sock.write_all(&DRIVER_HANDSHAKE).ok()?;
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).ok()?;
    Some(sock)
}

#[test]
fn a_dropped_sessions_parked_reader_is_released() {
    let addr = serve();

    // The one worker, held by a statement that does not end.
    let mut holder = connect(addr);
    holder.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    holder.read_exact(&mut v).expect("the version");
    holder
        .write_all(&msg(HELLO, vec![map(&[("user_agent", Value::Str("credit-test/1".into()))])]))
        .expect("hello");
    assert_eq!(read_tag(&mut holder), Some(SUCCESS), "HELLO");
    holder
        .write_all(&msg(LOGON, vec![map(&[("scheme", Value::Str("none".into()))])]))
        .expect("logon");
    assert_eq!(read_tag(&mut holder), Some(SUCCESS), "LOGON");
    let mut slow = msg(RUN, vec![Pack::Value(Value::Str(SLOW.into())), map(&[]), map(&[])]);
    slow.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    holder.write_all(&slow).expect("the slow statement");
    std::thread::sleep(Duration::from_millis(300));
    holder.set_read_timeout(Some(Duration::from_millis(1))).expect("timeout");
    let mut b = [0u8; 1];
    assert!(
        matches!(holder.read(&mut b), Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
        "the slow statement answered, so it holds no worker"
    );

    // A connection whose first bytes the wire refuses — an HTTP request on
    // the Bolt port — read on their own, and then more than its reader may
    // queue: its reader parks behind the refusal while the worker is held.
    let mut refused = connect(addr);
    refused.write_all(b"GET ").expect("the refused bytes");
    std::thread::sleep(Duration::from_millis(200));
    // The connection moves to the thread that floods it: a TLS session is
    // one state, which two handles cannot share.
    refused.set_write_timeout(Some(PATIENCE)).expect("timeout");
    let flooding = std::thread::spawn(move || {
        // Refused once the server closes the connection: what matters is
        // what the reader read before then.
        let _ = refused.write_all(&vec![b'x'; 256 * 1024]);
        // The refused connection is closed.
        refused.closed_within(PATIENCE)
    });
    std::thread::sleep(Duration::from_millis(300));

    // The worker is let go: the refused session is dropped, and every message
    // its reader queued behind the refusal reaches a worker with no session.
    drop(holder);

    let closed = flooding.join().expect("the flooding thread");
    assert!(closed, "the refused connection was never closed");

    // And both places under `max_connections` come back: the holder's, and
    // the refused connection's, whose reader ends rather than parking on a
    // credit nothing gives back.
    let deadline = Instant::now() + PATIENCE;
    loop {
        let first = served(addr);
        let second = first.as_ref().and_then(|_| served(addr));
        if first.is_some() && second.is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "a connection's place was not given back within {PATIENCE:?}: the reader of the session the wire \
             refused is parked on credit for bytes a worker skipped without giving it back, and holds its place \
             under max_connections"
        );
        drop((first, second));
        std::thread::sleep(Duration::from_millis(100));
    }
}
