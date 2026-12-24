// Real sockets, threads and a real clock: what an idle connection costs the
// process in CPU time is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A listener the caller left non-blocking (the library session's v0.3
//! review, finding #7). `Host::serve` takes the caller's `TcpListener` as it
//! is: a non-blocking one returned from `accept` at once with nothing to
//! accept, and the accept loop went round again; and on Windows every socket
//! it accepts is non-blocking too, so each connection's reader, finding
//! nothing to read, did the same — a core each, for as long as the
//! connection was open and idle. The accept loop now makes the listener, and
//! every socket it accepts, blocking.
//!
//! A test of its own, in a process of its own: what it measures is the whole
//! process's CPU time.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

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

/// The next message's tag and first field, or `None` when the connection
/// closed first.
fn read_one(sock: &mut Stream) -> Option<(u8, Option<Value>)> {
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
            return Some((tag, fields.into_iter().next().and_then(|f| f.into_value().ok())));
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

/// A connection at Ready.
fn open(addr: SocketAddr) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[("user_agent", Value::Str("spin-test/1".into()))])])).expect("hello");
    assert_eq!(read_one(&mut sock).map(|m| m.0), Some(0x70), "HELLO");
    sock.write_all(&msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])])).expect("logon");
    assert_eq!(read_one(&mut sock).map(|m| m.0), Some(0x70), "LOGON");
    sock
}

/// `RETURN n`, answered: `n` back, or a panic saying what came instead.
fn returns(sock: &mut Stream, n: i64) {
    let mut bytes = msg(0x10, vec![Pack::Value(Value::Str(format!("RETURN {n} AS n"))), map(&[]), map(&[])]);
    bytes.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&bytes).expect("run");
    assert_eq!(read_one(sock).map(|m| m.0), Some(0x70), "RUN");
    match read_one(sock) {
        Some((0x71, Some(Value::List(row)))) => assert_eq!(row.first(), Some(&Value::Int(n))),
        other => panic!("RETURN {n} answered {other:?}"),
    }
    assert_eq!(read_one(sock).map(|m| m.0), Some(0x70), "PULL");
}

/// This process's CPU time so far — user and system — or `None` where the
/// test cannot read it.
fn cpu_time() -> Option<Duration> {
    if cfg!(windows) {
        let out = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("(Get-Process -Id {}).TotalProcessorTime.TotalMilliseconds", std::process::id()),
            ])
            .output()
            .ok()?;
        let ms: f64 = String::from_utf8_lossy(&out.stdout).trim().replace(',', ".").parse().ok()?;
        return Some(Duration::from_secs_f64(ms / 1000.0));
    }
    // Linux: utime and stime, the 12th and 13th fields after the command
    // name, at the usual 100 ticks a second.
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let f: Vec<&str> = stat[stat.rfind(')')? + 2..].split_whitespace().collect();
    let ticks: u64 = f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?;
    Some(Duration::from_millis(ticks * 10))
}

#[test]
fn a_connection_accepted_from_a_non_blocking_listener_waits_without_spinning() {
    // Authentication off and the harness's TLS, as a deployment's database is
    // configured: the idle connection's reader is the TLS reader.
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            workers: 1,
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
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("non-blocking");
    let served = host.serve(listener).expect("serve");
    assert!(served.tls(), "the listener serves TLS");
    let mut sock = open(served.local_addr());
    returns(&mut sock, 1);
    std::thread::sleep(Duration::from_millis(200));
    let Some(before) = cpu_time() else {
        eprintln!("this platform's CPU time is not readable here: nothing to measure");
        return;
    };
    let idle = Duration::from_secs(2);
    std::thread::sleep(idle);
    let used = cpu_time().expect("read once, read again").saturating_sub(before);
    assert!(
        used < idle / 2,
        "an idle database with one idle connection used {used:?} of CPU in {idle:?}: its accept loop or \
         its reader spun on a non-blocking socket"
    );
    returns(&mut sock, 2);
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}
