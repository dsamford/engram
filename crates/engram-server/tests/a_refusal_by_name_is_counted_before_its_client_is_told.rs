#![allow(clippy::disallowed_methods)]
//! A connection refused by name at the connection cap is counted before its
//! client is told (ledger L-1789).
//!
//! The thread that refuses the connections past `--max-connections` answers
//! each one's first message with `ConnectionLimitExceeded` and closes it. It
//! counted the refusal in `CONNECTIONS_REFUSED_BY_NAME` once the answer and
//! the close were written: a client that read its refusal and then the
//! count could find it not counted yet, the race L-1541 and L-1728 closed for
//! the TLS refusals. Here each refusal's count is read the moment its client
//! has read the refusal, a hundred times, over the shared TLS harness.
//!
//! One test in this file: it reads process-wide counters.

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

fn empty() -> Pack {
    Pack::Value(Value::Map(BTreeMap::new()))
}

/// The next reply's tag and its `code`, if it has one.
fn reply(sock: &mut Stream) -> (u8, Option<String>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("a reply");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            let code = match fields.into_iter().next().map(|f| f.into_value()) {
                Some(Ok(Value::Map(m))) => match m.get("code") {
                    Some(Value::Str(c)) => Some(c.clone()),
                    _ => None,
                },
                _ => None,
            };
            return (tag, code);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("a chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// Connect, negotiate and say HELLO: the reply.
fn hello(addr: SocketAddr) -> (u8, Option<String>) {
    let mut s = engram_test_tls::stream(addr).expect("the TLS handshake");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    s.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("the version");
    s.write_all(&msg(0x01, vec![empty()])).expect("hello");
    reply(&mut s)
}

#[test]
fn a_refusal_at_the_connection_cap_is_counted_before_its_client_reads_it() {
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\nunauthenticated_connections = 512\nunauthenticated_per_source = 512\n\n{}",
        pki().tls_section()
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        // The held connection stays for the whole test, however slow the host.
        read_timeout: None,
        max_connections: 1,
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut held = loop {
        if let Ok(s) = engram_test_tls::stream(addr) {
            break s;
        }
        assert!(Instant::now() < deadline, "the server never served");
        std::thread::sleep(Duration::from_millis(20));
    };
    // The one connection the server holds, negotiated.
    held.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    let mut v = [0u8; 4];
    held.read_exact(&mut v).expect("the held connection is negotiated");

    for i in 0..100 {
        let before = counters::CONNECTIONS_REFUSED_BY_NAME.load(Ordering::Relaxed);
        let (tag, code) = hello(addr);
        let after = counters::CONNECTIONS_REFUSED_BY_NAME.load(Ordering::Relaxed);
        assert_eq!(
            (tag, code.as_deref()),
            (0x7F, Some("Neo.TransientError.General.ConnectionLimitExceeded")),
            "{i}: the server was not at its cap"
        );
        assert!(after > before, "{i}: its client read its refusal before the server counted it ({before} then {after})");
    }
    drop(held);
}
