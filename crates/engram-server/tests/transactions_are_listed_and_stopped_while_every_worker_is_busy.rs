// Real sockets, threads and a real clock: whether a statement waits behind
// running ones is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! `SHOW TRANSACTIONS` and `TERMINATE TRANSACTIONS` are answered while
//! statements that never end hold every engine worker: it is then that somebody
//! asks what runs, and stops it.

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

/// A read that holds its worker for longer than the test waits.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

/// How long any answer may take. A statement that waits for a worker is never
/// answered.
const PATIENCE: Duration = Duration::from_secs(10);

/// A server of `workers` engine workers, its lane as it is by default, and no
/// standby worker: what is answered beside the reads is answered on the lane.
fn serve(workers: usize) -> SocketAddr {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        workers,
        standby_workers: Some(0),
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(60)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

const HANDSHAKE: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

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

/// The next message, or `None` when nothing came within the socket's timeout.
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

/// A connection past HELLO and LOGON.
fn open(addr: SocketAddr) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(PATIENCE)).expect("timeout");
    sock.write_all(&HANDSHAKE).expect("handshake");
    let mut version = [0u8; 4];
    sock.read_exact(&mut version).expect("the version");
    for (what, bytes) in [
        ("HELLO", msg(0x01, vec![map(&[("user_agent", Value::Str("listing-test/1".into()))])])),
        ("LOGON", msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])])),
    ] {
        sock.write_all(&bytes).expect("sent");
        assert_eq!(read_one(&mut sock).map(|(tag, _)| tag), Some(0x70), "{what}");
    }
    sock
}

/// RUN `query`, and PULL everything.
fn run(query: &str) -> Vec<u8> {
    let mut bytes = msg(0x10, vec![Pack::Value(Value::Str(query.into())), map(&[]), map(&[])]);
    bytes.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

/// The rows of `query`.
fn rows(sock: &mut Stream, query: &str) -> Vec<Vec<Value>> {
    sock.write_all(&run(query)).expect("sent");
    let mut rows = Vec::new();
    let mut opened = false;
    loop {
        match read_one(sock) {
            Some((0x71, f)) => rows.push(match f.into_iter().next() {
                Some(Value::List(l)) => l.to_vec(),
                other => panic!("a record of {other:?}"),
            }),
            Some((0x70, _)) if !opened => opened = true,
            Some((0x70, _)) => return rows,
            Some(other) => panic!("{query}: {other:?}"),
            None => panic!("{query}: no answer: it waited for a worker the reads hold"),
        }
    }
}

#[test]
fn what_runs_is_listed_and_stopped_with_every_worker_held() {
    let addr = serve(2);
    let mut slow: Vec<Stream> = (0..2).map(|_| open(addr)).collect();
    for sock in &mut slow {
        sock.write_all(&run(SLOW)).expect("the slow read");
    }
    // A connection opened once they run, as somebody who comes to look opens.
    let began = Instant::now();
    let mut asks = open(addr);
    let ids = loop {
        let listed = rows(&mut asks, "SHOW TRANSACTIONS YIELD transactionId, currentQuery WHERE currentQuery STARTS WITH 'UNWIND' RETURN transactionId");
        if listed.len() == 2 {
            break listed;
        }
        assert!(began.elapsed() < PATIENCE, "the two that run are not listed: {listed:?}");
        std::thread::sleep(Duration::from_millis(20));
    };
    // The control: both are at work still, so no worker answered.
    for sock in &mut slow {
        assert!(matches!(sock.answered_within(Duration::from_millis(50)), Ok(false)), "a slow read ended by itself");
    }
    for id in &ids {
        let Some(Value::Str(id)) = id.first() else { panic!("no id: {id:?}") };
        let answered = rows(&mut asks, &format!("TERMINATE TRANSACTIONS '{id}'"));
        assert_eq!(answered[0][2], Value::Str("Transaction terminated.".into()));
    }
    for sock in &mut slow {
        match read_one(sock) {
            Some((0x7F, f)) => {
                let Some(Value::Map(m)) = f.first() else { panic!("a failure of {f:?}") };
                assert_eq!(m.get("code"), Some(&Value::Str("Neo.ClientError.Transaction.Terminated".into())));
            }
            other => panic!("a terminated statement was answered otherwise: {other:?}"),
        }
    }
}
