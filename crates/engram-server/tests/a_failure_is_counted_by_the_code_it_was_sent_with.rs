//! Every FAILURE the protocol sends is counted by the status code it was sent
//! with, in `engram_bolt_failures_by_code_total{code}`: a series for every
//! code the server sends (`engram_bolt::FAILURE_CODES`), always shown, and
//! `other`. Over a TLS session, as a deployment's is, a statement that does
//! not parse, a MERGE holding a null, a division by zero and an index type
//! there is nothing to build for are each refused once, and the series of
//! their four codes each move by one, and no other series moves.
//!
//! The series are process-wide, so this binary holds one test, and nothing
//! else in it sends a FAILURE.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use engram_bolt::{Decoder, FAILURE_CODES, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_server::metrics::render;
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const FAMILY: &str = "engram_bolt_failures_by_code_total";

/// A server with authentication off and the harness's TLS, shut down when
/// dropped.
struct Server {
    host: Host,
    handle: ServerHandle,
    addr: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.handle.shutdown(Duration::from_secs(10));
        let _ = self.host.shutdown(Duration::from_secs(10));
    }
}

fn serve() -> Server {
    let cfg = ServerConfig {
        security: Some(Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        workers: 2,
        ..ServerConfig::default()
    };
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        cfg,
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    Server { host, handle, addr }
}

// ─── Wire ───────────────────────────────────────────────────────────────────

/// Bolt 5.4, and no other proposal.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

const HELLO: u8 = 0x01;
const RESET: u8 = 0x0F;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;
const IGNORED: u8 = 0x7E;
const FAILURE: u8 = 0x7F;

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

fn read_msg(sock: &mut Stream) -> (u8, Vec<Value>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("the server closed the connection");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return (tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect());
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("the server closed the connection");
        payload.extend_from_slice(&chunk);
    }
}

fn session(server: &Server) -> Stream {
    let mut sock = engram_test_tls::stream(server.addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(HELLO, vec![map(&[])])).expect("hello");
    assert_eq!(read_msg(&mut sock).0, SUCCESS, "HELLO");
    sock.write_all(&msg(LOGON, vec![map(&[("scheme", Value::Str("none".into()))])])).expect("logon");
    assert_eq!(read_msg(&mut sock).0, SUCCESS, "LOGON");
    sock
}

/// RUN `q` with `params` + PULL, which must be refused on the RUN: the
/// FAILURE's code. The session is RESET after it.
fn refused(sock: &mut Stream, q: &str, params: &[(&str, Value)]) -> String {
    let mut b = msg(RUN, vec![Pack::Value(Value::Str(q.into())), map(params), map(&[])]);
    b.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_msg(sock);
    assert_eq!(tag, FAILURE, "`{q}` was not refused: {f:?}");
    let code = match f.first() {
        Some(Value::Map(m)) => match m.get("code") {
            Some(Value::Str(c)) => c.clone(),
            other => panic!("a FAILURE's code: {other:?}"),
        },
        other => panic!("a FAILURE's metadata: {other:?}"),
    };
    assert_eq!(read_msg(sock).0, IGNORED, "PULL after a failure is IGNORED");
    sock.write_all(&msg(RESET, vec![])).expect("reset");
    assert_eq!(read_msg(sock).0, SUCCESS, "RESET");
    code
}

/// The family's series in the exposition: each one's `code` label and its
/// value.
fn failures_by_code() -> BTreeMap<String, u64> {
    let text = render(None);
    let head = format!("{FAMILY}{{code=\"");
    text.lines()
        .filter_map(|l| l.strip_prefix(head.as_str()))
        .map(|rest| {
            let (code, value) = rest.split_once("\"} ").unwrap_or_else(|| panic!("a sample: {rest}"));
            (code.to_string(), value.parse().unwrap_or_else(|_| panic!("a count: {rest}")))
        })
        .collect()
}

#[test]
fn each_failure_moves_the_series_of_its_code_by_one_and_no_other() {
    let server = serve();
    let mut sock = session(&server);
    let before = failures_by_code();
    let mut labels: Vec<&str> = FAILURE_CODES.to_vec();
    labels.push("other");
    assert_eq!(
        before.keys().map(String::as_str).collect::<Vec<_>>(),
        {
            let mut sorted = labels.clone();
            sorted.sort_unstable();
            sorted
        },
        "a series for every code the server sends, and other, before any is sent"
    );
    let provoked = [
        ("RETURN (", vec![], "Neo.ClientError.Statement.SyntaxError"),
        ("MERGE (n:L {k: null})", vec![], "Neo.ClientError.Statement.SemanticError"),
        ("RETURN 1 / $z AS r", vec![("z", Value::Int(0))], "Neo.ClientError.Statement.ArithmeticError"),
        // A map's value has no type before it is read, so the type check passes it.
        ("WITH {v: $z} AS m RETURN 1 + m.v AS r", vec![("z", Value::Bool(true))], "Neo.ClientError.Statement.TypeError"),
        ("RETURN left('a', $z) AS r", vec![("z", Value::Int(-1))], "Neo.ClientError.Statement.ArgumentError"),
        ("CREATE LOOKUP INDEX FOR (n) ON EACH labels(n)", vec![], "Neo.ClientError.Statement.NotSupported"),
    ];
    for (q, params, code) in &provoked {
        assert_eq!(refused(&mut sock, q, params), *code, "`{q}`");
    }
    let after = failures_by_code();
    for (label, was) in &before {
        let now = after.get(label).copied().unwrap_or_else(|| panic!("the series of {label} is gone"));
        let want = u64::from(provoked.iter().any(|(_, _, code)| code == label));
        assert_eq!(now - was, want, "{FAMILY}{{code=\"{label}\"}} moved from {was} to {now}");
    }
}
