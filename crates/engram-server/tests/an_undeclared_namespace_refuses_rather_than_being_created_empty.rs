#![allow(clippy::disallowed_methods)]
//! The resolver is fallible (security milestone §2.6, §4.2): a HELLO naming a
//! coordinate the server does not serve is refused, never answered by
//! building an empty graph for it — which made every HELLO a
//! namespace-creation primitive on an open port.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::host::{Connection, Host, HostOptions};
use engram_server::{ServerConfig, counters, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

/// Authentication off — this file is about the resolver, not the login — and
/// the harness's TLS, as a deployment's server is configured.
fn off() -> String {
    pki().unauthenticated_config()
}

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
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

/// `(tag, first field)` of each of the next `n` messages.
fn read(s: &mut impl Read, n: usize) -> Vec<(u8, Option<Value>)> {
    let mut out = Vec::new();
    let mut payload = Vec::new();
    while out.len() < n {
        let mut h = [0u8; 2];
        s.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() {
                let first = fields.into_iter().next().and_then(|f| f.into_value().ok());
                out.push((tag, first));
            }
            payload.clear();
            continue;
        }
        let mut chunk = vec![0u8; size];
        s.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
    out
}

/// A server configured with `security`, whose `[tls]` it serves.
fn serve(security: SecurityConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

/// HELLO naming `namespace`, over TLS; the reply's tag and metadata.
fn hello(addr: SocketAddr, namespace: i64) -> (Stream, u8, Option<Value>) {
    let s = engram_test_tls::stream(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    hello_on(s, namespace)
}

/// The handshake and a HELLO naming `namespace` on `s`; the reply's tag and
/// metadata.
fn hello_on<S: Read + Write>(mut s: S, namespace: i64) -> (S, u8, Option<Value>) {
    s.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version");
    s.write_all(&msg(0x01, vec![map(&[("namespace", Value::Int(namespace))])]))
        .expect("hello");
    let (tag, meta) = read(&mut s, 1).remove(0);
    (s, tag, meta)
}

/// An in-process connection, read and written as a socket is: what is
/// written goes to its session as the bytes a socket's reader would have
/// read, and a read is served from the session's replies, in order.
struct InProcess {
    c: Connection,
    replies: Vec<u8>,
}

impl Read for InProcess {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.replies.is_empty() {
            self.replies = self.c.recv_timeout(Duration::from_secs(10)).map_err(std::io::Error::other)?;
        }
        let n = out.len().min(self.replies.len());
        out[..n].copy_from_slice(&self.replies[..n]);
        self.replies.drain(..n);
        Ok(n)
    }
}

impl Write for InProcess {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.c.send(bytes.to_vec()).map_err(std::io::Error::other)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn run(s: &mut (impl Read + Write), q: &str) -> Vec<(u8, Option<Value>)> {
    let mut b = msg(0x10, vec![Pack::Value(Value::Str(q.into())), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    s.write_all(&b).expect("run");
    let mut out = read(s, 1);
    if out[0].0 == 0x70 {
        loop {
            let m = read(s, 1).remove(0);
            let done = m.0 != 0x71;
            out.push(m);
            if done {
                break;
            }
        }
    }
    out
}

fn logon(s: &mut (impl Read + Write)) {
    s.write_all(&msg(0x6A, vec![map(&[])])).expect("logon");
    assert_eq!(read(s, 1)[0].0, 0x70);
}

#[test]
fn an_undeclared_namespace_refuses_rather_than_being_created_empty() {
    let addr = serve(SecurityConfig::parse(&off()).expect("parses"));
    let before = counters::UNDECLARED_COORDINATES_REFUSED.load(Ordering::Relaxed);
    let (_s, tag, meta) = hello(addr, 7);
    assert_eq!(tag, 0x7F, "HELLO naming an undeclared namespace is a FAILURE");
    let Some(Value::Map(m)) = meta else {
        panic!("a failure carries metadata");
    };
    assert_eq!(
        m.get("code"),
        Some(&Value::Str("Neo.ClientError.Database.DatabaseNotFound".into()))
    );
    // One message for every refusal: which coordinates exist is not told.
    assert_eq!(
        m.get("message"),
        Some(&Value::Str("the requested graph is not available on this server".into()))
    );
    assert!(counters::UNDECLARED_COORDINATES_REFUSED.load(Ordering::Relaxed) > before);

    // The default coordinate is always served.
    let (mut s, tag, _) = hello(addr, 1);
    assert_eq!(tag, 0x70);
    logon(&mut s);
    assert_eq!(run(&mut s, "RETURN 1").last().map(|m| m.0), Some(0x70));
}

#[test]
fn a_namespace_declared_in_the_file_is_served_and_isolated_from_the_default() {
    let sec = SecurityConfig::parse(&format!("{}[[namespace]]\nrealm = 1\nnamespace = 7\n", off()))
        .expect("parses");
    let addr = serve(sec);
    let (mut seven, tag, _) = hello(addr, 7);
    assert_eq!(tag, 0x70, "a declared namespace is served");
    logon(&mut seven);
    assert_eq!(run(&mut seven, "CREATE (:OnlyInSeven)").last().map(|m| m.0), Some(0x70));

    let (mut one, _, _) = hello(addr, 1);
    logon(&mut one);
    let rows = run(&mut one, "MATCH (n:OnlyInSeven) RETURN count(n)");
    assert_eq!(
        rows.get(1),
        Some(&(0x71, Some(Value::List(Arc::new(vec![Value::Int(0)]))))),
        "namespace 1 sees none of namespace 7's nodes"
    );
    let (_, again_tag, _) = hello(addr, 8);
    assert_eq!(again_tag, 0x7F, "namespace 8 was never declared");
}

/// The in-process embedding, with no security configuration, resolves any
/// coordinate as before — the binary always has one, so this is not a path a
/// network client reaches. It is reached here as an embedding reaches it: in
/// process, over no socket.
#[test]
fn an_embedding_without_a_security_configuration_still_routes_any_coordinate() {
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig::default(),
        HostOptions::default(),
    )
    .expect("the host boots");
    let c = host.connect().expect("an in-process connection");
    let (mut s, tag, _) = hello_on(InProcess { c, replies: Vec::new() }, 42);
    assert_eq!(tag, 0x70);
    logon(&mut s);
    assert_eq!(run(&mut s, "RETURN 1").last().map(|m| m.0), Some(0x70));
}
