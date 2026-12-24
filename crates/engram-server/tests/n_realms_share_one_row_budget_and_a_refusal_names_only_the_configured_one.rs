// Real sockets and threads: what the server hands a session's graph is the
// behaviour under test.
#![allow(clippy::disallowed_methods)]
//! The server divides its one row budget among the realms it holds graphs
//! for, and a refusal tells a tenant the budget the operator configured —
//! never its realm's share of it (remediation plan M40).
//!
//! # The wiring
//!
//! `--row-budget` is the process's. Set whole on every graph, N tenants were
//! handed N times the container; so the graphs held hand each realm its
//! share (`resident`). The mechanism is tested where it lives, but a server
//! that never turned it on would pass that test: this one is over Bolt. A
//! statement of realm 1's that fits the whole budget, and not half of it,
//! answers while realm 1's is the only graph held, and is refused once a
//! session of realm 2 has opened its graph.
//!
//! # What the refusal says
//!
//! The share is the budget over the number of realms holding a graph, idle
//! ones included. Printed in the refusal — as it was, since the graph's own
//! budget IS its realm's share — one refused statement told a tenant how
//! many other tenants had graphs open, and each later one told it when
//! another tenant's first graph opened or its last was dropped. So the
//! refusal names the configured budget, and is the same bytes however many
//! realms are held.
//!
//! The sessions are TLS sessions, as a deployment's are.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

/// The rows the server's statements may materialise, all realms together.
const ROW_BUDGET: usize = 10_000;
/// Twenty nodes: their three-way product is 8,000 rows, which fits the whole
/// budget and not half of it.
const FITS_THE_WHOLE: &str = "MATCH (a:N), (b:N), (c:N) RETURN a.v, b.v, c.v";
/// Their four-way product is 160,000 rows, which fits neither.
const NEVER_FITS: &str = "MATCH (a:N), (b:N), (c:N), (d:N) RETURN a.v, b.v, c.v, d.v";

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory of verifier files, removed on drop.
struct Secrets(PathBuf);

impl Secrets {
    fn new() -> Secrets {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-row-share-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Secrets(d)
    }

    fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
        let p = self.0.join(format!("{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("file:{}", p.display()).replace('\\', "/")
    }
}

impl Drop for Secrets {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Two tenants: alice reads realm 1 (the default coordinate), bob realm 2.
/// And the harness's `[tls]`.
fn config(secrets: &Secrets) -> SecurityConfig {
    let mut text = String::from("[[namespace]]\nrealm = 2\nnamespace = 1\n\n");
    for (who, realm) in [("alice", 1), ("bob", 2)] {
        text.push_str(&format!(
            "[[auth.role]]\nname = \"{who}s\"\n\
             [[auth.grant]]\nrole = \"{who}s\"\naction = \"read\"\nresource = \"realm:{realm}\"\n\
             [[auth.local]]\nsubject = \"{who}\"\nverifier = \"{}\"\nrealms = [{realm}]\nroles = [\"{who}s\"]\n",
            secrets.verifier(who)
        ));
    }
    text.push_str(&pki().tls_section());
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// A server over a store whose realm 1 holds twenty `:N` nodes, with
/// `ROW_BUDGET` for every realm together.
fn serve(security: SecurityConfig) -> SocketAddr {
    let store = Store::new();
    let seed = Graph::new(store.clone(), Realm(1), Namespace(1));
    run_stmt(
        &seed,
        &parse_any("UNWIND range(1, 20) AS i CREATE (:N {v: i})").expect("parse"),
        BTreeMap::new(),
    )
    .expect("seed");
    drop(seed);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        row_budget: Some(ROW_BUDGET),
        read_timeout: Some(Duration::from_secs(30)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (store, Realm(1), Namespace(1)), cfg);
    });
    addr
}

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

/// The next message: its tag and its first field as a map.
fn read_one(sock: &mut Stream) -> (u8, BTreeMap<String, Value>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("a message");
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
                _ => Default::default(),
            };
            return (tag, m);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("a chunk");
        payload.extend_from_slice(&chunk);
    }
}

fn log_on(addr: SocketAddr, who: &str) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    assert_eq!(read_one(&mut sock).0, 0x70, "{who}'s LOGON");
    sock
}

/// RUN `q` and discard its result: `Ok` when it ran, else the failure's
/// message (and the session is RESET).
fn run(sock: &mut Stream, q: &str) -> Result<(), String> {
    sock.write_all(&msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])])).expect("run");
    match read_one(sock) {
        (0x70, _) => {
            sock.write_all(&msg(0x2F, vec![map(&[("n", Value::Int(-1))])])).expect("discard");
            assert_eq!(read_one(sock).0, 0x70, "DISCARD");
            Ok(())
        }
        (0x7F, m) => {
            sock.write_all(&msg(0x0F, vec![])).expect("reset");
            assert_eq!(read_one(sock).0, 0x70, "RESET");
            match m.get("message") {
                Some(Value::Str(text)) => Err(text.clone()),
                other => panic!("a failure with no message: {other:?}"),
            }
        }
        (tag, m) => panic!("RUN was answered {tag:#x} {m:?}"),
    }
}

/// Every run of digits in `text`.
fn numbers(text: &str) -> Vec<&str> {
    text.split(|c: char| !c.is_ascii_digit()).filter(|n| !n.is_empty()).collect()
}

#[test]
fn n_realms_share_one_row_budget_and_a_refusal_names_only_the_configured_one() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets));
    let mut alice = log_on(addr, "alice");

    // Realm 1's is the only graph held: its share is the whole budget.
    assert_eq!(
        run(&mut alice, FITS_THE_WHOLE),
        Ok(()),
        "8,000 rows were refused under a budget of {ROW_BUDGET} that one realm holds alone"
    );
    let alone = run(&mut alice, NEVER_FITS).expect_err("160,000 rows exceed any share of the budget");
    assert!(alone.contains("row budget exceeded"), "the refusal names its cause: {alone}");
    assert_eq!(
        numbers(&alone),
        [ROW_BUDGET.to_string()],
        "the configured budget is the only number the client is told: {alone}"
    );

    // Bob's LOGON opens realm 2's graph: two realms share the budget now.
    let mut bob = log_on(addr, "bob");
    assert_eq!(run(&mut bob, "RETURN 1"), Ok(()));
    let shared = run(&mut alice, FITS_THE_WHOLE).expect_err(
        "8,000 rows ran with two realms holding graphs: each graph was handed the whole budget, so N \
         tenants hold N times the container — the server never divided it",
    );
    // And neither refusal says so. The share is the budget over the realms
    // held: told it, a tenant reads off how many other tenants have graphs
    // open, and when the next one's opens.
    assert_eq!(
        shared, alone,
        "a refusal changed when another realm's graph opened: it tells a tenant how many realms the \
         server holds graphs for"
    );
    assert_eq!(run(&mut alice, NEVER_FITS).expect_err("still refused"), alone);
}
