#![allow(clippy::disallowed_methods)]
//! On a server that keeps tenants apart, the bound on the graphs held open
//! is each realm's own (remediation plan L8 and M39, gate G3): one realm
//! opening its namespaces never drops a graph of another's.
//!
//! The server drops an idle graph once more are open than `resident_graphs`
//! allows. It counted every realm's together and dropped the least recently
//! used, whoever's it was. Under a security configuration the declared
//! coordinates had bounded the map, so nothing had ever been dropped; with
//! the cap, a tenant that opened enough of its own declared namespaces — or
//! was simply busy — dropped its neighbour's idle graph. Dropping a graph
//! drops everything it has built in memory: adjacency tables, memberships,
//! kept projections, range indexes, property columns. The neighbour paid to
//! build them again on its next statement, and could time it — the channel
//! M39 closes inside a graph, opened again one level up, and with a longer
//! lever, since whole derived structures went and not single memos.
//!
//! Each realm now holds its own share of the cap, and opening a graph drops
//! only idle graphs of the realm it is opened for.
//!
//! The sessions are TLS sessions, as a deployment's are.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, counters, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory of verifier files, removed on drop.
struct Secrets(PathBuf);

impl Secrets {
    fn new() -> Secrets {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-l8-realms-{}-{}",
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

/// The namespaces bob's realm declares.
const BOBS: i64 = 5;
/// Idle graphs held: one for each of the three tenants' realms served.
const RESIDENT: usize = 3;

/// Realm 1 is the default coordinate's; ann's realm 3 declares one namespace
/// and bob's realm 2 five. And the harness's `[tls]`.
fn config(secrets: &Secrets) -> SecurityConfig {
    let mut text = String::from("[[namespace]]\nrealm = 3\nnamespace = 1\n");
    for ns in 1..=BOBS {
        text.push_str(&format!("[[namespace]]\nrealm = 2\nnamespace = {ns}\n"));
    }
    for (who, realm) in [("ann", 3), ("bob", 2)] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = \"{}\"\nrealms = [{realm}]\nroles = [\"{who}s\"]\n\
             [[auth.role]]\nname = \"{who}s\"\n\
             [[auth.grant]]\nrole = \"{who}s\"\naction = \"read\"\nresource = \"realm:{realm}\"\n\
             [[auth.grant]]\nrole = \"{who}s\"\naction = \"write\"\nresource = \"realm:{realm}\"\n",
            secrets.verifier(who)
        ));
    }
    text.push_str(&pki().tls_section());
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

fn serve(security: SecurityConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        resident_graphs: RESIDENT,
        read_timeout: Some(Duration::from_secs(20)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x08, 0x08, 0x05, 0x00, 0x02, 0x04, 0x04, 0x00, 0x00, 0x00, 0x03,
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

/// The next message's tag and fields.
fn read_one(sock: &mut Stream) -> (u8, Vec<Pack>) {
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
            return (tag, fields);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("a chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// `who`'s session on `(realm, ns)`.
fn session(addr: SocketAddr, who: &str, realm: i64, ns: i64) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[("realm", Value::Int(realm)), ("namespace", Value::Int(ns))])]))
        .expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, fields) = read_one(&mut sock);
    assert_eq!(tag, 0x70, "{who}'s LOGON on ({realm}, {ns}): {:?}", fields.into_iter().next().map(|f| f.into_value()));
    sock
}

/// RUN and PULL `q`: its records.
fn query(sock: &mut Stream, q: &str) -> Vec<Vec<Value>> {
    sock.write_all(&msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])])).expect("run");
    assert_eq!(read_one(sock).0, 0x70, "RUN `{q}`");
    sock.write_all(&msg(0x3F, vec![map(&[("n", Value::Int(-1))])])).expect("pull");
    let mut rows = Vec::new();
    loop {
        let (tag, fields) = read_one(sock);
        match tag {
            0x71 => match fields.into_iter().next().map(|f| f.into_value()) {
                Some(Ok(Value::List(items))) => rows.push(items.to_vec()),
                other => panic!("a record: {other:?}"),
            },
            0x70 => return rows,
            other => panic!("PULL `{q}` answered {other:#x}"),
        }
    }
}

fn goodbye(mut sock: Stream) {
    let _ = sock.write_all(&msg(0x02, vec![]));
    drop(sock);
}

#[test]
fn one_realm_opening_its_namespaces_never_drops_another_realms_graph() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets));

    // Ann commits in her graph and goes: it is idle, and the oldest there
    // is. A graph that has committed and is dropped is counted when it is
    // opened again, which is how this test sees whether hers was.
    let mut ann = session(addr, "ann", 3, 1);
    query(&mut ann, "CREATE (:Hers {v: 1})");
    goodbye(ann);

    // Bob walks his five namespaces, one session at a time, until graphs
    // have been dropped for it: how soon a session's graph is let go once
    // the session has gone is the server's business.
    let walk = || {
        for ns in 1..=BOBS {
            let mut bob = session(addr, "bob", 2, ns);
            query(&mut bob, "RETURN 1");
            goodbye(bob);
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let before = counters::GRAPHS_DROPPED.load(Ordering::Relaxed);
    let deadline = Instant::now() + Duration::from_secs(20);
    while counters::GRAPHS_DROPPED.load(Ordering::Relaxed) < before + 4 {
        assert!(
            Instant::now() < deadline,
            "bob walked his namespaces for twenty seconds and nothing was dropped, so this proves nothing"
        );
        walk();
    }
    // Bob is bounded by his own share. As each of his graphs is opened there
    // are the default coordinate's graph and ann's, the one he is opening,
    // and one of his idle: four — and more only while the end of a session
    // of his has yet to reach the server, which a further walk waits out.
    let open = || counters::GRAPHS_RESIDENT.load(Ordering::Relaxed);
    while open() > 4 && Instant::now() < deadline {
        walk();
    }
    assert!(
        open() <= 4,
        "{} graphs are open, with room for one idle graph in each of three realms",
        open()
    );

    let opened = counters::GRAPHS_OPENED.load(Ordering::Relaxed);
    let mut ann = session(addr, "ann", 3, 1);
    assert_eq!(query(&mut ann, "MATCH (h:Hers) RETURN count(h)"), vec![vec![Value::Int(1)]]);
    goodbye(ann);
    assert_eq!(
        (counters::GRAPHS_OPENED.load(Ordering::Relaxed) - opened, counters::GRAPHS_RESUMED.load(Ordering::Relaxed)),
        (0, 0),
        "ann's idle graph was dropped to make room for bob's, and opened again for her next statement: bob \
         opening his own namespaces threw away everything hers had built, which she pays to rebuild and \
         can time"
    );
}
