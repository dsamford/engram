#![allow(clippy::disallowed_methods)]
//! A shred, and a `DROP NAMESPACE`, let go of the statements the server's
//! workers parsed in the realm or the namespace, with their text and their
//! literals (the follow-up L-1185, and its review). Each worker parses
//! through a statement cache of its own, which the server makes at its boot
//! and hands both to the worker and to what the administration runs when a
//! realm or a namespace goes: a worker that made its own cache again would
//! leave the shredded realm's statements in it, and every test of the cache
//! alone would still pass. So this goes through a server's sessions and its
//! administration, over TLS, and reads what went from the server's counter.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, counters, run_server_with_config};
use engram_store::{AtRest, Store};
use engram_test_tls::{Stream, pki};

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!("engram-srv-forgets-statements-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "secrets"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("hash");
        let p = self.p(&format!("secrets/{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("'file:{}'", p.display())
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// A key administrator who shreds alone, realm 7's administrator and a user
/// of realm 7, which serves namespaces 1 and 2. Served over TLS, as a
/// deployment is.
fn config(d: &Dirs) -> SecurityConfig {
    let mut text = format!(
        "[auth]\nadmin_step_up = false\ndual_control = false\n\
         {}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n\n\
         [[namespace]]\nrealm = 7\nnamespace = 2\n",
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
    );
    for (who, realms, roles) in [("kate", "[]", "[\"key_admin\"]"), ("tad", "[7]", "[\"tenant_admin:7\"]"), ("alice", "[7]", "[]")] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = {realms}\nroles = {roles}\n",
            d.verifier(who)
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// A server sealing at rest, with its statement caches on (the default).
fn serve(sec: SecurityConfig) -> SocketAddr {
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let store = Store::with_at_rest(AtRest::new(ring, Arc::new(engram_server::unix_ms)));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    assert!(cfg.statement_cache > 0, "the premise: the server caches parsed statements");
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (store, Realm(7), Namespace(1)), cfg);
    });
    addr
}

// ─── Wire ───────────────────────────────────────────────────────────────────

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

fn read_one(sock: &mut impl Read) -> (u8, Vec<Value>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("chunk header");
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
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// A TLS session of `who`, its HELLO carrying `hello`.
fn session_with(addr: SocketAddr, who: &str, hello: &[(&str, Value)]) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(hello)])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f) = read_one(&mut sock);
    assert_eq!(tag, 0x70, "{who} logs on: {f:?}");
    sock
}

fn session(addr: SocketAddr, who: &str) -> Stream {
    session_with(addr, who, &[])
}

/// A session of alice on namespace `ns` of realm 7.
fn alice_in(addr: SocketAddr, ns: i64) -> Stream {
    session_with(addr, "alice", &[("realm", Value::Int(7)), ("namespace", Value::Int(ns))])
}

/// RUN + PULL, asserting success.
fn ok(sock: &mut Stream, q: &str) {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    assert_eq!(tag, 0x70, "{q}: {f:?}");
    loop {
        match read_one(sock).0 {
            0x71 => {}
            0x70 => return,
            other => panic!("unexpected 0x{other:02X} while pulling {q}"),
        }
    }
}

fn forgotten() -> u64 {
    counters::STATEMENTS_FORGOTTEN.load(Ordering::Relaxed)
}

#[test]
fn a_shred_and_a_namespace_drop_let_go_of_the_statements_each_worker_parsed() {
    let d = Dirs::new("shred");
    let addr = serve(config(&d));
    let mut tad = session(addr, "tad");
    ok(&mut tad, "CREATE ROLE staff FOR REALM 7");
    for right in ["READ", "WRITE"] {
        ok(&mut tad, &format!("GRANT {right} ON REALM 7 TO staff"));
    }
    ok(&mut tad, "GRANT ROLE staff FOR REALM 7 TO USER 'alice'");

    // Statements of the namespace dropped, their literals in their text.
    let mut two = alice_in(addr, 2);
    for q in [
        "CREATE (:Secret {email: 'victim-two@example.com'})",
        "MATCH (n:Secret {email: 'victim-two@example.com'}) RETURN n.email",
    ] {
        ok(&mut two, q);
    }
    let before = forgotten();
    ok(&mut session(addr, "kate"), "DROP NAMESPACE 2 FOR REALM 7");
    let dropped = forgotten() - before;
    assert!(dropped >= 2, "the namespace's drop let go of {dropped} of the 2 statements its sessions parsed");

    // And of the realm's other namespace, at its shred.
    let mut one = alice_in(addr, 1);
    for q in [
        "CREATE (:Secret {email: 'victim-one@example.com'})",
        "MATCH (n:Secret {email: 'victim-one@example.com'}) RETURN n.email",
        "MATCH (n:Secret) RETURN count(n)",
    ] {
        ok(&mut one, q);
    }
    let before = forgotten();
    ok(&mut session(addr, "kate"), "DESTROY KEYS FOR REALM 7");
    let shredded = forgotten() - before;
    assert!(shredded >= 3, "the realm's shred let go of {shredded} of the 3 statements its sessions parsed");
}
