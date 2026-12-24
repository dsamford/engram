#![allow(clippy::disallowed_methods)]
//! A grant the configuration file time-boxes (`[[auth.grant]]
//! valid_until_ms`) works until its moment and not after, checked at every
//! statement as one made by `GRANT … VALID UNTIL` is: a session that logged
//! on while the grant held is refused at its next statement once the grant
//! has passed, a grant that passed before the boot never works, and a grant
//! with no expiry beside them goes on working. The server is reached over
//! the harness's TLS, as a deployment's is.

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
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory of verifier files, removed on drop.
struct Secrets(PathBuf);

impl Secrets {
    fn new() -> Secrets {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-grant-expiry-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Secrets(d)
    }

    /// A verifier file for `password`, at test cost.
    fn verifier(&self, name: &str, password: &str) -> String {
        let phc = engram_authz::hash_password(password, &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("hash");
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

/// Alice's grant to read realm 1 stops at `until`; Bob's stopped before the
/// boot, at `past`; Carol's has no end. And the harness's `[tls]`.
fn config(secrets: &Secrets, until: u64, past: u64) -> SecurityConfig {
    let mut text = String::from(
        "[auth]\n\
         [[auth.role]]\nname = \"contractor\"\n\
         [[auth.role]]\nname = \"lapsed\"\n\
         [[auth.role]]\nname = \"reader\"\n",
    );
    text.push_str(&format!(
        "[[auth.grant]]\nrole = \"contractor\"\naction = \"read\"\nresource = \"realm:1\"\nvalid_until_ms = {until}\n\
         [[auth.grant]]\nrole = \"lapsed\"\naction = \"read\"\nresource = \"realm:1\"\nvalid_until_ms = {past}\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n"
    ));
    for (who, role) in [("alice", "contractor"), ("bob", "lapsed"), ("carol", "reader")] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"{role}\"]\n",
            secrets.verifier(who, "pw")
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
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";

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

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// The next message: its tag and its first field as a map.
fn read_one(sock: &mut Stream) -> (u8, std::collections::BTreeMap<String, Value>) {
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
            let m = match fields.into_iter().next().map(|f| f.into_value()) {
                Some(Ok(Value::Map(m))) => m,
                _ => Default::default(),
            };
            return (tag, m);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// LOGON as `who`: the reply's tag and fields, and the connection.
fn logon(addr: SocketAddr, who: &str) -> (u8, std::collections::BTreeMap<String, Value>, Stream) {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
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
    let (tag, m) = read_one(&mut sock);
    (tag, m, sock)
}

/// A session of `who`, logged on.
fn session(addr: SocketAddr, who: &str) -> Stream {
    let (tag, m, sock) = logon(addr, who);
    assert_eq!(tag, 0x70, "{who} logs on: {m:?}");
    sock
}

/// RUN + PULL `q`: `Ok` when it answered, else its failure's code, the
/// session reset to go on.
fn run(sock: &mut Stream, q: &str) -> Result<(), String> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, m) = read_one(sock);
    if tag != 0x70 {
        let _ = read_one(sock); // the PULL, ignored
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        assert_eq!(read_one(sock).0, 0x70, "RESET");
        return Err(match m.get("code") {
            Some(Value::Str(c)) => c.clone(),
            other => panic!("a failure with no code: {other:?}"),
        });
    }
    loop {
        match read_one(sock).0 {
            0x71 => continue,
            0x70 => return Ok(()),
            other => panic!("{q}: 0x{other:02X}"),
        }
    }
}

#[test]
fn a_grant_from_the_file_stops_working_at_its_valid_until_ms() {
    const READ: &str = "MATCH (n) RETURN count(n)";
    let secrets = Secrets::new();
    let now = engram_server::unix_ms();
    let until = now + 3_000;
    let addr = serve(config(&secrets, until, now - 60_000));

    // A grant that passed before the boot never works: its holder, with no
    // other grant on the graph, may not even open it.
    let (tag, m, _) = logon(addr, "bob");
    assert_eq!(tag, 0x7F, "a principal whose only grant is past its valid_until_ms logged on: {m:?}");
    assert_eq!(m.get("code"), Some(&s("Neo.ClientError.Security.Unauthorized")), "{m:?}");

    // One that has not passed works, and stops at its moment in the same
    // session: the expiry is checked at every statement, not at LOGON.
    let mut alice = session(addr, "alice");
    let mut carol = session(addr, "carol");
    assert_eq!(run(&mut alice, READ), Ok(()), "a grant before its valid_until_ms did not read");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match run(&mut alice, READ) {
            Ok(()) => {
                assert!(Instant::now() < deadline, "the file's grant outlived its valid_until_ms");
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(code) => {
                assert_eq!(code, FORBIDDEN, "refused, as an absent grant is");
                assert!(engram_server::unix_ms() >= until, "refused before its valid_until_ms");
                break;
            }
        }
    }
    // A grant without an expiry, beside it, still reads.
    assert_eq!(run(&mut carol, READ), Ok(()), "a grant with no valid_until_ms stopped with the other");
}
