#![allow(clippy::disallowed_methods)]
//! Audit-before-ack (security milestone §5.1): an authentication failure or
//! an authorization denial is on disk before the client learns of it, so
//! killing the connection — or the server — at the right microsecond cannot
//! lose the record. The records counter is read the instant the reply
//! arrives: it counts a record only once its batch has been fsynced. The
//! socket is a TLS session, as a deployment's is.
//!
//! One test in this file: it reads a process-wide counter.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::audit::counters::RECORDS;
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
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
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
}

fn read_tag(sock: &mut Stream) -> u8 {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return tag;
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

fn connect(addr: SocketAddr) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut s = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    s.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version");
    s.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_tag(&mut s), 0x70);
    s
}

fn logon(s: &mut Stream, password: &str) -> u8 {
    s.write_all(&msg(
        0x6A,
        vec![map(&[
            ("scheme", Value::Str("basic".into())),
            ("principal", Value::Str("alice".into())),
            ("credentials", Value::Str(password.into())),
        ])],
    ))
    .expect("logon");
    read_tag(s)
}

/// Wait until the records counter stops moving: every record enqueued so far
/// is durable.
fn settled() -> u64 {
    let mut last = RECORDS.load(Ordering::Acquire);
    loop {
        std::thread::sleep(Duration::from_millis(300));
        let now = RECORDS.load(Ordering::Acquire);
        if now == last {
            return now;
        }
        last = now;
    }
}

#[test]
fn an_authorization_denial_is_durable_before_its_failure_reaches_the_client() {
    let root: PathBuf = std::env::temp_dir().join(format!("engram-srv-ack-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in ["conf", "audit", "beacons", "export"] {
        std::fs::create_dir_all(root.join(d)).expect("dir");
    }
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(root.join("conf/alice.phc"), phc).expect("write");
    let verifier = format!("file:{}", root.join("conf/alice.phc").display()).replace('\\', "/");
    let sec = SecurityConfig::parse(&format!(
        "[keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"{verifier}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n{}",
        lit(&root.join("conf/keystore")),
        lit(&root.join("conf/unlock")),
        lit(&root.join("audit")),
        lit(&root.join("beacons/beacons")),
        lit(&root.join("export/audit.jsonl")),
        pki().tls_section(),
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });

    // A failed LOGON: its record is durable before the FAILURE arrives.
    let mut s = connect(addr);
    let before = settled();
    assert_eq!(logon(&mut s, "wrong"), 0x7F);
    assert!(
        RECORDS.load(Ordering::Acquire) > before,
        "the authentication failure reached the client before its audit record was durable"
    );

    // A denied statement: the same.
    let mut s = connect(addr);
    assert_eq!(logon(&mut s, "pw"), 0x70);
    let before = settled();
    let mut b = msg(0x10, vec![Pack::Value(Value::Str("CREATE (:Secret)".into())), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    s.write_all(&b).expect("run");
    assert_eq!(read_tag(&mut s), 0x7F, "a reader's write is denied");
    let at_reply = RECORDS.load(Ordering::Acquire);
    assert!(
        at_reply > before,
        "the denial reached the client before its audit record was durable"
    );

    // And an ALLOWED statement records nothing: audit cost scales with
    // denials, logins and administration, never with throughput.
    s.write_all(&msg(0x0F, vec![])).expect("reset");
    assert_eq!(read_tag(&mut s), 0x7E, "PULL after the failure is IGNORED");
    assert_eq!(read_tag(&mut s), 0x70, "RESET");
    let quiet = settled();
    for _ in 0..20 {
        let mut b = msg(0x10, vec![Pack::Value(Value::Str("RETURN 1".into())), map(&[]), map(&[])]);
        b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
        s.write_all(&b).expect("run");
        assert_eq!(read_tag(&mut s), 0x70);
        assert_eq!(read_tag(&mut s), 0x71);
        assert_eq!(read_tag(&mut s), 0x70);
    }
    assert_eq!(settled(), quiet, "an allowed statement wrote an audit record");

    // What was recorded names the actor's pseudonym and the statement's
    // shape, never its text.
    let deadline = Instant::now() + Duration::from_secs(10);
    let lines = loop {
        let text = std::fs::read_to_string(root.join("export/audit.jsonl")).unwrap_or_default();
        if text.contains("\"event\":\"denied\"") || Instant::now() > deadline {
            break text;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let denied = lines
        .lines()
        .find(|l| l.contains("\"event\":\"denied\""))
        .unwrap_or_else(|| panic!("no denial in the export: {lines}"));
    assert!(!denied.contains("Secret"), "statement text reached the audit record: {denied}");
    assert!(lines.contains("\"event\":\"auth_failed\""), "{lines}");
    let _ = std::fs::remove_dir_all(&root);
}
