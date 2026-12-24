#![allow(clippy::disallowed_methods)]
//! Counting a principal's repeated denials into one record (remediation plan
//! M28) keeps audit-before-ack for the denial that starts each interval: it
//! is durable before its FAILURE reaches the client, as every denial was.
//! The ones after it within the interval are counted, and the count is on
//! the record by the time the trail stops. The records counter is read the
//! instant a reply arrives: it counts a record only once its batch has been
//! fsynced.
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

fn logged_on(addr: SocketAddr) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut s = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    s.write_all(&HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version");
    s.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_tag(&mut s), 0x70);
    s.write_all(&msg(
        0x6A,
        vec![map(&[
            ("scheme", Value::Str("basic".into())),
            ("principal", Value::Str("alice".into())),
            ("credentials", Value::Str("pw".into())),
        ])],
    ))
    .expect("logon");
    assert_eq!(read_tag(&mut s), 0x70, "alice logs on");
    s
}

/// A write by a reader: denied. Returns once the FAILURE has arrived, and the
/// connection is ready again.
fn denied(s: &mut Stream) -> u64 {
    let mut b = msg(0x10, vec![Pack::Value(Value::Str("CREATE (:Secret)".into())), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    s.write_all(&b).expect("run");
    assert_eq!(read_tag(s), 0x7F, "a reader's write is denied");
    let at_reply = RECORDS.load(Ordering::Acquire);
    assert_eq!(read_tag(s), 0x7E, "PULL after the failure is IGNORED");
    s.write_all(&msg(0x0F, vec![])).expect("reset");
    assert_eq!(read_tag(s), 0x70, "RESET");
    at_reply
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
fn the_first_denial_of_an_interval_is_still_durable_before_its_reply() {
    let root: PathBuf = std::env::temp_dir().join(format!("engram-srv-first-denial-{}", std::process::id()));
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
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n\
         {}",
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

    let mut s = logged_on(addr);
    // The interval's first denial: on disk before its FAILURE arrives.
    let before = settled();
    assert!(
        denied(&mut s) > before,
        "the first denial of an interval reached the client before its audit record was durable"
    );
    // The ones after it within the interval are counted, not each written.
    let before = settled();
    for _ in 0..3 {
        denied(&mut s);
    }
    assert_eq!(
        settled(),
        before,
        "a denial repeated within its interval was a durable record of its own: a principal's denials \
         each write the trail, however fast it sends them"
    );

    // And the count is on the record once the trail stops.
    engram_server::audit::close_every_trail(Duration::from_secs(10)).expect("the trail stops with a beacon");
    let text = std::fs::read_to_string(root.join("export/audit.jsonl")).expect("the export");
    let counts: Vec<u64> = text
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|r| r["event"] == "denied")
        .map(|r| r["count"].as_u64().unwrap_or(1))
        .collect();
    assert_eq!(counts, vec![1, 3], "four denials are not the first and a record counting three:\n{text}");
    let _ = std::fs::remove_dir_all(&root);
}
