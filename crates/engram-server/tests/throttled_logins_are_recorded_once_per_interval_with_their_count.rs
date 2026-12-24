#![allow(clippy::disallowed_methods)]
//! A throttled login costs its sender nothing — no credential is checked —
//! so a client retrying at wire speed sends as many as its connection
//! carries, and each was once a durable record of its own (remediation plan
//! M28). Now the first throttled login of an interval from a source is a
//! record of its own, durable before its reply, and the rest are counted into
//! one record that says how many it stands for — written when the interval
//! ends, or when the trail stops. And a source's failed logins are counted
//! per principal they claimed (M31), so guesses at two accounts are two
//! counts, each naming its account.
//!
//! Each test stops every audit trail in the process to have its counts
//! written, so they run one at a time.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const HANDSHAKE: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const THROTTLED: &str = "Neo.ClientError.Security.AuthenticationRateLimit";
const REFUSED: &str = "Neo.ClientError.Security.Unauthorized";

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

fn read_one(sock: &mut Stream) -> (u8, BTreeMap<String, Value>) {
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
                _ => BTreeMap::new(),
            };
            return (tag, m);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// One test at a time: each stops every trail in the process.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// A LOGON as mallory, who has no account, on a connection of its own: the
/// failure code it was answered with.
fn attempt(addr: SocketAddr) -> String {
    attempt_as(addr, "mallory")
}

/// A LOGON as `principal`, who has no account, on a connection of its own:
/// the failure code it was answered with.
fn attempt_as(addr: SocketAddr, principal: &str) -> String {
    let mut s = engram_test_tls::stream(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    s.write_all(&HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version");
    s.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut s).0, 0x70, "HELLO");
    s.write_all(&msg(
        0x6A,
        vec![map(&[
            ("scheme", Value::Str("basic".into())),
            ("principal", Value::Str(principal.into())),
            ("credentials", Value::Str("guess".into())),
        ])],
    ))
    .expect("logon");
    let (tag, m) = read_one(&mut s);
    assert_eq!(tag, 0x7F, "{principal} has no account: {m:?}");
    match m.get("code") {
        Some(Value::Str(c)) => c.clone(),
        other => panic!("a failure with no code: {other:?}"),
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// A server whose only account is alice's, its trail in `root` and exported
/// as JSON Lines, serving the harness's TLS.
fn serve(root: &Path) -> SocketAddr {
    let _ = std::fs::remove_dir_all(root);
    for d in ["conf", "audit", "beacons", "export"] {
        std::fs::create_dir_all(root.join(d)).expect("dir");
    }
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(root.join("conf/alice.phc"), phc).expect("write");
    let verifier = format!("file:{}", root.join("conf/alice.phc").display()).replace('\\', "/");
    let sec = SecurityConfig::parse(&format!(
        "[keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"{verifier}\"\nrealms = [1]\nroles = []\n\n\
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
    let deadline = Instant::now() + Duration::from_secs(10);
    while engram_test_tls::nothing_listens_at(addr, Duration::from_secs(1)) {
        assert!(Instant::now() < deadline, "the server never listened");
        std::thread::sleep(Duration::from_millis(20));
    }
    addr
}

/// Stop every trail, so what it counted is written and exported, and read
/// back the records of `event`.
fn exported(root: &Path, event: &str) -> (Vec<serde_json::Value>, String) {
    engram_server::audit::close_every_trail(Duration::from_secs(10)).expect("the trail stops with a beacon");
    let text = std::fs::read_to_string(root.join("export/audit.jsonl")).expect("the export");
    let records = text
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|r| r["event"] == event)
        .collect();
    (records, text)
}

#[test]
fn throttled_logins_are_recorded_once_per_interval_with_their_count() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let root: PathBuf = std::env::temp_dir().join(format!("engram-srv-throttled-{}", std::process::id()));
    let addr = serve(&root);

    // Failures until the throttle bites, then throttled logins — each
    // throttled window ends in one more failure, which doubles the next.
    const THROTTLED_LOGINS: u64 = 12;
    let mut throttled = 0;
    let deadline = Instant::now() + Duration::from_secs(40);
    while throttled < THROTTLED_LOGINS {
        assert!(Instant::now() < deadline, "{throttled} throttled logins in 40 s");
        match attempt(addr).as_str() {
            THROTTLED => throttled += 1,
            REFUSED => {}
            other => panic!("mallory's LOGON was answered {other}"),
        }
    }

    // Stopping the trail writes out what it counted, and exports it.
    let (records, text) = exported(&root, "login_throttled");
    let counts: Vec<u64> = records.iter().map(|r| r["count"].as_u64().unwrap_or(1)).collect();
    assert_eq!(
        counts.iter().sum::<u64>(),
        THROTTLED_LOGINS,
        "the records do not account for every throttled login: {counts:?}\n{text}"
    );
    assert_eq!(
        counts,
        vec![1, THROTTLED_LOGINS - 1],
        "{THROTTLED_LOGINS} throttled logins from one source in one interval are not one record of the \
         first and one counting the rest:\n{text}"
    );
    let counted = &records[1];
    assert_eq!(counted["refusals"].as_u64(), Some(THROTTLED_LOGINS - 1), "{counted}");
    assert_eq!(counted["realm"].as_u64(), Some(0), "filed under the system realm, as a login's refusal is: {counted}");
    // Each names the address it came from and the principal it claimed, by
    // pseudonym (remediation plan M31) — the count its latest's.
    for r in &records {
        assert_eq!(r["source_address"], "127.0.0.1", "a throttled login does not name its source: {r}");
        assert_eq!(r["claimed_subject"], "mallory", "a throttled login does not name its claimed principal: {r}");
    }
    assert_eq!(records[0]["source"], counted["source"], "one address, two pseudonyms:\n{text}");
    let _ = std::fs::remove_dir_all(&root);
}

/// A flood of failed logins from one address guessing at two accounts is two
/// counts, one per account, each naming its account — not one count that
/// names whichever was guessed last (remediation plan M31). Three guesses at
/// each, in turn: within the throttle's free failures for each account, and
/// for the address.
#[test]
fn a_failed_login_flood_is_counted_per_source_and_claimed_principal() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let root: PathBuf = std::env::temp_dir().join(format!("engram-srv-failed-flood-{}", std::process::id()));
    let addr = serve(&root);
    for _ in 0..3 {
        for who in ["mallory", "eve"] {
            assert_eq!(attempt_as(addr, who), REFUSED, "{who}'s guess was not refused as a failed login");
        }
    }

    let (records, text) = exported(&root, "auth_failed");
    let counts = |who: &str| -> Vec<u64> {
        records
            .iter()
            .filter(|r| r["claimed_subject"] == who)
            .map(|r| r["count"].as_u64().unwrap_or(1))
            .collect()
    };
    for who in ["mallory", "eve"] {
        assert_eq!(
            counts(who),
            vec![1, 2],
            "three failed logins claiming {who}, among another account's from the same address, are not one \
             record of the first and one counting the rest, naming {who}:\n{text}"
        );
    }
    assert_eq!(records.len(), 4, "the failed logins are not two records per account:\n{text}");
    for r in &records {
        assert_eq!(r["source_address"], "127.0.0.1", "a failed login does not name its source: {r}");
    }
    let _ = std::fs::remove_dir_all(&root);
}
