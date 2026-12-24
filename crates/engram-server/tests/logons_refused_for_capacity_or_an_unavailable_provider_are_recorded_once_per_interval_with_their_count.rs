#![allow(clippy::disallowed_methods)]
//! A LOGON refused because no thread was free to verify it, or because its
//! identity provider could not be asked, costs its sender nothing: no
//! credential is checked, and the throttle is charged nothing, since the
//! refusal decided nothing about the credential. A client retrying at wire
//! speed sends as many as its connections carry, and each would be a
//! durable record of its own (remediation plan M28). The first of an
//! interval from a source, for a principal, is a record of its own, durable
//! before its reply; the rest are counted into one record that says how many
//! it stands for, written when the interval ends or the trail stops.
//!
//! One test in this file: it reads a process-wide counter, and stops every
//! trail in the process.

#[path = "../../engram-oidc/tests/support/issuer.rs"]
mod issuer;

use std::collections::BTreeMap;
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
use issuer::MockIssuer;
use serde_json::json;

const AUD: &str = "engram";
const UNAVAILABLE: &str = "Neo.TransientError.Security.AuthProviderFailed";
const AT_CAPACITY: &str = "Neo.TransientError.Request.NoThreadsAvailable";
/// The LOGONs refused in each case, from one source, for one principal.
const REFUSALS: u64 = 6;

/// A directory for a server's keys, trail and export, removed on drop.
struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!("engram-srv-refused-logons-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "export"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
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

/// A local reader of realm 1, `alice`, beside the stand-in provider as a
/// trusted issuer, its trail in `d` and exported as JSON Lines; realm 1 is
/// served, over the harness's TLS. Every connection comes from loopback, so
/// its share of the unauthenticated connections is raised to take them all.
fn serve(idp: &MockIssuer, d: &Dirs, cfg: ServerConfig) -> SocketAddr {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("conf/alice.phc"), format!("{phc}\n")).expect("write");
    let verifier = format!("file:{}", d.p("conf/alice.phc").display()).replace('\\', "/");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nunauthenticated_per_source = 64\n\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"{verifier}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n\
         [[oidc.issuer]]\nissuer = \"{}\"\naudiences = [\"{AUD}\"]\nsystem_roots = false\n\n\
         {}",
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
        idp.issuer(),
        pki().tls_section(),
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(30)),
        ..cfg
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

/// A token for `sub` of an organisation bound to no realm: it verifies, and
/// opens nothing — enough to make the server fetch, and need, the
/// provider's keys.
fn token(idp: &MockIssuer, sub: &str) -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    idp.token(&json!({
        "iss": idp.issuer(),
        "sub": sub,
        "aud": [AUD],
        "iat": t,
        "exp": t + 600,
        "urn:zitadel:iam:user:resourceowner:id": "org-unbound",
    }))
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

fn read_one(sock: &mut Stream) -> (u8, BTreeMap<String, Value>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("a reply within the read timeout");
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
        sock.read_exact(&mut chunk).expect("a reply within the read timeout");
        payload.extend_from_slice(&chunk);
    }
}

fn code(m: &BTreeMap<String, Value>) -> String {
    match m.get("code") {
        Some(Value::Str(c)) => c.clone(),
        _ => String::new(),
    }
}

/// Connect over TLS, and HELLO.
fn hello(addr: SocketAddr) -> Stream {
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
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock
}

fn password_logon() -> Vec<u8> {
    msg(0x6A, vec![map(&[("scheme", s("basic")), ("principal", s("alice")), ("credentials", s("pw"))])])
}

fn bearer_logon(token: &str) -> Vec<u8> {
    msg(0x6A, vec![map(&[("scheme", s("bearer")), ("credentials", s(token))])])
}

fn wait_until(what: &str, within: Duration, done: impl Fn() -> bool) {
    let deadline = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen within {within:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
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

/// [`REFUSALS`] LOGONs of `logon`, each on a connection of its own, each
/// refused with `refused`. The first's record is durable before its reply:
/// the records counter, which counts a record only once its batch is
/// fsynced, has moved past where it stood, settled, before it was sent.
fn refused_in_turn(addr: SocketAddr, logon: &[u8], refused: &str, why: &str) {
    for i in 0..REFUSALS {
        let mut sock = hello(addr);
        let before = if i == 0 { settled() } else { 0 };
        sock.write_all(logon).expect("logon");
        let (tag, m) = read_one(&mut sock);
        let at_reply = RECORDS.load(Ordering::Acquire);
        assert_eq!((tag, code(&m).as_str()), (0x7F, refused), "LOGON {i} {why}: {m:?}");
        if i == 0 {
            assert!(
                at_reply > before,
                "the first LOGON refused {why} reached the client before its audit record was durable"
            );
        }
    }
}

/// Stop every trail, so what it counted is written and exported.
fn close_every_trail() {
    engram_server::audit::close_every_trail(Duration::from_secs(10)).expect("the trails stop with a beacon");
}

/// The counts of `d`'s failed-login records for `reason`, claiming `subject`.
fn counts(d: &Dirs, reason: &str, subject: &str) -> (Vec<u64>, String) {
    let text = std::fs::read_to_string(d.p("export/audit.jsonl")).expect("the export");
    let counts = text
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|r| r["event"] == "auth_failed" && r["reason"] == reason && r["claimed_subject"] == subject)
        .map(|r| {
            assert_eq!(r["source_address"], "127.0.0.1", "a refused LOGON does not name its source: {r}");
            r["count"].as_u64().unwrap_or(1)
        })
        .collect();
    (counts, text)
}

#[test]
fn logons_refused_for_capacity_or_an_unavailable_provider_are_recorded_once_per_interval_with_their_count() {
    // At capacity: one thread verifies, and no LOGON may wait for it; the
    // thread is held by a bearer LOGON whose provider does not answer.
    let busy_idp = MockIssuer::start();
    let busy = Dirs::new("capacity");
    let addr = serve(
        &busy_idp,
        &busy,
        ServerConfig {
            auth_threads: 1,
            auth_queue: 0,
            ..ServerConfig::default()
        },
    );
    let mut holder = hello(addr);
    busy_idp.set_blackholed(true);
    holder.write_all(&bearer_logon(&token(&busy_idp, "holder"))).expect("logon");
    wait_until("the provider taking a request", Duration::from_secs(10), || busy_idp.held() >= 1);
    refused_in_turn(addr, &password_logon(), AT_CAPACITY, "with no thread free to verify it");
    // The thread is let go, and its LOGON answered, before the next case
    // reads the records counter.
    busy_idp.set_blackholed(false);
    let _ = read_one(&mut holder);

    // An unavailable provider: the key set is fetched while it answers; then
    // it rotates its signing key, so every new token names a key the server
    // does not hold, and stops answering. The LOGON that asks it waits out
    // the request; every one after it is refused at once.
    let down_idp = MockIssuer::start();
    let down = Dirs::new("provider");
    let addr = serve(&down_idp, &down, ServerConfig::default());
    let mut first = hello(addr);
    first.write_all(&bearer_logon(&token(&down_idp, "someone"))).expect("logon");
    assert_eq!(read_one(&mut first).0, 0x7F, "a token of an unbound organisation opens nothing");
    down_idp.rotate();
    down_idp.set_blackholed(true);
    // Its own subject: its refusal, once its request times out, is counted
    // apart from the ones below.
    let mut asking = hello(addr);
    asking.write_all(&bearer_logon(&token(&down_idp, "asking"))).expect("logon");
    wait_until("the provider taking a request", Duration::from_secs(10), || down_idp.held() >= 1);
    refused_in_turn(addr, &bearer_logon(&token(&down_idp, "someone")), UNAVAILABLE, "as its provider unavailable");

    close_every_trail();
    for (d, reason, subject) in [
        (&busy, "no thread was free to verify the credential", "alice"),
        (&down, "the identity provider is unavailable", "someone"),
    ] {
        let (counts, text) = counts(d, reason, subject);
        assert_eq!(
            counts,
            vec![1, REFUSALS - 1],
            "{REFUSALS} LOGONs refused ({reason}) from one source for {subject} in one interval are not one record \
             of the first and one counting the rest:\n{text}"
        );
    }
    down_idp.set_blackholed(false);
}
