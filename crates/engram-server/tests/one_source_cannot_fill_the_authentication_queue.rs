// Real threads and a real clock: whether one source's LOGONs leave room for
// another's is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! The authentication pool's queue is shared out by source (remediation plan
//! G4-fair-share, the `[R2/M41]` follow-up).
//!
//! LOGONs wait for a thread to verify them in a queue of `auth_queue` places,
//! and one that finds it full is refused at once as transient. Nothing
//! counted whose LOGONs held the places: one source that connected, sent a
//! LOGON and closed, over and over, while the threads were busy, filled the
//! queue with LOGONs nobody was left to answer, and every other source's
//! LOGON was refused with `NoThreadsAvailable` until the threads caught up.
//! A source's LOGONs now hold at most its share of the places — as many as
//! the unauthenticated connections it may hold (`unauthenticated_per_source`),
//! and never more than half the queue — and one past it is refused as
//! transient, as one past the whole queue is, but answered and recorded as
//! what it is: its source's share, not a server out of threads.
//!
//! The pool's one thread is held by a bearer LOGON whose provider does not
//! answer, so the queue fills however fast the machine verifies a password;
//! everything that needs the thread held is done well inside that request's
//! ten-second timeout.
//! The sources are connections a gateway hands the server for clients it
//! reached elsewhere ([`Host::connect_forwarded`]): each label a source of
//! its own, as two addresses are.

#[path = "../../engram-oidc/tests/support/issuer.rs"]
mod issuer;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::counters::LOGONS_REFUSED_AT_THEIR_SOURCES_SHARE;
use engram_server::host::{Connection, Host, HostOptions};
use engram_store::Store;
use issuer::MockIssuer;
use serde_json::json;

/// The pool's places, and one source's share of them.
const QUEUE: usize = 4;
const PER_SOURCE: usize = 2;

/// The LOGONs the flooding source sends and walks away from: more than the
/// whole queue.
const FLOOD: usize = 3 * QUEUE;

/// How long any one reply may take before the test calls it a stall.
const PATIENCE: Duration = Duration::from_secs(20);

const NO_THREADS: &str = "Neo.TransientError.Request.NoThreadsAvailable";

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dirs(PathBuf);

impl Dirs {
    fn new() -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-auth-queue-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("dir");
        Dirs(root)
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `flood` and `quiet`, two accounts of realm 1, and `idp`, a provider whose
/// tokens the server verifies.
fn config(d: &Dirs, idp: &MockIssuer) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let p = d.0.join("pw.phc");
    std::fs::write(&p, format!("{phc}\n")).expect("write");
    let verifier = format!("'file:{}'", p.display());
    let mut text = format!(
        "[auth]\nunauthenticated_per_source = {PER_SOURCE}\n\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n"
    );
    for who in ["flood", "quiet"] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {verifier}\nrealms = [1]\nroles = [\"reader\"]\n"
        ));
    }
    text.push_str(&format!(
        "\n[[oidc.issuer]]\nissuer = \"{}\"\naudiences = [\"engram\"]\nsystem_roots = false\n",
        idp.issuer()
    ));
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;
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

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn basic(who: &str) -> Vec<u8> {
    msg(LOGON, vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])])
}

/// A reply's tag, and its failure code if it is one.
fn decode(bytes: &[u8]) -> (u8, String) {
    let (tag, code, _) = decode_failure(bytes);
    (tag, code)
}

/// A reply's tag, and its failure code and message if it is one.
fn decode_failure(bytes: &[u8]) -> (u8, String, String) {
    let size = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    let Ok(Pack::Struct { tag, fields }) = Decoder::new(&bytes[2..2 + size]).decode() else {
        panic!("an undecodable reply");
    };
    let text = |m: &std::collections::BTreeMap<String, Value>, k: &str| match m.get(k) {
        Some(Value::Str(c)) => c.clone(),
        _ => String::new(),
    };
    match fields.into_iter().next().map(|f| f.into_value()) {
        Some(Ok(Value::Map(m))) => (tag, text(&m, "code"), text(&m, "message")),
        _ => (tag, String::new(), String::new()),
    }
}

/// A connection from `label`, past HELLO.
fn hello(host: &Host, label: &str) -> Connection {
    let c = host.connect_forwarded(label).expect("a forwarded connection");
    c.send(DRIVER_HANDSHAKE.to_vec()).expect("handshake");
    assert_eq!(c.recv_timeout(PATIENCE).expect("the Bolt version").len(), 4);
    c.send(msg(HELLO, vec![map(&[("user_agent", s("auth-queue/1"))])])).expect("hello");
    let (tag, _) = decode(&c.recv_timeout(PATIENCE).expect("HELLO's answer"));
    assert_eq!(tag, SUCCESS, "HELLO");
    c
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

#[test]
fn one_source_cannot_fill_the_authentication_queue() {
    let d = Dirs::new();
    let idp = MockIssuer::start();
    let cfg = ServerConfig {
        auth_threads: 1,
        auth_queue: QUEUE,
        security: Some(Arc::new(config(&d, &idp))),
        ..ServerConfig::default()
    };
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("boot");

    // The pool's one thread, held: a bearer LOGON signed by a key its
    // provider has just rotated to, which the server must fetch — from a
    // provider that does not answer.
    idp.rotate();
    idp.set_blackholed(true);
    let t = unix_secs();
    let token = idp.token(&json!({
        "iss": idp.issuer(), "sub": "stuck", "aud": ["engram"], "iat": t, "exp": t + 600,
    }));
    let stuck = hello(&host, "flood");
    stuck
        .send(msg(LOGON, vec![map(&[("scheme", s("bearer")), ("credentials", s(&token))])]))
        .expect("the stuck LOGON");
    let deadline = Instant::now() + PATIENCE;
    while idp.held() == 0 {
        assert!(Instant::now() < deadline, "the provider was never asked");
        std::thread::sleep(Duration::from_millis(10));
    }

    // One source connects, sends a LOGON and walks away, over and over: more
    // LOGONs than the whole queue holds. One with no room is refused at once;
    // one queued is not answered, and its connection closes on it, leaving it
    // its place. Each is given a moment for its refusal, so every one has
    // been read before the next source's LOGON — and all of it well inside
    // the stuck request's timeout, which would free the thread.
    for _ in 0..FLOOD {
        let c = hello(&host, "flood");
        c.send(basic("flood")).expect("a flood LOGON");
        if let Ok(reply) = c.recv_timeout(Duration::from_millis(300)) {
            let (tag, code) = decode(&reply);
            assert_eq!((tag, code.as_str()), (FAILURE, NO_THREADS), "a flood LOGON was answered");
        }
        drop(c);
    }

    // Another source's LOGON, while the thread is still held: queued, not
    // refused — so nothing comes back until the thread is free.
    let quiet = hello(&host, "quiet");
    quiet.send(basic("quiet")).expect("the quiet LOGON");
    if let Ok(reply) = quiet.recv_timeout(Duration::from_secs(1)) {
        let (tag, code) = decode(&reply);
        panic!(
            "another source's LOGON was answered while the pool's thread was held (0x{tag:02X} {code}): \
             the flooding source's LOGONs filled the authentication queue"
        );
    }
    // Its share queued, and every LOGON past it refused at its share, as one
    // past the whole queue is.
    let refused = || LOGONS_REFUSED_AT_THEIR_SOURCES_SHARE.load(Ordering::Relaxed);
    let deadline = Instant::now() + PATIENCE;
    while refused() < (FLOOD - PER_SOURCE) as u64 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        refused(),
        (FLOOD - PER_SOURCE) as u64,
        "the flooding source's LOGONs past its share of the queue were not refused at it"
    );

    // One more from the flooding source, on a connection that waits for its
    // answer: refused as transient, as one past the whole queue is, and told
    // why — its address's share, not a server out of threads, since the
    // queue has room.
    let more = hello(&host, "flood");
    more.send(basic("flood")).expect("one more flood LOGON");
    let (tag, code, message) = decode_failure(&more.recv_timeout(PATIENCE).expect("its answer"));
    assert_eq!((tag, code.as_str()), (FAILURE, NO_THREADS), "a LOGON past its source's share of the queue");
    assert!(
        message.contains("its share"),
        "a LOGON refused at its source's share of the queue was told something else: {message:?}"
    );
    idp.set_blackholed(false);
    let (tag, code) = decode(&quiet.recv_timeout(PATIENCE).expect("the quiet LOGON's answer"));
    assert_eq!(tag, SUCCESS, "another source's LOGON was refused ({code}) once the thread was free");
    assert_ne!(code, NO_THREADS);
    drop((stuck, quiet));
}
