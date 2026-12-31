#![allow(clippy::disallowed_methods)]
//! Authentication off the engine workers (remediation plan H11, parts 1 and
//! 2), over a real socket: a LOGON's credential is verified on the
//! server's authentication threads, never on the worker that runs its
//! session's statements, so an identity provider that has stopped answering
//! holds no statement of any other session; the provider is asked once while
//! it is down rather than once per LOGON, and a LOGON naming it is refused at
//! once, as transient, instead of each waiting out the request timeout; and
//! a LOGON with no room to wait for a thread is refused, never parked.

#[path = "../../engram-oidc/tests/support/issuer.rs"]
mod issuer;

use std::collections::BTreeMap;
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
use issuer::MockIssuer;
use serde_json::json;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory for the local account's verifier, removed on drop.
struct Secrets(PathBuf);

impl Secrets {
    fn new() -> Secrets {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-authpool-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Secrets(d)
    }
}

impl Drop for Secrets {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const AUD: &str = "engram";
const UNAVAILABLE: &str = "Neo.TransientError.Security.AuthProviderFailed";
const AT_CAPACITY: &str = "Neo.TransientError.Request.NoThreadsAvailable";

/// A local reader of realm 1, `alice`, beside the stand-in provider as a
/// trusted issuer; realm 1 is served, over the harness's TLS. Every
/// connection comes from loopback, so its share of the unauthenticated
/// connections is raised to take them all.
fn serve(idp: &MockIssuer, secrets: &Secrets, cfg: ServerConfig) -> SocketAddr {
    serve_with(idp, secrets, cfg, false)
}

/// [`serve`], with the provider's introspection endpoint asked about every
/// token when `introspect`.
fn serve_with(idp: &MockIssuer, secrets: &Secrets, cfg: ServerConfig, introspect: bool) -> SocketAddr {
    let introspection = if introspect {
        let secret = secrets.0.join("introspection-secret");
        std::fs::write(&secret, "secret").expect("write");
        format!(
            "\n[oidc.issuer.introspection]\nendpoint = \"{}/introspect\"\nclient_id = \"engram\"\n\
             client_secret = \"file:{}\"\n",
            idp.issuer(),
            secret.display().to_string().replace('\\', "/"),
        )
    } else {
        String::new()
    };
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let verifier = secrets.0.join("alice.phc");
    std::fs::write(&verifier, format!("{phc}\n")).expect("write");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nunauthenticated_per_source = 64\n\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"file:{}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n\
         [[oidc.issuer]]\nissuer = \"{}\"\naudiences = [\"{AUD}\"]\nsystem_roots = false\n{introspection}\n\
         {}",
        verifier.display().to_string().replace('\\', "/"),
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

/// A token of an organisation bound to no realm: it verifies, and opens
/// nothing — enough to make the server fetch, and need, the provider's keys.
fn token(idp: &MockIssuer) -> String {
    token_with_jti(idp, "")
}

/// [`token`], told apart from every other by `jti`: a question of its own
/// for introspection.
fn token_with_jti(idp: &MockIssuer, jti: &str) -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    idp.token(&json!({
        "iss": idp.issuer(),
        "sub": "someone",
        "aud": [AUD],
        "iat": t,
        "exp": t + 600,
        "urn:zitadel:iam:user:resourceowner:id": "org-unbound",
        "jti": jti,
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
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// The next message, its tag and first field as a map — `None` when nothing
/// arrives within the socket's read timeout.
fn try_read_one(sock: &mut Stream) -> Option<(u8, BTreeMap<String, Value>)> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).ok()?;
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
            return Some((tag, m));
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

fn read_one(sock: &mut Stream) -> (u8, BTreeMap<String, Value>) {
    try_read_one(sock).expect("a reply within the read timeout")
}

fn code(m: &BTreeMap<String, Value>) -> String {
    match m.get("code") {
        Some(Value::Str(c)) => c.clone(),
        _ => String::new(),
    }
}

/// A FAILURE's `retry_after_ms`: when it says to try again.
fn retry_after(m: &BTreeMap<String, Value>) -> Option<i64> {
    match m.get("retry_after_ms") {
        Some(Value::Int(ms)) => Some(*ms),
        _ => None,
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

/// RUN + PULL of `RETURN 1`: whether it answered 1.
fn return_one(sock: &mut Stream) -> bool {
    let mut b = msg(0x10, vec![Pack::Value(s("RETURN 1")), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let run = read_one(sock);
    let record = read_one(sock);
    let pull = read_one(sock);
    run.0 == 0x70 && record.0 == 0x71 && pull.0 == 0x70
}

fn wait_until(what: &str, within: Duration, done: impl Fn() -> bool) {
    let deadline = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen within {within:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

// ─── The tests ──────────────────────────────────────────────────────────────

/// The G4 shape for an identity provider: the provider stops answering while
/// the server's key set is stale — the provider has rotated its signing key,
/// so every new token names a key the server does not hold — and twenty
/// bearer LOGONs arrive. A local password session on the SAME worker still
/// answers `RETURN 1` within a second, a new password LOGON is not held
/// behind them, the provider is asked once, and every LOGON but the one
/// whose request is out is refused at once as transient.
#[test]
fn an_unreachable_identity_provider_does_not_stall_the_engine() {
    let idp = MockIssuer::start();
    let secrets = Secrets::new();
    let addr = serve(
        &idp,
        &secrets,
        ServerConfig {
            workers: 1,
            // None of the standby workers called to the queue past a long turn
            // (ledger L-2189): with them, a statement behind a LOGON verified
            // on the engine worker is answered all the same, and what this
            // test is for went unseen.
            standby_workers: Some(0),
            ..ServerConfig::default()
        },
    );

    let mut alice = hello(addr);
    alice.write_all(&password_logon()).expect("logon");
    assert_eq!(read_one(&mut alice).0, 0x70, "alice logs on");
    assert!(return_one(&mut alice));
    // The key set is fetched while the provider answers: the token verifies,
    // and opens nothing.
    let mut first = hello(addr);
    first.write_all(&bearer_logon(&token(&idp))).expect("logon");
    assert_eq!(read_one(&mut first).0, 0x7F, "a token of an unbound organisation opens nothing");
    assert!(idp.jwks_fetches() >= 1, "the key set was fetched");

    // Twenty clients, past HELLO before the outage so that each LOGON below
    // is the only thing it waits on.
    let mut clients: Vec<Stream> = (0..20).map(|_| hello(addr)).collect();
    idp.rotate();
    idp.set_blackholed(true);
    let asked_before = idp.requests();
    let t = token(&idp);
    for c in &mut clients {
        c.write_all(&bearer_logon(&t)).expect("logon");
    }
    wait_until("the provider taking a request", Duration::from_secs(10), || idp.held() >= 1);
    std::thread::sleep(Duration::from_millis(100));

    let started = Instant::now();
    assert!(return_one(&mut alice), "alice's statement answered");
    let waited = started.elapsed();
    assert!(
        waited < Duration::from_secs(1),
        "RETURN 1 on the worker the LOGONs arrived on took {waited:?}: the worker waited on the identity provider"
    );

    let started = Instant::now();
    let mut again = hello(addr);
    again.write_all(&password_logon()).expect("logon");
    let (tag, m) = read_one(&mut again);
    let waited = started.elapsed();
    assert_eq!(tag, 0x70, "a password LOGON during the outage: {m:?}");
    assert!(
        waited < Duration::from_secs(1),
        "a password LOGON during the outage took {waited:?}: it waited behind the bearer LOGONs"
    );

    let mut unavailable = 0;
    for c in &mut clients {
        c.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
        if let Some((0x7F, m)) = try_read_one(c) {
            if code(&m) == UNAVAILABLE {
                unavailable += 1;
                // When to retry reaches the driver, through the
                // authentication threads and the provider's own backoff:
                // within the longest backoff, a minute.
                let told = retry_after(&m);
                assert!(
                    told.is_some_and(|ms| ms > 0 && ms <= 60_000),
                    "a LOGON refused while its provider is unavailable was told {told:?} of when to retry: {m:?}"
                );
            }
        }
    }
    assert!(
        unavailable >= 19,
        "{unavailable} of 20 bearer LOGONs were refused at once as the provider being unavailable"
    );
    assert_eq!(
        idp.requests() - asked_before,
        1,
        "the provider was asked more than once while it did not answer"
    );
    idp.set_blackholed(false);
}

/// One authentication thread, room for one LOGON to wait for it: with the
/// thread held by a LOGON whose provider does not answer, two password
/// LOGONs arrive together. Whichever the worker hands over first takes the
/// one place in the queue — which one is the scheduler's to decide, so the
/// test does not — and the other is refused at once with a transient error
/// and its connection closed, never parked. The one that waited is not
/// answered while the thread is held, and is verified once it is free.
#[test]
fn a_full_authentication_queue_refuses_a_logon_rather_than_parking() {
    let idp = MockIssuer::start();
    let secrets = Secrets::new();
    let addr = serve(
        &idp,
        &secrets,
        ServerConfig {
            workers: 1,
            auth_threads: 1,
            auth_queue: 1,
            ..ServerConfig::default()
        },
    );
    let mut holder = hello(addr);
    let mut pair = [hello(addr), hello(addr)];
    idp.set_blackholed(true);

    holder.write_all(&bearer_logon(&token(&idp))).expect("logon");
    wait_until("the provider taking a request", Duration::from_secs(10), || idp.held() >= 1);

    // Each connection's first reply, and whether a refused one was closed
    // after it, as it comes. A TLS session is one state that a second handle
    // cannot share, so each reader takes its connection and hands it back
    // once it has read.
    let (tx, rx) = std::sync::mpsc::channel();
    let started = Instant::now();
    for sock in &mut pair {
        sock.write_all(&password_logon()).expect("logon");
    }
    let readers: Vec<_> = pair
        .into_iter()
        .enumerate()
        .map(|(n, mut sock)| {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let reply = try_read_one(&mut sock);
                let at = started.elapsed();
                let closed = matches!(reply, Some((0x7F, _))) && {
                    sock.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
                    let mut rest = [0u8; 16];
                    match sock.read(&mut rest) {
                        Ok(got) => got == 0,
                        Err(e) => !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
                    }
                };
                let _ = tx.send((n, at, reply, closed));
                sock
            })
        })
        .collect();

    let Ok((refused, waited, reply, closed)) = rx.recv_timeout(Duration::from_secs(3)) else {
        panic!("a LOGON with no room to wait for verification was parked: neither of two was answered");
    };
    let (tag, m) = reply.expect("an answer");
    assert_eq!((tag, code(&m).as_str()), (0x7F, AT_CAPACITY), "{m:?}");
    assert_eq!(
        retry_after(&m),
        Some(i64::try_from(engram_bolt::AUTHENTICATION_RETRY_AFTER_MS).expect("fits")),
        "the full queue's retry time did not reach the driver: {m:?}"
    );
    assert!(waited < Duration::from_secs(1), "refused only after {waited:?}");
    assert!(closed, "the refused connection is closed");
    assert!(
        rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "the LOGON in the queue was answered while the only thread was held"
    );

    // The one that waited is served once the thread is free.
    idp.set_blackholed(false);
    let (waiter, _, reply, _) = rx.recv_timeout(Duration::from_secs(20)).expect("the LOGON that waited is answered");
    assert_ne!(waiter, refused);
    let (tag, m) = reply.expect("an answer");
    assert_eq!(tag, 0x70, "the LOGON that waited was verified: {m:?}");
    let mut pair: Vec<Stream> = readers.into_iter().map(|r| r.join().expect("joined")).collect();
    assert!(return_one(&mut pair[waiter]));
    let _ = read_one(&mut holder);
}

/// Introspection asks the provider about each token, so while it answered,
/// every bearer LOGON's call went out beside the others. When it then stops
/// answering, each bearer LOGON the cached keys verify would ask it and wait
/// out the request timeout — as many at once as there are threads verifying
/// credentials — and a password LOGON, which needs no provider at all, would
/// wait in the queue behind them. Fewer requests than threads are out at
/// once, across every provider, so a thread is always free for it: it is
/// answered within a second, the provider holds one request, and the other
/// bearer LOGONs are refused at once as transient.
#[test]
fn a_provider_that_stops_answering_introspection_leaves_a_thread_for_a_password_logon() {
    let idp = MockIssuer::start();
    let secrets = Secrets::new();
    let addr = serve_with(
        &idp,
        &secrets,
        ServerConfig {
            workers: 1,
            ..ServerConfig::default()
        },
        true,
    );
    // The key set is fetched, and introspection answers, while the provider
    // does.
    let mut first = hello(addr);
    first.write_all(&bearer_logon(&token_with_jti(&idp, "first"))).expect("logon");
    assert_eq!(read_one(&mut first).0, 0x7F, "a token of an unbound organisation opens nothing");
    let asked_before = idp.requests();
    assert!(asked_before >= 2, "the key set was fetched and introspection asked");

    let mut clients: Vec<Stream> = (0..8).map(|_| hello(addr)).collect();
    idp.set_blackholed(true);
    for (n, c) in clients.iter_mut().enumerate() {
        c.write_all(&bearer_logon(&token_with_jti(&idp, &format!("t{n}")))).expect("logon");
    }
    wait_until("the provider taking a request", Duration::from_secs(10), || idp.held() >= 1);
    std::thread::sleep(Duration::from_millis(300));

    let started = Instant::now();
    let mut alice = hello(addr);
    alice.write_all(&password_logon()).expect("logon");
    let answer = try_read_one(&mut alice);
    let waited = started.elapsed();
    let Some((tag, m)) = answer else {
        panic!("a password LOGON had no answer in {waited:?}: every thread verifying credentials waited on introspection");
    };
    assert_eq!(tag, 0x70, "a password LOGON while introspection does not answer: {m:?}");
    assert!(
        waited < Duration::from_secs(1),
        "a password LOGON took {waited:?}: every thread verifying credentials waited on introspection"
    );
    assert!(return_one(&mut alice));

    let mut unavailable = 0;
    for c in &mut clients {
        c.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
        if let Some((0x7F, m)) = try_read_one(c) {
            if code(&m) == UNAVAILABLE {
                unavailable += 1;
            }
        }
    }
    assert!(
        unavailable >= 7,
        "{unavailable} of 8 bearer LOGONs were refused at once as the provider being unavailable"
    );
    assert_eq!(idp.held(), 1, "more than one request to the provider was out at once");
    idp.set_blackholed(false);
}
