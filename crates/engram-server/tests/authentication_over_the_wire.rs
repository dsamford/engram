#![allow(clippy::disallowed_methods)]
//! Authentication end to end (security milestone §4.2–§4.3): a server built
//! from a configuration file, a local account whose verifier came from
//! `hash_password` — what `engram-server --hash-password` prints — and a
//! driver's messages over a real socket. The session logic is pinned sans-io
//! in `engram-bolt`; this file pins that the server wires it: the verifier
//! read by reference, the policy compiled from the file, the throttle shared
//! across connections, and the login deadline enforced by the transport. The
//! socket is a TLS session, as a deployment's is.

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
            "engram-srv-authn-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Secrets(d)
    }

    /// A verifier file for `password`, as `--hash-password` writes one (at
    /// test cost: the PHC carries its own parameters).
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

/// Alice reads realm 1; Wendy reads and writes it; realm 2 is served too;
/// and the harness's `[tls]`.
fn config(secrets: &Secrets, extra: &str) -> SecurityConfig {
    let text = format!(
        "[auth]\n{extra}\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.local]]\nsubject = \"wendy\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"writer\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.role]]\nname = \"writer\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"write\"\nresource = \"realm:1\"\n\
         [[namespace]]\nrealm = 2\nnamespace = 1\n\n{}",
        secrets.verifier("alice", "correct horse"),
        secrets.verifier("wendy", "battery staple"),
        pki().tls_section(),
    );
    SecurityConfig::parse(&text).expect("the test configuration parses")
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

fn code(m: &std::collections::BTreeMap<String, Value>) -> String {
    match m.get("code") {
        Some(Value::Str(c)) => c.clone(),
        other => panic!("no failure code: {other:?}"),
    }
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

/// Connect and HELLO, naming `extras`; HELLO's reply tag.
fn hello(addr: SocketAddr, extras: &[(&str, Value)]) -> (Stream, u8) {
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
    sock.write_all(&msg(0x01, vec![map(extras)])).expect("hello");
    let (tag, _) = read_one(&mut sock);
    (sock, tag)
}

fn logon(sock: &mut Stream, who: &str, password: &str) -> (u8, std::collections::BTreeMap<String, Value>) {
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s(password))])],
    ))
    .expect("logon");
    read_one(sock)
}

/// RUN + PULL; the replies up to the one that ends the exchange.
fn run(sock: &mut Stream, q: &str) -> Vec<(u8, std::collections::BTreeMap<String, Value>)> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let mut out = vec![read_one(sock)];
    if out[0].0 == 0x70 {
        loop {
            let m = read_one(sock);
            let done = m.0 != 0x71;
            out.push(m);
            if done {
                break;
            }
        }
    } else {
        // PULL after a failure is IGNORED.
        out.push(read_one(sock));
    }
    out
}

fn reset(sock: &mut Stream) {
    sock.write_all(&msg(0x0F, vec![])).expect("reset");
    assert_eq!(read_one(sock).0, 0x70);
}

#[test]
fn a_local_account_logs_in_over_the_wire_and_may_do_only_what_it_is_granted() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets, ""));

    let (mut wendy, tag) = hello(addr, &[]);
    assert_eq!(tag, 0x70);
    let (tag, m) = logon(&mut wendy, "wendy", "battery staple");
    assert_eq!(tag, 0x70, "{m:?}");
    assert_eq!(run(&mut wendy, "CREATE (:Note {n: 1})").last().map(|r| r.0), Some(0x70));

    let (mut alice, _) = hello(addr, &[]);
    let (tag, m) = logon(&mut alice, "alice", "correct horse");
    assert_eq!(tag, 0x70, "{m:?}");
    let r = run(&mut alice, "MATCH (n:Note) RETURN n.n");
    assert_eq!(r.last().map(|r| r.0), Some(0x70), "a reader reads: {r:?}");
    assert_eq!(r.iter().filter(|m| m.0 == 0x71).count(), 1, "and sees Wendy's write");
    let r = run(&mut alice, "CREATE (:Note {n: 2})");
    assert_eq!(r[0].0, 0x7F, "a reader cannot write");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden");
    reset(&mut alice);
    let r = run(&mut alice, "MATCH (n:Note) RETURN count(n)");
    assert_eq!(r.last().map(|r| r.0), Some(0x70), "the refused write left the session usable");
}

#[test]
fn a_statement_before_logon_is_refused_and_so_is_a_realm_the_account_cannot_prove() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets, ""));
    // HELLO binds nothing: a statement before LOGON is a protocol violation,
    // and the connection ends without running it.
    let (mut sock, tag) = hello(addr, &[]);
    assert_eq!(tag, 0x70);
    let mut b = msg(0x10, vec![Pack::Value(s("RETURN 1")), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let mut first = [0u8; 2];
    match sock.read_exact(&mut first) {
        Err(_) => {}
        Ok(()) => {
            let mut rest = vec![0u8; u16::from_be_bytes(first) as usize];
            sock.read_exact(&mut rest).expect("the message");
            let Ok(Pack::Struct { tag, .. }) = Decoder::new(&rest).decode() else {
                panic!("an undecodable reply");
            };
            assert_eq!(tag, 0x7F, "a statement before LOGON was answered");
        }
    }
    // Realm 2 is served — but Alice is realm 1's.
    let (mut sock, tag) = hello(addr, &[("realm", Value::Int(2)), ("namespace", Value::Int(1))]);
    assert_eq!(tag, 0x70, "HELLO answers before any credential; it binds nothing");
    let (tag, m) = logon(&mut sock, "alice", "correct horse");
    assert_eq!(tag, 0x7F);
    assert_eq!(code(&m), "Neo.ClientError.Security.Unauthorized");
    assert!(sock.closed_within(Duration::from_secs(5)), "a refused LOGON ends the connection");
}

#[test]
fn a_wrong_password_is_refused_without_saying_why_and_repeated_failures_are_throttled() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets, ""));
    let mut failures = 0;
    let mut throttled = false;
    // Three failures are free — a typo is not an attack — and the next ones
    // back off. The refusals are one message for every cause.
    for _ in 0..6 {
        let (mut sock, _) = hello(addr, &[]);
        let (tag, m) = logon(&mut sock, "alice", "wrong");
        assert_eq!(tag, 0x7F);
        match code(&m).as_str() {
            "Neo.ClientError.Security.Unauthorized" => {
                assert_eq!(m.get("message"), Some(&s("authentication failed")));
                failures += 1;
            }
            "Neo.ClientError.Security.AuthenticationRateLimit" => {
                throttled = true;
                break;
            }
            other => panic!("{other}"),
        }
    }
    assert!(throttled, "{failures} failures and no backoff");
    assert!(failures >= 3, "backoff before the free allowance: {failures}");
    // The right password inside the backoff is refused as well: the throttle
    // is checked before the credential is.
    let (mut sock, _) = hello(addr, &[]);
    let (tag, m) = logon(&mut sock, "alice", "correct horse");
    assert_eq!(tag, 0x7F);
    assert_eq!(code(&m), "Neo.ClientError.Security.AuthenticationRateLimit");
    // An unknown account is refused exactly like a wrong password.
    std::thread::sleep(Duration::from_secs(1));
    let (mut a, _) = hello(addr, &[]);
    let (_, unknown) = logon(&mut a, "mallory", "whatever");
    assert!(
        matches!(
            code(&unknown).as_str(),
            "Neo.ClientError.Security.Unauthorized" | "Neo.ClientError.Security.AuthenticationRateLimit"
        ),
        "{unknown:?}"
    );
}

#[test]
fn an_unauthenticated_connection_is_dropped_at_its_deadline_and_an_authenticated_one_is_not() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets, "login_deadline_secs = 1\n"));
    let (idle, tag) = hello(addr, &[]);
    assert_eq!(tag, 0x70);
    let (mut alice, _) = hello(addr, &[]);
    assert_eq!(logon(&mut alice, "alice", "correct horse").0, 0x70);
    let started = Instant::now();
    assert!(
        idle.closed_within(Duration::from_secs(5)),
        "a connection that never authenticated outlived its deadline"
    );
    assert!(started.elapsed() < Duration::from_secs(4));
    // Alice authenticated inside the deadline: the idle timeout is hers now.
    std::thread::sleep(Duration::from_millis(1200));
    alice.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    assert_eq!(run(&mut alice, "RETURN 1").last().map(|r| r.0), Some(0x70));
}

/// `lockout_failures` under `[auth]` is how many failures in a row lock a
/// local account. Set to two, the right password after two wrong ones is
/// refused, and told what a wrong one is told; at the default of five, the
/// same password after the same two failures logs on. Two failures are
/// inside the throttle's free allowance, so neither refusal is its.
#[test]
fn a_local_account_locks_after_as_many_failures_as_the_file_allows() {
    let secrets = Secrets::new();
    for (extra, locks) in [("lockout_failures = 2\n", true), ("", false)] {
        let addr = serve(config(&secrets, extra));
        for _ in 0..2 {
            let (mut sock, _) = hello(addr, &[]);
            let (tag, m) = logon(&mut sock, "alice", "wrong");
            assert_eq!(tag, 0x7F, "{extra:?}: a wrong password logged on");
            assert_eq!(code(&m), "Neo.ClientError.Security.Unauthorized", "{extra:?}");
        }
        let (mut sock, _) = hello(addr, &[]);
        let (tag, m) = logon(&mut sock, "alice", "correct horse");
        if locks {
            assert_eq!(tag, 0x7F, "two failures did not lock an account the file locks at two: {m:?}");
            assert_eq!(code(&m), "Neo.ClientError.Security.Unauthorized");
            assert_eq!(m.get("message"), Some(&s("authentication failed")), "{m:?}");
        } else {
            assert_eq!(tag, 0x70, "two failures locked an account the default locks at five: {m:?}");
        }
    }
}

/// `[auth] lockout_minutes` is how long a locked account stays locked, and
/// `0` locks none: with the account locking at two failures, the right
/// password after two wrong ones logs on when the lockout lasts no minutes,
/// and is refused when it lasts the default fifteen. Two failures are inside
/// the throttle's free allowance, so no refusal is its.
#[test]
fn a_lockout_of_no_minutes_never_locks_a_local_account() {
    let secrets = Secrets::new();
    for (extra, locks) in [("lockout_failures = 2\nlockout_minutes = 0\n", false), ("lockout_failures = 2\n", true)] {
        let addr = serve(config(&secrets, extra));
        for _ in 0..2 {
            let (mut sock, _) = hello(addr, &[]);
            let (tag, m) = logon(&mut sock, "alice", "wrong");
            assert_eq!(tag, 0x7F, "{extra:?}: a wrong password logged on");
            assert_eq!(code(&m), "Neo.ClientError.Security.Unauthorized", "{extra:?}");
        }
        let (mut sock, _) = hello(addr, &[]);
        let (tag, m) = logon(&mut sock, "alice", "correct horse");
        if locks {
            assert_eq!(tag, 0x7F, "two failures did not lock an account locked for the default minutes: {m:?}");
            assert_eq!(code(&m), "Neo.ClientError.Security.Unauthorized");
        } else {
            assert_eq!(tag, 0x70, "an account whose lockout lasts no minutes was locked: {m:?}");
        }
    }
}

/// An `[[auth.bind]]` entry gives an identity a role its account does not
/// hold: bound to `writer`, Alice, whose account holds only `reader`, writes,
/// and without the binding the same write is refused.
#[test]
fn a_binding_in_the_file_gives_an_identity_its_role() {
    let secrets = Secrets::new();
    let bind = "\n[[auth.bind]]\nissuer = \"local\"\nsubject = \"alice\"\nrole = \"writer\"\n";
    for (extra, writes) in [(bind, true), ("", false)] {
        let addr = serve(config(&secrets, extra));
        let (mut alice, _) = hello(addr, &[]);
        let (tag, m) = logon(&mut alice, "alice", "correct horse");
        assert_eq!(tag, 0x70, "{m:?}");
        let r = run(&mut alice, "CREATE (:Note {n: 3})");
        if writes {
            assert_eq!(r.last().map(|r| r.0), Some(0x70), "the bound role did not reach her session: {r:?}");
        } else {
            assert_eq!(r[0].0, 0x7F, "a reader wrote with no binding: {r:?}");
            assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden");
        }
    }
}
