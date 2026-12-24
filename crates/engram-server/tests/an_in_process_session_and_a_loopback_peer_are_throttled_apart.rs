// Real sockets and a real clock: the throttle's backoff is measured in
// milliseconds of wall time.
#![allow(clippy::disallowed_methods)]
//! The login throttle backs a LOGON off by the source it came from
//! (remediation plan G3/G4), and an in-process connection's source was the
//! loopback address, `127.0.0.1` — which is also what every IPv4 loopback
//! socket peer is. Two kinds of client shared one throttle key: a local
//! process that sent a few LOGONs with wrong account names to the program's
//! loopback listener held back the program's own in-process LOGONs, and the
//! program's failures in-process held back every loopback peer.
//!
//! An in-process connection now comes from an origin of its own, which no
//! socket address can be. It is still a loopback peer for what loopback
//! decides (the bootstrap token, administration over plaintext).
//!
//! Every in-process connection is the program, so that origin is never
//! counted as a source: a source's count of the accounts it failed against
//! is what makes credential stuffing from one address cost it anything, and
//! counted for the program it made one caller's mistyped names hold back
//! every other caller's first logon. Each account's own backoff still holds
//! in-process, and a password's name everywhere.
//!
//! The loopback peers connect over the harness's TLS, as a deployment's
//! clients do.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Connection, Host, HostOptions};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const UNAUTHORIZED: &str = "Neo.ClientError.Security.Unauthorized";
const RATE_LIMITED: &str = "Neo.ClientError.Security.AuthenticationRateLimit";

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory of verifier files, removed on drop.
struct Secrets(PathBuf);

impl Secrets {
    fn new() -> Secrets {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-origin-{}-{}",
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

/// An authenticating database with one account, alice, served on loopback
/// over the harness's TLS.
fn served(secrets: &Secrets) -> (Host, SocketAddr) {
    let text = format!(
        "[auth]\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n{}",
        secrets.verifier("alice", "correct horse"),
        pki().tls_section(),
    );
    let security = SecurityConfig::parse(&text).expect("the test configuration parses");
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            security: Some(Arc::new(security)),
            read_timeout: Some(Duration::from_secs(10)),
            ..ServerConfig::default()
        },
        HostOptions::default(),
    )
    .expect("the host boots");
    let served = host.serve(TcpListener::bind("127.0.0.1:0").expect("bind")).expect("serve on loopback");
    assert!(served.tls(), "the database is served over TLS");
    let addr = served.local_addr();
    (host, addr)
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;
const FAILURE: u8 = 0x7F;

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

fn hello() -> Vec<u8> {
    msg(HELLO, vec![map(&[("user_agent", s("origin-test/1"))])])
}

fn logon(principal: &str, password: &str) -> Vec<u8> {
    msg(
        LOGON,
        vec![map(&[("scheme", s("basic")), ("principal", s(principal)), ("credentials", s(password))])],
    )
}

/// A LOGON that claims no principal: refused where sessions authenticate,
/// and charged to its source every time, there being no account to charge.
fn logon_claiming_none() -> Vec<u8> {
    msg(LOGON, vec![map(&[("scheme", s("none"))])])
}

/// One whole message's payload, decoded: its tag, and its failure code if it
/// has one.
fn decoded(payload: &[u8]) -> (u8, Option<String>) {
    let Ok(Pack::Struct { tag, fields }) = Decoder::new(payload).decode() else {
        panic!("an undecodable message");
    };
    let code = match fields.into_iter().next().map(|f| f.into_value()) {
        Some(Ok(Value::Map(m))) => match m.get("code") {
            Some(Value::Str(c)) => Some(c.clone()),
            _ => None,
        },
        _ => None,
    };
    (tag, code)
}

/// The messages in `bytes`, a reply's chunks, de-chunked.
fn messages(bytes: &[u8]) -> Vec<(u8, Option<String>)> {
    let (mut out, mut payload, mut at) = (Vec::new(), Vec::new(), 0);
    while at + 2 <= bytes.len() {
        let size = usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
        at += 2;
        if size == 0 {
            if !payload.is_empty() {
                out.push(decoded(&payload));
                payload.clear();
            }
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

/// What a LOGON's reply says: `Ok` when it succeeded, else its code.
fn verdict(reply: (u8, Option<String>)) -> Result<(), String> {
    match reply {
        (SUCCESS, _) => Ok(()),
        (FAILURE, Some(code)) => Err(code),
        other => panic!("a LOGON answered {other:?}"),
    }
}

/// A LOGON over a new loopback socket.
fn over_loopback(addr: SocketAddr, principal: &str, password: &str) -> Result<(), String> {
    over_loopback_sending(addr, logon(principal, password))
}

/// `logon` over a new loopback socket.
fn over_loopback_sending(addr: SocketAddr, logon: Vec<u8>) -> Result<(), String> {
    log_on_over(&mut loopback_past_hello(addr), logon)
}

/// A new loopback socket, past HELLO, its LOGON not yet sent.
fn loopback_past_hello(addr: SocketAddr) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&hello()).expect("hello");
    let (tag, _) = read_message(&mut sock);
    assert_eq!(tag, SUCCESS, "HELLO");
    sock
}

/// `logon` over `sock`, a socket past HELLO.
fn log_on_over(sock: &mut Stream, logon: Vec<u8>) -> Result<(), String> {
    sock.write_all(&logon).expect("logon");
    verdict(read_message(sock))
}

/// The next whole message on `sock`, decoded.
fn read_message(sock: &mut Stream) -> (u8, Option<String>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("chunk header");
        let size = usize::from(u16::from_be_bytes(h));
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            return decoded(&payload);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// A LOGON over a new in-process connection.
fn in_process(host: &Host, principal: &str, password: &str) -> Result<(), String> {
    in_process_sending(host, logon(principal, password))
}

/// `logon` over a new in-process connection.
fn in_process_sending(host: &Host, logon: Vec<u8>) -> Result<(), String> {
    log_on_in_process(&in_process_past_hello(host), logon)
}

/// A new in-process connection, past HELLO, its LOGON not yet sent.
fn in_process_past_hello(host: &Host) -> Connection {
    let c = host.connect().expect("an in-process connection");
    c.send(DRIVER_HANDSHAKE.to_vec()).expect("handshake");
    assert_eq!(c.recv().expect("version").len(), 4, "the version");
    c.send(hello()).expect("hello");
    assert_eq!(messages(&c.recv().expect("HELLO's reply"))[0].0, SUCCESS, "HELLO");
    c
}

/// `logon` over `c`, an in-process connection past HELLO.
fn log_on_in_process(c: &Connection, logon: Vec<u8>) -> Result<(), String> {
    c.send(logon).expect("logon");
    let reply = c.recv().expect("LOGON's reply");
    verdict(messages(&reply).into_iter().next().expect("a message"))
}

/// Fail LOGONs from one origin, a different account name each time, until
/// it is backed off for a second: four accounts failed back a source off,
/// and each failure past them doubles its wait (250 ms, 500 ms, 1 s). Each
/// one past the fourth is made once the last wait is over, so it is
/// verified and charged. Then a fresh name from the same origin is refused
/// unverified: the origin is backed off, or this proves nothing. A LOGON
/// that claims no principal ignores the name, and backs its source off the
/// same way: each one is charged to it.
fn back_off(mut attempt: impl FnMut(&str) -> Result<(), String>) {
    for (i, wait_ms) in [(1, 0), (2, 0), (3, 0), (4, 0), (5, 300), (6, 600)] {
        std::thread::sleep(Duration::from_millis(wait_ms));
        assert_eq!(attempt(&format!("nobody-{i}")), Err(UNAUTHORIZED.to_string()), "attempt {i}");
    }
    assert_eq!(
        attempt("nobody-7"),
        Err(RATE_LIMITED.to_string()),
        "the origin was not backed off, so what follows proves nothing"
    );
}

/// Make, in-process, the failed LOGONs [`back_off`] makes, and see each
/// one verified and refused for what it is: the program is never backed off
/// as a source, so none is refused as throttled.
fn fail_in_process_as_a_backed_off_source_would(mut attempt: impl FnMut(&str) -> Result<(), String>) {
    for i in 1..=7 {
        assert_eq!(
            attempt(&format!("nobody-{i}")),
            Err(UNAUTHORIZED.to_string()),
            "in-process attempt {i}: the program was held back as a source"
        );
    }
}

#[test]
fn a_loopback_peers_failed_logons_do_not_hold_back_an_in_process_logon() {
    let secrets = Secrets::new();
    let (host, addr) = served(&secrets);
    back_off(|name| over_loopback(addr, name, "wrong"));
    assert_eq!(
        in_process(&host, "alice", "correct horse"),
        Ok(()),
        "a local process's failed LOGONs over the loopback listener held back the program's own in-process LOGON"
    );
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

#[test]
fn failed_in_process_logons_do_not_hold_back_a_loopback_peers_logon() {
    let secrets = Secrets::new();
    let (host, addr) = served(&secrets);
    fail_in_process_as_a_backed_off_source_would(|name| in_process(&host, name, "wrong"));
    assert_eq!(
        over_loopback(addr, "alice", "correct horse"),
        Ok(()),
        "the program's failed in-process LOGONs held back a loopback peer's LOGON"
    );
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

#[test]
fn a_loopback_peers_logons_that_claim_no_principal_do_not_hold_back_an_in_process_logon() {
    let secrets = Secrets::new();
    let (host, addr) = served(&secrets);
    back_off(|_| over_loopback_sending(addr, logon_claiming_none()));
    assert_eq!(
        in_process(&host, "alice", "correct horse"),
        Ok(()),
        "a local process's LOGONs claiming no principal held back the program's own in-process LOGON"
    );
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

#[test]
fn in_process_logons_that_claim_no_principal_do_not_hold_back_a_loopback_peers_logon() {
    let secrets = Secrets::new();
    let (host, addr) = served(&secrets);
    fail_in_process_as_a_backed_off_source_would(|_| in_process_sending(&host, logon_claiming_none()));
    assert_eq!(
        over_loopback(addr, "alice", "correct horse"),
        Ok(()),
        "the program's in-process LOGONs claiming no principal held back a loopback peer's LOGON"
    );
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// Two in-process callers: one fails against account after account, past
/// what backs a socket's address off for every account not known good
/// there; the other then logs on, as an account that has never logged on
/// in-process, at once. The program's in-process connections once shared
/// one counted source, so the first caller's mistyped names held back every
/// other caller's first logon on that database for as long as it kept
/// failing.
#[test]
fn one_in_process_callers_failed_logons_do_not_hold_back_another_in_process_callers_logon() {
    let secrets = Secrets::new();
    let (host, _) = served(&secrets);
    // The other caller's connection, open and past HELLO before the first
    // caller fails.
    let other = host.connect().expect("an in-process connection");
    other.send(DRIVER_HANDSHAKE.to_vec()).expect("handshake");
    assert_eq!(other.recv().expect("version").len(), 4, "the version");
    other.send(hello()).expect("hello");
    assert_eq!(messages(&other.recv().expect("HELLO's reply"))[0].0, SUCCESS, "HELLO");
    // A refused LOGON closes its session, so each of the first caller's
    // attempts is a connection of its own, as a pool's would be.
    for i in 1..=8 {
        assert!(in_process(&host, &format!("nobody-{i}"), "wrong").is_err(), "nobody-{i} logged on");
    }
    other.send(logon("alice", "correct horse")).expect("logon");
    let reply = other.recv().expect("LOGON's reply");
    assert_eq!(
        verdict(messages(&reply).into_iter().next().expect("a message")),
        Ok(()),
        "one in-process caller's failed LOGONs held back another in-process caller's first LOGON"
    );
    drop(other);
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// An account's own failures in-process still back it off there: the
/// program's origin is not a way past the backoff that slows guessing at
/// one account's password.
///
/// The fourth failure backs alice off for [`FIRST_BACKOFF`], and only a
/// LOGON checked inside that wait shows anything: once it is over, any
/// server lets her in. On a loaded host the LOGON over a new loopback
/// connection, which checks her name everywhere, was once answered after
/// that wait had lapsed, and the test failed a correct server. So every
/// connection the round's last LOGONs go over is open and past HELLO before
/// the fourth failure is sent, and only LOGONs fall inside the wait: no
/// socket's connect, version handshake or HELLO is spent from the backoff.
/// A LOGON let through still fails the test only when it was answered
/// within [`INSIDE_THE_BACKOFF`] of the fourth being sent, which no wait of
/// [`FIRST_BACKOFF`] can have ended before; a round slower than that proves
/// nothing, and starts again on a new database, [`ROUNDS`] times at most.
#[test]
fn an_accounts_failed_in_process_logons_still_back_it_off_in_process() {
    let rate_limited = Err(RATE_LIMITED.to_string());
    for _ in 0..ROUNDS {
        let secrets = Secrets::new();
        let (host, addr) = served(&secrets);
        for i in 1..=3 {
            assert_eq!(in_process(&host, "alice", "wrong"), Err(UNAUTHORIZED.to_string()), "attempt {i}");
        }
        let fourth_over = in_process_past_hello(&host);
        let fifth_over = in_process_past_hello(&host);
        // And her name everywhere she has not logged on from, for spraying.
        let mut everywhere = loopback_past_hello(addr);
        let fourth = std::time::Instant::now();
        assert_eq!(
            log_on_in_process(&fourth_over, logon("alice", "wrong")),
            Err(UNAUTHORIZED.to_string()),
            "attempt 4"
        );
        let in_process_logon = log_on_in_process(&fifth_over, logon("alice", "correct horse"));
        let in_process_in_time = fourth.elapsed() < INSIDE_THE_BACKOFF;
        let loopback_logon = log_on_over(&mut everywhere, logon("alice", "correct horse"));
        let loopback_in_time = fourth.elapsed() < INSIDE_THE_BACKOFF;
        // A LOGON let through leaves its session open.
        drop((fourth_over, fifth_over, everywhere));
        assert!(host.shutdown(Duration::from_secs(10)).complete());
        if in_process_in_time {
            assert_eq!(
                in_process_logon, rate_limited,
                "four failed in-process LOGONs as alice did not back alice off in-process"
            );
        }
        if loopback_in_time {
            assert_eq!(loopback_logon, rate_limited, "alice's failures in-process did not back her name off everywhere");
        }
        if in_process_logon == rate_limited && loopback_logon == rate_limited {
            return;
        }
    }
    panic!(
        "in {ROUNDS} rounds, alice's LOGONs after her fourth failure were never answered within \
         {INSIDE_THE_BACKOFF:?} of it, so the backoff was never seen"
    );
}

/// The wait an account's fourth failure earns: `ThrottleConfig::default`'s
/// `base_ms`, which the server's throttle is built with.
const FIRST_BACKOFF: Duration = Duration::from_millis(250);

/// A LOGON answered this soon after the fourth failed one was sent was
/// checked inside [`FIRST_BACKOFF`], however the server's millisecond clock
/// rounded either time.
const INSIDE_THE_BACKOFF: Duration = FIRST_BACKOFF.saturating_sub(Duration::from_millis(10));

/// How many rounds too slow to see the backoff are tolerated before the test
/// fails as unable to see it.
const ROUNDS: usize = 5;
