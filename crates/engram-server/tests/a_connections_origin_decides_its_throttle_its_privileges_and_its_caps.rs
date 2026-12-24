// Real sockets and a real clock: the throttle's backoff is measured in
// milliseconds of wall time.
#![allow(clippy::disallowed_methods)]
//! Where a connection comes from (the library session's v0.3 review,
//! finding #10, and its requirement 3 for the in-process path).
//!
//! A connection's origin is structured — a socket's peer address, the
//! program's own in-process connection, or a client the program forwards
//! under a label — and it decides three things:
//!
//! - the SOURCE its LOGONs are throttled by: a socket's peer IP, `in-process`
//!   for every in-process connection, `forwarded:<label>` for a forwarded
//!   one. The throttle counts the accounts a source failed against, not its
//!   failures, so one in-process caller failing its own LOGONs holds back no
//!   other account's LOGON from the program, and its own account only for
//!   that account's backoff;
//! - the LOCAL PRIVILEGES — the bootstrap token, administration without TLS
//!   — which an in-process connection keeps in every profile, a loopback
//!   socket only under `profile = "development"`, and a forwarded one never
//!   has, whatever its label says;
//! - the CONNECTION CAPS, which protect a listener's slots: an in-process
//!   connection holds no socket and takes no place under them, while the
//!   statement limits hold it as they hold any session.
//!
//! And each session's opening record names its origin's kind, and its source.
//!
//! The database is served over the harness's TLS, as a deployment's is, so
//! its loopback sockets are TLS sessions; its in-process and forwarded
//! connections hold no socket, and are not TLS whatever the listener is.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Connection, Host, HostOptions};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const UNAUTHORIZED: &str = "Neo.ClientError.Security.Unauthorized";
const LOGIN_THROTTLED: &str = "Neo.ClientError.Security.AuthenticationRateLimit";
const CONNECTION_LIMIT: &str = "Neo.TransientError.General.ConnectionLimitExceeded";
const RATE_LIMITED: &str = "Neo.TransientError.General.RateLimitExceeded";
const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";

const PASSWORD: &str = "correct horse";

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A configuration directory, with verifier files and an audit trail,
/// removed on drop.
struct Dirs(PathBuf);

impl Dirs {
    fn new() -> Dirs {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-origin-kinds-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        for sub in ["conf", "audit", "beacons", "export", "secrets"] {
            std::fs::create_dir_all(d.join(sub)).expect("dir");
        }
        Dirs(d)
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    /// A verifier file for [`PASSWORD`], at test cost.
    fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password(PASSWORD, &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("hash");
        let p = self.p(&format!("secrets/{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("file:{}", p.display()).replace('\\', "/")
    }

    fn export(&self) -> String {
        std::fs::read_to_string(self.p("export/audit.jsonl")).unwrap_or_default()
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

/// Readers alice and bob of realm 1, an audit trail exported as JSON Lines,
/// `limits` as the `[limits]` section, and the harness's `[tls]`. No
/// security administrator, so a bootstrap token is minted beside the
/// configuration file; and no step-up for an administrator, whose statements
/// then turn on the transport alone.
fn config(d: &Dirs, limits: &str) -> SecurityConfig {
    let mut text = format!(
        "[keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [limits]\n{limits}\n\n\
         [auth]\nadmin_step_up = false\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n",
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
    );
    for who in ["alice", "bob"] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"reader\"]\n",
            d.verifier(who)
        ));
    }
    text.push_str(&pki().tls_section());
    let mut sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    sec.source = Some(d.p("conf/engram.toml"));
    sec
}

/// A database under `sec`, served on loopback over TLS.
fn served(sec: SecurityConfig) -> (Host, SocketAddr) {
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            security: Some(Arc::new(sec)),
            read_timeout: Some(Duration::from_secs(20)),
            ..ServerConfig::default()
        },
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the host boots");
    let served = host.serve(TcpListener::bind("127.0.0.1:0").expect("bind")).expect("serve on loopback");
    assert!(served.tls(), "the database is served over TLS");
    let addr = served.local_addr();
    (host, addr)
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const HELLO: u8 = 0x01;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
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
    msg(HELLO, vec![map(&[("user_agent", s("origin-kinds-test/1"))])])
}

fn logon(principal: &str, password: &str) -> Vec<u8> {
    msg(
        LOGON,
        vec![map(&[("scheme", s("basic")), ("principal", s(principal)), ("credentials", s(password))])],
    )
}

fn run(query: &str) -> Vec<u8> {
    let mut bytes = msg(RUN, vec![Pack::Value(s(query)), map(&[]), map(&[])]);
    bytes.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

/// The messages in `bytes`, de-chunked: each one's tag and failure code.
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

/// `Ok` for a SUCCESS first, else the failure's code.
fn verdict(reply: &[u8]) -> Result<(), String> {
    match messages(reply).into_iter().next() {
        Some((SUCCESS, _)) => Ok(()),
        Some((FAILURE, Some(code))) => Err(code),
        other => panic!("answered {other:?}"),
    }
}

/// `connection` at the handshake and HELLO, then its LOGON as `principal`:
/// the connection, and how the LOGON was answered.
fn log_on_over(c: Connection, principal: &str, password: &str) -> (Connection, Result<(), String>) {
    c.send(DRIVER_HANDSHAKE.to_vec()).expect("handshake");
    assert_eq!(c.recv().expect("version").len(), 4, "the version");
    c.send(hello()).expect("hello");
    assert_eq!(verdict(&c.recv().expect("HELLO's reply")), Ok(()), "HELLO");
    c.send(logon(principal, password)).expect("logon");
    let answer = verdict(&c.recv().expect("LOGON's reply"));
    (c, answer)
}

/// A LOGON over a new in-process connection.
fn in_process(host: &Host, principal: &str, password: &str) -> (Connection, Result<(), String>) {
    log_on_over(host.connect().expect("an in-process connection"), principal, password)
}

/// A LOGON over a new connection forwarded for `label`.
fn forwarded(host: &Host, label: &str, principal: &str, password: &str) -> (Connection, Result<(), String>) {
    log_on_over(host.connect_forwarded(label).expect("a forwarded connection"), principal, password)
}

/// A statement's verdict on `c`.
fn statement(c: &Connection, query: &str) -> Result<(), String> {
    c.send(run(query)).expect("run");
    verdict(&c.recv().expect("the statement's reply"))
}

/// A LOGON over a new loopback socket: the socket, and how it was answered.
fn over_loopback(addr: SocketAddr, principal: &str, password: &str) -> (Stream, Result<(), String>) {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&hello()).expect("hello");
    assert_eq!(read_message(&mut sock).0, SUCCESS, "HELLO");
    sock.write_all(&logon(principal, password)).expect("logon");
    let answer = match read_message(&mut sock) {
        (SUCCESS, _) => Ok(()),
        (FAILURE, Some(code)) => Err(code),
        other => panic!("a LOGON answered {other:?}"),
    };
    (sock, answer)
}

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

// ─── The throttle ───────────────────────────────────────────────────────────

/// Two in-process connections, the first failing its own account's LOGONs
/// until that account is backed off; the second logs on — as another
/// account at once, and as the first's account once that account's backoff
/// is over. Every in-process connection is one source, and the source is
/// not what the first's failures back off: it failed against one account.
/// (Four failures, so the account is backed off and not yet locked: a fifth
/// locks it, whatever its source.)
#[test]
fn an_in_process_callers_failed_logons_hold_back_no_other_beyond_its_accounts_own_backoff() {
    let d = Dirs::new();
    let (host, _) = served(config(&d, ""));
    // Three failures are free, and the fourth backs the account off for
    // 250 ms.
    for i in 1..=4 {
        assert_eq!(in_process(&host, "bob", "wrong").1, Err(UNAUTHORIZED.to_string()), "attempt {i}");
    }
    assert_eq!(
        in_process(&host, "bob", PASSWORD).1,
        Err(LOGIN_THROTTLED.to_string()),
        "bob was not backed off, so what follows proves nothing"
    );
    let began = Instant::now();
    assert_eq!(
        in_process(&host, "alice", PASSWORD).1,
        Ok(()),
        "another in-process caller's failed LOGONs for bob held back alice's"
    );
    // Past bob's own backoff — 250 ms from his last failure — his LOGON is
    // not refused for anything else.
    std::thread::sleep(Duration::from_millis(350).saturating_sub(began.elapsed()));
    assert_eq!(
        in_process(&host, "bob", PASSWORD).1,
        Ok(()),
        "bob's LOGON was refused past his own backoff: the in-process source was held against him"
    );
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

// ─── The local privileges ───────────────────────────────────────────────────

/// The bootstrap token, and administration without TLS, are an in-process
/// connection's in every profile — this one is the default — and never a
/// forwarded one's, even one whose label is a loopback address. (A loopback
/// socket keeps them only under `profile = "development"`.)
#[test]
fn a_forwarded_connection_is_refused_the_bootstrap_token_and_administration_without_tls() {
    let d = Dirs::new();
    let (host, _) = served(config(&d, ""));
    let token = std::fs::read_to_string(d.p("conf/engram.bootstrap-token")).expect("the bootstrap token's file");
    for label in ["127.0.0.1", "::1", "in-process", "gateway"] {
        assert_eq!(
            forwarded(&host, label, engram_authz::BOOTSTRAP_PRINCIPAL, &token).1,
            Err(UNAUTHORIZED.to_string()),
            "the bootstrap token opened a session forwarded for {label}"
        );
    }
    let (boot, opened) = in_process(&host, engram_authz::BOOTSTRAP_PRINCIPAL, &token);
    assert_eq!(opened, Ok(()), "the token is the program's own to use in-process");
    assert_eq!(statement(&boot, "GRANT ROLE security_admin TO USER 'alice'"), Ok(()));
    // alice administers in-process, and not over a forwarded connection.
    let (alice, _) = in_process(&host, "alice", PASSWORD);
    assert_eq!(statement(&alice, "SHOW ROLES"), Ok(()), "administration in-process");
    let (alice_forwarded, opened) = forwarded(&host, "127.0.0.1", "alice", PASSWORD);
    assert_eq!(opened, Ok(()));
    assert_eq!(
        statement(&alice_forwarded, "SHOW ROLES"),
        Err(FORBIDDEN.to_string()),
        "a forwarded connection administered without TLS"
    );
    drop((boot, alice, alice_forwarded));
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

// ─── The caps and the limits ────────────────────────────────────────────────

/// One connection a principal. In-process, alice holds as many as her
/// program opens; over loopback sockets, and forwarded, the second is
/// refused by name.
#[test]
fn an_in_process_connection_takes_no_place_under_the_connection_caps_and_a_socket_still_does() {
    let d = Dirs::new();
    let (host, addr) = served(config(&d, "connections_per_principal = 1"));
    let held: Vec<Connection> = (0..3)
        .map(|i| {
            let (c, answer) = in_process(&host, "alice", PASSWORD);
            assert_eq!(answer, Ok(()), "in-process connection {i} was refused under the connection caps");
            c
        })
        .collect();
    let (first, answer) = over_loopback(addr, "alice", PASSWORD);
    assert_eq!(answer, Ok(()), "alice's first socket");
    assert_eq!(
        over_loopback(addr, "alice", PASSWORD).1,
        Err(CONNECTION_LIMIT.to_string()),
        "a second socket past one connection a principal"
    );
    drop(first);
    let (gateway, answer) = forwarded(&host, "gateway", "bob", PASSWORD);
    assert_eq!(answer, Ok(()), "bob's first forwarded connection");
    assert_eq!(
        forwarded(&host, "gateway", "bob", PASSWORD).1,
        Err(CONNECTION_LIMIT.to_string()),
        "a forwarded connection took no place under the connection caps"
    );
    drop((held, gateway));
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// Two statements a principal, then one a second: the third in-process
/// statement is refused by name, as over a socket.
#[test]
fn the_statement_limits_hold_an_in_process_connection_as_they_hold_a_socket() {
    let d = Dirs::new();
    let (host, _) = served(config(
        &d,
        "statements_per_second = 1\nstatement_burst = 2\nrows_per_second = 0\nrows_burst = 0\nconcurrent_statements = 0",
    ));
    let (c, answer) = in_process(&host, "alice", PASSWORD);
    assert_eq!(answer, Ok(()));
    assert_eq!(statement(&c, "RETURN 1"), Ok(()));
    assert_eq!(statement(&c, "RETURN 1"), Ok(()));
    assert_eq!(
        statement(&c, "RETURN 1"),
        Err(RATE_LIMITED.to_string()),
        "an in-process statement past its principal's rate"
    );
    drop(c);
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

// ─── The record ─────────────────────────────────────────────────────────────

#[test]
fn each_sessions_opening_record_names_its_origin() {
    let d = Dirs::new();
    let (host, addr) = served(config(&d, ""));
    let (sock, _) = over_loopback(addr, "alice", PASSWORD);
    let (local, _) = in_process(&host, "alice", PASSWORD);
    let (gateway, _) = forwarded(&host, "gateway", "bob", PASSWORD);
    drop((sock, local, gateway));
    assert!(host.shutdown(Duration::from_secs(10)).complete());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = d.export();
        let mut origins: BTreeMap<String, usize> = BTreeMap::new();
        for line in text.lines().filter(|l| l.contains("\"event\":\"session_opened\"")) {
            let origin = line
                .split("\"origin\":\"")
                .nth(1)
                .and_then(|r| r.split('"').next())
                .unwrap_or("(none)");
            *origins.entry(origin.to_string()).or_default() += 1;
        }
        let want: BTreeMap<String, usize> =
            [("forwarded", 1), ("in-process", 1), ("socket", 1)].into_iter().map(|(k, n)| (k.to_string(), n)).collect();
        if origins == want {
            break;
        }
        assert!(Instant::now() < deadline, "the opening records name {origins:?}:\n{text}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A session's opening record names its source beside its origin's kind, and
/// so does a failed login: a socket's by its peer's address, an in-process
/// session's as `in-process`, and a forwarded one's as `forwarded:` and its
/// label. An in-process session's was named by the throttle's own marker for
/// a source it does not count, NUL bytes and all, which an export then
/// handed to every collector downstream.
#[test]
fn each_sessions_records_name_its_source_by_its_origin() {
    let d = Dirs::new();
    let (host, addr) = served(config(&d, ""));
    let (sock, _) = over_loopback(addr, "alice", PASSWORD);
    let (local, _) = in_process(&host, "alice", PASSWORD);
    let (gateway, _) = forwarded(&host, "gateway", "bob", PASSWORD);
    let (refused, answer) = in_process(&host, "bob", "a wrong password");
    assert_eq!(answer, Err(UNAUTHORIZED.to_string()), "bob's wrong password");
    drop((sock, local, gateway, refused));
    assert!(host.shutdown(Duration::from_secs(10)).complete());
    let want: BTreeMap<String, String> = [("socket", "127.0.0.1"), ("in-process", "in-process"), ("forwarded", "forwarded:gateway")]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = d.export();
        let records: Vec<serde_json::Value> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
        let named = |r: &serde_json::Value| r["source_address"].as_str().unwrap_or("(none)").to_string();
        let sources: BTreeMap<String, String> = records
            .iter()
            .filter(|r| r["event"] == "session_opened")
            .map(|r| (r["origin"].as_str().unwrap_or("(none)").to_string(), named(r)))
            .collect();
        let failed: Vec<String> = records.iter().filter(|r| r["event"] == "auth_failed").map(named).collect();
        if sources.len() == want.len() && !failed.is_empty() {
            assert_eq!(sources, want, "the opening records name these sources:\n{text}");
            assert_eq!(failed, ["in-process"], "an in-process failed login names this source:\n{text}");
            assert!(!text.contains(r"\u0000"), "an export carries a NUL byte:\n{text}");
            break;
        }
        assert!(Instant::now() < deadline, "the opening records name {sources:?}, the failed logins {failed:?}:\n{text}");
        std::thread::sleep(Duration::from_millis(50));
    }
}
