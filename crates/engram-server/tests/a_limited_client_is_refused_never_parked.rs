#![allow(clippy::disallowed_methods)]
//! Rate limits over a real socket (security milestone §5.2, step 14): a
//! principal past its statement rate, or in debt for the rows it was returned,
//! is refused at once with a transient failure that says when to retry — never
//! parked — nobody else pays for it, and the refusals are on the audit record.
//! The socket is a TLS session, as a deployment's is.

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
use engram_server::config::{ConfigError, SecurityConfig};
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-limit-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "export", "secrets"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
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

/// Two readers of realm 1, an audit trail, `limits` as the `[limits]`
/// section, and the harness's `[tls]`.
fn config(d: &Dirs, limits: &str) -> SecurityConfig {
    SecurityConfig::parse(&config_text(d, limits)).expect("the test configuration parses")
}

fn config_text(d: &Dirs, limits: &str) -> String {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
        .expect("hash");
    std::fs::write(d.p("secrets/reader.phc"), format!("{phc}\n")).expect("write");
    let verifier = format!("'file:{}'", d.p("secrets/reader.phc").display());
    let mut text = format!(
        "[keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [limits]\n{limits}\n\n\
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
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {verifier}\nrealms = [1]\nroles = [\"reader\"]\n"
        ));
    }
    text.push_str(&pki().tls_section());
    text
}

fn serve(sec: SecurityConfig) -> SocketAddr {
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
    addr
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

fn read_one(sock: &mut impl Read) -> (u8, Vec<Value>) {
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
            return (tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect());
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

fn session(addr: SocketAddr, who: &str) -> Stream {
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
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f) = read_one(&mut sock);
    assert_eq!(tag, 0x70, "{who} logs on: {f:?}");
    sock
}

/// RUN + PULL: `Ok(rows)`, or `Err(the failure's metadata)` with the session
/// reset after it.
fn run(sock: &mut Stream, q: &str) -> Result<usize, BTreeMap<String, Value>> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    if tag != 0x70 {
        let Some(Value::Map(m)) = f.into_iter().next() else {
            panic!("a failure without metadata");
        };
        assert_eq!(read_one(sock).0, 0x7E, "PULL after a failure is IGNORED");
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        assert_eq!(read_one(sock).0, 0x70, "RESET");
        return Err(m);
    }
    let mut rows = 0;
    loop {
        match read_one(sock).0 {
            0x71 => rows += 1,
            0x70 => return Ok(rows),
            other => panic!("unexpected 0x{other:02X} while pulling {q}"),
        }
    }
}

fn ok(sock: &mut Stream, q: &str) -> usize {
    run(sock, q).unwrap_or_else(|m| panic!("{q}: {m:?}"))
}

/// A refusal: its code, message and retry time, and how long it took.
fn refused(sock: &mut Stream, q: &str) -> (String, String, u64, Duration) {
    let t = Instant::now();
    let m = match run(sock, q) {
        Ok(rows) => panic!("{q} was answered with {rows} rows"),
        Err(m) => m,
    };
    let took = t.elapsed();
    let text = |k: &str| match m.get(k) {
        Some(Value::Str(v)) => v.clone(),
        other => panic!("the failure's {k} is {other:?}"),
    };
    let retry = match m.get("retry_after_ms") {
        Some(Value::Int(ms)) => u64::try_from(*ms).expect("a retry time is not negative"),
        other => panic!("a rate-limit failure without retry_after_ms: {other:?} in {m:?}"),
    };
    (text("code"), text("message"), retry, took)
}

const RATE_LIMITED: &str = "Neo.TransientError.General.RateLimitExceeded";

fn wait_for_export(d: &Dirs, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = d.export();
        if text.contains(needle) {
            return text;
        }
        assert!(Instant::now() < deadline, "no {needle} in the audit export:\n{text}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ─── The tests ──────────────────────────────────────────────────────────────

#[test]
fn a_statement_past_its_principals_rate_is_refused_at_once_with_the_time_to_retry() {
    let d = Dirs::new("rate");
    let addr = serve(config(
        &d,
        "statements_per_second = 1\nstatement_burst = 3\nrows_per_second = 0\nrows_burst = 0\n\
         concurrent_statements = 0",
    ));
    let mut alice = session(addr, "alice");
    for _ in 0..3 {
        assert_eq!(ok(&mut alice, "RETURN 1"), 1, "the burst");
    }
    let (code, message, retry, took) = refused(&mut alice, "RETURN 1");
    assert_eq!(code, RATE_LIMITED, "{message}");
    assert!(message.contains("statements") && message.contains("retry after"), "{message}");
    assert!((1..=1_000).contains(&retry), "one token at one a second: {retry} ms");
    // Refused, never parked: the failure arrives well inside the time it names.
    assert!(
        took < Duration::from_millis(retry / 2),
        "the refusal took {took:?} against a retry time of {retry} ms — it was waited on"
    );
    // The refusal was aggregated onto the record, naming the bucket.
    let text = wait_for_export(&d, "\"event\":\"rate_limited\"");
    let line = text
        .lines()
        .find(|l| l.contains("\"event\":\"rate_limited\""))
        .expect("the record");
    assert!(line.contains("statements"), "{line}");
    // Nobody else paid for it.
    let mut bob = session(addr, "bob");
    assert_eq!(ok(&mut bob, "RETURN 1"), 1, "another principal is not limited by alice");
    // And the retry time is honest: after it, alice runs again.
    std::thread::sleep(Duration::from_millis(retry + 50));
    assert_eq!(ok(&mut alice, "RETURN 1"), 1, "refilled after the retry time it was told");
}

#[test]
fn a_principal_returned_more_rows_than_its_rate_is_refused_its_next_statement() {
    let d = Dirs::new("rows");
    let addr = serve(config(
        &d,
        "statements_per_second = 0\nstatement_burst = 0\nrows_per_second = 100\nrows_burst = 100\n\
         concurrent_statements = 0",
    ));
    let mut alice = session(addr, "alice");
    // One statement returning ten times the bucket runs to completion — the
    // row budget bounds a statement — and its principal pays after.
    assert_eq!(ok(&mut alice, "UNWIND range(1, 1000) AS x RETURN x"), 1_000);
    let (code, message, retry, took) = refused(&mut alice, "RETURN 1");
    assert_eq!(code, RATE_LIMITED, "{message}");
    assert!(message.contains("rows"), "{message}");
    assert!((8_000..=9_000).contains(&retry), "900 rows of debt at 100 a second: {retry} ms");
    assert!(took < Duration::from_secs(2), "the refusal took {took:?}: it was waited on");
    let mut bob = session(addr, "bob");
    assert_eq!(ok(&mut bob, "RETURN 1"), 1, "alice's debt is hers");
    wait_for_export(&d, "\"event\":\"rate_limited\"");
}

/// The realm-wide limits (remediation plan M37) and the realm's share of the
/// connections (M41) apply once a second realm is served: with one, they
/// would cap the whole server, across every identity of its only tenant. The
/// count is the server's as it serves (`engram_authz::RealmsServed`), never
/// the file's alone, so a realm declared by statement divides the server from
/// the moment it is served — read here as each LOGON and each statement is
/// admitted.
#[test]
fn a_realms_shares_apply_once_a_second_realm_is_served() {
    use engram_authz::{ConnectionCaps, ConnectionRefusal, Limited, Limiter, RealmsServed};
    let d = Dirs::new("shares");
    let one = config(&d, "");
    assert_eq!(one.limits.realm_connection_share(512), 256, "the default share is half");
    let all = config(&d, "realm_connection_percent = 100");
    assert_eq!(all.limits.realm_connection_share(512), 0, "a share of every connection is no cap");

    // The connections: one realm served, its sessions may hold them all.
    let served = RealmsServed::new(1);
    let caps = ConnectionCaps::with_realms(0, 2, Arc::clone(&served));
    let held: Vec<_> = (0..3)
        .map(|i| caps.hold("local", &format!("p{i}"), Realm(1)).expect("a server of one realm held it to a share"))
        .collect();
    served.set(2);
    assert_eq!(
        caps.hold("local", "p3", Realm(1)).map(|_| ()),
        Err(ConnectionRefusal::Realm { cap: 2 }),
        "a second realm served, and the first is past its share of the connections"
    );
    caps.hold("local", "q0", Realm(2)).expect("the second realm's share is its own");
    drop(held);

    // The realm-wide limits: one realm served, its identities are held to
    // their own limits only.
    let mut limits = one.limits.limits;
    limits.concurrent_statements = 0;
    limits.realm_concurrent_statements = 1;
    let served = RealmsServed::new(1);
    let l = Limiter::with_realms(limits, Arc::clone(&served));
    let alone: Vec<_> = ["alice", "bob"]
        .into_iter()
        .map(|who| l.admit("local", who, Realm(1), 0).expect("a server of one realm held its identities to a realm-wide limit"))
        .collect();
    served.set(2);
    let carol = l.admit("local", "carol", Realm(1), 0).expect("the realm's first statement counted");
    let refused = l.admit("local", "dana", Realm(1), 0).expect_err("two realms served: every limit as configured");
    assert_eq!(refused.why, Limited::RealmConcurrency);
    drop(carol);
    drop(alone);
}

#[test]
fn the_limits_section_refuses_what_would_admit_nothing_and_reports_what_it_turns_off() {
    let d = Dirs::new("config");
    for (bad, why) in [
        ("realm_parallel_percent = 0", "percentage"),
        ("realm_parallel_percent = 101", "percentage"),
        ("realm_connection_percent = 0", "percentage"),
        ("realm_connection_percent = 101", "percentage"),
        ("statements_per_second = 5\nstatement_burst = 0", "admits nothing"),
        ("rows_per_second = 5\nrows_burst = 0", "admits nothing"),
        ("realm_statements_per_second = 5\nrealm_statement_burst = 0", "admits nothing"),
        ("realm_rows_per_second = 5\nrealm_rows_burst = 0", "admits nothing"),
        ("tracked_principals = 0", "at least 1"),
    ] {
        match SecurityConfig::parse(&config_text(&d, bad)) {
            Err(ConfigError::Invalid { detail }) => assert!(detail.contains(why), "{bad}: {detail}"),
            other => panic!("{bad} was not refused: {other:?}"),
        }
    }
    match SecurityConfig::parse(&config_text(&d, "statements_per_sec = 5")) {
        Err(ConfigError::Parse { detail, .. }) => {
            assert!(detail.contains("statements_per_sec"), "{detail}")
        }
        other => panic!("a misspelt limit was not refused: {other:?}"),
    }
    let loopback: SocketAddr = "127.0.0.1:7687".parse().expect("addr");
    // The defaults weaken nothing.
    let quiet = config(&d, "");
    assert!(
        !quiet.weakened(loopback).iter().any(|w| w.starts_with("limits")),
        "{:?}",
        quiet.weakened(loopback)
    );
    // Every limit turned off is reported by name.
    let open = config(
        &d,
        "statements_per_second = 0\nstatement_burst = 0\nrows_per_second = 0\nrows_burst = 0\n\
         concurrent_statements = 0\nrealm_parallel_percent = 100\n\
         realm_statements_per_second = 0\nrealm_statement_burst = 0\nrealm_rows_per_second = 0\n\
         realm_rows_burst = 0\nrealm_concurrent_statements = 0\n\
         connections_per_principal = 0\nrealm_connection_percent = 100",
    );
    let w = open.weakened(loopback);
    for key in [
        "limits.statements_per_second = 0",
        "limits.rows_per_second = 0",
        "limits.concurrent_statements = 0",
        "limits.realm_parallel_percent = 100",
        "limits.realm_statements_per_second = 0",
        "limits.realm_rows_per_second = 0",
        "limits.realm_concurrent_statements = 0",
        "limits.connections_per_principal = 0",
        "limits.realm_connection_percent = 100",
    ] {
        assert!(w.iter().any(|l| l.starts_with(key)), "{key} is not reported: {w:?}");
    }
    assert_ne!(quiet.digest(), open.digest(), "the limits are part of the recorded configuration");
    // A list allowance set under the floor a row budget keeps, or turned off,
    // is reported by name; one at or over it is not (the review of #28).
    for (set, reported) in [("list_values = 500", true), ("list_values = 0", true), ("list_values = 2000000", false)] {
        let c = config(&d, set);
        let w = c.weakened(loopback);
        assert_eq!(w.iter().any(|l| l.starts_with("limits.list_values")), reported, "{set}: {w:?}");
        assert_ne!(c.digest(), quiet.digest(), "{set} is part of the recorded configuration");
    }
}

/// `[limits] list_values` reaches the graphs the server's sessions read, set
/// where a session's graph is built (the review of #28): a list past it is
/// refused over the socket, and with none set the same list, far under the
/// floor a row budget keeps, is built.
#[test]
fn the_list_allowance_an_operator_sets_is_held_over_the_wire() {
    for (limits, refused) in [("list_values = 1000", true), ("", false)] {
        let d = Dirs::new("lists");
        let addr = serve(config(&d, limits));
        let mut sock = session(addr, "alice");
        match (refused, run(&mut sock, "RETURN size(range(1, 2000)) AS n")) {
            (true, Err(m)) => assert!(
                matches!(m.get("message"), Some(Value::Str(t)) if t.contains("would build more values")),
                "{limits}: refused, but not by the list allowance: {m:?}"
            ),
            (false, Ok(1)) => {}
            (want, got) => panic!("{limits:?}: refused {want}, answered {got:?}"),
        }
    }
}

/// A server with no row budget records it in the audit trail's boot record, as
/// every weakened default is (the review of #28): with no budget, and no
/// `[limits] list_values`, neither rows nor lists are bounded.
#[test]
fn an_unlimited_row_budget_is_recorded_at_boot() {
    let d = Dirs::new("unbounded");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(config(&d, ""))),
        row_budget: None,
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    let _sock = session(addr, "alice");
    let text = wait_for_export(&d, "row budget: unlimited");
    assert!(text.contains("a list of any length"), "the record says lists are unbounded too: {text}");
}

// ─── Each limit the file sets, held as it is set (remediation plan G7) ──────

/// A statement that holds its worker until it is stopped: 2.7 × 10¹⁰ rows of
/// a product of three lists, none of which satisfies its filter.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

/// Every per-principal limit off, so what a test sets is the only one that
/// can refuse, and a statement left running is stopped within half a minute
/// whatever the test does.
const QUIET: &str = "statements_per_second = 0\nstatement_burst = 0\nrows_per_second = 0\nrows_burst = 0\n\
                     concurrent_statements = 0\nstatement_timeout_seconds = 30\n";

/// Realm 2 served beside realm 1, so the realm-wide limits apply: with one
/// tenant's realm served they would cap the whole server.
const SECOND_REALM: &str = "\n[[namespace]]\nrealm = 2\nnamespace = 1\n";

/// Send `q` and its PULL on `sock` and read nothing: the statement runs on,
/// holding its place, until its connection closes.
fn start(sock: &mut Stream, q: &str) {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
}

/// What `held`, the session whose statement `start` left holding the place,
/// has been answered within a second: said when a refusal never came, so
/// the failure names whether that statement was refused itself, stopped
/// (the server's read timeout stops it ten seconds on), or answered nothing.
/// The concurrency test failed so once in a full Windows suite, and in none
/// of 62 runs of its binary since (follow-ups.md, a known load flake): this
/// is the evidence a next time leaves.
fn held_answer(held: &mut Stream) -> String {
    held.set_read_timeout(Some(Duration::from_secs(1))).expect("timeout");
    let mut h = [0u8; 2];
    // A chunk of no size is a keep-alive, not a message.
    while h == [0, 0] {
        if let Err(e) = held.read_exact(&mut h) {
            return format!("was answered nothing within a second ({e})");
        }
    }
    let mut chunk = vec![0u8; usize::from(u16::from_be_bytes(h))];
    if let Err(e) = held.read_exact(&mut chunk) {
        return format!("was answered part of a message ({e})");
    }
    match Decoder::new(&chunk).decode() {
        Ok(Pack::Struct { tag, fields }) => {
            let fields: Vec<Value> = fields.into_iter().filter_map(|f| f.into_value().ok()).collect();
            format!("was answered 0x{tag:02X} {fields:?}")
        }
        _ => "was answered a message this test cannot decode".to_string(),
    }
}

/// Run `q` on `sock` until it is refused naming `bucket`, for up to ten
/// seconds: the statement that holds the place, `held`'s, may not be
/// admitted yet when the first try arrives. The refusal's message.
fn refused_by(sock: &mut Stream, held: &mut Stream, q: &str, bucket: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match run(sock, q) {
            Err(m) => {
                let text = |k: &str| match m.get(k) {
                    Some(Value::Str(v)) => v.clone(),
                    other => format!("{other:?}"),
                };
                assert_eq!(text("code"), RATE_LIMITED, "{q} was refused for another reason: {m:?}");
                let message = text("message");
                assert!(message.contains(bucket), "{q} was refused by another limit than {bucket}: {message}");
                return message;
            }
            Ok(_) => {
                if Instant::now() >= deadline {
                    panic!(
                        "{q} was never refused at {bucket}: the statement that should hold the place {}",
                        held_answer(held)
                    );
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// Run `q` on `sock` until it is answered, for up to ten seconds: a place a
/// closed connection held is given back once its statement has stopped.
fn answered_after(sock: &mut Stream, q: &str) -> usize {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match run(sock, q) {
            Ok(rows) => return rows,
            Err(m) => {
                assert!(Instant::now() < deadline, "{q} was still refused ten seconds on: {m:?}");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// `[limits] concurrent_statements` bounds the statements one principal has
/// running at once: set to one, alice's second statement is refused while
/// her first runs, bob's is not, and hers is answered once the first has
/// stopped.
#[test]
fn concurrent_statements_bounds_one_principals_statements_running_at_once() {
    let d = Dirs::new("concurrent");
    let addr = serve(config(&d, &QUIET.replace("concurrent_statements = 0", "concurrent_statements = 1")));
    let mut held = session(addr, "alice");
    start(&mut held, SLOW);
    let mut alice = session(addr, "alice");
    let message = refused_by(&mut alice, &mut held, "RETURN 1", "concurrent statements");
    assert!(!message.contains("realm"), "alice was refused at her realm's limit, not her own: {message}");
    let mut bob = session(addr, "bob");
    assert_eq!(ok(&mut bob, "RETURN 1"), 1, "another principal is not held to alice's statements");
    drop(held);
    assert_eq!(answered_after(&mut alice, "RETURN 1"), 1, "alice's place came back when her statement stopped");
}

/// `[limits] realm_concurrent_statements` bounds the statements a realm's
/// principals have running at once, together: set to one, with a second
/// realm served, bob's statement is refused while alice's runs — each is
/// within its own limit, which is off — and answered once hers has stopped.
#[test]
fn realm_concurrent_statements_bounds_a_realms_principals_together() {
    let d = Dirs::new("realm-concurrent");
    let addr = serve(config(&d, &format!("{QUIET}\nrealm_concurrent_statements = 1\n{SECOND_REALM}")));
    let mut alice = session(addr, "alice");
    start(&mut alice, SLOW);
    let mut bob = session(addr, "bob");
    refused_by(&mut bob, &mut alice, "RETURN 1", "realm concurrent statements");
    drop(alice);
    assert_eq!(answered_after(&mut bob, "RETURN 1"), 1, "the realm's place came back when alice's statement stopped");
}

/// `[limits] realm_rows_per_second` and `realm_rows_burst` hold a realm's
/// principals together to a rate of rows: with a hundred a second and a
/// burst of a hundred, a thousand rows returned to alice leave her realm 900
/// rows in debt, and bob, of the same realm and within his own limits, is
/// refused his next statement for the nine seconds the debt takes to repay.
/// With a burst of two thousand the same rows are within it, and bob is
/// answered.
#[test]
fn realm_rows_per_second_and_burst_hold_a_realms_principals_to_one_rate() {
    for (burst, refused_after) in [(100, true), (2000, false)] {
        let d = Dirs::new("realm-rows");
        let limits = format!("{QUIET}\nrealm_rows_per_second = 100\nrealm_rows_burst = {burst}\n{SECOND_REALM}");
        let addr = serve(config(&d, &limits));
        let mut alice = session(addr, "alice");
        assert_eq!(ok(&mut alice, "UNWIND range(1, 1000) AS x RETURN x"), 1_000);
        let mut bob = session(addr, "bob");
        if refused_after {
            let (code, message, retry, took) = refused(&mut bob, "RETURN 1");
            assert_eq!(code, RATE_LIMITED, "{message}");
            assert!(message.contains("realm rows"), "bob was refused by another limit than his realm's rows: {message}");
            assert!((8_000..=9_000).contains(&retry), "900 rows of the realm's debt at 100 a second: {retry} ms");
            assert!(took < Duration::from_secs(2), "the refusal took {took:?}: it was waited on");
        } else {
            assert_eq!(ok(&mut bob, "RETURN 1"), 1, "a thousand rows within the realm's burst of {burst} were refused");
        }
    }
}

/// `[limits] tracked_principals` bounds the identities the limiter keeps a
/// tally for: set to one, the limiter keeps one shard of one tally — a small
/// cap is the cap it was set to, not one tally in each of its shards (ledger
/// L-1639) — so forty principals each run a statement and at most one tally
/// is kept; at the default, all forty are.
#[test]
fn tracked_principals_bounds_the_identities_the_limiter_keeps() {
    use engram_server::host::{Host, HostOptions};
    let principals: Vec<String> = (0..40).map(|i| format!("p{i:02}")).collect();
    for (limits, most) in [("tracked_principals = 1\n", 1), ("", 40)] {
        let d = Dirs::new("tracked");
        let mut text = config_text(&d, &format!("statements_per_second = 1000\nstatement_burst = 1000\n{limits}"));
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
        std::fs::write(d.p("secrets/many.phc"), format!("{phc}\n")).expect("write");
        for who in &principals {
            text.push_str(&format!(
                "[[auth.local]]\nsubject = \"{who}\"\nverifier = 'file:{}'\nrealms = [1]\nroles = [\"reader\"]\n",
                d.p("secrets/many.phc").display()
            ));
        }
        let sec = SecurityConfig::parse(&text).expect("the configuration parses");
        let host = Host::start(
            || (Store::new(), Realm(1), Namespace(1)),
            ServerConfig {
                security: Some(Arc::new(sec)),
                read_timeout: Some(Duration::from_secs(10)),
                ..ServerConfig::default()
            },
            HostOptions::default(),
        )
        .expect("the server boots");
        let served = host.serve(TcpListener::bind("127.0.0.1:0").expect("bind")).expect("served");
        for who in &principals {
            let mut sock = session(served.local_addr(), who);
            assert_eq!(ok(&mut sock, "RETURN 1"), 1, "{who}");
        }
        let tracked = host.limiter_tracked().expect("a limit is enforced");
        let report = host.shutdown(Duration::from_secs(10));
        assert!(report.still_running.is_empty(), "{report:?}");
        if most == principals.len() {
            assert_eq!(tracked, most, "the default forgot an identity among forty: {tracked}");
        } else {
            assert!(tracked <= most, "{limits:?}: the limiter kept {tracked} tallies, past {most}");
        }
    }
}

/// `[limits] audit_every_seconds` is how often one identity's refusals reach
/// the audit trail, at most. Refused again and again for three seconds, alice
/// has a record each second with it set to one, and one record in all at the
/// default minute.
#[test]
fn audit_every_seconds_is_how_often_one_identitys_refusals_are_recorded() {
    let records = |limits: &str| {
        let d = Dirs::new("audit-every");
        let addr = serve(config(&d, &format!("statements_per_second = 1\nstatement_burst = 1\n{limits}")));
        let mut alice = session(addr, "alice");
        let until = Instant::now() + Duration::from_secs(3);
        while Instant::now() < until {
            let _ = run(&mut alice, "RETURN 1");
            std::thread::sleep(Duration::from_millis(20));
        }
        // The last refusal's record is flushed with a statement after it.
        wait_for_export(&d, "\"event\":\"rate_limited\"");
        std::thread::sleep(Duration::from_millis(500));
        d.export().lines().filter(|l| l.contains("\"event\":\"rate_limited\"")).count()
    };
    let each_second = records("audit_every_seconds = 1\n");
    assert!(each_second >= 2, "three seconds of refusals were recorded {each_second} time(s) at one a second");
    let each_minute = records("");
    assert_eq!(each_minute, 1, "three seconds of refusals were recorded {each_minute} times at the default minute");
}
