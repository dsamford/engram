//! A started server, and the clients the hostile cases over its socket use
//! (remediation plan V13): `the_hostile_session_cases_hold_over_a_real_socket`
//! and `hostile_cases_over_a_socket` include this file by path. Each is a
//! binary of its own, so that each has the server's first five log lines for
//! its wire refusals ([`refused_at_the_wire`]).
//!
//! The server serves TLS, as production's does, and every client reaches it
//! through the shared harness, which verifies its certificate: the hostile
//! bytes are the session's, inside the TLS session.
//!
//! Each test's server is a `Served` (`support/served.rs`, which each binary
//! including this file includes as `served`), stopped as its test ends: the
//! counts the tests read — slots held, wire refusals, withheld replies —
//! are the process's, and a server an earlier test left running counted
//! into every later one's (ledger L-1730).
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack, encode_value};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, counters};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

use crate::served::{Served, serve_until_dropped};

/// How long the control client may take to answer `RETURN 1` after a
/// hostile case: far past an ordinary round trip on a loaded host, and far
/// short of a server that stopped serving it.
pub const SERVED_WITHIN: Duration = Duration::from_secs(5);

/// How long a client waits for an answer or a close before it calls the
/// server stuck.
pub const READ_TIMEOUT: Duration = Duration::from_secs(20);

// ─── The server ────────────────────────────────────────────────────────────

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory of verifier files, removed on drop.
pub struct Secrets(PathBuf);

impl Secrets {
    pub fn new() -> Secrets {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-hostile-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Secrets(d)
    }

    /// A verifier file for the password `pw`, as `--hash-password` writes one
    /// (at test cost: the PHC carries its own parameters).
    pub fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
        let p = self.0.join(format!("{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("file:{}", p.display()).replace('\\', "/")
    }

    /// The `[keys]`, `[audit]` and `[[audit.export]]` sections of a server
    /// that keeps its audit trail here, every record exported as a JSON line
    /// [`Secrets::exported`] reads.
    pub fn audited(&self) -> String {
        for d in ["audit", "beacons", "export"] {
            std::fs::create_dir_all(self.0.join(d)).expect("dir");
        }
        let lit = |p: PathBuf| format!("'{}'", p.display());
        format!(
            "[keys]\nkeystore = {}\nunlock_file = {}\n\
             [audit]\ndir = {}\nbeacons = {}\n\
             [[audit.export]]\nkind = \"jsonl\"\npath = {}\n",
            lit(self.0.join("keystore")),
            lit(self.0.join("unlock")),
            lit(self.0.join("audit")),
            lit(self.0.join("beacons").join("beacons")),
            lit(self.0.join("export").join("audit.jsonl")),
        )
    }

    /// What the trail [`Secrets::audited`] keeps has exported so far.
    pub fn exported(&self) -> String {
        std::fs::read_to_string(self.0.join("export").join("audit.jsonl")).unwrap_or_default()
    }
}

impl Drop for Secrets {
    fn drop(&mut self) {
        // A trail keeping its records here stops first, rather than write on
        // into a directory that is gone.
        let _ = engram_server::audit::close_every_trail(Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Stop every audit trail in the process: what each was counting is then on
/// its record, and exported. The tests run one at a time, and a test's
/// server is done with once its case is.
pub fn stop_the_trail() {
    engram_server::audit::close_every_trail(Duration::from_secs(10)).expect("the trail stops with a beacon");
}

/// The records of an export, each with how many events it stands for.
pub fn records(exported: &str) -> Vec<(serde_json::Value, u64)> {
    exported
        .lines()
        .map(|l| {
            let r: serde_json::Value = serde_json::from_str(l).expect("an exported record is JSON");
            let count = r["count"].as_u64().unwrap_or(1);
            (r, count)
        })
        .collect()
}

/// Three readers of realm 1: alice and wendy for the cases, carol for the
/// control client. The unauthenticated slots are wide enough that the
/// connections a case opens one after another are never refused at accept
/// while an earlier one's slot is being given back. `auth` is more of the
/// `[auth]` section, and `sections` follow it: `[limits]`, `[[oidc.issuer]]`,
/// an audit trail's ([`Secrets::audited`]). The harness's `[tls]` comes last.
pub fn config(secrets: &Secrets, auth: &str, sections: &str) -> SecurityConfig {
    config_in(Realm(1), secrets, auth, sections)
}

/// [`config`], its three readers reading `realm`.
pub fn config_in(realm: Realm, secrets: &Secrets, auth: &str, sections: &str) -> SecurityConfig {
    let r = realm.0;
    let mut text = format!(
        "[auth]\nunauthenticated_connections = 64\nunauthenticated_per_source = 64\n{auth}\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:{r}\"\n",
    );
    for who in ["alice", "wendy", "carol"] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = \"{}\"\nrealms = [{r}]\nroles = [\"reader\"]\n",
            secrets.verifier(who)
        ));
    }
    text.push_str(sections);
    text.push_str(&pki().tls_section());
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// A server of realm 1 under `security`, stopped when it is dropped.
pub fn serve(security: SecurityConfig) -> Served {
    serve_with(security, ServerConfig::default())
}

/// [`serve`], with `cfg`'s workers and authentication threads.
pub fn serve_with(security: SecurityConfig, cfg: ServerConfig) -> Served {
    served(Realm(1), security, cfg)
}

/// [`serve`], whose default graph is `realm`'s.
pub fn serve_in(realm: Realm, security: SecurityConfig) -> Served {
    served(realm, security, ServerConfig::default())
}

/// A server whose default graph is `realm`'s, under `security`, with `cfg`'s
/// workers and authentication threads. A case that reaches the server it
/// serves — its audit trail ([`engram_server::host::Host::audit_trail`])
/// among it — reaches it through the [`Served`]'s host.
fn served(realm: Realm, security: SecurityConfig, cfg: ServerConfig) -> Served {
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        read_timeout: Some(Duration::from_secs(30)),
        ..cfg
    };
    serve_until_dropped(move || (Store::new(), realm, Namespace(1)), cfg)
}

/// One test at a time.
pub fn one_at_a_time() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

// ─── The operator's log ────────────────────────────────────────────────────

/// Every line the server writes, from the first test that asks.
#[derive(Default)]
pub struct Lines(pub Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

pub fn lines() -> &'static Lines {
    static LINES: OnceLock<Arc<Lines>> = OnceLock::new();
    LINES.get_or_init(|| {
        let lines = Arc::new(Lines::default());
        engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
        lines
    })
}

/// What the server has counted, so far, of the ways it closes a connection
/// under a client that is owed an answer: for the message of a test that met
/// such a close. A reply whose audit record was not durable within the
/// server's hold is withheld and its connection closed, under `fail_closed`
/// the default, and a host whose disk stalls an fsync past the hold closes a
/// LOGON so (ledger L-1608); a session's panic and a wire refusal close one
/// too.
pub fn closes_counted() -> String {
    format!(
        "the server has withheld {} replies whose audit records were not durable within its hold ({} holds timed \
         out), and counted {} session panics and {} wire refusals",
        counters::AUDIT_WITHHELD.load(Ordering::Relaxed),
        counters::AUDIT_HOLD_TIMEOUTS.load(Ordering::Relaxed),
        counters::CONNECTION_PANICS.load(Ordering::Relaxed),
        counters::CONNECTION_WIRE_REFUSALS.load(Ordering::Relaxed),
    )
}

/// The server's wire refusals and panics so far.
pub fn drops() -> (u64, u64) {
    (
        counters::CONNECTION_WIRE_REFUSALS.load(Ordering::Relaxed),
        counters::CONNECTION_PANICS.load(Ordering::Relaxed),
    )
}

/// A case the wire refused: one connection dropped, counted as a wire
/// refusal rather than a panic, and named in the operator's log line.
/// `before` is [`drops`] before the case.
pub fn refused_at_the_wire(before: (u64, u64), name: &str, case: &str) {
    let deadline = Instant::now() + SERVED_WITHIN;
    while drops().0 == before.0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let (wire, panics) = drops();
    assert_eq!(wire, before.0 + 1, "{case}: not one wire refusal, but {}", wire - before.0);
    assert_eq!(panics, before.1, "{case}: a session panicked");
    assert!(
        wire <= 5,
        "the server names its first five wire refusals in its log and then every thousandth; this binary \
         made {wire}, so a case past the fifth has no line to read. Move it to a binary of its own."
    );
    // The count moves before the line is written.
    let line = format!("refused at the wire and dropped (#{wire}): ");
    let said = loop {
        let said = lines().0.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|l| l.contains(&line)).cloned();
        if said.is_some() || Instant::now() >= deadline {
            break said;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(
        said.as_deref().is_some_and(|l| l.contains(name)),
        "{case}: the operator's log does not name the refusal `{name}`: {said:?}"
    );
}

/// Unauthenticated slots held, once it settles at `baseline`: a slot is
/// given back when the connection's reader ends, after the client sees it
/// close.
pub fn slots_return_to(baseline: u64, case: &str) {
    if let Err(held) = slots_reach(baseline) {
        panic!("{case}: {held} unauthenticated slots held, {baseline} before");
    }
}

/// [`slots_return_to`], saying how many are held if they do not settle
/// within [`SERVED_WITHIN`].
pub fn slots_reach(baseline: u64) -> Result<(), u64> {
    let deadline = Instant::now() + SERVED_WITHIN;
    loop {
        let held = counters::PREAUTH_SLOTS_HELD.load(Ordering::Relaxed);
        if held == baseline {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(held);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// LOGONs the authentication pool has taken to verify.
pub fn verified() -> u64 {
    counters::LOGONS_TAKEN_BY_THE_AUTHENTICATION_POOL.load(Ordering::Relaxed)
}

// ─── The wire ──────────────────────────────────────────────────────────────

pub const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// `payload` as one message, in chunks of at most 65,535 bytes as a driver
/// sends a large one.
pub fn framed(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + payload.len() / 0xFFFF * 2 + 4);
    for c in payload.chunks(0xFFFF) {
        out.extend_from_slice(&(c.len() as u16).to_be_bytes());
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&[0, 0]);
    out
}

pub fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    framed(&payload)
}

pub fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

pub fn s(v: &str) -> Value {
    Value::Str(v.into())
}

pub fn encoded(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_value(v, &mut out).expect("encode");
    out
}

/// A HELLO whose extras are a user agent and `key`, its value the PackStream
/// bytes `value` as they are.
pub fn hello_carrying(key: &str, value: &[u8]) -> Vec<u8> {
    let mut p = vec![0xB1, 0x01, 0xA2];
    for v in [s("user_agent"), s("engram-test/1"), s(key)] {
        p.extend(encoded(&v));
    }
    p.extend_from_slice(value);
    framed(&p)
}

/// A RUN of `query` whose parameter `p` is the PackStream bytes `value` as
/// they are, and a PULL of everything.
pub fn run_carrying(query: &str, value: &[u8]) -> Vec<u8> {
    let mut p = vec![0xB3, 0x10];
    p.extend(encoded(&s(query)));
    p.push(0xA1);
    p.extend(encoded(&s("p")));
    p.extend_from_slice(value);
    p.push(0xA0);
    let mut out = framed(&p);
    out.extend(pull());
    out
}

pub fn pull() -> Vec<u8> {
    msg(0x3F, vec![map(&[("n", Value::Int(-1))])])
}

pub fn logon_message(principal: &str, credentials: &str) -> Vec<u8> {
    msg(0x6A, vec![map(&[("scheme", s("basic")), ("principal", s(principal)), ("credentials", s(credentials))])])
}

/// `0x91` is "a list of one": `n` of them nest `n` lists, around a zero.
pub fn lists(n: usize) -> Vec<u8> {
    let mut b = vec![0x91; n];
    b.push(0x00);
    b
}

/// `n` one-entry maps, each the value of the one before, around a zero.
pub fn maps(n: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(3 * n + 1);
    for _ in 0..n {
        b.extend_from_slice(&[0xA1, 0x81, b'k']);
    }
    b.push(0x00);
    b
}

/// `n` one-field structures tagged as nodes, each the field of the one
/// before, around a zero.
pub fn structures(n: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(2 * n + 1);
    for _ in 0..n {
        b.extend_from_slice(&[0xB1, 0x4E]);
    }
    b.push(0x00);
    b
}

/// What a client reads next.
#[derive(Debug, PartialEq)]
pub enum Answer {
    /// A message: its tag and its fields.
    Message(u8, Vec<Value>),
    /// The server closed the connection.
    Closed,
}

impl Answer {
    pub fn tag(&self) -> Option<u8> {
        match self {
            Answer::Message(tag, _) => Some(*tag),
            Answer::Closed => None,
        }
    }

    /// The first field, as a map.
    pub fn meta(&self) -> BTreeMap<String, Value> {
        match self {
            Answer::Message(_, fields) => match fields.first() {
                Some(Value::Map(m)) => m.clone(),
                _ => BTreeMap::new(),
            },
            Answer::Closed => BTreeMap::new(),
        }
    }

    pub fn text(&self, key: &str) -> String {
        match self.meta().get(key) {
            Some(Value::Str(c)) => c.clone(),
            other => panic!("{self:?} has no {key}: {other:?}"),
        }
    }

    pub fn code(&self) -> String {
        self.text("code")
    }
}

/// Fill `buf`, or say the connection closed; a read that times out is a
/// server that neither answered nor closed.
pub fn fill(sock: &mut Stream, buf: &mut [u8]) -> bool {
    match sock.read_exact(buf) {
        Ok(()) => true,
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            panic!("the server neither answered nor closed the connection within {READ_TIMEOUT:?}")
        }
        Err(_) => false,
    }
}

pub fn next(sock: &mut Stream) -> Answer {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        if !fill(sock, &mut h) {
            return Answer::Closed;
        }
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            let fields = fields.into_iter().map(|f| f.into_value().unwrap_or(Value::Null)).collect();
            return Answer::Message(tag, fields);
        }
        let mut chunk = vec![0u8; size];
        if !fill(sock, &mut chunk) {
            return Answer::Closed;
        }
        payload.extend_from_slice(&chunk);
    }
}

/// Send `bytes`, as much of them as the server takes before it closes: a
/// client the wire refuses mid-message finds its write cut off.
pub fn send(sock: &mut Stream, bytes: &[u8]) {
    let _ = sock.write_all(bytes);
}

/// Connect over TLS, the server's certificate verified, and handshake.
pub fn connect(addr: SocketAddr) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(READ_TIMEOUT)).expect("timeout");
    sock.set_write_timeout(Some(READ_TIMEOUT)).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    assert!(fill(&mut sock, &mut v), "the version handshake was refused");
    sock
}

/// Connect and HELLO.
pub fn hello(addr: SocketAddr) -> Stream {
    let mut sock = connect(addr);
    sock.write_all(&msg(0x01, vec![map(&[("user_agent", s("engram-test/1"))])])).expect("hello");
    assert_eq!(next(&mut sock).tag(), Some(0x70), "HELLO");
    sock
}

/// Connect, HELLO and LOGON as `who`.
pub fn log_on(addr: SocketAddr, who: &str) -> Stream {
    let mut sock = hello(addr);
    sock.write_all(&logon_message(who, "pw")).expect("logon");
    let a = next(&mut sock);
    assert_eq!(a.tag(), Some(0x70), "{who} logs on: {a:?}");
    sock
}

/// The answers to what was sent, up to the one that ends a RUN and PULL:
/// the RUN's, each RECORD and the PULL's.
pub fn exchange(sock: &mut Stream) -> Vec<Answer> {
    let first = next(sock);
    let ok = first.tag() == Some(0x70);
    let mut out = vec![first];
    if ok {
        loop {
            let a = next(sock);
            let done = a.tag() != Some(0x71);
            out.push(a);
            if done {
                break;
            }
        }
    } else if out[0] != Answer::Closed {
        // A PULL behind a failure is IGNORED.
        out.push(next(sock));
    }
    out
}

/// RUN `q` and PULL everything.
pub fn run(sock: &mut Stream, q: &str) -> Vec<Answer> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(pull());
    sock.write_all(&b).expect("run");
    exchange(sock)
}

pub fn reset(sock: &mut Stream) {
    sock.write_all(&msg(0x0F, vec![])).expect("reset");
    assert_eq!(next(sock).tag(), Some(0x70), "RESET");
}

/// The one record of a RUN answered in full.
pub fn the_record(r: &[Answer]) -> Vec<Value> {
    let tags: Vec<Option<u8>> = r.iter().map(Answer::tag).collect();
    assert_eq!(tags, [Some(0x70), Some(0x71), Some(0x70)], "{r:?}");
    match &r[1] {
        Answer::Message(_, fields) => match fields.first() {
            Some(Value::List(row)) => row.to_vec(),
            other => panic!("a RECORD without its row: {other:?}"),
        },
        Answer::Closed => unreachable!("checked above"),
    }
}

/// A client logged on before a hostile case, to show the server goes on
/// serving it.
pub struct Control(pub Stream);

impl Control {
    pub fn log_on(addr: SocketAddr) -> Control {
        Control(log_on(addr, "carol"))
    }

    /// `RETURN 1` answered in full within [`SERVED_WITHIN`]; how long it took.
    pub fn serves(&mut self, after: &str) -> Duration {
        let started = Instant::now();
        let r = run(&mut self.0, "RETURN 1 AS one");
        let took = started.elapsed();
        assert_eq!(the_record(&r), [Value::Int(1)], "after {after}, the control client was not served");
        assert!(took < SERVED_WITHIN, "after {after}, the control client waited {took:?}");
        took
    }
}
