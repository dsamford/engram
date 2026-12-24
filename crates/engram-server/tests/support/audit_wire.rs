//! What the audit-path measurements over the wire share (remediation plan
//! §4, RP7, and V12): a server whose sessions authenticate and keep an audit
//! trail; a tenant's graph of 100 nodes with two encrypted columns, `salary`
//! read under `AUDIT READS` and `bonus` not; a reader of both, `alice`;
//! principals who may read the graph and are denied every write; the Bolt
//! messages that drive them; and the trail's counters, read around each
//! sample to tell the arms apart.
//!
//! Each server is its own store, keystore and trail, so two of them in one
//! process are two arms of one binary. The trail's counters are process-wide:
//! a sample reads how far they moved while it ran, and only one sample runs
//! at a time.
//!
//! Every server serves TLS, as a deployment does, and every session reaches
//! it through the shared harness (`engram_test_tls`): both arms of a sample
//! carry the same record layer, so what a sample compares is the audit path.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::audit::counters;
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::{AtRest, Store};
use engram_test_tls::{Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A server's directories — its keystore, trail and beacons — removed on
/// drop.
pub struct Dirs(PathBuf);

impl Dirs {
    pub fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-v12-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "secrets"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }

    pub fn p(&self, rel: &str) -> PathBuf {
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

/// The tenant's administrator, the writer who fills the graph, and the
/// reader of both columns: the cast every server has besides the denied
/// principals a measurement names.
const CAST: [(&str, &str); 3] = [("tad", "[\"tenant_admin:7\"]"), ("wes", "[]"), ("alice", "[]")];

/// A configuration for realm 7 with the cast and `denied` — principals of
/// realm 7 whose one role, `reader:7`, reads it and writes nothing, so they
/// open the graph and every write is denied to them (one with no right in
/// the graph is refused at its LOGON, before any statement) — each a local
/// account whose password is `pw`, stretched at test cost. The statement
/// rates are raised past anything a sample sends, so no statement is
/// refused for its rate: what is measured is the denial and its record.
/// The server serves TLS, as a deployment does, and `seed` administers as
/// `tad` over it with `admin_step_up` off.
pub fn config(d: &Dirs, denied: &[String]) -> SecurityConfig {
    config_with(d, denied, "", (64, 1, 1))
}

/// [`config`], with `auth` added to its `[auth]` section (`lockout_failures
/// = 1`, say) and every account's password stretched at `kdf`'s argon2
/// costs: [`engram_authz::authn::LOCAL_KDF`] for a LOGON verified as a deployment's
/// is, and as its decoy then is — the decoy takes the strongest configured
/// verifier's costs.
pub fn config_with(d: &Dirs, denied: &[String], auth: &str, kdf: (u32, u32, u32)) -> SecurityConfig {
    configured(d, denied, auth, "", kdf)
}

/// [`config`], with `audit` added to its `[audit]` section (`beacon_every =
/// 1`, say).
pub fn config_audit(d: &Dirs, audit: &str) -> SecurityConfig {
    configured(d, &[], "", audit, (64, 1, 1))
}

fn configured(d: &Dirs, denied: &[String], auth: &str, audit: &str, kdf: (u32, u32, u32)) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), kdf).expect("hash");
    let verifier = d.p("secrets/pw.phc");
    std::fs::write(&verifier, format!("{phc}\n")).expect("write");
    let verifier = format!("'file:{}'", verifier.display());
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n{auth}\n\
         [limits]\nstatements_per_second = 1000000\nstatement_burst = 1000000\n\
         realm_statements_per_second = 1000000\nrealm_statement_burst = 1000000\n\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n{audit}\n\n\
         {}\n\
         [[auth.role]]\nname = \"reader:7\"\n\
         [[auth.grant]]\nrole = \"reader:7\"\naction = \"read\"\nresource = \"realm:7\"\n\n",
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        pki().tls_section(),
    );
    let denied = denied.iter().map(|s| (s.as_str(), "[\"reader:7\"]"));
    for (who, roles) in CAST.into_iter().chain(denied) {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {verifier}\nrealms = [7]\nroles = {roles}\n"
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// Serve `sec` over a store sealed at rest, with the audit trail counting
/// repeated refusals and charging records to their shares (`aggregation`),
/// or taking each record on its own, uncharged — M28's measurement arm.
pub fn serve(sec: SecurityConfig, aggregation: bool) -> SocketAddr {
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let store = Store::with_at_rest(AtRest::new(ring, Arc::new(engram_server::unix_ms)));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        audit_aggregation: aggregation,
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (store, Realm(7), Namespace(1)), cfg);
    });
    addr
}

/// [`serve`] with aggregation on, on `workers` engine workers, and with
/// group commit on or off: a test of how a worker hands its replies on
/// beside an audit hold of its own.
pub fn serve_on(sec: SecurityConfig, workers: usize, group_commit: bool) -> SocketAddr {
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let store = Store::with_at_rest(AtRest::new(ring, Arc::new(engram_server::unix_ms)));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        workers,
        group_commit,
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (store, Realm(7), Namespace(1)), cfg);
    });
    addr
}

/// [`serve`]'s server, aggregation on, on a durable store — its write-ahead
/// log at `wal`, sealed at rest, group commit on, the default workers — and
/// booted as a [`engram_server::host::Host`] the test keeps, so that it can
/// reach the trail the server keeps ([`engram_server::host::Host::audit_trail`])
/// and slow its syncs. The listener's handle is returned beside it.
pub fn serve_durable(
    sec: SecurityConfig,
    wal: &Path,
) -> (engram_server::host::Host, engram_server::host::ServerHandle, SocketAddr) {
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let at_rest = AtRest::new(ring, Arc::new(engram_server::unix_ms));
    let store = Store::open_wal_with(wal, Some(at_rest)).expect("the write-ahead log");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        group_commit: true,
        ..ServerConfig::default()
    };
    let host = engram_server::host::Host::start(
        move || (store, Realm(7), Namespace(1)),
        cfg,
        engram_server::host::HostOptions::default(),
    )
    .expect("the server boots");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve on loopback");
    (host, handle, addr)
}

/// The graph every measurement reads: 100 `:P` nodes whose `salary` and
/// `bonus` are encrypted, `alice` granted to read both, and `salary` alone
/// read under `AUDIT READS`.
pub fn seed(addr: SocketAddr) {
    let mut tad = session(addr, "tad");
    for q in [
        "CREATE ROLE staff FOR REALM 7",
        "GRANT READ ON REALM 7 TO staff",
        "GRANT WRITE ON REALM 7 TO staff",
        "CREATE ROLE payroll FOR REALM 7",
        "GRANT ROLE staff TO USER 'wes'",
        "GRANT ROLE staff TO USER 'alice'",
        "GRANT ROLE payroll TO USER 'alice'",
    ] {
        ok(&mut tad, q);
    }
    let mut wes = session(addr, "wes");
    ok(
        &mut wes,
        "UNWIND range(0, 99) AS i CREATE (:P {name: 'p' + toString(i), salary: 1000 + i, bonus: 10 + i})",
    );
    for q in [
        "CREATE COLUMN KEY hr ON GRAPH 7/1",
        "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr",
        "ALTER PROPERTY bonus ON GRAPH 7/1 ENCRYPT WITH KEY hr",
        "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll",
        "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES bonus TO payroll",
        "ALTER PROPERTY salary ON GRAPH 7/1 AUDIT READS",
    ] {
        ok(&mut tad, q);
    }
}

/// What every denied principal runs: a write of realm 7, which their role
/// does not grant.
pub const DENIED: &str = "CREATE (:Junk)";
/// A read of the audited column: one value decrypted, one record.
pub const AUDITED: &str = "MATCH (n:P {name: 'p3'}) RETURN n.salary";
/// The same read of the column that is not audited: no record.
pub const UNAUDITED: &str = "MATCH (n:P {name: 'p3'}) RETURN n.bonus";
/// A read of a property that is not encrypted: no record.
pub const PLAIN: &str = "MATCH (n:P {name: 'p3'}) RETURN n.name";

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

/// The next message: its tag and fields.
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

fn code_of(fields: &[Value]) -> String {
    match fields.first() {
        Some(Value::Map(m)) => match m.get("code") {
            Some(Value::Str(c)) => c.clone(),
            other => panic!("no failure code: {other:?}"),
        },
        other => panic!("not a failure: {other:?}"),
    }
}

fn open(addr: SocketAddr) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_nodelay(true).expect("nodelay");
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock
}

/// A session logged on as `who`.
pub fn session(addr: SocketAddr, who: &str) -> Stream {
    let mut sock = open(addr);
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f) = read_one(&mut sock);
    assert_eq!(tag, 0x70, "{who} logs on: {f:?}");
    sock
}

/// A LOGON as `who` with `password`, on a connection of its own made from
/// `source` (a loopback address of its own, 127.1.2.3 say, so the login
/// throttle counts it apart from every other source) and refused: how long
/// from the LOGON's send to its FAILURE, in microseconds, and the failure's
/// code. A refused LOGON ends its connection. Panics where the platform
/// will not connect from `source`, and on a LOGON that succeeds.
pub fn refused_logon_from(addr: SocketAddr, source: std::net::IpAddr, who: &str, password: &str) -> (f64, String) {
    let mut sock = engram_test_tls::stream_from(addr, source)
        .unwrap_or_else(|| panic!("this host will not connect from {source}: no loopback alias"))
        .unwrap_or_else(|e| panic!("connect from {source}: {e}"));
    sock.set_nodelay(true).expect("nodelay");
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    let logon = msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s(password))])],
    );
    let started = Instant::now();
    sock.write_all(&logon).expect("logon");
    let (tag, f) = read_one(&mut sock);
    let took = started.elapsed();
    assert_eq!(tag, 0x7F, "{who}'s LOGON from {source} was not refused: {f:?}");
    (took.as_secs_f64() * 1e6, code_of(&f))
}

/// A refused LOGON's failure code: its credential was not accepted.
pub const UNAUTHORIZED: &str = "Neo.ClientError.Security.Unauthorized";
/// A throttled LOGON's: refused before it was verified.
pub const RATE_LIMITED: &str = "Neo.ClientError.Security.AuthenticationRateLimit";

/// Close a session and wait for its close, so nothing of it is held when
/// the next one starts.
pub fn close(mut sock: Stream) {
    let _ = sock.write_all(&msg(0x02, Vec::new()));
    let mut rest = [0u8; 64];
    while matches!(sock.read(&mut rest), Ok(n) if n > 0) {}
}

/// How a statement was answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// Its rows, counted.
    Rows(usize),
    /// Its failure's code.
    Failed(String),
}

/// RUN and PULL, sent together as a driver sends them: how long from the
/// send to the statement's last reply — its stream's SUCCESS, or its FAILURE
/// — in microseconds, and the reply. After a failure the session is reset,
/// outside the time.
pub fn timed(sock: &mut Stream, q: &str) -> (f64, Reply) {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let started = Instant::now();
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    if tag != 0x70 {
        let took = started.elapsed();
        let code = code_of(&f);
        assert_eq!(read_one(sock).0, 0x7E, "PULL after a failure is IGNORED");
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        assert_eq!(read_one(sock).0, 0x70, "RESET");
        return (took.as_secs_f64() * 1e6, Reply::Failed(code));
    }
    let mut rows = 0;
    loop {
        let (tag, _) = read_one(sock);
        match tag {
            0x71 => rows += 1,
            0x70 => return (started.elapsed().as_secs_f64() * 1e6, Reply::Rows(rows)),
            other => panic!("unexpected 0x{other:02X} while pulling {q}"),
        }
    }
}

/// A statement that must be answered with rows.
pub fn ok(sock: &mut Stream, q: &str) -> usize {
    match timed(sock, q).1 {
        Reply::Rows(n) => n,
        Reply::Failed(c) => panic!("{q}: {c}"),
    }
}

/// A denied statement's failure code.
pub const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";

/// `n` runs of `q` on `sock`, each answered as `expect`: their latencies in
/// microseconds, in the order they ran.
pub fn run_n(sock: &mut Stream, q: &str, n: usize, expect: &Reply) -> Vec<f64> {
    (0..n)
        .map(|i| {
            let (us, reply) = timed(sock, q);
            assert_eq!(&reply, expect, "{q}, run {i}");
            us
        })
        .collect()
}

// ─── Counters and figures ───────────────────────────────────────────────────

/// The trail's counters at one moment.
#[derive(Debug, Clone, Copy)]
pub struct Counted {
    /// Repeated refusals counted into their interval's record.
    pub repeats: u64,
    /// Records a full share refused.
    pub share_refused: u64,
    /// Records made durable.
    pub records: u64,
    /// Records that could not be made durable in time, or were refused.
    pub durable_refused: u64,
    /// Batches the trail appended and synced: one disk sync of the chain
    /// each, however many records it held.
    pub batches: u64,
    /// Beacons the trail published: one disk sync of the beacons file each,
    /// beside the chain's. The batch that reaches `beacon_every` records
    /// publishes one before its replies go out.
    pub beacons: u64,
}

impl Counted {
    pub fn now() -> Counted {
        Counted {
            repeats: counters::REPEATS_COUNTED.load(Ordering::Relaxed),
            share_refused: counters::SHARE_REFUSED.load(Ordering::Relaxed),
            records: counters::RECORDS.load(Ordering::Relaxed),
            durable_refused: counters::DURABLE_REFUSED.load(Ordering::Relaxed),
            batches: counters::BATCHES.load(Ordering::Relaxed),
            beacons: counters::BEACONS.load(Ordering::Relaxed),
        }
    }

    /// The trail's disk syncs: each batch's of the chain and each beacon's
    /// of the beacons file.
    pub fn syncs(&self) -> u64 {
        self.batches + self.beacons
    }

    /// How far each moved since `self`.
    pub fn moved(self) -> Counted {
        let now = Counted::now();
        Counted {
            repeats: now.repeats - self.repeats,
            share_refused: now.share_refused - self.share_refused,
            records: now.records - self.records,
            durable_refused: now.durable_refused - self.durable_refused,
            batches: now.batches - self.batches,
            beacons: now.beacons - self.beacons,
        }
    }
}

/// The `q` quantile (0 to 1) of `v`, nearest rank.
pub fn quantile(v: &[f64], q: f64) -> f64 {
    let mut v = v.to_vec();
    v.sort_by(|a, b| a.total_cmp(b));
    let rank = ((q * v.len() as f64).ceil() as usize).clamp(1, v.len());
    v[rank - 1]
}

/// The median of `v` with its range: (median, lowest, highest).
pub fn median(v: &[f64]) -> (f64, f64, f64) {
    let mut v = v.to_vec();
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

/// One arm's samples of one shape, across the rounds: each sample's p50 and
/// p99, in microseconds.
#[derive(Default, Clone)]
pub struct Shape {
    pub p50: Vec<f64>,
    pub p99: Vec<f64>,
}

impl Shape {
    pub fn add(&mut self, us: &[f64]) {
        self.p50.push(quantile(us, 0.50));
        self.p99.push(quantile(us, 0.99));
    }
}

/// `us` as the house prints a figure: its median and range.
pub fn figure((m, lo, hi): (f64, f64, f64)) -> String {
    format!("{m:>9.1} us [{lo:.1} .. {hi:.1}]")
}

/// Two arms' samples of one shape, side by side: the medians of their p50s
/// and p99s with ranges, and the median of the per-round differences.
pub fn compare(what: &str, on: &Shape, off: &Shape) {
    println!("  {what}:");
    for (q, a, b) in [("p50", &on.p50, &off.p50), ("p99", &on.p99, &off.p99)] {
        let deltas: Vec<f64> = a.iter().zip(b).map(|(x, y)| x - y).collect();
        let (d, dlo, dhi) = median(&deltas);
        println!(
            "    {q}  on {}   off {}   on - off, per round {d:+.1} us [{dlo:+.1} .. {dhi:+.1}]",
            figure(median(a)),
            figure(median(b))
        );
    }
}

/// The variable that says which arm's server a two-arm measurement builds
/// first: `on-first` (unset, the default) or `off-first`.
pub const BUILD_ORDER: &str = "ENGRAM_BUILD_ORDER";

/// Whether the arm with the lever on is built first, by `value`, the
/// [`BUILD_ORDER`] variable's text (ledger L-1181). On a host where the
/// server built first in the process measured slower on shapes the lever does
/// not touch (an allowed read +44.1 µs with on built first, −13.1 with off
/// first), a two-arm figure is not the lever's until it has been taken with
/// each order. Anything but the two names is refused by name, never read as
/// the default.
pub fn on_first(value: Option<&str>) -> Result<bool, String> {
    match value {
        None | Some("on-first") => Ok(true),
        Some("off-first") => Ok(false),
        Some(other) => Err(format!(
            "{BUILD_ORDER} = {other:?} names no build order: `on-first` (the default) or `off-first`"
        )),
    }
}

/// The two arms, `make(true)`'s and `make(false)`'s in that order, their
/// servers built in the order [`BUILD_ORDER`] says ([`in_order`]); the order
/// is printed, so a run's figures say which they were taken with.
pub fn built_in_order<A>(make: impl FnMut(bool) -> A) -> [A; 2] {
    let first_on = on_first(std::env::var(BUILD_ORDER).ok().as_deref()).unwrap_or_else(|e| panic!("{e}"));
    println!("servers built {} ({BUILD_ORDER})", if first_on { "on first" } else { "off first" });
    in_order(first_on, make)
}

/// The two arms, `make(true)`'s and `make(false)`'s in that order whichever
/// is built first: the arm with the lever on first when `first_on`, the arm
/// with it off first otherwise. The arms are handed back by what they are,
/// never by when they were built, so a harness labels each the same either
/// way.
pub fn in_order<A>(first_on: bool, mut make: impl FnMut(bool) -> A) -> [A; 2] {
    let first = make(first_on);
    let second = make(!first_on);
    if first_on { [first, second] } else { [second, first] }
}
