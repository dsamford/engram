#![allow(clippy::disallowed_methods)]
//! A connection pool's openings are charged to its realm once it logs on
//! (ledger L-2134, L-939).
//!
//! A connection's opening is a lazy record: dropped, and counted, when its
//! share has no room. It was written as the connection arrived, charged to
//! its source's part of the share every client not yet logged on takes
//! together — a part of a group's part of a third of the queue, a few
//! records in flight. Every connection one address opens took that part:
//! A loaded server's platform pod is one source, and under full load its
//! pool's openings were dropped there (3,822 of them; 59 of 64 from one
//! address in a local burst). A session that authenticates now holds its
//! opening until its first record of its own and writes it just before it,
//! charged to that record's share: its realm's, with its login's record, for
//! one that logs on; its source's part still for one refused, or one that
//! records nothing before it closes, which has it written as it ends. A flood
//! of connections that never log on is held to its source's part as before.
//!
//! Each test stalls the trail while the connections open, so what an
//! opening written then takes stays taken, and lets it go before they log
//! on, whose records a reply waits for. The database is served over the
//! harness's TLS; its in-process connections are one source, as a pool
//! behind one address is.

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
const PASSWORD: &str = "correct horse";
/// More than one source's part of the unauthenticated share holds at the
/// default queue (about five lazy records in flight), and more than its
/// whole group's.
const POOL: usize = 48;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A configuration directory, with verifier files and an audit trail,
/// removed on drop.
struct Dirs(PathBuf);

impl Dirs {
    fn new() -> Dirs {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-pool-openings-{}-{}",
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

    /// The records exported so far, in the chain's order.
    fn records(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.p("export/audit.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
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

/// Reader alice of realm 1, an audit trail of the default queue exported as
/// JSON Lines, and the harness's `[tls]`.
fn config(d: &Dirs) -> SecurityConfig {
    let mut text = format!(
        "[keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [auth]\nadmin_step_up = false\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n",
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
    );
    text.push_str(&format!(
        "[[auth.local]]\nsubject = \"alice\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"reader\"]\n",
        d.verifier("alice")
    ));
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
    msg(HELLO, vec![map(&[("user_agent", s("pool-openings-test/1"))])])
}

fn logon(principal: &str, password: &str) -> Vec<u8> {
    msg(
        LOGON,
        vec![map(&[("scheme", s("basic")), ("principal", s(principal)), ("credentials", s(password))])],
    )
}

/// The first message in `bytes`: its tag and failure code.
fn first(bytes: &[u8]) -> (u8, Option<String>) {
    assert!(bytes.len() >= 2, "an empty reply");
    let size = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    let Ok(Pack::Struct { tag, fields }) = Decoder::new(&bytes[2..2 + size]).decode() else {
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

/// An in-process connection at its handshake and HELLO, which records
/// nothing: the connection, opened.
fn opened(host: &Host) -> Connection {
    let c = host.connect().expect("an in-process connection");
    c.send(DRIVER_HANDSHAKE.to_vec()).expect("handshake");
    assert_eq!(c.recv().expect("version").len(), 4, "the version");
    c.send(hello()).expect("hello");
    assert_eq!(first(&c.recv().expect("HELLO's reply")).0, SUCCESS, "HELLO");
    c
}

/// `c`'s LOGON as alice with `password`: `Ok` or the failure's code.
fn log_on(c: &Connection, password: &str) -> Result<(), String> {
    c.send(logon("alice", password)).expect("logon");
    match first(&c.recv().expect("LOGON's reply")) {
        (SUCCESS, _) => Ok(()),
        (FAILURE, Some(code)) => Err(code),
        other => panic!("a LOGON answered {other:?}"),
    }
}

/// The exported records once `done` holds of them, within ten seconds.
fn exported(d: &Dirs, done: impl Fn(&[serde_json::Value]) -> bool) -> Vec<serde_json::Value> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let records = d.records();
        if done(&records) {
            return records;
        }
        assert!(Instant::now() < deadline, "the export never held what was wanted: {records:#?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn count(records: &[serde_json::Value], event: &str) -> usize {
    records.iter().filter(|r| r["event"] == event).count()
}

/// Each connection's events, in the chain's order.
fn by_connection(records: &[serde_json::Value]) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for r in records {
        if let Some(c) = r.get("connection").and_then(|c| c.as_str().map(str::to_string).or_else(|| Some(c.to_string()))) {
            if c != "null" {
                out.entry(c).or_default().push(r["event"].as_str().unwrap_or("?").to_string());
            }
        }
    }
    out
}

// ─── The pool ───────────────────────────────────────────────────────────────

/// A pool of [`POOL`] connections from one source opens while the trail is
/// stalled, and then logs on: every opening is on the trail, each just before
/// its session's login, and none was dropped. Written as each connection
/// arrived, all but the few its source's part held were dropped.
#[test]
fn a_pool_from_one_source_keeps_every_opening_once_it_logs_on() {
    let d = Dirs::new();
    let (host, _addr) = served(config(&d));
    let pool: Vec<Connection> = {
        let trail = host.audit_trail().expect("the server keeps an audit trail");
        let _stalled = trail.pause();
        (0..POOL).map(|_| opened(&host)).collect()
    };
    for c in &pool {
        assert_eq!(log_on(c, PASSWORD), Ok(()), "alice logs on");
    }
    let records = exported(&d, |r| count(r, "auth_succeeded") >= POOL);
    assert_eq!(
        count(&records, "session_opened"),
        POOL,
        "a pool's openings were dropped at its source's part of the share of clients not yet logged on"
    );
    let sessions = by_connection(&records);
    let logged_on: Vec<&Vec<String>> = sessions.values().filter(|e| e.iter().any(|e| e == "auth_succeeded")).collect();
    assert_eq!(logged_on.len(), POOL, "{sessions:#?}");
    for events in logged_on {
        assert_eq!(&events[..2], ["session_opened", "auth_succeeded"], "a session's first records: {events:?}");
    }
    drop(pool);
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// What a connection that never logs on records keeps its order and its
/// share: a connection refused its LOGON has its opening just before its
/// failure, and one that closes having recorded nothing — a loopback TLS
/// socket at its handshake, an in-process connection after HELLO — has its
/// opening written as it ends, before its closing.
#[test]
fn a_connection_that_never_logs_on_still_has_its_opening_first() {
    let d = Dirs::new();
    let (host, addr) = served(config(&d));
    let refused = opened(&host);
    assert_eq!(log_on(&refused, "a wrong password"), Err(UNAUTHORIZED.to_string()), "a wrong password");
    let silent = opened(&host);
    let mut sock: Stream = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    drop((refused, silent, sock));
    let records = exported(&d, |r| count(r, "session_closed") >= 3);
    let sessions = by_connection(&records);
    let failed: Vec<&Vec<String>> = sessions.values().filter(|e| e.iter().any(|e| e == "auth_failed")).collect();
    assert_eq!(failed.len(), 1, "{sessions:#?}");
    assert_eq!(&failed[0][..2], ["session_opened", "auth_failed"], "the refused connection's records");
    let quiet: Vec<&Vec<String>> = sessions.values().filter(|e| !e.iter().any(|e| e.starts_with("auth_"))).collect();
    assert_eq!(quiet.len(), 2, "{sessions:#?}");
    for events in quiet {
        assert_eq!(events, &["session_opened", "session_closed"], "a connection that recorded nothing");
    }
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}
