// Real sockets and a real clock: whether a quiet client is cut once the
// read timeout has passed, and a client that stops reading once a write has
// waited out the write timeout, is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! The server's two closes of a connection its client did not end, each
//! counted by why, over TLS sessions as a deployment's are:
//!
//! * `engram_server_connections_closed_idle_total`: an authenticated client
//!   that logs on and then says nothing is cut once the idle read timeout
//!   has passed;
//! * `engram_server_connections_closed_write_timeout_total`: a client that
//!   asks for a result far larger than the sockets' buffers hold and then
//!   stops reading is cut once a write to it has waited out the write
//!   timeout, and its connection ends rather than waits on it.
//!
//! Each close moves its own count by one and not the other's. The counts
//! are process-wide, so the tests run one at a time.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_server::metrics::render;
use engram_store::Store;
use engram_test_tls::{Stream, pki};

static SERIAL: Mutex<()> = Mutex::new(());

const IDLE: &str = "engram_server_connections_closed_idle_total";
const WRITE_TIMEOUT: &str = "engram_server_connections_closed_write_timeout_total";

/// The exposition's value of the unlabelled metric `name`.
fn sample(name: &str) -> u64 {
    render(None)
        .lines()
        .find_map(|l| l.strip_prefix(name).and_then(|rest| rest.strip_prefix(' ')))
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("no sample `{name}` in the exposition"))
}

/// Both counts.
fn closes() -> (u64, u64) {
    (sample(IDLE), sample(WRITE_TIMEOUT))
}

// ─── The server ─────────────────────────────────────────────────────────────

/// A server with the harness's TLS, shut down when dropped.
struct Server {
    host: Host,
    handle: ServerHandle,
    addr: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.handle.shutdown(Duration::from_secs(10));
        let _ = self.host.shutdown(Duration::from_secs(10));
    }
}

fn serve(cfg: ServerConfig) -> Server {
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        cfg,
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    Server { host, handle, addr }
}

static SEQ: AtomicU64 = AtomicU64::new(0);

/// The server's files, removed when dropped.
struct Dirs(PathBuf);

impl Dirs {
    fn new() -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-closes-{}-{}",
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
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// Authentication on, with one reader of the realm, `r`.
fn authenticated(d: &Dirs) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("secrets/pw.phc"), format!("{phc}\n")).expect("write");
    let text = format!(
        "{}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.local]]\nsubject = \"r\"\nverifier = 'file:{}'\nrealms = [1]\nroles = [\"reader\"]\n",
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
        d.p("secrets/pw.phc").display(),
    );
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

// ─── Wire ───────────────────────────────────────────────────────────────────

/// Bolt 5.4, and no other proposal.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

const HELLO: u8 = 0x01;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;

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

/// The next message's tag.
fn read_tag(sock: &mut Stream) -> u8 {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("the server closed the connection");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return tag;
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("the server closed the connection");
        payload.extend_from_slice(&chunk);
    }
}

/// A session, logged on with `logon`'s fields.
fn session(server: &Server, logon: &[(&str, Value)]) -> Stream {
    let mut sock = engram_test_tls::stream(server.addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(HELLO, vec![map(&[])])).expect("hello");
    assert_eq!(read_tag(&mut sock), SUCCESS, "HELLO");
    sock.write_all(&msg(LOGON, vec![map(logon)])).expect("logon");
    assert_eq!(read_tag(&mut sock), SUCCESS, "LOGON");
    sock
}

/// Reads what the server sent until the connection ends, within `within`:
/// the bytes read, or `None` if it was still open then.
fn read_to_the_end(sock: &mut Stream, within: Duration) -> Option<usize> {
    sock.set_read_timeout(Some(within)).expect("timeout");
    let began = Instant::now();
    let mut buf = vec![0u8; 64 * 1024];
    let mut read = 0;
    loop {
        match sock.read(&mut buf) {
            Ok(0) => return Some(read),
            Ok(n) => read += n,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                return None;
            }
            // Reset, or a TLS record cut off part-way: ended.
            Err(_) => return Some(read),
        }
        if began.elapsed() > within {
            return None;
        }
    }
}

// ─── The tests ──────────────────────────────────────────────────────────────

/// A CLIENT THAT LOGS ON AND THEN SAYS NOTHING IS CUT AT THE IDLE READ
/// TIMEOUT, AND COUNTED AS IDLE. The server's read timeout is 300 ms.
#[test]
fn a_quiet_authenticated_client_is_closed_idle_and_counted() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let d = Dirs::new();
    let server = serve(ServerConfig {
        security: Some(Arc::new(authenticated(&d))),
        read_timeout: Some(Duration::from_millis(300)),
        ..ServerConfig::default()
    });
    let (idle, write_timeout) = closes();
    let began = Instant::now();
    let mut sock = session(&server, &[("scheme", s("basic")), ("principal", s("r")), ("credentials", s("pw"))]);
    let ended = read_to_the_end(&mut sock, Duration::from_secs(20));
    let quiet_for = began.elapsed();
    let (idle_after, write_timeout_after) = closes();
    assert!(ended.is_some(), "the quiet client's connection was still open after the read timeout");
    assert!(quiet_for >= Duration::from_millis(300), "closed before the read timeout passed: {quiet_for:?}");
    assert_eq!(idle_after - idle, 1, "the idle close was not counted once");
    assert_eq!(write_timeout_after, write_timeout, "the idle close was counted as a write timeout's");
}

/// A CLIENT THAT STOPS READING A LARGE RESULT IS CUT AT THE WRITE TIMEOUT,
/// AND COUNTED SO. The server's write timeout is 500 ms; the result is some
/// 50 MB, far past what the two sockets' buffers hold, and the client reads
/// none of it until the count moves. Then its connection ends: what the
/// buffers held, and no more.
#[test]
fn a_client_that_stops_reading_is_closed_at_the_write_timeout_and_counted() {
    const ROWS: i64 = 200_000;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let server = serve(ServerConfig {
        security: Some(Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        write_timeout: Some(Duration::from_millis(500)),
        ..ServerConfig::default()
    });
    let (idle, write_timeout) = closes();
    let mut sock = session(&server, &[("scheme", s("none"))]);
    let pad = "x".repeat(250);
    let mut b = msg(
        RUN,
        vec![
            Pack::Value(s("UNWIND range(1, $rows) AS i RETURN i, $pad AS pad")),
            map(&[("rows", Value::Int(ROWS)), ("pad", s(&pad))]),
            map(&[]),
        ],
    );
    b.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let began = Instant::now();
    while sample(WRITE_TIMEOUT) == write_timeout && began.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(20));
    }
    let waited = began.elapsed();
    let ended = read_to_the_end(&mut sock, Duration::from_secs(20));
    let (idle_after, write_timeout_after) = closes();
    assert_eq!(write_timeout_after - write_timeout, 1, "no write timeout's close was counted within {waited:?}");
    let read = ended.unwrap_or_else(|| panic!("the connection was still open after its write timed out"));
    assert!(
        read < ROWS as usize * pad.len(),
        "the client read {read} bytes, the whole result: no write waited on it"
    );
    assert_eq!(idle_after, idle, "the write timeout's close was counted as an idle one");
}
