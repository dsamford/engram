#![allow(clippy::disallowed_methods)]
//! A connection's unauthenticated slot is given back however the connection
//! ends (security review H1). A refused TLS handshake used to return from its
//! reader without releasing the slot, and nothing released it later: eight
//! refusals from one address — a plaintext probe, a client without its
//! certificate, a scanner, a load balancer's health check — locked that
//! address out until a restart, and sixty-four locked out every new
//! connection. Behind a load balancer, where every client shares one
//! address, eight locked out everyone.
//!
//! The refusals here are made with authentication required and client
//! certificates required, the configuration the slot exists for; the TLS
//! tests elsewhere run with authentication off, where no slot is taken.
//!
//! The tests read a process-wide gauge, so they run one at a time.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, counters};
use engram_store::Store;
use engram_test_tls::{Authority, ClientAuth, Stream, pki};

static SERIAL: Mutex<()> = Mutex::new(());

/// Each test's server, stopped as its test ends.
#[path = "support/served.rs"]
mod served;

use served::{Served, serve_until_dropped};

/// One test at a time: they share `counters::PREAUTH_SLOTS_HELD`, and each
/// stops its server as it ends, so no earlier test's server holds a slot or
/// counts a refusal in the next one's window (ledger L-1730).
fn one_at_a_time() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

// ─── Test PKI ───────────────────────────────────────────────────────────────

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-preauth-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }
    fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, text).expect("write");
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The clients that meet a server presenting the binary's certificate, and
/// alice's password.
struct Pki {
    dir: Dir,
    /// Trusts the server and presents a certificate the server accepts.
    valid: Arc<rustls::ClientConfig>,
    /// Trusts the server and presents no certificate.
    anonymous: Arc<rustls::ClientConfig>,
    /// Trusts someone else's authority, so it refuses the server's
    /// certificate — with an alert, as a client does.
    distrustful: Arc<rustls::ClientConfig>,
}

impl Pki {
    fn new(tag: &str) -> Pki {
        let dir = Dir::new(tag);
        let alice = pki().client_identity("alice", Some("spiffe://engram.test/alice"), 7);
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("hash");
        dir.write("alice.phc", &format!("{phc}\n"));
        Pki {
            valid: pki().client_config_as(&alice),
            anonymous: pki().client_config(),
            distrustful: Authority::new("someone else's ca").client_config(),
            dir,
        }
    }
}

fn lit(p: &Path) -> String {
    // A TOML literal string: no escaping, so a Windows path survives.
    format!("'file:{}'", p.display())
}

/// A server that requires authentication and a client certificate, with
/// `limits` among its [auth] keys, stopped when it is dropped. Alice logs on
/// with a password and reads realm 1.
fn serve(pki: &Pki, limits: &str) -> Served {
    let d = &pki.dir.0;
    let text = format!(
        "[auth]\n{limits}\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = {}\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n\
         {}{}",
        lit(&d.join("alice.phc")),
        engram_test_tls::pki().tls_section(),
        engram_test_tls::pki().client_auth_lines(ClientAuth::Required),
    );
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    serve_until_dropped(|| (Store::new(), Realm(1), Namespace(1)), cfg)
}

// ─── Handshakes the server refuses ──────────────────────────────────────────

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// What reaches a TLS port that is not a client the server can admit.
#[derive(Debug, Clone, Copy)]
enum Refused {
    /// A Bolt driver that was never told the port is TLS.
    PlaintextProbe,
    /// A load balancer's HTTP health check.
    HealthCheck,
    /// A TLS client with no certificate, where one is required.
    MissingCertificate,
    /// A scanner's ClientHello that does not decode.
    GarbageClientHello,
    /// A client that refuses the server's certificate and says so.
    ClientAlert,
}

const REFUSED: [Refused; 5] = [
    Refused::PlaintextProbe,
    Refused::MissingCertificate,
    Refused::GarbageClientHello,
    Refused::ClientAlert,
    Refused::HealthCheck,
];

/// Read until the server closes the connection: `false` if it did not
/// within ten seconds.
fn closed_by_the_server(sock: &mut TcpStream) -> bool {
    let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
    let mut buf = [0u8; 16 * 1024];
    loop {
        match sock.read(&mut buf) {
            Ok(0) => return true,
            Ok(_) => {} // the server's flight, or its alert
            Err(e) => {
                return !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut);
            }
        }
    }
}

/// Make one handshake the server must refuse, and wait until the server has
/// closed it — so the refusal is over on the server's side too, bar the
/// reader thread's last instructions. A TLS client's refusals are made
/// through the harness; what is not TLS at all is written raw.
fn refuse(addr: SocketAddr, pki: &Pki, kind: Refused) {
    let probe: &[u8] = match kind {
        Refused::MissingCertificate => return not_answered_over_tls(addr, &pki.anonymous, kind),
        Refused::ClientAlert => return not_answered_over_tls(addr, &pki.distrustful, kind),
        Refused::PlaintextProbe => &DRIVER_HANDSHAKE,
        Refused::HealthCheck => b"GET /health HTTP/1.1\r\nHost: engram\r\n\r\n",
        // A handshake record holding a ClientHello whose body is four bytes
        // of nothing in particular.
        Refused::GarbageClientHello => &[
            0x16, 0x03, 0x01, 0x00, 0x08, 0x01, 0x00, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF,
        ],
    };
    let mut sock = TcpStream::connect(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    drop(sock.write_all(probe));
    assert!(closed_by_the_server(&mut sock), "{kind:?} was held open, not refused");
}

/// A TLS client as `cfg` makes it tries to negotiate Bolt, is not answered,
/// and is closed by the server.
fn not_answered_over_tls(addr: SocketAddr, cfg: &Arc<rustls::ClientConfig>, kind: Refused) {
    let closed = match engram_test_tls::handshake(addr, Arc::clone(cfg)) {
        // Refused in the handshake: by this client's own check of the
        // server's certificate, or by the server.
        Err(refusal) => refusal.closed_within(Duration::from_secs(10)),
        // Under TLS 1.3 a client's handshake completes before the server has
        // read its certificate: the refusal comes on the first read.
        Ok(mut tls) => {
            tls.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
            let answered = tls.write_all(&DRIVER_HANDSHAKE).is_ok() && {
                let mut v = [0u8; 4];
                tls.read_exact(&mut v).is_ok()
            };
            assert!(!answered, "{kind:?} was answered");
            tls.closed_within(Duration::from_secs(10))
        }
    };
    assert!(closed, "{kind:?} was held open, not refused");
}

// ─── A client the server admits ─────────────────────────────────────────────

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

fn read_tags(s: &mut impl Read, n: usize) -> std::io::Result<Vec<u8>> {
    let mut tags = Vec::new();
    let mut payload = Vec::new();
    while tags.len() < n {
        let mut h = [0u8; 2];
        s.read_exact(&mut h)?;
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() {
                tags.push(tag);
            }
            payload.clear();
            continue;
        }
        let mut chunk = vec![0u8; size];
        s.read_exact(&mut chunk)?;
        payload.extend_from_slice(&chunk);
    }
    Ok(tags)
}

/// A client with an accepted certificate negotiates, says HELLO, logs on as
/// alice and runs `RETURN 1`: the open session, or the step that failed.
fn logs_on(addr: SocketAddr, pki: &Pki) -> Result<Stream, String> {
    let mut s = engram_test_tls::stream_with(addr, Arc::clone(&pki.valid))
        .map_err(|e| format!("the TLS handshake: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    s.write_all(&DRIVER_HANDSHAKE).map_err(|e| format!("the handshake: {e}"))?;
    let mut v = [0u8; 4];
    s.read_exact(&mut v).map_err(|e| format!("the Bolt version: {e}"))?;
    s.write_all(&msg(0x01, vec![map(&[])])).map_err(|e| format!("HELLO: {e}"))?;
    let hello = read_tags(&mut s, 1).map_err(|e| format!("HELLO's reply: {e}"))?;
    let logon = msg(
        0x6A,
        vec![map(&[
            ("scheme", Value::Str("basic".into())),
            ("principal", Value::Str("alice".into())),
            ("credentials", Value::Str("pw".into())),
        ])],
    );
    s.write_all(&logon).map_err(|e| format!("LOGON: {e}"))?;
    let logged_on = read_tags(&mut s, 1).map_err(|e| format!("LOGON's reply: {e}"))?;
    if (hello.as_slice(), logged_on.as_slice()) != (&[0x70][..], &[0x70][..]) {
        return Err(format!("HELLO answered {hello:02X?} and LOGON {logged_on:02X?}"));
    }
    let mut run = msg(0x10, vec![Pack::Value(Value::Str("RETURN 1".into())), map(&[]), map(&[])]);
    run.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    s.write_all(&run).map_err(|e| format!("RUN: {e}"))?;
    match read_tags(&mut s, 3) {
        Ok(t) if t == [0x70, 0x71, 0x70] => Ok(s),
        other => Err(format!("RETURN 1 answered {other:02X?}")),
    }
}

/// `logs_on`, retried for a slot whose release the server finishes a moment
/// after the refused client has seen its connection close.
fn logs_on_within(addr: SocketAddr, pki: &Pki, within: Duration) -> Result<Stream, String> {
    let deadline = Instant::now() + within;
    loop {
        match logs_on(addr, pki) {
            Ok(s) => return Ok(s),
            Err(e) if Instant::now() >= deadline => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// The unauthenticated slots held, once every closed connection's reader has
/// finished: polled, since a reader learns of its close asynchronously.
fn slots_held_once_settled() -> u64 {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let held = counters::PREAUTH_SLOTS_HELD.load(Ordering::Relaxed);
        if held == 0 || Instant::now() >= deadline {
            return held;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

// ─── The tests ──────────────────────────────────────────────────────────────

#[test]
fn a_failed_tls_handshake_frees_its_unauthenticated_slot() {
    let _serial = one_at_a_time();
    let pki = Pki::new("nine");
    // The default share, stated, so a change to the default cannot quietly
    // make nine refusals too few to matter.
    let server = serve(&pki, "unauthenticated_per_source = 8");
    let addr = server.addr;
    let tls_refusals = counters::TLS_REFUSALS.load(Ordering::Relaxed);

    // Nine refusals from one address: one more than its share.
    for i in 0..9 {
        refuse(addr, &pki, REFUSED[i % REFUSED.len()]);
    }
    let alice = logs_on_within(addr, &pki, Duration::from_secs(5)).unwrap_or_else(|e| {
        panic!(
            "the address nine refused handshakes came from is locked out, {} unauthenticated \
             slots held: {e}",
            counters::PREAUTH_SLOTS_HELD.load(Ordering::Relaxed)
        )
    });
    assert!(
        counters::TLS_REFUSALS.load(Ordering::Relaxed) - tls_refusals >= 9,
        "every refusal reached the TLS handshake, the path under test"
    );
    drop(alice);
    assert_eq!(slots_held_once_settled(), 0, "an unauthenticated slot outlived its connection");
}

#[test]
fn seventy_refused_handshakes_leave_the_server_accepting() {
    let _serial = one_at_a_time();
    let pki = Pki::new("seventy");
    // One address may hold every slot, so seventy refusals from it cross the
    // total cap as nine addresses would; a test cannot choose its source
    // address without a socket library std does not have.
    let server = serve(&pki, "unauthenticated_connections = 64\nunauthenticated_per_source = 64");
    let addr = server.addr;
    for i in 0..70 {
        refuse(addr, &pki, REFUSED[i % REFUSED.len()]);
    }
    let alice = logs_on_within(addr, &pki, Duration::from_secs(5)).unwrap_or_else(|e| {
        panic!(
            "seventy refused handshakes locked out every new connection, {} unauthenticated \
             slots held: {e}",
            counters::PREAUTH_SLOTS_HELD.load(Ordering::Relaxed)
        )
    });
    drop(alice);
    assert_eq!(slots_held_once_settled(), 0, "an unauthenticated slot outlived its connection");
}

#[test]
fn an_authenticated_session_gives_its_slot_back_at_logon_not_at_close() {
    let _serial = one_at_a_time();
    let pki = Pki::new("logon");
    let server = serve(&pki, "unauthenticated_per_source = 1");
    let addr = server.addr;
    let held = counters::PREAUTH_SLOTS_HELD.load(Ordering::Relaxed);
    let first = logs_on(addr, &pki).expect("the first client logs on");
    // LOGON's SUCCESS is released only after the slot is: no poll.
    assert_eq!(
        counters::PREAUTH_SLOTS_HELD.load(Ordering::Relaxed),
        held,
        "a session that logged on still holds its unauthenticated slot"
    );
    // The address's share is one, and the first session is still open.
    let second = logs_on(addr, &pki).unwrap_or_else(|e| {
        panic!("a logged-on session kept its address's only unauthenticated slot: {e}")
    });
    drop((first, second));
}
