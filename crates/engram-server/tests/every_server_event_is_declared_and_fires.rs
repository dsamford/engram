#![allow(clippy::disallowed_methods)]
//! Every `sometimes!` event the server's own paths fire is declared by their
//! subsystem, `ServerSeam`, and every one it declares fires (ledger L-1774).
//! The server's own paths are outside the simulation's sweep — `engram-sim`
//! builds no server — so this test is their coverage floor, and it fails in
//! both directions: a `server.` event the source fires that the subsystem
//! does not declare, and a declared event that never fired.
//!
//! The server refuses on the threads it starts — its accept loop, its
//! connections' readers, its certificate reloader — and each runs under the
//! trace of the thread that started it (`engram_observe::carry`, taken by
//! `Control`'s spawn): every server here is booted inside this test's trace
//! and stopped, its threads joined, before the trace is read. Each refusal is
//! driven by what it refuses, over TLS sockets as a deployment's clients
//! connect, and each step asserts its outcome, so an event fired for the
//! wrong reason fails here too.
//!
//! One test in this file: it sets the process's log sink and reads a
//! process-wide counter.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_observe::{Subsystem, with_trace};
use engram_server::at_rest::{MARKER, prepare};
use engram_server::backup::{BackupError, backup_with, manifest_path, verify_backup_with};
use engram_server::config::{KeySettings, SecurityConfig};
use engram_server::control::Control;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_server::server_seam::ServerSeam;
use engram_server::{ServerConfig, counters};
use engram_store::Store;
use engram_test_tls::{Refused, Stream, pki};
use rcgen::{
    CertificateParams, CertificateRevocationListParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, KeyIdMethod,
    KeyPair, SanType, SerialNumber, date_time_ymd,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

#[test]
fn every_server_event_is_declared_and_fires() {
    let registration = ServerSeam::register();
    let declared: BTreeSet<&str> = registration.sometimes_events().iter().map(|e| e.0).collect();

    // Every event the source fires is declared, and nothing is declared
    // that the source no longer fires.
    let in_source = fired_in_source();
    let undeclared: Vec<&String> = in_source.iter().filter(|e| !declared.contains(e.as_str())).collect();
    assert!(
        undeclared.is_empty(),
        "the server fires `sometimes!` events its subsystem does not declare, which no coverage floor sees: {undeclared:?}"
    );
    let stale: Vec<&&str> = declared.iter().filter(|d| !in_source.contains(**d)).collect();
    assert!(stale.is_empty(), "the subsystem declares events no server source fires: {stale:?}");

    // Every declared event fires.
    let ((), trace) = with_trace(|| {
        a_connection_past_the_cap();
        an_unauthenticated_connection_past_its_cap_and_one_past_its_deadline();
        handshakes_and_chains_refused();
        a_resumed_session_whose_chain_no_longer_verifies();
        reloads_refused_and_deferred();
        a_sealed_directorys_backups_and_its_marker();
    });
    let coverage = engram_observe::coverage(registration.sometimes_events(), [&trace]);
    assert!(
        coverage.never_fired.is_empty(),
        "declared server events that never fired: {:?}. A state never reached is a claim never tested.",
        coverage.never_fired
    );
    let unseen: Vec<&String> = coverage.undeclared.iter().filter(|e| e.starts_with("server.")).collect();
    assert!(unseen.is_empty(), "server events fired and declared nowhere: {unseen:?}");
    let broken: Vec<&str> = trace.violations().iter().map(|e| e.name.as_str()).collect();
    assert!(broken.is_empty(), "invariants broken while serving: {broken:?}");
}

/// Every `sometimes!("server.…")` literal in this crate's source.
fn fired_in_source() -> BTreeSet<String> {
    let mut files = Vec::new();
    let mut dirs = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("the source directory").flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|x| x == "rs") {
                files.push(path);
            }
        }
    }
    let mut out = BTreeSet::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("a source file");
        for (at, needle) in text.match_indices("sometimes!(") {
            let rest = text[at + needle.len()..].trim_start();
            if let Some(name) = rest.strip_prefix('"').and_then(|r| r.split('"').next()) {
                if name.starts_with("server.") {
                    out.insert(name.to_string());
                }
            }
        }
    }
    assert!(!out.is_empty(), "the scan found no server event: it has stopped matching");
    out
}

// ─── The connections ────────────────────────────────────────────────────────

/// A server of one connection: a second is refused at the cap, by name.
fn a_connection_past_the_cap() {
    let (host, handle, addr) = served(
        &format!("[auth]\nmode = \"off\"\n\n{}", pki().tls_section()),
        |cfg| cfg.max_connections = 1,
    );
    let held = admitted_within(addr, Duration::from_secs(10)).expect("the one connection the cap admits");
    match admission(addr) {
        Admission::Refused(code) => {
            assert_eq!(code, "Neo.TransientError.General.ConnectionLimitExceeded", "a connection past the cap")
        }
        other => panic!("a connection past the cap was not refused by name: {other:?}"),
    }
    drop(held);
    stopped(host, handle);
}

/// One unauthenticated slot and a login deadline of two seconds: a second
/// connection that has not authenticated is refused at the slot's cap, by
/// name, and the first, never authenticating, is closed at its deadline.
fn an_unauthenticated_connection_past_its_cap_and_one_past_its_deadline() {
    let scratch = Scratch::new("unauthenticated");
    let verifier = scratch.verifier("alice");
    let (host, handle, addr) = served(
        &format!(
            "[auth]\nunauthenticated_connections = 1\nunauthenticated_per_source = 1\nlogin_deadline_secs = 2\n\
             [[auth.local]]\nsubject = \"alice\"\nverifier = \"{verifier}\"\nrealms = [1]\nroles = [\"reader\"]\n\
             [[auth.role]]\nname = \"reader\"\n\
             [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n{}",
            pki().tls_section()
        ),
        |_| {},
    );
    let before = counters::PREAUTH_REFUSED.load(Ordering::Relaxed);
    let mut quiet = admitted_within(addr, Duration::from_secs(10)).expect("the one unauthenticated slot");
    let started = Instant::now();
    match admission(addr) {
        Admission::Refused(code) => assert_eq!(
            code, "Neo.TransientError.General.ConnectionLimitExceeded",
            "a second unauthenticated connection"
        ),
        other => panic!("a second unauthenticated connection was not refused by name: {other:?}"),
    }
    assert!(
        counters::PREAUTH_REFUSED.load(Ordering::Relaxed) > before,
        "the refusal was not the unauthenticated slots' (a refusal at the cap instead?)"
    );
    // Never authenticating, the first is closed once its deadline passes.
    quiet.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    let mut byte = [0u8; 1];
    let ended = loop {
        match quiet.read(&mut byte) {
            Ok(0) | Err(_) => break started.elapsed(),
            Ok(_) => {}
        }
    };
    assert!(
        ended >= Duration::from_millis(1500) && ended < Duration::from_secs(30),
        "an unauthenticated connection ended {ended:?} after it was admitted, not at its two-second deadline"
    );
    stopped(host, handle);
    drop(scratch);
}

// ─── TLS: handshakes, chains, a resumed session, reloads ────────────────────

/// A client certificate required: a client that presents none is refused by
/// the handshake, and one whose certificate the handshake accepts and this
/// server cannot read — a serial number past RFC 5280's twenty bytes — is
/// refused after it.
fn handshakes_and_chains_refused() {
    let dir = Scratch::new("handshakes");
    pki().write_server_files(&dir.0);
    let ca = pki().issuer();
    let (host, handle, addr) = served(
        &tls_off_auth(&dir, &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.p("ca.pem")))),
        |_| {},
    );
    assert!(is_refused(addr, client_config(&ca.pem(), None)), "a client with no certificate was admitted");
    let (cert, key) = client_cert(ca, "spiffe://engram.test/long-serial", SerialNumber::from_slice(&[0x01; 22]));
    assert!(
        is_refused(addr, client_config(&ca.pem(), Some((&cert, &key)))),
        "a client certificate this server cannot read was admitted"
    );
    stopped(host, handle);
}

/// A session resumed from its ticket once the revocation list it was
/// admitted under has gone stale: rustls verifies nothing of a resumed
/// session's certificate, and the server refuses it as a resumption.
fn a_resumed_session_whose_chain_no_longer_verifies() {
    let dir = Scratch::new("resumed");
    pki().write_server_files(&dir.0);
    let ca = pki().issuer();
    let next_update = time::OffsetDateTime::now_utc() + time::Duration::seconds(12);
    let list = dir.write("soon.crl.pem", &crl_until(ca, next_update));
    let (host, handle, addr) = served(
        &tls_off_auth(
            &dir,
            &format!("client_auth = \"required\"\nclient_ca = {}\ncrls = [{}]\n", lit(&dir.p("ca.pem")), lit(&list)),
        ),
        |_| {},
    );
    let (cert, key) = client_cert(ca, "spiffe://engram.test/resumed", SerialNumber::from(111u64));
    // One client configuration, so one session store: the second connection
    // offers the ticket the first was given.
    let client = client_config(&ca.pem(), Some((&cert, &key)));
    let mut first = connect(addr, Arc::clone(&client));
    a_session_is_answered(&mut first);
    drop(first);
    assert!(
        std::time::SystemTime::now() < std::time::SystemTime::from(next_update),
        "the fixture: the boot and the first session took the revocation list's whole life"
    );
    let past = std::time::SystemTime::from(next_update) + Duration::from_millis(1500);
    while std::time::SystemTime::now() < past {
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut resumed = connect(addr, client);
    let answered = resumed.write_all(&DRIVER_HANDSHAKE).is_ok() && {
        let mut v = [0u8; 4];
        resumed.read_exact(&mut v).is_ok()
    };
    assert!(resumed.negotiated().resumed, "the fixture: the second connection did not resume its session");
    assert!(!answered, "a session resumed after its revocation list went stale was answered");
    drop(resumed);
    stopped(host, handle);
}

/// The certificate reloader over files it watches each second, recording
/// its reloads on a trail: a broken replacement is refused and the previous
/// certificate kept; a good one the trail does not take is deferred.
fn reloads_refused_and_deferred() {
    let lines = logged();
    let dir = Scratch::new("reloads");
    pki().write_server_files(&dir.0);
    let ca = pki().issuer();
    let sec = audited(&dir, "reload_interval_secs = 1\n");
    let trail = start_trail(&sec);
    let settings = sec.tls.clone().expect("tls");
    let shared: engram_server::tls::SharedTlsConfig = Arc::new(arc_swap::ArcSwap::from_pointee(
        engram_server::tls::server_config(&settings).expect("the certificate loads"),
    ));
    let ctl = Control::new();
    engram_server::tls::start_reloader(&ctl, settings, Arc::clone(&shared), Some(trail.clone()), None);

    let before = ctl.tls_reloads();
    dir.write("server.key", "not a key");
    let seen = ctl.wait_for_tls_reload(RELOAD_WAIT, |r| r.refused > before.refused);
    assert!(seen.refused > before.refused, "the broken replacement was never refused within {RELOAD_WAIT:?}");
    assert_eq!(seen.loaded, before.loaded, "a broken replacement was loaded");

    let deferred = || lines.0.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|l| l.contains("TLS reload DEFERRED")).count();
    let before = deferred();
    let paused = trail.pause();
    let (chain, key) = server_cert(ca, "server two");
    dir.write("server.pem", &chain);
    dir.write("server.key", &key);
    until(RELOAD_WAIT, "the reload deferred", || (deferred() > before).then_some(()));
    drop(paused);
    ctl.stop();
    let left = ctl.join(Duration::from_secs(10));
    assert!(left.is_empty(), "the reloader did not stop: {left:?}");
    trail.close();
}

// ─── A sealed directory: its backups and its marker ─────────────────────────

/// A directory sealed at rest and backed up with its keys: the backup's
/// manifest whose MAC was changed is refused under the keys, and one whose
/// MAC was removed is refused with or without them; the directory whose
/// at-rest marker was deleted is refused at its next boot.
fn a_sealed_directorys_backups_and_its_marker() {
    let scratch = Scratch::new("sealed");
    std::fs::create_dir_all(scratch.p("keys")).expect("dir");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n",
        lit_path(&scratch.p("keys/live.keystore")),
        lit_path(&scratch.p("keys/live.unlock")),
    ))
    .expect("parses");
    let keys: KeySettings = sec.keys.clone().expect("[keys]");
    let data = scratch.p("data");
    {
        let at_rest = prepare(&sec, &data).expect("the first boot encrypts").at_rest.expect("encrypted at rest");
        let store = Store::open_wal_with(&data.join("engram.wal"), Some(Arc::clone(&at_rest))).expect("open");
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        let stmt = parse_any("CREATE (:Item {secret: 'sealed'})").expect("parses");
        run_stmt(&g, &stmt, BTreeMap::new()).expect("written");
    }

    let backup = scratch.p("backup.wal");
    backup_with(&data, &backup, Some(&keys)).expect("a backup with its keys");
    let manifest = std::fs::read_to_string(manifest_path(&backup)).expect("the manifest");
    let mut m: serde_json::Value = serde_json::from_str(&manifest).expect("JSON");
    let mac = m["mac"].as_str().expect("a sealed backup carries a MAC").to_string();
    // One character of the MAC changed, the rest of the manifest as taken.
    let last = if mac.ends_with('a') { 'b' } else { 'a' };
    m["mac"] = serde_json::Value::String(format!("{}{last}", &mac[..mac.len() - 1]));
    std::fs::write(manifest_path(&backup), m.to_string()).expect("the manifest changed");
    match verify_backup_with(&backup, Some(&keys)) {
        Err(BackupError::ManifestMismatch(why)) => assert!(why.contains("MAC does not verify"), "{why}"),
        other => panic!("a backup whose manifest's MAC was changed verified under its keys: {other:?}"),
    }
    m.as_object_mut().expect("a map").remove("mac");
    std::fs::write(manifest_path(&backup), m.to_string()).expect("the MAC removed");
    match verify_backup_with(&backup, None) {
        Err(BackupError::ManifestMismatch(why)) => assert!(why.contains("no MAC"), "{why}"),
        other => panic!("a sealed backup whose MAC was removed verified: {other:?}"),
    }

    std::fs::remove_file(data.join(MARKER)).expect("the marker deleted");
    match prepare(&sec, &data) {
        Ok(_) => panic!("a sealed directory whose at-rest marker was deleted was served"),
        Err(e) => assert!(e.contains(MARKER) && e.contains("key table"), "{e}"),
    }
    drop(scratch);
}

// ─── Servers ────────────────────────────────────────────────────────────────

/// A server booted from `security`, `tune` applied to its configuration,
/// serving on a port of its own.
fn served(security: &str, tune: impl FnOnce(&mut ServerConfig)) -> (Host, ServerHandle, SocketAddr) {
    let sec = SecurityConfig::parse(security).expect("the test configuration parses");
    let mut cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(30)),
        ..ServerConfig::default()
    };
    tune(&mut cfg);
    let host =
        Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("the server boots");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    (host, handle, addr)
}

/// Stopped, every thread it started joined, so what they recorded is in the
/// trace.
fn stopped(host: Host, handle: ServerHandle) {
    handle.shutdown(Duration::from_secs(10));
    let report = host.shutdown(Duration::from_secs(10));
    assert!(report.still_running.is_empty(), "the server left threads running: {:?}", report.still_running);
}

/// `[auth]` off, and `[tls]` from `dir`'s server files with `extra`.
fn tls_off_auth(dir: &Scratch, extra: &str) -> String {
    format!(
        "[auth]\nmode = \"off\"\n\n[tls]\ncertificate = {}\nprivate_key = {}\n{extra}",
        lit(&dir.p("server.pem")),
        lit(&dir.p("server.key")),
    )
}

/// [`tls_off_auth`] with `extra`, and the keys and audit trail a reload is
/// recorded on.
fn audited(dir: &Scratch, extra: &str) -> SecurityConfig {
    for d in ["conf", "audit", "beacons"] {
        std::fs::create_dir_all(dir.p(d)).expect("dir");
    }
    SecurityConfig::parse(&format!(
        "{}\n[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n",
        tls_off_auth(dir, extra),
        lit_path(&dir.p("conf/keystore")),
        lit_path(&dir.p("conf/unlock")),
        lit_path(&dir.p("audit")),
        lit_path(&dir.p("beacons/b")),
    ))
    .expect("the test configuration parses")
}

/// `sec`'s trail, opened as a server's boot opens it.
fn start_trail(sec: &SecurityConfig) -> engram_server::audit::AuditHandle {
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the key ring");
    engram_server::audit::start(
        &sec.audit,
        &sec.audit_place().expect("the trail has a place"),
        ring,
        engram_server::audit::BootReport {
            source: "test".into(),
            digest: sec.digest(),
            weakened: Vec::new(),
        },
    )
    .expect("the trail opens")
}

/// How long a test waits on a reload: many times the reloader's one-second
/// interval, so a host loaded enough to leave it unscheduled still passes.
const RELOAD_WAIT: Duration = Duration::from_secs(60);

// ─── Clients ────────────────────────────────────────────────────────────────

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn empty() -> Pack {
    Pack::Value(Value::Map(BTreeMap::new()))
}

/// The next reply's tag and first field as a map; `None` once the
/// connection has ended.
fn try_reply(s: &mut Stream) -> Option<(u8, BTreeMap<String, Value>)> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        s.read_exact(&mut h).ok()?;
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
        s.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

/// What became of a connection.
#[derive(Debug)]
enum Admission {
    /// Handshaken, TLS's and then Bolt's, and its HELLO answered.
    In(Box<Stream>),
    /// Refused by name, its HELLO answered with this code.
    Refused(String),
    /// Ended without a word.
    Closed,
}

/// Connect as the test authority's client, handshake and HELLO.
fn admission(addr: SocketAddr) -> Admission {
    let mut s = match engram_test_tls::handshake(addr, pki().client_config()) {
        Ok(s) => s,
        Err(refusal) => match refusal.kind {
            Refused::Unreachable(e) => panic!("connect: {e}"),
            _ => return Admission::Closed,
        },
    };
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let mut v = [0u8; 4];
    if s.write_all(&DRIVER_HANDSHAKE).is_err() || s.read_exact(&mut v).is_err() {
        return Admission::Closed;
    }
    if s.write_all(&msg(0x01, vec![empty()])).is_err() {
        return Admission::Closed;
    }
    match try_reply(&mut s) {
        Some((0x70, _)) => Admission::In(Box::new(s)),
        Some((0x7F, m)) => match m.get("code") {
            Some(Value::Str(code)) => Admission::Refused(code.clone()),
            _ => Admission::Closed,
        },
        _ => Admission::Closed,
    }
}

/// [`admission`], tried until it is admitted, for a server still starting
/// to serve.
fn admitted_within(addr: SocketAddr, within: Duration) -> Option<Stream> {
    let deadline = Instant::now() + within;
    loop {
        if let Admission::In(s) = admission(addr) {
            return Some(*s);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn client_config(ca_pem: &str, identity: Option<(&str, &str)>) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(c.expect("ca pem")).expect("root");
    }
    let b = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .expect("versions")
        .with_root_certificates(roots);
    Arc::new(match identity {
        None => b.with_no_client_auth(),
        Some((cert, key)) => b
            .with_client_auth_cert(
                CertificateDer::pem_slice_iter(cert.as_bytes()).collect::<Result<Vec<_>, _>>().expect("chain"),
                PrivateKeyDer::from_pem_slice(key.as_bytes()).expect("key"),
            )
            .expect("client auth"),
    })
}

/// A TLS session with the server at `addr`, its certificate verified for
/// `localhost`, the handshake complete.
fn connect(addr: SocketAddr, cfg: Arc<rustls::ClientConfig>) -> Stream {
    let s = engram_test_tls::stream_with((addr, "localhost"), cfg).expect("the TLS handshake");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    s
}

/// Negotiate, HELLO, LOGON, RETURN 1. Panics unless every step succeeds.
fn a_session_is_answered(s: &mut Stream) {
    s.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version in");
    s.write_all(&msg(0x01, vec![empty()])).expect("hello");
    assert_eq!(try_reply(s).map(|r| r.0), Some(0x70), "HELLO succeeded");
    s.write_all(&msg(0x6A, vec![empty()])).expect("logon");
    assert_eq!(try_reply(s).map(|r| r.0), Some(0x70), "LOGON succeeded");
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    let mut run = msg(0x10, vec![Pack::Value(Value::Str("RETURN 1 AS one".into())), empty(), empty()]);
    run.extend(msg(0x3F, vec![Pack::Value(Value::Map(pull))]));
    s.write_all(&run).expect("run");
    let tags: Vec<u8> = (0..3).filter_map(|_| try_reply(s).map(|r| r.0)).collect();
    assert_eq!(tags, vec![0x70, 0x71, 0x70], "RUN, RECORD, SUCCESS");
}

/// A connection as `cfg` makes one is refused: the handshake, or the first
/// read after it, fails — no Bolt version ever arrives.
fn is_refused(addr: SocketAddr, cfg: Arc<rustls::ClientConfig>) -> bool {
    let mut s = match engram_test_tls::handshake((addr, "localhost"), cfg) {
        Err(refusal) => {
            assert!(!matches!(refusal.kind, Refused::Unreachable(_)), "connect: {refusal}");
            return true;
        }
        Ok(s) => s,
    };
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    if s.write_all(&DRIVER_HANDSHAKE).is_err() {
        return true;
    }
    let mut v = [0u8; 4];
    s.read_exact(&mut v).is_err()
}

// ─── Certificates ───────────────────────────────────────────────────────────

type Ca = CertifiedIssuer<'static, KeyPair>;

/// A server certificate for localhost: `(chain pem, key pem)`.
fn server_cert(ca: &Ca, cn: &str) -> (String, String) {
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::new(vec!["localhost".to_string()]).expect("params");
    p.subject_alt_names.push(SanType::IpAddress("127.0.0.1".parse().expect("ip")));
    p.distinguished_name.push(DnType::CommonName, cn);
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = p.signed_by(&key, ca).expect("sign");
    (cert.pem(), key.serialize_pem())
}

/// A client certificate carrying a SPIFFE ID, with `serial`: `(pem, key pem)`.
fn client_cert(ca: &Ca, spiffe: &str, serial: SerialNumber) -> (String, String) {
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
    p.subject_alt_names = vec![SanType::URI(spiffe.try_into().expect("ia5"))];
    p.distinguished_name.push(DnType::CommonName, "worker");
    p.serial_number = Some(serial);
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = p.signed_by(&key, ca).expect("sign");
    (cert.pem(), key.serialize_pem())
}

/// A revocation list from `ca` naming nothing, good until `next_update`.
fn crl_until(ca: &Ca, next_update: time::OffsetDateTime) -> String {
    CertificateRevocationListParams {
        this_update: date_time_ymd(2025, 1, 1),
        next_update,
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(ca)
    .expect("crl")
    .pem()
    .expect("pem")
}

// ─── Files, logs and waits ──────────────────────────────────────────────────

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory of this test's, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let d = std::env::temp_dir().join(format!(
            "engram-server-events-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Scratch(d)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, text).expect("write");
        p
    }
    /// A password verifier for `name`'s password `pw`, as `[[auth.local]]`
    /// names it.
    fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
        let p = self.write(&format!("{name}.phc"), &phc);
        format!("file:{}", p.display()).replace('\\', "/")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A TOML literal string naming a file the server reads, as `file:` names it.
fn lit(p: &Path) -> String {
    format!("'file:{}'", p.display())
}

/// A TOML literal string naming a path.
fn lit_path(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// Every line the server logs, from the first call; each still reaches
/// stderr.
fn logged() -> &'static Arc<Lines> {
    static LINES: std::sync::OnceLock<Arc<Lines>> = std::sync::OnceLock::new();
    LINES.get_or_init(|| {
        let lines = Arc::new(Lines(Mutex::new(Vec::new())));
        engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
        lines
    })
}

struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        eprintln!("{line}");
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// What `f` finds, once it finds it within `wait`.
fn until<T>(wait: Duration, what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + wait;
    loop {
        if let Some(found) = f() {
            return found;
        }
        assert!(Instant::now() < deadline, "{what}: not within {wait:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}
