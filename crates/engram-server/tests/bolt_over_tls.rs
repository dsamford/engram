#![allow(clippy::disallowed_methods)]
//! Bolt over TLS and mutual TLS, end to end against a real listener
//! (security milestone §4.1). Certificates are minted per run; no key is ever
//! checked in.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_server::{ServerConfig, counters, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Refused, pki};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CertifiedIssuer,
    DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose,
    RevocationReason, RevokedCertParams, SanType, SerialNumber, date_time_ymd,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

// ─── Test PKI ───────────────────────────────────────────────────────────────

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-tls-{tag}-{}-{}",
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

type Ca = CertifiedIssuer<'static, KeyPair>;

fn ca(name: &str) -> Ca {
    let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    p.distinguished_name.push(DnType::CommonName, name);
    CertifiedIssuer::self_signed(p, KeyPair::generate().expect("key")).expect("ca")
}

/// An intermediate authority named `name`, issued by `parent`.
fn intermediate(parent: &Ca, name: &str) -> Ca {
    let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    p.distinguished_name.push(DnType::CommonName, name);
    CertifiedIssuer::signed_by(p, KeyPair::generate().expect("key"), parent).expect("intermediate")
}

/// A server certificate for localhost: `(chain pem, key pem)`.
fn server_cert(ca: &Ca, cn: &str) -> (String, String) {
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::new(vec!["localhost".to_string()]).expect("params");
    p.subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().expect("ip")));
    p.distinguished_name.push(DnType::CommonName, cn);
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = p.signed_by(&key, ca).expect("sign");
    (cert.pem(), key.serialize_pem())
}

/// A client certificate carrying a SPIFFE ID: `(pem, key pem, der)`.
fn client_cert(ca: &Ca, spiffe: &str, serial: u64) -> (String, String, CertificateDer<'static>) {
    client_cert_named(ca, spiffe, "worker", serial)
}

/// [`client_cert`], its subject's common name `cn`.
fn client_cert_named(ca: &Ca, spiffe: &str, cn: &str, serial: u64) -> (String, String, CertificateDer<'static>) {
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
    p.subject_alt_names = vec![SanType::URI(spiffe.try_into().expect("ia5"))];
    p.distinguished_name.push(DnType::CommonName, cn);
    p.serial_number = Some(SerialNumber::from(serial));
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = p.signed_by(&key, ca).expect("sign");
    (cert.pem(), key.serialize_pem(), cert.der().clone())
}

fn crl(ca: &Ca, revoked: &[u64]) -> String {
    CertificateRevocationListParams {
        this_update: date_time_ymd(2025, 1, 1),
        next_update: date_time_ymd(2099, 1, 1),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|s| RevokedCertParams {
                serial_number: SerialNumber::from(*s),
                revocation_time: date_time_ymd(2025, 1, 1),
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(ca)
    .expect("crl")
    .pem()
    .expect("pem")
}

fn lit(p: &Path) -> String {
    // A TOML literal string: no escaping, so a Windows path survives.
    format!("'file:{}'", p.display())
}

/// A server with TLS from `dir`'s `server.pem`/`server.key`, plus `extra`
/// lines under [tls].
fn serve(dir: &Dir, extra: &str) -> SocketAddr {
    let text = format!(
        "[auth]\nmode = \"off\"\n\n[tls]\ncertificate = {}\nprivate_key = {}\n{extra}",
        lit(&dir.0.join("server.pem")),
        lit(&dir.0.join("server.key")),
    );
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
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

/// A test's directory, holding its own copy of the binary's server
/// certificate, key and authority (`server.pem`, `server.key`, `ca.pem`), so
/// a test that replaces them under its server replaces its copy; and the
/// authority, for what the test mints of its own.
fn setup(tag: &str) -> (Dir, &'static Ca) {
    let dir = Dir::new(tag);
    pki().write_server_files(&dir.0);
    (dir, pki().issuer())
}

// ─── A Bolt client over TLS ─────────────────────────────────────────────────

fn client_config(
    ca_pem: &str,
    identity: Option<(&str, &str)>,
    tls12_only: bool,
) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(c.expect("ca pem")).expect("root");
    }
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    let b = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("versions")
        .with_root_certificates(roots);
    Arc::new(match identity {
        None => b.with_no_client_auth(),
        Some((cert, key)) => b
            .with_client_auth_cert(
                CertificateDer::pem_slice_iter(cert.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .expect("chain"),
                PrivateKeyDer::from_pem_slice(key.as_bytes()).expect("key"),
            )
            .expect("client auth"),
    })
}

type Tls = engram_test_tls::Stream;

/// A TLS session with the server at `addr` as `cfg` makes one, its
/// certificate verified for `localhost`, the handshake complete.
fn connect(addr: SocketAddr, cfg: Arc<rustls::ClientConfig>) -> Tls {
    let s = engram_test_tls::stream_with((addr, "localhost"), cfg).expect("the TLS handshake");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    s
}

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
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

fn empty() -> Pack {
    Pack::Value(Value::Map(BTreeMap::new()))
}

fn read_tags(s: &mut impl Read, n: usize) -> Vec<u8> {
    let mut tags = Vec::new();
    let mut payload = Vec::new();
    while tags.len() < n {
        let mut h = [0u8; 2];
        s.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() {
                tags.push(tag);
            }
            payload.clear();
            continue;
        }
        let mut chunk = vec![0u8; size];
        s.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
    tags
}

/// Negotiate, HELLO, LOGON, RETURN 1 — the whole session a driver opens.
/// Panics unless every step succeeds.
fn a_session_is_answered(s: &mut Tls) {
    s.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version in");
    assert_eq!(v, [0, 0, 4, 5], "negotiated Bolt 5.4 over TLS");
    s.write_all(&msg(0x01, vec![empty()])).expect("hello");
    assert_eq!(read_tags(s, 1), vec![0x70], "HELLO succeeded");
    s.write_all(&msg(0x6A, vec![empty()])).expect("logon");
    assert_eq!(read_tags(s, 1), vec![0x70], "LOGON succeeded");
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    let mut run = msg(
        0x10,
        vec![Pack::Value(Value::Str("RETURN 1 AS one".into())), empty(), empty()],
    );
    run.extend(msg(0x3F, vec![Pack::Value(Value::Map(pull))]));
    s.write_all(&run).expect("run");
    assert_eq!(read_tags(s, 3), vec![0x70, 0x71, 0x70], "RUN, RECORD, SUCCESS");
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

// ─── The tests ──────────────────────────────────────────────────────────────

#[test]
fn a_driver_completes_bolt_over_tls_and_is_answered() {
    let (dir, ca) = setup("basic");
    let addr = serve(&dir, "");
    let mut s = connect(addr, client_config(&ca.pem(), None, false));
    a_session_is_answered(&mut s);
    assert_eq!(s.negotiated().version, rustls::ProtocolVersion::TLSv1_3, "TLS 1.3 is preferred");
}

#[test]
fn a_verified_client_certificate_reaches_the_session_with_its_spiffe_id() {
    let (dir, ca) = setup("mtls");
    let addr = serve(
        &dir,
        &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    let (cert, key, der) = client_cert(ca, "spiffe://engram.test/ns/prod/sa/worker", 7);
    let before = counters::TLS_PEERS_BOUND.load(Ordering::Relaxed);
    let mut s = connect(addr, client_config(&ca.pem(), Some((&cert, &key)), false));
    a_session_is_answered(&mut s);
    assert!(
        counters::TLS_PEERS_BOUND.load(Ordering::Relaxed) > before,
        "the verified certificate was bound to its session"
    );
    // What the session holds, read the way the server reads it.
    let peer = engram_server::tls::peer_cert(&der).expect("parses");
    assert_eq!(peer.spiffe_id(), Some("spiffe://engram.test/ns/prod/sa/worker"));
    assert!(peer.subject_dn.contains("CN=worker"), "{}", peer.subject_dn);
    assert_ne!(peer.spki_sha256, [0u8; 32]);
}

#[test]
fn a_client_without_a_certificate_is_refused_when_one_is_required_and_admitted_when_optional() {
    let (dir, ca) = setup("nocert");
    let ca_line = format!("client_ca = {}\n", lit(&dir.0.join("ca.pem")));
    let required = serve(&dir, &format!("client_auth = \"required\"\n{ca_line}"));
    let refusals = counters::TLS_REFUSALS.load(Ordering::Relaxed);
    assert!(is_refused(required, client_config(&ca.pem(), None, false)));
    assert!(counters::TLS_REFUSALS.load(Ordering::Relaxed) > refusals, "counted");

    let optional = serve(&dir, &format!("client_auth = \"optional\"\n{ca_line}"));
    let mut s = connect(optional, client_config(&ca.pem(), None, false));
    a_session_is_answered(&mut s);
}

/// A refused handshake is counted before its client is told: whoever the
/// alert reaches, the client or anyone it tells, finds the refusal in
/// `TLS_REFUSALS` already. The connection's reader counted it only once it
/// had written the alert, so a client that read the alert and then the
/// counter could find it not counted yet, on a host busy enough to hold the
/// reader between the two (ledger L-1541). Each refusal here is read the
/// moment its client sees it, a hundred times over, so a count that trails
/// the alert is caught as soon as a host is busy enough to let it.
#[test]
fn a_refused_handshake_is_counted_before_its_client_is_told() {
    let (dir, ca) = setup("counted-first");
    let required = serve(
        &dir,
        &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    let no_certificate = client_config(&ca.pem(), None, false);
    for i in 0..100 {
        let before = counters::TLS_REFUSALS.load(Ordering::Relaxed);
        assert!(is_refused(required, Arc::clone(&no_certificate)), "refusal {i}: a client without a certificate was admitted");
        let after = counters::TLS_REFUSALS.load(Ordering::Relaxed);
        assert!(after > before, "refusal {i}: its client was told before the server counted it ({before} then {after})");
    }
}

#[test]
fn a_client_certificate_from_another_authority_is_refused() {
    let (dir, ca) = setup("foreign");
    let addr = serve(
        &dir,
        &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    let other = self::ca("someone else's ca");
    let (cert, key, _) = client_cert(&other, "spiffe://elsewhere/worker", 9);
    assert!(is_refused(
        addr,
        client_config(&ca.pem(), Some((&cert, &key)), false)
    ));
}

#[test]
fn a_revoked_client_certificate_is_refused_and_its_unrevoked_sibling_is_not() {
    let (dir, ca) = setup("crl");
    let crl_path = dir.write("revoked.pem", &crl(ca, &[66]));
    let addr = serve(
        &dir,
        &format!(
            "client_auth = \"required\"\nclient_ca = {}\ncrls = [{}]\n",
            lit(&dir.0.join("ca.pem")),
            lit(&crl_path)
        ),
    );
    let (revoked, rkey, _) = client_cert(ca, "spiffe://engram.test/revoked", 66);
    assert!(is_refused(
        addr,
        client_config(&ca.pem(), Some((&revoked, &rkey)), false)
    ));
    let (good, gkey, _) = client_cert(ca, "spiffe://engram.test/good", 67);
    let mut s = connect(addr, client_config(&ca.pem(), Some((&good, &gkey)), false));
    a_session_is_answered(&mut s);
}

#[test]
fn a_tls_1_2_client_is_accepted_by_default_and_refused_when_the_floor_is_1_3() {
    let (dir, ca) = setup("versions");
    let default = serve(&dir, "");
    let mut s = connect(default, client_config(&ca.pem(), None, true));
    a_session_is_answered(&mut s);
    assert_eq!(s.negotiated().version, rustls::ProtocolVersion::TLSv1_2);

    let floor = serve(&dir, "min_version = \"1.3\"\n");
    assert!(is_refused(floor, client_config(&ca.pem(), None, true)));
}

#[test]
fn a_plaintext_bolt_client_on_a_tls_port_is_refused() {
    let (dir, _ca) = setup("plain");
    let addr = serve(&dir, "");
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    s.write_all(&DRIVER_HANDSHAKE).expect("write");
    let mut v = [0u8; 4];
    let answered = matches!(s.read_exact(&mut v), Ok(()) if v == [0, 0, 4, 5]);
    assert!(!answered, "a plaintext client was negotiated with on a TLS port");
}

/// A certificate renewal lands without a restart: new handshakes are served
/// the replacement; a replacement that does not load is refused and the
/// previous certificate keeps serving.
///
/// Both steps wait for this database's own count of what its reloader did
/// ([`engram_server::control::Control::wait_for_tls_reload`]), never for a
/// handshake to change, and give it [`RELOAD_WAIT`]. The process-wide
/// counters would not do: the reloaders of this file's other servers move
/// them in the same seconds, for a list they replaced or a directory their
/// test removed, so a wait on them could end before this server had read
/// its own replacement.
#[test]
fn a_replaced_certificate_is_served_to_new_handshakes_without_a_restart() {
    let (dir, ca) = setup("reload");
    let (host, handle, addr) = serve_watched(&dir, "reload_interval_secs = 1\n");
    let served = |addr| {
        let mut s = connect(addr, client_config(&ca.pem(), None, false));
        a_session_is_answered(&mut s);
        s.negotiated().server_chain[0].clone()
    };
    let first = served(addr);
    let ctl = host.control();

    // A broken replacement: refused, and the first certificate still serves.
    let before = ctl.tls_reloads();
    dir.write("server.key", "not a key");
    let seen = ctl.wait_for_tls_reload(RELOAD_WAIT, |r| r.refused > before.refused);
    assert!(seen.refused > before.refused, "the broken replacement was never read within {RELOAD_WAIT:?}");
    assert_eq!(seen.loaded, before.loaded, "a broken replacement was loaded");
    assert_eq!(served(addr), first, "a broken renewal must not take the listener down");

    // A good replacement: served to the next handshake. The reloader counts
    // a reload only once the new configuration is in place, so the next
    // handshake is answered with it. Its two files may be read a moment
    // apart, the first refused with the second still the broken one.
    let before = ctl.tls_reloads();
    let (chain, key) = server_cert(ca, "server two");
    dir.write("server.pem", &chain);
    dir.write("server.key", &key);
    let seen = ctl.wait_for_tls_reload(RELOAD_WAIT, |r| r.loaded > before.loaded);
    assert!(seen.loaded > before.loaded, "the renewal was never loaded within {RELOAD_WAIT:?}");
    assert_ne!(served(addr), first, "the renewal was loaded but not served to the next handshake");
    handle.shutdown(Duration::from_secs(10));
    host.shutdown(Duration::from_secs(10));
}

/// How long a test waits on a reload: for the certificate reloader to read a
/// replaced file, many times its one-second interval in these tests, so a
/// host loaded enough to leave the reloader unscheduled for seconds still
/// passes; and for a reload to reach the trail, whose check, record's sync
/// and export each lag by seconds under a full suite's load.
const RELOAD_WAIT: Duration = Duration::from_secs(60);

/// [`serve`], booted through a [`Host`] so the test can ask this database
/// what its certificate reloader did, and stop it, reloader and all, before
/// its directory goes.
fn serve_watched(dir: &Dir, extra: &str) -> (Host, ServerHandle, SocketAddr) {
    let text = format!(
        "[auth]\nmode = \"off\"\n\n[tls]\ncertificate = {}\nprivate_key = {}\n{extra}",
        lit(&dir.0.join("server.pem")),
        lit(&dir.0.join("server.key")),
    );
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default())
        .expect("the server boots");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    (host, handle, addr)
}

/// A refused handshake is on the audit record before the connection is gone,
/// and its record says why: a client that presented no certificate where
/// one is required.
#[test]
fn a_refused_tls_handshake_is_audited() {
    let (dir, ca) = setup("audited");
    for d in ["conf", "audit", "beacons"] {
        std::fs::create_dir_all(dir.0.join(d)).expect("dir");
    }
    let jsonl = dir.0.join("audit.jsonl");
    let addr = serve(
        &dir,
        &format!(
            "client_auth = \"required\"\nclient_ca = {}\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n\
             [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n",
            lit(&dir.0.join("ca.pem")),
            lit_path(&dir.0.join("conf/keystore")),
            lit_path(&dir.0.join("conf/unlock")),
            lit_path(&dir.0.join("audit")),
            lit_path(&dir.0.join("beacons/b")),
            lit_path(&jsonl),
        ),
    );
    assert!(is_refused(addr, client_config(&ca.pem(), None, false)));
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let text = std::fs::read_to_string(&jsonl).unwrap_or_default();
        if let Some(line) = text.lines().find(|l| l.contains("\"event\":\"tls_refused\"")) {
            assert_eq!(
                field_of(line, "cause"),
                Some("the handshake was refused: the client presented no certificate"),
                "the refused handshake's record does not say why: {line}"
            );
            break;
        }
        assert!(std::time::Instant::now() < deadline, "not audited: {text}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A handshake refused while the server is at its connection cap is on the
/// audit record with its cause, as one refused below the cap is. A connection
/// past the cap is negotiated to be told it is refused, and a client
/// certificate that does not verify refuses that handshake: the refusal was
/// neither recorded nor counted.
#[test]
fn a_handshake_refused_at_the_connection_cap_is_audited_with_its_cause() {
    let (dir, ca) = setup("cap-audited");
    let (extra, jsonl) = audited(
        &dir,
        &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    let text = format!(
        "[auth]\nmode = \"off\"\n\n[tls]\ncertificate = {}\nprivate_key = {}\n{extra}",
        lit(&dir.0.join("server.pem")),
        lit(&dir.0.join("server.key")),
    );
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(30)),
        max_connections: 1,
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    // The one connection the server holds, negotiated.
    let (cert, key, _) = client_cert(ca, "spiffe://engram.test/held", 41);
    let admitted = client_config(&ca.pem(), Some((&cert, &key)), false);
    let mut held = connect(addr, Arc::clone(&admitted));
    held.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    let mut v = [0u8; 4];
    held.read_exact(&mut v).expect("the held connection is negotiated");
    // The control: the server is at its cap, and refuses a client it would
    // admit by name.
    let mut over = connect(addr, admitted);
    over.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    over.read_exact(&mut v).expect("the connection past the cap is negotiated");
    over.write_all(&msg(0x01, vec![empty()])).expect("hello");
    let (tag, code, _) = next_message(&mut over);
    assert_eq!(
        (tag, code.as_str()),
        (0x7F, "Neo.TransientError.General.ConnectionLimitExceeded"),
        "the server was not at its cap"
    );
    // Past the cap, a client that presents no certificate where one is
    // required: refused at its handshake, and recorded with why.
    assert!(is_refused(addr, client_config(&ca.pem(), None, false)));
    let line = until(Duration::from_secs(10), "the refused handshake's record", || {
        std::fs::read_to_string(&jsonl)
            .ok()?
            .lines()
            .find(|l| l.contains("\"event\":\"tls_refused\""))
            .map(str::to_string)
    });
    assert_eq!(
        field_of(&line, "cause"),
        Some("the handshake was refused: the client presented no certificate"),
        "the refused handshake's record does not say why: {line}"
    );
    drop(held);
}

/// A connection past the connection cap whose client chain admits none —
/// here a certificate the server cannot read — is refused for its chain, as
/// a connection below the cap is, and the refusal is on the audit record
/// with its cause. The connections past the cap are negotiated to be told
/// they are refused, and that negotiation did not admit the chain as a
/// served connection's reader does after its handshake: the client was told
/// by name that the server was full, and nothing recorded that its chain
/// admitted none.
#[test]
fn a_chain_refused_after_its_handshake_at_the_connection_cap_is_audited_with_its_cause() {
    let (dir, ca) = setup("cap-unreadable-audited");
    let (extra, jsonl) = audited(
        &dir,
        &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    let text = format!(
        "[auth]\nmode = \"off\"\n\n[tls]\ncertificate = {}\nprivate_key = {}\n{extra}",
        lit(&dir.0.join("server.pem")),
        lit(&dir.0.join("server.key")),
    );
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(30)),
        max_connections: 1,
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    // The one connection the server holds, negotiated.
    let (cert, key, _) = client_cert(ca, "spiffe://engram.test/held", 41);
    let admitted = client_config(&ca.pem(), Some((&cert, &key)), false);
    let mut held = connect(addr, Arc::clone(&admitted));
    held.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    let mut v = [0u8; 4];
    held.read_exact(&mut v).expect("the held connection is negotiated");
    // The control: the server is at its cap, and refuses a client it would
    // admit by name.
    let mut over = connect(addr, admitted);
    over.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    over.read_exact(&mut v).expect("the connection past the cap is negotiated");
    over.write_all(&msg(0x01, vec![empty()])).expect("hello");
    let (tag, code, _) = next_message(&mut over);
    assert_eq!(
        (tag, code.as_str()),
        (0x7F, "Neo.TransientError.General.ConnectionLimitExceeded"),
        "the server was not at its cap"
    );
    // Past the cap, a client whose certificate the server cannot read: its
    // handshake completes, and its connection is refused after it.
    let ends = date_time_ymd(2090, 1, 1);
    let (cert, key, _) = client_cert_numbered(ca, "spiffe://engram.test/long-serial", serial_of(22), ends);
    assert!(
        is_refused(addr, client_config(&ca.pem(), Some((&cert, &key)), false)),
        "past the cap, a connection whose chain admits none was negotiated, to be told the server is full"
    );
    let line = until(Duration::from_secs(10), "the refusal's record", || {
        std::fs::read_to_string(&jsonl)
            .ok()?
            .lines()
            .find(|l| l.contains("\"event\":\"tls_refused\""))
            .map(str::to_string)
    });
    assert_eq!(
        field_of(&line, "cause"),
        Some("after its handshake: a certificate on its chain cannot be read by this server"),
        "the refusal's record does not say why: {line}"
    );
    drop(held);
}

/// A TLS refusal past the connection cap is counted before its client is
/// told, as a served connection's is: a handshake refused, and a connection
/// whose client chain admits none refused once its handshake is done. The
/// connections past the cap are negotiated by the thread that refuses them,
/// which counted a refusal only once it had written the alert, or the close
/// that follows an admission refused, so a client that read either and then
/// `TLS_REFUSALS` could find it not counted yet (ledger L-1728, L-1541's
/// race on that path). Each refusal is read the moment its client sees it.
#[test]
fn a_tls_refusal_at_the_connection_cap_is_counted_before_its_client_is_told() {
    let (dir, ca) = setup("cap-counted-first");
    let text = format!(
        "[auth]\nmode = \"off\"\nunauthenticated_connections = 512\nunauthenticated_per_source = 512\n\n\
         [tls]\ncertificate = {}\nprivate_key = {}\nclient_auth = \"required\"\nclient_ca = {}\n",
        lit(&dir.0.join("server.pem")),
        lit(&dir.0.join("server.key")),
        lit(&dir.0.join("ca.pem")),
    );
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        // The held connection stays for the whole test, however slow the host.
        read_timeout: None,
        max_connections: 1,
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    // The one connection the server holds, negotiated.
    let (cert, key, _) = client_cert(ca, "spiffe://engram.test/held", 41);
    let admitted = client_config(&ca.pem(), Some((&cert, &key)), false);
    let mut held = connect(addr, Arc::clone(&admitted));
    held.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    let mut v = [0u8; 4];
    held.read_exact(&mut v).expect("the held connection is negotiated");
    // The server is at its cap while the refusals are made, before and after.
    let at_the_cap = |when: &str| {
        let mut over = connect(addr, Arc::clone(&admitted));
        over.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
        let mut v = [0u8; 4];
        over.read_exact(&mut v).expect("the connection past the cap is negotiated");
        over.write_all(&msg(0x01, vec![empty()])).expect("hello");
        let (tag, code, _) = next_message(&mut over);
        assert_eq!(
            (tag, code.as_str()),
            (0x7F, "Neo.TransientError.General.ConnectionLimitExceeded"),
            "{when}, the server was not at its cap"
        );
    };
    at_the_cap("before the refusals");
    let no_certificate = client_config(&ca.pem(), None, false);
    let (cert, key, _) = client_cert_numbered(
        ca,
        "spiffe://engram.test/long-serial",
        serial_of(22),
        date_time_ymd(2090, 1, 1),
    );
    let unreadable = client_config(&ca.pem(), Some((&cert, &key)), false);
    for (what, client) in [("a handshake refused", &no_certificate), ("a chain refused after its handshake", &unreadable)] {
        for i in 0..100 {
            let before = counters::TLS_REFUSALS.load(Ordering::Relaxed);
            assert!(is_refused(addr, Arc::clone(client)), "{what} {i}: admitted past the cap");
            let after = counters::TLS_REFUSALS.load(Ordering::Relaxed);
            assert!(
                after > before,
                "{what} {i} past the cap: its client was told before the server counted it ({before} then {after})"
            );
        }
    }
    at_the_cap("after the refusals");
    drop(held);
}

/// A connection refused after its handshake, for a client chain that admits
/// none — here a certificate the server cannot read — is on the audit
/// record with its cause, as the log line names it: the record said only
/// that a connection was refused.
#[test]
fn a_chain_refused_after_its_handshake_is_audited_with_its_cause() {
    let (dir, ca) = setup("unreadable-audited");
    let (text, jsonl) = audited(
        &dir,
        &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    let addr = serve(&dir, &text);
    let ends = date_time_ymd(2090, 1, 1);
    let (cert, key, _) = client_cert_numbered(ca, "spiffe://engram.test/long-serial", serial_of(22), ends);
    assert!(
        is_refused(addr, client_config(&ca.pem(), Some((&cert, &key)), false)),
        "the fixture: a client certificate the server cannot read was admitted"
    );
    let line = until(Duration::from_secs(10), "the refusal's record", || {
        std::fs::read_to_string(&jsonl)
            .ok()?
            .lines()
            .find(|l| l.contains("\"event\":\"tls_refused\""))
            .map(str::to_string)
    });
    assert_eq!(
        field_of(&line, "cause"),
        Some("after its handshake: a certificate on its chain cannot be read by this server"),
        "the refusal's record does not say why: {line}"
    );
}

/// A statement a session that does not authenticate is refused for its
/// connection's client certificate — one a reloaded revocation list names —
/// is on the audit trail the server keeps, as an authenticating session's
/// refusal is: a failed login of the session's, naming why, on its
/// connection. With no session security there was no sink to record it on.
#[test]
fn a_statement_refused_for_its_certificate_where_sessions_do_not_authenticate_is_audited() {
    let (dir, ca) = setup("unauthenticated-audited");
    let list = dir.write("reloaded.crl.pem", &crl(ca, &[]));
    let (tls, jsonl) = audited(
        &dir,
        &format!(
            "client_auth = \"required\"\nclient_ca = {}\ncrls = [{}]\nreload_interval_secs = 1\n",
            lit(&dir.0.join("ca.pem")),
            lit(&list)
        ),
    );
    let addr = serve_patient(&dir, "[auth]\nmode = \"off\"\n", &tls);
    let (cert, key, _) = client_cert(ca, "spiffe://engram.test/revoked-then-refused", 212);
    let client = client_config(&ca.pem(), Some((&cert, &key)), false);
    let mut doomed = connect(addr, Arc::clone(&client));
    a_session_is_answered(&mut doomed);
    dir.write("reloaded.crl.pem", &crl(ca, &[212]));
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !is_refused(addr, Arc::clone(&client)) {
        assert!(std::time::Instant::now() < deadline, "the reloaded list was never served");
        std::thread::sleep(Duration::from_millis(200));
    }
    let (tag, _, said) = reply_to(&mut doomed, "RETURN 1");
    assert_eq!(tag, 0x7F, "the fixture: a certificate a reloaded list revokes kept running statements: {said}");
    let line = until(Duration::from_secs(10), "the refusal's record", || {
        std::fs::read_to_string(&jsonl)
            .ok()?
            .lines()
            .find(|l| l.contains("\"event\":\"auth_failed\"") && l.contains("\"reason\":\"client certificate revoked\""))
            .map(str::to_string)
    });
    assert_eq!(field_of(&line, "scheme"), Some("session"), "{line}");
    assert!(line.contains("\"connection\":"), "the refusal's record names no connection: {line}");
}

/// A certificate reload is on the audit record before a handshake is served
/// under it: a `config` record whose source is `tls reload` and whose digest
/// is the SHA-256 fingerprint of the certificate it serves from then on.
///
/// Waits on the record, then handshakes: the record is what the reload
/// waits on, so a handshake made while it is not yet there proves nothing,
/// and polling handshakes on a short deadline failed under load.
#[test]
fn a_certificate_reload_is_audited() {
    let (dir, ca) = setup("reload-audited");
    let addr = serve(&dir, &format!("reload_interval_secs = 1\n{}", audited(&dir, "").0));
    let served = |addr| {
        let mut s = connect(addr, client_config(&ca.pem(), None, false));
        a_session_is_answered(&mut s);
        s.negotiated().server_chain[0].clone()
    };
    let first = served(addr);
    assert!(reload_records(&dir).is_empty(), "nothing was reloaded yet: {:#?}", reload_records(&dir));

    let (chain, key) = server_cert(ca, "server two");
    dir.write("server.pem", &chain);
    dir.write("server.key", &key);
    let record = until(RELOAD_WAIT, "the replacement's reload record", || reload_records(&dir).into_iter().next());
    assert_eq!(record["source"], "tls reload", "{record}");
    assert_eq!(record["realm"], 0, "a reload is the server's own record: {record}");
    assert_eq!(record["weakened"], serde_json::json!([]), "a reload weakens nothing: {record}");
    // On disk before the swap, so a handshake at once may meet the first
    // certificate still.
    let second = until(RELOAD_WAIT, "the replacement served", || Some(served(addr)).filter(|c| *c != first));
    assert_eq!(
        record["digest"],
        sha256_hex(second.as_ref()),
        "the reload record names the certificate served from then on"
    );
}

/// A reload's record names the certificate the reload parsed and serves,
/// never one written to its file after it was read. Read again to be
/// fingerprinted, a replacement written between the read and the record put
/// on the trail a certificate that was not served — and, written with the
/// first's size and time, that was never served while the first went on
/// serving.
#[test]
fn a_reload_record_names_the_certificate_the_reload_parsed_not_one_written_after() {
    let (dir, ca) = setup("reload-parsed");
    let sec = audited_config(&dir, "");
    let trail = start_trail(&sec);
    let settings = sec.tls.clone().expect("tls");
    let (cfg, loaded) = engram_server::tls::server_config_loaded(&settings).expect("the certificate loads");
    // Replaced after the reload read it, before its record is made.
    let (chain, key) = server_cert(ca, "written after");
    dir.write("server.pem", &chain);
    dir.write("server.key", &key);
    assert!(engram_server::tls::record_reload(Some(&trail), "tls reload", &loaded), "the trail took it");
    let served = leaf_served(&cfg, &ca.pem());
    let record = until(RELOAD_WAIT, "the reload's record", || reload_records(&dir).into_iter().next());
    assert_eq!(
        record["digest"],
        sha256_hex(served.as_ref()),
        "the record names a certificate other than the one served"
    );
    trail.close();
}

/// A reload's record names what verifies client certificates beside the
/// certificate it serves: `client_ca`, the SHA-256 of the authority bundle
/// it loaded, and `crls`, of its revocation lists. A bundle that gains an
/// authority, or a revocation list emptied, is a reload that changes who is
/// admitted with the certificate served unchanged: on the trail it is told
/// apart from a reload that changed nothing.
#[test]
fn a_reload_record_names_the_client_authority_and_revocation_lists_it_loaded() {
    let (dir, ca) = setup("reload-trust");
    let ca_path = dir.0.join("ca.pem");
    let crl_path = dir.write("revoked.pem", &crl(ca, &[66]));
    let addr = serve(
        &dir,
        &format!(
            "client_auth = \"required\"\nclient_ca = {}\ncrls = [{}]\nreload_interval_secs = 1\n{}",
            lit(&ca_path),
            lit(&crl_path),
            audited(&dir, "").0
        ),
    );
    // Served, so its reloader has taken the files as they are now.
    let (cert, key, _) = client_cert(ca, "spiffe://engram.test/worker", 7);
    a_session_is_answered(&mut connect(addr, client_config(&ca.pem(), Some((&cert, &key)), false)));
    let leaf = sha256_hex(
        CertificateDer::pem_slice_iter(&std::fs::read(dir.0.join("server.pem")).expect("the certificate"))
            .next()
            .expect("a certificate")
            .expect("PEM")
            .as_ref(),
    );
    let reloaded = |client_ca: &str, crls: &str| {
        until(RELOAD_WAIT, "a reload record naming the files as written", || {
            reload_records(&dir)
                .into_iter()
                .find(|r| r["inputs"]["client_ca"] == client_ca && r["inputs"]["crls"] == crls)
        })
    };

    let bundle = format!("{}{}", ca.pem(), self::ca("another authority").pem());
    std::fs::write(&ca_path, &bundle).expect("the authority bundle");
    let crls = sha256_hex(&std::fs::read(&crl_path).expect("the list"));
    let record = reloaded(&sha256_hex(bundle.as_bytes()), &crls);
    assert_eq!(record["digest"], leaf, "the certificate served is unchanged: {record}");

    std::fs::write(&crl_path, "").expect("the list, emptied");
    let record = reloaded(&sha256_hex(bundle.as_bytes()), &sha256_hex(b""));
    assert_eq!(record["digest"], leaf, "the certificate served is unchanged: {record}");
}

/// A reload the trail does not take is not made: under `fail_closed`, the
/// certificate it would have served is not served, the previous one serving
/// meanwhile, and its log says so. Once the trail takes records again, the
/// next check makes the reload, on the record.
#[test]
fn a_reload_the_trail_does_not_take_is_not_served_until_it_is_on_the_record() {
    let (dir, ca) = setup("reload-deferred");
    let sec = audited_config(&dir, "reload_interval_secs = 1\n");
    let trail = start_trail(&sec);
    let settings = sec.tls.clone().expect("tls");
    let shared: engram_server::tls::SharedTlsConfig = Arc::new(arc_swap::ArcSwap::from_pointee(
        engram_server::tls::server_config(&settings).expect("the certificate loads"),
    ));
    let lines = logged();
    let ctl = engram_server::control::Control::new();
    engram_server::tls::start_reloader(&ctl, settings, Arc::clone(&shared), Some(trail.clone()), None);
    let first = leaf_served(&shared.load(), &ca.pem());

    let deferred = || lines.0.lock().expect("lines").iter().filter(|l| l.contains("TLS reload DEFERRED")).count();
    let before = deferred();
    let paused = trail.pause();
    let (chain, key) = server_cert(ca, "server two");
    dir.write("server.pem", &chain);
    dir.write("server.key", &key);
    until(RELOAD_WAIT, "the reload deferred", || (deferred() > before).then_some(()));
    assert_eq!(leaf_served(&shared.load(), &ca.pem()), first, "a reload off the record was served");

    drop(paused);
    let second = until(RELOAD_WAIT, "the reload made", || {
        Some(leaf_served(&shared.load(), &ca.pem())).filter(|c| *c != first)
    });
    let fingerprint = sha256_hex(second.as_ref());
    until(RELOAD_WAIT, "a record of the certificate served", || {
        reload_records(&dir).into_iter().find(|r| r["digest"] == fingerprint.as_str())
    });
    ctl.stop();
    ctl.join(Duration::from_secs(10));
    trail.close();
}

fn lit_path(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// The configuration [`serve`] gives `dir`, with `extra` under `[tls]` and
/// [`audited`]'s trail, exported to `dir`'s `audit.jsonl`.
fn audited_config(dir: &Dir, extra: &str) -> SecurityConfig {
    SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n\n[tls]\ncertificate = {}\nprivate_key = {}\n{extra}{}",
        lit(&dir.0.join("server.pem")),
        lit(&dir.0.join("server.key")),
        audited(dir, "").0,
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

/// The reload records `dir`'s trail has exported, oldest first.
fn reload_records(dir: &Dir) -> Vec<serde_json::Value> {
    std::fs::read_to_string(dir.0.join("audit.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|r| r["event"] == "config" && r["source"].as_str().is_some_and(|s| s.starts_with("tls ")))
        .collect()
}

/// What `f` finds, once it finds it within `wait`.
fn until<T>(wait: Duration, what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = std::time::Instant::now() + wait;
    loop {
        if let Some(found) = f() {
            return found;
        }
        assert!(std::time::Instant::now() < deadline, "{what}: not within {wait:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The leaf certificate `serving` serves, read off a handshake held in memory.
fn leaf_served(serving: &engram_server::tls::TlsServing, ca_pem: &str) -> CertificateDer<'static> {
    let name = ServerName::try_from("localhost").expect("name").to_owned();
    let mut client = rustls::ClientConnection::new(client_config(ca_pem, None, false), name).expect("client");
    let mut server = rustls::ServerConnection::new(Arc::clone(serving.rustls())).expect("server");
    for _ in 0..8 {
        if !client.is_handshaking() {
            break;
        }
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).expect("the client's records");
        }
        let mut rd = &wire[..];
        while !rd.is_empty() {
            server.read_tls(&mut rd).expect("read by the server");
            server.process_new_packets().expect("the server's handshake");
        }
        let mut wire = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut wire).expect("the server's records");
        }
        let mut rd = &wire[..];
        while !rd.is_empty() {
            client.read_tls(&mut rd).expect("read by the client");
            client.process_new_packets().expect("the client's handshake");
        }
    }
    client.peer_certificates().expect("the server's certificates")[0].clone()
}

/// A server with TLS from `dir` and authentication as `auth` says.
fn serve_authenticated(dir: &Dir, auth: &str, tls_extra: &str) -> SocketAddr {
    serve_reaping_after(dir, auth, tls_extra, Duration::from_secs(10))
}

/// [`serve_authenticated`], as patient as a test that waits on the server
/// must be: an idle connection is reaped, and one not logged on dropped,
/// after a minute rather than ten seconds. A slow reload or a certificate's
/// last seconds then fail the test by its own message, not by a connection
/// closed under it.
fn serve_patient(dir: &Dir, auth: &str, tls_extra: &str) -> SocketAddr {
    let auth = auth.replacen("[auth]\n", "[auth]\nlogin_deadline_secs = 60\n", 1);
    serve_reaping_after(dir, &auth, tls_extra, Duration::from_secs(60))
}

/// A server with TLS from `dir` and authentication as `auth` says, that
/// reaps a connection idle for `idle`.
fn serve_reaping_after(dir: &Dir, auth: &str, tls_extra: &str, idle: Duration) -> SocketAddr {
    let text = format!(
        "{auth}\n[tls]\ncertificate = {}\nprivate_key = {}\n{tls_extra}",
        lit(&dir.0.join("server.pem")),
        lit(&dir.0.join("server.key")),
    );
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(idle),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

/// Negotiate, HELLO and LOGON with `logon`, asserting each succeeds, then run
/// `q`: the tag of its first reply.
fn logon_and_run(s: &mut Tls, logon: BTreeMap<String, Value>, q: &str) -> u8 {
    s.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version in");
    s.write_all(&msg(0x01, vec![empty()])).expect("hello");
    assert_eq!(read_tags(s, 1), vec![0x70], "HELLO succeeded");
    s.write_all(&msg(0x6A, vec![Pack::Value(Value::Map(logon))])).expect("logon");
    assert_eq!(read_tags(s, 1), vec![0x70], "LOGON succeeded");
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    let mut run = msg(0x10, vec![Pack::Value(Value::Str(q.into())), empty(), empty()]);
    run.extend(msg(0x3F, vec![Pack::Value(Value::Map(pull))]));
    s.write_all(&run).expect("run");
    read_tags(s, 1)[0]
}

/// Administrative statements need a step-up (security milestone §4.3): a
/// certificate from an administrative authority is one, a password alone is
/// not — though both principals hold `security_admin`.
#[test]
fn an_administrator_steps_up_with_a_strong_certificate_and_a_password_alone_is_refused() {
    let (dir, ca) = setup("stepup");
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
        .expect("hash");
    let verifier = dir.write("pat.phc", &format!("{phc}\n"));
    let spiffe = "spiffe://engram.test/admin/sam";
    let auth = format!(
        "[auth]\n[[auth.local]]\nsubject = \"pat\"\nverifier = {}\nroles = [\"security_admin\"]\n\
         [[auth.certificate]]\nspiffe = \"{spiffe}\"\nsubject = \"sam\"\nroles = [\"security_admin\"]\nstrong = true\n",
        lit(&verifier)
    );
    // The authority is an administrative one: only its certificates step up
    // (see a_strong_binding_requires_the_administrative_authority).
    let addr = serve_authenticated(
        &dir,
        &auth,
        &format!("client_auth = \"optional\"\nadmin_client_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    let (cert, key, _) = client_cert(ca, spiffe, 11);
    let mut strong = connect(addr, client_config(&ca.pem(), Some((&cert, &key)), false));
    assert_eq!(
        logon_and_run(&mut strong, BTreeMap::new(), "SHOW ROLES"),
        0x70,
        "the administrative certificate is a step-up"
    );
    let mut weak = connect(addr, client_config(&ca.pem(), None, false));
    let password: BTreeMap<String, Value> = [
        ("scheme", "basic"),
        ("principal", "pat"),
        ("credentials", "pw"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), Value::Str(v.into())))
    .collect();
    assert_eq!(
        logon_and_run(&mut weak, password, "SHOW ROLES"),
        0x7F,
        "a password alone is not, even over TLS"
    );
}

/// Two client-certificate authorities, a workload one and an administrative
/// one, as `[tls]` names them.
fn two_authorities(dir: &Dir) -> (Ca, Ca, String) {
    let workloads = ca("engram workload ca");
    let admins = ca("engram admin ca");
    let tls = format!(
        "client_auth = \"optional\"\nclient_ca = {}\nadmin_client_ca = {}\n",
        lit(&dir.write("workloads.pem", &workloads.pem())),
        lit(&dir.write("admins.pem", &admins.pem())),
    );
    (workloads, admins, tls)
}

/// A strong `[[auth.certificate]]` binding accepts only a certificate from
/// the administrative authority (remediation plan M2; the owner's decision of
/// 2026-10-17, item 61). Both authorities are trusted, and the workload one
/// mints a certificate carrying the administrator's SPIFFE ID: its LOGON is
/// refused by name, whatever `admin_step_up` says — first with the step-up,
/// a weakened default, turned off, under which a workload authority's
/// certificate that logged on as the administrator would administer, then
/// with it required. The administrative authority's certificate for the
/// same ID administers under both.
#[test]
fn a_strong_binding_requires_the_administrative_authority() {
    for step_up in [false, true] {
        let (dir, server_ca) = setup(&format!("adminca-{step_up}"));
        let (workloads, admins, tls) = two_authorities(&dir);
        let spiffe = "spiffe://engram.test/admin/sam";
        let auth = format!(
            "[auth]\nadmin_step_up = {step_up}\n[[auth.certificate]]\nspiffe = \"{spiffe}\"\nsubject = \"sam\"\n\
             roles = [\"security_admin\"]\nstrong = true\n"
        );
        let addr = serve_authenticated(&dir, &auth, &tls);
        let (cert, key, _) = client_cert(&workloads, spiffe, 21);
        let mut minted = connect(addr, client_config(&server_ca.pem(), Some((&cert, &key)), false));
        let (tag, code, said) = logon_by_certificate_answer(&mut minted);
        assert_eq!(
            tag, 0x7F,
            "admin_step_up = {step_up}: a workload authority's certificate carrying the administrator's SPIFFE ID \
             logged on as the administrator"
        );
        assert_eq!(code, "Neo.ClientError.Security.Unauthorized", "admin_step_up = {step_up}");
        assert!(
            said.contains("administrative") && said.contains("admin_client_ca"),
            "admin_step_up = {step_up}: the refusal does not name the administrative authority: {said}"
        );
        let (cert, key, _) = client_cert(&admins, spiffe, 22);
        let mut admin = connect(addr, client_config(&server_ca.pem(), Some((&cert, &key)), false));
        assert_eq!(
            logon_and_run(&mut admin, BTreeMap::new(), "SHOW ROLES"),
            0x70,
            "admin_step_up = {step_up}: the administrative authority's certificate administers"
        );
    }
}

/// Negotiate, HELLO, and LOGON presenting the connection's client
/// certificate alone: the LOGON's reply — its tag, code and message.
fn logon_by_certificate_answer(s: &mut Tls) -> (u8, String, String) {
    s.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version in");
    s.write_all(&msg(0x01, vec![empty()])).expect("hello");
    assert_eq!(read_tags(s, 1), vec![0x70], "HELLO succeeded");
    s.write_all(&msg(0x6A, vec![empty()])).expect("logon");
    next_message(s)
}

/// What a verified client certificate carries into its session names the
/// configured authority its chain verified to, by the SHA-256 of that
/// authority's key, and whether it is an administrative one (remediation
/// plan M2). A leaf an authority issued, and one under an intermediate, are
/// named by their root. A name proves nothing: an intermediate the workload
/// authority mints under the administrative authority's own name is still
/// the workload authority's. A chain no configured authority issued is named
/// by none. And where one configured authority issued another, the one
/// nearest the leaf names its chain, whichever of the two is administrative.
#[test]
fn a_peer_certificate_names_the_root_it_verified_to() {
    let (dir, _) = setup("roots");
    let (workloads, admins, tls) = two_authorities(&dir);
    let text = format!(
        "[tls]\ncertificate = {}\nprivate_key = {}\n{tls}",
        lit(&dir.0.join("server.pem")),
        lit(&dir.0.join("server.key")),
    );
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    let serving = engram_server::tls::server_config(sec.tls.as_ref().expect("[tls]")).expect("the TLS configuration");
    let key_of = |c: &Ca| engram_server::tls::peer_cert(c.der()).expect("parses").spki_sha256;
    let named = |chain: &[CertificateDer<'static>]| {
        let p = serving.peer(chain).expect("parses");
        (p.root_spki_sha256, p.administrative)
    };
    let (_, _, w) = client_cert(&workloads, "spiffe://engram.test/w", 31);
    assert_eq!(named(&[w]), (Some(key_of(&workloads)), false), "the workload authority's leaf");
    let (_, _, a) = client_cert(&admins, "spiffe://engram.test/a", 32);
    assert_eq!(named(&[a]), (Some(key_of(&admins)), true), "the administrative authority's leaf");
    let ops = intermediate(&admins, "engram ops issuing ca");
    let (_, _, under) = client_cert(&ops, "spiffe://engram.test/ops", 33);
    assert_eq!(
        named(&[under, ops.der().clone()]),
        (Some(key_of(&admins)), true),
        "a leaf under an intermediate is named by the root above it"
    );
    let impostor = intermediate(&workloads, "engram admin ca");
    let (_, _, minted) = client_cert(&impostor, "spiffe://engram.test/admin", 34);
    assert_eq!(
        named(&[minted, impostor.der().clone()]),
        (Some(key_of(&workloads)), false),
        "an intermediate under the administrative authority's name was taken for that authority"
    );
    let foreign = ca("someone else's ca");
    let (_, _, f) = client_cert(&foreign, "spiffe://elsewhere/x", 35);
    assert_eq!(named(&[f]), (None, false), "a chain no configured authority issued was named");

    // A workload authority the administrative one issued — SPIRE under an
    // organisation's root — names the certificates it issues when they
    // arrive with it in their chain, as SPIRE sends them, and under an
    // intermediate of its own in either order: a path on up to the root
    // passes through it, so it is never the nearer.
    let org = ca("engram org root");
    let spire = intermediate(&org, "engram spire ca");
    let nested = serving_for(&dir, &authorities(&dir, "nested", &spire, &org));
    let named = |chain: &[CertificateDer<'static>]| {
        let p = nested.peer(chain).expect("parses");
        (p.root_spki_sha256, p.administrative)
    };
    let (_, _, w) = client_cert(&spire, "spiffe://engram.test/admin", 36);
    assert_eq!(
        named(&[w, spire.der().clone()]),
        (Some(key_of(&spire)), false),
        "a workload authority's leaf, sent with that authority, was named by the administrative root above it"
    );
    let agent = intermediate(&spire, "engram spire agent ca");
    let (_, _, w) = client_cert(&agent, "spiffe://engram.test/admin", 37);
    for chain in [
        [w.clone(), agent.der().clone(), spire.der().clone()],
        [w, spire.der().clone(), agent.der().clone()],
    ] {
        assert_eq!(
            named(&chain),
            (Some(key_of(&spire)), false),
            "a leaf under the workload authority's own intermediate was named by the administrative root"
        );
    }
    let ops = intermediate(&org, "engram ops issuing ca");
    let (_, _, a) = client_cert(&ops, "spiffe://engram.test/ops", 38);
    assert_eq!(
        named(&[a, ops.der().clone()]),
        (Some(key_of(&org)), true),
        "the root's own issuing authority is not the workload one"
    );
    // And an administrative issuing authority under a workload root names
    // the certificates it issues.
    let root = ca("engram workload root");
    let issuing = intermediate(&root, "engram admin issuing ca");
    let under = serving_for(&dir, &authorities(&dir, "under", &root, &issuing));
    let named = |chain: &[CertificateDer<'static>]| {
        let p = under.peer(chain).expect("parses");
        (p.root_spki_sha256, p.administrative)
    };
    let (_, _, a) = client_cert(&issuing, "spiffe://engram.test/admin", 39);
    assert_eq!(
        named(&[a, issuing.der().clone()]),
        (Some(key_of(&issuing)), true),
        "an administrative authority under a workload root, sent with it, was named by that root"
    );
    let (_, _, w) = client_cert(&root, "spiffe://engram.test/w", 40);
    assert_eq!(named(&[w]), (Some(key_of(&root)), false), "the workload root's own leaf");
}

/// `[tls]` naming `client_ca` the workload authority and `admin_client_ca`
/// the administrative one, their files written to `dir` under `tag`.
fn authorities(dir: &Dir, tag: &str, client_ca: &Ca, admin_client_ca: &Ca) -> String {
    format!(
        "client_auth = \"optional\"\nclient_ca = {}\nadmin_client_ca = {}\n",
        lit(&dir.write(&format!("{tag}-workloads.pem"), &client_ca.pem())),
        lit(&dir.write(&format!("{tag}-admins.pem"), &admin_client_ca.pem())),
    )
}

/// The TLS configuration the server builds from `dir`'s certificate and
/// `tls` under `[tls]`.
fn serving_for(dir: &Dir, tls: &str) -> engram_server::tls::TlsServing {
    let text = format!(
        "[tls]\ncertificate = {}\nprivate_key = {}\n{tls}",
        lit(&dir.0.join("server.pem")),
        lit(&dir.0.join("server.key")),
    );
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    engram_server::tls::server_config(sec.tls.as_ref().expect("[tls]")).expect("the TLS configuration")
}

/// A workload authority the administrative authority issued — SPIRE with an
/// organisation's root as its upstream — steps nothing up (remediation plan
/// M2). Its certificate carries the administrator's SPIFFE ID and arrives
/// with the workload authority in its chain, as SPIRE sends it, so the chain
/// verifies on up to the administrative root too. It is the workload
/// authority's, the one nearest its leaf: a strong binding refuses its LOGON
/// by name (the owner's decision of 2026-10-17, item 61). The root's own
/// certificate for the same ID administers.
#[test]
fn a_workload_authority_the_administrative_one_issued_steps_nothing_up() {
    let (dir, server_ca) = setup("nested");
    let org = ca("engram org root");
    let spire = intermediate(&org, "engram spire ca");
    let spiffe = "spiffe://engram.test/admin/sam";
    let auth = format!(
        "[auth]\n[[auth.certificate]]\nspiffe = \"{spiffe}\"\nsubject = \"sam\"\nroles = [\"security_admin\"]\nstrong = true\n"
    );
    let addr = serve_authenticated(&dir, &auth, &authorities(&dir, "nested", &spire, &org));
    let (cert, key, _) = client_cert(&spire, spiffe, 41);
    let chain = format!("{cert}\n{}", spire.pem());
    let mut minted = connect(addr, client_config(&server_ca.pem(), Some((&chain, &key)), false));
    let (tag, _, said) = logon_by_certificate_answer(&mut minted);
    assert_eq!(
        tag, 0x7F,
        "a certificate from a workload authority the administrative one issued logged on under a strong binding"
    );
    assert!(said.contains("admin_client_ca"), "the refusal does not name the administrative authority: {said}");
    let (cert, key, _) = client_cert(&org, spiffe, 42);
    let mut admin = connect(addr, client_config(&server_ca.pem(), Some((&cert, &key)), false));
    assert_eq!(
        logon_and_run(&mut admin, BTreeMap::new(), "SHOW ROLES"),
        0x70,
        "the administrative authority's own certificate is a step-up"
    );
}

/// A chain is named by a path its revocation lists allow, as the
/// handshake's own verification found it (remediation plan M2). An issuing
/// authority both authorities signed, with one key, whose administrative
/// signature the administrative authority has revoked, issues no
/// administrative certificate: its leaf, sent with both signatures, the
/// revoked one first, is the workload authority's.
#[test]
fn a_chain_is_not_named_by_an_authority_through_a_revoked_path() {
    let (dir, _) = setup("revoked-path");
    let (workloads, admins, tls) = two_authorities(&dir);
    let key = KeyPair::generate().expect("key");
    let signed_by = |parent: &Ca, serial: u64| {
        let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        p.distinguished_name.push(DnType::CommonName, "engram shared issuing ca");
        p.serial_number = Some(SerialNumber::from(serial));
        let same = KeyPair::from_pem(&key.serialize_pem()).expect("the same key");
        CertifiedIssuer::signed_by(p, same, parent).expect("intermediate")
    };
    let by_admins = signed_by(&admins, 51);
    let by_workloads = signed_by(&workloads, 52);
    // Every certificate's revocation decided by a list, as `crls` requires.
    let lists: Vec<String> = [crl(&admins, &[51]), crl(&workloads, &[]), crl(&by_admins, &[])]
        .iter()
        .enumerate()
        .map(|(i, l)| lit(&dir.write(&format!("revoked-path-{i}.crl.pem"), l)))
        .collect();
    let serving = serving_for(&dir, &format!("{tls}crls = [{}]\n", lists.join(", ")));
    let key_of = |c: &Ca| engram_server::tls::peer_cert(c.der()).expect("parses").spki_sha256;
    let (_, _, leaf) = client_cert(&by_admins, "spiffe://engram.test/admin", 53);
    let p = serving
        .peer(&[leaf, by_admins.der().clone(), by_workloads.der().clone()])
        .expect("parses");
    assert_eq!(
        (p.root_spki_sha256, p.administrative),
        (Some(key_of(&workloads)), false),
        "the chain was named by the administrative authority through the path it revoked"
    );
}

/// A server from the configuration `text` read as if from `dir/name.toml`,
/// so a bootstrap token it mints is written to `dir/name.bootstrap-token`:
/// where it listens, and the token once it is there.
fn serve_minting(dir: &Dir, name: &str, text: &str) -> (SocketAddr, String) {
    let mut sec = SecurityConfig::parse(text).expect("the test configuration parses");
    sec.source = Some(dir.0.join(format!("{name}.toml")));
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
    let file = dir.0.join(format!("{name}.bootstrap-token"));
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let token = loop {
        if let Ok(t) = std::fs::read_to_string(&file) {
            if !t.is_empty() {
                break t;
            }
        }
        assert!(std::time::Instant::now() < deadline, "no bootstrap token was minted at {}", file.display());
        std::thread::sleep(Duration::from_millis(20));
    };
    (addr, token)
}

/// Negotiate, HELLO and LOGON as the bootstrap principal with `token`: the
/// LOGON's reply tag and, for a failure, its message.
fn bootstrap_logon(s: &mut (impl Read + Write), token: &str) -> (u8, String) {
    s.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version in");
    s.write_all(&msg(0x01, vec![empty()])).expect("hello");
    assert_eq!(read_tags(s, 1), vec![0x70], "HELLO succeeded");
    let logon: BTreeMap<String, Value> = [
        ("scheme", "basic"),
        ("principal", engram_authz::BOOTSTRAP_PRINCIPAL),
        ("credentials", token),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), Value::Str(v.into())))
    .collect();
    s.write_all(&msg(0x6A, vec![Pack::Value(Value::Map(logon))])).expect("logon");
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        s.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            break;
        }
        let mut chunk = vec![0u8; size];
        s.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
    let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
        panic!("an undecodable reply");
    };
    let message = match fields.into_iter().next().map(|f| f.into_value()) {
        Some(Ok(Value::Map(m))) => match m.get("message") {
            Some(Value::Str(said)) => said.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    };
    (tag, message)
}

/// `q`'s first reply tag on a session that has logged on.
fn first_reply(s: &mut (impl Read + Write), q: &str) -> u8 {
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    let mut run = msg(0x10, vec![Pack::Value(Value::Str(q.into())), empty(), empty()]);
    run.extend(msg(0x3F, vec![Pack::Value(Value::Map(pull))]));
    s.write_all(&run).expect("run");
    read_tags(s, 1)[0]
}

/// The bootstrap LOGON needs TLS outside the development profile (decision
/// D11), loopback or not: a peer's address is all loopback is, and a proxy
/// on the same host relays remote traffic from it. Over plaintext from
/// 127.0.0.1 it is refused, by a refusal that names TLS and the profile.
/// Over TLS from the same address the token opens its session, which
/// administers. In the development profile, plaintext from loopback does.
#[test]
fn the_bootstrap_logon_needs_tls_outside_development() {
    let (dir, ca) = setup("bootstrap");
    let tls = format!(
        "[tls]\ncertificate = {}\nprivate_key = {}\n",
        lit(&dir.0.join("server.pem")),
        lit(&dir.0.join("server.key")),
    );

    let (plain, token) = serve_minting(&dir, "plain", "[auth]\n");
    let mut sock = TcpStream::connect(plain).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let (tag, said) = bootstrap_logon(&mut sock, &token);
    assert_eq!(tag, 0x7F, "the bootstrap token opened a session over plaintext outside the development profile");
    assert!(said.contains("TLS") && said.contains("development"), "the refusal names neither TLS nor the profile: {said}");

    let (secured, token) = serve_minting(&dir, "tls", &format!("[auth]\n{tls}"));
    let mut s = connect(secured, client_config(&ca.pem(), None, false));
    let (tag, said) = bootstrap_logon(&mut s, &token);
    assert_eq!(tag, 0x70, "the bootstrap token was refused over TLS from loopback: {said}");
    assert_eq!(first_reply(&mut s, "SHOW ROLES"), 0x70, "the bootstrap session administers over TLS");

    let (development, token) = serve_minting(&dir, "dev", "profile = \"development\"\n[auth]\n");
    let mut sock = TcpStream::connect(development).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let (tag, said) = bootstrap_logon(&mut sock, &token);
    assert_eq!(tag, 0x70, "the development profile refused the bootstrap token over plaintext from loopback: {said}");
    assert_eq!(first_reply(&mut sock, "SHOW ROLES"), 0x70, "the bootstrap session administers over plaintext there");
}

/// Negotiate, HELLO into `realm` and LOGON with the certificate alone: the
/// LOGON's reply tag.
fn logon_into(s: &mut Tls, realm: i64) -> u8 {
    s.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version in");
    let hello: BTreeMap<String, Value> =
        [("realm", Value::Int(realm)), ("namespace", Value::Int(1))].into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    s.write_all(&msg(0x01, vec![Pack::Value(Value::Map(hello))])).expect("hello");
    assert_eq!(read_tags(s, 1), vec![0x70], "HELLO succeeded");
    s.write_all(&msg(0x6A, vec![empty()])).expect("logon");
    read_tags(s, 1)[0]
}

/// A certificate is bound to its identity by its subject or by its key as
/// surely as by its SPIFFE ID (`[[auth.certificate]] subject_dn` and
/// `spki_sha256`), and logs on into the realms its binding names and into no
/// other (`realms`). A certificate the authority signed that no binding
/// matches is refused: verification says who issued it, a binding who it is.
#[test]
fn a_certificate_bound_by_its_subject_or_its_key_logs_on_into_its_realms_and_no_other() {
    let (dir, ca) = setup("bindings");
    // None of their SPIFFE IDs is bound: each is matched by what its binding
    // names, or by nothing.
    let (dn_cert, dn_key, dn_der) = client_cert_named(ca, "spiffe://engram.test/unbound/dana", "dana", 31);
    let (key_cert, key_key, key_der) = client_cert_named(ca, "spiffe://engram.test/unbound/kim", "kim", 32);
    let (eve_cert, eve_key, _) = client_cert_named(ca, "spiffe://engram.test/unbound/eve", "eve", 33);
    let subject_dn = engram_server::tls::peer_cert(&dn_der).expect("parses").subject_dn;
    let spki: String = engram_server::tls::peer_cert(&key_der)
        .expect("parses")
        .spki_sha256
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let auth = format!(
        "[auth]\n\
         [[auth.certificate]]\nsubject_dn = \"{subject_dn}\"\nsubject = \"dana\"\nrealms = [7]\nroles = [\"reader\"]\n\
         [[auth.certificate]]\nspki_sha256 = \"{spki}\"\nsubject = \"kim\"\nrealms = [8]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:8\"\n\
         [[namespace]]\nrealm = 7\nnamespace = 1\n\
         [[namespace]]\nrealm = 8\nnamespace = 1\n"
    );
    let addr = serve_authenticated(
        &dir,
        &auth,
        &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    let logon = |cert: &str, key: &str, realm: i64| {
        let mut s = connect(addr, client_config(&ca.pem(), Some((cert, key)), false));
        let tag = logon_into(&mut s, realm);
        (tag, s)
    };
    let (tag, mut dana) = logon(&dn_cert, &dn_key, 7);
    assert_eq!(tag, 0x70, "a certificate bound by its subject logs on into its realm");
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    let mut run = msg(0x10, vec![Pack::Value(Value::Str("MATCH (n) RETURN count(n)".into())), empty(), empty()]);
    run.extend(msg(0x3F, vec![Pack::Value(Value::Map(pull))]));
    dana.write_all(&run).expect("run");
    assert_eq!(read_tags(&mut dana, 3), vec![0x70, 0x71, 0x70], "and reads there as its roles allow");
    assert_eq!(logon(&dn_cert, &dn_key, 8).0, 0x7F, "a subject's certificate logs on into no realm its binding omits");
    assert_eq!(logon(&key_cert, &key_key, 8).0, 0x70, "a certificate bound by its key logs on into its realm");
    assert_eq!(logon(&key_cert, &key_key, 7).0, 0x7F, "a key's certificate logs on into no realm its binding omits");
    assert_eq!(logon(&eve_cert, &eve_key, 7).0, 0x7F, "a verified certificate no binding matches is refused");
}

/// Negotiate and HELLO, asserting each succeeds, then LOGON with the scheme
/// `none`, presenting nothing but what the connection's handshake did: the
/// LOGON's reply — its tag, code and message.
fn logon_with_scheme_none(s: &mut Tls) -> (u8, String, String) {
    s.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version in");
    s.write_all(&msg(0x01, vec![empty()])).expect("hello");
    assert_eq!(read_tags(s, 1), vec![0x70], "HELLO succeeded");
    let none: BTreeMap<String, Value> = [("scheme".to_string(), Value::Str("none".into()))].into_iter().collect();
    s.write_all(&msg(0x6A, vec![Pack::Value(Value::Map(none))])).expect("logon");
    next_message(s)
}

/// The next message on `s`, which must be a RECORD of one whole number: the
/// number.
fn next_count(s: &mut impl Read) -> i64 {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        s.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            break;
        }
        let mut chunk = vec![0u8; size];
        s.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
    let Ok(Pack::Struct { tag: 0x71, fields }) = Decoder::new(&payload).decode() else {
        panic!("not a RECORD");
    };
    match fields.into_iter().next().map(|f| f.into_value()) {
        Some(Ok(Value::List(row))) => match row.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("a RECORD of one count: {other:?}"),
        },
        _ => panic!("a RECORD carries its row"),
    }
}

/// Client certificates optional at the handshake, every client
/// authenticated, no bootstrap token, and each workload bound by its
/// subject's DN — a workload's role reads and writes realm 1, and an
/// operator's identity is the server's administrator, in no realm. A client
/// with no certificate is answered at the handshake, so that it can be told
/// why, and then never logs on: its LOGON is refused, and what it sends after
/// runs nothing. The bound workload writes; the administrator reads no
/// tenant's data.
#[test]
fn with_client_certificates_optional_and_authentication_required_a_connection_without_one_never_logs_on() {
    let (dir, ca) = setup("optional-certificates");
    let (app_cert, app_key, app_der) = client_cert_named(ca, "spiffe://engram.test/unbound/app-a", "app-a", 41);
    let (ops_cert, ops_key, ops_der) = client_cert_named(ca, "spiffe://engram.test/unbound/ops-a", "ops-a", 42);
    for (der, dn) in [(&app_der, "CN=app-a"), (&ops_der, "CN=ops-a")] {
        let subject_dn = engram_server::tls::peer_cert(der).expect("parses").subject_dn;
        assert_eq!(subject_dn, dn, "the fixture: the certificate's subject");
    }
    let auth = "[auth]\nmode = \"required\"\nbootstrap_minutes = 0\n\
         [[auth.certificate]]\nsubject_dn = \"CN=app-a\"\nsubject = \"app-a\"\nrealms = [1]\nroles = [\"app\"]\n\
         [[auth.certificate]]\nsubject_dn = \"CN=ops-a\"\nsubject = \"ops-a\"\nrealms = []\nroles = [\"server_admin\"]\n\
         [[auth.role]]\nname = \"app\"\nrealm = 1\n\
         [[auth.grant]]\nrole = \"app\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"app\"\naction = \"write\"\nresource = \"realm:1\"\n";
    let addr = serve_authenticated(
        &dir,
        auth,
        &format!("client_auth = \"optional\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );

    // No certificate: admitted at the handshake, refused at its LOGON.
    let mut anonymous = connect(addr, client_config(&ca.pem(), None, false));
    let (tag, code, said) = logon_with_scheme_none(&mut anonymous);
    assert_eq!(tag, 0x7F, "a LOGON with no certificate and no credential logged on: {code} {said}");
    assert_eq!(code, "Neo.ClientError.Security.Unauthorized", "{said}");
    // What it sends after is not run: the connection is closed, or the
    // message is refused or ignored, and never answered SUCCESS.
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    let mut write = msg(0x10, vec![Pack::Value(Value::Str("CREATE (:A {k: 0})".into())), empty(), empty()]);
    write.extend(msg(0x3F, vec![Pack::Value(Value::Map(pull))]));
    if anonymous.write_all(&write).is_ok() {
        if let Ok((tag, meta)) = try_reply(&mut anonymous) {
            assert_ne!(tag, 0x70, "a RUN after a refused LOGON was answered: {meta:?}");
        }
    }

    // The bound workload logs on by its certificate alone and writes.
    let mut app = connect(addr, client_config(&ca.pem(), Some((&app_cert, &app_key)), false));
    let (tag, code, said) = logon_with_scheme_none(&mut app);
    assert_eq!(tag, 0x70, "the bound workload's LOGON was refused: {code} {said}");
    let (tag, code, said) = reply_to(&mut app, "CREATE (:A {k: 1})");
    assert_eq!(tag, 0x70, "the workload's write was refused: {code} {said}");
    assert_eq!(read_tags(&mut app, 1), vec![0x70], "the write's PULL");
    let (tag, code, said) = reply_to(&mut app, "MATCH (n:A) RETURN count(n) AS n");
    assert_eq!(tag, 0x70, "the workload's read was refused: {code} {said}");
    assert_eq!(next_count(&mut app), 1, "the workload's node alone: the connection with no certificate wrote one");
    assert_eq!(read_tags(&mut app, 1), vec![0x70], "the read's PULL");

    // The administrator logs on, and reads no tenant's data.
    let mut ops = connect(addr, client_config(&ca.pem(), Some((&ops_cert, &ops_key)), false));
    let (tag, code, said) = logon_with_scheme_none(&mut ops);
    assert_eq!(tag, 0x70, "the administrator's LOGON was refused: {code} {said}");
    let (tag, code, said) = reply_to(&mut ops, "MATCH (n:A) RETURN count(n)");
    assert_eq!(tag, 0x7F, "the server's administrator read a tenant's data");
    assert_eq!(code, "Neo.ClientError.Security.Forbidden", "{said}");
}

// ─── Hostile handshakes (security milestone §10) ────────────────────────────

/// A server like `serve`, with a short read timeout so a stalled peer is
/// dropped within a test's patience.
fn serve_impatient(dir: &Dir, extra: &str, timeout: Duration) -> SocketAddr {
    let text = format!(
        "[auth]\nmode = \"off\"\n\n[tls]\ncertificate = {}\nprivate_key = {}\n{extra}",
        lit(&dir.0.join("server.pem")),
        lit(&dir.0.join("server.key")),
    );
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(timeout),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

/// How one connection of a storm ended.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// The whole session a driver opens was answered.
    Served,
    /// Refused, saying why: a Bolt FAILURE carrying one of the codes the
    /// server refuses with ([`is_refusal_code`]), or an alert by which its
    /// TLS refuses a handshake ([`is_refusal_alert`]).
    RefusedByName(String),
    /// Anything else: a connection that failed, closed, reset or timed out
    /// without a word of why, or one answered with a fault — a FAILURE of
    /// any other code, an alert saying the server or the bytes went wrong.
    Other(String),
}

/// Whether a FAILURE's `code` is one the server refuses with: a capacity,
/// rate or availability refusal (`Neo.TransientError.*`, which a driver
/// retries), or a security one (`Neo.ClientError.Security.*`). A statement's
/// own error or a server fault (`Neo.DatabaseError.*`) is not a refusal.
fn is_refusal_code(code: &str) -> bool {
    code.starts_with("Neo.TransientError.") || code.starts_with("Neo.ClientError.Security.")
}

/// Whether `alert` is one a TLS server refuses a handshake with: the peer's
/// version, credentials or security are not what it accepts. An
/// `internal_error` or a `decode_error` says something went wrong instead.
fn is_refusal_alert(alert: rustls::AlertDescription) -> bool {
    use rustls::AlertDescription as A;
    matches!(
        alert,
        A::HandshakeFailure
            | A::ProtocolVersion
            | A::InsufficientSecurity
            | A::AccessDenied
            | A::BadCertificate
            | A::UnsupportedCertificate
            | A::CertificateRevoked
            | A::CertificateExpired
            | A::CertificateUnknown
            | A::UnknownCA
            | A::CertificateRequired
    )
}

/// The session a driver opens — negotiate, HELLO, LOGON, RETURN 1 — as an
/// [`Outcome`] rather than a panic.
fn outcome(s: &mut Tls) -> Outcome {
    let failed = |e: std::io::Error| match e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
        Some(rustls::Error::AlertReceived(alert)) if is_refusal_alert(*alert) => {
            Outcome::RefusedByName(format!("TLS alert {alert:?}"))
        }
        Some(rustls::Error::AlertReceived(alert)) => Outcome::Other(format!("TLS alert {alert:?}")),
        _ => Outcome::Other(format!("{:?}", e.kind())),
    };
    if let Err(e) = s.write_all(&DRIVER_HANDSHAKE) {
        return failed(e);
    }
    let mut v = [0u8; 4];
    if let Err(e) = s.read_exact(&mut v) {
        return failed(e);
    }
    if v != [0, 0, 4, 5] {
        return Outcome::Other(format!("negotiated {v:?}"));
    }
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    let mut run = msg(
        0x10,
        vec![Pack::Value(Value::Str("RETURN 1 AS one".into())), empty(), empty()],
    );
    run.extend(msg(0x3F, vec![Pack::Value(Value::Map(pull))]));
    let steps: [(Vec<u8>, &[u8]); 3] = [
        (msg(0x01, vec![empty()]), &[0x70]),
        (msg(0x6A, vec![empty()]), &[0x70]),
        (run, &[0x70, 0x71, 0x70]),
    ];
    for (request, replies) in steps {
        if let Err(e) = s.write_all(&request) {
            return failed(e);
        }
        for want in replies {
            match try_reply(s) {
                Err(e) => return failed(e),
                Ok((0x7F, meta)) => {
                    return match meta.get("code") {
                        Some(Value::Str(code)) if is_refusal_code(code) => Outcome::RefusedByName(code.clone()),
                        Some(Value::Str(code)) if !code.is_empty() => Outcome::Other(format!("a FAILURE {code}")),
                        _ => Outcome::Other("a FAILURE naming no code".into()),
                    };
                }
                Ok((tag, _)) if tag == *want => {}
                Ok((tag, _)) => return Outcome::Other(format!("0x{tag:02X} where 0x{want:02X} was due")),
            }
        }
    }
    Outcome::Served
}

/// [`next_reply`], as an error rather than a panic.
fn try_reply(s: &mut impl Read) -> std::io::Result<(u8, BTreeMap<String, Value>)> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        s.read_exact(&mut h)?;
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            break;
        }
        let mut chunk = vec![0u8; size];
        s.read_exact(&mut chunk)?;
        payload.extend_from_slice(&chunk);
    }
    let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "an undecodable reply"));
    };
    let meta = match fields.into_iter().next().map(|f| f.into_value()) {
        Some(Ok(Value::Map(m))) => m,
        _ => BTreeMap::new(),
    };
    Ok((tag, meta))
}

#[test]
fn a_tls_handshake_stalled_after_its_client_hello_is_dropped_and_holds_nobody_else() {
    let (dir, ca) = setup("stall");
    let addr = serve_impatient(&dir, "", Duration::from_secs(2));
    // A real ClientHello, and then nothing: the peer never answers the
    // server's flight.
    let name = ServerName::try_from("localhost").expect("name").to_owned();
    let mut hello = rustls::ClientConnection::new(client_config(&ca.pem(), None, false), name).expect("client");
    let mut first = Vec::new();
    hello.write_tls(&mut first).expect("the client hello");
    let mut stalled = TcpStream::connect(addr).expect("connect");
    stalled.write_all(&first).expect("send the client hello");
    let started = std::time::Instant::now();
    // Meanwhile, another client is served in full.
    let mut s = connect(addr, client_config(&ca.pem(), None, false));
    a_session_is_answered(&mut s);
    // And the stalled one is dropped at the read timeout, not held for ever.
    stalled.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    let mut buf = [0u8; 16 * 1024];
    loop {
        match stalled.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {} // the server's own flight
        }
    }
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "a stalled handshake was held for {:?}",
        started.elapsed()
    );
}

#[test]
fn an_expired_client_certificate_is_refused() {
    let (dir, ca) = setup("expired");
    let addr = serve(
        &dir,
        &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
    p.subject_alt_names = vec![SanType::URI("spiffe://engram.test/expired".try_into().expect("ia5"))];
    p.distinguished_name.push(DnType::CommonName, "expired");
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    p.not_before = date_time_ymd(2020, 1, 1);
    p.not_after = date_time_ymd(2021, 1, 1);
    let cert = p.signed_by(&key, ca).expect("sign");
    assert!(is_refused(
        addr,
        client_config(&ca.pem(), Some((&cert.pem(), &key.serialize_pem())), false)
    ));
    // Its twin, in date, is admitted.
    let (good, gkey, _) = client_cert(ca, "spiffe://engram.test/current", 12);
    let mut s = connect(addr, client_config(&ca.pem(), Some((&good, &gkey)), false));
    a_session_is_answered(&mut s);
}

/// How many connections the storm opens at once: the server's default
/// connection cap.
const STORM: usize = 512;

/// The connection cap the storm's server runs under: three quarters of the
/// storm, so it storms past the cap and what the server does there counts.
const STORM_CAP: usize = STORM * 3 / 4;

/// How many of the storm's connections must be served or refused by name:
/// 95% of them, rounded up. A refusal with no name — a close, a reset or a
/// timeout — leaves a client unable to tell a full server from a broken one.
const ANSWERED_AT_LEAST: usize = (STORM * 95).div_ceil(100);

/// [`serve_impatient`], holding at most `max_connections` connections.
///
/// Every connection of the storm comes from this one address, standing in
/// for the many clients a storm comes from. A source may have only its
/// share of the refusals waiting to be answered — `unauthenticated_per_source`
/// of `unauthenticated_connections` — so both are set to hold the whole
/// storm, as many clients' shares would.
fn serve_capped(dir: &Dir, timeout: Duration, max_connections: usize) -> SocketAddr {
    let text = format!(
        "[auth]\nmode = \"off\"\nunauthenticated_connections = {STORM}\nunauthenticated_per_source = {STORM}\n\n\
         [tls]\ncertificate = {}\nprivate_key = {}\n",
        lit(&dir.0.join("server.pem")),
        lit(&dir.0.join("server.key")),
    );
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(timeout),
        max_connections,
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

/// 512 simultaneous TLS handshakes, past the server's connection cap, are
/// answered within the deadline (remediation plan V11): at least 95% of
/// them are served or refused by name, none is held past it, and the server
/// serves as before afterwards. A connection past the cap is refused by
/// name — `ConnectionLimitExceeded`, a transient error a driver retries —
/// where it was closed unanswered, and its client could not tell a full
/// server from a broken one.
#[test]
fn five_hundred_and_twelve_simultaneous_handshakes_are_each_answered_or_refused() {
    let (dir, ca) = setup("storm");
    let addr = serve_capped(&dir, Duration::from_secs(10), STORM_CAP);
    let cfg = client_config(&ca.pem(), None, false);
    let started = std::time::Instant::now();
    // Every connection is held until the whole storm has its answer, so the
    // storm stands past the cap rather than draining as it comes.
    let held = Arc::new(std::sync::Barrier::new(STORM));
    let outcomes: Vec<Outcome> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..STORM)
            .map(|_| {
                let cfg = Arc::clone(&cfg);
                let held = Arc::clone(&held);
                scope.spawn(move || {
                    let (answered, open) = match engram_test_tls::handshake((addr, "localhost"), cfg) {
                        Ok(mut s) => {
                            s.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
                            (outcome(&mut s), Some(s))
                        }
                        Err(refusal) => (
                            match refusal.kind {
                                Refused::Alert(alert) if is_refusal_alert(alert) => {
                                    Outcome::RefusedByName(format!("TLS alert {alert:?}"))
                                }
                                Refused::Alert(alert) => Outcome::Other(format!("TLS alert {alert:?}")),
                                Refused::Unreachable(e) => Outcome::Other(format!("connect: {:?}", e.kind())),
                                other => Outcome::Other(format!("the handshake: {other:?}")),
                            },
                            None,
                        ),
                    };
                    held.wait();
                    drop(open);
                    answered
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Outcome::Other("the client panicked".into())))
            .collect()
    });
    let served = outcomes.iter().filter(|o| **o == Outcome::Served).count();
    let named = outcomes.iter().filter(|o| matches!(o, Outcome::RefusedByName(_))).count();
    let other = outcomes.len() - served - named;
    // What each refusal and each other ending was, and how often.
    let mut how: BTreeMap<String, usize> = BTreeMap::new();
    for o in outcomes.iter().filter(|o| **o != Outcome::Served) {
        *how.entry(format!("{o:?}")).or_default() += 1;
    }
    println!("{STORM} simultaneous handshakes: {served} served, {named} refused by name, {other} otherwise {how:?}");
    assert!(
        served + named >= ANSWERED_AT_LEAST,
        "of {STORM} simultaneous handshakes, {served} were served and {named} refused by name, fewer than \
         {ANSWERED_AT_LEAST}: {other} ended without a word of why, or with a fault {how:?}"
    );
    // Past the cap, and the refusals there are the connection cap's, by name.
    let at_capacity = outcomes
        .iter()
        .filter(|o| matches!(o, Outcome::RefusedByName(code) if code == "Neo.TransientError.General.ConnectionLimitExceeded"))
        .count();
    assert!(
        served >= 1 && at_capacity >= 1,
        "a storm past the connection cap was not both served and refused at the cap by name: {how:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(120),
        "512 handshakes took {:?}: some were held rather than answered or refused",
        started.elapsed()
    );
    // And afterwards the server serves as before.
    let mut s = connect(addr, client_config(&ca.pem(), None, false));
    a_session_is_answered(&mut s);
}

// ─── Revocation freshness and certificate lifetimes (remediation plan L1) ───

/// A revocation list from `ca` naming `revoked`, issued at `this_update`
/// and good until `next_update`.
fn crl_dated(
    ca: &Ca,
    revoked: &[u64],
    this_update: time::OffsetDateTime,
    next_update: time::OffsetDateTime,
) -> String {
    CertificateRevocationListParams {
        this_update,
        next_update,
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|s| RevokedCertParams {
                serial_number: SerialNumber::from(*s),
                revocation_time: this_update,
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(ca)
    .expect("crl")
    .pem()
    .expect("pem")
}

/// A client certificate like `client_cert`'s, valid until `not_after`.
fn client_cert_until(ca: &Ca, spiffe: &str, serial: u64, not_after: time::OffsetDateTime) -> (String, String) {
    let (pem, key, _) = client_cert_numbered(ca, spiffe, SerialNumber::from(serial), not_after);
    (pem, key)
}

/// A client certificate like `client_cert`'s, with `serial` as its serial
/// number, valid until `not_after`: `(pem, key pem, der)`.
fn client_cert_numbered(
    ca: &Ca,
    spiffe: &str,
    serial: SerialNumber,
    not_after: time::OffsetDateTime,
) -> (String, String, CertificateDer<'static>) {
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
    p.subject_alt_names = vec![SanType::URI(spiffe.try_into().expect("ia5"))];
    p.distinguished_name.push(DnType::CommonName, "worker");
    p.serial_number = Some(serial);
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    p.not_after = not_after;
    let cert = p.signed_by(&key, ca).expect("sign");
    (cert.pem(), key.serialize_pem(), cert.der().clone())
}

/// A serial number of `len` bytes, its high bit clear, so its DER INTEGER is
/// `len` bytes long. RFC 5280 allows 20; past 21, the handshake still
/// accepts the certificate and this server cannot read it.
fn serial_of(len: usize) -> SerialNumber {
    SerialNumber::from_slice(&vec![0x01; len])
}

/// `[auth]` binding each of `spiffe_ids` to a principal that reads realm 1.
fn readers(spiffe_ids: &[&str]) -> String {
    let mut auth = String::from(
        "[auth]\n[[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n",
    );
    for (i, id) in spiffe_ids.iter().enumerate() {
        auth.push_str(&format!(
            "[[auth.certificate]]\nspiffe = \"{id}\"\nsubject = \"workload-{i}\"\nrealms = [1]\nroles = [\"reader\"]\n"
        ));
    }
    auth
}

/// The next message on `s`: its tag, and its metadata's `code` and
/// `message` where it carries them.
fn next_message(s: &mut impl Read) -> (u8, String, String) {
    let (tag, meta) = next_reply(s);
    let text = |k: &str| match meta.get(k) {
        Some(Value::Str(said)) => said.clone(),
        _ => String::new(),
    };
    (tag, text("code"), text("message"))
}

/// The next message on `s`: its tag and its metadata.
fn next_reply(s: &mut impl Read) -> (u8, BTreeMap<String, Value>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        s.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            break;
        }
        let mut chunk = vec![0u8; size];
        s.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
    let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
        panic!("an undecodable reply");
    };
    let meta = match fields.into_iter().next().map(|f| f.into_value()) {
        Some(Ok(Value::Map(m))) => m,
        _ => BTreeMap::new(),
    };
    (tag, meta)
}

/// Run `q` with a PULL behind it on a session that has logged on: the first
/// reply's tag, code and message.
fn reply_to(s: &mut (impl Read + Write), q: &str) -> (u8, String, String) {
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    let mut run = msg(0x10, vec![Pack::Value(Value::Str(q.into())), empty(), empty()]);
    run.extend(msg(0x3F, vec![Pack::Value(Value::Map(pull))]));
    s.write_all(&run).expect("run");
    next_message(s)
}

/// A handshake between `client` and `serving`, driven in memory: the error
/// the server refused it with, if it refused it.
fn handshake_refusal(
    serving: &engram_server::tls::TlsServing,
    client: Arc<rustls::ClientConfig>,
) -> Option<rustls::Error> {
    let name = ServerName::try_from("localhost").expect("name").to_owned();
    let mut c = rustls::ClientConnection::new(client, name).expect("client");
    let mut s = rustls::ServerConnection::new(Arc::clone(serving.rustls())).expect("server");
    for _ in 0..16 {
        let mut wire = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut wire).expect("the client's flight");
        }
        let mut rd = &wire[..];
        while !rd.is_empty() {
            s.read_tls(&mut rd).expect("the server reads");
        }
        if let Err(e) = s.process_new_packets() {
            return Some(e);
        }
        let mut wire = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut wire).expect("the server's flight");
        }
        let mut rd = &wire[..];
        while !rd.is_empty() {
            c.read_tls(&mut rd).expect("the client reads");
        }
        let _ = c.process_new_packets();
        if !s.is_handshaking() && !c.is_handshaking() {
            return None;
        }
    }
    None
}

/// Every line the servers of this binary log, from the first test that
/// asks; each still reaches stderr.
fn logged() -> &'static Arc<Lines> {
    static LINES: std::sync::OnceLock<Arc<Lines>> = std::sync::OnceLock::new();
    LINES.get_or_init(|| {
        let lines = Arc::new(Lines(std::sync::Mutex::new(Vec::new())));
        engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
        lines
    })
}

struct Lines(std::sync::Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        eprintln!("{line}");
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// A revocation list past its nextUpdate decides nothing (remediation plan
/// L1). As the only list for its authority, it refuses the handshake of a
/// certificate that authority issued and nothing revoked, by an error that
/// names the list's expiry; the same authority's list in date admits it.
/// The boot says which list is past its nextUpdate, so an operator learns
/// it from the server rather than from the clients refused.
#[test]
fn a_stale_crl_refuses_the_handshake() {
    let lines = logged();
    let (dir, ca) = setup("stale-crl");
    let stale = dir.write(
        "stale.crl.pem",
        &crl_dated(ca, &[], date_time_ymd(2020, 1, 1), date_time_ymd(2021, 1, 1)),
    );
    let fresh = dir.write("fresh.crl.pem", &crl(ca, &[]));
    let tls = |list: &Path| {
        format!(
            "client_auth = \"required\"\nclient_ca = {}\ncrls = [{}]\n",
            lit(&dir.0.join("ca.pem")),
            lit(list)
        )
    };
    let (cert, key, _) = client_cert(ca, "spiffe://engram.test/stale", 101);
    let client = client_config(&ca.pem(), Some((&cert, &key)), false);
    assert!(
        is_refused(serve(&dir, &tls(&stale)), Arc::clone(&client)),
        "a revocation list past its nextUpdate admitted a handshake"
    );
    let refusal = handshake_refusal(&serving_for(&dir, &tls(&stale)), Arc::clone(&client));
    assert!(
        matches!(
            refusal,
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ExpiredRevocationList
                    | rustls::CertificateError::ExpiredRevocationListContext { .. }
            ))
        ),
        "the refusal does not name the revocation list's expiry: {refusal:?}"
    );
    // Reported by the boot that served it, before it refused anyone.
    let named = stale.display().to_string();
    assert!(
        lines
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|l| l.contains(&named) && l.contains("past its nextUpdate")),
        "the boot did not report the revocation list past its nextUpdate"
    );
    let mut s = connect(serve(&dir, &tls(&fresh)), client);
    a_session_is_answered(&mut s);
    assert!(
        !lines
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|l| l.contains(&fresh.display().to_string())),
        "a revocation list in date was reported"
    );
}

/// A TLS session resumed from its ticket is held to the revocation lists as
/// a new handshake is (remediation plan L1). rustls verifies nothing of the
/// client certificate a resumed session's ticket kept, so without that a
/// client resumed, for its ticket's life, the session of a certificate that
/// only a list now past its nextUpdate decides — which a new handshake
/// refuses. While the list is in date, the same client resumes and is
/// answered.
#[test]
fn a_resumed_tls_session_is_refused_once_its_revocation_list_is_stale() {
    let lines = logged();
    let (dir, ca) = setup("stale-resume");
    // The list's life covers the boot and two whole sessions, so it is
    // generous; a boot slow enough to spend it fails as the fixture's, below.
    let next_update = time::OffsetDateTime::now_utc() + time::Duration::seconds(20);
    let list = dir.write("soon.crl.pem", &crl_dated(ca, &[], date_time_ymd(2025, 1, 1), next_update));
    let addr = serve(
        &dir,
        &format!(
            "client_auth = \"required\"\nclient_ca = {}\ncrls = [{}]\n",
            lit(&dir.0.join("ca.pem")),
            lit(&list)
        ),
    );
    let (cert, key, _) = client_cert(ca, "spiffe://engram.test/resumed", 111);
    // One client configuration, so one session store: the second connection
    // offers the ticket the first was given.
    let client = client_config(&ca.pem(), Some((&cert, &key)), false);
    let mut first = connect(addr, Arc::clone(&client));
    a_session_is_answered(&mut first);
    drop(first);
    let mut early = connect(addr, Arc::clone(&client));
    a_session_is_answered(&mut early);
    assert!(
        early.negotiated().resumed,
        "the fixture: a connection with a ticket did not resume its session"
    );
    drop(early);
    assert!(
        std::time::SystemTime::now() < std::time::SystemTime::from(next_update),
        "the fixture: the boot and the first two sessions took the revocation list's whole life"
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
    assert!(
        resumed.negotiated().resumed,
        "the fixture: the second connection did not resume its session"
    );
    assert!(!answered, "a session resumed after its revocation list went stale was answered");
    // Refused by name: the server's log says it was a resumption, and why.
    assert!(
        lines
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|l| l.contains("a resumed TLS session from") && l.contains("past its nextUpdate")),
        "the refused resumption was not logged with its cause"
    );
}

/// A certificate the issuing authority `parent` signed for an authority of
/// its own, `name`, with `serial`, valid until `not_after`.
fn issuing_ca(parent: &Ca, name: &str, serial: u64, not_after: time::OffsetDateTime) -> Ca {
    issuing_ca_numbered(parent, name, SerialNumber::from(serial), not_after)
}

/// [`issuing_ca`], with `serial` as its certificate's serial number.
fn issuing_ca_numbered(parent: &Ca, name: &str, serial: SerialNumber, not_after: time::OffsetDateTime) -> Ca {
    let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    p.distinguished_name.push(DnType::CommonName, name);
    p.serial_number = Some(serial);
    p.not_after = not_after;
    CertifiedIssuer::signed_by(p, KeyPair::generate().expect("key"), parent).expect("intermediate")
}

/// A verified certificate's session ends, and is revoked, along the path its
/// chain verified through (remediation plan L1): it ends at the earliest
/// notAfter among the certificate and the intermediates on that path, and a
/// revocation list reloaded later that names either revokes it. An
/// intermediate the client sent that the path does not go through ends
/// nothing and revokes nothing.
#[test]
fn a_peer_certificate_ends_and_is_revoked_along_the_path_it_verified_through() {
    let (dir, root) = setup("path-ends");
    let ends = date_time_ymd(2090, 1, 1);
    let issuing = issuing_ca(root, "engram issuing ca", 61, ends);
    let elsewhere = ca("someone else's ca");
    let stray = issuing_ca(&elsewhere, "engram issuing ca", 62, date_time_ymd(2080, 1, 1));
    let (_, _, leaf) = client_cert(&issuing, "spiffe://engram.test/path", 63);
    let (_, _, direct) = client_cert(root, "spiffe://engram.test/direct", 64);
    // Every certificate's revocation decided by a list, as `crls` requires.
    let serving = |tag: &str, by_root: &[u64], by_issuing: &[u64]| {
        let lists = [crl(root, by_root), crl(&issuing, by_issuing), crl(&elsewhere, &[62])];
        let files: Vec<String> = lists
            .iter()
            .enumerate()
            .map(|(i, l)| lit(&dir.write(&format!("{tag}-{i}.crl.pem"), l)))
            .collect();
        serving_for(
            &dir,
            &format!(
                "client_auth = \"required\"\nclient_ca = {}\ncrls = [{}]\n",
                lit(&dir.0.join("ca.pem")),
                files.join(", ")
            ),
        )
    };
    let now = serving("now", &[], &[]);
    let p = now
        .peer(&[leaf.clone(), stray.der().clone(), issuing.der().clone()])
        .expect("parses");
    let last_ms = |t: time::OffsetDateTime| u64::try_from(t.unix_timestamp()).expect("after 1970") * 1000 + 999;
    assert!(p.root_spki_sha256.is_some(), "the fixture: the chain did not verify");
    assert_eq!(p.not_after_ms, Some(last_ms(ends)), "the session does not end with the intermediate it verified through");
    assert_eq!(p.chain_serials.len(), 2, "the certificate and the one intermediate on its path: {:?}", p.chain_serials);
    assert!(!now.revokes(&p), "a list that names nothing on the path revoked it");
    assert!(serving("intermediate", &[61], &[]).revokes(&p), "a reloaded list revoking its intermediate did not revoke it");
    assert!(serving("leaf", &[], &[63]).revokes(&p), "a reloaded list revoking the certificate did not revoke it");

    let d = now.peer(&[direct]).expect("parses");
    assert_eq!(d.chain_serials.len(), 1, "a certificate its root issued is named by itself alone");
    assert!(
        d.not_after_ms.is_some_and(|t| t > last_ms(ends)),
        "a certificate its root issued ends with something it did not verify through"
    );
}

/// A session a client certificate authenticated ends at the certificate's
/// notAfter (remediation plan L1). Its statements run while the certificate
/// is valid; the first after it has expired is refused as an expired
/// credential, on the connection the handshake admitted, which is still
/// open.
///
/// Refused by the principal's own expiry, which a statement boundary asks
/// first: the connection's client certificate, asked after it, ends the
/// session at the same instant, and its refusal says so in words of its own
/// (`this connection's client certificate has expired`). Holding the code
/// alone, this test passed with the principal's expiry taken out, since the
/// connection's check refused the statement with the same code
/// (ledger L-1661).
#[test]
fn a_certificate_session_ends_at_its_not_after() {
    let (dir, ca) = setup("not-after");
    let spiffe = "spiffe://engram.test/ns/prod/sa/short-lived";
    let addr = serve_authenticated(
        &dir,
        &readers(&[spiffe]),
        &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    // The server is up, so the certificate's few seconds are not spent on
    // its boot.
    assert!(
        is_refused(addr, client_config(&ca.pem(), None, false)),
        "the fixture: a client without a certificate was admitted"
    );
    let not_after = time::OffsetDateTime::now_utc() + time::Duration::seconds(6);
    let (cert, key) = client_cert_until(ca, spiffe, 81, not_after);
    let mut s = connect(addr, client_config(&ca.pem(), Some((&cert, &key)), false));
    assert_eq!(
        logon_and_run(&mut s, BTreeMap::new(), "RETURN 1"),
        0x70,
        "the certificate's session did not run while the certificate is valid"
    );
    assert_eq!(read_tags(&mut s, 2), vec![0x71, 0x70], "the RECORD and the PULL's SUCCESS");
    // Past the last second the certificate is valid in.
    let past = std::time::SystemTime::from(not_after) + Duration::from_millis(1500);
    while std::time::SystemTime::now() < past {
        std::thread::sleep(Duration::from_millis(100));
    }
    let (tag, code, said) = reply_to(&mut s, "RETURN 1");
    assert_eq!(
        (tag, code.as_str()),
        (0x7F, "Neo.ClientError.Security.TokenExpired"),
        "the session outlived its certificate's notAfter: {said}"
    );
    assert_eq!(
        said, "the credential has expired",
        "the session was ended by its connection's certificate, not by its principal's own expiry"
    );
}

/// How long a stream keeps draining after its session's credential expires
/// is the operator's to lower (the owner's decision of 2026-10-17, item 65):
/// `[limits] expired_stream_drain_secs = 0` stops a stream at the expiry, so
/// a PULL after it is refused, `TokenExpired`, and the rows are let go. Under
/// the default the same stream drains: its client reads the rest. A
/// certificate's session expires at its notAfter, as a token's at its
/// expiry.
#[test]
fn with_the_expired_stream_setting_at_0_a_stream_stops_at_its_credentials_expiry() {
    let spiffe = "spiffe://engram.test/ns/prod/sa/streaming";
    let pull = |s: &mut Tls, n: i64| {
        let mut m = BTreeMap::new();
        m.insert("n".to_string(), Value::Int(n));
        s.write_all(&msg(0x3F, vec![Pack::Value(Value::Map(m))])).expect("pull");
    };
    // A server with `limits`, and a session of a certificate that expires in
    // a few seconds, with a stream of five records of which it has read two.
    let streaming = |tag: &str, limits: &str, serial: u64| {
        let (dir, ca) = setup(tag);
        let addr = serve_patient(
            &dir,
            &format!("{}{limits}", readers(&[spiffe])),
            &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
        );
        assert!(
            is_refused(addr, client_config(&ca.pem(), None, false)),
            "the fixture: a client without a certificate was admitted"
        );
        let not_after = time::OffsetDateTime::now_utc() + time::Duration::seconds(6);
        let (cert, key) = client_cert_until(ca, spiffe, serial, not_after);
        let mut s = connect(addr, client_config(&ca.pem(), Some((&cert, &key)), false));
        logon_by_certificate(&mut s);
        s.write_all(&msg(
            0x10,
            vec![Pack::Value(Value::Str("UNWIND range(1, 5) AS x RETURN x".into())), empty(), empty()],
        ))
        .expect("run");
        assert_eq!(read_tags(&mut s, 1), vec![0x70], "the RUN");
        pull(&mut s, 2);
        assert_eq!(read_tags(&mut s, 3), vec![0x71, 0x71, 0x70], "two RECORDs and the PULL's SUCCESS");
        (dir, s, not_after)
    };
    let (_stopped_dir, mut stopped, stops_at) = streaming("drain-0", "[limits]\nexpired_stream_drain_secs = 0\n", 161);
    let (_drained_dir, mut drained, drains_from) = streaming("drain-default", "", 162);
    // Past the later of the two certificates' last second: each stream is
    // pulled after its own credential has expired, so it is the default's
    // drain that lets the second be read, not a certificate still valid.
    let past = std::time::SystemTime::from(stops_at.max(drains_from)) + Duration::from_millis(1500);
    while std::time::SystemTime::now() < past {
        std::thread::sleep(Duration::from_millis(100));
    }
    pull(&mut stopped, -1);
    let (tag, code, said) = next_message(&mut stopped);
    assert_eq!(
        (tag, code.as_str()),
        (0x7F, "Neo.ClientError.Security.TokenExpired"),
        "with the drain at 0, a stream was read past its credential's expiry: {said}"
    );
    pull(&mut drained, -1);
    assert_eq!(
        read_tags(&mut drained, 4),
        vec![0x71, 0x71, 0x71, 0x70],
        "under the default, a stream opened before its credential expired did not drain after it"
    );
}

/// A certificate a reloaded revocation list revokes is refused at its
/// session's next statement (remediation plan L1), on the connection the
/// handshake admitted before the list named it, by a refusal that says so.
/// A connection admitted before the reload that has not logged on yet is
/// refused its LOGON, whatever it presents: before a password it offers is
/// checked, so the refusal says nothing of whether the password was right.
/// Its sibling, which the list does not name, runs on.
#[test]
fn a_certificate_revoked_by_a_reloaded_crl_is_refused_at_its_next_statement() {
    let (dir, ca) = setup("crl-reload");
    let list = dir.write("reloaded.crl.pem", &crl(ca, &[]));
    let tls = format!(
        "client_auth = \"required\"\nclient_ca = {}\ncrls = [{}]\nreload_interval_secs = 1\n",
        lit(&dir.0.join("ca.pem")),
        lit(&list)
    );
    let (doomed_id, kept_id) = ("spiffe://engram.test/revoked-later", "spiffe://engram.test/kept");
    // Patient: the reload is waited on for up to half a minute, and the
    // connections opened before it must outlast the wait.
    let addr = serve_patient(&dir, &readers(&[doomed_id, kept_id]), &tls);
    let (cert, key, _) = client_cert(ca, doomed_id, 91);
    let doomed_client = client_config(&ca.pem(), Some((&cert, &key)), false);
    let (cert, key, _) = client_cert(ca, kept_id, 92);
    let kept_client = client_config(&ca.pem(), Some((&cert, &key)), false);

    let mut doomed = connect(addr, Arc::clone(&doomed_client));
    assert_eq!(logon_and_run(&mut doomed, BTreeMap::new(), "RETURN 1"), 0x70, "before the list names it");
    assert_eq!(read_tags(&mut doomed, 2), vec![0x71, 0x70]);
    let mut kept = connect(addr, kept_client);
    assert_eq!(logon_and_run(&mut kept, BTreeMap::new(), "RETURN 1"), 0x70, "its sibling");
    assert_eq!(read_tags(&mut kept, 2), vec![0x71, 0x70]);
    // Admitted, and not yet logged on.
    let admitted = || {
        let mut s = connect(addr, Arc::clone(&doomed_client));
        s.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
        let mut v = [0u8; 4];
        s.read_exact(&mut v).expect("version in");
        s.write_all(&msg(0x01, vec![empty()])).expect("hello");
        assert_eq!(read_tags(&mut s, 1), vec![0x70], "HELLO succeeded");
        s
    };
    let mut waiting = admitted();
    let mut guessing = admitted();

    dir.write("reloaded.crl.pem", &crl(ca, &[91]));
    // The reload has landed once a new handshake with the certificate is
    // refused.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !is_refused(addr, Arc::clone(&doomed_client)) {
        assert!(std::time::Instant::now() < deadline, "the reloaded list was never served");
        std::thread::sleep(Duration::from_millis(200));
    }

    let (tag, _, said) = reply_to(&mut doomed, "RETURN 1");
    assert_eq!(tag, 0x7F, "a certificate a reloaded list revokes kept its session");
    assert!(said.contains("certificate") && said.contains("revoked"), "the refusal does not say why: {said}");
    assert_eq!(
        reply_to(&mut kept, "RETURN 1").0,
        0x70,
        "the session of a certificate the list does not name was ended"
    );
    waiting.write_all(&msg(0x6A, vec![empty()])).expect("logon");
    let (tag, _, said) = next_message(&mut waiting);
    assert_eq!(tag, 0x7F, "a certificate a reloaded list revokes logged on");
    assert!(said.contains("certificate") && said.contains("revoked"), "the refusal does not say why: {said}");
    let mut basic = BTreeMap::new();
    basic.insert("scheme".to_string(), Value::Str("basic".into()));
    basic.insert("principal".to_string(), Value::Str("someone".into()));
    basic.insert("credentials".to_string(), Value::Str("a guess".into()));
    guessing.write_all(&msg(0x6A, vec![Pack::Value(Value::Map(basic))])).expect("logon");
    let (tag, _, said) = next_message(&mut guessing);
    assert_eq!(tag, 0x7F, "a connection whose certificate a reloaded list revokes logged on with a password");
    assert!(
        said.contains("certificate") && said.contains("revoked"),
        "a password offered on a connection whose certificate is revoked was checked: {said}"
    );
}

/// A statement that runs for longer than any test waits: 2.7 × 10¹⁰ rows of
/// a product of three lists, none of which satisfies its filter, so it holds
/// its worker and answers nothing until it is stopped.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

/// A certificate a reloaded revocation list revokes stops the statement its
/// session is running, and lets go of the results its session holds
/// unpulled, as an expired credential's do (the owner's decision of
/// 2026-10-17, item 62): the watchdog asks the lists serving now of every
/// statement and every held result whose connection presented a
/// certificate, without waiting for the session's next statement, which a
/// session running one long statement, or one that never pulls, never
/// reaches. The statement is told why; a PULL of the result after its
/// release is told why. Its sibling, which the list does not name, keeps its
/// result.
#[test]
fn a_statement_of_a_certificate_a_reloaded_crl_revokes_is_stopped_and_its_held_results_released() {
    let (dir, ca) = setup("crl-stops");
    let list = dir.write("reloaded.crl.pem", &crl(ca, &[]));
    let tls = format!(
        "client_auth = \"required\"\nclient_ca = {}\ncrls = [{}]\nreload_interval_secs = 1\n",
        lit(&dir.0.join("ca.pem")),
        lit(&list)
    );
    let (doomed_id, kept_id) = ("spiffe://engram.test/stopped-when-revoked", "spiffe://engram.test/kept-running");
    let addr = serve_patient(&dir, &readers(&[doomed_id, kept_id]), &tls);
    let (cert, key, _) = client_cert(ca, doomed_id, 151);
    let doomed_client = client_config(&ca.pem(), Some((&cert, &key)), false);
    let (cert, key, _) = client_cert(ca, kept_id, 152);
    let kept_client = client_config(&ca.pem(), Some((&cert, &key)), false);
    let pull_all = || {
        let mut pull = BTreeMap::new();
        pull.insert("n".to_string(), Value::Int(-1));
        msg(0x3F, vec![Pack::Value(Value::Map(pull))])
    };
    let run = |q: &str| msg(0x10, vec![Pack::Value(Value::Str(q.into())), empty(), empty()]);

    // A session running a statement that does not end by itself.
    let mut running = connect(addr, Arc::clone(&doomed_client));
    logon_by_certificate(&mut running);
    running.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    let mut slow = run(SLOW);
    slow.extend(pull_all());
    running.write_all(&slow).expect("run");
    // Sessions holding results they have not pulled: the RUN is answered,
    // and its rows wait.
    let holding = |client: &Arc<rustls::ClientConfig>| {
        let mut s = connect(addr, Arc::clone(client));
        logon_by_certificate(&mut s);
        s.write_all(&run("UNWIND range(1, 5) AS x RETURN x")).expect("run");
        let (tag, _, said) = next_message(&mut s);
        assert_eq!(tag, 0x70, "the RUN was refused: {said}");
        s
    };
    let mut doomed = holding(&doomed_client);
    let mut kept = holding(&kept_client);

    dir.write("reloaded.crl.pem", &crl(ca, &[151]));
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !is_refused(addr, Arc::clone(&doomed_client)) {
        assert!(std::time::Instant::now() < deadline, "the reloaded list was never served");
        std::thread::sleep(Duration::from_millis(200));
    }

    match try_reply(&mut running) {
        Ok((0x7F, meta)) => {
            let said = match meta.get("message") {
                Some(Value::Str(m)) => m.clone(),
                _ => String::new(),
            };
            assert!(
                said.contains("certificate") && said.contains("revoked"),
                "the statement was stopped without saying its certificate was revoked: {said}"
            );
        }
        Ok((tag, meta)) => panic!("the statement was answered 0x{tag:02X} {meta:?}, not stopped"),
        Err(e) => panic!(
            "a statement of a certificate a reloaded list revokes ran on, unanswered, for 30 seconds: {e}"
        ),
    }
    // The watchdog's sweeps run a tenth of a second apart; the result's
    // release is the same pass's as the statement's stop, or the next's.
    std::thread::sleep(Duration::from_secs(1));
    doomed.write_all(&pull_all()).expect("pull");
    let (tag, _, said) = next_message(&mut doomed);
    assert_eq!(tag, 0x7F, "a result a revoked certificate's session held was pulled after the revocation");
    assert!(
        said.contains("certificate") && said.contains("revoked") && said.contains("released"),
        "the PULL of a released result does not say why: {said}"
    );
    kept.write_all(&pull_all()).expect("pull");
    assert_eq!(
        read_tags(&mut kept, 6),
        vec![0x71, 0x71, 0x71, 0x71, 0x71, 0x70],
        "the result of a certificate the list does not name was released"
    );
}

/// A client certificate the handshake accepts and this server cannot read
/// is refused, not admitted with no identity (remediation plan L1). The
/// handshake reads a serial number leniently, as RFC 5280 asks of a
/// certificate's users; the server's reader takes one of at most 21 bytes.
/// A certificate it cannot read carried nothing into its session: no
/// notAfter to end it, nothing a reloaded revocation list could name, and
/// no chain to verify again when its TLS session resumed. Its twin with a
/// serial of 20 bytes is served.
#[test]
fn a_client_certificate_the_server_cannot_read_is_refused() {
    let lines = logged();
    let (dir, ca) = setup("unreadable");
    let addr = serve(
        &dir,
        &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    let ends = date_time_ymd(2090, 1, 1);
    let (cert, key, der) = client_cert_numbered(ca, "spiffe://engram.test/long-serial", serial_of(22), ends);
    assert!(
        engram_server::tls::peer_cert(&der).is_none(),
        "the fixture: the server reads a serial of 22 bytes"
    );
    assert!(
        is_refused(addr, client_config(&ca.pem(), Some((&cert, &key)), false)),
        "a client certificate the server cannot read was admitted"
    );
    assert!(
        lines
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|l| l.contains("a TLS connection from") && l.contains("cannot be read")),
        "the refusal was not logged with its cause"
    );
    let (cert, key, _) = client_cert_numbered(ca, "spiffe://engram.test/serial", serial_of(20), ends);
    let mut s = connect(addr, client_config(&ca.pem(), Some((&cert, &key)), false));
    a_session_is_answered(&mut s);
}

/// A chain whose path goes through an intermediate this server cannot read
/// is refused (remediation plan L1). Its session would end at the earliest
/// notAfter on its path, and the intermediate's is one the server cannot
/// read: admitted, the session outlived the intermediate. The same leaf
/// under a readable intermediate is served.
#[test]
fn a_chain_through_an_intermediate_the_server_cannot_read_is_refused() {
    let (dir, root) = setup("unreadable-path");
    let ends = date_time_ymd(2090, 1, 1);
    let tls = format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem")));
    let addr = serve(&dir, &tls);
    for (len, admitted) in [(22, false), (20, true)] {
        let issuing = issuing_ca_numbered(root, "engram issuing ca", serial_of(len), ends);
        let (cert, key, leaf) = client_cert_numbered(&issuing, "spiffe://engram.test/under", SerialNumber::from(301u64), ends);
        let p = serving_for(&dir, &tls).peer(&[leaf, issuing.der().clone()]).expect("the leaf parses");
        assert_eq!(
            p.root_spki_sha256.is_some(),
            admitted,
            "an intermediate with a serial of {len} bytes: the chain was named by its root"
        );
        let client = client_config(&root.pem(), Some((&format!("{cert}\n{}", issuing.pem()), &key)), false);
        if admitted {
            a_session_is_answered(&mut connect(addr, client));
        } else {
            assert!(
                is_refused(addr, client),
                "a chain through an intermediate the server cannot read was admitted"
            );
        }
    }
}

/// A server whose sessions do not authenticate (`[auth] mode = "off"`) and
/// whose `[tls]` requires a client certificate holds each connection to its
/// certificate at every statement (remediation plan L1): mutual TLS is the
/// only gate it has. A certificate a reloaded revocation list names, and one
/// past its notAfter, are refused at their sessions' next statement, each by
/// a refusal that names the certificate; a certificate the list does not
/// name runs on.
#[test]
fn a_connection_that_does_not_authenticate_is_held_to_its_certificate_at_each_statement() {
    let (dir, ca) = setup("unauthenticated-ends");
    let list = dir.write("reloaded.crl.pem", &crl(ca, &[]));
    let tls = format!(
        "client_auth = \"required\"\nclient_ca = {}\ncrls = [{}]\nreload_interval_secs = 1\n",
        lit(&dir.0.join("ca.pem")),
        lit(&list)
    );
    let addr = serve_patient(&dir, "[auth]\nmode = \"off\"\n", &tls);
    // The server is up, so the certificate's few seconds are not spent on
    // its boot.
    assert!(
        is_refused(addr, client_config(&ca.pem(), None, false)),
        "the fixture: a client without a certificate was admitted"
    );
    let not_after = time::OffsetDateTime::now_utc() + time::Duration::seconds(8);
    let (cert, key) = client_cert_until(ca, "spiffe://engram.test/short-lived", 201, not_after);
    let mut expiring = connect(addr, client_config(&ca.pem(), Some((&cert, &key)), false));
    a_session_is_answered(&mut expiring);
    let (cert, key, _) = client_cert(ca, "spiffe://engram.test/revoked-later", 202);
    let doomed_client = client_config(&ca.pem(), Some((&cert, &key)), false);
    let mut doomed = connect(addr, Arc::clone(&doomed_client));
    a_session_is_answered(&mut doomed);
    let (cert, key, _) = client_cert(ca, "spiffe://engram.test/kept", 203);
    let mut kept = connect(addr, client_config(&ca.pem(), Some((&cert, &key)), false));
    a_session_is_answered(&mut kept);
    assert!(
        std::time::SystemTime::now() < std::time::SystemTime::from(not_after),
        "the fixture: the three sessions took the short-lived certificate's whole life"
    );

    dir.write("reloaded.crl.pem", &crl(ca, &[202]));
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !is_refused(addr, Arc::clone(&doomed_client)) {
        assert!(std::time::Instant::now() < deadline, "the reloaded list was never served");
        std::thread::sleep(Duration::from_millis(200));
    }
    let past = std::time::SystemTime::from(not_after) + Duration::from_millis(1500);
    while std::time::SystemTime::now() < past {
        std::thread::sleep(Duration::from_millis(100));
    }

    let (tag, _, said) = reply_to(&mut doomed, "RETURN 1");
    assert_eq!(tag, 0x7F, "a certificate a reloaded list revokes kept running statements: {said}");
    assert!(said.contains("certificate") && said.contains("revoked"), "the refusal does not say why: {said}");
    let (tag, code, said) = reply_to(&mut expiring, "RETURN 1");
    assert_eq!(
        (tag, code.as_str()),
        (0x7F, "Neo.ClientError.Security.TokenExpired"),
        "a connection outlived its client certificate's notAfter: {said}"
    );
    assert!(said.contains("certificate") && said.contains("expired"), "the refusal does not say why: {said}");
    assert_eq!(
        reply_to(&mut kept, "RETURN 1").0,
        0x70,
        "the session of a certificate in date that no list names was ended"
    );
}

/// A result a session that does not authenticate holds unpulled is let go
/// once a reloaded revocation list names its connection's client
/// certificate, as an authenticated session's is (the owner's decision of
/// 2026-10-17, item 62; ledger L-1598): by the watchdog, without waiting for
/// the session's next statement, which a client that never pulls never
/// sends. Such sessions' results share one allowance, so the room the
/// revoked session's result took is room another session's result fits in
/// once it has gone. A PULL of it is told why.
#[test]
fn a_result_a_session_that_does_not_authenticate_holds_is_released_when_a_reloaded_crl_revokes_its_certificate() {
    let (dir, ca) = setup("unauthenticated-released");
    let list = dir.write("reloaded.crl.pem", &crl(ca, &[]));
    let tls = format!(
        "client_auth = \"required\"\nclient_ca = {}\ncrls = [{}]\nreload_interval_secs = 1\n",
        lit(&dir.0.join("ca.pem")),
        lit(&list)
    );
    // A mebibyte of unpulled results, which every session here shares.
    let addr = serve_patient(&dir, "[auth]\nmode = \"off\"\n\n[limits]\nunpulled_results_mb = 1\n", &tls);
    let (cert, key, _) = client_cert(ca, "spiffe://engram.test/revoked-holding", 221);
    let doomed_client = client_config(&ca.pem(), Some((&cert, &key)), false);
    let mut doomed = connect(addr, Arc::clone(&doomed_client));
    a_session_is_answered(&mut doomed);
    let (cert, key, _) = client_cert(ca, "spiffe://engram.test/kept-waiting", 222);
    let mut kept = connect(addr, client_config(&ca.pem(), Some((&cert, &key)), false));
    a_session_is_answered(&mut kept);
    // Rows of about a kilobyte: 700 of them take most of the allowance, and
    // 400 more do not fit beside them.
    let pad = "x".repeat(1_000);
    let run = |rows: usize| {
        let q = format!("UNWIND range(1, {rows}) AS x RETURN x, '{pad}' AS pad");
        msg(0x10, vec![Pack::Value(Value::Str(q)), empty(), empty()])
    };
    let reset = |s: &mut Tls| {
        s.write_all(&msg(0x0F, vec![])).expect("reset");
        assert_eq!(next_message(s).0, 0x70, "RESET");
    };
    const HELD: &str = "Neo.TransientError.General.MemoryPoolOutOfMemoryError";
    doomed.write_all(&run(700)).expect("run");
    let (tag, _, said) = next_message(&mut doomed);
    assert_eq!(tag, 0x70, "the RUN was refused: {said}");
    kept.write_all(&run(400)).expect("run");
    let (tag, code, said) = next_message(&mut kept);
    assert_eq!(
        (tag, code.as_str()),
        (0x7F, HELD),
        "the fixture: a result fit beside the one the doomed session holds: {said}"
    );
    reset(&mut kept);

    dir.write("reloaded.crl.pem", &crl(ca, &[221]));
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !is_refused(addr, Arc::clone(&doomed_client)) {
        assert!(std::time::Instant::now() < deadline, "the reloaded list was never served");
        std::thread::sleep(Duration::from_millis(200));
    }

    // The watchdog sweeps a tenth of a second apart.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        kept.write_all(&run(400)).expect("run");
        let (tag, code, said) = next_message(&mut kept);
        if tag == 0x70 {
            break;
        }
        assert_eq!((tag, code.as_str()), (0x7F, HELD), "{said}");
        assert!(
            std::time::Instant::now() < deadline,
            "the result a session that does not authenticate held unpulled was kept for ten seconds after a \
             reloaded list revoked its certificate: another session's result still does not fit beside it"
        );
        reset(&mut kept);
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    kept.write_all(&msg(0x3F, vec![Pack::Value(Value::Map(pull.clone()))])).expect("pull");
    let pulled = read_tags(&mut kept, 401);
    assert_eq!(
        (pulled.iter().filter(|t| **t == 0x71).count(), pulled.last()),
        (400, Some(&0x70)),
        "the result that fit once the revoked session's was released was not pulled whole"
    );
    doomed.write_all(&msg(0x3F, vec![Pack::Value(Value::Map(pull))])).expect("pull");
    let (tag, _, said) = next_message(&mut doomed);
    assert_eq!(tag, 0x7F, "a result a revoked certificate's session held was pulled after the revocation");
    assert!(
        said.contains("certificate") && said.contains("revoked") && said.contains("released"),
        "the PULL of a released result does not say why: {said}"
    );
}

/// A connection whose client certificate has passed its notAfter runs
/// nothing, whatever its session logged on with (remediation plan L1), as a
/// revoked one runs nothing: a new handshake with that certificate is
/// refused, and the connection the handshake admitted before is held to the
/// same. A session that logged on with a password is refused at its next
/// statement; the certificate's own session, ended there as an expired
/// credential, cannot log on again on its connection with a password.
#[test]
fn a_connection_whose_client_certificate_has_expired_runs_nothing_whatever_it_logged_on_with() {
    let (dir, ca) = setup("expired-connection");
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
        .expect("hash");
    let verifier = dir.write("pat.phc", &format!("{phc}\n"));
    let spiffe = "spiffe://engram.test/ns/prod/sa/short-lived";
    let auth = format!(
        "{}[[auth.local]]\nsubject = \"pat\"\nverifier = {}\nrealms = [1]\nroles = [\"reader\"]\n",
        readers(&[spiffe]),
        lit(&verifier)
    );
    let addr = serve_patient(
        &dir,
        &auth,
        &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    assert!(
        is_refused(addr, client_config(&ca.pem(), None, false)),
        "the fixture: a client without a certificate was admitted"
    );
    let not_after = time::OffsetDateTime::now_utc() + time::Duration::seconds(8);
    let (cert, key) = client_cert_until(ca, spiffe, 211, not_after);
    let client = client_config(&ca.pem(), Some((&cert, &key)), false);
    let password = || -> BTreeMap<String, Value> {
        [("scheme", "basic"), ("principal", "pat"), ("credentials", "pw")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), Value::Str(v.into())))
            .collect()
    };
    let mut certified = connect(addr, Arc::clone(&client));
    assert_eq!(logon_and_run(&mut certified, BTreeMap::new(), "RETURN 1"), 0x70, "the certificate's session");
    assert_eq!(read_tags(&mut certified, 2), vec![0x71, 0x70]);
    let mut by_password = connect(addr, client);
    assert_eq!(logon_and_run(&mut by_password, password(), "RETURN 1"), 0x70, "a password's session");
    assert_eq!(read_tags(&mut by_password, 2), vec![0x71, 0x70]);
    assert!(
        std::time::SystemTime::now() < std::time::SystemTime::from(not_after),
        "the fixture: the two sessions took the certificate's whole life"
    );
    let past = std::time::SystemTime::from(not_after) + Duration::from_millis(1500);
    while std::time::SystemTime::now() < past {
        std::thread::sleep(Duration::from_millis(100));
    }

    let (tag, code, said) = reply_to(&mut by_password, "RETURN 1");
    assert_eq!(
        (tag, code.as_str()),
        (0x7F, "Neo.ClientError.Security.TokenExpired"),
        "a password's session outlived its connection's client certificate: {said}"
    );
    assert!(said.contains("certificate") && said.contains("expired"), "the refusal does not say why: {said}");
    let (tag, code, said) = reply_to(&mut certified, "RETURN 1");
    assert_eq!(
        (tag, code.as_str()),
        (0x7F, "Neo.ClientError.Security.TokenExpired"),
        "the certificate's session outlived its notAfter: {said}"
    );
    // The PULL behind the refused RUN is ignored; RESET and LOGOFF are
    // answered, and a LOGON with a password on the same connection is not.
    assert_eq!(next_message(&mut certified).0, 0x7E, "the PULL behind the refused RUN");
    certified.write_all(&msg(0x0F, vec![])).expect("reset");
    assert_eq!(next_message(&mut certified).0, 0x70, "RESET");
    certified.write_all(&msg(0x6B, vec![])).expect("logoff");
    assert_eq!(next_message(&mut certified).0, 0x70, "LOGOFF");
    certified.write_all(&msg(0x6A, vec![Pack::Value(Value::Map(password()))])).expect("logon");
    let (tag, _, said) = next_message(&mut certified);
    assert_eq!(tag, 0x7F, "a connection whose client certificate has expired logged on with a password");
    assert!(said.contains("certificate") && said.contains("expired"), "the refusal does not say why: {said}");
}

/// The authentication lines of a server with a reader's grant for `spiffe`
/// and a local account `pat` whose password is `pw`, its verifier in `dir`.
fn readers_and_pat(dir: &Dir, spiffe: &str) -> String {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
        .expect("hash");
    let verifier = dir.write("pat.phc", &format!("{phc}\n"));
    format!(
        "{}[[auth.local]]\nsubject = \"pat\"\nverifier = {}\nrealms = [1]\nroles = [\"reader\"]\n",
        readers(&[spiffe]),
        lit(&verifier)
    )
}

/// A LOGON as `pat` with its password.
fn pats_password() -> BTreeMap<String, Value> {
    [("scheme", "basic"), ("principal", "pat"), ("credentials", "pw")]
        .into_iter()
        .map(|(k, v)| (k.to_string(), Value::Str(v.into())))
        .collect()
}

/// A statement running when its connection's client certificate passes its
/// notAfter is stopped then, whatever its session logged on with, and told
/// the certificate expired: a session that logged on with a password, and a
/// session on a server whose sessions do not authenticate, for which the
/// certificate is the only credential. The watchdog stopped such a
/// statement only when the certificate had logged its session on, so these
/// ran on to their end or their timeout, and only the session's next
/// statement was refused (ledger L-1743).
#[test]
fn a_statement_running_past_its_connections_certificate_not_after_is_stopped_whatever_its_session_logged_on_with() {
    let spiffe = "spiffe://engram.test/ns/prod/sa/running-out";
    let (by_password_dir, ca) = setup("expiring-under-a-password");
    let tls = |dir: &Dir| format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem")));
    let authenticating = serve_patient(&by_password_dir, &readers_and_pat(&by_password_dir, spiffe), &tls(&by_password_dir));
    let (unauthenticated_dir, _) = setup("expiring-unauthenticated");
    let unauthenticated = serve_patient(&unauthenticated_dir, "[auth]\nmode = \"off\"\n", &tls(&unauthenticated_dir));
    // Both servers are up, so the certificate's few seconds are not spent on
    // their boots.
    for addr in [authenticating, unauthenticated] {
        assert!(
            is_refused(addr, client_config(&ca.pem(), None, false)),
            "the fixture: a client without a certificate was admitted"
        );
    }
    let not_after = time::OffsetDateTime::now_utc() + time::Duration::seconds(8);
    let (cert, key) = client_cert_until(ca, spiffe, 231, not_after);
    let client = client_config(&ca.pem(), Some((&cert, &key)), false);
    let slow = || {
        let mut pull = BTreeMap::new();
        pull.insert("n".to_string(), Value::Int(-1));
        let mut m = msg(0x10, vec![Pack::Value(Value::Str(SLOW.into())), empty(), empty()]);
        m.extend(msg(0x3F, vec![Pack::Value(Value::Map(pull))]));
        m
    };
    let mut by_password = connect(authenticating, Arc::clone(&client));
    assert_eq!(logon_and_run(&mut by_password, pats_password(), "RETURN 1"), 0x70, "a password's session");
    assert_eq!(read_tags(&mut by_password, 2), vec![0x71, 0x70]);
    let mut not_authenticated = connect(unauthenticated, client);
    a_session_is_answered(&mut not_authenticated);
    for s in [&mut by_password, &mut not_authenticated] {
        s.write_all(&slow()).expect("run");
        s.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    }
    assert!(
        std::time::SystemTime::now() < std::time::SystemTime::from(not_after),
        "the fixture: the sessions took the certificate's whole life"
    );
    for (who, s) in [("a password's session", &mut by_password), ("a session that does not authenticate", &mut not_authenticated)] {
        match try_reply(s) {
            Ok((0x7F, meta)) => {
                let text = |k: &str| match meta.get(k) {
                    Some(Value::Str(m)) => m.clone(),
                    _ => String::new(),
                };
                let (code, said) = (text("code"), text("message"));
                assert_eq!(code, "Neo.ClientError.Security.TokenExpired", "{who}'s statement was stopped: {said}");
                assert!(
                    said.contains("certificate") && said.contains("expired"),
                    "{who}'s statement was stopped without saying its connection's certificate expired: {said}"
                );
            }
            Ok((tag, meta)) => panic!("{who}'s statement was answered 0x{tag:02X} {meta:?}, not stopped"),
            Err(e) => panic!(
                "{who}'s statement ran on, unanswered, for 30 seconds, past its connection's client certificate's \
                 notAfter: {e}"
            ),
        }
    }
}

/// A session that logged on with a password, on a connection whose client
/// certificate passes its notAfter, has the results it left unpulled held
/// to the certificate as to an expired credential: with
/// `expired_stream_drain_secs = 0`, a `PULL` after the notAfter is refused,
/// told the certificate expired, and the rows are let go. A `PULL` read them
/// until the session's next statement, since only the password's expiry
/// was asked of them (ledger L-1744).
#[test]
fn a_password_sessions_unpulled_results_end_at_its_connections_certificate_not_after() {
    let spiffe = "spiffe://engram.test/ns/prod/sa/holding";
    let (dir, ca) = setup("expiring-results");
    let addr = serve_patient(
        &dir,
        &format!("{}\n[limits]\nexpired_stream_drain_secs = 0\n", readers_and_pat(&dir, spiffe)),
        &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    assert!(
        is_refused(addr, client_config(&ca.pem(), None, false)),
        "the fixture: a client without a certificate was admitted"
    );
    let not_after = time::OffsetDateTime::now_utc() + time::Duration::seconds(6);
    let (cert, key) = client_cert_until(ca, spiffe, 232, not_after);
    let mut s = connect(addr, client_config(&ca.pem(), Some((&cert, &key)), false));
    assert_eq!(logon_and_run(&mut s, pats_password(), "RETURN 1"), 0x70, "a password's session");
    assert_eq!(read_tags(&mut s, 2), vec![0x71, 0x70]);
    let pull = |s: &mut Tls, n: i64| {
        let mut m = BTreeMap::new();
        m.insert("n".to_string(), Value::Int(n));
        s.write_all(&msg(0x3F, vec![Pack::Value(Value::Map(m))])).expect("pull");
    };
    s.write_all(&msg(
        0x10,
        vec![Pack::Value(Value::Str("UNWIND range(1, 5) AS x RETURN x".into())), empty(), empty()],
    ))
    .expect("run");
    assert_eq!(read_tags(&mut s, 1), vec![0x70], "the RUN");
    pull(&mut s, 2);
    assert_eq!(read_tags(&mut s, 3), vec![0x71, 0x71, 0x70], "two RECORDs and the PULL's SUCCESS");
    assert!(
        std::time::SystemTime::now() < std::time::SystemTime::from(not_after),
        "the fixture: the session took the certificate's whole life"
    );
    let past = std::time::SystemTime::from(not_after) + Duration::from_millis(1500);
    while std::time::SystemTime::now() < past {
        std::thread::sleep(Duration::from_millis(100));
    }
    pull(&mut s, -1);
    let (tag, code, said) = next_message(&mut s);
    assert_eq!(
        (tag, code.as_str()),
        (0x7F, "Neo.ClientError.Security.TokenExpired"),
        "a password's session read its results past its connection's client certificate's notAfter: {said}"
    );
    assert!(
        said.contains("certificate") && said.contains("expired") && said.contains("released"),
        "the refused PULL does not say the connection's certificate expired: {said}"
    );
}

// ─── Resumed TLS sessions, and clients before Bolt 5.1 ──────────────────────

/// `tls`, the lines under `[tls]`, followed by the keys and the audit trail
/// a server needs to keep a record, exported as JSON lines: the text to
/// serve under `[tls]`, and the file the export is written to.
fn audited(dir: &Dir, tls: &str) -> (String, PathBuf) {
    for d in ["conf", "audit", "beacons"] {
        std::fs::create_dir_all(dir.0.join(d)).expect("dir");
    }
    let jsonl = dir.0.join("audit.jsonl");
    let text = format!(
        "{tls}\n[keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n",
        lit_path(&dir.0.join("conf/keystore")),
        lit_path(&dir.0.join("conf/unlock")),
        lit_path(&dir.0.join("audit")),
        lit_path(&dir.0.join("beacons/b")),
        lit_path(&jsonl),
    );
    (text, jsonl)
}

/// The value of `name` in an exported line, if the line has one.
fn field_of<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("\"{name}\":");
    let rest = &line[line.find(&key)? + key.len()..];
    let end = match rest.strip_prefix('"') {
        Some(quoted) => quoted.find('"').map_or(rest.len(), |i| i + 2),
        None => rest.find([',', '}']).unwrap_or(rest.len()),
    };
    Some(rest[..end].trim_matches('"'))
}

/// The subject and the method of each of the first `n` successful LOGONs
/// the audit trail records, in the order it recorded them, once they have
/// been exported to `jsonl`.
fn logons(jsonl: &Path, n: usize) -> Vec<(String, String)> {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let text = std::fs::read_to_string(jsonl).unwrap_or_default();
        let found: Vec<(String, String)> = text
            .lines()
            .filter(|l| l.ends_with('}') && l.contains("\"event\":\"auth_succeeded\""))
            .map(|l| {
                let named = |k: &str| field_of(l, k).unwrap_or_default().to_string();
                (named("subject"), named("method"))
            })
            .collect();
        if found.len() >= n {
            return found.into_iter().take(n).collect();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{} of {n} successful LOGONs were exported:\n{text}",
            found.len()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Negotiate and HELLO, then LOGON presenting nothing but the connection's
/// client certificate, asserting each succeeds.
fn logon_by_certificate(s: &mut Tls) {
    s.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version in");
    s.write_all(&msg(0x01, vec![empty()])).expect("hello");
    assert_eq!(read_tags(s, 1), vec![0x70], "HELLO succeeded");
    s.write_all(&msg(0x6A, vec![empty()])).expect("logon");
    let (tag, _, said) = next_message(s);
    assert_eq!(tag, 0x70, "a LOGON presenting the connection's client certificate was refused: {said}");
}

/// A TLS session resumed from its ticket keeps its client identity
/// (remediation plan L1). rustls takes a resumed session's client chain
/// from its ticket, and it is that chain the connection presents: a LOGON
/// offering nothing else is the principal its certificate is bound to, as
/// on the full handshake the ticket came from, and its statements run with
/// that principal's grants. So over TLS 1.3's tickets and TLS 1.2's, for
/// two clients whose sessions are open at once, each resuming its own: the
/// audit trail's record of every LOGON, each made before the next
/// connection opens, names the principal of the certificate its connection
/// presented, by certificate.
#[test]
fn a_resumed_tls_session_keeps_its_client_identity() {
    let (dir, ca) = setup("resumed-identity");
    let ids = ["spiffe://engram.test/ns/prod/sa/one", "spiffe://engram.test/ns/prod/sa/two"];
    let (tls, jsonl) = audited(
        &dir,
        &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    let addr = serve_authenticated(&dir, &readers(&ids), &tls);
    // Each LOGON in turn: which client, over which version, resumed or not.
    let mut opened = Vec::new();
    let mut open = Vec::new();
    for (tls12, serial) in [(false, 121), (true, 123)] {
        // One configuration, so one session store, for each certificate.
        let clients: Vec<Arc<rustls::ClientConfig>> = (0..ids.len())
            .map(|i| {
                let (cert, key, _) = client_cert(ca, ids[i], serial + i as u64);
                client_config(&ca.pem(), Some((&cert, &key)), tls12)
            })
            .collect();
        // Each client's full handshake, then, while both are open, each
        // client's resumed one.
        for resuming in [false, true] {
            for (i, client) in clients.iter().enumerate() {
                let mut s = connect(addr, Arc::clone(client));
                logon_by_certificate(&mut s);
                let negotiated = s.negotiated();
                assert_eq!(
                    negotiated.resumed, resuming,
                    "the fixture: TLS 1.2 only {tls12}, client {i}, resuming {resuming}: the handshake was {negotiated:?}"
                );
                let (tag, _, said) = reply_to(&mut s, "MATCH (n) RETURN count(n)");
                assert_eq!(tag, 0x70, "the principal's read of its realm was refused: {said}");
                assert_eq!(read_tags(&mut s, 2), vec![0x71, 0x70], "the RECORD and the PULL's SUCCESS");
                opened.push((tls12, resuming, i));
                open.push(s);
            }
        }
    }
    for ((tls12, resumed, i), logon) in opened.iter().zip(logons(&jsonl, opened.len())) {
        assert_eq!(
            logon,
            (format!("workload-{i}"), "certificate".to_string()),
            "TLS 1.2 only {tls12}, resumed {resumed}: client {i} logged on as someone other than its \
             certificate's principal"
        );
    }
}

/// A certificate a reloaded revocation list revokes resumes nothing
/// (remediation plan L1). A session it resumed before the reload is refused
/// at its next statement, and a connection it resumed that has not logged
/// on yet is refused its LOGON, each by a refusal that names the
/// revocation: the certificate the ticket kept is the connection's, and is
/// asked of the lists serving now. A ticket it was given before the reload
/// opens no connection after it. Its sibling, which the list does not name,
/// runs on in the session it resumed, and is served again.
#[test]
fn a_certificate_revoked_by_a_reloaded_crl_cannot_resume() {
    let (dir, ca) = setup("crl-resume");
    let list = dir.write("reloaded.crl.pem", &crl(ca, &[]));
    let tls = format!(
        "client_auth = \"required\"\nclient_ca = {}\ncrls = [{}]\nreload_interval_secs = 1\n",
        lit(&dir.0.join("ca.pem")),
        lit(&list)
    );
    let (doomed_id, kept_id) = ("spiffe://engram.test/resumed-then-revoked", "spiffe://engram.test/resumed-and-kept");
    // Patient: the reload is waited on for up to half a minute, and the
    // connections opened before it must outlast the wait.
    let addr = serve_patient(&dir, &readers(&[doomed_id, kept_id]), &tls);
    let (cert, key, _) = client_cert(ca, doomed_id, 131);
    // A configuration of its own has no ticket to offer: a full handshake.
    let fresh = || client_config(&ca.pem(), Some((&cert, &key)), false);
    let doomed_client = fresh();
    let (cert, key, _) = client_cert(ca, kept_id, 132);
    let kept_client = client_config(&ca.pem(), Some((&cert, &key)), false);

    // A session, and then the session resumed from its ticket, logged on.
    let resumed = |client: &Arc<rustls::ClientConfig>| {
        let mut full = connect(addr, Arc::clone(client));
        a_session_is_answered(&mut full);
        drop(full);
        let mut s = connect(addr, Arc::clone(client));
        a_session_is_answered(&mut s);
        assert!(
            s.negotiated().resumed,
            "the fixture: a connection with a ticket did not resume its session"
        );
        s
    };
    let mut doomed = resumed(&doomed_client);
    let mut kept = resumed(&kept_client);
    // Resumed, and not yet logged on.
    let mut waiting = connect(addr, Arc::clone(&doomed_client));
    waiting.write_all(&DRIVER_HANDSHAKE).expect("handshake out");
    let mut v = [0u8; 4];
    waiting.read_exact(&mut v).expect("version in");
    waiting.write_all(&msg(0x01, vec![empty()])).expect("hello");
    assert_eq!(read_tags(&mut waiting, 1), vec![0x70], "HELLO succeeded");
    assert!(
        waiting.negotiated().resumed,
        "the fixture: the connection waiting to log on did not resume its session"
    );

    dir.write("reloaded.crl.pem", &crl(ca, &[131]));
    // The reload has landed once a full handshake with the certificate is
    // refused.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !is_refused(addr, fresh()) {
        assert!(std::time::Instant::now() < deadline, "the reloaded list was never served");
        std::thread::sleep(Duration::from_millis(200));
    }

    let (tag, _, said) = reply_to(&mut doomed, "RETURN 1");
    assert_eq!(tag, 0x7F, "a certificate a reloaded list revokes kept the session it resumed: {said}");
    assert!(said.contains("certificate") && said.contains("revoked"), "the refusal does not say why: {said}");
    waiting.write_all(&msg(0x6A, vec![empty()])).expect("logon");
    let (tag, _, said) = next_message(&mut waiting);
    assert_eq!(tag, 0x7F, "a certificate a reloaded list revokes logged on in a session it resumed");
    assert!(said.contains("certificate") && said.contains("revoked"), "the refusal does not say why: {said}");
    let mut again = connect(addr, doomed_client);
    let answered = again.write_all(&DRIVER_HANDSHAKE).is_ok() && {
        let mut v = [0u8; 4];
        again.read_exact(&mut v).is_ok()
    };
    assert!(
        !answered,
        "a certificate a reloaded list revokes opened a connection with a ticket it was given before the reload"
    );
    assert_eq!(
        reply_to(&mut kept, "RETURN 1").0,
        0x70,
        "the resumed session of a certificate the list does not name was ended"
    );
    // Its ticket, issued before the reload, still resumes: the reload keeps
    // the keys tickets are sealed under (the owner's decision of 2026-10-17,
    // item 67), and the chain the ticket kept is held to the lists serving
    // now, which do not name it.
    let mut again = connect(addr, kept_client);
    a_session_is_answered(&mut again);
    assert!(
        again.negotiated().resumed,
        "a ticket issued before the revocation list's reload did not resume after it: the reload made every \
         client's next connection a full handshake"
    );
}

/// A TLS session ticket issued before the server's certificate is replaced
/// resumes after the reload that serves the replacement (the owner's
/// decision of 2026-10-17, item 67): a reload keeps the keys tickets are
/// sealed under, so a renewal — or a revocation list refreshed every hour —
/// does not make every reconnecting driver's next connection a full
/// handshake. A client with no ticket is served the new certificate.
#[test]
fn a_session_ticket_issued_before_a_certificate_reload_resumes_after_it() {
    let (dir, ca) = setup("ticket-reload");
    let (host, handle, addr) = serve_watched(&dir, "reload_interval_secs = 1\n");
    let client = client_config(&ca.pem(), None, false);
    let mut first = connect(addr, Arc::clone(&client));
    a_session_is_answered(&mut first);
    let served = first.negotiated().server_chain[0].clone();
    drop(first);

    let ctl = host.control();
    let before = ctl.tls_reloads();
    let (chain, key) = server_cert(ca, "server renewed");
    dir.write("server.pem", &chain);
    dir.write("server.key", &key);
    let seen = ctl.wait_for_tls_reload(RELOAD_WAIT, |r| r.loaded > before.loaded);
    assert!(seen.loaded > before.loaded, "the renewal was never loaded within {RELOAD_WAIT:?}");

    let mut resumed = connect(addr, client);
    a_session_is_answered(&mut resumed);
    assert!(
        resumed.negotiated().resumed,
        "a ticket issued before the certificate's reload did not resume after it"
    );
    let mut fresh = connect(addr, client_config(&ca.pem(), None, false));
    a_session_is_answered(&mut fresh);
    assert!(!fresh.negotiated().resumed, "the fixture: a client with no ticket resumed");
    assert_ne!(fresh.negotiated().server_chain[0], served, "the renewal was loaded but not served");
    handle.shutdown(Duration::from_secs(10));
    host.shutdown(Duration::from_secs(10));
}

/// A TLS session resumed from its ticket ends at its certificate's notAfter,
/// as the session of a full handshake does (remediation plan L1): the
/// certificate the ticket kept carries its end into the session, and the
/// first statement after it is refused as an expired credential. A ticket
/// offered once the certificate has expired resumes its TLS session, whose
/// chain rustls verifies nothing of, and opens no connection: the chain is
/// verified again once the handshake is done, and the refusal is logged
/// with its cause.
#[test]
fn a_resumed_tls_session_ends_at_its_certificates_not_after() {
    let lines = logged();
    let (dir, ca) = setup("resumed-not-after");
    let spiffe = "spiffe://engram.test/ns/prod/sa/resumed-short-lived";
    let addr = serve_patient(
        &dir,
        &readers(&[spiffe]),
        &format!("client_auth = \"required\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    // The server is up, so the certificate's few seconds are not spent on
    // its boot.
    assert!(
        is_refused(addr, client_config(&ca.pem(), None, false)),
        "the fixture: a client without a certificate was admitted"
    );
    let not_after = time::OffsetDateTime::now_utc() + time::Duration::seconds(8);
    let (cert, key) = client_cert_until(ca, spiffe, 141, not_after);
    let client = client_config(&ca.pem(), Some((&cert, &key)), false);
    let mut full = connect(addr, Arc::clone(&client));
    a_session_is_answered(&mut full);
    drop(full);
    let mut resumed = connect(addr, Arc::clone(&client));
    a_session_is_answered(&mut resumed);
    assert!(
        resumed.negotiated().resumed,
        "the fixture: a connection with a ticket did not resume its session"
    );
    assert!(
        std::time::SystemTime::now() < std::time::SystemTime::from(not_after),
        "the fixture: the two sessions took the certificate's whole life"
    );
    let past = std::time::SystemTime::from(not_after) + Duration::from_millis(1500);
    while std::time::SystemTime::now() < past {
        std::thread::sleep(Duration::from_millis(100));
    }

    let (tag, code, said) = reply_to(&mut resumed, "RETURN 1");
    assert_eq!(
        (tag, code.as_str()),
        (0x7F, "Neo.ClientError.Security.TokenExpired"),
        "a resumed session outlived its certificate's notAfter: {said}"
    );
    let mut late = connect(addr, client);
    let answered = late.write_all(&DRIVER_HANDSHAKE).is_ok() && {
        let mut v = [0u8; 4];
        late.read_exact(&mut v).is_ok()
    };
    assert!(
        late.negotiated().resumed,
        "the fixture: the connection after the notAfter did not resume its session"
    );
    assert!(!answered, "a session resumed after its certificate's notAfter was answered");
    assert!(
        lines
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|l| l.contains("a resumed TLS session from") && l.contains("has expired")),
        "the refused resumption was not logged with its cause"
    );
}

/// The Bolt 5.0 offer alone: a client from before LOGON, which arrived in
/// 5.1.
const BOLT_5_0: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// A client before Bolt 5.1 authenticates by its client certificate in its
/// HELLO, which is where such a client authenticates: a HELLO carrying no
/// password, as a driver sends one over mutual TLS, binds the principal the
/// certificate is bound to. Its statements run with that principal's
/// grants, and the audit trail records the LOGON as that principal's, by
/// certificate. The same HELLO from a client that presented no certificate
/// opens no session.
#[test]
fn a_pre_5_1_client_authenticates_by_certificate_in_hello() {
    let (dir, ca) = setup("pre-5-1");
    let spiffe = "spiffe://engram.test/ns/legacy/sa/driver";
    let (tls, jsonl) = audited(
        &dir,
        &format!("client_auth = \"optional\"\nclient_ca = {}\n", lit(&dir.0.join("ca.pem"))),
    );
    let addr = serve_authenticated(&dir, &readers(&[spiffe]), &tls);
    // Negotiate 5.0 and send its HELLO: the reply.
    let hello = |s: &mut Tls| {
        s.write_all(&BOLT_5_0).expect("handshake out");
        let mut v = [0u8; 4];
        s.read_exact(&mut v).expect("version in");
        assert_eq!(v, [0, 0, 0, 5], "negotiated Bolt 5.0");
        let extras: BTreeMap<String, Value> = [("user_agent", "neo4j-java/5.0"), ("scheme", "none")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), Value::Str(v.into())))
            .collect();
        s.write_all(&msg(0x01, vec![Pack::Value(Value::Map(extras))])).expect("hello");
        next_reply(s)
    };
    let (cert, key, _) = client_cert(ca, spiffe, 151);
    let mut s = connect(addr, client_config(&ca.pem(), Some((&cert, &key)), false));
    let (tag, meta) = hello(&mut s);
    assert_eq!(tag, 0x70, "a Bolt 5.0 HELLO over mutual TLS did not authenticate by its certificate: {meta:?}");
    let (tag, _, said) = reply_to(&mut s, "MATCH (n) RETURN count(n)");
    assert_eq!(tag, 0x70, "the certificate's principal's read of its realm was refused: {said}");
    assert_eq!(read_tags(&mut s, 2), vec![0x71, 0x70], "the RECORD and the PULL's SUCCESS");
    assert_eq!(
        logons(&jsonl, 1),
        vec![("workload-0".to_string(), "certificate".to_string())],
        "a Bolt 5.0 HELLO logged on as someone other than its certificate's principal"
    );
    let mut anonymous = connect(addr, client_config(&ca.pem(), None, false));
    let (tag, meta) = hello(&mut anonymous);
    assert_eq!(tag, 0x7F, "a Bolt 5.0 HELLO with no certificate and no password opened a session: {meta:?}");
}

// ─── Results awaiting the writer (remediation plan M40) ─────────────────────

/// A statement whose result is about three quarters of `mib` MiB by the
/// estimate the server holds results at, in rows of a kilobyte each: its
/// records are tens of megabytes of TLS, more than a loopback socket's
/// buffers take from a writer whose client is not reading.
fn three_quarters_of(mib: usize) -> (String, usize) {
    let text = "x".repeat(1000);
    let q = |n: usize| format!("UNWIND range(1, {n}) AS i RETURN i, '{text}' AS s");
    let g = engram_graph::Graph::new(Store::new(), Realm(1), Namespace(1));
    let bytes = |n: usize| {
        let parsed = engram_cypher::parse_any(&q(n)).expect("parse");
        engram_bolt::result_bytes(&engram_graph::run_stmt(&g, &parsed, BTreeMap::new()).expect("run"))
    };
    let n = (mib << 20) * 3 / 4 / (bytes(100) / 100);
    let held = bytes(n);
    assert!(
        held > mib << 19 && held <= mib << 20,
        "the statement holds {held} bytes: one must fit {mib} MiB and two must not"
    );
    (q(n), n)
}

/// A result pulled to its end over TLS stays charged to its principal until
/// the connection's writer has written it, as over a plain socket: the TLS
/// writer gives the hold back, and only then.
#[test]
fn a_result_pulled_over_tls_and_never_read_stays_charged_until_it_is_written() {
    const ALLOWANCE_MIB: usize = 48;
    let (query, rows) = three_quarters_of(ALLOWANCE_MIB);
    let (dir, ca) = setup("unwritten");
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
        .expect("hash");
    let verifier = dir.write("pat.phc", &format!("{phc}\n"));
    let auth = format!(
        "[auth]\n[limits]\nunpulled_results_mb = {ALLOWANCE_MIB}\n\
         [[auth.local]]\nsubject = \"pat\"\nverifier = {}\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n",
        lit(&verifier)
    );
    let addr = serve_authenticated(&dir, &auth, "");
    let mut s = connect(addr, client_config(&ca.pem(), None, false));
    let password: BTreeMap<String, Value> = [("scheme", "basic"), ("principal", "pat"), ("credentials", "pw")]
        .into_iter()
        .map(|(k, v)| (k.to_string(), Value::Str(v.into())))
        .collect();
    assert_eq!(logon_and_run(&mut s, password, "RETURN 1"), 0x70);
    assert_eq!(read_tags(&mut s, 2), vec![0x71, 0x70], "the RECORD and the PULL's SUCCESS");

    // Pipelined, and nothing read: each result is pulled to its end.
    let run_and_pull = || {
        let mut pull = BTreeMap::new();
        pull.insert("n".to_string(), Value::Int(-1));
        let mut b = msg(0x10, vec![Pack::Value(Value::Str(query.clone())), empty(), empty()]);
        b.extend(msg(0x3F, vec![Pack::Value(Value::Map(pull))]));
        b
    };
    let mut pipeline = run_and_pull();
    pipeline.extend(run_and_pull());
    s.write_all(&pipeline).expect("pipeline");
    // The first result whole: RUN's SUCCESS, its records, PULL's SUCCESS.
    let first = read_tags(&mut s, rows + 2);
    assert_eq!((first[0], first[rows + 1]), (0x70, 0x70));
    assert!(first[1..=rows].iter().all(|t| *t == 0x71), "the first result's records");
    // The second was run while the first's records still waited to be
    // written: refused, and the PULL behind it ignored.
    assert_eq!(
        read_tags(&mut s, 2),
        vec![0x7F, 0x7E],
        "a second result was kept while the first's records were still unwritten over TLS"
    );
    s.write_all(&msg(0x0F, vec![])).expect("reset");
    assert_eq!(read_tags(&mut s, 1), vec![0x70], "RESET");
    // Read to its end, the first holds nothing of the allowance.
    s.write_all(&run_and_pull()).expect("run again");
    let again = read_tags(&mut s, rows + 2);
    assert_eq!(
        (again[0], again[rows + 1]),
        (0x70, 0x70),
        "a result its client has read to the end over TLS is still charged"
    );
}

/// A result far larger than one TLS record, and than the buffer the TLS
/// state keeps for unsent records, arrives whole.
#[test]
fn a_result_of_many_megabytes_arrives_whole_over_tls() {
    let (dir, ca) = setup("large");
    let addr = serve(&dir, "");
    let mut s = connect(addr, client_config(&ca.pem(), None, false));
    a_session_is_answered(&mut s);
    let rows = 8_000;
    let text = "x".repeat(1000);
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    let mut run = msg(
        0x10,
        vec![
            Pack::Value(Value::Str(format!("UNWIND range(1, {rows}) AS i RETURN i, '{text}' AS s"))),
            empty(),
            empty(),
        ],
    );
    run.extend(msg(0x3F, vec![Pack::Value(Value::Map(pull))]));
    s.write_all(&run).expect("run");
    let tags = read_tags(&mut s, rows + 2);
    assert_eq!((tags[0], tags[rows + 1]), (0x70, 0x70), "RUN's SUCCESS, the records, PULL's SUCCESS");
    assert!(tags[1..=rows].iter().all(|t| *t == 0x71), "eight megabytes of records");
}
