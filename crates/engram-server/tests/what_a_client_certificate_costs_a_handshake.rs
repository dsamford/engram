#![allow(clippy::disallowed_methods)]
//! What a client certificate's checks cost a handshake and a statement
//! (ledger L-942, L-977; remediation plan M2, M3, L1).
//!
//! A client-certificate handshake verifies the client's chain once more, to
//! name the authority it ends at, where more than one is configured (M3), and
//! every one now does since L1 (one webpki path build); every statement of a
//! certificate session reads the revocation lists (an `ArcSwap` load, and an
//! issuer and serial lookup in each list the session's authority owns). One
//! binary, three servers that differ in one setting under `[tls]`, each
//! asking for a client certificate (`client_auth = "required"`):
//!
//! - **one**: one authority, `client_ca`;
//! - **two**: that one and a second, `admin_client_ca`;
//! - **lists**: one authority and a revocation list of its, `crls`.
//!
//! Timed, rounds interleaved with the arm that goes first rotating, each
//! sample's p50 and p99, medians of the rounds with their ranges:
//!
//! - a full handshake: the TCP connection, the TLS handshake with the
//!   client's certificate, and the Bolt version answered, which the server
//!   sends only once it has verified the certificate (`HANDSHAKES` a sample,
//!   no session kept, so each is full);
//! - a resumed one: the same, offering the ticket the previous connection
//!   was given, each asserted resumed;
//! - a statement on a certificate session: `RETURN 1` and its `PULL`,
//!   `STATEMENTS` a sample, on one session kept open per arm;
//! - the chain verified once more, alone: what every client-certificate
//!   handshake now runs once rustls has verified the chain itself (L1, one
//!   webpki path build, `TlsServing::admit`), against the certificate's own
//!   fields read with no path (`tls::peer_cert`, what naming the certificate
//!   costs without it), `PATH_BUILDS` of each a sample, on the very
//!   configuration each arm's server is built from. Every handshake of every
//!   arm pays the path build, so no pair of servers can price it; this pair
//!   does, beside the handshakes it is part of, and the per-round difference
//!   is the extra verification L-942 asks the cost of.
//!
//! Arm identity, before anything is timed and both ways: a certificate the
//! list revokes is refused by **lists** and served by **one**; a certificate
//! the second authority issued is served by **two** and refused by **one**;
//! and every timed connection bound its certificate to its session
//! (`TLS_PEERS_BOUND` moves by one a handshake). The verification alone is
//! told apart from the leaf alone the same way: on each arm's configuration
//! it names the authority the chain ended at, where the leaf alone names
//! none; it refuses the revoked certificate under **lists** and admits it
//! under **one**; and it names the second authority, as administrative, under
//! **two** and refuses its certificate under **one**. Every timed
//! verification named its authority, and no timed leaf did.
//!
//! Every server serves TLS with the test authority's certificate, which the
//! clients verify (`engram_test_tls`), and asks for a client certificate.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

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
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, counters, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Authority, ClientIdentity, Stream, pki};
use rcgen::{CertificateRevocationListParams, KeyIdMethod, RevocationReason, RevokedCertParams, SerialNumber, date_time_ymd};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

const ROUNDS: usize = 7;
const HANDSHAKES: usize = 100;
const STATEMENTS: usize = 500;
/// Verifications of the chain, and readings of the leaf alone, a sample.
const PATH_BUILDS: usize = 1_000;

/// The serial number the revocation list revokes.
const REVOKED: u64 = 66;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory of the run's files, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-cert-cost-{}-{}",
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

/// A TOML literal string naming a file: no escaping, so a Windows path
/// survives.
fn lit(p: &Path) -> String {
    format!("'file:{}'", p.display())
}

/// A revocation list of the test authority's, revoking [`REVOKED`].
fn crl() -> String {
    CertificateRevocationListParams {
        this_update: date_time_ymd(2025, 1, 1),
        next_update: date_time_ymd(2099, 1, 1),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: SerialNumber::from(REVOKED),
            revocation_time: date_time_ymd(2025, 1, 1),
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(pki().issuer())
    .expect("the list")
    .pem()
    .expect("its PEM")
}

/// The configuration of a server with authentication off, presenting the
/// test authority's certificate and asking for a client's, `extra` the lines
/// under `[tls]` that say which authorities and lists.
fn configured(extra: &str) -> SecurityConfig {
    let text = format!("[auth]\nmode = \"off\"\n\n{}client_auth = \"required\"\n{extra}", pki().tls_section());
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// What the server [`configured`] by `extra` verifies a client's chain with:
/// its TLS configuration, built from the same files, as a boot builds it.
fn serving(extra: &str) -> engram_server::tls::TlsServing {
    let sec = configured(extra);
    engram_server::tls::server_config(sec.tls.as_ref().expect("[tls]")).expect("the TLS configuration builds")
}

/// A server [`configured`] by `extra`.
fn serve(extra: &str) -> SocketAddr {
    let sec = configured(extra);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(30)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

/// A client configuration presenting `identity`, trusting the test
/// authority alone. With `resume`, it keeps the tickets it is given, so a
/// connection after the first resumes; without, every one is full.
fn client(identity: &ClientIdentity, resume: bool) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(pki().ca_pem().as_bytes()) {
        roots.add(c.expect("the CA")).expect("a root");
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .expect("the versions")
        .with_root_certificates(roots)
        .with_client_auth_cert(
            CertificateDer::pem_slice_iter(identity.cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .expect("the chain"),
            PrivateKeyDer::from_pem_slice(identity.key_pem.as_bytes()).expect("the key"),
        )
        .expect("the client's certificate");
    if !resume {
        cfg.resumption = rustls::client::Resumption::disabled();
    }
    Arc::new(cfg)
}

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// A TLS session with the server at `addr`, the Bolt version answered —
/// which the server sends only once it has verified the client's
/// certificate. `None` when the server refused it.
fn negotiated(addr: SocketAddr, cfg: Arc<rustls::ClientConfig>) -> Option<Stream> {
    let mut s = engram_test_tls::stream_with((addr, "localhost"), cfg).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    s.write_all(&DRIVER_HANDSHAKE).ok()?;
    let mut v = [0u8; 4];
    s.read_exact(&mut v).ok()?;
    (v == [0, 0, 4, 5]).then_some(s)
}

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

/// The tags of the next `n` messages.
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

/// A negotiated session taken through HELLO and LOGON, ready for statements.
fn session(addr: SocketAddr, cfg: Arc<rustls::ClientConfig>) -> Stream {
    let mut s = negotiated(addr, cfg).expect("a certificate session");
    s.write_all(&msg(0x01, vec![empty()])).expect("hello");
    assert_eq!(read_tags(&mut s, 1), vec![0x70], "HELLO");
    s.write_all(&msg(0x6A, vec![empty()])).expect("logon");
    assert_eq!(read_tags(&mut s, 1), vec![0x70], "LOGON");
    s
}

/// `RETURN 1` and its PULL, `n` times, each timed, µs.
fn statements(s: &mut Stream, n: usize) -> Vec<f64> {
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    let mut run = msg(0x10, vec![Pack::Value(Value::Str("RETURN 1 AS one".into())), empty(), empty()]);
    run.extend(msg(0x3F, vec![Pack::Value(Value::Map(pull))]));
    (0..n)
        .map(|_| {
            let t = Instant::now();
            s.write_all(&run).expect("run");
            assert_eq!(read_tags(s, 3), vec![0x70, 0x71, 0x70], "RUN, RECORD, SUCCESS");
            t.elapsed().as_secs_f64() * 1e6
        })
        .collect()
}

/// `n` connections as `cfg` makes them, each to its version answered, µs,
/// and how many of them resumed; and the certificates the server bound to
/// their sessions meanwhile.
fn connections(addr: SocketAddr, cfg: &Arc<rustls::ClientConfig>, n: usize) -> (Vec<f64>, usize, u64) {
    let bound = counters::TLS_PEERS_BOUND.load(Ordering::Relaxed);
    let mut resumed = 0;
    let us = (0..n)
        .map(|_| {
            let t = Instant::now();
            let s = negotiated(addr, Arc::clone(cfg)).expect("a handshake the arm serves");
            let us = t.elapsed().as_secs_f64() * 1e6;
            resumed += usize::from(s.negotiated().resumed);
            us
        })
        .collect();
    (us, resumed, counters::TLS_PEERS_BOUND.load(Ordering::Relaxed) - bound)
}

fn quantile(v: &[f64], q: f64) -> f64 {
    let mut v = v.to_vec();
    v.sort_by(f64::total_cmp);
    v[((q * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1]
}

/// The median of `v` with its range.
fn median(v: &[f64]) -> String {
    let mut v = v.to_vec();
    v.sort_by(f64::total_cmp);
    format!("{:.1} ({:.1}-{:.1})", v[v.len() / 2], v[0], v[v.len() - 1])
}

/// `n` verifications of `chain` under `serving`, as a handshake's second
/// verification runs it, each timed, µs; and how many named the authority
/// the chain ended at.
fn path_builds(serving: &engram_server::tls::TlsServing, chain: &[CertificateDer<'static>], n: usize) -> (Vec<f64>, usize) {
    let mut named = 0;
    let us = (0..n)
        .map(|_| {
            let t = Instant::now();
            let cert = serving.admit(chain);
            let us = t.elapsed().as_secs_f64() * 1e6;
            named += usize::from(cert.is_ok_and(|c| c.root_spki_sha256.is_some()));
            us
        })
        .collect();
    (us, named)
}

/// `n` readings of `leaf`'s own fields, with no path built, each timed, µs;
/// and how many named an authority (none should).
fn leaves_alone(leaf: &CertificateDer<'static>, n: usize) -> (Vec<f64>, usize) {
    let mut named = 0;
    let us = (0..n)
        .map(|_| {
            let t = Instant::now();
            let cert = engram_server::tls::peer_cert(leaf);
            let us = t.elapsed().as_secs_f64() * 1e6;
            named += usize::from(cert.is_some_and(|c| c.root_spki_sha256.is_some()));
            us
        })
        .collect();
    (us, named)
}

/// One arm's samples of one shape: each sample's p50 and p99.
#[derive(Default)]
struct Shape {
    p50: Vec<f64>,
    p99: Vec<f64>,
}

impl Shape {
    fn add(&mut self, us: &[f64]) {
        self.p50.push(quantile(us, 0.5));
        self.p99.push(quantile(us, 0.99));
    }
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_a_client_certificate_costs_a_handshake() {
    let dir = Dir::new();
    let admins = Authority::new("engram test admins");
    let ca = lit(&pki().ca_file());
    let list = dir.write("revoked.crl.pem", &crl());
    let extras = [
        ("one", format!("client_ca = {ca}\n")),
        ("two", format!("client_ca = {ca}\nadmin_client_ca = {}\n", lit(&admins.ca_file()))),
        ("lists", format!("client_ca = {ca}\ncrls = [{}]\n", lit(&list))),
    ];
    let arms: Vec<(&str, SocketAddr)> = extras.iter().map(|(name, extra)| (*name, serve(extra))).collect();
    let servings: Vec<engram_server::tls::TlsServing> = extras.iter().map(|(_, extra)| serving(extra)).collect();
    let worker = pki().client_identity("worker", Some("spiffe://engram.test/worker"), 7);
    let revoked = pki().client_identity("revoked", Some("spiffe://engram.test/revoked"), REVOKED);
    let admin = admins.client_identity("admin", Some("spiffe://engram.test/admin"), 8);

    // Arm identity, both ways, before anything is timed.
    let (one, two, lists) = (arms[0].1, arms[1].1, arms[2].1);
    assert!(negotiated(lists, client(&revoked, false)).is_none(), "the list did not refuse its revoked certificate");
    assert!(negotiated(one, client(&revoked, false)).is_some(), "the server with no list refused a certificate");
    assert!(negotiated(two, client(&admin, false)).is_some(), "the second authority's certificate was refused");
    assert!(negotiated(one, client(&admin, false)).is_none(), "one authority served another's certificate");
    // And of the verification alone, on each arm's own configuration.
    let chain = vec![worker.der.clone()];
    for (i, (name, _)) in arms.iter().enumerate() {
        let cert = servings[i].admit(&chain).unwrap_or_else(|e| panic!("{name}: the worker's chain: {}", e.cause()));
        assert!(cert.root_spki_sha256.is_some(), "{name}: the verification named no authority");
    }
    assert!(
        engram_server::tls::peer_cert(&worker.der).is_some_and(|c| c.root_spki_sha256.is_none()),
        "the leaf read alone named an authority: it built a path"
    );
    assert!(servings[2].admit(std::slice::from_ref(&revoked.der)).is_err(), "the list's configuration admitted its revoked certificate");
    assert!(servings[0].admit(std::slice::from_ref(&revoked.der)).is_ok(), "the configuration with no list refused a certificate");
    assert!(
        servings[1].admit(std::slice::from_ref(&admin.der)).is_ok_and(|c| c.administrative),
        "the second authority's certificate was not named as administrative's"
    );
    assert!(servings[0].admit(std::slice::from_ref(&admin.der)).is_err(), "one authority's configuration admitted another's certificate");

    let full = client(&worker, false);
    let mut sessions: Vec<Stream> = arms.iter().map(|(_, addr)| session(*addr, Arc::clone(&full))).collect();
    // Each arm's resuming client, primed with a ticket, and every shape warm.
    let resuming: Vec<Arc<rustls::ClientConfig>> = arms.iter().map(|_| client(&worker, true)).collect();
    for (i, (_, addr)) in arms.iter().enumerate() {
        connections(*addr, &full, 10);
        connections(*addr, &resuming[i], 10);
        statements(&mut sessions[i], 50);
        path_builds(&servings[i], &chain, 100);
        leaves_alone(&worker.der, 100);
    }
    let mut shapes: Vec<[Shape; 5]> = arms.iter().map(|_| Default::default()).collect();
    for round in 0..ROUNDS {
        for k in 0..arms.len() {
            let i = (k + round) % arms.len();
            let (name, addr) = arms[i];
            let (us, resumed, bound) = connections(addr, &full, HANDSHAKES);
            assert_eq!((resumed, bound), (0, HANDSHAKES as u64), "round {round}, {name}: full handshakes");
            shapes[i][0].add(&us);
            let (us, resumed, bound) = connections(addr, &resuming[i], HANDSHAKES);
            assert_eq!((resumed, bound), (HANDSHAKES, HANDSHAKES as u64), "round {round}, {name}: resumed handshakes");
            shapes[i][1].add(&us);
            shapes[i][2].add(&statements(&mut sessions[i], STATEMENTS));
            // The verification and the leaf alone, which goes first
            // alternating by round.
            let order: [bool; 2] = if round % 2 == 0 { [true, false] } else { [false, true] };
            for verify in order {
                if verify {
                    let (us, named) = path_builds(&servings[i], &chain, PATH_BUILDS);
                    assert_eq!(named, PATH_BUILDS, "round {round}, {name}: a verification named no authority");
                    shapes[i][3].add(&us);
                } else {
                    let (us, named) = leaves_alone(&worker.der, PATH_BUILDS);
                    assert_eq!(named, 0, "round {round}, {name}: the leaf read alone named an authority");
                    shapes[i][4].add(&us);
                }
            }
        }
    }
    println!(
        "L-942/L-977: a client certificate's handshake and statement, {ROUNDS} rounds interleaved, medians of the \
         samples' p50 and p99 (range), µs:"
    );
    for (s, what) in [
        "a full handshake, to the version answered",
        "a resumed handshake",
        "RETURN 1 on a certificate session",
        "the chain verified once more, alone (TlsServing::admit)",
        "the leaf read alone, no path (tls::peer_cert)",
    ]
    .iter()
    .enumerate()
    {
        println!("  {what}:");
        for (i, (name, _)) in arms.iter().enumerate() {
            println!("    {name:<6} p50 {}   p99 {}", median(&shapes[i][s].p50), median(&shapes[i][s].p99));
        }
    }
    println!(
        "  the extra verification (L-942): the chain verified less the leaf alone, the median of the rounds' p50 \
         differences (range), µs, and that as a share of the same round's full and resumed handshake p50, %:"
    );
    for (i, (name, _)) in arms.iter().enumerate() {
        let extra: Vec<f64> = shapes[i][3].p50.iter().zip(&shapes[i][4].p50).map(|(a, b)| a - b).collect();
        let share = |of: &[f64]| -> Vec<f64> { extra.iter().zip(of).map(|(e, h)| 100.0 * e / h).collect() };
        println!(
            "    {name:<6} {}   of a full handshake {}   of a resumed one {}",
            median(&extra),
            median(&share(&shapes[i][0].p50)),
            median(&share(&shapes[i][1].p50)),
        );
    }
}
