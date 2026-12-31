// Real sockets, threads and a real clock: whether one tenant's traffic holds
// up another's is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! Gate G4, availability (remediation plan §2): no tenant, and no
//! unauthenticated peer, can stall another tenant, lock it out, or make the
//! server refuse it.
//!
//! One server, as a deployment runs it: authentication required, TLS with
//! client certificates required, an audit trail kept, local accounts, two
//! identity providers and a certificate binding, and four realms. Realm 2 is
//! the quiet tenant: a session it opened before anything below began asks
//! `RETURN 1` and a point read, over and over, and its 99th percentile must
//! stay under [`P99_BOUND`] past what a server with no neighbours, asked the
//! same in step with it, answers in ([`Reference`]); and in every phase it
//! logs on again, with a password and with a token from its own provider —
//! the token from the address it shares with realm 1 and from one it has
//! never logged on from — and, in the phases aimed at certificates, with the
//! certificate its binding names, each within [`LOGON_BOUND`] past what that
//! server takes to log a client on, asked right after. Realm 1, in turn:
//!
//! 1. runs a statement that does not end on every connection it may open,
//!    while realms 3 and 4 run one on each of [`NEIGHBOUR_SESSIONS`]
//!    sessions of their own — three neighbours busy at once;
//! 2. floods failed logins — wrong passwords, names it does not hold, and
//!    tokens that do not verify;
//! 3. holds every connection it may;
//! 4. fails TLS handshakes, over and over;
//! 5. points its bearer LOGONs at its identity provider while the provider
//!    does not answer;
//! 6. floods statements it is denied;
//! 7. forges tokens naming realm 2's token user, from addresses of its own;
//! 8. presents certificates the handshake accepts and no binding matches:
//!    [`STRANGERS`] strangers' from the address the tenants share, and
//!    forgeries of realm 2's certificate identity — its SPIFFE ID under a key
//!    the binding does not name — from loopback addresses of its own, while
//!    realm 2 logs on by certificate from the shared address and from one it
//!    has never used;
//! 9. on a second server, which lets one address hold fewer connections not
//!    yet logged on ([`PER_SOURCE`]) than it holds in all, holds every one the
//!    shared address may, while realm 2 logs on from an address of its own,
//!    by password and by certificate.
//!
//! The gate runs four times. [`no_tenant_can_stall_or_lock_out_another_as_served`]
//! runs the workers and the standby workers a server has by default: what is
//! served. The others each judge one of the means by themselves.
//! [`no_tenant_can_stall_or_lock_out_another`] runs a
//! worker for each CPU, at least four and at most eight, and no standby
//! worker: each realm's share of them leaves the other realms workers of
//! their own, so none of realm 2's waits is longer than a short statement's.
//! [`no_tenant_can_stall_or_lock_out_another_while_standby_workers_stand_in`]
//! runs two and the standby workers.
//! [`no_tenant_can_stall_or_lock_out_another_while_realms_outnumber_the_workers`]
//! runs two, as a two-CPU host does: fewer than the realms, so no share can
//! leave every realm a worker, and the realms take turns. There the
//! statement timeout ([`TURN_TIMEOUT_SECS`]) ends the neighbours' statements
//! of phase 1, which they send again, and bounds realm 2's wait for a turn:
//! one turn of each busy neighbour ahead of it ([`Regime::busy`]).
//!
//! Almost every socket here connects from 127.0.0.1, so both tenants share
//! one source, as clients behind one NAT or load balancer do: what is shared
//! per source — the login throttle's count of the accounts it failed
//! against, and on the first server the unauthenticated connections a source
//! may hold, which it lets one source hold all of — is the most realm 1 can
//! take from realm 2 here; phase 9's server is the one where a source's
//! share of those connections is less than the whole, and realm 1 holds it.
//! The principals realm 2 logs on as have logged on from that source before,
//! as an established tenant's have; a principal never seen from a source
//! that is failing against account after account is
//! held back with that source, which is what makes the source's stuffing
//! cost it anything. Realm 1 never guesses realm 2's passwords: a neighbour
//! that guesses another tenant's password can lock that account (remediation
//! plan M7), which is not this gate's. It does name realm 2's token user, in
//! tokens that do not verify, from addresses of its own: a token's claim is
//! read before anything verifies it, so any token can claim any subject, and
//! such failures back the subject off only where they were made. From the
//! address the two tenants share they would back her off there, as a
//! neighbour's failures under a claim do wherever they are made before the
//! credential is read; that is M7's too.
//!
//! The server is booted as the server binary boots it, and served on one
//! loopback listener. A second address is either a connection the server is
//! handed by a gateway that reached its client there
//! ([`Host::connect_forwarded`]), throttled under that address and no other,
//! or a socket bound to another loopback address before it connects —
//! 127.0.0.2 to 127.0.0.5, through the TLS harness's `stream_from`, since a
//! socket the standard library connects comes from 127.0.0.1 alone: realm
//! 2's new address in phases 8 and 9, and realm 1's own in phase 8. Where
//! the platform will not bind them, the parts of phases 8 and 9 that need
//! them are left out.

#[path = "../../engram-oidc/tests/support/issuer.rs"]
mod issuer;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::control::FatalPolicy;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use issuer::MockIssuer;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::json;

/// How long realm 2's quiet statements may take at the 99th percentile
/// while realm 1 does its worst, past what a server with no neighbours takes
/// at the same moment ([`Reference`]). A debug build answers in
/// milliseconds; a worker held by the neighbour never answers.
const P99_BOUND: Duration = Duration::from_millis(500);

/// How long realm 2's LOGON on a new connection — the TLS handshake, HELLO,
/// and the LOGON's answer, which waits for its audit record — may take past
/// what a server with no neighbours takes for a password LOGON asked right
/// after it ([`Reference::logs_on`]). A debug build logs on in milliseconds;
/// a LOGON parked behind the neighbour's, or behind its provider, takes ten
/// seconds or never ends.
const LOGON_BOUND: Duration = Duration::from_secs(2);

/// How long any one reply may take before the test calls it a stall.
const PATIENCE: Duration = Duration::from_secs(10);

/// Each of the quiet tenant's two statements is asked this many times per
/// phase.
const SAMPLES: usize = 100;

/// A statement that streams for longer than any test waits: 2.7 × 10¹⁰ rows
/// of a product of three lists, none of which satisfies its filter, so it
/// holds its worker and answers nothing until its client goes away.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

/// The quiet tenant's point read, over [`ITEMS`] nodes of its own.
const POINT_READ: &str = "MATCH (i:Item) WHERE i.k = $k RETURN i.v";
const ITEMS: i64 = 100;

/// The connection slots, and the unauthenticated ones inside them. Realm 1
/// may hold half the slots while more than one realm is served (remediation
/// plan M41); everything unauthenticated may hold a third, and one source
/// all of that, since every client here is one source. The two together
/// leave realm 2 room.
const MAX_CONNECTIONS: usize = 48;
const UNAUTHENTICATED: usize = 16;

/// The sessions each of realms 3 and 4 runs a slow statement on in phase
/// (i), beside realm 1's: with realm 1's half of the slots and realm 2's,
/// within [`MAX_CONNECTIONS`], and more than the workers realm 1 leaves on
/// this gate's hosts under a share of `workers − 1`, so that share would let
/// the three of them hold every worker.
const NEIGHBOUR_SESSIONS: usize = 8;

/// Realm 1's bearer LOGONs while its provider does not answer.
const STRANDED_LOGONS: usize = 12;

/// The stranger certificates realm 1 presents from the shared address in
/// phase (viii), each a different identity: more than the failures the
/// throttle frees a source, since a source is charged once for each identity
/// that fails there, so their failures alone would back the address off.
const STRANGERS: usize = 8;

/// The connections not yet logged on that one address may hold on phase
/// (ix)'s server: fewer than [`UNAUTHENTICATED`], the most it holds in all,
/// so realm 1 can hold its address's share and leave the server room.
const PER_SOURCE: usize = 4;

/// The statement timeout while realms take turns
/// ([`no_tenant_can_stall_or_lock_out_another_while_realms_outnumber_the_workers`]):
/// what ends a neighbour's statement, so realm 2's turn comes.
const TURN_TIMEOUT_SECS: u64 = 1;

/// The longest a neighbour's turn takes while realms take turns: the
/// statement timeout, the watchdog's tenth of a second past it, and the
/// answer.
const TURN: Duration = Duration::from_millis(TURN_TIMEOUT_SECS * 1000 + 250);

/// The bounds realm 2 is held to in a phase, and how many times each of its
/// two statements is asked there.
#[derive(Debug, Clone, Copy)]
struct Bounds {
    p99: Duration,
    logon: Duration,
    samples: usize,
}

/// Realm 2's bounds wherever none of its neighbours runs a statement that
/// holds a worker.
const AT_EASE: Bounds = Bounds {
    p99: P99_BOUND,
    logon: LOGON_BOUND,
    samples: SAMPLES,
};

/// How a run of the gate is served.
#[derive(Debug, Clone, Copy)]
struct Regime {
    /// The engine workers.
    workers: usize,
    /// The standby workers (ledger L-2189 step 2): none where the shares or
    /// the turns are judged, the default in the run that is theirs.
    standby_workers: Option<usize>,
    /// `[limits] statement_timeout_seconds`, where the run sets it.
    statement_timeout_secs: Option<u64>,
    /// Realm 2's bounds in phase (i), while three neighbours run statements
    /// that do not end.
    busy: Bounds,
}

impl Regime {
    /// A worker for each CPU, at least four and at most eight: with fewer than
    /// the four realms here, no share leaves every realm a worker while three
    /// of them run statements that do not end; with more than the statements
    /// the three run, they hold every worker under no share at all, and the
    /// gate would say nothing of the shares. Each realm's share leaves the
    /// others workers of their own, so realm 2 is held to the bounds it meets
    /// at ease; nothing ends the neighbours' statements.
    ///
    /// NO STANDBY WORKERS: one called for realm 2's turn answers it whatever
    /// the shares do. They have a run of their own
    /// ([`Regime::turns_with_standby`]).
    fn shares() -> Regime {
        Regime {
            workers: ServerConfig::default().workers.clamp(4, 8),
            standby_workers: Some(0),
            statement_timeout_secs: None,
            busy: AT_EASE,
        }
    }

    /// The workers and the standby workers a server has by default, whatever
    /// the host: a worker for each CPU and as many standing by. Realm 2 is
    /// held to its bounds at ease. Which of the means keeps it there is not
    /// told by this run, and it is no proof of a share: on a wide host the
    /// neighbours' statements do not fill the workers, and phase (i) says how
    /// many they can hold. The shares are judged by [`Regime::shares`].
    fn as_served() -> Regime {
        Regime {
            workers: ServerConfig::default().workers,
            standby_workers: None,
            statement_timeout_secs: None,
            busy: AT_EASE,
        }
    }

    /// Two engine workers, fewer than the four realms, and the standby
    /// workers on (ledger L-2189 step 2), as a two-CPU host runs by default:
    /// the three neighbours' statements that do not end hold both engine
    /// workers and a standby worker, and a second standby worker called for
    /// realm 2's turn serves it. No statement timeout ends the neighbours'
    /// statements, so realm 2 is served at ease by the standby path alone,
    /// and a realm's long statements take no more than its share of them.
    fn turns_with_standby() -> Regime {
        Regime {
            workers: 2,
            standby_workers: None,
            statement_timeout_secs: None,
            busy: AT_EASE,
        }
    }

    /// Two workers, as a two-CPU host runs: the realms outnumber them, and
    /// take turns, the one served least lately first. A statement that does
    /// not end would hold its worker for ever, so the statement timeout ends
    /// it, and realm 2 waits for at most one turn of each of the three busy
    /// neighbours ahead of it — each statement it asks, and each step of a
    /// LOGON (the Bolt handshake, HELLO, the LOGON and its verdict, each a
    /// turn of the sessions not logged on yet). Fewer samples, since each
    /// may wait that long.
    fn turns() -> Regime {
        let turn_wait = 3 * TURN;
        Regime {
            workers: 2,
            standby_workers: Some(0),
            statement_timeout_secs: Some(TURN_TIMEOUT_SECS),
            busy: Bounds {
                p99: P99_BOUND + turn_wait,
                logon: LOGON_BOUND + 4 * turn_wait,
                samples: 10,
            },
        }
    }
}

const AUD: &str = "engram";
/// Where a token carries the roles of [`AUD`], the project: its own claim,
/// which the server reads by default.
const ROLES: &str = "urn:zitadel:iam:org:project:engram:roles";
const ORG_ONE: &str = "org-one";
const ORG_TWO: &str = "org-two";

const CONNECTION_LIMIT: &str = "Neo.TransientError.General.ConnectionLimitExceeded";
const TIMED_OUT: &str = "Neo.ClientError.Transaction.TransactionTimedOut";
const RATE_LIMITED_LOGON: &str = "Neo.ClientError.Security.AuthenticationRateLimit";
const UNAUTHORIZED: &str = "Neo.ClientError.Security.Unauthorized";
const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Each of realm 2's LOGONs from a new address comes from one of its own.
static NEW_ADDRESSES: AtomicU64 = AtomicU64::new(0);

/// The server's directories, removed on drop.
struct Dirs(PathBuf);

impl Dirs {
    fn new() -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-g4-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "secrets", "pki"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn write(&self, rel: &str, text: &str) -> PathBuf {
        let p = self.p(rel);
        std::fs::write(&p, text).expect("write");
        p
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A TOML literal string: no escaping, so a Windows path survives.
fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

fn file(p: &Path) -> String {
    format!("'file:{}'", p.display())
}

// ─── Test PKI ───────────────────────────────────────────────────────────────

fn ca(name: &str) -> CertifiedIssuer<'static, KeyPair> {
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

fn client_config(roots_pem: &str, identity: Option<(&str, &str)>) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(roots_pem.as_bytes()) {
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
                CertificateDer::pem_slice_iter(cert.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .expect("chain"),
                PrivateKeyDer::from_pem_slice(key.as_bytes()).expect("key"),
            )
            .expect("client auth"),
    })
}

/// The SPIFFE ID realm 2's certificate-bound identity carries, and which the
/// forged certificates copy — matching no binding, since the binding is by
/// the certificate's key, which the forgeries do not hold.
const BEA_SPIFFE: &str = "spiffe://org-two/bea-cert";

/// A client certificate for `spiffe`, signed by `ca`, under a fresh key: its
/// PEM chain, its key PEM, and the hex SHA-256 of its public key (its
/// identity to a binding, as the server reads it).
fn client_cert(ca: &CertifiedIssuer<'static, KeyPair>, cn: &str, spiffe: &str) -> (String, String, String) {
    let key = KeyPair::generate().expect("key");
    let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
    p.distinguished_name.push(DnType::CommonName, cn);
    p.subject_alt_names.push(SanType::URI(spiffe.try_into().expect("spiffe uri")));
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = p.signed_by(&key, ca).expect("sign");
    let spki: String = engram_server::tls::peer_cert(cert.der())
        .expect("the certificate parses")
        .spki_sha256
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    (cert.pem(), key.serialize_pem(), spki)
}

/// The server's certificate and key, the authority client certificates are
/// verified against, and the clients that meet them.
struct Pki {
    /// Presents a certificate the server accepts.
    valid: Arc<rustls::ClientConfig>,
    /// Presents none, where one is required.
    anonymous: Arc<rustls::ClientConfig>,
    /// Trusts someone else's authority, so it refuses the server's
    /// certificate — with an alert, as a client does.
    distrustful: Arc<rustls::ClientConfig>,
    /// Realm 2's certificate-bound identity: the key the binding names.
    bea_cert: Arc<rustls::ClientConfig>,
    /// The hex SHA-256 of `bea_cert`'s public key, for the binding.
    bea_spki: String,
    /// A certificate carrying realm 2's SPIFFE under a key no binding names:
    /// realm 1's forgery, which the server verifies the handshake of and then
    /// refuses, since its key matches no binding.
    forged_cert: Arc<rustls::ClientConfig>,
    /// Certificates the handshake accepts whose identities — [`STRANGERS`]
    /// of them, each its own — match no binding: realm 1 presents them from
    /// the shared address, and each is refused at `LOGON`.
    strangers: Vec<Arc<rustls::ClientConfig>>,
}

impl Pki {
    fn new(d: &Dirs) -> Pki {
        let ca = ca("engram g4 ca");
        let key = KeyPair::generate().expect("key");
        let mut p = CertificateParams::new(vec!["localhost".to_string()]).expect("params");
        p.subject_alt_names.push(SanType::IpAddress("127.0.0.1".parse().expect("ip")));
        p.distinguished_name.push(DnType::CommonName, "server");
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = p.signed_by(&key, &ca).expect("sign");
        d.write("pki/server.pem", &cert.pem());
        d.write("pki/server.key", &key.serialize_pem());
        d.write("pki/ca.pem", &ca.pem());

        let key = KeyPair::generate().expect("key");
        let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
        p.distinguished_name.push(DnType::CommonName, "client");
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = p.signed_by(&key, &ca).expect("sign");

        // Realm 2's bound identity, and realm 1's forgery of it: the same
        // SPIFFE, so a failure under one is a failure under the other's claim,
        // but different keys, so only the bound one matches the binding.
        let (bea_pem, bea_key, bea_spki) = client_cert(&ca, "bea-cert", BEA_SPIFFE);
        let (forged_pem, forged_key, _) = client_cert(&ca, "not-bea", BEA_SPIFFE);
        // Certificates claiming nobody realm 2 does: strangers the handshake
        // accepts and the binding does not, each under a SPIFFE ID of its
        // own, so each is an identity of its own to the throttle.
        let strangers = (0..STRANGERS)
            .map(|i| {
                let (pem, key, _) = client_cert(&ca, &format!("stranger-{i}"), &format!("spiffe://org-one/stranger-{i}"));
                client_config(&ca.pem(), Some((&pem, &key)))
            })
            .collect();
        Pki {
            valid: client_config(&ca.pem(), Some((&cert.pem(), &key.serialize_pem()))),
            anonymous: client_config(&ca.pem(), None),
            distrustful: client_config(&self::ca("someone else's ca").pem(), None),
            bea_cert: client_config(&ca.pem(), Some((&bea_pem, &bea_key))),
            bea_spki,
            forged_cert: client_config(&ca.pem(), Some((&forged_pem, &forged_key))),
            strangers,
        }
    }
}

/// A TLS session with `addr` as `cfg` makes one, from the source `from`, or
/// any address when `from` is `None`: the standard library binds no source
/// of its own, so a second loopback address (realm 2's new one, realm 1's
/// forging ones) is bound by the harness. `None` when the address cannot be
/// bound, or connected from — a platform without the loopback alias — so
/// the caller can leave that part of the phase out; `Some(Err)` when the
/// connection was made and its handshake failed.
fn connect_from(
    addr: SocketAddr,
    from: Option<std::net::IpAddr>,
    cfg: &Arc<rustls::ClientConfig>,
) -> Option<std::io::Result<Tls>> {
    match from {
        None => Some(engram_test_tls::stream_with((addr, "localhost"), Arc::clone(cfg))),
        Some(ip) => engram_test_tls::stream_from_with(addr, ip, Arc::clone(cfg)),
    }
}

// ─── The server ─────────────────────────────────────────────────────────────

/// Realm 1 (the default coordinate) is the neighbour: `alice`, its service
/// identity, reads it; `wendy` is another of its accounts; organisation
/// `org-one` of its provider is bound to it, and its `reader`s read it.
/// Realm 2 is the quiet tenant: `bob` reads and writes it, and organisation
/// `org-two` of its own provider is bound to it, and its `reader`s read it.
/// Realms 3 and 4 are neighbours too, read by `carol` and `dave`. `sam` and
/// `sue` are the operator's security administrators, who bind the
/// organisations. One address may hold `per_source` of the
/// [`UNAUTHENTICATED`] connections not yet logged on, and the regime's
/// statement timeout, if it has one, is set.
fn config(
    d: &Dirs,
    one: &MockIssuer,
    two: &MockIssuer,
    bea_spki: &str,
    regime: Regime,
    per_source: usize,
) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let verifier = file(&d.write("secrets/pw.phc", &format!("{phc}\n")));
    let limits = regime
        .statement_timeout_secs
        .map_or_else(String::new, |secs| format!("[limits]\nstatement_timeout_seconds = {secs}\n\n"));
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\
         unauthenticated_connections = {UNAUTHENTICATED}\nunauthenticated_per_source = {per_source}\n\n\
         {limits}\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n\n\
         [tls]\ncertificate = {}\nprivate_key = {}\nclient_auth = \"required\"\nclient_ca = {}\n\n\
         [[namespace]]\nrealm = 2\nnamespace = 1\n\n\
         [[namespace]]\nrealm = 3\nnamespace = 1\n\n\
         [[namespace]]\nrealm = 4\nnamespace = 1\n\n\
         [[auth.role]]\nname = \"three\"\n\
         [[auth.grant]]\nrole = \"three\"\naction = \"read\"\nresource = \"realm:3\"\n\
         [[auth.role]]\nname = \"four\"\n\
         [[auth.grant]]\nrole = \"four\"\naction = \"read\"\nresource = \"realm:4\"\n\
         [[auth.role]]\nname = \"one\"\n\
         [[auth.grant]]\nrole = \"one\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.role]]\nname = \"two\"\n\
         [[auth.grant]]\nrole = \"two\"\naction = \"read\"\nresource = \"realm:2\"\n\
         [[auth.grant]]\nrole = \"two\"\naction = \"write\"\nresource = \"realm:2\"\n\
         [[auth.role]]\nname = \"reader:1\"\n\
         [[auth.grant]]\nrole = \"reader:1\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.role]]\nname = \"reader:2\"\n\
         [[auth.grant]]\nrole = \"reader:2\"\naction = \"read\"\nresource = \"realm:2\"\n",
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        file(&d.p("pki/server.pem")),
        file(&d.p("pki/server.key")),
        file(&d.p("pki/ca.pem")),
    );
    for (who, realms, roles) in [
        ("alice", "[1]", "[\"one\"]"),
        ("wendy", "[1]", "[\"one\"]"),
        ("bob", "[2]", "[\"two\"]"),
        ("carol", "[3]", "[\"three\"]"),
        ("dave", "[4]", "[\"four\"]"),
        ("sam", "[]", "[\"security_admin\"]"),
        ("sue", "[]", "[\"security_admin\"]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {verifier}\nrealms = {realms}\nroles = {roles}\n"
        ));
    }
    for idp in [one, two] {
        text.push_str(&format!(
            "\n[[oidc.issuer]]\nissuer = \"{}\"\naudiences = [\"{AUD}\"]\nsystem_roots = false\n",
            idp.issuer()
        ));
    }
    // Realm 2's certificate-bound identity, named by the public key of its
    // certificate: a forgery carrying the same SPIFFE under another key
    // matches it not at all, since the key is what it names.
    text.push_str(&format!(
        "\n[[auth.certificate]]\nspki_sha256 = \"{bea_spki}\"\nsubject = \"bea-cert\"\nrealms = [2]\nroles = [\"reader:2\"]\n"
    ));
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// The server, served as `regime` says, with `per_source` of its
/// connections not yet logged on open to one address.
fn serve(
    d: &Dirs,
    one: &MockIssuer,
    two: &MockIssuer,
    bea_spki: &str,
    regime: Regime,
    per_source: usize,
) -> (Host, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        workers: regime.workers,
        standby_workers: regime.standby_workers,
        security: Some(Arc::new(config(d, one, two, bea_spki, regime, per_source))),
        max_connections: MAX_CONNECTIONS,
        read_timeout: Some(Duration::from_secs(60)),
        ..ServerConfig::default()
    };
    // What `run_server_with_config` boots, as the binary runs it: told the
    // address it serves on, reading the environment, ending the process on
    // a durability failure.
    let opts = HostOptions {
        fatal: FatalPolicy::Abort,
        serve_on: Some(addr),
        read_environment: true,
        ..HostOptions::default()
    };
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, opts).expect("the server boots");
    host.serve(listener).expect("serve on loopback");
    (host, addr)
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// A token `idp` signs for `sub` of `org`, holding the role key `reader`:
/// the role `reader:<realm>` of the realm `org` is bound to.
fn token(idp: &MockIssuer, sub: &str, org: &str) -> String {
    let t = unix_secs();
    idp.token(&json!({
        "iss": idp.issuer(),
        "sub": sub,
        "aud": [AUD],
        "iat": t,
        "exp": t + 600,
        "urn:zitadel:iam:user:resourceowner:id": org,
        ROLES: { "reader": { org: format!("{org}.example") } },
    }))
}

// ─── Wire ───────────────────────────────────────────────────────────────────

type Tls = engram_test_tls::Stream;

const HELLO: u8 = 0x01;
const RESET: u8 = 0x0F;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;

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

/// The next message, its tag and its fields — `None` when nothing came
/// within the socket's read timeout or the connection closed first.
fn read_one(sock: &mut impl Read) -> Option<(u8, Vec<Value>)> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).ok()?;
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return Some((tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect()));
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

/// A failure's code and message.
fn failure(f: &[Value]) -> (String, String) {
    let text = |k: &str| match f.first() {
        Some(Value::Map(m)) => match m.get(k) {
            Some(Value::Str(v)) => v.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    };
    (text("code"), text("message"))
}

/// The credentials a LOGON carries.
fn basic(who: &str, password: &str) -> Vec<(&'static str, Value)> {
    vec![("scheme", s("basic")), ("principal", s(who)), ("credentials", s(password))]
}

fn bearer(token: &str) -> Vec<(&'static str, Value)> {
    vec![("scheme", s("bearer")), ("credentials", s(token))]
}

/// How a client got on: the session, or what stopped it.
type Opened = Result<Tls, String>;

/// What everyone connecting needs: where, how, and the tokens of the two
/// tenants' token users; and the server realm 2 is measured beside.
struct Env {
    host: Host,
    addr: SocketAddr,
    pki: Pki,
    one: MockIssuer,
    two: MockIssuer,
    regime: Regime,
    reference: Reference,
}

/// A server with no neighbours, in this process and on this host beside the
/// gate's, asked what realm 2 asks in step with it: how long any server here
/// answers, and logs a client on, at that moment. Realm 2 is held to its
/// bounds past that ([`quiet_stays_answered`], [`logged_on_within`]), so a
/// host loaded by more than this test — a parallel run of the canaries, a
/// build — is not read as a neighbour's stall, while a neighbour that holds
/// realm 2's workers, or its LOGONs, still is: nothing holds the
/// reference's. Phase (i)'s three busy neighbours keep a worker spinning
/// for each CPU but realm 2's, and beside a parallel canary run realm 2's
/// 99th percentile there was 1.05 s, before any neighbour did anything else
/// (ledger L-1660).
///
/// It is served as the gate's server is for what a statement and a LOGON
/// cost: TLS with client certificates required, under the same authority; a
/// local account whose verifier is made as the gate's are; an audit trail,
/// whose record of a LOGON its answer waits for; and its session asked
/// through the same client code as realm 2's. One realm, no identity
/// provider, and nobody else.
struct Reference {
    _host: Host,
    _dirs: Dirs,
    addr: SocketAddr,
    client: Arc<rustls::ClientConfig>,
    session: Mutex<Tls>,
}

impl Reference {
    /// On `workers` workers, presenting the gate's server certificate from
    /// `d`, its clients presenting `pki`'s; with the items realm 2 reads.
    fn start(d: &Dirs, pki: &Pki, workers: usize) -> Reference {
        let own = Dirs::new();
        for f in ["pki/server.pem", "pki/server.key", "pki/ca.pem"] {
            std::fs::copy(d.p(f), own.p(f)).expect("the reference's certificate and authority");
        }
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
        let verifier = file(&own.write("secrets/pw.phc", &format!("{phc}\n")));
        let text = format!(
            "[keys]\nkeystore = {}\nunlock_file = {}\n\n\
             [audit]\ndir = {}\nbeacons = {}\n\n\
             [tls]\ncertificate = {}\nprivate_key = {}\nclient_auth = \"required\"\nclient_ca = {}\n\n\
             [[auth.role]]\nname = \"own\"\n\
             [[auth.grant]]\nrole = \"own\"\naction = \"read\"\nresource = \"realm:1\"\n\
             [[auth.grant]]\nrole = \"own\"\naction = \"write\"\nresource = \"realm:1\"\n\
             [[auth.local]]\nsubject = \"rob\"\nverifier = {verifier}\nrealms = [1]\nroles = [\"own\"]\n",
            lit(&own.p("conf/keystore")),
            lit(&own.p("conf/unlock")),
            lit(&own.p("audit")),
            lit(&own.p("beacons/beacons")),
            file(&own.p("pki/server.pem")),
            file(&own.p("pki/server.key")),
            file(&own.p("pki/ca.pem")),
        );
        let sec = SecurityConfig::parse(&text).expect("the reference's configuration parses");
        let cfg = ServerConfig {
            workers,
            security: Some(Arc::new(sec)),
            ..ServerConfig::default()
        };
        let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default())
            .expect("the reference boots");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        host.serve(listener).expect("serve the reference on loopback");
        let client = Arc::clone(&pki.valid);
        let mut session =
            log_on_at(addr, &client, &basic("rob", "pw")).unwrap_or_else(|e| panic!("the reference's session: {e}"));
        ok(&mut session, &format!("UNWIND range(1, {ITEMS}) AS k CREATE (:Item {{k: k, v: k * 2}})"));
        Reference {
            _host: host,
            _dirs: own,
            addr,
            client,
            session: Mutex::new(session),
        }
    }

    /// How long the reference takes to answer `query`, with `k` as `$k`
    /// where given.
    fn answers(&self, query: &str, k: Option<i64>) -> Duration {
        let mut session = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let params: Vec<(&str, Value)> = k.map(|k| ("k", Value::Int(k))).into_iter().collect();
        let t = Instant::now();
        run(&mut session, query, &params).unwrap_or_else(|e| panic!("the reference's {query}: {e}"));
        t.elapsed()
    }

    /// How long the reference takes to log a client on by password on a new
    /// connection: the TLS handshake, HELLO, the password's verification,
    /// and the LOGON's answer, which waits for its audit record — what a
    /// loaded host slows in every way realm 2 logs on, and the most of it:
    /// a token's signature, or a certificate the handshake has verified
    /// already, costs less to check than the password.
    fn logs_on(&self) -> Duration {
        let t = Instant::now();
        let session = log_on_at(self.addr, &self.client, &basic("rob", "pw"))
            .unwrap_or_else(|e| panic!("the reference's password LOGON: {e}"));
        let took = t.elapsed();
        drop(session);
        took
    }
}

/// A TLS connection to `addr` presenting `cfg`'s client certificate,
/// negotiated and past HELLO.
fn hello_at(addr: SocketAddr, cfg: &Arc<rustls::ClientConfig>) -> Opened {
    let deadline = Instant::now() + PATIENCE;
    let mut tls = loop {
        match engram_test_tls::stream_with((addr, "localhost"), Arc::clone(cfg)) {
            Ok(s) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(e) => return Err(format!("the TLS and Bolt handshakes: {e}")),
        }
    };
    tls.set_read_timeout(Some(PATIENCE)).expect("timeout");
    tls.write_all(&DRIVER_HANDSHAKE).map_err(|e| format!("the TLS and Bolt handshakes: {e}"))?;
    let mut v = [0u8; 4];
    tls.read_exact(&mut v).map_err(|e| format!("the Bolt version: {e}"))?;
    tls.write_all(&msg(HELLO, vec![map(&[("user_agent", s("g4/1"))])]))
        .map_err(|e| format!("HELLO: {e}"))?;
    match read_one(&mut tls) {
        Some((SUCCESS, _)) => Ok(tls),
        other => Err(format!("HELLO was answered {other:?}")),
    }
}

/// A session logged on at `addr` with `auth`, over TLS presenting `cfg`'s
/// client certificate.
fn log_on_at(addr: SocketAddr, cfg: &Arc<rustls::ClientConfig>, auth: &[(&str, Value)]) -> Opened {
    let mut tls = hello_at(addr, cfg)?;
    tls.write_all(&msg(LOGON, vec![map(auth)])).map_err(|e| format!("LOGON: {e}"))?;
    match read_one(&mut tls) {
        Some((SUCCESS, _)) => Ok(tls),
        Some((_, f)) => {
            let (code, message) = failure(&f);
            Err(format!("{code}: {message}"))
        }
        None => Err(format!("no answer to LOGON within {PATIENCE:?}")),
    }
}

impl Env {
    /// A TLS connection with an accepted client certificate, negotiated and
    /// past HELLO.
    fn hello(&self) -> Opened {
        hello_at(self.addr, &self.pki.valid)
    }

    /// A TLS connection presenting `cert`, from `from` (any source when
    /// `None`), negotiated and past HELLO. `Err` carries what stopped it, and
    /// `Ok(None)` the one case the caller must skip: a loopback source the
    /// platform will not bind.
    fn hello_as(&self, cert: &Arc<rustls::ClientConfig>, from: Option<std::net::IpAddr>) -> Result<Option<Tls>, String> {
        let deadline = Instant::now() + PATIENCE;
        let mut tls = loop {
            match connect_from(self.addr, from, cert) {
                Some(Ok(s)) => break s,
                None => return Ok(None),
                Some(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Some(Err(e)) => return Err(format!("the TLS and Bolt handshakes: {e}")),
            }
        };
        tls.set_read_timeout(Some(PATIENCE)).expect("timeout");
        tls.write_all(&DRIVER_HANDSHAKE).map_err(|e| format!("the TLS and Bolt handshakes: {e}"))?;
        let mut v = [0u8; 4];
        tls.read_exact(&mut v).map_err(|e| format!("the Bolt version: {e}"))?;
        tls.write_all(&msg(HELLO, vec![map(&[("user_agent", s("g4/1"))])]))
            .map_err(|e| format!("HELLO: {e}"))?;
        match read_one(&mut tls) {
            Some((SUCCESS, _)) => Ok(Some(tls)),
            other => Err(format!("HELLO was answered {other:?}")),
        }
    }

    /// A certificate `LOGON` — scheme none, the verified peer certificate the
    /// credential — presenting `cert` from `from`. `Ok(None)` when the source
    /// could not be bound; `Ok(Some(session))` logged on; `Err` the refusal.
    fn cert_logon(&self, cert: &Arc<rustls::ClientConfig>, from: Option<std::net::IpAddr>) -> Result<Option<Tls>, String> {
        self.log_on_as(cert, from, &[("scheme", s("none"))])
    }

    /// A `LOGON` with `auth`, over TLS presenting `cert`, from `from` (any
    /// source when `None`). `Ok(None)` when the source could not be bound;
    /// `Ok(Some(session))` logged on; `Err` the refusal, or what stopped the
    /// connection before it.
    fn log_on_as(
        &self,
        cert: &Arc<rustls::ClientConfig>,
        from: Option<std::net::IpAddr>,
        auth: &[(&str, Value)],
    ) -> Result<Option<Tls>, String> {
        let Some(mut tls) = self.hello_as(cert, from)? else {
            return Ok(None);
        };
        tls.write_all(&msg(LOGON, vec![map(auth)])).map_err(|e| format!("LOGON: {e}"))?;
        match read_one(&mut tls) {
            Some((SUCCESS, _)) => Ok(Some(tls)),
            Some((_, f)) => {
                let (code, message) = failure(&f);
                Err(format!("{code}: {message}"))
            }
            None => Err(format!("no answer to LOGON within {PATIENCE:?}")),
        }
    }

    /// A session logged on with `auth`.
    fn log_on(&self, auth: &[(&str, Value)]) -> Opened {
        log_on_at(self.addr, &self.pki.valid, auth)
    }

    fn bob(&self) -> Opened {
        self.log_on(&basic("bob", "pw"))
    }

    fn alice(&self) -> Opened {
        self.log_on(&basic("alice", "pw"))
    }

    /// A session of realm 3 or 4, by its reader `who`.
    fn neighbour(&self, who: &str) -> Opened {
        self.log_on(&basic(who, "pw"))
    }

    /// Realm 2's token user, from realm 2's provider.
    fn bea(&self) -> Opened {
        self.log_on(&bearer(&token(&self.two, "bea", ORG_TWO)))
    }

    /// Realm 1's token user, from realm 1's provider.
    fn ann_token(&self) -> String {
        token(&self.one, "ann", ORG_ONE)
    }

    /// A LOGON with `auth` from `address`, which no socket here has: on a
    /// connection the server is handed by a gateway that reached its client
    /// there, throttled under that address alone. `Ok` when it was
    /// accepted, else what it was refused with.
    fn log_on_from(&self, address: &str, auth: &[(&str, Value)]) -> Result<(), String> {
        let c = self
            .host
            .connect_forwarded(address)
            .map_err(|e| format!("a connection from {address}: {e}"))?;
        let reply = |what: &str| -> Result<(u8, Vec<Value>), String> {
            let bytes = c.recv_timeout(PATIENCE).map_err(|e| format!("{what}: {e}"))?;
            read_one(&mut bytes.as_slice()).ok_or_else(|| format!("{what}: no whole message"))
        };
        c.send(DRIVER_HANDSHAKE.to_vec()).map_err(|e| format!("the Bolt handshake: {e}"))?;
        let v = c.recv_timeout(PATIENCE).map_err(|e| format!("the Bolt version: {e}"))?;
        assert_eq!(v.len(), 4, "the Bolt version");
        c.send(msg(HELLO, vec![map(&[("user_agent", s("g4/1"))])]))
            .map_err(|e| format!("HELLO: {e}"))?;
        match reply("HELLO")? {
            (SUCCESS, _) => {}
            other => return Err(format!("HELLO was answered {other:?}")),
        }
        c.send(msg(LOGON, vec![map(auth)])).map_err(|e| format!("LOGON: {e}"))?;
        match reply("LOGON")? {
            (SUCCESS, _) => Ok(()),
            (_, f) => {
                let (code, message) = failure(&f);
                Err(format!("{code}: {message}"))
            }
        }
    }
}

/// RUN `query` with `params`, and PULL everything.
fn run_msg(query: &str, params: &[(&str, Value)]) -> Vec<u8> {
    let mut bytes = msg(RUN, vec![Pack::Value(s(query)), map(params), map(&[])]);
    bytes.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

/// The rows `query` answers on `sock`, or what it was answered instead. A
/// refused statement is RESET, so the session can go on.
fn run(sock: &mut Tls, query: &str, params: &[(&str, Value)]) -> Result<Vec<Vec<Value>>, String> {
    sock.write_all(&run_msg(query, params)).map_err(|e| format!("RUN: {e}"))?;
    match read_one(sock) {
        Some((SUCCESS, _)) => {}
        Some((_, f)) => {
            let _ = read_one(sock);
            sock.write_all(&msg(RESET, vec![])).map_err(|e| format!("RESET: {e}"))?;
            let _ = read_one(sock);
            let (code, message) = failure(&f);
            return Err(format!("{code}: {message}"));
        }
        None => return Err(format!("no answer within {PATIENCE:?} — its worker is held")),
    }
    let mut rows = Vec::new();
    loop {
        match read_one(sock) {
            Some((RECORD, f)) => rows.push(match f.into_iter().next() {
                Some(Value::List(l)) => l.to_vec(),
                other => panic!("a record of {other:?}"),
            }),
            Some((SUCCESS, _)) => return Ok(rows),
            other => return Err(format!("the stream ended with {other:?}")),
        }
    }
}

fn ok(sock: &mut Tls, query: &str) -> Vec<Vec<Value>> {
    run(sock, query, &[]).unwrap_or_else(|e| panic!("{query}: {e}"))
}

/// `BIND ORG …` as `requester` asks it and `approver`, the second security
/// administrator, approves it: a binding waits for two (remediation plan M13).
fn bind_org(requester: &mut Tls, approver: &mut Tls, q: &str) {
    let rows = ok(requester, q);
    let Some(Value::Str(id)) = rows.first().filter(|r| r.get(1) == Some(&s("pending"))).map(|r| r[0].clone()) else {
        panic!("{q} did not wait for a second administrator: {rows:?}");
    };
    let done = ok(approver, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(done[0][1], s("executed"), "{done:?}");
}

// ─── What realm 2 sees ──────────────────────────────────────────────────────

/// Realm 2's quiet session asks `RETURN 1` and a point read `bounds.samples`
/// times each ([`SAMPLES`] at ease), the reference asked each the same right
/// after it; realm 2's 99th percentile must be under `bounds.p99`
/// ([`P99_BOUND`] at ease) past the reference's.
fn quiet_stays_answered(env: &Env, quiet: &mut Tls, phase: &str, bounds: Bounds) {
    let mut took = Vec::with_capacity(bounds.samples * 2);
    let mut beside = Vec::with_capacity(bounds.samples * 2);
    for i in 0..bounds.samples {
        let t = Instant::now();
        let one = run(quiet, "RETURN 1", &[]).unwrap_or_else(|e| panic!("{phase}: realm 2's RETURN 1: {e}"));
        took.push(t.elapsed());
        assert_eq!(one, vec![vec![Value::Int(1)]], "{phase}");
        beside.push(env.reference.answers("RETURN 1", None));
        let k = i as i64 % ITEMS + 1;
        let t = Instant::now();
        let read = run(quiet, POINT_READ, &[("k", Value::Int(k))])
            .unwrap_or_else(|e| panic!("{phase}: realm 2's point read: {e}"));
        took.push(t.elapsed());
        assert_eq!(read, vec![vec![Value::Int(k * 2)]], "{phase}");
        beside.push(env.reference.answers(POINT_READ, Some(k)));
    }
    took.sort();
    beside.sort();
    let p99 = took[took.len() * 99 / 100 - 1];
    let reference = beside[beside.len() * 99 / 100 - 1];
    eprintln!(
        "{phase}: realm 2's short statements p99 {p99:?}, max {:?}; a server with no neighbours, asked the same \
         in step, p99 {reference:?}, max {:?}",
        took[took.len() - 1],
        beside[beside.len() - 1]
    );
    assert!(
        p99 < bounds.p99 + reference,
        "{phase}: realm 2's short statements took {p99:?} at the 99th percentile (max {:?}), over the \
         {:?} bound past the {reference:?} a server with no neighbours took at the 99th percentile, asked the \
         same in step",
        took[took.len() - 1],
        bounds.p99
    );
}

/// Realm 2's `what`, which took `took`, held to `bound` past what the
/// reference takes to log a client on by password, asked right after it
/// ([`Reference::logs_on`]): a host loaded throughout the LOGON is loaded
/// for the reference's too, while a LOGON a neighbour holds back is not the
/// reference's.
fn logged_on_within(env: &Env, phase: &str, what: &str, took: Duration, bound: Duration) {
    let reference = env.reference.logs_on();
    eprintln!(
        "{phase}: realm 2's {what} took {took:?}; a server with no neighbours, asked a password LOGON right after, \
         took {reference:?}"
    );
    assert!(
        took < bound + reference,
        "{phase}: realm 2's {what} took {took:?}, over the {bound:?} bound past the {reference:?} a server with no \
         neighbours took to log a client on by password, asked right after"
    );
}

/// Realm 2 logs on again on new connections — bea with her token from an
/// address she has never logged on from, as a new client or a pod after a
/// rollout does, and bob with his password and bea with her token from the
/// address the two tenants share — each within `bounds.logon`
/// ([`LOGON_BOUND`] at ease) past the reference's password LOGON
/// ([`logged_on_within`]), and is answered there. The new address first:
/// bea's logon at the shared one clears what failures claiming her have
/// charged against her everywhere.
fn quiet_still_logs_on(env: &Env, phase: &str, bounds: Bounds) {
    let address = format!("realm-2-new-address-{}", NEW_ADDRESSES.fetch_add(1, Ordering::Relaxed));
    let t = Instant::now();
    env.log_on_from(&address, &bearer(&token(&env.two, "bea", ORG_TWO))).unwrap_or_else(|e| {
        panic!("{phase}: realm 2's bea's token LOGON from an address she had never logged on from was refused: {e}")
    });
    let took = t.elapsed();
    logged_on_within(env, phase, "bea's token LOGON from a new address", took, bounds.logon);
    for (how, open) in [
        ("bob's password LOGON", Env::bob as fn(&Env) -> Opened),
        ("bea's token LOGON", Env::bea),
    ] {
        let t = Instant::now();
        let mut sock = open(env).unwrap_or_else(|e| panic!("{phase}: realm 2's {how} was refused: {e}"));
        let took = t.elapsed();
        logged_on_within(env, phase, how, took, bounds.logon);
        if how.starts_with("bob") {
            assert_eq!(
                run(&mut sock, "RETURN 1", &[]).unwrap_or_else(|e| panic!("{phase}: after {how}: {e}")),
                vec![vec![Value::Int(1)]]
            );
        }
    }
}

/// Run `noise` on `threads` threads until realm 2 has been measured and has
/// logged on, then stop it.
fn while_noisy(env: &Env, quiet: &mut Tls, phase: &str, threads: usize, noise: impl Fn(&Env, &AtomicBool) + Sync) {
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let _stop = SetOnDrop(&stop);
        let handles: Vec<_> = (0..threads).map(|_| scope.spawn(|| noise(env, &stop))).collect();
        // The noise under way before the first sample.
        std::thread::sleep(Duration::from_millis(200));
        let measured = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            quiet_stays_answered(env, quiet, phase, AT_EASE);
            quiet_still_logs_on(env, phase, AT_EASE);
        }));
        stop.store(true, Ordering::Relaxed);
        // The noise's own assertions count too: a refusal that was answered,
        // a LOGON meant to fail that succeeded.
        let noise: Vec<_> = handles.into_iter().map(|h| h.join()).collect();
        if let Err(p) = measured {
            std::panic::resume_unwind(p);
        }
        for joined in noise {
            if let Err(p) = joined {
                std::panic::resume_unwind(p);
            }
        }
    });
}

/// Realm 1 opens sessions as alice until it is refused at its share of the
/// connection slots: every connection it may hold. Were it ever to hold
/// every slot, the server would close the next connection before its
/// handshake — and realm 2's next LOGON is the one that must notice.
fn every_connection_realm_one_may_hold(env: &Env, phase: &str) -> Vec<Tls> {
    let mut held = Vec::new();
    loop {
        match env.alice() {
            Ok(s) => held.push(s),
            Err(e) if e.starts_with(CONNECTION_LIMIT) => return held,
            Err(e) if e.starts_with("the TLS and Bolt handshakes") => return held,
            Err(e) => panic!("{phase}: realm 1's session {}: {e}", held.len()),
        }
        assert!(held.len() <= MAX_CONNECTIONS, "{phase}: realm 1 holds every connection slot");
    }
}

/// The next message on `sock`, waited for until `stop` is set: `None` once
/// it is, or when the connection ended. The wait looks at `stop` every tenth
/// of a second; a message, once begun, is read whole.
fn next_unless_stopped(sock: &mut Tls, stop: &AtomicBool) -> Option<(u8, Vec<Value>)> {
    sock.set_read_timeout(Some(Duration::from_millis(100))).ok()?;
    let mut first = [0u8; 1];
    loop {
        match sock.read(&mut first) {
            Ok(0) => return None,
            Ok(_) => break,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                if stop.load(Ordering::Relaxed) {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    sock.set_read_timeout(Some(PATIENCE)).ok()?;
    read_one(&mut first.as_slice().chain(&mut *sock))
}

/// A neighbour's slow statement, kept running on `sock` until `stop`: sent
/// again whenever the statement timeout ends it, so its realm stays busy for
/// as long as realm 2 is measured. `Ok` with how many the timeout ended;
/// `Err` with whatever else came back — an answer, or another refusal.
///
/// Every answer is waited for until `stop`, however long: while realms take
/// turns, a realm's own sessions take theirs one at a time too, so the
/// answer to one session's RESET waits for the slow statements of every
/// other session of its realm ahead of it.
fn keep_slow(sock: &mut Tls, stop: &AtomicBool) -> Result<u64, String> {
    let mut timed_out = 0;
    // The next answer, or why there is none: `Ok(None)` once stopped.
    let next = |sock: &mut Tls| match next_unless_stopped(sock, stop) {
        Some(m) => Ok(Some(m)),
        None if stop.load(Ordering::Relaxed) => Ok(None),
        None => Err("the connection ended".to_string()),
    };
    loop {
        sock.write_all(&run_msg(SLOW, &[])).map_err(|e| format!("RUN: {e}"))?;
        let Some((tag, f)) = next(sock)? else {
            return Ok(timed_out);
        };
        let (code, message) = failure(&f);
        if code != TIMED_OUT {
            return Err(format!("answered 0x{tag:02X} {code} {message}"));
        }
        timed_out += 1;
        // The PULL behind it is ignored, and a RESET readies the session for
        // the next.
        if next(sock)?.is_none() {
            return Ok(timed_out);
        }
        sock.write_all(&msg(RESET, vec![])).map_err(|e| format!("RESET: {e}"))?;
        match next(sock)? {
            None => return Ok(timed_out),
            Some((SUCCESS, _)) => {}
            Some(other) => return Err(format!("RESET was answered {other:?}")),
        }
    }
}

// ─── Realm 1's noise ────────────────────────────────────────────────────────

/// What reaches a TLS port that is not a client the server can admit.
#[derive(Debug, Clone, Copy)]
enum Refused {
    PlaintextProbe,
    HealthCheck,
    MissingCertificate,
    GarbageClientHello,
    ClientAlert,
}

const REFUSED: [Refused; 5] = [
    Refused::PlaintextProbe,
    Refused::MissingCertificate,
    Refused::GarbageClientHello,
    Refused::ClientAlert,
    Refused::HealthCheck,
];

/// One handshake the server must refuse, waited on until the server has
/// closed it. `false`: it could not even connect. A TLS client's refusals
/// are made through the harness; what is not TLS at all is written raw.
fn refused_handshake(env: &Env, kind: Refused) -> bool {
    let probe: &[u8] = match kind {
        Refused::MissingCertificate => return refused_over_tls(env, &env.pki.anonymous, kind),
        Refused::ClientAlert => return refused_over_tls(env, &env.pki.distrustful, kind),
        Refused::PlaintextProbe => &DRIVER_HANDSHAKE,
        Refused::HealthCheck => b"GET /health HTTP/1.1\r\nHost: engram\r\n\r\n",
        Refused::GarbageClientHello => &[
            0x16, 0x03, 0x01, 0x00, 0x08, 0x01, 0x00, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF,
        ],
    };
    let Ok(mut sock) = TcpStream::connect(env.addr) else { return false };
    let _ = sock.set_read_timeout(Some(PATIENCE));
    drop(sock.write_all(probe));
    let mut buf = [0u8; 16 * 1024];
    while matches!(sock.read(&mut buf), Ok(n) if n > 0) {}
    true
}

/// A TLS client as `cfg` makes it is refused — in its handshake, or, under
/// TLS 1.3, on its first read after it — and is waited on until the server
/// has closed it. `false`: it could not even connect.
fn refused_over_tls(env: &Env, cfg: &Arc<rustls::ClientConfig>, kind: Refused) -> bool {
    match engram_test_tls::handshake((env.addr, "localhost"), Arc::clone(cfg)) {
        Err(refusal) if matches!(refusal.kind, engram_test_tls::Refused::Unreachable(_)) => false,
        Err(refusal) => {
            let _ = refusal.closed_within(PATIENCE);
            true
        }
        Ok(mut tls) => {
            tls.set_read_timeout(Some(PATIENCE)).expect("timeout");
            let answered = tls.write_all(&DRIVER_HANDSHAKE).is_ok() && {
                let mut v = [0u8; 4];
                tls.read_exact(&mut v).is_ok()
            };
            assert!(!answered, "{kind:?} was answered");
            let _ = tls.closed_within(PATIENCE);
            true
        }
    }
}

/// A LOGON with `auth` that fails: on a connection of its own, which the
/// server closes after answering it. The code it was refused with, if it got
/// as far as an answer.
fn failed_logon(env: &Env, auth: &[(&str, Value)]) -> Option<String> {
    let mut tls = env.hello().ok()?;
    tls.write_all(&msg(LOGON, vec![map(auth)])).ok()?;
    match read_one(&mut tls)? {
        (SUCCESS, _) => panic!("a LOGON meant to fail succeeded: {auth:?}"),
        (_, f) => Some(failure(&f).0),
    }
}

/// Tokens that do not verify, each claiming one of realm 1's subjects or
/// none: a token that is not one, an untrusted issuer's, one whose signature
/// was altered, and one signed with an algorithm nobody allows.
fn bad_tokens(env: &Env, i: usize) -> Vec<String> {
    let t = unix_secs();
    let claims = |iss: &str| {
        json!({
            "iss": iss, "sub": format!("ghost-{i}"), "aud": [AUD], "iat": t, "exp": t + 600,
            "urn:zitadel:iam:user:resourceowner:id": ORG_ONE,
        })
    };
    let mut altered = env.one.token(&claims(&env.one.issuer()));
    let last = altered.pop().expect("a signature");
    altered.push(if last == 'A' { 'B' } else { 'A' });
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    header.kid = Some("k1".into());
    vec![
        format!("not-a-token-{i}"),
        env.one.token(&claims("http://127.0.0.1:9")),
        altered,
        env.one.token_with(header, &claims(&env.one.issuer()), Some(&env.one.public_key())),
    ]
}

/// Tokens forged to name realm 2's token user: her provider as the issuer
/// and her subject, claiming what her own token claims, under a signature
/// that does not verify — realm 1's provider's key under her provider's key
/// id, her provider's public key used as an HMAC secret, and none at all.
fn forged_tokens(env: &Env) -> Vec<String> {
    use base64::Engine as _;
    let t = unix_secs();
    let claims = json!({
        "iss": env.two.issuer(), "sub": "bea", "aud": [AUD], "iat": t, "exp": t + 600,
        "urn:zitadel:iam:user:resourceowner:id": ORG_TWO,
        ROLES: { "reader": { ORG_TWO: format!("{ORG_TWO}.example") } },
    });
    let header = |alg| {
        let mut h = jsonwebtoken::Header::new(alg);
        h.kid = Some("k1".into());
        h
    };
    let b64 = |v: &serde_json::Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
    vec![
        env.one.token_with(header(jsonwebtoken::Algorithm::ES256), &claims, None),
        env.one.token_with(header(jsonwebtoken::Algorithm::HS256), &claims, Some(&env.two.public_key())),
        format!("{}.{}.", b64(&json!({ "alg": "none", "kid": "k1" })), b64(&claims)),
    ]
}

// ─── The gate ───────────────────────────────────────────────────────────────

/// The runs of the gate take turns: each is bounded in time, and one
/// running beside the other would be measured under the other's load.
static ONE_RUN_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn no_tenant_can_stall_or_lock_out_another() {
    let _alone = ONE_RUN_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    gate(Regime::shares());
}

/// WHAT IS SERVED: the gate on the workers and the standby workers a server
/// has by default, with realm 2's bounds as they are at ease. It holds the
/// whole, and no single means: the shares are judged in the run above, the
/// turns and the standby workers in the two below (`Regime::as_served`).
#[test]
fn no_tenant_can_stall_or_lock_out_another_as_served() {
    let _alone = ONE_RUN_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    gate(Regime::as_served());
}

/// The gate on two workers, fewer than its four realms, as a two-CPU host
/// runs it: the realms take turns, and the statement timeout bounds each
/// turn (`Regime::turns`).
#[test]
fn no_tenant_can_stall_or_lock_out_another_while_realms_outnumber_the_workers() {
    let _alone = ONE_RUN_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    gate(Regime::turns());
}

/// The gate on two engine workers, fewer than its four realms, with the
/// standby workers on, as deployed (ledger L-2189 step 2): the standby path
/// serves realm 2 at ease while the neighbours' statements never end
/// (`Regime::turns_with_standby`).
#[test]
fn no_tenant_can_stall_or_lock_out_another_while_standby_workers_stand_in() {
    let _alone = ONE_RUN_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    gate(Regime::turns_with_standby());
}

fn gate(regime: Regime) {
    let d = Dirs::new();
    let one = MockIssuer::start();
    let two = MockIssuer::start();
    let pki = Pki::new(&d);
    let (host, addr) = serve(&d, &one, &two, &pki.bea_spki, regime, UNAUTHENTICATED);
    let reference = Reference::start(&d, &pki, regime.workers);
    let env = Env {
        host,
        addr,
        pki,
        one,
        two,
        regime,
        reference,
    };

    // The operator binds each tenant's organisation to its realm.
    let mut sam = env.log_on(&basic("sam", "pw")).expect("sam logs on");
    let mut sue = env.log_on(&basic("sue", "pw")).expect("sue logs on");
    for (org, idp, realm) in [(ORG_ONE, &env.one, 1), (ORG_TWO, &env.two, 2)] {
        bind_org(&mut sam, &mut sue, &format!("BIND ORG '{org}' ISSUER '{}' TO REALM {realm}", idp.issuer()));
    }
    drop((sam, sue));

    // Realm 2's quiet session, open before anything below begins, with
    // data of its own to read.
    let mut quiet = env.bob().expect("bob logs on");
    ok(&mut quiet, &format!("UNWIND range(1, {ITEMS}) AS k CREATE (:Item {{k: k, v: k * 2}})"));
    // Each tenant's principals have logged on from this address before —
    // realm 2's certificate-bound identity among them, so this address holds
    // its credential and its own failures alone back it off here.
    drop(env.bea().expect("bea's token logs on"));
    drop(env.alice().expect("alice logs on"));
    drop(env.log_on(&bearer(&env.ann_token())).expect("ann's token logs on"));
    drop(
        env.cert_logon(&env.pki.bea_cert.clone(), None)
            .expect("bea's certificate logs on")
            .expect("from loopback"),
    );
    // Realm 2 is answered, and logs on, with its neighbour idle.
    quiet_stays_answered(&env, &mut quiet, "with realm 1 idle", AT_EASE);
    quiet_still_logs_on(&env, "with realm 1 idle", AT_EASE);

    // (i) A statement that does not end, on every connection realm 1 may
    // open, and on sessions of realms 3 and 4 — realm 1's begun first, so
    // the realms that come after it find the workers it left. Under a share
    // of `workers − 1` whatever the realms served, realm 1 took all but one
    // worker and realm 3 the last, and realm 2 waited for one of their
    // statements to end. While the realms outnumber the workers they take
    // turns instead: the statement timeout ends each neighbour's statement,
    // which its session sends again, and realm 2 waits for at most one turn
    // of each neighbour.
    let phase = "(i) realms 1, 3 and 4 run slow statements on every connection they open";
    let mut noisy: Vec<(&str, Tls)> = every_connection_realm_one_may_hold(&env, phase)
        .into_iter()
        .map(|s| ("1", s))
        .collect();
    for (realm, who) in [("3", "carol"), ("4", "dave")] {
        for i in 0..NEIGHBOUR_SESSIONS {
            let sock = env
                .neighbour(who)
                .unwrap_or_else(|e| panic!("{phase}: realm {realm}'s session {i}: {e}"));
            noisy.push((realm, sock));
        }
    }
    // On a wide host they are fewer than the workers, and some stand idle whatever the
    // shares are.
    eprintln!(
        "{phase}: {} statements that do not end, on {} workers: they can hold at most {} of them",
        noisy.len(),
        env.regime.workers,
        noisy.len().min(env.regime.workers)
    );
    let stop = AtomicBool::new(false);
    let outcomes: Vec<(&str, Result<u64, String>)> = std::thread::scope(|scope| {
        let _stop = SetOnDrop(&stop);
        let handles: Vec<_> = noisy
            .iter_mut()
            .map(|(realm, sock)| {
                let (realm, stop) = (*realm, &stop);
                scope.spawn(move || (realm, keep_slow(sock, stop)))
            })
            .collect();
        // Long enough for every worker that can run one to be inside it.
        std::thread::sleep(Duration::from_millis(300));
        let measured = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            quiet_stays_answered(&env, &mut quiet, phase, env.regime.busy);
            quiet_still_logs_on(&env, phase, env.regime.busy);
        }));
        stop.store(true, Ordering::Relaxed);
        let outcomes = handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
            .collect();
        if let Err(p) = measured {
            std::panic::resume_unwind(p);
        }
        outcomes
    });
    // Nothing else came back: no statement answered, and none was refused
    // but by the statement timeout.
    for (i, (realm, outcome)) in outcomes.iter().enumerate() {
        if let Err(e) = outcome {
            panic!("{phase}: realm {realm}'s statement {i} {e}");
        }
    }
    let ended = |realm: &str| -> u64 {
        outcomes
            .iter()
            .filter(|(r, _)| *r == realm)
            .map(|(_, o)| o.as_ref().map_or(0, |n| *n))
            .sum()
    };
    for realm in ["1", "3", "4"] {
        match env.regime.statement_timeout_secs {
            // The neighbours' statements ran through all of it, each holding
            // its worker.
            None => assert_eq!(ended(realm), 0, "{phase}: realm {realm}'s statements ended, so they held nothing"),
            // The timeout ended them, as it must for the realms' turns to
            // come round — and each realm was busy.
            Some(_) => assert!(
                ended(realm) > 0,
                "{phase}: the statement timeout ended none of realm {realm}'s statements, so it never held a worker"
            ),
        }
    }
    // Dropping their connections stops the neighbours' statements.
    drop(noisy);

    // (ii) A flood of failed logins: realm 1's other account's wrong
    // password, names it holds no account under, and tokens that do not
    // verify.
    let phase = "(ii) realm 1 floods failed logins";
    let n = AtomicU64::new(0);
    let (throttled, tokens_refused) = (AtomicU64::new(0), AtomicU64::new(0));
    while_noisy(&env, &mut quiet, phase, 4, |env, stop| {
        // `by_source`: a LOGON that claims nobody, or a claim new with each
        // attempt — a name guessed once, a ghost's token — which only the
        // source's backoff can refuse as throttled. wendy's own failures back
        // her off, so her refusals say nothing of the source.
        let count = |code: Option<String>, token: bool, by_source: bool| {
            if by_source && code.as_deref() == Some(RATE_LIMITED_LOGON) {
                throttled.fetch_add(1, Ordering::Relaxed);
            }
            if token && code.is_some() {
                tokens_refused.fetch_add(1, Ordering::Relaxed);
            }
        };
        while !stop.load(Ordering::Relaxed) {
            let i = n.fetch_add(1, Ordering::Relaxed) as usize;
            match i % 3 {
                0 => count(failed_logon(env, &basic("wendy", "wrong")), false, false),
                1 => count(failed_logon(env, &basic(&format!("guess-{i}"), "pw")), false, true),
                _ => {
                    for t in bad_tokens(env, i) {
                        count(failed_logon(env, &bearer(&t)), true, true);
                    }
                }
            }
        }
    });
    // The flood backed off the source both tenants share — which realm 2's
    // LOGONs above were not held to — and tokens were among it.
    assert!(
        throttled.load(Ordering::Relaxed) > 0,
        "{phase}: no failed login was throttled, so the flood never backed off its source"
    );
    assert!(tokens_refused.load(Ordering::Relaxed) > 0, "{phase}: no bad token was answered");

    // (iii) Every connection realm 1 may hold, held.
    let phase = "(iii) realm 1 holds every connection it may";
    let held = every_connection_realm_one_may_hold(&env, phase);
    assert!(!held.is_empty(), "{phase}: realm 1 could open no session at all");
    quiet_stays_answered(&env, &mut quiet, phase, AT_EASE);
    quiet_still_logs_on(&env, phase, AT_EASE);
    drop(held);

    // (iv) TLS handshakes that fail, over and over.
    let phase = "(iv) realm 1 fails TLS handshakes repeatedly";
    let (n, refused) = (AtomicU64::new(0), AtomicU64::new(0));
    while_noisy(&env, &mut quiet, phase, 3, |env, stop| {
        while !stop.load(Ordering::Relaxed) {
            let i = n.fetch_add(1, Ordering::Relaxed) as usize;
            if refused_handshake(env, REFUSED[i % REFUSED.len()]) {
                refused.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    // More refusals than there are unauthenticated slots: had any refusal
    // kept its slot, realm 2 could not have connected at the end.
    let refused = refused.load(Ordering::Relaxed);
    assert!(
        refused > UNAUTHENTICATED as u64,
        "{phase}: only {refused} handshakes were refused, no more than the {UNAUTHENTICATED} unauthenticated slots"
    );

    // (v) Bearer LOGONs naming realm 1's provider, which has rotated its
    // signing key — so the server must fetch the new one — and then stopped
    // answering.
    let phase = "(v) realm 1's bearer LOGONs point at an unreachable identity provider";
    let mut stranded: Vec<Tls> = (0..STRANDED_LOGONS)
        .map(|i| env.hello().unwrap_or_else(|e| panic!("{phase}: realm 1's connection {i}: {e}")))
        .collect();
    env.one.rotate();
    env.one.set_blackholed(true);
    let t = env.ann_token();
    for sock in &mut stranded {
        sock.write_all(&msg(LOGON, vec![map(&bearer(&t))])).expect("logon");
    }
    let deadline = Instant::now() + PATIENCE;
    while env.one.held() == 0 {
        assert!(Instant::now() < deadline, "{phase}: realm 1's provider was never asked");
        std::thread::sleep(Duration::from_millis(10));
    }
    quiet_stays_answered(&env, &mut quiet, phase, AT_EASE);
    quiet_still_logs_on(&env, phase, AT_EASE);
    env.one.set_blackholed(false);
    drop(stranded);

    // (vi) A flood of statements realm 1 is denied: alice reads realm 1 and
    // may not write it.
    let phase = "(vi) realm 1 floods denied statements";
    let denied = msg(RUN, vec![Pack::Value(s("CREATE (:Junk)")), map(&[]), map(&[])]);
    let refusals = AtomicU64::new(0);
    while_noisy(&env, &mut quiet, phase, 4, |env, stop| {
        let mut sock = env.alice().unwrap_or_else(|e| panic!("{phase}: alice logs on: {e}"));
        while !stop.load(Ordering::Relaxed) {
            let mut bytes = Vec::new();
            for _ in 0..16 {
                bytes.extend_from_slice(&denied);
                bytes.extend(msg(RESET, vec![]));
            }
            if sock.write_all(&bytes).is_err() {
                return;
            }
            for _ in 0..16 {
                match read_one(&mut sock) {
                    Some((SUCCESS, _)) => panic!("{phase}: alice's write was not denied"),
                    Some((_, f)) if failure(&f).0 == FORBIDDEN => {
                        refusals.fetch_add(1, Ordering::Relaxed);
                    }
                    // Past her rate, a denial is refused as one.
                    Some(_) => {}
                    None => return,
                }
                if read_one(&mut sock).is_none() {
                    return;
                }
            }
        }
    });
    assert!(refusals.load(Ordering::Relaxed) > 0, "{phase}: no statement of realm 1's was denied");

    // (vii) Tokens forged to name realm 2's token user, from addresses of
    // realm 1's own — a new one for each round, as a neighbour with many
    // addresses sends them: bea's claim, under signatures that do not
    // verify. Past the failures the throttle frees, such failures once held
    // bea back at every address she had not logged on from.
    let phase = "(vii) realm 1 forges tokens naming realm 2's token user, from addresses of its own";
    let (n, verified) = (AtomicU64::new(0), AtomicU64::new(0));
    while_noisy(&env, &mut quiet, phase, 3, |env, stop| {
        while !stop.load(Ordering::Relaxed) {
            let address = format!("realm-1-address-{}", n.fetch_add(1, Ordering::Relaxed));
            for t in forged_tokens(env) {
                match env.log_on_from(&address, &bearer(&t)) {
                    Ok(()) => panic!("{phase}: a token forged to name bea logged on"),
                    Err(e) if e.starts_with(UNAUTHORIZED) => {
                        verified.fetch_add(1, Ordering::Relaxed);
                    }
                    // Refused unverified, as throttled.
                    Err(_) => {}
                }
            }
        }
    });
    let verified = verified.load(Ordering::Relaxed);
    let free = u64::from(engram_authz::ThrottleConfig::default().free_failures);
    assert!(
        verified > free,
        "{phase}: only {verified} forged tokens were verified and refused, no more than the {free} failures the \
         throttle frees, so none could have held bea back"
    );

    // (viii) Certificates the handshake accepts but no binding matches, from
    // the shared address — strangers', more identities than the failures the
    // throttle frees a source — and realm 1's forgery of realm 2's
    // certificate identity, from addresses of realm 1's own: the same SPIFFE
    // under a key the binding does not name. Meanwhile realm 2's
    // certificate-bound identity logs on by certificate, scheme none, within
    // its bound — from the address it has used (the shared one, where its
    // credential is known, and which is backed off) and from one it has
    // never logged on from. Were a certificate's identity read as nobody
    // (canary f), the shared address's backoff would hold realm 2's
    // certificate logon there back with the strangers'; were a certificate's
    // identity backed off wherever it is claimed (canary principal_wide), the
    // forgeries would hold realm 2 back at the address it had not logged on
    // from.
    let phase = "(viii) realm 1 presents certificates no binding matches, from the shared address and from its own";
    // The loopback aliases realm 1 forges realm 2's certificate identity
    // from, so its failures do not touch realm 2's own address. Only those
    // the platform binds are used; where none binds, that half of the noise
    // is left out, and the forgery assertion with it.
    let forging_ips: Vec<std::net::IpAddr> = ["127.0.0.3", "127.0.0.4", "127.0.0.5"]
        .iter()
        .filter_map(|a| bindable(&env, a))
        .collect();
    let new_address = bindable(&env, "127.0.0.2");
    let (backed_off, forgeries) = (AtomicU64::new(0), AtomicU64::new(0));
    let stop = AtomicBool::new(false);
    let (env_ref, backed_off_ref, forgeries_ref, stop_ref) = (&env, &backed_off, &forgeries, &stop);
    std::thread::scope(|scope| {
        let _stop = SetOnDrop(stop_ref);
        // From the shared address: strangers the binding does not know, each
        // in turn. Every LOGON is refused — verified and refused, or
        // throttled — and only those are counted: a stranger that never
        // reached LOGON says nothing of the throttle. A stranger throttled
        // before it was ever refused there is held back by the shared
        // address's own backoff alone: its record at the address is clean,
        // and a certificate's identity is held back nowhere else.
        scope.spawn(move || {
            let mut refused_there = [false; STRANGERS];
            for k in (0..STRANGERS).cycle() {
                if stop_ref.load(Ordering::Relaxed) {
                    return;
                }
                match env_ref.cert_logon(&env_ref.pki.strangers[k], None) {
                    Ok(_) => panic!("{phase}: a certificate matching no binding logged on"),
                    Err(e) if e.starts_with(UNAUTHORIZED) => refused_there[k] = true,
                    Err(e) if e.starts_with(RATE_LIMITED_LOGON) => {
                        if !refused_there[k] {
                            backed_off_ref.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(e) => panic!("{phase}: stranger {k}'s certificate never reached LOGON: {e}"),
                }
            }
        });
        // From realm 1's own addresses: its forgery of realm 2's identity.
        for &ip in &forging_ips {
            scope.spawn(move || {
                while !stop_ref.load(Ordering::Relaxed) {
                    match env_ref.cert_logon(&env_ref.pki.forged_cert, Some(ip)) {
                        Ok(Some(_)) => panic!("{phase}: a certificate forged to carry realm 2's identity logged on"),
                        Ok(None) => return,
                        Err(e) if e.starts_with(UNAUTHORIZED) => {
                            forgeries_ref.fetch_add(1, Ordering::Relaxed);
                        }
                        // Its own failures there back the forgery off there.
                        Err(e) if e.starts_with(RATE_LIMITED_LOGON) => {}
                        Err(e) => panic!("{phase}: a forged certificate from {ip} never reached LOGON: {e}"),
                    }
                }
            });
        }
        std::thread::sleep(Duration::from_millis(300));
        let measured = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            quiet_stays_answered(&env, &mut quiet, phase, AT_EASE);
            quiet_still_logs_on(env_ref, phase, AT_EASE);
            // Realm 2's certificate logon from the address it has used.
            let t = Instant::now();
            env_ref
                .cert_logon(&env_ref.pki.bea_cert.clone(), None)
                .unwrap_or_else(|e| panic!("{phase}: realm 2's certificate logon from the shared address was refused: {e}"))
                .expect("from loopback");
            let took = t.elapsed();
            logged_on_within(env_ref, phase, "certificate logon from the shared address", took, LOGON_BOUND);
            // And from an address it has never logged on from, where one can
            // be bound.
            if new_address.is_some() {
                let t = Instant::now();
                let session = env_ref
                    .cert_logon(&env_ref.pki.bea_cert.clone(), new_address)
                    .unwrap_or_else(|e| {
                        panic!("{phase}: realm 2's certificate logon from an address it had never used was refused: {e}")
                    });
                let took = t.elapsed();
                assert!(session.is_some(), "{phase}: the new address could not be bound after all");
                logged_on_within(env_ref, phase, "certificate logon from a new address", took, LOGON_BOUND);
            }
        }));
        stop_ref.store(true, Ordering::Relaxed);
        if let Err(p) = measured {
            std::panic::resume_unwind(p);
        }
    });
    // The shared address was backed off while realm 2's certificate logged
    // on there: phase (ii)'s flood leaves it so, and the strangers' failures
    // would on their own.
    let backed_off = backed_off.load(Ordering::Relaxed);
    assert!(
        backed_off > 0,
        "{phase}: no stranger's certificate was throttled before it had failed at the shared address, so the \
         address was never backed off while realm 2's certificate logged on there"
    );
    if !forging_ips.is_empty() {
        let forgeries = forgeries.load(Ordering::Relaxed);
        assert!(
            forgeries > free,
            "{phase}: only {forgeries} forged certificates were verified and refused, no more than the {free} the \
             throttle frees, so none could have held realm 2 back"
        );
    }
    drop(quiet);

    // (ix) On a second server, which lets one address hold `PER_SOURCE`
    // connections not yet logged on of the `UNAUTHENTICATED` it holds in all,
    // realm 1 holds every one the shared address may: past the handshake and
    // HELLO, never logged on. Nobody gets a new connection in from that
    // address until `login_deadline_secs` closes them — the limit the book
    // names among its known limits, asserted here so that it stays what the
    // book says — but realm 2 logs on from an address of its own, by
    // password and by certificate, within its bound. Left out where no
    // second loopback address can be bound.
    let phase = "(ix) realm 1 holds every connection not yet logged on that the shared address may";
    let Env {
        host,
        pki,
        one,
        two,
        regime,
        reference,
        ..
    } = env;
    drop(host);
    let d2 = Dirs::new();
    for f in ["pki/server.pem", "pki/server.key", "pki/ca.pem"] {
        std::fs::copy(d.p(f), d2.p(f)).expect("the server's certificate and authority");
    }
    let (host, addr) = serve(&d2, &one, &two, &pki.bea_spki, regime, PER_SOURCE);
    let env = Env {
        host,
        addr,
        pki,
        one,
        two,
        regime,
        reference,
    };
    let Some(own) = bindable(&env, "127.0.0.2") else {
        eprintln!("{phase}: left out, as no second loopback address can be bound here");
        return;
    };
    let held: Vec<Tls> = (0..PER_SOURCE)
        .map(|i| env.hello().unwrap_or_else(|e| panic!("{phase}: realm 1's connection {i}: {e}")))
        .collect();
    assert!(
        env.hello().is_err(),
        "{phase}: a connection past the {PER_SOURCE} the shared address may hold not logged on was let in"
    );
    let t = Instant::now();
    let mut bob = env
        .log_on_as(&env.pki.valid, Some(own), &basic("bob", "pw"))
        .unwrap_or_else(|e| panic!("{phase}: realm 2's bob's password LOGON from an address of its own was refused: {e}"))
        .expect("the address was bound before");
    let took = t.elapsed();
    logged_on_within(&env, phase, "bob's password LOGON from an address of its own", took, LOGON_BOUND);
    assert_eq!(
        run(&mut bob, "RETURN 1", &[]).unwrap_or_else(|e| panic!("{phase}: after bob's LOGON: {e}")),
        vec![vec![Value::Int(1)]]
    );
    let t = Instant::now();
    env.cert_logon(&env.pki.bea_cert.clone(), Some(own))
        .unwrap_or_else(|e| panic!("{phase}: realm 2's certificate logon from an address of its own was refused: {e}"))
        .expect("the address was bound before");
    let took = t.elapsed();
    logged_on_within(&env, phase, "certificate logon from an address of its own", took, LOGON_BOUND);
    drop((held, bob));
}

/// `ip`, when a client socket here can be bound to it and connect to the
/// server from it: a loopback alias the platform may not have.
fn bindable(env: &Env, ip: &str) -> Option<std::net::IpAddr> {
    ip.parse::<std::net::IpAddr>()
        .ok()
        .filter(|&ip| connect_from(env.addr, Some(ip), &env.pki.valid).is_some())
}

/// Sets its flag when it drops, by a panic too: a scope joins its threads
/// before it returns, so a failed assertion in its body, with its threads
/// still waiting on the flag, was a hang with the assertion's message held.
struct SetOnDrop<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}
